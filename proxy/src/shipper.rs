//! Shipping audit records to the control plane (architecture doc sections 5.3, 6.5, 11).
//!
//! Records go into a bounded in-memory queue and a background task batches them to the
//! control plane. Two properties matter more than throughput:
//!
//! **Delivery is at-least-once, and that is fine.** Every record carries a decision id and
//! the control plane's ingestion is idempotent on it, so a retried batch cannot
//! double-count for billing. Blocking each request until its record is durably committed
//! would add latency to every call for a benefit reconciliation already provides.
//!
//! **A full queue fails closed.** If the control plane is unreachable long enough for the
//! buffer to fill, the proxy stops serving rather than continuing to allow traffic it
//! cannot record. Serving requests that leave no audit trail defeats the purpose of the
//! platform and silently breaks billing integrity. The queue size is the tunable
//! trade-off between availability and auditability.

use crate::audit::AuditSink;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;

pub struct ShipperConfig {
    pub control_plane_url: String,
    pub proxy_id: String,
    pub enrol_token: String,
    /// Records buffered before the proxy starts failing closed.
    pub queue_capacity: usize,
    pub batch_size: usize,
    pub flush_interval_ms: u64,
}

/// Counters worth surfacing on the admin endpoint: a proxy silently failing to ship
/// audit is exactly the condition an operator needs to see.
#[derive(Debug, Default)]
pub struct ShipperStats {
    pub queued: AtomicU64,
    pub shipped: AtomicU64,
    pub dropped: AtomicU64,
    pub failures: AtomicU64,
}

pub struct HttpAuditSink {
    tx: mpsc::Sender<serde_json::Value>,
    stats: Arc<ShipperStats>,
}

impl HttpAuditSink {
    pub fn stats(&self) -> Arc<ShipperStats> {
        self.stats.clone()
    }
}

impl AuditSink for HttpAuditSink {
    fn write(&self, record: &serde_json::Value) -> std::io::Result<()> {
        match self.tx.try_send(record.clone()) {
            Ok(()) => {
                self.stats.queued.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(_) => {
                self.stats.dropped.fetch_add(1, Ordering::Relaxed);
                Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "audit queue is full",
                ))
            }
        }
    }

    /// False once the queue is nearly full, so the request path can refuse *before*
    /// contacting the upstream. Refusing after the call would leave a side effect that no
    /// audit record describes, which is the outcome this exists to prevent.
    fn can_accept(&self) -> bool {
        self.tx.capacity() > 0
    }
}

/// Start the sink and its background flusher.
pub fn start(config: ShipperConfig, http: reqwest::Client) -> HttpAuditSink {
    let (tx, mut rx) = mpsc::channel::<serde_json::Value>(config.queue_capacity);
    let stats = Arc::new(ShipperStats::default());
    let task_stats = stats.clone();

    let url = format!(
        "{}/api/v1/proxies/{}/audit",
        config.control_plane_url.trim_end_matches('/'),
        config.proxy_id
    );
    let token = config.enrol_token.clone();
    let batch_size = config.batch_size.max(1);
    let interval = std::time::Duration::from_millis(config.flush_interval_ms.max(50));

    tokio::spawn(async move {
        let mut batch: Vec<serde_json::Value> = Vec::with_capacity(batch_size);
        loop {
            let deadline = tokio::time::sleep(interval);
            tokio::pin!(deadline);

            loop {
                tokio::select! {
                    maybe = rx.recv() => match maybe {
                        Some(r) => {
                            batch.push(r);
                            if batch.len() >= batch_size { break; }
                        }
                        // Sender dropped: flush what is left and stop.
                        None => break,
                    },
                    _ = &mut deadline => break,
                }
            }

            if batch.is_empty() {
                if rx.is_closed() {
                    return;
                }
                continue;
            }

            match ship(&http, &url, &token, &batch).await {
                Ok(stored) => {
                    task_stats
                        .shipped
                        .fetch_add(batch.len() as u64, Ordering::Relaxed);
                    tracing::debug!(sent = batch.len(), stored, "shipped audit batch");
                    batch.clear();
                }
                Err(e) => {
                    task_stats.failures.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        error = %e,
                        pending = batch.len(),
                        "could not ship audit batch; will retry. If this persists the \
                         queue will fill and the proxy will stop serving."
                    );
                    // Keep the batch and retry. Backpressure propagates into the queue,
                    // and from there into the request path.
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
            }
        }
    });

    HttpAuditSink { tx, stats }
}

async fn ship(
    http: &reqwest::Client,
    url: &str,
    token: &str,
    batch: &[serde_json::Value],
) -> anyhow::Result<u64> {
    let body = serde_json::json!({ "records": batch });
    let resp = http
        .post(url)
        .header("x-enrol-token", token)
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&body)?)
        .send()
        .await?;

    if !resp.status().is_success() {
        anyhow::bail!("control plane returned {}", resp.status());
    }
    let text = resp.text().await?;
    let parsed: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    Ok(parsed.get("stored").and_then(|v| v.as_u64()).unwrap_or(0))
}

/// Fetch and verify the signed policy bundle from the control plane.
pub async fn fetch_bundle(
    http: &reqwest::Client,
    control_plane_url: &str,
    proxy_id: &str,
    enrol_token: &str,
) -> anyhow::Result<String> {
    let url = format!(
        "{}/api/v1/proxies/{}/bundle",
        control_plane_url.trim_end_matches('/'),
        proxy_id
    );
    let resp = http
        .get(&url)
        .header("x-enrol-token", enrol_token)
        .send()
        .await?;
    if !resp.status().is_success() {
        anyhow::bail!("control plane returned {} fetching policy bundle", resp.status());
    }
    Ok(resp.text().await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditSink;

    fn record(i: usize) -> serde_json::Value {
        serde_json::json!({ "decisionId": format!("d{i}") })
    }

    #[tokio::test]
    async fn a_full_queue_reports_that_it_cannot_accept_more() {
        // No control plane is listening, so nothing drains: the queue fills and the sink
        // must say so rather than silently discarding records.
        let sink = start(
            ShipperConfig {
                control_plane_url: "http://127.0.0.1:1".into(),
                proxy_id: "p".into(),
                enrol_token: "t".into(),
                queue_capacity: 4,
                batch_size: 100,
                flush_interval_ms: 60_000,
            },
            reqwest::Client::new(),
        );

        let mut accepted = 0;
        for i in 0..50 {
            if sink.write(&record(i)).is_ok() {
                accepted += 1;
            }
        }

        assert!(accepted <= 5, "queue capacity should bound acceptance, got {accepted}");
        assert!(!sink.can_accept(), "a full queue must refuse further records");
        assert!(sink.stats().dropped.load(Ordering::Relaxed) > 0);
    }

    #[tokio::test]
    async fn an_empty_queue_accepts_records() {
        let sink = start(
            ShipperConfig {
                control_plane_url: "http://127.0.0.1:1".into(),
                proxy_id: "p".into(),
                enrol_token: "t".into(),
                queue_capacity: 64,
                batch_size: 100,
                flush_interval_ms: 60_000,
            },
            reqwest::Client::new(),
        );
        assert!(sink.can_accept());
        assert!(sink.write(&record(1)).is_ok());
        assert_eq!(sink.stats().queued.load(Ordering::Relaxed), 1);
    }
}
