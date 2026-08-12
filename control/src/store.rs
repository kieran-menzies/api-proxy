//! Control plane persistence (architecture doc sections 5.1, 9).
//!
//! # Tenant isolation
//!
//! Every query that touches tenant data requires a [`TenantScope`], which can only be
//! obtained by resolving an authenticated tenant. The tenant id is bound into the `WHERE`
//! clause of every statement from that scope. Forgetting the tenant filter is therefore
//! not possible: there is no query method that compiles without one.
//!
//! Be clear about what this does and does not give you. It makes *omission* impossible
//! and confusion unlikely. It is **not** equivalent to the PostgreSQL row-level security
//! that section 9 specifies for production, where the database itself refuses to return
//! another tenant's rows regardless of what the application asks for. SQLite has no RLS,
//! so this is the POC's substitute and the migration to Postgres remains outstanding.
//!
//! Cross-tenant access returns "not found" rather than "forbidden": confirming that an
//! object exists in another tenant is itself a small leak.

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("not found")]
    NotFound,
    #[error("{0}")]
    Conflict(String),
}

/// Proof that the caller is operating within one tenant.
///
/// The inner id is private and the only constructor is [`Store::scope`], which requires
/// the tenant to exist. A `TenantScope` cannot be fabricated from a request parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantScope(String);

impl TenantScope {
    pub fn tenant_id(&self) -> &str {
        &self.0
    }
}

/// A freshly created proxy. The enrolment token is shown once and never again.
#[derive(Debug, Clone, Serialize)]
pub struct NewProxy {
    pub id: String,
    pub enrol_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Proxy {
    pub id: String,
    pub name: String,
    pub upstream_base_url: String,
    pub auth_type: String,
    pub auth_name: Option<String>,
    pub credential_fingerprint: Option<String>,
    pub mode: String,
    pub current_version: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyVersion {
    pub version: i64,
    pub yaml: String,
    pub mode: String,
    pub author: String,
    pub note: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Client {
    pub token_id: String,
    pub token_sha256: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditRow {
    pub decision_id: String,
    pub timestamp: String,
    pub decision: String,
    pub method: String,
    pub path: String,
    pub matched_template: Option<String>,
    pub rule_id: Option<String>,
    pub deny_reason: Option<String>,
    pub upstream_status: Option<i64>,
    pub latency_ms: i64,
    pub session: Option<String>,
    pub subject: String,
    pub findings: Vec<String>,
}

pub struct Store {
    conn: Mutex<Connection>,
}

fn now() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

impl Store {
    pub fn open(path: &str) -> Result<Self, StoreError> {
        let conn = if path == ":memory:" {
            Connection::open_in_memory()?
        } else {
            Connection::open(path)?
        };
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS tenants (
                id          TEXT PRIMARY KEY,
                name        TEXT NOT NULL,
                created_at  TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS proxies (
                id                     TEXT PRIMARY KEY,
                tenant_id              TEXT NOT NULL REFERENCES tenants(id),
                name                   TEXT NOT NULL,
                upstream_base_url      TEXT NOT NULL,
                auth_type              TEXT NOT NULL,
                auth_name              TEXT,
                credential_fingerprint TEXT,
                enrol_token_sha256     TEXT NOT NULL,
                mode                   TEXT NOT NULL,
                current_version        INTEGER NOT NULL DEFAULT 0,
                created_at             TEXT NOT NULL,
                UNIQUE(tenant_id, name)
            );

            -- Policy versions are append-only. There is no update path in this module,
            -- so rollback creates a new version restoring prior content rather than
            -- mutating history (section 8.5).
            CREATE TABLE IF NOT EXISTS policy_versions (
                tenant_id   TEXT NOT NULL,
                proxy_id    TEXT NOT NULL REFERENCES proxies(id),
                version     INTEGER NOT NULL,
                yaml        TEXT NOT NULL,
                mode        TEXT NOT NULL,
                author      TEXT NOT NULL,
                note        TEXT,
                created_at  TEXT NOT NULL,
                PRIMARY KEY (proxy_id, version)
            );

            CREATE TABLE IF NOT EXISTS clients (
                tenant_id    TEXT NOT NULL,
                proxy_id     TEXT NOT NULL REFERENCES proxies(id),
                token_id     TEXT NOT NULL,
                token_sha256 TEXT NOT NULL,
                created_at   TEXT NOT NULL,
                PRIMARY KEY (proxy_id, token_id)
            );

            -- UNIQUE on decision_id makes ingestion idempotent, so at-least-once delivery
            -- from the data plane cannot double-count for billing (section 11.2).
            CREATE TABLE IF NOT EXISTS audit_events (
                tenant_id       TEXT NOT NULL,
                proxy_id        TEXT NOT NULL,
                decision_id     TEXT NOT NULL,
                timestamp       TEXT NOT NULL,
                decision        TEXT NOT NULL,
                method          TEXT NOT NULL,
                path            TEXT NOT NULL,
                matched_template TEXT,
                rule_id         TEXT,
                deny_reason     TEXT,
                upstream_status INTEGER,
                request_bytes   INTEGER NOT NULL DEFAULT 0,
                response_bytes  INTEGER NOT NULL DEFAULT 0,
                latency_ms      INTEGER NOT NULL DEFAULT 0,
                session         TEXT,
                subject         TEXT NOT NULL,
                findings        TEXT NOT NULL DEFAULT '[]',
                record          TEXT NOT NULL,
                PRIMARY KEY (tenant_id, proxy_id, decision_id)
            );

            -- The parsed specification, not the raw document: this is what the review
            -- page reads, and keeping multi-megabyte source documents around to
            -- re-derive it would cost more than re-importing when needed.
            CREATE TABLE IF NOT EXISTS openapi_specs (
                tenant_id   TEXT NOT NULL,
                proxy_id    TEXT NOT NULL REFERENCES proxies(id),
                title       TEXT NOT NULL,
                version     TEXT NOT NULL,
                format      TEXT NOT NULL,
                parsed      TEXT NOT NULL,
                imported_at TEXT NOT NULL,
                PRIMARY KEY (proxy_id)
            );

            CREATE INDEX IF NOT EXISTS audit_by_proxy
                ON audit_events(tenant_id, proxy_id, timestamp DESC);
            "#,
        )?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    // --- tenant lifecycle ---------------------------------------------------

    pub fn create_tenant(&self, id: &str, name: &str) -> Result<TenantScope, StoreError> {
        self.lock().execute(
            "INSERT INTO tenants (id, name, created_at) VALUES (?1, ?2, ?3)",
            params![id, name, now()],
        )?;
        Ok(TenantScope(id.to_string()))
    }

    /// The only way to obtain a [`TenantScope`]. Returns `None` for an unknown tenant.
    pub fn scope(&self, tenant_id: &str) -> Result<Option<TenantScope>, StoreError> {
        let found: Option<String> = self
            .lock()
            .query_row(
                "SELECT id FROM tenants WHERE id = ?1",
                params![tenant_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.map(TenantScope))
    }

    pub fn list_tenants(&self) -> Result<Vec<(String, String)>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT id, name FROM tenants ORDER BY name")?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    // --- proxies ------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn create_proxy(
        &self,
        scope: &TenantScope,
        name: &str,
        upstream_base_url: &str,
        auth_type: &str,
        auth_name: Option<&str>,
        credential_fingerprint: Option<&str>,
    ) -> Result<NewProxy, StoreError> {
        let id = uuid::Uuid::new_v4().to_string();
        // The data plane presents this to fetch its bundle and ship audit records. It is
        // returned once and stored only as a hash, like any other credential.
        let enrol_token = format!("enr_{}", uuid::Uuid::new_v4().simple());
        let enrol_hash = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(enrol_token.as_bytes()));
        self.lock()
            .execute(
                "INSERT INTO proxies
                 (id, tenant_id, name, upstream_base_url, auth_type, auth_name,
                  credential_fingerprint, enrol_token_sha256, mode, current_version, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'learn', 0, ?9)",
                params![
                    id,
                    scope.tenant_id(),
                    name,
                    upstream_base_url,
                    auth_type,
                    auth_name,
                    credential_fingerprint,
                    enrol_hash,
                    now()
                ],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(f, _)
                    if f.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    StoreError::Conflict(format!("a proxy named `{name}` already exists"))
                }
                other => StoreError::Db(other),
            })?;
        Ok(NewProxy { id, enrol_token })
    }

    /// Resolve a data plane's enrolment token to its tenant scope and proxy id.
    ///
    /// This is how machine callers enter the same isolation model as human ones: a data
    /// plane cannot obtain a scope for a tenant it does not belong to, so it cannot read
    /// or write another tenant's data through any of the methods above.
    pub fn authenticate_proxy(
        &self,
        proxy_id: &str,
        presented: &str,
    ) -> Result<Option<TenantScope>, StoreError> {
        let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(presented.as_bytes()));
        let row: Option<(String, String)> = self
            .lock()
            .query_row(
                "SELECT tenant_id, enrol_token_sha256 FROM proxies WHERE id = ?1",
                params![proxy_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        let Some((tenant_id, expected)) = row else {
            return Ok(None);
        };
        let matches: bool = {
            use subtle::ConstantTimeEq;
            let a = hex::decode(&digest).unwrap_or_default();
            let b = hex::decode(&expected).unwrap_or_default();
            a.len() == b.len() && bool::from(a.ct_eq(&b))
        };
        Ok(matches.then_some(TenantScope(tenant_id)))
    }

    pub fn list_proxies(&self, scope: &TenantScope) -> Result<Vec<Proxy>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, name, upstream_base_url, auth_type, auth_name,
                    credential_fingerprint, mode, current_version, created_at
             FROM proxies WHERE tenant_id = ?1 ORDER BY name",
        )?;
        let rows = stmt
            .query_map(params![scope.tenant_id()], row_to_proxy)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn get_proxy(&self, scope: &TenantScope, id: &str) -> Result<Proxy, StoreError> {
        self.lock()
            .query_row(
                "SELECT id, name, upstream_base_url, auth_type, auth_name,
                        credential_fingerprint, mode, current_version, created_at
                 FROM proxies WHERE tenant_id = ?1 AND id = ?2",
                params![scope.tenant_id(), id],
                row_to_proxy,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
    }

    pub fn set_mode(&self, scope: &TenantScope, id: &str, mode: &str) -> Result<(), StoreError> {
        let n = self.lock().execute(
            "UPDATE proxies SET mode = ?3 WHERE tenant_id = ?1 AND id = ?2",
            params![scope.tenant_id(), id, mode],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub fn set_current_version(
        &self,
        scope: &TenantScope,
        id: &str,
        version: i64,
    ) -> Result<(), StoreError> {
        let n = self.lock().execute(
            "UPDATE proxies SET current_version = ?3 WHERE tenant_id = ?1 AND id = ?2",
            params![scope.tenant_id(), id, version],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub fn set_credential_fingerprint(
        &self,
        scope: &TenantScope,
        id: &str,
        fingerprint: &str,
    ) -> Result<(), StoreError> {
        let n = self.lock().execute(
            "UPDATE proxies SET credential_fingerprint = ?3 WHERE tenant_id = ?1 AND id = ?2",
            params![scope.tenant_id(), id, fingerprint],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    // --- policy versions ----------------------------------------------------

    /// Append a new policy version. Versions are immutable once written.
    pub fn add_policy_version(
        &self,
        scope: &TenantScope,
        proxy_id: &str,
        yaml: &str,
        mode: &str,
        author: &str,
        note: Option<&str>,
    ) -> Result<i64, StoreError> {
        // Confirms the proxy belongs to this tenant before writing anything.
        self.get_proxy(scope, proxy_id)?;

        let conn = self.lock();
        let next: i64 = conn.query_row(
            "SELECT COALESCE(MAX(version), 0) + 1 FROM policy_versions WHERE proxy_id = ?1",
            params![proxy_id],
            |r| r.get(0),
        )?;
        conn.execute(
            "INSERT INTO policy_versions
             (tenant_id, proxy_id, version, yaml, mode, author, note, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![scope.tenant_id(), proxy_id, next, yaml, mode, author, note, now()],
        )?;
        Ok(next)
    }

    pub fn list_policy_versions(
        &self,
        scope: &TenantScope,
        proxy_id: &str,
    ) -> Result<Vec<PolicyVersion>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT version, yaml, mode, author, note, created_at
             FROM policy_versions WHERE tenant_id = ?1 AND proxy_id = ?2
             ORDER BY version DESC",
        )?;
        let rows = stmt
            .query_map(params![scope.tenant_id(), proxy_id], |r| {
                Ok(PolicyVersion {
                    version: r.get(0)?,
                    yaml: r.get(1)?,
                    mode: r.get(2)?,
                    author: r.get(3)?,
                    note: r.get(4)?,
                    created_at: r.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn get_policy_version(
        &self,
        scope: &TenantScope,
        proxy_id: &str,
        version: i64,
    ) -> Result<PolicyVersion, StoreError> {
        self.lock()
            .query_row(
                "SELECT version, yaml, mode, author, note, created_at
                 FROM policy_versions
                 WHERE tenant_id = ?1 AND proxy_id = ?2 AND version = ?3",
                params![scope.tenant_id(), proxy_id, version],
                |r| {
                    Ok(PolicyVersion {
                        version: r.get(0)?,
                        yaml: r.get(1)?,
                        mode: r.get(2)?,
                        author: r.get(3)?,
                        note: r.get(4)?,
                        created_at: r.get(5)?,
                    })
                },
            )
            .optional()?
            .ok_or(StoreError::NotFound)
    }

    // --- clients ------------------------------------------------------------

    pub fn add_client(
        &self,
        scope: &TenantScope,
        proxy_id: &str,
        token_id: &str,
        token_sha256: &str,
    ) -> Result<(), StoreError> {
        self.get_proxy(scope, proxy_id)?;
        self.lock().execute(
            "INSERT OR REPLACE INTO clients
             (tenant_id, proxy_id, token_id, token_sha256, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![scope.tenant_id(), proxy_id, token_id, token_sha256, now()],
        )?;
        Ok(())
    }

    pub fn list_clients(
        &self,
        scope: &TenantScope,
        proxy_id: &str,
    ) -> Result<Vec<Client>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT token_id, token_sha256, created_at
             FROM clients WHERE tenant_id = ?1 AND proxy_id = ?2 ORDER BY token_id",
        )?;
        let rows = stmt
            .query_map(params![scope.tenant_id(), proxy_id], |r| {
                Ok(Client {
                    token_id: r.get(0)?,
                    token_sha256: r.get(1)?,
                    created_at: r.get(2)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    // --- audit --------------------------------------------------------------

    /// Ingest sealed audit records. Idempotent on decision id: re-delivering a batch
    /// inserts nothing new and returns 0. Returns the number of records newly stored.
    pub fn ingest_audit(
        &self,
        scope: &TenantScope,
        proxy_id: &str,
        records: &[serde_json::Value],
    ) -> Result<usize, StoreError> {
        self.get_proxy(scope, proxy_id)?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let mut inserted = 0usize;

        for rec in records {
            let get = |k: &str| rec.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
            let get_opt = |k: &str| {
                rec.get(k)
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            };
            let get_i = |k: &str| rec.get(k).and_then(|v| v.as_i64());
            let findings = rec
                .get("findings")
                .map(|v| v.to_string())
                .unwrap_or_else(|| "[]".to_string());

            let n = tx.execute(
                "INSERT OR IGNORE INTO audit_events
                 (tenant_id, proxy_id, decision_id, timestamp, decision, method, path,
                  matched_template, rule_id, deny_reason, upstream_status,
                  request_bytes, response_bytes, latency_ms, session, subject,
                  findings, record)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",
                params![
                    scope.tenant_id(),
                    proxy_id,
                    get("decisionId"),
                    get("timestamp"),
                    get("decision"),
                    get("method"),
                    get("path"),
                    get_opt("matchedTemplate"),
                    get_opt("ruleId"),
                    get_opt("denyReason"),
                    get_i("upstreamStatus"),
                    get_i("requestBytes").unwrap_or(0),
                    get_i("responseBytes").unwrap_or(0),
                    get_i("latencyMs").unwrap_or(0),
                    get_opt("session"),
                    get("subject"),
                    findings,
                    rec.to_string(),
                ],
            )?;
            inserted += n;
        }
        tx.commit()?;
        Ok(inserted)
    }

    pub fn list_audit(
        &self,
        scope: &TenantScope,
        proxy_id: &str,
        limit: i64,
    ) -> Result<Vec<AuditRow>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT decision_id, timestamp, decision, method, path, matched_template,
                    rule_id, deny_reason, upstream_status, latency_ms, session, subject, findings
             FROM audit_events WHERE tenant_id = ?1 AND proxy_id = ?2
             ORDER BY timestamp DESC, rowid DESC LIMIT ?3",
        )?;
        let rows = stmt
            .query_map(params![scope.tenant_id(), proxy_id, limit], |r| {
                let findings: String = r.get(12)?;
                Ok(AuditRow {
                    decision_id: r.get(0)?,
                    timestamp: r.get(1)?,
                    decision: r.get(2)?,
                    method: r.get(3)?,
                    path: r.get(4)?,
                    matched_template: r.get(5)?,
                    rule_id: r.get(6)?,
                    deny_reason: r.get(7)?,
                    upstream_status: r.get(8)?,
                    latency_ms: r.get(9)?,
                    session: r.get(10)?,
                    subject: r.get(11)?,
                    findings: serde_json::from_str(&findings).unwrap_or_default(),
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Count records with a given decision. Drives the promotion guardrail in section 12:
    /// promoting to enforce should be visibly alarming when it would have blocked traffic.
    pub fn count_decision(
        &self,
        scope: &TenantScope,
        proxy_id: &str,
        decision: &str,
    ) -> Result<i64, StoreError> {
        Ok(self.lock().query_row(
            "SELECT COUNT(*) FROM audit_events
             WHERE tenant_id = ?1 AND proxy_id = ?2 AND decision = ?3",
            params![scope.tenant_id(), proxy_id, decision],
            |r| r.get(0),
        )?)
    }

    /// Distinct canonical paths that would have been denied, for the promotion screen.
    pub fn would_deny_paths(
        &self,
        scope: &TenantScope,
        proxy_id: &str,
        limit: i64,
    ) -> Result<Vec<(String, String, i64)>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT method, path, COUNT(*) AS n FROM audit_events
             WHERE tenant_id = ?1 AND proxy_id = ?2 AND decision = 'WOULD_DENY'
             GROUP BY method, path ORDER BY n DESC LIMIT ?3",
        )?;
        let rows = stmt
            .query_map(params![scope.tenant_id(), proxy_id, limit], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    // --- imported specifications --------------------------------------------

    /// Store the parsed specification for a proxy, replacing any previous import.
    pub fn save_spec(
        &self,
        scope: &TenantScope,
        proxy_id: &str,
        spec: &crate::openapi::Spec,
    ) -> Result<(), StoreError> {
        self.get_proxy(scope, proxy_id)?;
        let parsed = serde_json::to_string(spec)
            .map_err(|e| StoreError::Conflict(format!("could not store specification: {e}")))?;
        self.lock().execute(
            "INSERT OR REPLACE INTO openapi_specs
             (tenant_id, proxy_id, title, version, format, parsed, imported_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                scope.tenant_id(),
                proxy_id,
                spec.title,
                spec.version,
                spec.format,
                parsed,
                now()
            ],
        )?;
        Ok(())
    }

    /// The imported specification for a proxy, with the time it was imported.
    pub fn get_spec(
        &self,
        scope: &TenantScope,
        proxy_id: &str,
    ) -> Result<Option<(crate::openapi::Spec, String)>, StoreError> {
        let row: Option<(String, String)> = self
            .lock()
            .query_row(
                "SELECT parsed, imported_at FROM openapi_specs
                 WHERE tenant_id = ?1 AND proxy_id = ?2",
                params![scope.tenant_id(), proxy_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        Ok(match row {
            Some((parsed, at)) => serde_json::from_str(&parsed).ok().map(|s| (s, at)),
            None => None,
        })
    }

    pub fn delete_spec(&self, scope: &TenantScope, proxy_id: &str) -> Result<(), StoreError> {
        self.lock().execute(
            "DELETE FROM openapi_specs WHERE tenant_id = ?1 AND proxy_id = ?2",
            params![scope.tenant_id(), proxy_id],
        )?;
        Ok(())
    }

    /// Per-proxy usage totals. The billing aggregate derives from the same records as the
    /// audit trail, so an invoice and its evidence cannot disagree (section 11.1).
    pub fn usage(&self, scope: &TenantScope, proxy_id: &str) -> Result<Usage, StoreError> {
        Ok(self.lock().query_row(
            "SELECT COUNT(*), COALESCE(SUM(request_bytes),0), COALESCE(SUM(response_bytes),0)
             FROM audit_events WHERE tenant_id = ?1 AND proxy_id = ?2",
            params![scope.tenant_id(), proxy_id],
            |r| {
                Ok(Usage {
                    requests: r.get(0)?,
                    request_bytes: r.get(1)?,
                    response_bytes: r.get(2)?,
                })
            },
        )?)
    }
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Usage {
    pub requests: i64,
    pub request_bytes: i64,
    pub response_bytes: i64,
}

fn row_to_proxy(r: &rusqlite::Row<'_>) -> rusqlite::Result<Proxy> {
    Ok(Proxy {
        id: r.get(0)?,
        name: r.get(1)?,
        upstream_base_url: r.get(2)?,
        auth_type: r.get(3)?,
        auth_name: r.get(4)?,
        credential_fingerprint: r.get(5)?,
        mode: r.get(6)?,
        current_version: r.get(7)?,
        created_at: r.get(8)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> Store {
        Store::open(":memory:").unwrap()
    }

    fn two_tenants(s: &Store) -> (TenantScope, TenantScope) {
        (
            s.create_tenant("tenant-a", "Acme").unwrap(),
            s.create_tenant("tenant-b", "Globex").unwrap(),
        )
    }

    fn a_proxy(s: &Store, scope: &TenantScope, name: &str) -> String {
        s.create_proxy(scope, name, "https://api.github.com", "bearer", None, None)
            .unwrap()
            .id
    }

    #[test]
    fn a_data_plane_authenticates_into_its_own_tenant_scope_only() {
        let s = store();
        let (a, _) = two_tenants(&s);
        let created = s
            .create_proxy(&a, "p", "https://api.github.com", "bearer", None, None)
            .unwrap();

        let scope = s
            .authenticate_proxy(&created.id, &created.enrol_token)
            .unwrap()
            .expect("valid token resolves to a scope");
        assert_eq!(scope.tenant_id(), "tenant-a");

        // Wrong token, and an unknown proxy, both yield nothing.
        assert!(s.authenticate_proxy(&created.id, "enr_wrong").unwrap().is_none());
        assert!(s.authenticate_proxy("no-such-proxy", &created.enrol_token).unwrap().is_none());
    }

    #[test]
    fn proxies_round_trip() {
        let s = store();
        let (a, _) = two_tenants(&s);
        let id = a_proxy(&s, &a, "github-prod");

        let p = s.get_proxy(&a, &id).unwrap();
        assert_eq!(p.name, "github-prod");
        assert_eq!(p.mode, "learn", "new proxies start in learn mode");
        assert_eq!(p.current_version, 0);
        assert_eq!(s.list_proxies(&a).unwrap().len(), 1);
    }

    #[test]
    fn one_tenant_cannot_see_anothers_proxies() {
        let s = store();
        let (a, b) = two_tenants(&s);
        a_proxy(&s, &a, "github-prod");

        assert!(s.list_proxies(&b).unwrap().is_empty());
    }

    #[test]
    fn one_tenant_cannot_read_anothers_proxy_by_id() {
        let s = store();
        let (a, b) = two_tenants(&s);
        let id = a_proxy(&s, &a, "github-prod");

        // Not found, not forbidden: confirming existence is itself a leak.
        assert!(matches!(s.get_proxy(&b, &id), Err(StoreError::NotFound)));
    }

    #[test]
    fn one_tenant_cannot_modify_anothers_proxy() {
        let s = store();
        let (a, b) = two_tenants(&s);
        let id = a_proxy(&s, &a, "github-prod");

        assert!(matches!(s.set_mode(&b, &id, "enforce"), Err(StoreError::NotFound)));
        assert!(matches!(
            s.set_current_version(&b, &id, 5),
            Err(StoreError::NotFound)
        ));
        assert!(matches!(
            s.set_credential_fingerprint(&b, &id, "deadbeef"),
            Err(StoreError::NotFound)
        ));
        // Unchanged.
        assert_eq!(s.get_proxy(&a, &id).unwrap().mode, "learn");
    }

    #[test]
    fn one_tenant_cannot_write_policy_to_anothers_proxy() {
        let s = store();
        let (a, b) = two_tenants(&s);
        let id = a_proxy(&s, &a, "github-prod");

        assert!(matches!(
            s.add_policy_version(&b, &id, "yaml", "learn", "mallory", None),
            Err(StoreError::NotFound)
        ));
        assert!(s.list_policy_versions(&a, &id).unwrap().is_empty());
    }

    #[test]
    fn one_tenant_cannot_read_anothers_audit_or_usage() {
        let s = store();
        let (a, b) = two_tenants(&s);
        let id = a_proxy(&s, &a, "github-prod");
        s.ingest_audit(&a, &id, &[event("d1", "ALLOW", "/x")]).unwrap();

        assert!(s.list_audit(&b, &id, 100).unwrap().is_empty());
        assert_eq!(s.count_decision(&b, &id, "ALLOW").unwrap(), 0);
        assert_eq!(s.usage(&b, &id).unwrap().requests, 0);
        // Tenant A still sees its own.
        assert_eq!(s.list_audit(&a, &id, 100).unwrap().len(), 1);
    }

    #[test]
    fn one_tenant_cannot_inject_audit_into_anothers_proxy() {
        let s = store();
        let (a, b) = two_tenants(&s);
        let id = a_proxy(&s, &a, "github-prod");

        assert!(matches!(
            s.ingest_audit(&b, &id, &[event("d1", "ALLOW", "/x")]),
            Err(StoreError::NotFound)
        ));
        assert!(s.list_audit(&a, &id, 100).unwrap().is_empty());
    }

    #[test]
    fn a_scope_cannot_be_obtained_for_an_unknown_tenant() {
        let s = store();
        assert!(s.scope("does-not-exist").unwrap().is_none());
        s.create_tenant("real", "Real").unwrap();
        assert!(s.scope("real").unwrap().is_some());
    }

    #[test]
    fn duplicate_proxy_names_are_rejected_within_a_tenant() {
        let s = store();
        let (a, b) = two_tenants(&s);
        a_proxy(&s, &a, "github-prod");

        assert!(matches!(
            s.create_proxy(&a, "github-prod", "https://x", "bearer", None, None),
            Err(StoreError::Conflict(_))
        ));
        // The same name in another tenant is fine — names are tenant-scoped.
        assert!(s
            .create_proxy(&b, "github-prod", "https://x", "bearer", None, None)
            .is_ok());
    }

    #[test]
    fn policy_versions_increment_and_are_retained() {
        let s = store();
        let (a, _) = two_tenants(&s);
        let id = a_proxy(&s, &a, "p");

        assert_eq!(s.add_policy_version(&a, &id, "v1", "learn", "kieran", None).unwrap(), 1);
        assert_eq!(s.add_policy_version(&a, &id, "v2", "dry-run", "kieran", None).unwrap(), 2);
        assert_eq!(s.add_policy_version(&a, &id, "v3", "enforce", "kieran", None).unwrap(), 3);

        let versions = s.list_policy_versions(&a, &id).unwrap();
        assert_eq!(versions.len(), 3);
        assert_eq!(versions[0].version, 3, "newest first");
        // Earlier versions are still readable verbatim — nothing was overwritten.
        assert_eq!(s.get_policy_version(&a, &id, 1).unwrap().yaml, "v1");
    }

    #[test]
    fn rollback_appends_rather_than_mutating_history() {
        let s = store();
        let (a, _) = two_tenants(&s);
        let id = a_proxy(&s, &a, "p");
        s.add_policy_version(&a, &id, "good", "enforce", "kieran", None).unwrap();
        s.add_policy_version(&a, &id, "bad", "enforce", "kieran", None).unwrap();

        // Rolling back restores prior content as a new version.
        let restored = s.get_policy_version(&a, &id, 1).unwrap().yaml;
        let v = s
            .add_policy_version(&a, &id, &restored, "enforce", "kieran", Some("rollback to v1"))
            .unwrap();

        assert_eq!(v, 3);
        assert_eq!(s.get_policy_version(&a, &id, 3).unwrap().yaml, "good");
        // The bad version is still on record.
        assert_eq!(s.get_policy_version(&a, &id, 2).unwrap().yaml, "bad");
    }

    fn event(decision_id: &str, decision: &str, path: &str) -> serde_json::Value {
        serde_json::json!({
            "decisionId": decision_id,
            "timestamp": "2026-08-12T00:00:00Z",
            "decision": decision,
            "method": "GET",
            "path": path,
            "subject": "t-agent",
            "requestBytes": 10,
            "responseBytes": 100,
            "latencyMs": 5,
            "findings": [],
        })
    }

    #[test]
    fn audit_ingestion_is_idempotent() {
        let s = store();
        let (a, _) = two_tenants(&s);
        let id = a_proxy(&s, &a, "p");
        let batch = vec![event("d1", "ALLOW", "/a"), event("d2", "DENY", "/b")];

        assert_eq!(s.ingest_audit(&a, &id, &batch).unwrap(), 2);
        // At-least-once delivery re-sends the same batch; nothing is double-counted.
        assert_eq!(s.ingest_audit(&a, &id, &batch).unwrap(), 0);
        assert_eq!(s.list_audit(&a, &id, 100).unwrap().len(), 2);
        assert_eq!(s.usage(&a, &id).unwrap().requests, 2);
    }

    #[test]
    fn usage_totals_derive_from_the_audit_records() {
        let s = store();
        let (a, _) = two_tenants(&s);
        let id = a_proxy(&s, &a, "p");
        s.ingest_audit(&a, &id, &[event("d1", "ALLOW", "/a"), event("d2", "ALLOW", "/b")])
            .unwrap();

        let u = s.usage(&a, &id).unwrap();
        assert_eq!(u.requests, 2);
        assert_eq!(u.request_bytes, 20);
        assert_eq!(u.response_bytes, 200);
    }

    #[test]
    fn would_deny_paths_are_grouped_for_the_promotion_screen() {
        let s = store();
        let (a, _) = two_tenants(&s);
        let id = a_proxy(&s, &a, "p");
        s.ingest_audit(
            &a,
            &id,
            &[
                event("d1", "WOULD_DENY", "/admin"),
                event("d2", "WOULD_DENY", "/admin"),
                event("d3", "WOULD_DENY", "/other"),
                event("d4", "ALLOW", "/fine"),
            ],
        )
        .unwrap();

        assert_eq!(s.count_decision(&a, &id, "WOULD_DENY").unwrap(), 3);
        let grouped = s.would_deny_paths(&a, &id, 10).unwrap();
        assert_eq!(grouped[0], ("GET".into(), "/admin".into(), 2));
        assert_eq!(grouped.len(), 2);
    }

    fn tiny_spec() -> crate::openapi::Spec {
        crate::openapi::parse(
            r#"
openapi: 3.0.0
info: { title: Test API, version: "9" }
paths:
  /things/{id}: { get: { operationId: getThing } }
  /things/{id}/secrets: { get: { operationId: getSecret } }
"#,
        )
        .unwrap()
    }

    #[test]
    fn an_imported_specification_round_trips() {
        let s = store();
        let (a, _) = two_tenants(&s);
        let id = a_proxy(&s, &a, "p");

        assert!(s.get_spec(&a, &id).unwrap().is_none());
        s.save_spec(&a, &id, &tiny_spec()).unwrap();

        let (spec, at) = s.get_spec(&a, &id).unwrap().unwrap();
        assert_eq!(spec.title, "Test API");
        assert_eq!(spec.operations.len(), 2);
        assert!(!at.is_empty());
    }

    #[test]
    fn reimporting_replaces_rather_than_accumulating() {
        let s = store();
        let (a, _) = two_tenants(&s);
        let id = a_proxy(&s, &a, "p");
        s.save_spec(&a, &id, &tiny_spec()).unwrap();
        s.save_spec(&a, &id, &tiny_spec()).unwrap();
        assert_eq!(s.get_spec(&a, &id).unwrap().unwrap().0.operations.len(), 2);
    }

    #[test]
    fn one_tenant_cannot_read_or_replace_anothers_specification() {
        let s = store();
        let (a, b) = two_tenants(&s);
        let id = a_proxy(&s, &a, "p");
        s.save_spec(&a, &id, &tiny_spec()).unwrap();

        assert!(s.get_spec(&b, &id).unwrap().is_none());
        assert!(matches!(
            s.save_spec(&b, &id, &tiny_spec()),
            Err(StoreError::NotFound)
        ));
        // Tenant A's import is untouched.
        assert!(s.get_spec(&a, &id).unwrap().is_some());
    }

    #[test]
    fn findings_survive_ingestion() {
        let s = store();
        let (a, _) = two_tenants(&s);
        let id = a_proxy(&s, &a, "p");
        let mut e = event("d1", "ALLOW", "/leak");
        e["findings"] = serde_json::json!(["upstream response contained the injected credential"]);
        s.ingest_audit(&a, &id, &[e]).unwrap();

        let rows = s.list_audit(&a, &id, 10).unwrap();
        assert_eq!(rows[0].findings.len(), 1);
        assert!(rows[0].findings[0].contains("injected credential"));
    }
}
