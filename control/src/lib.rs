//! Control plane: proxy management, policy lifecycle, audit ingestion.
//!
//! See `docs/architecture.md` section 5.1.

pub mod app;
pub mod lifecycle;
pub mod openapi;
pub mod store;
pub mod view;
