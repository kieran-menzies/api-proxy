//! Policy-enforcing API proxy.
//!
//! See `docs/architecture.md`. Module boundaries follow the document's sections so the
//! design and the implementation stay legible against each other.

pub mod canon;
pub mod audit;
pub mod config;
pub mod credential;
pub mod learn;
pub mod policy;
pub mod proxy;
pub mod shipper;
