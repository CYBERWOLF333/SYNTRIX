//! SYNTRIX — modular network reconnaissance and security assessment framework.
//!
//! Engines are separate modules; the [`app`] module wires them to the CLI.
//! See `docs/ARCHITECTURE.md` for the full design.

pub mod app;
pub mod assess;
pub mod audit;
pub mod cli;
pub mod config;
pub mod discovery;
pub mod fingerprint;
pub mod intel;
pub mod logging;
pub mod model;
pub mod net;
pub mod paths;
pub mod pipeline;
pub mod report;
pub mod scan;
pub mod scope;
