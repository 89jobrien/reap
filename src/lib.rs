//! reap: list and close memory-hungry dev processes.
//!
//! The binary in `main.rs` is a thin composition root; all policy lives in
//! [`domain`] and every OS interaction in [`infra`].

pub mod domain;
pub mod infra;
