#![forbid(unsafe_code)]
pub type Error = &'static str;
pub type Result<T> = std::result::Result<T, Error>;
mod bundles;
mod device;
mod evm;
mod export;
mod extra_calls;
mod message;
mod protocol;
pub mod secure;
mod shields;
pub mod vault;
pub use protocol::{rejected_call, review, Review, ReviewKind, MAX_BYTES};
