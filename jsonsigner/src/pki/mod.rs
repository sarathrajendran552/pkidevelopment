//! Vendored PKCS#11, certificate and error-handling code.
//!
//! These modules were copied from the sibling `qrsign-cli` project so that
//! `jsonsigner` builds and runs on its own. They are intentionally synchronous:
//! PKCS#11 calls block, so HTTP handlers run them on a blocking worker thread.
//!
//! Keep this directory in sync manually if the token handling in `qrsign-cli`
//! changes. No code here refers to the other project at build time.

pub mod cert;
pub mod error;
pub mod file_keys;
/// The token layer carries the full CLI feature set (PIN info, label changes,
/// key generation, certificate import). The HTTP service only uses signing and
/// certificate listing, so the rest is intentionally unused here.
#[allow(dead_code)]
pub mod token;

/// Linux sysfs USB discovery. Not used by the HTTP service, but kept with the
/// other token helpers so the vendored code matches its upstream copy.
#[allow(dead_code)]
pub mod usb;
