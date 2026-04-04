//! CVM Memory Security — mlock wrappers and SecretBytes with ZeroizeOnDrop.
//!
//! This is the ONLY crate in the workspace permitted to use unsafe code.
//! It provides memory-locked secret storage to prevent swap-to-disk.

#![allow(unsafe_code)]
