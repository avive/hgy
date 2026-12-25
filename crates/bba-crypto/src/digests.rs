//! Hashes via `aws-lc-rs`: one call for bytes in memory, and a hasher for data read in pieces,
//! such as a backup archive that must not be held in memory whole.
//!
//! hg's own formats use SHA-384 ([`crate::sha384`]). SHA-256 and SHA3-256 are for the checksums
//! that other systems prescribe and for `ETag`s.

use aws_lc_rs::digest::{self, Algorithm, Context, SHA3_256, SHA256, SHA384};

/// SHA-256 digest of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    one_shot(&SHA256, data)
}

/// SHA3-256 digest of `data`.
#[must_use]
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    one_shot(&SHA3_256, data)
}

fn one_shot<const N: usize>(algorithm: &'static Algorithm, data: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(digest::digest(algorithm, data).as_ref());
    out
}

macro_rules! streaming_hasher {
    ($name:ident, $algorithm:ident, $len:literal, $doc:literal) => {
        #[doc = $doc]
        pub struct $name {
            ctx: Context,
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl $name {
            #[must_use]
            pub fn new() -> Self {
                Self {
                    ctx: Context::new(&$algorithm),
                }
            }

            pub fn update(&mut self, data: &[u8]) {
                self.ctx.update(data);
            }

            #[must_use]
            pub fn finish(self) -> [u8; $len] {
                let mut out = [0u8; $len];
                out.copy_from_slice(self.ctx.finish().as_ref());
                out
            }
        }
    };
}

streaming_hasher!(Sha256Hasher, SHA256, 32, "Streaming SHA-256 hasher.");
streaming_hasher!(Sha384Hasher, SHA384, 48, "Streaming SHA-384 hasher.");
streaming_hasher!(Sha3_256Hasher, SHA3_256, 32, "Streaming SHA3-256 hasher.");
