//! Reads the big-endian fields that [`crate::signing_primitives`] writes.

use bba_proto::CipherSuiteId;

/// Takes fields from the front of a slice. Each read gives `None` when the bytes run out.
pub(crate) struct ByteReader<'a>(pub(crate) &'a [u8]);

impl<'a> ByteReader<'a> {
    pub(crate) fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(len)?;
        self.0 = tail;
        Some(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.array().map(u8::from_be_bytes)
    }

    /// `0` or `1`. Any other byte is not a boolean.
    pub(crate) fn bool(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    pub(crate) fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }

    pub(crate) fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_be_bytes)
    }

    /// A `u32` length and that many bytes.
    pub(crate) fn lp(&mut self) -> Option<&'a [u8]> {
        let len = self.array().map(u32::from_be_bytes)?;
        self.take(usize::try_from(len).ok()?)
    }

    /// A `u32` count and that many entries, at most `max`.
    pub(crate) fn list<T>(
        &mut self,
        max: usize,
        mut entry: impl FnMut(&mut Self) -> Option<T>,
    ) -> Option<Vec<T>> {
        let count = usize::try_from(self.array().map(u32::from_be_bytes)?).ok()?;
        if count > max {
            return None;
        }
        (0..count).map(|_| entry(self)).collect()
    }

    /// The suite of a signature. Only ML-DSA-87 is one.
    pub(crate) fn signature_suite(&mut self) -> Option<CipherSuiteId> {
        (self.u16()? == CipherSuiteId::MlDsa87 as u16).then_some(CipherSuiteId::MlDsa87)
    }

    /// The suite of a device's HPKE key.
    pub(crate) fn hpke_suite(&mut self) -> Option<CipherSuiteId> {
        let suite = self.u16()?;
        [
            CipherSuiteId::HpkeXwingChaCha20Poly1305,
            CipherSuiteId::HpkeMlKem1024P384Aes256Gcm,
        ]
        .into_iter()
        .find(|known| *known as u16 == suite)
    }

    /// `value`, when no byte is left.
    pub(crate) fn end_with<T>(self, value: T) -> Option<T> {
        self.0.is_empty().then_some(value)
    }
}
