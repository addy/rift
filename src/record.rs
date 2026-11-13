//! Authenticated-encryption record layer that runs inside each QUIC stream.
//!
//! QUIC already encrypts, but in short-code mode the TLS identity of the
//! sender is derivable from the public part of the code, so TLS alone proves
//! nothing. Everything after the handshake is therefore sealed again with
//! keys that only the two holders of the pairing secret can derive.
//!
//! Wire format of one record:
//!
//! ```text
//! u32 BE header: bit 31 = "last record of this unit", bits 0..31 = ciphertext length
//! ciphertext || 16-byte tag
//! ```
//!
//! Nonce = stream number (u32 BE) || record counter (u64 BE). The header is
//! authenticated as associated data. Reordering, replaying, dropping,
//! truncating or moving records between streams all fail authentication or
//! are detected by the missing "last" flag.

use anyhow::{Result, anyhow, bail};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use serde::{Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Largest plaintext carried by one record.
pub const MAX_PLAINTEXT: usize = 256 * 1024;
const HEADER_LEN: usize = 4;
const TAG_LEN: usize = 16;
const LAST_BIT: u32 = 1 << 31;

/// Stream number of the control stream (in both directions; the directions
/// use different keys).
pub const CONTROL_STREAM: u32 = 0;

fn key(bytes: &[u8; 32]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, bytes).expect("32-byte key"))
}

fn nonce(stream: u32, counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[..4].copy_from_slice(&stream.to_be_bytes());
    n[4..].copy_from_slice(&counter.to_be_bytes());
    Nonce::assume_unique_for_key(n)
}

/// Writes sealed records to `W`.
pub struct RecordWriter<W> {
    inner: W,
    key: LessSafeKey,
    stream: u32,
    counter: u64,
    buf: Vec<u8>,
}

impl<W: AsyncWrite + Unpin> RecordWriter<W> {
    /// `stream` must be unique per key for the lifetime of the session.
    pub fn new(inner: W, key_bytes: &[u8; 32], stream: u32) -> Self {
        Self {
            inner,
            key: key(key_bytes),
            stream,
            counter: 0,
            buf: vec![0u8; HEADER_LEN + MAX_PLAINTEXT + TAG_LEN],
        }
    }

    /// Scratch space to fill with up to [`MAX_PLAINTEXT`] bytes before calling
    /// [`Self::send_filled`]. Avoids a copy on the file-data path.
    pub fn payload_mut(&mut self) -> &mut [u8] {
        &mut self.buf[HEADER_LEN..HEADER_LEN + MAX_PLAINTEXT]
    }

    /// Seals and sends the first `len` bytes of [`Self::payload_mut`].
    pub async fn send_filled(&mut self, len: usize, last: bool) -> Result<()> {
        assert!(len <= MAX_PLAINTEXT);
        let header = ((len + TAG_LEN) as u32 | if last { LAST_BIT } else { 0 }).to_be_bytes();
        let counter = self.counter;
        self.counter = counter.checked_add(1).ok_or_else(|| anyhow!("record counter exhausted"))?;

        let (head, body) = self.buf.split_at_mut(HEADER_LEN);
        head.copy_from_slice(&header);
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce(self.stream, counter), Aad::from(header), &mut body[..len])
            .map_err(|_| anyhow!("encryption failed"))?;
        body[len..len + TAG_LEN].copy_from_slice(tag.as_ref());

        self.inner.write_all(&self.buf[..HEADER_LEN + len + TAG_LEN]).await?;
        Ok(())
    }

    pub async fn send(&mut self, data: &[u8], last: bool) -> Result<()> {
        if data.len() > MAX_PLAINTEXT {
            bail!("record too large");
        }
        self.payload_mut()[..data.len()].copy_from_slice(data);
        self.send_filled(data.len(), last).await
    }

    /// Sends one serialized message, split over as many records as needed.
    pub async fn send_message<T: Serialize>(&mut self, msg: &T) -> Result<()> {
        let bytes = postcard::to_stdvec(msg)?;
        let mut chunks = bytes.chunks(MAX_PLAINTEXT).peekable();
        if chunks.peek().is_none() {
            return self.send(&[], true).await;
        }
        while let Some(chunk) = chunks.next() {
            self.send(chunk, chunks.peek().is_none()).await?;
        }
        self.inner.flush().await?;
        Ok(())
    }

    pub fn get_mut(&mut self) -> &mut W {
        &mut self.inner
    }
}

/// Reads and authenticates records from `R`.
pub struct RecordReader<R> {
    inner: R,
    key: LessSafeKey,
    stream: u32,
    counter: u64,
    buf: Vec<u8>,
}

impl<R: AsyncRead + Unpin> RecordReader<R> {
    pub fn new(inner: R, key_bytes: &[u8; 32], stream: u32) -> Self {
        Self {
            inner,
            key: key(key_bytes),
            stream,
            counter: 0,
            buf: Vec::with_capacity(MAX_PLAINTEXT + TAG_LEN),
        }
    }

    /// Returns the next record's plaintext and whether it was flagged "last".
    ///
    /// A stream that ends without a "last" record surfaces as an error here,
    /// which is how truncation is caught.
    pub async fn recv(&mut self) -> Result<(&[u8], bool)> {
        let mut header = [0u8; HEADER_LEN];
        self.inner.read_exact(&mut header).await.map_err(|e| anyhow!("stream ended unexpectedly: {e}"))?;
        let word = u32::from_be_bytes(header);
        let last = word & LAST_BIT != 0;
        let len = (word & !LAST_BIT) as usize;
        if !(TAG_LEN..=MAX_PLAINTEXT + TAG_LEN).contains(&len) {
            bail!("peer sent a record with an invalid length");
        }
        self.buf.resize(len, 0);
        self.inner.read_exact(&mut self.buf).await.map_err(|e| anyhow!("stream ended unexpectedly: {e}"))?;

        let counter = self.counter;
        self.counter = counter.checked_add(1).ok_or_else(|| anyhow!("record counter exhausted"))?;
        let plain = self
            .key
            .open_in_place(nonce(self.stream, counter), Aad::from(header), &mut self.buf)
            .map_err(|_| anyhow!("record failed authentication (corrupted or tampered data)"))?;
        Ok((plain, last))
    }

    /// Reads one message of at most `limit` serialized bytes.
    pub async fn recv_message<T: DeserializeOwned>(&mut self, limit: usize) -> Result<T> {
        let mut bytes = Vec::new();
        loop {
            let (chunk, last) = self.recv().await?;
            if bytes.len() + chunk.len() > limit {
                bail!("peer sent an oversized message");
            }
            bytes.extend_from_slice(chunk);
            if last {
                break;
            }
        }
        Ok(postcard::from_bytes(&bytes)?)
    }

    pub fn get_mut(&mut self) -> &mut R {
        &mut self.inner
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];

    async fn sealed(stream: u32, records: &[(&[u8], bool)]) -> Vec<u8> {
        let mut w = RecordWriter::new(Vec::new(), &KEY, stream);
        for (data, last) in records {
            w.send(data, *last).await.unwrap();
        }
        w.inner
    }

    #[tokio::test]
    async fn roundtrip() {
        let big = vec![0xabu8; MAX_PLAINTEXT];
        let wire = sealed(3, &[(b"hello", false), (&big, false), (b"", true)]).await;
        let mut r = RecordReader::new(&wire[..], &KEY, 3);
        assert_eq!(r.recv().await.unwrap(), (&b"hello"[..], false));
        assert_eq!(r.recv().await.unwrap(), (&big[..], false));
        assert_eq!(r.recv().await.unwrap(), (&b""[..], true));
        assert!(r.recv().await.is_err());
    }

    #[tokio::test]
    async fn ciphertext_hides_plaintext() {
        let wire = sealed(1, &[(b"top secret file name.txt", true)]).await;
        assert!(!wire.windows(10).any(|w| w == b"top secret"));
    }

    #[tokio::test]
    async fn any_bit_flip_is_rejected() {
        let wire = sealed(1, &[(b"some data", true)]).await;
        for i in 0..wire.len() {
            let mut bad = wire.clone();
            bad[i] ^= 0x01;
            let mut r = RecordReader::new(&bad[..], &KEY, 1);
            assert!(r.recv().await.is_err(), "flip at byte {i} was accepted");
        }
    }

    #[tokio::test]
    async fn clearing_the_last_flag_is_rejected() {
        let mut wire = sealed(1, &[(b"end", true)]).await;
        wire[0] &= 0x7f;
        let mut r = RecordReader::new(&wire[..], &KEY, 1);
        assert!(r.recv().await.is_err());
    }

    #[tokio::test]
    async fn reordering_and_replay_are_rejected() {
        let a = sealed(1, &[(b"first", false)]).await;
        let both = sealed(1, &[(b"first", false), (b"second", true)]).await;
        let b = &both[a.len()..];

        let swapped = [b, &a[..]].concat();
        let mut r = RecordReader::new(&swapped[..], &KEY, 1);
        assert!(r.recv().await.is_err());

        let replayed = [&a[..], &a[..]].concat();
        let mut r = RecordReader::new(&replayed[..], &KEY, 1);
        assert!(r.recv().await.is_ok());
        assert!(r.recv().await.is_err());
    }

    #[tokio::test]
    async fn truncation_is_detected() {
        let wire = sealed(1, &[(b"first", false), (b"second", true)]).await;
        let first_len = HEADER_LEN + 5 + TAG_LEN;
        // Whole second record dropped: first decrypts, then the stream just ends.
        let mut r = RecordReader::new(&wire[..first_len], &KEY, 1);
        assert!(!r.recv().await.unwrap().1);
        assert!(r.recv().await.is_err());
        // Cut in the middle of a record.
        let mut r = RecordReader::new(&wire[..first_len - 3], &KEY, 1);
        assert!(r.recv().await.is_err());
    }

    #[tokio::test]
    async fn records_do_not_cross_streams_or_keys() {
        let wire = sealed(1, &[(b"data", true)]).await;
        let mut r = RecordReader::new(&wire[..], &KEY, 2);
        assert!(r.recv().await.is_err());
        let mut r = RecordReader::new(&wire[..], &[8; 32], 1);
        assert!(r.recv().await.is_err());
    }

    #[tokio::test]
    async fn oversized_length_is_rejected_before_allocation() {
        let wire = (!LAST_BIT).to_be_bytes();
        let mut r = RecordReader::new(&wire[..], &KEY, 1);
        assert!(r.recv().await.is_err());
    }

    #[tokio::test]
    async fn messages_span_records_and_respect_limits() {
        let msg: Vec<u64> = (0..200_000).collect();
        let mut w = RecordWriter::new(Vec::new(), &KEY, 0);
        w.send_message(&msg).await.unwrap();
        w.send_message(&"next".to_string()).await.unwrap();
        let wire = w.inner;

        let mut r = RecordReader::new(&wire[..], &KEY, 0);
        let got: Vec<u64> = r.recv_message(16 << 20).await.unwrap();
        assert_eq!(got, msg);
        let next: String = r.recv_message(1024).await.unwrap();
        assert_eq!(next, "next");

        let mut r = RecordReader::new(&wire[..], &KEY, 0);
        assert!(r.recv_message::<Vec<u64>>(1000).await.is_err());
    }
}
