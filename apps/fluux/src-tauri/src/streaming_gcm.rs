// @scope.file tauri.streaming_gcm
// @hash sha256:172800eb643ebfaf
// Provide constant-memory streaming AES-256-GCM encryption, decryption, and atomic fsynced file writes for XEP-0448/0454 media transfers. Matches WebCrypto AES-GCM byte-for-byte in O(64 KiB) RAM and rejects unauthenticated writes or counter overflow before committing files.

//! Streaming AES-256-GCM (NIST SP 800-38D) for XEP-0448 / XEP-0454 media I/O.
//!
//! Matches `aes_gcm::Aes256Gcm` and WebCrypto `AES-GCM` byte-for-byte (12-byte
//! IV, 32-byte key, empty AAD, 16-byte authentication tag appended to ciphertext)
//! while keeping peak RAM at O(64 KiB) regardless of file size (200 MiB+ videos).

// @scope.begin native.media.streaming_gcm kind=module
// @hash sha256:ba6dec17a58e8fbf
// @implements spec.encrypted_media sha256:b42e1b21e2aa922c
// Authenticate and fsync a private staging file before atomically committing a native download, returning an error on AES-GCM counter overflow.
use aes::Aes256;
use cipher::{BlockCipherEncrypt, KeyInit, KeyIvInit, StreamCipher};
use ctr::Ctr32BE;
use ghash::universal_hash::UniversalHash;
use ghash::GHash;
use std::fs::{self, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;

pub const KEY_BYTES: usize = 32;
pub const IV_BYTES: usize = 12;
pub const TAG_BYTES: usize = 16;
pub const STREAM_CHUNK_BYTES: usize = 64 * 1024;

type Aes256Ctr = Ctr32BE<Aes256>;

fn init_gcm_state(key: &[u8; KEY_BYTES], iv: &[u8; IV_BYTES]) -> (Aes256Ctr, GHash, [u8; TAG_BYTES]) {
    let block_cipher = Aes256::new(key.into());

    // H = AES_K(0^128)
    let mut h = [0u8; 16];
    block_cipher.encrypt_block((&mut h).into());
    let ghash = GHash::new((&h).into());

    // J0 = IV || 0x00000001
    let mut j0 = [0u8; 16];
    j0[..IV_BYTES].copy_from_slice(iv);
    j0[15] = 1;

    // E_K(J0) masks the final GHASH output
    let mut ej0 = j0;
    block_cipher.encrypt_block((&mut ej0).into());

    // Payload encryption starts at inc32(J0) = IV || 0x00000002
    let mut payload_iv = j0;
    payload_iv[15] = 2;
    let ctr = Aes256Ctr::new(key.into(), (&payload_iv).into());

    (ctr, ghash, ej0)
}

/// Incremental GHASH feeder that handles arbitrarily chunked ciphertext bytes
/// without requiring callers to align chunks to 16-byte blocks.
struct IncrementalGhash {
    ghash: GHash,
    carry: [u8; 16],
    carry_len: usize,
    total_bytes: u64,
}

impl IncrementalGhash {
    fn new(ghash: GHash) -> Self {
        Self {
            ghash,
            carry: [0u8; 16],
            carry_len: 0,
            total_bytes: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_bytes += data.len() as u64;
        let mut offset = 0;

        if self.carry_len > 0 {
            let take = (16 - self.carry_len).min(data.len());
            self.carry[self.carry_len..self.carry_len + take].copy_from_slice(&data[..take]);
            self.carry_len += take;
            offset += take;
            if self.carry_len == 16 {
                let block = self.carry;
                self.ghash.update(std::slice::from_ref((&block).into()));
                self.carry_len = 0;
            }
        }

        let remaining = &data[offset..];
        let full_blocks = remaining.len() / 16;
        if full_blocks > 0 {
            for chunk in remaining[..full_blocks * 16].chunks_exact(16) {
                let mut block = [0u8; 16];
                block.copy_from_slice(chunk);
                self.ghash.update(std::slice::from_ref((&block).into()));
            }
        }

        let tail = &remaining[full_blocks * 16..];
        if !tail.is_empty() {
            self.carry[..tail.len()].copy_from_slice(tail);
            self.carry_len = tail.len();
        }
    }

    fn finalize(mut self, ej0: &[u8; TAG_BYTES]) -> [u8; TAG_BYTES] {
        if self.carry_len > 0 {
            self.carry[self.carry_len..].fill(0);
            let block = self.carry;
            self.ghash.update(std::slice::from_ref((&block).into()));
        }

        // Length block: [len(AAD) in bits (64-bit BE = 0)][len(C) in bits (64-bit BE)]
        let mut len_block = [0u8; 16];
        let bit_len = self.total_bytes.wrapping_mul(8);
        len_block[8..16].copy_from_slice(&bit_len.to_be_bytes());
        self.ghash.update(std::slice::from_ref((&len_block).into()));

        let mut tag: [u8; TAG_BYTES] = self.ghash.finalize().into();
        for (t, m) in tag.iter_mut().zip(ej0.iter()) {
            *t ^= *m;
        }
        tag
    }
}

/// `Read` adapter that AES-256-GCM encrypts bytes on the fly from `inner` and
/// appends the 16-byte authentication tag at EOF. Peak memory = O(caller buf).
pub struct StreamingGcmEncryptReader<R: Read> {
    inner: R,
    ctr: Aes256Ctr,
    ghash: Option<IncrementalGhash>,
    ej0: [u8; TAG_BYTES],
    tag: [u8; TAG_BYTES],
    tag_offset: usize,
    inner_eof: bool,
}

impl<R: Read> StreamingGcmEncryptReader<R> {
    pub fn new(inner: R, key: &[u8; KEY_BYTES], iv: &[u8; IV_BYTES]) -> Self {
        let (ctr, ghash, ej0) = init_gcm_state(key, iv);
        Self {
            inner,
            ctr,
            ghash: Some(IncrementalGhash::new(ghash)),
            ej0,
            tag: [0u8; TAG_BYTES],
            tag_offset: 0,
            inner_eof: false,
        }
    }
}

impl<R: Read> Read for StreamingGcmEncryptReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        if !self.inner_eof {
            let n = self.inner.read(buf)?;
            if n > 0 {
                let slice = &mut buf[..n];
                self.ctr
                    .try_apply_keystream(slice)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "AES-GCM counter overflow"))?;
                if let Some(ref mut g) = self.ghash {
                    g.update(slice);
                }
                return Ok(n);
            }
            self.inner_eof = true;
            if let Some(g) = self.ghash.take() {
                self.tag = g.finalize(&self.ej0);
            }
        }

        let remaining = TAG_BYTES - self.tag_offset;
        if remaining == 0 {
            return Ok(0);
        }
        let take = remaining.min(buf.len());
        buf[..take].copy_from_slice(&self.tag[self.tag_offset..self.tag_offset + take]);
        self.tag_offset += take;
        Ok(take)
    }
}

/// Streaming AES-256-GCM decryptor writing plaintext chunks to `W` while holding
/// back the trailing 16 bytes for constant-time authentication tag verification.
pub struct StreamingGcmDecryptWriter<W: Write> {
    inner: W,
    ctr: Aes256Ctr,
    ghash: IncrementalGhash,
    ej0: [u8; TAG_BYTES],
    tail: [u8; TAG_BYTES],
    tail_len: usize,
    scratch: Vec<u8>,
}

impl<W: Write> StreamingGcmDecryptWriter<W> {
    pub fn new(inner: W, key: &[u8; KEY_BYTES], iv: &[u8; IV_BYTES]) -> Self {
        let (ctr, ghash, ej0) = init_gcm_state(key, iv);
        Self {
            inner,
            ctr,
            ghash: IncrementalGhash::new(ghash),
            ej0,
            tail: [0u8; TAG_BYTES],
            tail_len: 0,
            scratch: Vec::with_capacity(STREAM_CHUNK_BYTES),
        }
    }

    fn decrypt_and_write(&mut self, ciphertext_body: &[u8]) -> io::Result<()> {
        if ciphertext_body.is_empty() {
            return Ok(());
        }
        self.scratch.clear();
        self.scratch.extend_from_slice(ciphertext_body);
        self.ctr
            .try_apply_keystream(&mut self.scratch)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "AES-GCM counter overflow"))?;
        self.ghash.update(ciphertext_body);
        self.inner.write_all(&self.scratch)
    }

    pub fn write_chunk(&mut self, chunk: &[u8]) -> io::Result<()> {
        if chunk.is_empty() {
            return Ok(());
        }
        let combined_len = self.tail_len + chunk.len();
        if combined_len <= TAG_BYTES {
            self.tail[self.tail_len..combined_len].copy_from_slice(chunk);
            self.tail_len = combined_len;
            return Ok(());
        }

        let emit_len = combined_len - TAG_BYTES;
        if emit_len <= self.tail_len {
            let mut body = [0u8; TAG_BYTES];
            body[..emit_len].copy_from_slice(&self.tail[..emit_len]);
            let keep = self.tail_len - emit_len;
            self.tail.copy_within(emit_len..self.tail_len, 0);
            self.tail[keep..keep + chunk.len()].copy_from_slice(chunk);
            self.tail_len = TAG_BYTES;
            self.decrypt_and_write(&body[..emit_len])?;
        } else {
            if self.tail_len > 0 {
                let mut head = [0u8; TAG_BYTES];
                let head_len = self.tail_len;
                head[..head_len].copy_from_slice(&self.tail[..head_len]);
                self.decrypt_and_write(&head[..head_len])?;
            }
            let take_from_chunk = emit_len - self.tail_len;
            self.decrypt_and_write(&chunk[..take_from_chunk])?;
            self.tail.copy_from_slice(&chunk[take_from_chunk..]);
            self.tail_len = TAG_BYTES;
        }
        Ok(())
    }

    pub fn finalize(mut self) -> Result<W, String> {
        if self.tail_len < TAG_BYTES {
            return Err(format!(
                "AES-GCM ciphertext too short ({} bytes; minimum {} bytes)",
                self.tail_len, TAG_BYTES
            ));
        }
        let expected_tag = self.ghash.finalize(&self.ej0);
        if expected_tag.ct_eq(&self.tail).unwrap_u8() != 1 {
            return Err(
                "download_file: AES-GCM decryption failed (wrong key/IV or corrupt payload)"
                    .to_string(),
            );
        }
        self.inner
            .flush()
            .map_err(|e| format!("download_file: failed to flush decrypted file: {e}"))?;
        Ok(self.inner)
    }
}

fn sibling_temp_path(dest_path: &Path) -> PathBuf {
    let mut name = dest_path
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_else(|| "media".into());
    let nonce: u64 = rand_u64();
    name.push(format!(".tmp.{nonce:016x}"));
    dest_path.with_file_name(name)
}

fn rand_u64() -> u64 {
    use aes_gcm::aead::{Generate, Nonce};
    let nonce: [u8; 12] = Nonce::<aes_gcm::Aes256Gcm>::generate().into();
    u64::from_le_bytes(nonce[..8].try_into().unwrap())
}

/// Stream bytes from `reader` into a sibling temp file (optionally decrypting
/// via 64 KiB streaming AES-256-GCM), verify the GCM auth tag, and atomically
/// rename to `dest_path`. Removes the temp file on ANY error or tag mismatch.
pub fn stream_to_file_atomic<R: Read, F: FnMut(u64)>(
    reader: &mut R,
    dest_path: &Path,
    decrypt: Option<(&[u8; KEY_BYTES], &[u8; IV_BYTES])>,
    mut on_received: F,
) -> Result<u64, String> {
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("download_file: failed to create destination dir: {e}"))?;
    }

    let tmp_path = sibling_temp_path(dest_path);
    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    open_opts.mode(0o600);
    let file = open_opts
        .open(&tmp_path)
        .map_err(|e| format!("download_file: failed to create temp file: {e}"))?;

    let result = (|| -> Result<u64, String> {
        let mut buf = [0u8; STREAM_CHUNK_BYTES];
        let mut received: u64 = 0;

        let file = match decrypt {
            Some((key, iv)) => {
                let mut writer = StreamingGcmDecryptWriter::new(BufWriter::new(file), key, iv);
                loop {
                    let n = reader
                        .read(&mut buf)
                        .map_err(|e| format!("download_file: reading response body failed: {e}"))?;
                    if n == 0 {
                        break;
                    }
                    writer
                        .write_chunk(&buf[..n])
                        .map_err(|e| format!("download_file: writing decrypted chunk failed: {e}"))?;
                    received += n as u64;
                    on_received(received);
                }
                let mut bw = writer.finalize()?;
                bw.flush()
                    .map_err(|e| format!("download_file: flush failed: {e}"))?;
                bw.into_inner()
                    .map_err(|e| format!("download_file: flush failed: {}", e.error()))?
            }
            None => {
                let mut bw = BufWriter::new(file);
                loop {
                    let n = reader
                        .read(&mut buf)
                        .map_err(|e| format!("download_file: reading response body failed: {e}"))?;
                    if n == 0 {
                        break;
                    }
                    bw.write_all(&buf[..n])
                        .map_err(|e| format!("download_file: writing file chunk failed: {e}"))?;
                    received += n as u64;
                    on_received(received);
                }
                bw.flush()
                    .map_err(|e| format!("download_file: flush failed: {e}"))?;
                bw.into_inner()
                    .map_err(|e| format!("download_file: flush failed: {}", e.error()))?
            }
        };

        file.sync_all()
            .map_err(|e| format!("download_file: sync failed: {e}"))?;
        drop(file);

        fs::rename(&tmp_path, dest_path)
            .map_err(|e| format!("download_file: atomic commit rename failed: {e}"))?;
        Ok(received)
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result
}

// @scope.end native.media.streaming_gcm

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::Aead;
    use aes_gcm::{Aes256Gcm, Key, KeyInit as AeadKeyInit};
    use std::io::Cursor;

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| seed.wrapping_add((i.wrapping_mul(31) ^ (i >> 4)) as u8))
            .collect()
    }

    #[test]
    fn streaming_encrypt_matches_aes_gcm_byte_for_byte_across_all_sizes() {
        let key = [0x42u8; 32];
        let iv = [0x19u8; 12];
        let reference = Aes256Gcm::new(&Key::<Aes256Gcm>::from(key));

        for &size in &[0usize, 1, 7, 15, 16, 17, 31, 32, 33, 65535, 65536, 65537, 262_151] {
            let plain = pattern(size, 0x33);
            let expected_ct = reference.encrypt((&iv).into(), plain.as_slice()).unwrap();

            // Read using weird unaligned buffer sizes (13, 1009, 65536)
            let mut enc_reader = StreamingGcmEncryptReader::new(Cursor::new(&plain), &key, &iv);
            let mut streamed_ct = Vec::new();
            let mut step = 0usize;
            let sizes = [13usize, 1009, 7, 65536, 19];
            loop {
                let mut chunk = vec![0u8; sizes[step % sizes.len()]];
                step += 1;
                let n = enc_reader.read(&mut chunk).unwrap();
                if n == 0 {
                    break;
                }
                streamed_ct.extend_from_slice(&chunk[..n]);
            }

            assert_eq!(streamed_ct, expected_ct, "mismatch at size {size}");
        }
    }

    #[test]
    fn streaming_decrypt_to_file_commits_verified_plaintext_and_cleans_temp() {
        let key = [0x77u8; 32];
        let iv = [0x55u8; 12];
        let plain = pattern(200_013, 0x91);
        let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(key));
        let ct = cipher.encrypt((&iv).into(), plain.as_slice()).unwrap();

        let dir = std::env::temp_dir().join(format!("fluux-stream-gcm-ok-{}", rand_u64()));
        let dest = dir.join("video.dec");
        let mut cursor = Cursor::new(ct);
        let mut last_bytes = 0;

        let total = stream_to_file_atomic(&mut cursor, &dest, Some((&key, &iv)), |b| {
            last_bytes = b;
        })
        .expect("verified stream must commit");

        assert_eq!(total, (plain.len() + TAG_BYTES) as u64);
        assert_eq!(last_bytes, total);
        assert_eq!(fs::read(&dest).unwrap(), plain);

        // No leftover temp files in destination directory
        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["video.dec".to_string()]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn streaming_decrypt_to_file_rejects_tamper_and_deletes_temp_file() {
        let key = [0x11u8; 32];
        let iv = [0x22u8; 12];
        let plain = pattern(150_000, 0xaa);
        let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(key));
        let mut ct = cipher.encrypt((&iv).into(), plain.as_slice()).unwrap();
        ct[75_000] ^= 0x01;

        let dir = std::env::temp_dir().join(format!("fluux-stream-gcm-bad-{}", rand_u64()));
        let dest = dir.join("tampered.dec");
        let mut cursor = Cursor::new(ct);

        let err = stream_to_file_atomic(&mut cursor, &dest, Some((&key, &iv)), |_| {})
            .expect_err("tampered ciphertext must fail tag verification");
        assert!(err.contains("AES-GCM decryption failed"));
        assert!(!dest.exists(), "destination file must NEVER exist after tag failure");

        let remaining: Vec<_> = fs::read_dir(&dir).unwrap().collect();
        assert!(remaining.is_empty(), "temp staging file must be deleted on failure");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn streaming_gcm_returns_io_error_instead_of_panicking_on_counter_overflow() {
        use cipher::StreamCipherSeek;

        let key = [0x33u8; 32];
        let iv = [0x44u8; 12];
        // Ctr32BE starts at counter=2; seeking near u32::MAX * 16 leaves fewer than 32 bytes.
        let near_end_byte_pos: u64 = (u32::MAX as u64 - 2) * 16;

        let mut enc_reader = StreamingGcmEncryptReader::new(Cursor::new(vec![0xaa; 64]), &key, &iv);
        enc_reader.ctr.try_seek(near_end_byte_pos).unwrap();
        let mut out = [0u8; 64];
        let err = enc_reader
            .read(&mut out)
            .expect_err("encryptor must return InvalidData on counter overflow");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("AES-GCM counter overflow"));

        let mut dec_writer = StreamingGcmDecryptWriter::new(Vec::new(), &key, &iv);
        dec_writer.ctr.try_seek(near_end_byte_pos).unwrap();
        // 64 ciphertext body bytes + 16 trailing tag bytes
        let err = dec_writer
            .write_chunk(&vec![0xbb; 80])
            .expect_err("decryptor must return InvalidData on counter overflow");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("AES-GCM counter overflow"));
    }

    #[cfg(unix)]
    #[test]
    fn stream_to_file_atomic_creates_file_with_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("fluux-stream-gcm-mode-{}", rand_u64()));
        let dest = dir.join("private.bin");
        let mut cursor = Cursor::new(b"secret payload".to_vec());

        stream_to_file_atomic(&mut cursor, &dest, None, |_| {})
            .expect("plaintext atomic stream must commit");

        let mode = fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "staging/committed file must have 0o600 mode");
        let _ = fs::remove_dir_all(&dir);
    }
}
