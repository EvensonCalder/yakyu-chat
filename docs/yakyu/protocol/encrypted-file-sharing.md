# Encrypted file sharing and streaming

## Problem
1. Legacy XEP-0066 OOB + XEP-0454 (`aesgcm://.../uuid.bin#...`) loses structured filename/MIME metadata in clients that do not correlate sibling `<file xmlns="urn:xmpp:file:metadata:0"/>` elements.
2. XEP-0448 (`urn:xmpp:esfs:0`) uses single-pass AES-256-GCM without chunking; naive whole-buffer encryption/decryption consumes 2x-5x file size in RAM and OOMs on 200 MiB+ videos on Web/PWA/Android and desktop WebViews.
3. Attaching plaintext `<thumbnail/>` inside an unencrypted `<file/>` leaks media previews.

## Specification

### 1. Wire Protocol (XEP-0447 + XEP-0448 + XEP-0428)
- **Outbound**:
  - Emit `<file-sharing xmlns="urn:xmpp:sfs:0" disposition="inline|attachment">` containing `<file xmlns="urn:xmpp:file:metadata:0">` and `<sources>`:
    - Plaintext: `<url-data xmlns="http://jabber.org/protocol/url-data" target="https://..."/>`.
    - Encrypted (XEP-0448): `<encrypted xmlns="urn:xmpp:esfs:0" cipher="urn:xmpp:ciphers:aes-256-gcm-nopadding:0"><key>base64(32B)</key><iv>base64(12B)</iv><sources xmlns="urn:xmpp:sfs:0"><url-data xmlns="http://jabber.org/protocol/url-data" target="https://..."/></sources></encrypted>`.
  - Emit legacy `<x xmlns="jabber:x:oob">` + `<file xmlns="urn:xmpp:file:metadata:0">` alongside `<file-sharing>` for full backward compatibility.
  - Emit `<fallback xmlns="urn:xmpp:fallback:0" for="urn:xmpp:sfs:0"><body start="..." end="..."/></fallback>` alongside OOB fallback.
  - **E2EE Confidentiality**: `file-sharing|urn:xmpp:sfs:0` MUST be moved inside the E2EE `<signcrypt><payload>` when E2EE is active, and its outer `<fallback for="urn:xmpp:sfs:0">` MUST be stripped from the outer stanza so attachment metadata never leaks to the XMPP server.
  - **Thumbnail Leak Prevention**: Encrypted attachments encrypt thumbnails with an independent fresh AES-256-GCM key+IV and NEVER emit plaintext `<thumbnail>` inside `<file/>`.
- **Inbound**:
  - Allow `file-sharing` (`urn:xmpp:sfs:0`) in `stanzaDecrypt.ts` `ALLOWED_PAYLOAD_CHILDREN` and accept bodiless `<file-sharing>` in Live Chat, Whispers, MUC, and MAM.
  - Prefer `<file-sharing>` over OOB when both are present, merging sibling encrypted thumbnail metadata when absent from `<file-sharing>`.
  - Reject non-HTTPS targets on encrypted sources, unsupported ciphers, invalid base64, wrong key/IV lengths, and non-HTTP(S) schemes (`javascript:`, `data:`).
  - Add `NS_SFS` and `NS_ESFS` to XEP-0115 `CLIENT_FEATURES` and `NS_SFS` to `fallbackRegistry.ts`.

### 2. Streaming AES-256-GCM by platform
100% byte-for-byte compatible with NIST SP 800-38D AES-256-GCM (12B IV, 32B key, empty AAD, 16B trailing tag):
- **SDK (`StreamingAesGcm.ts`)**:
  - Hardware-accelerated WebCrypto `AES-CTR` on 16-byte-aligned streaming chunks + incremental 4-bit Shoup-table GHASH over GF(2^128).
  - Decryptor holds a 16-byte sliding tail buffer and performs constant-time tag comparison on `finalize()`.
- **Web / PWA / Android WebView (`mediaCryptoWorker.ts` + `opfsMediaStream.ts`)**:
  - Uploads of at least 8 MiB and downloads of that size or unknown length can stream to OPFS. The worker uses `createSyncAccessHandle()` when available. The page can stream through `createWritable()` if the worker cannot accept the stream.
  - **Upload**: Stream-encrypt source Blob into `fluux-media-tmp/up-{uuid}.tmp` -> upload disk-backed `File` via XHR with exact `Content-Length` -> delete `.tmp` in `finally`.
  - **Download** streams the response into `fluux-media-tmp/dl-{uuid}.tmp`. After GCM authentication succeeds, it commits the file to `fluux-media-dec/enc-v2-{sha256}.dec` and serves a disk-backed `blob:` URL. If streaming cannot start, the same response can be buffered and authenticated in memory. A failed authentication discards the temporary file.
  - Sweep orphaned `.tmp` files on startup and include OPFS in `clearMediaCache` / `getMediaCacheSize`.
- **Tauri Native (`streaming_gcm.rs` + `upload.rs` + `download.rs`)**:
  - Pure-Rust 64 KiB streaming AES-256-GCM (`aes` + `ctr` + `ghash` + `subtle`) with `StreamingGcmEncryptReader` and `StreamingGcmDecryptWriter`.
  - `upload_file_from_path`: streams from disk through `StreamingGcmEncryptReader` into `reqwest::blocking::Body::sized(..., len + 16)` at O(64 KiB) RAM.
  - `download_file_to_path`: streams HTTP GET directly into `<dest>.tmp.<rand>` -> verifies 16B tag in constant time -> atomically `rename()`s to `<dest>` (deletes `.tmp` on failure) -> **0 file bytes cross IPC into WebView**.

## Verification
- SDK: `StatelessFileSharing.test.ts` (including frozen v1 golden fixtures), `StreamingAesGcm.test.ts` (23 cross-vector tests vs native WebCrypto), `Chat.e2ee.test.ts`, `fallbackRegistry.test.ts`.
- App: `opfsMediaStream.test.ts`, `mediaCache.test.ts`, `useFileUpload.test.ts`, `tauriDownload.test.ts`.
- Rust: `streaming_gcm::tests` (cross-verified byte-for-byte against `aes_gcm::Aes256Gcm` + atomic commit & tamper deletion tests).
