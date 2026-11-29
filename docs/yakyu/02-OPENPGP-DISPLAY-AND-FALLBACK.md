# SPEC-02: OpenPGP Unverified Display & XEP-0428 Fallback Indication

## Problem
1. When an inbound XEP-0373/0374 OpenPGP message decrypts successfully (`failureReason === null`) but the sender's signing key is not yet cached (`signatureStatus === 'missing-key'`), `stanzaDecrypt.ts` unwraps the decrypted plaintext/attachment AND stashes `encryptedPayload` with `contentAvailability = { state: 'verification' }` for deferred re-verification. Upstream `MessageBubble.tsx` and `messagePreviewText.ts` checked `Boolean(message.encryptedPayload)` unconditionally, hiding the already-decrypted plaintext behind `"This message could not be read"`.
2. Outbound encrypted stanzas emitted XEP-0380 `<encryption xmlns="urn:xmpp:eme:0"/>` without XEP-0428 `<fallback xmlns="urn:xmpp:fallback:0" for="..."/>`.

## Specification
1. **Unverified-but-Decrypted Visibility (`isUndecryptedMessage`)**:
   - A message is treated as *unreadable ciphertext* ONLY when `encryptedPayload` is present AND it is NOT in `{ contentAvailability.state === 'verification', !securityContext.failureReason, securityContext.trust !== 'rejected' }`.
   - When decryption succeeded and only signature verification is pending:
     - Render the decrypted `body` and `attachment` normally in `MessageBubble`, conversation previews, quotes, and saved views.
     - Display the yellow `ShieldAlert` (`trust: 'untrusted'`) badge with explanatory tooltip (`Sender key not cached — signature not checked`).
     - Keep `encryptedPayload` stashed so `deferredDecrypt` / `drainPendingVerifications` still upgrades the badge to `tofu`/`verified` once the sender's PEP key arrives (or rejects and expunges the body if the signature turns out to be forged).
   - Genuine decrypt failures (`state: 'waiting'`, `state: 'failed'`, or `trust: 'rejected'`) MUST continue showing `EncryptedPlaceholder` and MUST NEVER leak sender fallback text.
2. **Gajim / Sequoia-PGP Subkey & Empty Keyset Interop**:
   - Verify `[C]` primary + `[S]` signing subkey + `[E]` encryption subkey certificates return the uppercase PRIMARY certificate fingerprint on signature verification.
   - Verify an empty cached sender keyset (`senderPublics = []`) on a signed message reports `signatureStatus: 'missing-key'` (never `'none'`).
3. **XEP-0428 Fallback Indication on E2EE Stanzas**:
   - Whenever an outbound encrypted stanza carries a fallback outer `<body>`, emit `<fallback xmlns="urn:xmpp:fallback:0" for="<eme-namespace>"/>` (whole-body fallback per XEP-0428 §3.1) alongside `<encryption xmlns="urn:xmpp:eme:0" namespace="..."/>`.

## Verification
- Unit tests: `MessageBubble.test.tsx`, `messagePreviewText.test.ts`, `encryptionPluginCompatibility.test.ts`, `WebOpenPGPPlugin.test.ts`, `Chat.e2ee.test.ts`.
