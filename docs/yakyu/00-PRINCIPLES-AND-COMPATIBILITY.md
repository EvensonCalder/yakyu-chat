# Yakyu Fork — Engineering Principles & Backward-Compatibility Rules

## 1. Core Objectives
1. **Strict XEP Compliance**: Never violate any XMPP Extension Protocol. Any standard XMPP provider (Prosody, ejabberd, XMPP.is, conversations.im, etc.) MUST work out of the box with this fork.
2. **Pragmatic Freedom Inside the Standards**: Outside strict wire-spec invariants, choose the cleanest, most reasonable UX and engineering architecture. Adopt upstream Fluux improvements selectively via rebase/cherry-pick without being constrained by upstream quirks.
3. **Decoupled, Explicit, Test-First (Strict TDD)**: Every protocol implementation and bug fix MUST have a written SPEC and failing tests verified *before* implementation (Red -> Green). Modules stay small, decoupled, and independently testable.
4. **Encryption Focus (OpenPGP First, No OMEMO Work for Now)**: XEP-0373 / XEP-0374 (OpenPGP for XMPP) + XEP-0447/0448/0454 encrypted media is the primary E2EE stack. OMEMO compatibility is explicitly deferred until OMEMO cross-device key/history migration is mature.

## 2. Hard Backward-Compatibility Rules (Enforced by Tests, Not Goodwill)
Historical messages and attachments MUST NEVER become unreadable across upgrades:

1. **Golden Wire-Fixture Freeze**:
   - Every wire format version ever emitted by this fork (XEP-0084 avatar, XEP-0373/0374 `<signcrypt>`, XEP-0066 OOB, XEP-0454 `aesgcm://`, XEP-0447 `<file-sharing>`, XEP-0448 `<encrypted>`, XEP-0428 `<fallback>`) is locked in immutable test fixtures.
   - Parsers MUST continue accepting every previously emitted version; legacy parsers are NEVER deleted.
2. **Additive-Only Storage Evolution**:
   - Cached messages, IndexedDB records, OPFS files, and native disk caches MUST NOT mutate or destructively rewrite historical payloads in place.
   - Format evolutions add new fields/directories/versions while reading legacy records losslessly; backfills run as separate, idempotent passes.
3. **Protocol Namespace & Version Preservation**:
   - Preserve wire namespace identity (`urn:xmpp:sfs:0`, `urn:xmpp:esfs:0`, `urn:xmpp:openpgp:0`, etc.) on outbound stanzas and never silently strip unknown extension semantics.
4. **Graceful External Interop (XEP-0428 Fallback Indication)**:
   - While full feature parity is prioritized for our own clients, all encrypted messages and file shares MUST emit standard XEP-0428 `<fallback xmlns="urn:xmpp:fallback:0" for="..."/>` indications so non-fork XMPP clients render clean notices instead of raw URLs or base64 garbage.

## 3. Branching & Release Model
- `main`: Clean mirror of `upstream/main` (zero custom commits).
- `yakyu`: Rebaseable customization branch containing all SPECs, protocol/UI fixes, native Cinny theme, and `yakyu-*` GitHub Actions workflows.
