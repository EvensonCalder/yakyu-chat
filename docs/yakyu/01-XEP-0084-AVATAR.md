# SPEC-01: XEP-0084 User Avatar Spec Compliance & Lookup Tuning

## Problem
Upstream Fluux published PEP avatar items with a random UUID as the item `id`, an approximate `Math.round(base64.length * 0.75)` byte count, and default `presence` access model. Strict XEP-0084 clients (e.g. Gajim, Dino, Conversations) verify `SHA-1(decoded_image_bytes) == item_id` and reject mismatched IDs or byte counts; cross-server/MUC peers fail to read `presence`-gated avatar nodes. Additionally, long unanswered lookup timeouts/backoffs delayed avatar recovery after transient network errors.

## Specification
1. **Item ID (XEP-0084 §4.1)**:
   - Compute 40-character lowercase hex SHA-1 digest of the decoded raw image bytes (`crypto.subtle.digest('SHA-1')` with pure-JS RFC 3174 fallback).
   - Use this exact SHA-1 hex string as both the `urn:xmpp:avatar:data` item `id` and the `urn:xmpp:avatar:metadata` `<info id="..."/>` attribute.
2. **Exact Byte Size**:
   - Set `<info bytes="..."/>` to `decodedBytes.length`, never an approximation derived from base64 string length.
3. **Access Model**:
   - Publish `urn:xmpp:avatar:data` and `urn:xmpp:avatar:metadata` with `publish-options` requesting `persist_items=true` and `access_model=open`.
   - If a server rejects `publish-options` with `<conflict/>` (`precondition-not-met`) on a pre-existing node whose access model differs, retry the publish without `publish-options` instead of failing the upload.
4. **Lookup Backoff**:
   - Tune avatar lookup timeout from `10s -> 4s`, short retry `5m -> 30s`, first backoff `60m -> 5m`, max backoff `24h -> 30m`.

## Verification
- Unit tests: `Profile.avatar.test.ts` (independent `node:crypto` SHA-1 & exact byte assertions + publish-options), `PepNode.test.ts` (conflict fallback), `Profile.vcardCache.test.ts`, `unansweredLookups.test.ts`.
