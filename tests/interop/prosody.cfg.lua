-- Ephemeral Prosody 13.0 configuration for Yakyu Chat live XMPP + PQC OpenPGP interop tests.
-- Mounted read-only at /etc/prosody/prosody.cfg.lua by tests/interop/run-prosody-interop.sh.

admins = { "alice@localhost" }

-- Log directly to stdout/stderr so `docker logs` captures full protocol diagnostics on failure.
log = {
    { levels = { min = "info" }; to = "console"; };
}

interfaces = { "*" }
c2s_ports = { 5222 }
c2s_direct_tls_ports = { 5223 }
http_ports = { 5280 }
https_ports = { 5281 }

modules_enabled = {
    -- Core RFC 6120 / 6121
    "roster";
    "saslauth";
    "tls";
    "dialback";
    "disco";
    "carbons";
    "pep";
    "private";
    "blocklist";
    "bookmarks";
    "vcard4";
    "vcard_legacy";
    "version";
    "uptime";
    "time";
    "ping";
    "register";
    "admin_adhoc";
    "admin_shell";
    -- Modern XMPP (XEP-0198, XEP-0313, XEP-0352, RFC 7395)
    "smacks";
    "mam";
    "csi_simple";
    "websocket";
    "limits";
}

-- Accounts are registered via `prosodyctl register` (and in-band registration allowed for tests).
allow_registration = true
authentication = "internal_hashed"

-- Ephemeral self-signed CA + leaf cert generated dynamically by run-prosody-interop.sh.
ssl = {
    certificate = "/etc/prosody/certs/localhost.crt";
    key = "/etc/prosody/certs/localhost.key";
}

c2s_require_encryption = false
s2s_require_encryption = false
consider_websocket_secure = true
cross_domain_websocket = true

-- Generous rate limits so bursty RFC 9980 PQC public key PEP publishes & backups never throttle.
limits = {
    c2s = {
        rate = "1mb/s";
        burst = "4mb";
    };
}

-- XEP-0313 Message Archive Management (MAM) using Prosody 13 built-in internal archive store.
storage = "internal"
archive_expires_after = "1w"
default_archive_policy = true

-- XEP-0163 PEP limits
pep_max_items = 256

VirtualHost "localhost"

Component "conference.localhost" "muc"
    name = "Yakyu Interop MUC"
    modules_enabled = { "muc_mam" }
    restrict_room_creation = false
    muc_room_default_public = true
    muc_room_default_persistent = true
    muc_room_default_members_only = false
    muc_room_default_public_jids = true

Component "upload.localhost" "http_file_share"
    name = "Yakyu Interop HTTP Upload"
    http_file_share_size_limit = 10485760
    http_file_share_daily_quota = 104857600
    http_file_share_expires_after = 86400
    -- Default port 15281 is dynamically rewritten to ${PROSODY_HTTPS_PORT} by run-prosody-interop.sh.
    http_external_url = "https://127.0.0.1:15281/"
    http_host = "127.0.0.1"
