// @scope.file yakyu_cli.commands
// @hash sha256:713c98c0519cd07e
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default yakyu_cli.cli sha256:9861d38b7dcec17b
// @ref default yakyu_cli.config sha256:afb86021d15dd616
// @ref default yakyu_cli.media sha256:94b1fec2e15e3eb9
// @ref default yakyu_cli.secret_input sha256:e067e6f242713d3f
// @ref default yakyu_core.runtime sha256:e7166ace747cd86c
// @ref default yakyu_core.protocol sha256:e19e8a0a3f19168e
// @ref default yakyu_core.export sha256:9c9643b8acbe27c0
// @ref default yakyu_core.e2ee sha256:33d599a9f519f583
// @ref default yakyu_openpgp.storage sha256:bf583c644f8679cc
// @ref default yakyu_store.sqlite sha256:c3b7281a091b80b5
// @ref default yakyu_store.traits sha256:fb7da10b35e61d2c
// @ref default yakyu_core.session sha256:2951fa4485c81c59
// @ref default yakyu_openpgp.trust sha256:1393532151b88382
// @ref default yakyu_core.lib sha256:c36a23c847977692
// Headless CLI command executor implementing all `yakyu` subcommands (`login`, `logout`, `accounts`, `status`, `send`, `listen`, `mam`, `muc`, `keys`, `backup`, `trust`, `upload`, `download`, `sync`, and `export`) with offline-first local SQLite/OpenPGP operations and clean online XMPP session lifecycle.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, IsTerminal, Read as _, Write};
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{DateTime, SecondsFormat, TimeZone, Utc};
use futures::StreamExt;
use serde_json::{json, Value};
use yakyu_core::{
    export_messages_to_file, export_messages_to_string, BackupDestination, BackupSource,
    CoreCommand, CoreEvent, ExportFilter, ExportFormat, OpenPgpAccountStatus, OpenPgpProvider,
    PeerKeySummary, TrustAction, UploadFileResult, YakyuRuntime,
};
use yakyu_openpgp::{
    atomic_write_0600, KeyProfile, KeyStorage, TrustStateStatus, OUTER_SIGNATURE_NOTE,
};
use yakyu_store::{
    AccountStore, AttachmentRecord, MessagePageQuery, MessageRecord, MessageTrust,
    MucBookmarkRecord, SqliteAccountStore,
};
use yakyu_xmpp::client::XmppEvent;
use yakyu_xmpp::stanza::message::ReplyTo;

use crate::cli::{
    parse_flexible_datetime, parse_key_profile, BackupArgs, BackupCommand, BookmarkCommand, Cli,
    Command, DownloadArgs, ExportArgs, KeysArgs, KeysCommand, ListenArgs, LoginArgs, LogoutArgs,
    MamArgs, MucArgs, MucCommand, SendArgs, TrustArgs, TrustCommand, UploadArgs,
};
use crate::config::{
    build_account_config, canonical_bare_jid, delete_account_password, resolve_account,
    resolve_data_dir, resolve_password, save_account_password, AccountRegistry,
    ConnectionOverrides, SavedAccount,
};
use crate::media::{
    download_attachment_to_output, media_cache_dir, open_in_system_viewer, sanitize_terminal_text,
    DEFAULT_MEDIA_MAX_BYTES,
};
use crate::secret_input::{
    read_secret_from_stdin, resolve_backup_passphrase, resolve_cli_password,
    resolve_import_passphrase,
};

/// Execute a non-TUI CLI command and render either structured JSON (`--json`) or human-readable output.
pub async fn run_command(cli: &Cli, cmd: &Command) -> Result<()> {
    let data_dir = resolve_data_dir(cli.data_dir.as_deref());
    let mut overrides = cli.connection_overrides();
    if cli.password_stdin {
        overrides.password = resolve_cli_password(cli.password.as_deref(), true)?;
    }

    match cmd {
        Command::Tui => unreachable!("TUI is dispatched by main before run_command"),
        Command::Login(args) => cmd_login(cli, &data_dir, &overrides, args).await,
        Command::Logout(args) => cmd_logout(cli, &data_dir, args).await,
        Command::Accounts => cmd_accounts(cli, &data_dir).await,
        Command::Status => cmd_status(cli, &data_dir, &overrides).await,
        Command::Send(args) => cmd_send(cli, &data_dir, &overrides, args).await,
        Command::Listen(args) => cmd_listen(cli, &data_dir, &overrides, args).await,
        Command::Mam(args) => cmd_mam(cli, &data_dir, &overrides, args).await,
        Command::Muc(args) => cmd_muc(cli, &data_dir, &overrides, args).await,
        Command::Keys(args) => cmd_keys(cli, &data_dir, &overrides, args).await,
        Command::Backup(args) => cmd_backup(cli, &data_dir, &overrides, args).await,
        Command::Trust(args) => cmd_trust(cli, &data_dir, &overrides, args).await,
        Command::Upload(args) => cmd_upload(cli, &data_dir, &overrides, args).await,
        Command::Download(args) => cmd_download(cli, &data_dir, args).await,
        Command::Sync => cmd_sync(cli, &data_dir, &overrides).await,
        Command::Export(args) => cmd_export(cli, &data_dir, &overrides, args).await,
    }
}

/// Emit a structured JSON value on stdout (pretty-printed for readability).
fn print_json(val: &Value) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, val)?;
    writeln!(out)?;
    out.flush()?;
    Ok(())
}

/// Emit a single-line NDJSON object on stdout (used for streaming `listen --json`).
fn print_ndjson(val: &Value) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, val)?;
    writeln!(out)?;
    out.flush()?;
    Ok(())
}

/// Open an offline `YakyuRuntime` for `saved` (SQLite + OpenPGP keys loaded, zero network I/O).
async fn open_offline_runtime(
    saved: &SavedAccount,
    overrides: &ConnectionOverrides,
    data_dir: &Path,
) -> Result<(YakyuRuntime, String)> {
    let cfg = build_account_config(saved, overrides, data_dir, None);
    let mut runtime = YakyuRuntime::new();
    let bare = runtime
        .add_native_account(cfg, data_dir)
        .await
        .map_err(|e| anyhow!("{e}"))?;
    Ok((runtime, bare))
}

/// Open an online `YakyuRuntime`, connecting to the XMPP server and returning `(runtime, bare_jid)`.
async fn open_online_runtime(
    saved: &SavedAccount,
    overrides: &ConnectionOverrides,
    data_dir: &Path,
) -> Result<(YakyuRuntime, String)> {
    let password = resolve_password(data_dir, &saved.jid, overrides.password.as_deref(), true)?;
    let cfg = build_account_config(saved, overrides, data_dir, password);
    let mut runtime = YakyuRuntime::new();
    let bare = runtime
        .add_native_account(cfg, data_dir)
        .await
        .map_err(|e| anyhow!("{e}"))?;
    runtime
        .connect_native_account(&bare)
        .await
        .map_err(|e| anyhow!("{e}"))?;
    Ok((runtime, bare))
}

/// Gracefully disconnect an online runtime account (best-effort; persists SM resume state).
async fn disconnect_cleanly(runtime: &mut YakyuRuntime, bare: &str) {
    let _ = runtime
        .dispatch(CoreCommand::Disconnect {
            account_jid: bare.to_owned(),
            invalidate_fast_token: false,
        })
        .await;
}

/// Pump incoming XMPP frames briefly after sending a stanza to allow XEP-0198 SM acks to arrive.
/// Uses cancel-safe `poll_account_event` inside the timeout and uncancellable `process_account_event`
/// outside so no received frame is ever dropped on timeout.
async fn flush_briefly(runtime: &mut YakyuRuntime, bare: &str, max_wait: Duration) {
    let deadline = tokio::time::Instant::now() + max_wait;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let rem = deadline - now;
        match tokio::time::timeout(rem, runtime.poll_account_event(bare)).await {
            Ok(Ok(Some(ev))) => {
                let is_acked = matches!(ev, XmppEvent::SmAcked { .. });
                let is_disconnected = matches!(ev, XmppEvent::Disconnected { .. });
                let _ = runtime.process_account_event(bare, ev).await;
                if is_acked || is_disconnected {
                    break;
                }
            }
            _ => break,
        }
    }
}

/// Pump incoming XMPP frames until `CoreEvent::MucJoined` arrives for `room_jid`,
/// returning an error on timeout, MUC presence rejection, or disconnect.
async fn wait_for_muc_join(
    runtime: &mut YakyuRuntime,
    events: &mut yakyu_core::EventSubscription,
    bare: &str,
    room_jid: &str,
    max_wait: Duration,
) -> Result<()> {
    let target_room = canonical_bare_jid(room_jid);
    let deadline = tokio::time::Instant::now() + max_wait;
    let mut last_muc_error: Option<String> = None;
    loop {
        while let Ok(ev) = events.try_recv() {
            match ev {
                CoreEvent::MucJoined {
                    room_jid: joined, ..
                } if canonical_bare_jid(&joined) == target_room => {
                    return Ok(());
                }
                CoreEvent::Error { code, message, .. }
                    if code.starts_with("muc_presence_")
                        && message.to_ascii_lowercase().contains(&target_room) =>
                {
                    last_muc_error = Some(message);
                }
                CoreEvent::MucLeft { room_jid: left, .. }
                    if canonical_bare_jid(&left) == target_room =>
                {
                    if let Some(err_msg) = last_muc_error.take() {
                        bail!("{err_msg}");
                    }
                    bail!("MUC join rejected for {target_room}");
                }
                _ => {}
            }
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            if let Some(err_msg) = last_muc_error.take() {
                bail!("{err_msg}");
            }
            bail!("timed out waiting to join MUC room {target_room}");
        }
        let rem = deadline - now;
        match tokio::time::timeout(rem, runtime.poll_account_event(bare)).await {
            Ok(Ok(Some(ev))) => {
                let disconnect_reason = match &ev {
                    XmppEvent::Disconnected { reason } => Some(reason.clone()),
                    _ => None,
                };
                let _ = runtime.process_account_event(bare, ev).await;
                if let Some(reason) = disconnect_reason {
                    bail!("disconnected while joining MUC room {target_room}: {reason}");
                }
            }
            Ok(Ok(None)) => {
                bail!("connection closed while joining MUC room {target_room}");
            }
            Ok(Err(err)) => {
                bail!("XMPP error while joining MUC room {target_room}: {err}");
            }
            Err(_elapsed) => {
                if let Some(err_msg) = last_muc_error.take() {
                    bail!("{err_msg}");
                }
                bail!("timed out waiting to join MUC room {target_room}");
            }
        }
    }
}

fn default_nick_for_jid(jid: &str) -> String {
    jid.split('@').next().unwrap_or("yakyu").to_owned()
}

fn resolve_active_account(cli: &Cli, data_dir: &Path) -> Result<(AccountRegistry, SavedAccount)> {
    let registry = AccountRegistry::load(data_dir)?;
    let saved = resolve_account(cli.account.as_deref(), &registry)?;
    Ok((registry, saved))
}

// -----------------------------------------------------------------------------
// login / logout / accounts / status
// -----------------------------------------------------------------------------

async fn cmd_login(
    cli: &Cli,
    data_dir: &Path,
    overrides: &ConnectionOverrides,
    args: &LoginArgs,
) -> Result<()> {
    let bare = canonical_bare_jid(&args.jid);
    if bare.is_empty() || !bare.contains('@') {
        bail!("invalid account JID '{}' (expected local@domain)", args.jid);
    }

    let mut registry = AccountRegistry::load(data_dir)?;
    let mut saved = registry
        .find(&bare)
        .cloned()
        .unwrap_or_else(|| SavedAccount::new(&bare));

    if overrides.host.is_some() {
        saved.host_override = overrides.host.clone();
    }
    if overrides.port.is_some() {
        saved.port_override = overrides.port;
    }
    if overrides.ws_url.is_some() {
        saved.ws_url = overrides.ws_url.clone();
    }
    if overrides.tls_insecure {
        saved.tls_insecure = true;
    }
    if args.resource.is_some() {
        saved.resource = args.resource.clone();
    }

    let mut login_overrides = overrides.clone();
    login_overrides.resource = saved.resource.clone();

    let resolved_pw = resolve_password(
        data_dir,
        &bare,
        overrides.password.as_deref(),
        !args.no_verify,
    )?;

    let cfg = build_account_config(&saved, &login_overrides, data_dir, resolved_pw.clone());
    let mut runtime = YakyuRuntime::new();
    runtime
        .add_native_account(cfg, data_dir)
        .await
        .map_err(|e| anyhow!("{e}"))?;

    let mut bound_jid: Option<String> = None;
    let mut connected = false;
    if !args.no_verify {
        runtime
            .connect_native_account(&bare)
            .await
            .map_err(|e| anyhow!("XMPP login failed for {bare}: {e}"))?;
        connected = true;
        bound_jid = runtime.account(&bare)?.bound_jid().map(str::to_owned);
    }

    let mut generated_key: Option<Value> = None;
    let mut keygen_err: Option<anyhow::Error> = None;
    if let Some(ref profile_str) = args.generate_key {
        let step_res: Result<Value> = async {
            let profile = parse_key_profile(profile_str)?;
            if connected {
                let has_local_key = runtime
                    .account(&bare)
                    .ok()
                    .map(|s| s.openpgp().account_status().has_key)
                    .unwrap_or(false);
                if !has_local_key {
                    let probe = runtime
                        .dispatch(CoreCommand::ProbeRemoteIdentity {
                            account_jid: bare.clone(),
                        })
                        .await
                        .map_err(|e| {
                            anyhow!(
                                "PEP remote identity probe failed before --generate-key (refusing to risk key fork): {e}"
                            )
                        })?;
                    let has_backup = probe
                        .get("hasSecretKeyBackup")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let pub_count = probe
                        .get("publicKeys")
                        .and_then(|v| v.as_array())
                        .map(|a| a.len())
                        .unwrap_or(0);
                    if has_backup || pub_count > 0 {
                        bail!(
                            "existing OpenPGP identity found on server (backup={has_backup}, publishedKeys={pub_count}); restore with `yakyu backup restore --pep` instead of overwriting via --generate-key"
                        );
                    }
                }
            }
            runtime
                .dispatch(CoreCommand::GenerateOrUpgradeKey {
                    account_jid: bare.clone(),
                    profile,
                    publish: connected,
                    passphrase: None,
                })
                .await
                .map_err(|e| anyhow!("{e}"))
        }
        .await;
        match step_res {
            Ok(val) => generated_key = Some(val),
            Err(err) => keygen_err = Some(err),
        }
    }

    let openpgp_status = runtime.account(&bare)?.openpgp().account_status();
    if connected {
        disconnect_cleanly(&mut runtime, &bare).await;
    }
    if let Some(err) = keygen_err {
        return Err(err);
    }

    // Persist password (0o600) and update registry ONLY after all login steps succeed.
    if let Some(ref pw) = resolved_pw {
        save_account_password(data_dir, &bare, pw.as_str())?;
    }
    registry.upsert(saved.clone(), true);
    registry.save(data_dir)?;

    let payload = json!({
        "ok": true,
        "accountJid": bare,
        "verified": connected,
        "boundJid": bound_jid,
        "dataDir": data_dir.display().to_string(),
        "savedAccount": saved,
        "generatedKey": generated_key,
        "openpgp": openpgp_status,
    });

    if cli.json {
        print_json(&payload)?;
    } else {
        println!("Logged in: {}", sanitize_terminal_text(&bare, false));
        if let Some(ref bj) = bound_jid {
            println!("  Bound JID : {}", sanitize_terminal_text(bj, false));
        } else {
            println!("  Verified  : skipped (--no-verify)");
        }
        println!(
            "  Data Dir  : {}",
            sanitize_terminal_text(&data_dir.display().to_string(), false)
        );
        print_openpgp_summary(&openpgp_status);
    }
    Ok(())
}

async fn cmd_logout(cli: &Cli, data_dir: &Path, args: &LogoutArgs) -> Result<()> {
    let bare = canonical_bare_jid(&args.jid);
    let mut registry = AccountRegistry::load(data_dir)?;
    let existed = registry.remove(&bare);
    registry.save(data_dir)?;
    delete_account_password(data_dir, &bare)?;

    let mut purged = false;
    if args.purge_data {
        let store = SqliteAccountStore::open_in_dir(data_dir, &bare)
            .map_err(|e| anyhow!("open store for purge: {e}"))?;
        store
            .purge_account_data(args.preserve_keys)
            .await
            .map_err(|e| anyhow!("purge account data: {e}"))?;
        if !args.preserve_keys {
            let ks = KeyStorage::with_file_fallback(data_dir.join("keys"));
            let _ = ks.forget(&bare);
            let _ = fs::remove_file(ks.primary_key_path(&bare));
            let _ = fs::remove_file(ks.secondary_keys_path(&bare));
        }
        purged = true;
    }

    let payload = json!({
        "ok": true,
        "accountJid": bare,
        "removedFromRegistry": existed,
        "purgedData": purged,
        "preservedKeys": args.preserve_keys,
    });
    if cli.json {
        print_json(&payload)?;
    } else if existed {
        println!("Logged out: {}", sanitize_terminal_text(&bare, false));
        if purged {
            println!(
                "  Local data purged (OpenPGP keys {})",
                if args.preserve_keys { "preserved" } else { "deleted" }
            );
        }
    } else {
        println!(
            "Account '{}' was not in the CLI registry (cleaned up secrets/data as requested).",
            sanitize_terminal_text(&bare, false)
        );
    }
    Ok(())
}

async fn cmd_accounts(cli: &Cli, data_dir: &Path) -> Result<()> {
    let registry = AccountRegistry::load(data_dir)?;
    let mut entries = Vec::with_capacity(registry.accounts.len());

    for acc in &registry.accounts {
        let store = SqliteAccountStore::open_in_dir(data_dir, &acc.jid)
            .map_err(|e| anyhow!("open store for {}: {e}", acc.jid))?;
        let key_storage = KeyStorage::with_file_fallback(data_dir.join("keys"));
        let mut openpgp = OpenPgpProvider::new(&acc.jid).with_key_storage(key_storage);
        openpgp
            .load_from_store(&store)
            .await
            .map_err(|e| anyhow!("load OpenPGP state for {}: {e}", acc.jid))?;
        let status = openpgp.account_status();

        entries.push(json!({
            "jid": acc.jid,
            "isDefault": acc.is_default,
            "hostOverride": acc.host_override,
            "portOverride": acc.port_override,
            "wsUrl": acc.ws_url,
            "tlsInsecure": acc.tls_insecure,
            "hasKey": status.has_key,
            "fingerprint": status.primary_key.as_ref().map(|k| k.fingerprint.clone()),
            "isPostQuantum": status.primary_key.as_ref().map(|k| k.is_post_quantum).unwrap_or(false),
            "version": status.primary_key.as_ref().map(|k| k.version),
            "primaryAlgorithm": status.primary_key.as_ref().map(|k| k.primary_algorithm.clone()),
            "secondaryKeyCount": status.secondary_keys.len(),
            "trustSeal": status.trust_verdict.status,
        }));
    }

    if cli.json {
        print_json(&json!({ "ok": true, "accounts": entries }))?;
    } else if entries.is_empty() {
        println!("No accounts configured. Run `yakyu login <JID>` to add one.");
    } else {
        println!(
            "{:<3} {:<30} {:<14} {:<18} FINGERPRINT",
            "DEF", "JID", "KEY", "SEAL"
        );
        for item in &entries {
            let def = if item["isDefault"].as_bool().unwrap_or(false) { "*" } else { "" };
            let jid = sanitize_terminal_text(item["jid"].as_str().unwrap_or(""), false);
            let key_label = if !item["hasKey"].as_bool().unwrap_or(false) {
                "none"
            } else if item["isPostQuantum"].as_bool().unwrap_or(false) {
                "PQC (v6)"
            } else if item["version"].as_u64() == Some(6) {
                "v6 classical"
            } else {
                "v4 classical"
            };
            let seal = sanitize_terminal_text(item["trustSeal"].as_str().unwrap_or("unknown"), false);
            let fp = item["fingerprint"]
                .as_str()
                .map(|s| sanitize_terminal_text(&short_fp(s), false))
                .unwrap_or_else(|| "-".into());
            println!("{:<3} {:<30} {:<14} {:<18} {}", def, jid, key_label, seal, fp);
        }
    }
    Ok(())
}

async fn cmd_status(cli: &Cli, data_dir: &Path, overrides: &ConnectionOverrides) -> Result<()> {
    let (_reg, saved) = resolve_active_account(cli, data_dir)?;
    let (runtime, bare) = open_offline_runtime(&saved, overrides, data_dir).await?;
    let snap = runtime
        .snapshot(Some(&bare), 0)
        .await
        .map_err(|e| anyhow!("{e}"))?;
    let acc_snap = snap
        .accounts
        .first()
        .ok_or_else(|| anyhow!("failed to build snapshot for {bare}"))?;

    let payload = json!({
        "ok": true,
        "accountJid": acc_snap.account_jid,
        "connection": acc_snap.status,
        "hostOverride": saved.host_override,
        "portOverride": saved.port_override,
        "tlsInsecure": saved.tls_insecure,
        "conversationsCount": acc_snap.conversations.len(),
        "unreadTotal": acc_snap.unread_total,
        "rosterCount": acc_snap.roster.len(),
        "bookmarksCount": acc_snap.bookmarks.len(),
        "openpgp": acc_snap.openpgp,
    });

    if cli.json {
        print_json(&payload)?;
    } else {
        println!("Account : {}", sanitize_terminal_text(&acc_snap.account_jid, false));
        println!("Data Dir: {}", data_dir.display());
        if let Some(ref host) = saved.host_override {
            println!(
                "Endpoint: {}:{} (tls_insecure={})",
                sanitize_terminal_text(host, false),
                saved.port_override.unwrap_or(5222),
                saved.tls_insecure
            );
        }
        println!(
            "Chats   : {} conversations ({} unread) | {} roster | {} bookmarks",
            acc_snap.conversations.len(),
            acc_snap.unread_total,
            acc_snap.roster.len(),
            acc_snap.bookmarks.len()
        );
        print_openpgp_summary(&acc_snap.openpgp);
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// send
// -----------------------------------------------------------------------------

async fn join_muc_for_cli_action(
    runtime: &mut YakyuRuntime,
    bare: &str,
    room_jid: &str,
    nick_override: Option<&str>,
    discover_keys: bool,
) -> Result<()> {
    let room_bare = canonical_bare_jid(room_jid);
    let (bm_nick, bm_password) = runtime
        .snapshot(Some(bare), 0)
        .await
        .ok()
        .and_then(|snap| {
            snap.accounts.into_iter().next().and_then(|acc| {
                acc.bookmarks
                    .into_iter()
                    .find(|b| canonical_bare_jid(&b.room_jid) == room_bare)
                    .map(|b| (b.nick, b.password))
            })
        })
        .unwrap_or((None, None));
    let chosen_nick = nick_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| bm_nick.filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| default_nick_for_jid(bare));

    let mut events = runtime.subscribe();
    runtime
        .dispatch(CoreCommand::JoinMuc {
            account_jid: bare.to_owned(),
            room_jid: room_bare.clone(),
            nick: chosen_nick,
            password: bm_password,
            max_stanzas: Some(0),
        })
        .await
        .map_err(|e| anyhow!("{e}"))?;
    wait_for_muc_join(
        runtime,
        &mut events,
        bare,
        &room_bare,
        Duration::from_secs(3),
    )
    .await?;

    if discover_keys {
        if let Ok(ui_snap) = runtime.snapshot(Some(bare), 0).await {
            if let Some(occupants) = ui_snap
                .accounts
                .first()
                .and_then(|acc| acc.occupants_by_room.get(&room_bare))
            {
                for occ in occupants {
                    if let Some(real_jid) = occ.real_jid.as_deref() {
                        let peer_bare = canonical_bare_jid(real_jid);
                        if !peer_bare.is_empty() && peer_bare != bare {
                            let _ = runtime
                                .dispatch(CoreCommand::DiscoverPeerKeys {
                                    account_jid: bare.to_owned(),
                                    peer_jid: peer_bare,
                                })
                                .await;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

async fn cmd_send(
    cli: &Cli,
    data_dir: &Path,
    overrides: &ConnectionOverrides,
    args: &SendArgs,
) -> Result<()> {
    let (_reg, saved) = resolve_active_account(cli, data_dir)?;
    let to_bare = canonical_bare_jid(&args.to);
    if to_bare.is_empty() {
        bail!("recipient JID cannot be empty");
    }
    // Validate required CLI arguments BEFORE opening an online XMPP session so invalid
    // invocations fail fast offline without leaving a hibernated XEP-0198 session.
    if let Some(ref react) = args.react {
        if react.len() < 2 {
            bail!("--react requires <ID> <EMOJI>");
        }
    } else if args.edit.is_some() {
        if args.body.is_none() {
            bail!("--edit requires a replacement message <BODY>");
        }
    } else if args.retract.is_none() && args.body.is_none() {
        bail!("message <BODY> is required (or use --retract / --react)");
    }

    let (mut runtime, bare) = open_online_runtime(&saved, overrides, data_dir).await?;
    if args.muc {
        let wants_discover = (args.encrypt && !args.plain) && args.discover_keys;
        if let Err(err) =
            join_muc_for_cli_action(&mut runtime, &bare, &to_bare, None, wants_discover).await
        {
            disconnect_cleanly(&mut runtime, &bare).await;
            return Err(err);
        }
    }

    let result = if let Some(ref target_id) = args.retract {
        let encrypt = args.encrypt && !args.plain;
        if encrypt && args.discover_keys && !args.muc {
            let _ = runtime
                .dispatch(CoreCommand::DiscoverPeerKeys {
                    account_jid: bare.clone(),
                    peer_jid: to_bare.clone(),
                })
                .await;
        }
        runtime
            .dispatch(CoreCommand::RetractMessage {
                account_jid: bare.clone(),
                to: to_bare.clone(),
                target_id: target_id.clone(),
                is_groupchat: args.muc,
                encrypt,
            })
            .await
            .map_err(|e| anyhow!("{e}"))
    } else if let Some(ref react) = args.react {
        let target_id = react
            .first()
            .ok_or_else(|| anyhow!("--react requires <ID> <EMOJI>"))?
            .clone();
        let emoji = react
            .get(1)
            .ok_or_else(|| anyhow!("--react requires <ID> <EMOJI>"))?
            .clone();
        let encrypt = args.encrypt && !args.plain;
        if encrypt && args.discover_keys && !args.muc {
            let _ = runtime
                .dispatch(CoreCommand::DiscoverPeerKeys {
                    account_jid: bare.clone(),
                    peer_jid: to_bare.clone(),
                })
                .await;
        }
        runtime
            .dispatch(CoreCommand::SendReaction {
                account_jid: bare.clone(),
                to: to_bare.clone(),
                target_id,
                emojis: vec![emoji],
                is_groupchat: args.muc,
                encrypt,
            })
            .await
            .map_err(|e| anyhow!("{e}"))
    } else if let Some(ref target_id) = args.edit {
        let new_body = args
            .body
            .clone()
            .ok_or_else(|| anyhow!("--edit requires a replacement message <BODY>"))?;
        let encrypt = args.encrypt && !args.plain;
        if encrypt && args.discover_keys && !args.muc {
            let _ = runtime
                .dispatch(CoreCommand::DiscoverPeerKeys {
                    account_jid: bare.clone(),
                    peer_jid: to_bare.clone(),
                })
                .await;
        }
        runtime
            .dispatch(CoreCommand::EditMessage {
                account_jid: bare.clone(),
                to: to_bare.clone(),
                target_id: target_id.clone(),
                new_body,
                is_groupchat: args.muc,
                encrypt,
                attachments: Vec::new(),
                references: Vec::new(),
                forwarded: None,
            })
            .await
            .map_err(|e| anyhow!("{e}"))
    } else {
        let body = args
            .body
            .clone()
            .ok_or_else(|| anyhow!("message <BODY> is required (or use --retract / --react)"))?;
        let encrypt = args.encrypt && !args.plain;
        if encrypt && args.discover_keys && !args.muc {
            if let Err(err) = runtime
                .dispatch(CoreCommand::DiscoverPeerKeys {
                    account_jid: bare.clone(),
                    peer_jid: to_bare.clone(),
                })
                .await
            {
                tracing::warn!("peer key discovery for {to_bare} returned: {err}");
            }
        }
        let reply_to = args.reply_to.as_ref().map(|id| ReplyTo {
            to: Some(to_bare.clone()),
            id: id.clone(),
        });
        runtime
            .dispatch(CoreCommand::SendMessage {
                account_jid: bare.clone(),
                to: to_bare.clone(),
                body,
                is_groupchat: args.muc,
                encrypt,
                reply_to,
                reply_fallback_author: None,
                reply_fallback_body: None,
                reply_from_encrypted: false,
                attachments: Vec::new(),
                forwarded: None,
                references: Vec::new(),
                mention_all: false,
                thread: None,
                allow_pqc_downgrade: args.allow_pqc_downgrade,
                existing_id: None,
            })
            .await
            .map_err(|e| anyhow!("{e}"))
    };

    if result.is_ok() {
        flush_briefly(&mut runtime, &bare, Duration::from_millis(400)).await;
    }
    disconnect_cleanly(&mut runtime, &bare).await;

    let value = result?;
    if cli.json {
        print_json(&json!({ "ok": true, "result": value }))?;
    } else if let Ok(msg) = serde_json::from_value::<MessageRecord>(value.clone()) {
        let badge = format_security_badge(&msg);
        println!(
            "Sent [{}] -> {} {badge}: {}",
            sanitize_terminal_text(&msg.id, false),
            sanitize_terminal_text(&msg.conversation_jid, false),
            sanitize_terminal_text(&msg.body, true),
        );
    } else {
        println!("OK: {}", sanitize_terminal_text(&value.to_string(), true));
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// listen
// -----------------------------------------------------------------------------

async fn cmd_listen(
    cli: &Cli,
    data_dir: &Path,
    overrides: &ConnectionOverrides,
    args: &ListenArgs,
) -> Result<()> {
    let (_reg, saved) = resolve_active_account(cli, data_dir)?;
    let password = resolve_password(data_dir, &saved.jid, overrides.password.as_deref(), true)?;
    let cfg = build_account_config(&saved, overrides, data_dir, password);

    let mut runtime = YakyuRuntime::new();
    let mut events = runtime.subscribe();
    let bare = runtime
        .add_native_account(cfg, data_dir)
        .await
        .map_err(|e| anyhow!("{e}"))?;
    runtime
        .connect_native_account(&bare)
        .await
        .map_err(|e| anyhow!("{e}"))?;

    if args.mam_catchup {
        let _ = runtime
            .dispatch(CoreCommand::FetchMam {
                account_jid: bare.clone(),
                archive_jid: None,
                with: args.from.clone(),
                start: None,
                end: None,
                before: Some(String::new()),
                after: None,
                max: Some(50),
            })
            .await;
    }

    let from_filter = args.from.as_deref().map(canonical_bare_jid);
    let mut matched_messages: usize = 0;
    let mut run_err: Option<anyhow::Error> = None;

    // Drain any events emitted during connect / MAM catchup first.
    while let Ok(ev) = events.try_recv() {
        match handle_listen_event(&ev, from_filter.as_deref(), cli.json, args.decrypt) {
            Ok(true) => {
                matched_messages += 1;
                if args.count.is_some_and(|c| matched_messages >= c) {
                    disconnect_cleanly(&mut runtime, &bare).await;
                    return Ok(());
                }
            }
            Ok(false) => {}
            Err(err) => {
                run_err = Some(err);
                break;
            }
        }
    }

    let deadline = args
        .timeout
        .map(|secs| tokio::time::Instant::now() + Duration::from_secs(secs));

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    let sleep_fut = async {
        match deadline {
            Some(dl) => tokio::time::sleep_until(dl).await,
            None => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(sleep_fut);

    let mut bootstrap_tick = tokio::time::interval(Duration::from_millis(40));
    bootstrap_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    while run_err.is_none() {
        if args.count.is_some_and(|c| matched_messages >= c) {
            break;
        }

        let has_bg_bootstrap = runtime.account(&bare).is_ok_and(|s| {
            s.is_connected()
                && s.has_pending_background_bootstrap()
                && !s.has_fresh_joining_mucs()
        });

        enum ListenStep {
            Stop,
            Event(Option<Box<CoreEvent>>),
            Polled(Box<yakyu_core::CoreResult<Option<XmppEvent>>>),
            BackgroundBootstrap,
        }

        let step = tokio::select! {
            _ = &mut ctrl_c => ListenStep::Stop,
            _ = &mut sleep_fut => ListenStep::Stop,
            ev_opt = events.next() => ListenStep::Event(ev_opt.map(Box::new)),
            polled = runtime.poll_account_event(&bare) => ListenStep::Polled(Box::new(polled)),
            _ = bootstrap_tick.tick(), if has_bg_bootstrap => ListenStep::BackgroundBootstrap,
        };

        match step {
            ListenStep::Stop => break,
            ListenStep::BackgroundBootstrap => {
                let mut bootstrap_broken = false;
                if let Ok(sess) = runtime.account_mut(&bare) {
                    if sess.is_connected() && sess.has_pending_background_bootstrap() {
                        if let Err(err) = sess.run_next_background_bootstrap_step().await {
                            tracing::warn!("background bootstrap step failed in listen: {err}");
                            let is_transport_err = !sess.is_connected()
                                || matches!(
                                    err,
                                    yakyu_core::CoreError::NotConnected(_)
                                        | yakyu_core::CoreError::Xmpp(
                                            yakyu_xmpp::XmppError::Transport(_)
                                                | yakyu_xmpp::XmppError::Disconnected(_)
                                                | yakyu_xmpp::XmppError::Timeout(_)
                                        )
                                );
                            if is_transport_err {
                                sess.drop_dead_connection_preserving_sm().await;
                                bootstrap_broken = true;
                            }
                        }
                    }
                }
                while let Ok(ev) = events.try_recv() {
                    match handle_listen_event(
                        &ev,
                        from_filter.as_deref(),
                        cli.json,
                        args.decrypt,
                    ) {
                        Ok(true) => {
                            matched_messages += 1;
                            if args.count.is_some_and(|c| matched_messages >= c) {
                                break;
                            }
                        }
                        Ok(false) => {}
                        Err(err) => {
                            run_err = Some(err);
                            break;
                        }
                    }
                }
                if bootstrap_broken || !runtime.account(&bare).is_ok_and(|s| s.is_connected()) {
                    break;
                }
            }
            ListenStep::Event(Some(ev)) => {
                match handle_listen_event(&ev, from_filter.as_deref(), cli.json, args.decrypt) {
                    Ok(true) => {
                        matched_messages += 1;
                        if args.count.is_some_and(|c| matched_messages >= c) {
                            break;
                        }
                    }
                    Ok(false) => {}
                    Err(err) => {
                        run_err = Some(err);
                        break;
                    }
                }
            }
            ListenStep::Event(None) => break,
            ListenStep::Polled(polled) => match *polled {
                Ok(Some(xmpp_ev)) => {
                    let is_disconnected = matches!(xmpp_ev, XmppEvent::Disconnected { .. });
                    // Uncancellable processing outside `tokio::select!` so no frame is dropped.
                    if let Err(err) = runtime.process_account_event(&bare, xmpp_ev).await {
                        run_err = Some(anyhow!("XMPP event error: {err}"));
                        break;
                    }
                    while let Ok(ev) = events.try_recv() {
                        match handle_listen_event(
                            &ev,
                            from_filter.as_deref(),
                            cli.json,
                            args.decrypt,
                        ) {
                            Ok(true) => {
                                matched_messages += 1;
                                if args.count.is_some_and(|c| matched_messages >= c) {
                                    break;
                                }
                            }
                            Ok(false) => {}
                            Err(err) => {
                                run_err = Some(err);
                                break;
                            }
                        }
                    }
                    if is_disconnected || run_err.is_some() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    run_err = Some(anyhow!("XMPP stream error: {err}"));
                    break;
                }
            },
        }
    }

    disconnect_cleanly(&mut runtime, &bare).await;
    if let Some(err) = run_err {
        return Err(err);
    }
    Ok(())
}

/// Format/print one [`CoreEvent`] for `yakyu listen`. Returns `true` if it was a matching `MessageReceived`.
fn handle_listen_event(
    ev: &CoreEvent,
    from_filter: Option<&str>,
    as_json: bool,
    decrypt: bool,
) -> Result<bool> {
    let mut counted = false;
    if let CoreEvent::MessageReceived { message, .. } = ev {
        let matches_from = match from_filter {
            Some(f) => {
                canonical_bare_jid(&message.sender_jid) == f
                    || canonical_bare_jid(&message.conversation_jid) == f
            }
            None => true,
        };
        if !matches_from {
            return Ok(false);
        }
        counted = true;
    }

    if as_json {
        if !decrypt {
            if let CoreEvent::MessageReceived {
                account_jid,
                message,
                from_archive,
            } = ev
            {
                if message.security.is_some() {
                    let mut redacted = message.clone();
                    redacted.body = raw_or_redacted_body(message);
                    let ev_redacted = CoreEvent::MessageReceived {
                        account_jid: account_jid.clone(),
                        message: redacted,
                        from_archive: *from_archive,
                    };
                    print_ndjson(&serde_json::to_value(&ev_redacted)?)?;
                    return Ok(counted);
                }
            }
        }
        print_ndjson(&serde_json::to_value(ev)?)?;
    } else {
        match ev {
            CoreEvent::MessageReceived { message, .. } => {
                let ts = format_ts_short(message.timestamp_ms);
                let sender = sanitize_terminal_text(
                    message
                        .sender_nick
                        .as_deref()
                        .unwrap_or(&message.sender_jid),
                    false,
                );
                if !decrypt && message.security.is_some() {
                    let raw = sanitize_terminal_text(&raw_or_redacted_body(message), true);
                    println!("[{ts}] <{sender}> [raw/encrypted] {raw}");
                } else {
                    let badge = format_security_badge(message);
                    let body = sanitize_terminal_text(&message.body, true);
                    println!("[{ts}] <{sender}> {badge} {body}");
                }
            }
            CoreEvent::ConnectionChanged {
                account_jid,
                status,
                bound_jid,
                ..
            } => {
                println!(
                    "[conn] {}: {status:?}{}",
                    sanitize_terminal_text(account_jid, false),
                    bound_jid
                        .as_deref()
                        .map(|b| format!(" ({})", sanitize_terminal_text(b, false)))
                        .unwrap_or_default()
                );
            }
            CoreEvent::MucJoined { room_jid, nick, .. } => {
                println!(
                    "[muc] joined {} as {}",
                    sanitize_terminal_text(room_jid, false),
                    sanitize_terminal_text(nick, false),
                );
            }
            CoreEvent::Error { code, message, .. } => {
                eprintln!(
                    "[error:{}] {}",
                    sanitize_terminal_text(code, false),
                    sanitize_terminal_text(message, false),
                );
            }
            _ => {}
        }
        let _ = io::stdout().flush();
    }
    Ok(counted)
}

// -----------------------------------------------------------------------------
// mam
// -----------------------------------------------------------------------------

async fn cmd_mam(
    cli: &Cli,
    data_dir: &Path,
    overrides: &ConnectionOverrides,
    args: &MamArgs,
) -> Result<()> {
    let (_reg, saved) = resolve_active_account(cli, data_dir)?;
    let since_dt = args
        .since
        .as_deref()
        .map(|s| parse_flexible_datetime(s, false))
        .transpose()?;
    let until_dt = args
        .until
        .as_deref()
        .map(|s| parse_flexible_datetime(s, true))
        .transpose()?;

    if let Some(ref query) = args.search {
        // Offline FTS5 search against local SQLite store.
        let (mut runtime, bare) = open_offline_runtime(&saved, overrides, data_dir).await?;
        let hits_val = runtime
            .dispatch(CoreCommand::SearchMessages {
                account_jid: bare,
                query: query.clone(),
                conversation_jid: args.with.clone(),
                limit: args.limit as usize,
            })
            .await
            .map_err(|e| anyhow!("{e}"))?;
        let mut msgs: Vec<MessageRecord> = serde_json::from_value(hits_val)?;
        filter_messages_by_time(&mut msgs, since_dt, until_dt);

        if cli.json {
            print_json(&json!({ "ok": true, "mode": "search", "messages": msgs }))?;
        } else {
            print_message_list(&msgs);
        }
        return Ok(());
    }

    // Online server MAM query (paginated; requests latest page via RSM `before: Some("")` when `--since` is omitted).
    let (mut runtime, bare) = open_online_runtime(&saved, overrides, data_dir).await?;
    if let Some(ref archive_jid) = args.archive {
        let archive_bare = canonical_bare_jid(archive_jid);
        if !archive_bare.is_empty() && archive_bare != bare {
            // Prosody/ejabberd `muc_mam` requires joining the room before querying its archive.
            let mut events = runtime.subscribe();
            if runtime
                .dispatch(CoreCommand::JoinMuc {
                    account_jid: bare.clone(),
                    room_jid: archive_bare.clone(),
                    nick: default_nick_for_jid(&bare),
                    password: None,
                    max_stanzas: Some(0),
                })
                .await
                .is_ok()
            {
                if let Err(err) = wait_for_muc_join(
                    &mut runtime,
                    &mut events,
                    &bare,
                    &archive_bare,
                    Duration::from_secs(3),
                )
                .await
                {
                    tracing::warn!("pre-MAM MUC join for {archive_bare} failed: {err}");
                }
            }
        }
    }
    let start_iso = since_dt.map(|d| d.to_rfc3339_opts(SecondsFormat::Secs, true));
    let end_iso = until_dt.map(|d| d.to_rfc3339_opts(SecondsFormat::Secs, true));

    let mam_res: Result<(Value, Vec<MessageRecord>)> = async {
        let fin = fetch_mam_paginated(
            &mut runtime,
            &bare,
            args.archive.clone(),
            args.with.clone(),
            start_iso,
            end_iso,
            args.limit,
        )
        .await?;

        let store = runtime.account(&bare)?.store().clone();
        let mut messages = Vec::new();
        let before_ts_bound = until_dt.map(|u| u.timestamp_millis().saturating_add(1));
        let target_conv = args
            .with
            .as_deref()
            .or(args.archive.as_deref())
            .map(canonical_bare_jid);
        if let Some(conv) = target_conv {
            messages = store
                .list_messages(&MessagePageQuery {
                    conversation_jid: conv,
                    before_timestamp_ms: before_ts_bound,
                    before_id: None,
                    limit: args.limit as usize,
                })
                .await
                .map_err(|e| anyhow!("{e}"))?;
        } else {
            let convs = store
                .list_conversations()
                .await
                .map_err(|e| anyhow!("{e}"))?;
            for c in convs {
                let page = store
                    .list_messages(&MessagePageQuery {
                        conversation_jid: c.jid,
                        before_timestamp_ms: before_ts_bound,
                        before_id: None,
                        limit: args.limit as usize,
                    })
                    .await
                    .map_err(|e| anyhow!("{e}"))?;
                messages.extend(page);
            }
            messages.sort_by_key(|m| m.timestamp_ms);
            if messages.len() > args.limit as usize {
                let drain_end = messages.len() - args.limit as usize;
                messages.drain(..drain_end);
            }
        }
        filter_messages_by_time(&mut messages, since_dt, until_dt);
        Ok((fin, messages))
    }
    .await;

    disconnect_cleanly(&mut runtime, &bare).await;
    let (fin, messages) = mam_res?;

    if cli.json {
        print_json(&json!({ "ok": true, "fin": fin, "messages": messages }))?;
    } else {
        print_message_list(&messages);
    }
    Ok(())
}

fn raw_or_redacted_body(message: &MessageRecord) -> String {
    if let Some(ref xml) = message.raw_xml {
        if !xml.trim().is_empty() {
            return xml.clone();
        }
    }
    "[encrypted OpenPGP payload (--decrypt=false)]".to_string()
}

/// Paginate XEP-0313 MAM queries up to `total_limit` messages (bounded to 20 pages).
///
/// When `start` is `None`, passes RSM `before: Some("")` on page 1 so the server returns the
/// latest messages rather than the oldest history, then walks backwards via `fin.rsm.first`.
/// When `start` is `Some(_)`, walks forwards via `fin.rsm.last`.
async fn fetch_mam_paginated(
    runtime: &mut YakyuRuntime,
    account_jid: &str,
    archive_jid: Option<String>,
    with: Option<String>,
    start: Option<String>,
    end: Option<String>,
    total_limit: u32,
) -> Result<Value> {
    const MAX_PAGES: usize = 20;
    const MAX_PAGE_SIZE: u32 = 100;

    let backwards = start.is_none();
    let mut remaining = total_limit.max(1);
    let mut before = if backwards { Some(String::new()) } else { None };
    let mut after: Option<String> = None;
    let mut last_fin = json!({ "complete": true });
    let mut sub = runtime.subscribe();

    for _page in 0..MAX_PAGES {
        if remaining == 0 {
            break;
        }
        // Drain any stale events before issuing this page's MAM query.
        while sub.try_recv().is_ok() {}
        let page_max = remaining.min(MAX_PAGE_SIZE);
        let fin = runtime
            .dispatch(CoreCommand::FetchMam {
                account_jid: account_jid.to_owned(),
                archive_jid: archive_jid.clone(),
                with: with.clone(),
                start: start.clone(),
                end: end.clone(),
                before: before.clone(),
                after: after.clone(),
                max: Some(page_max),
            })
            .await
            .map_err(|e| anyhow!("{e}"))?;

        let mut received_in_page: u32 = 0;
        while let Ok(ev) = sub.try_recv() {
            if matches!(
                ev,
                CoreEvent::MessageReceived { .. } | CoreEvent::MessageUpdated { .. }
            ) {
                received_in_page = received_in_page.saturating_add(1);
            }
        }

        let complete = fin
            .get("complete")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let next_cursor = if backwards {
            fin.pointer("/rsm/first")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        } else {
            fin.pointer("/rsm/last")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        };
        last_fin = fin;
        // Subtract actual page count returned (at least 1 to guarantee progress on duplicate pages).
        let consumed = if received_in_page > 0 {
            received_in_page
        } else {
            1
        };
        remaining = remaining.saturating_sub(consumed);

        if complete {
            break;
        }
        let Some(cursor) = next_cursor else {
            break;
        };
        if backwards {
            if before.as_deref() == Some(cursor.as_str()) {
                break;
            }
            before = Some(cursor);
        } else {
            if after.as_deref() == Some(cursor.as_str()) {
                break;
            }
            after = Some(cursor);
        }
    }

    Ok(last_fin)
}

fn filter_messages_by_time(
    msgs: &mut Vec<MessageRecord>,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
) {
    let since_ms = since.map(|d| d.timestamp_millis());
    let until_ms = until.map(|d| d.timestamp_millis());
    msgs.retain(|m| {
        if let Some(s) = since_ms {
            if m.timestamp_ms < s {
                return false;
            }
        }
        if let Some(u) = until_ms {
            if m.timestamp_ms > u {
                return false;
            }
        }
        true
    });
}

// -----------------------------------------------------------------------------
// muc
// -----------------------------------------------------------------------------

async fn cmd_muc(
    cli: &Cli,
    data_dir: &Path,
    overrides: &ConnectionOverrides,
    args: &MucArgs,
) -> Result<()> {
    let (_reg, saved) = resolve_active_account(cli, data_dir)?;
    // Read stdin room password BEFORE opening an online XMPP session so EOF/stdin errors
    // never leak an unclosed session or stale XEP-0198 resume token.
    let pre_read_room_pw: Option<String> = match &args.action {
        MucCommand::Join {
            room_password_stdin: true,
            ..
        }
        | MucCommand::Bookmarks {
            action:
                Some(BookmarkCommand::Add {
                    room_password_stdin: true,
                    ..
                }),
        } => {
            let secret = read_secret_from_stdin("room password", true)?;
            if secret.is_empty() {
                None
            } else {
                Some(secret.as_str().to_owned())
            }
        }
        _ => None,
    };
    let (mut runtime, bare) = open_online_runtime(&saved, overrides, data_dir).await?;

    let res: Result<Value> = match &args.action {
        MucCommand::Join {
            room_jid,
            nick,
            room_password_stdin,
            room_password,
            max_stanzas,
        } => {
            let resolved_room_pw = if *room_password_stdin {
                pre_read_room_pw.clone()
            } else {
                room_password.clone()
            };
            let chosen_nick = nick
                .clone()
                .unwrap_or_else(|| default_nick_for_jid(&bare));
            let mut events = runtime.subscribe();
            let val = runtime
                .dispatch(CoreCommand::JoinMuc {
                    account_jid: bare.clone(),
                    room_jid: room_jid.clone(),
                    nick: chosen_nick,
                    password: resolved_room_pw,
                    max_stanzas: *max_stanzas,
                })
                .await
                .map_err(|e| anyhow!("{e}"));
            if val.is_ok() {
                if let Err(err) = wait_for_muc_join(
                    &mut runtime,
                    &mut events,
                    &bare,
                    room_jid,
                    Duration::from_secs(3),
                )
                .await
                {
                    Err(err)
                } else {
                    val
                }
            } else {
                val
            }
        }
        MucCommand::Leave { room_jid, status } => {
            let val = runtime
                .dispatch(CoreCommand::LeaveMuc {
                    account_jid: bare.clone(),
                    room_jid: room_jid.clone(),
                    status: status.clone(),
                })
                .await
                .map_err(|e| anyhow!("{e}"));
            if val.is_ok() {
                flush_briefly(&mut runtime, &bare, Duration::from_millis(300)).await;
            }
            val
        }
        MucCommand::Send {
            room_jid,
            body,
            encrypt,
            nick,
        } => {
            match join_muc_for_cli_action(&mut runtime, &bare, room_jid, nick.as_deref(), *encrypt)
                .await
            {
                Ok(()) => {
                    let val = runtime
                        .dispatch(CoreCommand::SendMessage {
                            account_jid: bare.clone(),
                            to: room_jid.clone(),
                            body: body.clone(),
                            is_groupchat: true,
                            encrypt: *encrypt,
                            reply_to: None,
                            reply_fallback_author: None,
                            reply_fallback_body: None,
                            reply_from_encrypted: false,
                            attachments: Vec::new(),
                            forwarded: None,
                            references: Vec::new(),
                            mention_all: false,
                            thread: None,
                            allow_pqc_downgrade: false,
                            existing_id: None,
                        })
                        .await
                        .map_err(|e| anyhow!("{e}"));
                    if val.is_ok() {
                        flush_briefly(&mut runtime, &bare, Duration::from_millis(400)).await;
                    }
                    val
                }
                Err(err) => Err(err),
            }
        }
        MucCommand::Whisper {
            room_jid,
            nick,
            body,
        } => match join_muc_for_cli_action(&mut runtime, &bare, room_jid, None, false).await {
            Ok(()) => {
                let val = runtime
                    .dispatch(CoreCommand::SendMucWhisper {
                        account_jid: bare.clone(),
                        room_jid: room_jid.clone(),
                        nick: nick.clone(),
                        body: body.clone(),
                        attachments: Vec::new(),
                    })
                    .await
                    .map_err(|e| anyhow!("{e}"));
                if val.is_ok() {
                    flush_briefly(&mut runtime, &bare, Duration::from_millis(400)).await;
                }
                val
            }
            Err(err) => Err(err),
        },
        MucCommand::Bookmarks { action } => match action.as_ref().unwrap_or(&BookmarkCommand::List) {
            BookmarkCommand::List => runtime
                .dispatch(CoreCommand::ListBookmarks {
                    account_jid: bare.clone(),
                    cache_only: false,
                })
                .await
                .map_err(|e| anyhow!("{e}")),
            BookmarkCommand::Add {
                room_jid,
                nick,
                name,
                autojoin,
                room_password_stdin,
                room_password,
            } => {
                let resolved_room_pw = if *room_password_stdin {
                    pre_read_room_pw.clone()
                } else {
                    room_password.clone()
                };
                runtime
                    .dispatch(CoreCommand::SaveBookmark {
                        account_jid: bare.clone(),
                        bookmark: MucBookmarkRecord {
                            room_jid: canonical_bare_jid(room_jid),
                            name: name.clone(),
                            nick: nick.clone(),
                            autojoin: *autojoin,
                            password: resolved_room_pw,
                            notify_level: None,
                        },
                    })
                    .await
                    .map_err(|e| anyhow!("{e}"))
            }
            BookmarkCommand::Remove { room_jid } => runtime
                .dispatch(CoreCommand::RemoveBookmark {
                    account_jid: bare.clone(),
                    room_jid: room_jid.clone(),
                })
                .await
                .map_err(|e| anyhow!("{e}")),
        },
        MucCommand::Moderate {
            room_jid,
            stanza_id,
            reason,
        } => match join_muc_for_cli_action(&mut runtime, &bare, room_jid, None, false).await {
            Ok(()) => runtime
                .dispatch(CoreCommand::ModerateMessage {
                    account_jid: bare.clone(),
                    room_jid: room_jid.clone(),
                    stanza_id: stanza_id.clone(),
                    reason: reason.clone(),
                })
                .await
                .map_err(|e| anyhow!("{e}")),
            Err(err) => Err(err),
        },
    };

    disconnect_cleanly(&mut runtime, &bare).await;
    let value = res?;

    if cli.json {
        print_json(&json!({ "ok": true, "result": value }))?;
    } else {
        let masked = mask_json_passwords(&value);
        println!(
            "{}",
            sanitize_terminal_text(&serde_json::to_string_pretty(&masked)?, true)
        );
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// keys
// -----------------------------------------------------------------------------

async fn cmd_keys(
    cli: &Cli,
    data_dir: &Path,
    overrides: &ConnectionOverrides,
    args: &KeysArgs,
) -> Result<()> {
    let (_reg, saved) = resolve_active_account(cli, data_dir)?;

    match &args.action {
        KeysCommand::Info => {
            let (mut runtime, bare) = open_offline_runtime(&saved, overrides, data_dir).await?;
            let val = runtime
                .dispatch(CoreCommand::GetOpenPgpStatus { account_jid: bare })
                .await
                .map_err(|e| anyhow!("{e}"))?;
            let status: OpenPgpAccountStatus = serde_json::from_value(val.clone())?;
            if cli.json {
                print_json(&json!({ "ok": true, "openpgp": val }))?;
            } else {
                print_openpgp_summary(&status);
            }
            Ok(())
        }
        KeysCommand::Generate { profile, publish } => {
            let prof = parse_key_profile(profile)?;
            run_key_mutation(cli, &saved, overrides, data_dir, *publish, |bare| {
                CoreCommand::GenerateOrUpgradeKey {
                    account_jid: bare,
                    profile: prof,
                    publish: *publish,
                    passphrase: None,
                }
            })
            .await
        }
        KeysCommand::UpgradePqc { high, publish } => {
            let prof = if *high {
                KeyProfile::V6PqcHigh
            } else {
                KeyProfile::V6Pqc
            };
            run_key_mutation(cli, &saved, overrides, data_dir, *publish, |bare| {
                CoreCommand::GenerateOrUpgradeKey {
                    account_jid: bare,
                    profile: prof,
                    publish: *publish,
                    passphrase: None,
                }
            })
            .await
        }
        KeysCommand::RotateSubkey { publish } => {
            run_key_mutation(cli, &saved, overrides, data_dir, *publish, |bare| {
                CoreCommand::RotateEncryptionSubkey {
                    account_jid: bare,
                    publish: *publish,
                }
            })
            .await
        }
        KeysCommand::Publish => {
            let (mut runtime, bare) = open_online_runtime(&saved, overrides, data_dir).await?;
            let res = runtime
                .dispatch(CoreCommand::PublishPublicKey {
                    account_jid: bare.clone(),
                })
                .await
                .map_err(|e| anyhow!("{e}"));
            disconnect_cleanly(&mut runtime, &bare).await;
            let val = res?;
            if cli.json {
                print_json(&json!({ "ok": true, "openpgp": val }))?;
            } else {
                let status: OpenPgpAccountStatus = serde_json::from_value(val)?;
                println!("Published public key to PEP.");
                print_openpgp_summary(&status);
            }
            Ok(())
        }
        KeysCommand::Discover { peer_jid } => {
            let (mut runtime, bare) = open_online_runtime(&saved, overrides, data_dir).await?;
            let res = runtime
                .dispatch(CoreCommand::DiscoverPeerKeys {
                    account_jid: bare.clone(),
                    peer_jid: peer_jid.clone(),
                })
                .await
                .map_err(|e| anyhow!("{e}"));
            disconnect_cleanly(&mut runtime, &bare).await;
            let val = res?;
            let keys: Vec<PeerKeySummary> = serde_json::from_value(val.clone())?;
            if cli.json {
                print_json(&json!({ "ok": true, "peerJid": canonical_bare_jid(peer_jid), "keys": val }))?;
            } else if keys.is_empty() {
                println!(
                    "No active OpenPGP keys published by {}.",
                    sanitize_terminal_text(peer_jid, false)
                );
            } else {
                print_peer_key_table(&keys);
            }
            Ok(())
        }
        KeysCommand::ListSecondary => {
            let (mut runtime, bare) = open_offline_runtime(&saved, overrides, data_dir).await?;
            let val = runtime
                .dispatch(CoreCommand::ListSecondaryKeys { account_jid: bare })
                .await
                .map_err(|e| anyhow!("{e}"))?;
            if cli.json {
                print_json(&json!({ "ok": true, "secondaryKeys": val }))?;
            } else {
                let arr = val.as_array().cloned().unwrap_or_default();
                if arr.is_empty() {
                    println!("No archived decrypt-only secondary keys.");
                } else {
                    for k in arr {
                        println!(
                            "- {} (v{}, {}, pqc={})",
                            sanitize_terminal_text(k["fingerprint"].as_str().unwrap_or(""), false),
                            k["version"].as_u64().unwrap_or(0),
                            sanitize_terminal_text(
                                k["primaryAlgorithm"].as_str().unwrap_or(""),
                                false
                            ),
                            k["isPostQuantum"].as_bool().unwrap_or(false)
                        );
                    }
                }
            }
            Ok(())
        }
        KeysCommand::ExportPublic { output } => {
            let (mut runtime, bare) = open_offline_runtime(&saved, overrides, data_dir).await?;
            let val = runtime
                .dispatch(CoreCommand::ExportPublicKey { account_jid: bare })
                .await
                .map_err(|e| anyhow!("{e}"))?;
            let armored = val["publicArmored"]
                .as_str()
                .ok_or_else(|| anyhow!("missing publicArmored payload"))?
                .to_owned();
            if let Some(path) = output {
                fs::write(path, armored.as_bytes())
                    .with_context(|| format!("write public key to {}", path.display()))?;
                if cli.json {
                    print_json(&json!({ "ok": true, "outputPath": path.display().to_string() }))?;
                } else {
                    println!("Exported public key to {}", path.display());
                }
            } else if cli.json {
                print_json(&json!({ "ok": true, "publicArmored": armored }))?;
            } else {
                print!("{armored}");
                if !armored.ends_with('\n') {
                    println!();
                }
            }
            Ok(())
        }
        KeysCommand::ImportSecret {
            file,
            passphrase_stdin,
            passphrase,
            as_secondary,
            publish,
        } => {
            let resolved_pass =
                resolve_import_passphrase(passphrase.as_deref(), *passphrase_stdin)?;
            let armored = fs::read_to_string(file)
                .with_context(|| format!("read secret key file {}", file.display()))?;
            let (mut runtime, bare) = if *publish {
                open_online_runtime(&saved, overrides, data_dir).await?
            } else {
                open_offline_runtime(&saved, overrides, data_dir).await?
            };
            let val = import_secret_and_maybe_publish(
                &mut runtime,
                &bare,
                armored,
                resolved_pass.as_str().to_owned(),
                *as_secondary,
                *publish,
            )
            .await?;
            if cli.json {
                print_json(&json!({ "ok": true, "key": val, "published": *publish && !*as_secondary }))?;
            } else {
                println!(
                    "Imported {} key: {} ({})",
                    if *as_secondary { "secondary" } else { "primary" },
                    sanitize_terminal_text(val["fingerprint"].as_str().unwrap_or(""), false),
                    sanitize_terminal_text(val["primaryAlgorithm"].as_str().unwrap_or(""), false)
                );
            }
            Ok(())
        }
    }
}

async fn import_secret_and_maybe_publish(
    runtime: &mut YakyuRuntime,
    bare: &str,
    armored: String,
    passphrase: String,
    as_secondary: bool,
    publish: bool,
) -> Result<Value> {
    let import_res = runtime
        .dispatch(CoreCommand::ImportSecretKey {
            account_jid: bare.to_owned(),
            armored,
            passphrase,
            as_secondary,
        })
        .await
        .map_err(|e| anyhow!("{e}"));
    let publish_res = if import_res.is_ok() && publish && !as_secondary {
        runtime
            .dispatch(CoreCommand::PublishPublicKey {
                account_jid: bare.to_owned(),
            })
            .await
            .map(|_| ())
            .map_err(|e| anyhow!("{e}"))
    } else {
        Ok(())
    };
    if publish {
        disconnect_cleanly(runtime, bare).await;
    }
    let val = import_res?;
    publish_res?;
    Ok(val)
}

async fn run_key_mutation<F>(
    cli: &Cli,
    saved: &SavedAccount,
    overrides: &ConnectionOverrides,
    data_dir: &Path,
    online: bool,
    build_cmd: F,
) -> Result<()>
where
    F: FnOnce(String) -> CoreCommand,
{
    let (mut runtime, bare) = if online {
        open_online_runtime(saved, overrides, data_dir).await?
    } else {
        open_offline_runtime(saved, overrides, data_dir).await?
    };
    let res = runtime
        .dispatch(build_cmd(bare.clone()))
        .await
        .map_err(|e| anyhow!("{e}"));
    if online {
        disconnect_cleanly(&mut runtime, &bare).await;
    }
    let val = res?;
    if cli.json {
        print_json(&json!({ "ok": true, "key": val, "published": online }))?;
    } else {
        println!(
            "Key ready: {} (v{}, {}, pqc={}{})",
            sanitize_terminal_text(val["fingerprint"].as_str().unwrap_or(""), false),
            val["version"].as_u64().unwrap_or(0),
            sanitize_terminal_text(val["primaryAlgorithm"].as_str().unwrap_or(""), false),
            val["isPostQuantum"].as_bool().unwrap_or(false),
            if online { ", published to PEP" } else { "" }
        );
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// backup
// -----------------------------------------------------------------------------

async fn cmd_backup(
    cli: &Cli,
    data_dir: &Path,
    overrides: &ConnectionOverrides,
    args: &BackupArgs,
) -> Result<()> {
    let (_reg, saved) = resolve_active_account(cli, data_dir)?;

    match &args.action {
        BackupCommand::Create {
            passphrase_stdin,
            passphrase,
            pep,
            output,
            no_aead,
        } => {
            let resolved_pass = resolve_backup_passphrase(
                passphrase.as_deref(),
                *passphrase_stdin,
                true,
                "Backup passphrase: ",
                "Confirm passphrase: ",
            )?;
            if let Some(ref out_path) = output {
                let (mut runtime, bare) = open_offline_runtime(&saved, overrides, data_dir).await?;
                let val = runtime
                    .dispatch(CoreCommand::CreateBackup {
                        account_jid: bare,
                        passphrase: resolved_pass.as_str().to_owned(),
                        use_aead: !*no_aead,
                        destination: BackupDestination::Armored,
                    })
                    .await
                    .map_err(|e| anyhow!("{e}"))?;
                let armored = val["armored"]
                    .as_str()
                    .ok_or_else(|| anyhow!("missing armored backup payload"))?;
                atomic_write_0600(out_path, armored.as_bytes())
                    .with_context(|| format!("write backup to {}", out_path.display()))?;
                let payload = json!({
                    "ok": true,
                    "destination": "file",
                    "outputPath": out_path.display().to_string(),
                    "bytes": armored.len(),
                });
                if cli.json {
                    print_json(&payload)?;
                } else {
                    println!(
                        "Created passphrase-encrypted backup ({} bytes, mode 0600) at {}",
                        armored.len(),
                        out_path.display()
                    );
                }
            } else {
                // Default or explicit `--pep`
                let _ = pep;
                let (mut runtime, bare) = open_online_runtime(&saved, overrides, data_dir).await?;
                let res = runtime
                    .dispatch(CoreCommand::CreateBackup {
                        account_jid: bare.clone(),
                        passphrase: resolved_pass.as_str().to_owned(),
                        use_aead: !*no_aead,
                        destination: BackupDestination::Pep,
                    })
                    .await
                    .map_err(|e| anyhow!("{e}"));
                disconnect_cleanly(&mut runtime, &bare).await;
                let val = res?;
                if cli.json {
                    print_json(&json!({ "ok": true, "destination": "pep", "result": val }))?;
                } else {
                    println!("Published passphrase-encrypted OpenPGP secret-key backup to PEP.");
                }
            }
            Ok(())
        }
        BackupCommand::Restore {
            passphrase_stdin,
            passphrase,
            pep,
            input,
        } => {
            let resolved_pass = resolve_backup_passphrase(
                passphrase.as_deref(),
                *passphrase_stdin,
                false,
                "Backup passphrase: ",
                "",
            )?;
            if let Some(ref in_path) = input {
                let armored = fs::read_to_string(in_path)
                    .with_context(|| format!("read backup file {}", in_path.display()))?;
                let (mut runtime, bare) = open_offline_runtime(&saved, overrides, data_dir).await?;
                let val = runtime
                    .dispatch(CoreCommand::RestoreBackup {
                        account_jid: bare,
                        passphrase: resolved_pass.as_str().to_owned(),
                        source: BackupSource::Armored { armored },
                    })
                    .await
                    .map_err(|e| anyhow!("{e}"))?;
                if cli.json {
                    print_json(&json!({ "ok": true, "source": "file", "result": val }))?;
                } else {
                    println!(
                        "Restored backup from {}: primary={} (+{} secondary)",
                        sanitize_terminal_text(&in_path.display().to_string(), false),
                        sanitize_terminal_text(
                            val["primaryKey"]["fingerprint"].as_str().unwrap_or(""),
                            false
                        ),
                        val["secondaryKeysRestored"].as_u64().unwrap_or(0)
                    );
                }
            } else {
                let _ = pep;
                let (mut runtime, bare) = open_online_runtime(&saved, overrides, data_dir).await?;
                let res = runtime
                    .dispatch(CoreCommand::RestoreBackup {
                        account_jid: bare.clone(),
                        passphrase: resolved_pass.as_str().to_owned(),
                        source: BackupSource::Pep,
                    })
                    .await
                    .map_err(|e| anyhow!("{e}"));
                disconnect_cleanly(&mut runtime, &bare).await;
                let val = res?;
                if cli.json {
                    print_json(&json!({ "ok": true, "source": "pep", "result": val }))?;
                } else {
                    println!(
                        "Restored backup from PEP: primary={} (+{} secondary)",
                        sanitize_terminal_text(
                            val["primaryKey"]["fingerprint"].as_str().unwrap_or(""),
                            false
                        ),
                        val["secondaryKeysRestored"].as_u64().unwrap_or(0)
                    );
                }
            }
            Ok(())
        }
    }
}

// -----------------------------------------------------------------------------
// trust
// -----------------------------------------------------------------------------

async fn cmd_trust(
    cli: &Cli,
    data_dir: &Path,
    overrides: &ConnectionOverrides,
    args: &TrustArgs,
) -> Result<()> {
    let (_reg, saved) = resolve_active_account(cli, data_dir)?;

    match &args.action {
        TrustCommand::List { peer } => {
            let (mut runtime, bare) = open_offline_runtime(&saved, overrides, data_dir).await?;
            let sess = runtime.account_mut(&bare).map_err(|e| anyhow!("{e}"))?;
            let store = sess.store().clone();
            let verdict = sess
                .openpgp_mut()
                .verify_trust_seal(store.as_ref())
                .await
                .map_err(|e| anyhow!("{e}"))?;
            let pqc_peers = sess.openpgp().trust_records().pqc_peers_map();
            let decisions = sess.openpgp().trust_records().peers.clone();

            let mut peer_summaries: BTreeMap<String, Vec<PeerKeySummary>> = BTreeMap::new();
            if let Some(ref target) = peer {
                let p = canonical_bare_jid(target);
                let summaries = sess
                    .openpgp_mut()
                    .peer_key_summaries(&p, store.as_ref())
                    .await
                    .map_err(|e| anyhow!("{e}"))?;
                peer_summaries.insert(p, summaries);
            } else {
                let mut known_peers: Vec<String> = decisions.keys().cloned().collect();
                for p in pqc_peers.keys() {
                    if !known_peers.contains(p) {
                        known_peers.push(p.clone());
                    }
                }
                for p in known_peers {
                    let summaries = sess
                        .openpgp_mut()
                        .peer_key_summaries(&p, store.as_ref())
                        .await
                        .map_err(|e| anyhow!("{e}"))?;
                    peer_summaries.insert(p, summaries);
                }
            }

            let payload = json!({
                "ok": true,
                "verdict": verdict,
                "pqcPeers": pqc_peers,
                "decisions": decisions,
                "peerKeys": peer_summaries,
            });
            if cli.json {
                print_json(&payload)?;
            } else {
                println!("TrustStateSeal v2: {:?}", verdict.status);
                if !pqc_peers.is_empty() {
                    println!("PQC anti-downgrade pins:");
                    for (p, since) in &pqc_peers {
                        println!(
                            "  - {} (pinned since {})",
                            sanitize_terminal_text(p, false),
                            sanitize_terminal_text(since, false)
                        );
                    }
                }
                if peer_summaries.is_empty() && decisions.is_empty() {
                    println!("No peer keys or trust decisions recorded yet.");
                } else {
                    for (p, keys) in &peer_summaries {
                        println!("Peer: {}", sanitize_terminal_text(p, false));
                        if keys.is_empty() {
                            if let Some(decs) = decisions.get(p) {
                                for (fp, rec) in decs {
                                    println!(
                                        "  - {} [{:?}] ({})",
                                        sanitize_terminal_text(&short_fp(fp), false),
                                        rec.decision,
                                        sanitize_terminal_text(&rec.decided_at, false)
                                    );
                                }
                            }
                        } else {
                            print_peer_key_table(keys);
                        }
                    }
                }
            }
            Ok(())
        }
        TrustCommand::Verify {
            peer_jid,
            fingerprint,
        } => {
            let (mut runtime, bare) = open_offline_runtime(&saved, overrides, data_dir).await?;
            let val = runtime
                .dispatch(CoreCommand::SetKeyTrust {
                    account_jid: bare,
                    peer_jid: peer_jid.clone(),
                    fingerprint: fingerprint.clone(),
                    trust: TrustAction::Verified,
                })
                .await
                .map_err(|e| anyhow!("{e}"))?;
            if cli.json {
                print_json(&json!({ "ok": true, "result": val }))?;
            } else {
                println!(
                    "Verified key {} for {} (seal={})",
                    sanitize_terminal_text(&short_fp(fingerprint), false),
                    sanitize_terminal_text(&canonical_bare_jid(peer_jid), false),
                    sanitize_terminal_text(
                        val["verdict"]["status"].as_str().unwrap_or("unknown"),
                        false
                    )
                );
            }
            Ok(())
        }
        TrustCommand::Distrust {
            peer_jid,
            fingerprint,
        } => {
            let (mut runtime, bare) = open_offline_runtime(&saved, overrides, data_dir).await?;
            let val = runtime
                .dispatch(CoreCommand::SetKeyTrust {
                    account_jid: bare,
                    peer_jid: peer_jid.clone(),
                    fingerprint: fingerprint.clone(),
                    trust: TrustAction::Distrusted,
                })
                .await
                .map_err(|e| anyhow!("{e}"))?;
            if cli.json {
                print_json(&json!({ "ok": true, "result": val }))?;
            } else {
                println!(
                    "Distrusted key {} for {} (seal={})",
                    sanitize_terminal_text(&short_fp(fingerprint), false),
                    sanitize_terminal_text(&canonical_bare_jid(peer_jid), false),
                    sanitize_terminal_text(
                        val["verdict"]["status"].as_str().unwrap_or("unknown"),
                        false
                    )
                );
            }
            Ok(())
        }
        TrustCommand::SealStatus => {
            let (mut runtime, bare) = open_offline_runtime(&saved, overrides, data_dir).await?;
            let val = runtime
                .dispatch(CoreCommand::GetTrustState {
                    account_jid: bare,
                    peer_jid: None,
                })
                .await
                .map_err(|e| anyhow!("{e}"))?;
            if cli.json {
                print_json(&json!({ "ok": true, "trust": val }))?;
            } else {
                println!(
                    "Seal status: {}",
                    sanitize_terminal_text(
                        val["verdict"]["status"].as_str().unwrap_or("unknown"),
                        false
                    )
                );
                if let Some(details) = val["verdict"]["details"].as_array() {
                    for d in details {
                        if let Some(s) = d.as_str() {
                            println!("  ! {}", sanitize_terminal_text(s, false));
                        }
                    }
                }
            }
            Ok(())
        }
        TrustCommand::Sync { push } => {
            let (mut runtime, bare) = open_online_runtime(&saved, overrides, data_dir).await?;
            let res = runtime
                .dispatch(CoreCommand::SyncVerifications {
                    account_jid: bare.clone(),
                    push: *push,
                })
                .await
                .map_err(|e| anyhow!("{e}"));
            disconnect_cleanly(&mut runtime, &bare).await;
            let val = res?;
            if cli.json {
                print_json(&json!({ "ok": true, "sync": val }))?;
            } else if *push {
                println!(
                    "Pushed verification sets to PEP (syncVersion={}).",
                    val["syncVersion"].as_i64().unwrap_or(0)
                );
            } else {
                println!(
                    "Verification sync result: {}",
                    sanitize_terminal_text(&serde_json::to_string_pretty(&val)?, true)
                );
            }
            Ok(())
        }
    }
}

// -----------------------------------------------------------------------------
// upload
// -----------------------------------------------------------------------------

async fn cmd_upload(
    cli: &Cli,
    data_dir: &Path,
    overrides: &ConnectionOverrides,
    args: &UploadArgs,
) -> Result<()> {
    let (_reg, saved) = resolve_active_account(cli, data_dir)?;
    let bytes = read_regular_upload_file_bounded(&args.file, DEFAULT_MEDIA_MAX_BYTES)?;
    let filename = args
        .file
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("upload.bin")
        .to_owned();
    let content_type = guess_content_type(&filename).to_owned();
    let data_base64 = B64.encode(&bytes);

    let (mut runtime, bare) = open_online_runtime(&saved, overrides, data_dir).await?;
    if args.muc {
        if let Some(ref to) = args.to {
            let room_bare = canonical_bare_jid(to);
            if let Err(err) =
                join_muc_for_cli_action(&mut runtime, &bare, &room_bare, None, args.encrypt).await
            {
                disconnect_cleanly(&mut runtime, &bare).await;
                return Err(err);
            }
        }
    }
    let upload_res = runtime
        .dispatch(CoreCommand::UploadFile {
            account_jid: bare.clone(),
            upload_service_jid: args.service.clone(),
            filename,
            content_type,
            data_base64,
            encrypt_aesgcm: args.encrypt,
        })
        .await
        .map_err(|e| anyhow!("{e}"));

    let upload_val = match upload_res {
        Ok(v) => v,
        Err(err) => {
            disconnect_cleanly(&mut runtime, &bare).await;
            return Err(err);
        }
    };
    let uploaded: UploadFileResult = match serde_json::from_value(upload_val.clone()) {
        Ok(u) => u,
        Err(err) => {
            disconnect_cleanly(&mut runtime, &bare).await;
            return Err(anyhow!("parse upload response: {err}"));
        }
    };

    let mut sent_msg: Option<Value> = None;
    let mut send_err: Option<anyhow::Error> = None;
    if let Some(ref to) = args.to {
        let to_bare = canonical_bare_jid(to);
        if args.encrypt && !args.muc {
            if let Err(err) = runtime
                .dispatch(CoreCommand::DiscoverPeerKeys {
                    account_jid: bare.clone(),
                    peer_jid: to_bare.clone(),
                })
                .await
            {
                tracing::warn!("peer key discovery for {to_bare} returned: {err}");
            }
        }
        let att = AttachmentRecord {
            url: uploaded.url.clone(),
            media_type: Some(uploaded.media_type.clone()),
            name: Some(uploaded.filename.clone()),
            size: Some(uploaded.size),
            aesgcm_url: uploaded.aesgcm_url.clone(),
            ..AttachmentRecord::default()
        };
        let msg_res = runtime
            .dispatch(CoreCommand::SendMessage {
                account_jid: bare.clone(),
                to: to_bare,
                body: String::new(),
                is_groupchat: args.muc,
                encrypt: args.encrypt,
                reply_to: None,
                reply_fallback_author: None,
                reply_fallback_body: None,
                reply_from_encrypted: false,
                attachments: vec![att],
                forwarded: None,
                references: Vec::new(),
                mention_all: false,
                thread: None,
                allow_pqc_downgrade: false,
                existing_id: None,
            })
            .await
            .map_err(|e| anyhow!("{e}"));
        match msg_res {
            Ok(v) => {
                flush_briefly(&mut runtime, &bare, Duration::from_millis(400)).await;
                sent_msg = Some(v);
            }
            Err(err) => {
                send_err = Some(err);
            }
        }
    }

    disconnect_cleanly(&mut runtime, &bare).await;
    if let Some(err) = send_err {
        return Err(err);
    }

    if cli.json {
        print_json(&json!({
            "ok": true,
            "upload": upload_val,
            "message": sent_msg,
        }))?;
    } else {
        println!(
            "Uploaded {} ({} bytes, {}):",
            sanitize_terminal_text(&uploaded.filename, false),
            uploaded.size,
            sanitize_terminal_text(&uploaded.media_type, false),
        );
        if let Some(ref aes) = uploaded.aesgcm_url {
            println!("  aesgcm URL: {}", sanitize_terminal_text(aes, false));
        }
        println!("  HTTPS URL : {}", sanitize_terminal_text(&uploaded.url, false));
        if let Some(ref to) = args.to {
            println!("  Sent to   : {}", sanitize_terminal_text(to, false));
        }
    }
    Ok(())
}

fn guess_content_type(filename: &str) -> &'static str {
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".gif") {
        "image/gif"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".avif") {
        "image/avif"
    } else if lower.ends_with(".mp4") {
        "video/mp4"
    } else if lower.ends_with(".webm") {
        "video/webm"
    } else if lower.ends_with(".ogg") || lower.ends_with(".opus") {
        "audio/ogg"
    } else if lower.ends_with(".mp3") {
        "audio/mpeg"
    } else if lower.ends_with(".pdf") {
        "application/pdf"
    } else if lower.ends_with(".txt") || lower.ends_with(".md") {
        "text/plain"
    } else if lower.ends_with(".json") {
        "application/json"
    } else {
        "application/octet-stream"
    }
}

// -----------------------------------------------------------------------------
// download (offline local message lookup + HTTPS / XEP-0454 aesgcm:// fetch)
// -----------------------------------------------------------------------------

async fn cmd_download(cli: &Cli, data_dir: &Path, args: &DownloadArgs) -> Result<()> {
    let (_reg, saved) = resolve_active_account(cli, data_dir)?;
    let bare = saved.jid.clone();

    let max_bytes = args.max_mb.saturating_mul(1024 * 1024);
    if max_bytes == 0 {
        bail!("--max-mb must be at least 1");
    }

    let store = SqliteAccountStore::open_in_dir(data_dir, &bare)
        .map_err(|e| anyhow!("open SQLite store for {bare}: {e}"))?;

    let mut message = store
        .get_message(&args.message_id)
        .await
        .map_err(|e| anyhow!("look up message '{}': {e}", args.message_id))?;

    // Fallback: search by server stanza ID across known conversations.
    if message.is_none() {
        let convs = store
            .list_conversations()
            .await
            .map_err(|e| anyhow!("list conversations for {bare}: {e}"))?;
        for conv in convs {
            if let Some(found) = store
                .get_message_by_stanza_id(&conv.jid, &args.message_id)
                .await
                .map_err(|e| anyhow!("look up stanza '{}': {e}", args.message_id))?
            {
                message = Some(found);
                break;
            }
        }
    }

    let msg = message.ok_or_else(|| {
        anyhow!(
            "message '{}' not found in local SQLite store for {}",
            args.message_id,
            bare
        )
    })?;

    if msg.attachments.is_empty() {
        bail!("message '{}' has no attachments", msg.id);
    }

    let att = msg.attachments.get(args.index).ok_or_else(|| {
        anyhow!(
            "attachment index {} out of range (message '{}' has {} attachment(s))",
            args.index,
            msg.id,
            msg.attachments.len()
        )
    })?;

    let cache_dir = media_cache_dir(data_dir);
    let downloaded =
        download_attachment_to_output(att, args.output.as_deref(), &cache_dir, max_bytes).await?;

    if args.open {
        open_in_system_viewer(&downloaded.path)?;
    }

    if cli.json {
        print_json(&json!({
            "ok": true,
            "accountJid": bare,
            "messageId": msg.id,
            "index": args.index,
            "path": downloaded.path.display().to_string(),
            "filename": downloaded.filename,
            "bytes": downloaded.bytes,
            "decryptedAesgcm": downloaded.decrypted_aesgcm,
            "fromCache": downloaded.from_cache,
            "mediaType": downloaded.media_type,
            "opened": args.open,
        }))?;
    } else {
        let mode_label = match (downloaded.decrypted_aesgcm, downloaded.from_cache) {
            (true, true) => "decrypted aesgcm, cached",
            (true, false) => "decrypted aesgcm",
            (false, true) => "cached",
            (false, false) => "https",
        };
        println!(
            "Saved ({mode_label}): {}",
            sanitize_terminal_text(&downloaded.path.display().to_string(), false)
        );
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// sync
// -----------------------------------------------------------------------------

async fn cmd_sync(cli: &Cli, data_dir: &Path, overrides: &ConnectionOverrides) -> Result<()> {
    let (_reg, saved) = resolve_active_account(cli, data_dir)?;
    let (mut runtime, bare) = open_online_runtime(&saved, overrides, data_dir).await?;

    // Drain Phase-B background bootstrap tasks (roster/bookmarks/peer keys/MAM) before snapshotting.
    if let Ok(sess) = runtime.account_mut(&bare) {
        let _ = sess.flush_background_bootstrap().await;
    }

    // Pull verification sets (best-effort if server doesn't have one yet).
    let verification_sync = runtime
        .dispatch(CoreCommand::SyncVerifications {
            account_jid: bare.clone(),
            push: false,
        })
        .await
        .ok();

    // Pump briefly to collect immediate post-connect pushes.
    flush_briefly(&mut runtime, &bare, Duration::from_millis(500)).await;

    let snap_res: Result<_> = async {
        let snap = runtime
            .snapshot(Some(&bare), 0)
            .await
            .map_err(|e| anyhow!("{e}"))?;
        snap.accounts
            .first()
            .ok_or_else(|| anyhow!("missing snapshot for {bare}"))
            .cloned()
    }
    .await;

    disconnect_cleanly(&mut runtime, &bare).await;
    let acc_snap = snap_res?;

    let payload = json!({
        "ok": true,
        "accountJid": acc_snap.account_jid,
        "boundJid": acc_snap.bound_jid,
        "conversationsCount": acc_snap.conversations.len(),
        "unreadTotal": acc_snap.unread_total,
        "rosterCount": acc_snap.roster.len(),
        "bookmarksCount": acc_snap.bookmarks.len(),
        "verificationSync": verification_sync,
        "openpgp": acc_snap.openpgp,
    });

    if cli.json {
        print_json(&payload)?;
    } else {
        println!(
            "Synced {} (bound={})",
            sanitize_terminal_text(&acc_snap.account_jid, false),
            sanitize_terminal_text(acc_snap.bound_jid.as_deref().unwrap_or("-"), false),
        );
        println!(
            "  Conversations: {} ({} unread) | Roster: {} | Bookmarks: {}",
            acc_snap.conversations.len(),
            acc_snap.unread_total,
            acc_snap.roster.len(),
            acc_snap.bookmarks.len()
        );
        print_openpgp_summary(&acc_snap.openpgp);
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// export (CLI-only plaintext history & attachment exporter)
// -----------------------------------------------------------------------------

async fn cmd_export(
    cli: &Cli,
    data_dir: &Path,
    overrides: &ConnectionOverrides,
    args: &ExportArgs,
) -> Result<()> {
    let (_reg, saved) = resolve_active_account(cli, data_dir)?;
    let bare = saved.jid.clone();

    let format = ExportFormat::from_str(&args.format).map_err(|e| anyhow!("{e}"))?;
    let since = args
        .since
        .as_deref()
        .map(|s| parse_flexible_datetime(s, false))
        .transpose()?;
    let until = args
        .until
        .as_deref()
        .map(|s| parse_flexible_datetime(s, true))
        .transpose()?;

    if args.download_attachments && args.output.is_none() && args.attachments_dir.is_none() {
        bail!(
            "--download-attachments requires either --output <PATH> or --attachments-dir <PATH>"
        );
    }

    if args.sync_mam {
        let (mut runtime, online_bare) = open_online_runtime(&saved, overrides, data_dir).await?;
        let start_iso = since.map(|d| d.to_rfc3339_opts(SecondsFormat::Secs, true));
        let end_iso = until.map(|d| d.to_rfc3339_opts(SecondsFormat::Secs, true));
        let mam_limit = args
            .limit
            .map(|l| l.min(u32::MAX as usize) as u32)
            .unwrap_or(200);

        let exact_targets: Vec<String> = args
            .chats
            .iter()
            .filter(|c| !c.contains('*') && c.contains('@'))
            .map(|c| canonical_bare_jid(c))
            .collect();

        if exact_targets.is_empty() {
            let _ = fetch_mam_paginated(
                &mut runtime,
                &online_bare,
                None,
                None,
                start_iso,
                end_iso,
                mam_limit,
            )
            .await;
        } else {
            for target in exact_targets {
                let _ = fetch_mam_paginated(
                    &mut runtime,
                    &online_bare,
                    None,
                    Some(target),
                    start_iso.clone(),
                    end_iso.clone(),
                    mam_limit,
                )
                .await;
            }
        }
        disconnect_cleanly(&mut runtime, &online_bare).await;
    }

    let filter = ExportFilter {
        conversations: args.chats.clone(),
        since,
        until,
        include_retracted: args.include_retracted,
        include_attachments_meta: true,
        download_attachments: args.download_attachments,
        attachments_dir: args.attachments_dir.clone(),
        max_attachment_bytes: args.max_attachment_mb.saturating_mul(1024 * 1024),
        allow_insecure_http: args.allow_insecure_http,
        limit: args.limit,
    };

    let store = SqliteAccountStore::open_in_dir(data_dir, &bare)
        .map_err(|e| anyhow!("open SQLite store for {bare}: {e}"))?;

    if let Some(ref out_path) = args.output {
        let summary = export_messages_to_file(&store, &bare, &filter, format, out_path)
            .await
            .map_err(|e| anyhow!("{e}"))?;
        if cli.json {
            print_json(&json!({ "ok": true, "summary": summary }))?;
        } else {
            println!(
                "Exported {} messages across {} conversation(s) as {} -> {} (mode 0600)",
                summary.messages_exported,
                summary.conversations_exported,
                format.as_str(),
                sanitize_terminal_text(&out_path.display().to_string(), false)
            );
            if summary.attachments_downloaded > 0 || summary.attachments_failed > 0 {
                println!(
                    "  Attachments: {} downloaded ({} decrypted from aesgcm://), {} failed",
                    summary.attachments_downloaded,
                    summary.attachments_decrypted,
                    summary.attachments_failed
                );
            }
        }
    } else {
        let (rendered, _summary) = export_messages_to_string(&store, &bare, &filter, format)
            .await
            .map_err(|e| anyhow!("{e}"))?;
        let output_text = if io::stdout().is_terminal() {
            sanitize_terminal_text(&rendered, true)
        } else {
            rendered
        };
        let mut out = io::stdout().lock();
        out.write_all(output_text.as_bytes())?;
        if !output_text.ends_with('\n') {
            writeln!(out)?;
        }
        out.flush()?;
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Formatting helpers
// -----------------------------------------------------------------------------

fn short_fp(fp: &str) -> String {
    let char_count = fp.chars().count();
    if char_count <= 16 {
        fp.to_owned()
    } else {
        let head: String = fp.chars().take(8).collect();
        let tail: String = fp.chars().skip(char_count - 8).collect();
        format!("{head}…{tail}")
    }
}

fn format_ts_short(ms: i64) -> String {
    Utc.timestamp_millis_opt(ms)
        .single()
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| "1970-01-01 00:00:00".into())
}

fn format_security_badge(msg: &MessageRecord) -> &'static str {
    match msg.security.as_ref() {
        None => "[plain]",
        Some(sec) => {
            if sec.notes.iter().any(|n| {
                n == OUTER_SIGNATURE_NOTE
                    || n.contains("outside encryption layer")
                    || n.contains("outer-signature")
            }) {
                "[!DANGER:outer-sig]"
            } else if sec.decrypted_with_pqc {
                match sec.trust {
                    MessageTrust::Verified => "[PQC✓]",
                    MessageTrust::Tofu | MessageTrust::Introduced => "[PQC~]",
                    MessageTrust::Untrusted | MessageTrust::Rejected => "[!PQC-UNTRUSTED]",
                    MessageTrust::Plaintext => "[plain]",
                }
            } else {
                match sec.trust {
                    MessageTrust::Verified => "[OX✓]",
                    MessageTrust::Tofu | MessageTrust::Introduced => "[OX~]",
                    MessageTrust::Untrusted | MessageTrust::Rejected => "[!UNTRUSTED]",
                    MessageTrust::Plaintext => "[plain]",
                }
            }
        }
    }
}

/// Recursively mask non-empty `"password"` fields in JSON values rendered for human CLI output.
fn mask_json_passwords(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if k == "password" && v.as_str().is_some_and(|s| !s.is_empty()) {
                    out.insert(k.clone(), Value::String("<redacted>".to_owned()));
                } else {
                    out.insert(k.clone(), mask_json_passwords(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(mask_json_passwords).collect()),
        other => other.clone(),
    }
}

/// Safely read a regular file up to `max_bytes`, rejecting FIFOs/directories/devices and
/// enforcing a strict `Read::take(max_bytes + 1)` cap to eliminate TOCTOU and unbounded reads.
fn read_regular_upload_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let pre_meta = fs::metadata(path)
        .with_context(|| format!("inspect upload file {}", path.display()))?;
    if !pre_meta.is_file() {
        bail!("upload path is not a regular file: {}", path.display());
    }
    let file = fs::File::open(path)
        .with_context(|| format!("open upload file {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("stat opened upload file {}", path.display()))?;
    if !meta.is_file() {
        bail!("upload path is not a regular file: {}", path.display());
    }
    if meta.len() > max_bytes as u64 {
        bail!(
            "upload file {} ({} bytes) exceeds {} byte limit",
            path.display(),
            meta.len(),
            max_bytes
        );
    }
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read upload file {}", path.display()))?;
    if bytes.len() > max_bytes {
        bail!(
            "upload file {} exceeds {} byte limit",
            path.display(),
            max_bytes
        );
    }
    Ok(bytes)
}

fn print_openpgp_summary(status: &OpenPgpAccountStatus) {
    if let Some(ref pk) = status.primary_key {
        let pqc_label = if pk.is_post_quantum { "PQC" } else { "Classical" };
        println!(
            "  OpenPGP   : v{} {} ({} / {})",
            pk.version,
            pqc_label,
            sanitize_terminal_text(&pk.primary_algorithm, false),
            sanitize_terminal_text(&pk.encryption_algorithms.join(", "), false)
        );
        println!("  Fpr       : {}", sanitize_terminal_text(&pk.fingerprint, false));
        println!(
            "  Secondary : {} archived key(s) | Published: {}",
            status.secondary_keys.len(),
            status.published_on_server
        );
    } else {
        println!("  OpenPGP   : no primary key (run `yakyu keys generate --publish`)");
    }
    let seal_icon = match status.trust_verdict.status {
        TrustStateStatus::Sealed => "OK (sealed)",
        TrustStateStatus::Uninitialized => "uninitialized",
        TrustStateStatus::PendingSeal => "pending-seal",
        TrustStateStatus::AwaitingKey => "awaiting-key",
        TrustStateStatus::Compromised => "COMPROMISED!",
    };
    println!(
        "  TrustSeal : {seal_icon} | PQC-pinned peers: {}",
        status.pqc_pinned_peers.len()
    );
}

fn print_peer_key_table(keys: &[PeerKeySummary]) {
    for k in keys {
        let pqc = if k.is_post_quantum { "PQC" } else { "classical" };
        let active = if k.is_active { "active" } else { "inactive" };
        println!(
            "  - {} [v{} {} {}] standing={:?} used={} ({})",
            sanitize_terminal_text(&k.fingerprint, false),
            k.version,
            pqc,
            active,
            k.standing.trust,
            k.standing.used,
            sanitize_terminal_text(&k.primary_algorithm, false)
        );
    }
}

fn print_message_list(messages: &[MessageRecord]) {
    if messages.is_empty() {
        println!("(no messages)");
        return;
    }
    for m in messages {
        let ts = format_ts_short(m.timestamp_ms);
        let sender = sanitize_terminal_text(
            m.sender_nick.as_deref().unwrap_or(&m.sender_jid),
            false,
        );
        let badge = format_security_badge(m);
        let body = if m.retracted {
            "[retracted]".to_owned()
        } else {
            sanitize_terminal_text(&m.body, true)
        };
        println!(
            "[{ts}] ({}) <{sender}> {badge} {body}",
            sanitize_terminal_text(&m.conversation_jid, false)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};
    use yakyu_store::{ConversationKind, ConversationRecord, DeliveryState, MessageSecurity};

    fn unique_temp_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "yakyu-cli-cmd-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn offline_export_command_writes_filtered_markdown_0600() {
        let dir = unique_temp_dir("export");
        let account = "alice@example.com";

        let mut reg = AccountRegistry::default();
        reg.upsert(SavedAccount::new(account), true);
        reg.save(&dir).unwrap();

        let store = SqliteAccountStore::open_in_dir(&dir, account).unwrap();
        store
            .upsert_conversation(&ConversationRecord {
                account_jid: account.into(),
                jid: "bob@example.com".into(),
                kind: ConversationKind::Chat,
                name: Some("Bob".into()),
                avatar_hash: None,
                last_message_id: Some("m2".into()),
                last_message_preview: Some("Inside range".into()),
                last_message_at: Some(1_764_806_400_000),
                unread_count: 0,
                mention_count: 0,
                pinned: false,
                muted: false,
                archived: false,
                room_require_openpgp: false,
                draft_text: None,
            })
            .await
            .unwrap();

        // Message 1: 2026-11-20T00:00:00Z (outside --since 2026-12-01)
        let ts_early = parse_flexible_datetime("2026-11-20T00:00:00Z", false)
            .unwrap()
            .timestamp_millis();
        // Message 2: 2026-12-03T10:00:00Z (inside range)
        let ts_mid = parse_flexible_datetime("2026-12-03T10:00:00Z", false)
            .unwrap()
            .timestamp_millis();

        store
            .upsert_message(&MessageRecord {
                id: "m1".into(),
                account_jid: account.into(),
                conversation_jid: "bob@example.com".into(),
                stanza_id: Some("s1".into()),
                origin_id: None,
                sender_jid: "bob@example.com".into(),
                sender_nick: None,
                occupant_id: None,
                outgoing: false,
                body: "Too early".into(),
                timestamp_ms: ts_early,
                edited_at_ms: None,
                retracted: false,
                reply_to_id: None,
                reply_to_sender: None,
                attachments: Vec::new(),
                reactions: Vec::new(),
                security: None,
                delivery_state: DeliveryState::Delivered,
                raw_xml: None,
                extras: None,
            })
            .await
            .unwrap();

        store
            .upsert_message(&MessageRecord {
                id: "m2".into(),
                account_jid: account.into(),
                conversation_jid: "bob@example.com".into(),
                stanza_id: Some("s2".into()),
                origin_id: None,
                sender_jid: "bob@example.com".into(),
                sender_nick: None,
                occupant_id: None,
                outgoing: false,
                body: "Hello post-quantum export!".into(),
                timestamp_ms: ts_mid,
                edited_at_ms: None,
                retracted: false,
                reply_to_id: None,
                reply_to_sender: None,
                attachments: Vec::new(),
                reactions: Vec::new(),
                security: Some(MessageSecurity {
                    protocol_id: "openpgp".into(),
                    trust: MessageTrust::Verified,
                    fingerprint: Some("ABCD".into()),
                    notes: Vec::new(),
                    decrypted_with_pqc: true,
                }),
                delivery_state: DeliveryState::Delivered,
                raw_xml: None,
                extras: None,
            })
            .await
            .unwrap();

        let out_file = dir.join("bob-history.md");
        let cli = Cli {
            data_dir: Some(dir.clone()),
            account: None,
            json: false,
            host: None,
            port: None,
            ws_url: None,
            tls_insecure: false,
            password_stdin: false,
            password: None,
            verbose: false,
            command: None,
        };
        let export_args = ExportArgs {
            chats: vec!["bob@example.com".into()],
            since: Some("2026-12-01".into()),
            until: Some("2026-12-07".into()),
            format: "markdown".into(),
            output: Some(out_file.clone()),
            sync_mam: false,
            download_attachments: false,
            attachments_dir: None,
            max_attachment_mb: 100,
            allow_insecure_http: false,
            include_retracted: false,
            limit: None,
        };

        cmd_export(&cli, &dir, &ConnectionOverrides::default(), &export_args)
            .await
            .expect("offline export succeeds");

        let rendered = fs::read_to_string(&out_file).unwrap();
        assert!(rendered.contains("Hello post-quantum export!"));
        assert!(!rendered.contains("Too early"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(&out_file).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn format_security_badge_detects_outer_signature_note_and_raw_body_fallback() {
        let mut msg = MessageRecord {
            id: "m-outer".into(),
            account_jid: "alice@example.com".into(),
            conversation_jid: "bob@example.com".into(),
            stanza_id: None,
            origin_id: None,
            sender_jid: "bob@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: false,
            body: "spoofed".into(),
            timestamp_ms: 1_764_806_400_000,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: Vec::new(),
            reactions: Vec::new(),
            security: Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Untrusted,
                fingerprint: None,
                notes: vec![OUTER_SIGNATURE_NOTE.to_string()],
                decrypted_with_pqc: false,
            }),
            delivery_state: DeliveryState::Delivered,
            raw_xml: Some("<message><openpgp>RAW</openpgp></message>".into()),
            extras: None,
        };

        assert_eq!(format_security_badge(&msg), "[!DANGER:outer-sig]");
        assert_eq!(
            raw_or_redacted_body(&msg),
            "<message><openpgp>RAW</openpgp></message>"
        );
        msg.raw_xml = None;
        assert!(raw_or_redacted_body(&msg).contains("--decrypt=false"));

        // P1-10: char-safe short_fp must NEVER panic on multi-byte UTF-8 input!
        let cjk = "这是一个非常长的中文指纹测试字符串超过十六个字符";
        let shortened = short_fp(cjk);
        assert_eq!(shortened.chars().count(), 17); // 8 + '…' + 8
    }

    #[test]
    fn mask_json_passwords_and_bounded_upload_file_reader_enforce_limits() {
        let bookmarks = json!({
            "bookmarks": [
                { "roomJid": "sec@muc.example.com", "nick": "alice", "password": "room-secret-pw" },
                { "roomJid": "pub@muc.example.com", "nick": "alice", "password": null }
            ]
        });
        let masked = mask_json_passwords(&bookmarks);
        let rendered = serde_json::to_string_pretty(&masked).unwrap();
        assert!(!rendered.contains("room-secret-pw"));
        assert!(rendered.contains("<redacted>"));
        assert!(rendered.contains("sec@muc.example.com"));

        let dir = unique_temp_dir("bounded-upload");
        // Directory must be rejected as non-regular file
        assert!(read_regular_upload_file_bounded(&dir, 1024).is_err());

        let small = dir.join("ok.txt");
        fs::write(&small, b"hello").unwrap();
        assert_eq!(read_regular_upload_file_bounded(&small, 16).unwrap(), b"hello");

        let big = dir.join("too-big.bin");
        fs::write(&big, vec![0x42u8; 32]).unwrap();
        let err = read_regular_upload_file_bounded(&big, 16).unwrap_err();
        assert!(err.to_string().contains("exceeds 16 byte limit"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn import_secret_with_publish_propagates_publish_failure() {
        let dir = unique_temp_dir("import-secret-publish-err");
        let account = "alice@example.com";
        let saved = SavedAccount::new(account);
        let overrides = ConnectionOverrides::default();

        let key_primary = yakyu_openpgp::generate_key(
            "xmpp:alice@example.com",
            yakyu_openpgp::KeyProfile::V4Cv25519,
        )
        .expect("generate primary key");
        let key_secondary = yakyu_openpgp::generate_key(
            "xmpp:alice@example.com",
            yakyu_openpgp::KeyProfile::V4Cv25519,
        )
        .expect("generate secondary key");

        // 1. Offline runtime is not connected -> ImportSecretKey succeeds locally,
        //    then PublishPublicKey fails; `--publish` MUST return Err instead of silently
        //    reporting `"published": true`.
        let (mut runtime, bare) = open_offline_runtime(&saved, &overrides, &dir)
            .await
            .expect("open offline runtime");
        let err = import_secret_and_maybe_publish(
            &mut runtime,
            &bare,
            key_primary.secret_armored.as_str().to_owned(),
            String::new(),
            false,
            true,
        )
        .await
        .expect_err("PublishPublicKey failure must propagate when --publish is set");
        assert!(
            !err.to_string().is_empty(),
            "publish error must carry a non-empty reason"
        );

        // 2. Without `--publish`, importing the primary key succeeds offline.
        let val = import_secret_and_maybe_publish(
            &mut runtime,
            &bare,
            key_primary.secret_armored.as_str().to_owned(),
            String::new(),
            false,
            false,
        )
        .await
        .expect("import primary without --publish succeeds offline");
        assert_eq!(
            val["fingerprint"].as_str(),
            Some(key_primary.fingerprint.as_str())
        );

        // 3. Importing a secondary key does not publish even when `publish == true`.
        let sec_val = import_secret_and_maybe_publish(
            &mut runtime,
            &bare,
            key_secondary.secret_armored.as_str().to_owned(),
            String::new(),
            true,
            true,
        )
        .await
        .expect("secondary key import skips PublishPublicKey and succeeds");
        assert_eq!(
            sec_val["fingerprint"].as_str(),
            Some(key_secondary.fingerprint.as_str())
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
