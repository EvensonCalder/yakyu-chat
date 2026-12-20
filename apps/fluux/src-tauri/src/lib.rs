// @scope.file tauri.lib
// @hash sha256:72c9ce3e71a0dc6e
// @ref default tauri.core_host sha256:a7ed772665c855ea
// @ref default tauri.android.keyboard_insets sha256:f9c1f7e8fa825215
// @ref default tauri.native_storage sha256:25787ad873c49d8f
// @ref default tauri.openpgp sha256:6cfb749dad08fb74
// @ref default tauri.tls sha256:151429214fd011fd
// @ref default tauri.xmpp_proxy.mod sha256:c3ee9a39f4a24a06
// Mobile Tauri entry point for iOS and Android, wiring the shared native XMPP proxy, TLS provider, Sequoia-PGP OpenPGP backend, and mobile-safe plugins. On iOS it also initializes keychain-backed storage and prewarms the remembered account's key at launch; on Android it registers the native keyboard-insets plugin and app-sandboxed OpenPGP storage.

//! Mobile host with the shared native XMPP proxy and mobile-safe plugins.
#![cfg(any(target_os = "ios", target_os = "android"))]

mod core_host;
#[cfg(target_os = "ios")]
mod credential_account;
#[cfg(target_os = "ios")]
mod credentials;
#[cfg(target_os = "ios")]
mod download;
#[cfg(target_os = "ios")]
mod streaming_gcm;
#[cfg(target_os = "ios")]
mod invoke_headers;
#[cfg(target_os = "ios")]
mod ios_keychain;
#[cfg(target_os = "ios")]
#[path = "ios/notification_previews.rs"]
mod ios_notification_previews;
mod keychain_refusal;
#[cfg(target_os = "ios")]
mod link_preview;
#[cfg(target_os = "ios")]
mod native_storage;
mod openpgp;
mod openpgp_backup;
mod openpgp_storage;
mod tls;
#[cfg(target_os = "ios")]
mod upload;
mod xmpp_proxy;

#[cfg(target_os = "android")]
struct KeyboardInsets<R: tauri::Runtime>(tauri::plugin::PluginHandle<R>);

// Android consumes the IME inset before the page sees a resize. New documents also need
// the native state when a still-visible keyboard causes no further inset change.
#[cfg(target_os = "android")]
fn keyboard_insets<R: tauri::Runtime>() -> tauri::plugin::TauriPlugin<R> {
    use tauri::Manager;
    tauri::plugin::Builder::new("keyboard-insets")
        .setup(|app, api| {
            app.manage(KeyboardInsets(api.register_android_plugin(
                "com.processone.fluux.keyboard",
                "KeyboardInsetsPlugin",
            )?));
            Ok(())
        })
        .on_page_load(|webview, payload| {
            if payload.event() != tauri::webview::PageLoadEvent::Finished {
                return;
            }
            let handle = webview.state::<KeyboardInsets<R>>().0.clone();
            tauri::async_runtime::spawn(async move {
                if let Err(error) = handle.run_mobile_plugin_async::<()>("refresh", ()).await {
                    tracing::warn!("Could not refresh keyboard insets: {error}");
                }
            });
        })
        .build()
}

/// Keys live in the app data directory (unlocked by keychain on iOS, or
/// app-sandboxed file storage on Android). On iOS the remembered account's key
/// starts unlocking at launch so the Argon2id cost overlaps XMPP login.
fn setup_openpgp(app: &mut tauri::App) {
    use std::sync::Arc;
    use tauri::Manager;

    let data_dir = match app.path().app_data_dir() {
        Ok(dir) => dir,
        Err(e) => {
            tracing::warn!("openpgp: could not resolve app data dir ({e}); persisted keys will not survive restart");
            std::env::temp_dir().join("fluux-openpgp-ephemeral")
        }
    };
    let state = Arc::new(openpgp::OpenpgpState::new(data_dir));
    app.manage(state);
}

/// Keeps the localStorage keys the webview may lose in the app data
/// directory. Without a data directory the commands stay unmanaged and the
/// app keeps those keys in the webview.
#[cfg(target_os = "ios")]
fn setup_native_storage(app: &mut tauri::App) {
    use std::sync::Arc;
    use tauri::Manager;

    match app.path().app_data_dir() {
        Ok(dir) => {
            app.manage(Arc::new(native_storage::NativeStorage::open(
                dir.join(native_storage::FILE_NAME),
            )));
        }
        Err(e) => tracing::warn!("native storage: could not resolve app data dir ({e})"),
    }
}

/// Initialize the unified pure-Rust `yakyu-core` runtime host for mobile sessions,
/// sharing the existing `<app_data>/openpgp` key vault & OS keychain for zero-migration continuity.
fn setup_core_host(app: &mut tauri::App) {
    use std::sync::Arc;
    use tauri::Manager;

    let app_data_dir = match app.path().app_data_dir() {
        Ok(dir) => dir,
        Err(e) => {
            tracing::warn!("yakyu-core: could not resolve app data dir ({e}); using ephemeral temp storage");
            std::env::temp_dir().join("fluux-openpgp-ephemeral")
        }
    };
    let core_data_dir = app_data_dir.join("yakyu-core");
    let host = Arc::new(core_host::YakyuCoreHost::new(core_data_dir, app_data_dir));
    host.start_background_tasks(app.handle().clone());
    app.manage(Arc::clone(&host));

    // Boot-time prewarm on iOS: warm OS TLS root certificates AND unlock
    // `YakyuCoreHost`'s `TauriKeyVaultBackend` once in the background (matching desktop `main.rs`).
    #[cfg(target_os = "ios")]
    {
        let prewarm_host = Arc::clone(&host);
        tauri::async_runtime::spawn_blocking(move || {
            use credentials::SecretStore;
            let jid = ios_keychain::IosKeychain.get("last_user").ok().flatten();
            prewarm_host.prewarm_startup_caches(jid.as_deref());
        });
    }
}

#[tauri::mobile_entry_point]
pub fn run() {
    tls::init_crypto_provider();
    xmpp_proxy::set_dangerous_insecure_tls(false);
    let builder = tauri::Builder::default().plugin(xmpp_proxy::page_lifecycle());
    #[cfg(target_os = "android")]
    let builder = builder
        .plugin(keyboard_insets())
        .setup(|app| {
            setup_openpgp(app);
            setup_core_host(app);
            Ok(())
        });
    #[cfg(target_os = "ios")]
    let builder = builder
        .plugin(tauri_plugin_push::init())
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_http::init())
        .plugin(tauri_plugin_deep_link::init())
        .plugin(tauri_plugin_share_sheet::init())
        .plugin(tauri_plugin_background_task::init())
        .plugin(tauri_plugin_ios_feedback::init())
        .plugin(tauri_plugin_widgets::init())
        .setup(|app| {
            setup_native_storage(app);
            setup_openpgp(app);
            setup_core_host(app);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            xmpp_proxy::commands::xmpp_proxy_page_generation,
            xmpp_proxy::commands::start_xmpp_proxy,
            xmpp_proxy::commands::get_xmpp_tls_status,
            xmpp_proxy::commands::stop_xmpp_proxy,
            credentials::commands::save_credentials,
            credentials::commands::get_credentials,
            credentials::commands::delete_credentials,
            credentials::commands::get_secret,
            credentials::commands::set_secret,
            credentials::commands::delete_secret,
            native_storage::commands::native_storage_load,
            native_storage::commands::native_storage_apply,
            openpgp::openpgp_ensure_key,
            openpgp::openpgp_prewarm,
            openpgp::openpgp_encrypt,
            openpgp::openpgp_decrypt,
            ios_notification_previews::ios_notification_preview_material,
            ios_notification_previews::ios_notification_preview_provision,
            ios_notification_previews::ios_notification_preview_invalidate,
            openpgp::openpgp_fingerprint,
            openpgp::openpgp_validate_cert,
            openpgp::openpgp_forget_account,
            openpgp::openpgp_has_persisted_key,
            openpgp::openpgp_keychain_retry_available,
            openpgp::openpgp_retry_keychain_access,
            openpgp::openpgp_backup_encrypt,
            openpgp::openpgp_backup_encrypt_single_key,
            openpgp::openpgp_backup_import,
            openpgp::openpgp_backup_import_all,
            openpgp::openpgp_backup_import_selected,
            openpgp::openpgp_rotate_encryption_subkey,
            openpgp::openpgp_list_decrypt_only_keys,
            openpgp::openpgp_import_decrypt_only_keys,
            openpgp::openpgp_remove_decrypt_only_key,
            openpgp::openpgp_upgrade_to_pqc,
            openpgp::openpgp_promote_decrypt_only_key,
            openpgp::openpgp_delete_primary_key_promoting_secondary,
            openpgp::openpgp_rotate_primary_key,
            upload::upload_file,
            upload::upload_file_from_path,
            upload::cancel_upload,
            download::download_file,
            download::download_file_to_path,
            link_preview::fetch_url_metadata,
            core_host::yakyu_core_dispatch,
            core_host::yakyu_core_snapshot,
            core_host::yakyu_core_webview_ready,
            core_host::yakyu_core_idle_status,
            core_host::get_certificate_review,
            core_host::trust_certificate,
            core_host::withdraw_certificate_review,
            core_host::get_trusted_certificate,
            core_host::forget_trusted_certificate
        ]);
    #[cfg(target_os = "android")]
    let builder = builder.invoke_handler(tauri::generate_handler![
        xmpp_proxy::commands::xmpp_proxy_page_generation,
        xmpp_proxy::commands::start_xmpp_proxy,
        xmpp_proxy::commands::get_xmpp_tls_status,
        xmpp_proxy::commands::stop_xmpp_proxy,
        openpgp::openpgp_ensure_key,
        openpgp::openpgp_prewarm,
        openpgp::openpgp_encrypt,
        openpgp::openpgp_decrypt,
        openpgp::openpgp_fingerprint,
        openpgp::openpgp_validate_cert,
        openpgp::openpgp_forget_account,
        openpgp::openpgp_has_persisted_key,
        openpgp::openpgp_keychain_retry_available,
        openpgp::openpgp_retry_keychain_access,
        openpgp::openpgp_backup_encrypt,
        openpgp::openpgp_backup_encrypt_single_key,
        openpgp::openpgp_backup_import,
        openpgp::openpgp_backup_import_all,
        openpgp::openpgp_backup_import_selected,
        openpgp::openpgp_rotate_encryption_subkey,
        openpgp::openpgp_list_decrypt_only_keys,
        openpgp::openpgp_import_decrypt_only_keys,
        openpgp::openpgp_remove_decrypt_only_key,
        openpgp::openpgp_upgrade_to_pqc,
        openpgp::openpgp_promote_decrypt_only_key,
        openpgp::openpgp_delete_primary_key_promoting_secondary,
        openpgp::openpgp_rotate_primary_key,
        core_host::yakyu_core_dispatch,
        core_host::yakyu_core_snapshot,
        core_host::yakyu_core_webview_ready,
        core_host::yakyu_core_idle_status,
        core_host::get_certificate_review,
        core_host::trust_certificate,
        core_host::withdraw_certificate_review,
        core_host::get_trusted_certificate,
        core_host::forget_trusted_certificate
    ]);
    builder
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_os::init())
        .plugin(tauri_plugin_share_inbox::init())
        .plugin(tauri_plugin_opener::init())
        .run(tauri::generate_context!())
        .expect("error while running the mobile application");
}
