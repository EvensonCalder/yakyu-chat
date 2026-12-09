// @scope.file tauri.xmpp_proxy.ownership
// @hash sha256:59e4aa3f80adbd4e
// Manage generation-scoped XMPP proxy lifetimes per webview document via the global ProxyRegistry and page_lifecycle Tauri plugin. Retires stale listeners on navigation, startup recovery, or app shutdown so orphaned sockets from prior pages cannot leak or race.

use super::{ProxyEventTarget, ProxyStartResult, XmppProxy};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex as SyncMutex};
use tls_trust_policy::Minimum;
use tokio::sync::Mutex;

pub(super) static PROXIES: LazyLock<ProxyRegistry> = LazyLock::new(ProxyRegistry::default);

#[derive(PartialEq)]
enum Recovery {
    #[cfg(any(target_os = "macos", test))]
    ClosingTransports,
    AwaitingDocument,
}

#[derive(Default)]
struct Page {
    generation: u64,
    recovery: Option<Recovery>,
    shutting_down: bool,
}

impl Page {
    fn document_started(&mut self) {
        self.generation += 1;
        if self.recovery == Some(Recovery::AwaitingDocument) {
            self.recovery = None;
        }
    }

    #[cfg(any(target_os = "macos", test))]
    fn transports_closed(&mut self, retired_generation: u64) {
        self.recovery = if self.generation == retired_generation {
            Some(Recovery::AwaitingDocument)
        } else {
            None
        };
    }

    fn validate_start(&self, generation: u64) -> Result<(), String> {
        if self.generation != generation {
            return Err("Proxy operation belongs to a retired page".to_owned());
        }
        if self.recovery.is_some() {
            return Err("Page connection is retiring for startup recovery".to_owned());
        }
        if self.shutting_down {
            return Err("App is shutting down".to_owned());
        }
        Ok(())
    }
}

#[derive(Default)]
struct PageListeners {
    generation: u64,
    owners: HashMap<String, XmppProxy>,
}

impl PageListeners {
    async fn stop_owner(&mut self, owner_id: &str) -> Result<(), String> {
        if let Some(proxy) = self.owners.get_mut(owner_id) {
            proxy.stop().await?;
            self.owners.remove(owner_id);
        }
        Ok(())
    }

    async fn stop_all(&mut self) -> Result<(), String> {
        let results =
            futures_util::future::join_all(self.owners.values_mut().map(XmppProxy::stop)).await;
        self.owners.retain(|_, proxy| proxy.task.is_some());
        results.into_iter().collect::<Result<(), _>>()
    }

    async fn retire_before(&mut self, generation: u64) -> Result<(), String> {
        if self.generation < generation {
            self.stop_all().await?;
            self.generation = generation;
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct ProxyRegistry {
    page: SyncMutex<Page>,
    listeners: Mutex<PageListeners>,
}

impl ProxyRegistry {
    pub(super) fn generation(&self) -> u64 {
        self.page.lock().unwrap().generation
    }

    pub(super) async fn start(
        &self,
        generation: u64,
        owner_id: String,
        server: String,
        minimum: Minimum,
        app: Option<tauri::AppHandle>,
    ) -> Result<ProxyStartResult, String> {
        let mut listeners = self.listeners.lock().await;
        self.page.lock().unwrap().validate_start(generation)?;
        listeners.retire_before(generation).await?;

        if let Some(proxy) = listeners.owners.get(&owner_id) {
            if proxy.is_running_for(&server, minimum) {
                self.page.lock().unwrap().validate_start(generation)?;
                return Ok(ProxyStartResult {
                    url: proxy.ws_url.clone(),
                });
            }
        }

        if let Err(error) = listeners.stop_owner(&owner_id).await {
            if minimum != Minimum::None {
                return Err(format!(
                    "Previous XMPP proxy could not be stopped before applying minimum connection level: {error}"
                ));
            }
            return Err(error);
        }
        self.page.lock().unwrap().validate_start(generation)?;
        let target = app.map(|app| ProxyEventTarget {
            app,
            owner_id: owner_id.clone(),
        });
        let mut proxy = XmppProxy::new(target);
        let started = proxy.start(server, minimum).await?;
        listeners.owners.insert(owner_id, proxy);
        self.page.lock().unwrap().validate_start(generation)?;
        Ok(started)
    }

    pub(super) async fn stop(&self, generation: u64, owner_id: &str) -> Result<(), String> {
        let mut listeners = self.listeners.lock().await;
        if self.generation() != generation || listeners.generation != generation {
            return Ok(());
        }
        listeners.stop_owner(owner_id).await
    }

    #[cfg(any(not(any(target_os = "android", target_os = "ios")), test))]
    pub(super) async fn shutdown(&self) -> Result<(), String> {
        let mut listeners = self.listeners.lock().await;
        self.page.lock().unwrap().shutting_down = true;
        listeners.stop_all().await
    }

    #[cfg(any(target_os = "macos", test))]
    async fn retire_for_reload(&self, generation: u64) -> Result<(), String> {
        let mut listeners = self.listeners.lock().await;
        {
            let mut page = self.page.lock().unwrap();
            if page.generation != generation {
                return Err("Proxy retirement belongs to a retired page".to_owned());
            }
            page.recovery = Some(Recovery::ClosingTransports);
        }
        listeners.stop_all().await?;
        self.page.lock().unwrap().transports_closed(generation);
        Ok(())
    }

    async fn retire_previous_page(&self) -> Result<(), String> {
        let mut listeners = self.listeners.lock().await;
        listeners.retire_before(self.generation()).await
    }
}

pub(crate) fn page_lifecycle<R: tauri::Runtime>() -> tauri::plugin::TauriPlugin<R> {
    tauri::plugin::Builder::new("xmpp-proxy-page")
        .on_page_load(|webview, payload| {
            if webview.label() == "main"
                && payload.event() == tauri::webview::PageLoadEvent::Started
            {
                PROXIES.page.lock().unwrap().document_started();
                tauri::async_runtime::spawn(async {
                    if let Err(error) = PROXIES.retire_previous_page().await {
                        tracing::warn!(%error, "Failed to retire previous document's XMPP proxies");
                    }
                });
            }
        })
        .build()
}

#[cfg(target_os = "macos")]
pub(crate) fn page_generation() -> u64 {
    PROXIES.generation()
}

#[cfg(target_os = "macos")]
pub(crate) async fn retire_for_page_reload(generation: u64) -> Result<(), String> {
    PROXIES.retire_for_reload(generation).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use std::time::Duration;
    use tokio::time::timeout;
    use tokio_tungstenite::connect_async;
    use tokio_tungstenite::tungstenite::{http::StatusCode, Error, Message};

    const SERVER: &str = "tcp://127.0.0.1:9";

    async fn start(registry: &ProxyRegistry, generation: u64, owner: &str) -> String {
        registry
            .start(generation, owner.into(), SERVER.into(), Minimum::None, None)
            .await
            .unwrap()
            .url
    }

    async fn assert_closed(url: &str) {
        assert!(timeout(Duration::from_secs(2), connect_async(url))
            .await
            .unwrap()
            .is_err());
    }

    #[tokio::test]
    async fn same_server_listeners_are_isolated_and_only_the_owner_reuses_one() {
        let registry = ProxyRegistry::default();
        let generation = registry.generation();
        let first = start(&registry, generation, "first").await;
        let second = start(&registry, generation, "second").await;
        assert_ne!(
            first.rsplit_once('/').unwrap().0,
            second.rsplit_once('/').unwrap().0
        );
        assert_eq!(start(&registry, generation, "first").await, first);

        let (mut first_socket, _) = connect_async(&first).await.unwrap();
        let (mut second_socket, _) = connect_async(&second).await.unwrap();
        registry.stop(generation, "unknown").await.unwrap();
        assert_eq!(start(&registry, generation, "first").await, first);
        registry.stop(generation, "first").await.unwrap();
        assert!(timeout(Duration::from_secs(2), first_socket.next())
            .await
            .unwrap()
            .is_none_or(|frame| frame.is_err()));
        assert_closed(&first).await;
        assert_eq!(start(&registry, generation, "second").await, second);
        second_socket
            .send(Message::Ping("alive".into()))
            .await
            .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(2), second_socket.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap(),
            Message::Pong("alive".into())
        );
        registry.shutdown().await.unwrap();
        assert_closed(&second).await;
        assert!(registry
            .start(generation, "second".into(), SERVER.into(), Minimum::None, None)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn replacing_one_owner_rejects_its_old_session_path_and_keeps_the_other() {
        let registry = ProxyRegistry::default();
        let generation = registry.generation();
        let first = start(&registry, generation, "first").await;
        let second = start(&registry, generation, "second").await;
        let replacement = registry
            .start(
                generation,
                "first".into(),
                "tcp://127.0.0.1:7".into(),
                Minimum::None,
                None,
            )
            .await
            .unwrap()
            .url;
        let (replacement_authority, replacement_path) = replacement.rsplit_once('/').unwrap();

        for wrong_path in [
            first.rsplit_once('/').unwrap().1,
            second.rsplit_once('/').unwrap().1,
            "",
        ] {
            assert_ne!(replacement_path, wrong_path);
            let result = connect_async(format!("{replacement_authority}/{wrong_path}")).await;
            assert!(
                matches!(result, Err(Error::Http(response)) if response.status() == StatusCode::NOT_FOUND)
            );
        }
        connect_async(&replacement).await.unwrap();
        assert_eq!(start(&registry, generation, "second").await, second);
        connect_async(&second).await.unwrap();
        registry.shutdown().await.unwrap();
    }

    #[test]
    fn new_document_before_transport_join_does_not_release_reconnects() {
        let mut page = Page {
            recovery: Some(Recovery::ClosingTransports),
            ..Page::default()
        };
        let retired_generation = page.generation;
        page.document_started();
        assert!(page.validate_start(page.generation).is_err());
        page.transports_closed(retired_generation);
        assert!(page.validate_start(page.generation).is_ok());
    }

    #[tokio::test]
    async fn recovery_joins_all_owners_and_rejects_operations_from_the_retired_page() {
        let registry = ProxyRegistry::default();
        let retired_generation = registry.generation();
        let first = start(&registry, retired_generation, "first").await;
        let second = start(&registry, retired_generation, "second").await;
        registry
            .retire_for_reload(retired_generation)
            .await
            .unwrap();
        assert_closed(&first).await;
        assert_closed(&second).await;
        assert!(registry
            .start(
                retired_generation,
                "first".into(),
                SERVER.into(),
                Minimum::None,
                None,
            )
            .await
            .unwrap_err()
            .contains("retiring"));

        registry.page.lock().unwrap().document_started();
        let generation = registry.generation();
        let replacement = start(&registry, generation, "first").await;
        assert!(registry
            .start(
                retired_generation,
                "first".into(),
                SERVER.into(),
                Minimum::None,
                None,
            )
            .await
            .unwrap_err()
            .contains("retired page"));
        assert!(registry
            .retire_for_reload(retired_generation)
            .await
            .is_err());
        registry.stop(retired_generation, "first").await.unwrap();
        assert_eq!(start(&registry, generation, "first").await, replacement);
        registry.stop(generation, "first").await.unwrap();
    }

    #[tokio::test]
    async fn normal_navigation_retires_listeners_even_without_a_new_start() {
        let registry = ProxyRegistry::default();
        let url = start(&registry, registry.generation(), "first").await;
        registry.page.lock().unwrap().document_started();
        registry.retire_previous_page().await.unwrap();
        assert_closed(&url).await;
    }
}
