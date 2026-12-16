use crate::tunnel::AccountTunnel;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

struct RouterState {
    port_map: HashMap<u16, AccountTunnel>,
    account_map: HashMap<String, AccountTunnel>,
    best_account_id: Option<String>,
}

#[derive(Clone)]
pub struct ProxyRouter {
    pub base_port: u16,
    state: Arc<RwLock<RouterState>>,
}

impl ProxyRouter {
    pub fn new(base_port: u16) -> Self {
        Self {
            base_port,
            state: Arc::new(RwLock::new(RouterState {
                port_map: HashMap::new(),
                account_map: HashMap::new(),
                best_account_id: None,
            })),
        }
    }

    pub async fn register_tunnel(&self, port: u16, tunnel: AccountTunnel) {
        let mut state = self.state.write().await;
        state.port_map.insert(port, tunnel.clone());
        state.account_map.insert(tunnel.account_id.clone(), tunnel);
    }

    pub async fn unregister_account(&self, account_id: &str) {
        let mut state = self.state.write().await;
        state.account_map.remove(account_id);
        state.port_map.retain(|_, t| t.account_id != account_id);
        if state.best_account_id.as_deref() == Some(account_id) {
            state.best_account_id = None;
        }
    }

    pub async fn set_best_account(&self, account_id: Option<String>) {
        self.state.write().await.best_account_id = account_id;
    }

    pub async fn get_best_account_id(&self) -> Option<String> {
        self.state.read().await.best_account_id.clone()
    }

    pub async fn get_tunnel_for_port(&self, port: u16) -> Option<AccountTunnel> {
        let state = self.state.read().await;
        if port == self.base_port {
            if let Some(ref best_id) = state.best_account_id {
                if let Some(t) = state.account_map.get(best_id) {
                    return Some(t.clone());
                }
            }
            return state.account_map.values().next().cloned();
        }

        state.port_map.get(&port).cloned()
    }

    pub async fn list_ports(&self) -> Vec<u16> {
        let state = self.state.read().await;
        let mut ports: Vec<u16> = state.port_map.keys().copied().collect();
        ports.sort_unstable();
        ports
    }
}
