//! Host-set application identity.
//!
//! The core is shared with the CyberNeurova desktop app and copied into CN
//! Security. Local namespaces must not collide when both run on one machine:
//! data/config/cache/log directories, the OS keyring service, environment
//! variables, the browser bridge, and the per-project directory.
//!
//! The **default is exactly the CyberNeurova Desktop identity**, so the copied
//! desktop behavior is unchanged. A product host calls [`set_identity`] at
//! startup with its own [`AppIdentity`]; nothing here hardcodes one product.
//!
//! The OAuth client is part of it: each product signs in with its own
//! registered client, so consent screens, chat labels and revocation never
//! mix between products. The API base and model ids are shared server
//! contracts and are NOT part of this.

use std::sync::RwLock;

/// One host application's local namespaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppIdentity {
    /// Stable lowercase id (`cyberneurova`, `cnsecurity`).
    pub app_id: &'static str,
    /// Customer-facing name used in logs and UI-facing text.
    pub display_name: &'static str,
    /// Home-directory dot folder (`~/.cyberneurova`, `~/.cnsecurity`).
    pub home_dir_name: &'static str,
    /// Application component for `directories::ProjectDirs` on Windows/Linux.
    pub data_dir_application: &'static str,
    /// Folder name under the OS config dir.
    pub config_dir_name: &'static str,
    /// Folder name under the OS cache dir.
    pub cache_dir_name: &'static str,
    /// Folder name under the local data dir for logs.
    pub logs_dir_name: &'static str,
    /// OS keyring service identifier.
    pub keyring_service: &'static str,
    /// User-agent prefix (`CyberNeurova-Desktop`, `CNSecurity`).
    pub user_agent_prefix: &'static str,
    /// Environment-variable prefix (`CYBERNEUROVA`, `CN`).
    pub env_prefix: &'static str,
    /// Default browser-bridge port.
    pub bridge_port: u16,
    /// Native-messaging host name prefix.
    pub native_host_prefix: &'static str,
    /// Per-project directory (`<repo>/.neurova`, `<repo>/.cnsecurity`).
    pub project_dir: &'static str,
    /// The public OAuth client this product signs in with (PKCE, no secret;
    /// public by design, so it may ship in an open-source binary).
    pub oauth_client_id: &'static str,
    /// The scopes that client asks for at sign-in.
    pub oauth_scopes: &'static [&'static str],
    /// Where this product's update manifests live
    /// (`<base>/updates/{platform}/{channel}.json`). Each product has its own,
    /// so one product's manifest can never offer another product's installer.
    pub update_base: &'static str,
    /// The only hosts this product's installers may be downloaded from.
    pub update_hosts: &'static [&'static str],
    /// The page a person downloads this product from by hand.
    pub downloads_page: &'static str,
}

impl AppIdentity {
    /// The identity this core has always used. Do not change: it keeps the
    /// copied CyberNeurova Desktop data/session exactly where it is.
    pub const fn cyberneurova() -> Self {
        Self {
            app_id: "cyberneurova",
            display_name: "CyberNeurova",
            home_dir_name: ".cyberneurova",
            data_dir_application: "CyberNeurova",
            config_dir_name: "cyberneurova",
            cache_dir_name: "cyberneurova",
            logs_dir_name: "CyberNeurova",
            keyring_service: "ai.cyberneurova.CyberNeurova",
            user_agent_prefix: "CyberNeurova-Desktop",
            env_prefix: "CYBERNEUROVA",
            bridge_port: 8787,
            native_host_prefix: "cyberneurova-browser-",
            project_dir: ".neurova",
            oauth_client_id: crate::auth::config::CLIENT_ID,
            oauth_scopes: crate::auth::config::SCOPES,
            update_base: crate::auth::config::AUTH_BASE_URL,
            update_hosts: &["chat.cyberneurova.ai", "cyberneurova.ai"],
            downloads_page: "https://chat.cyberneurova.ai/downloads",
        }
    }

    /// What an update signature for this product starts with
    /// (`cyberneurova-update-v1`, `cnsecurity-update-v1`): a signature made for
    /// one product never verifies for another, even under the same key.
    pub fn update_signature_prefix(&self) -> String {
        format!("{}-update-v1", self.app_id)
    }

    /// This host's variable name for `suffix`. A non-default identity also falls
    /// back to the old `CYBERNEUROVA_*` name during migration.
    pub fn env_name(&self, suffix: &str) -> String {
        format!("{}_{suffix}", self.env_prefix)
    }

    pub fn env(&self, suffix: &str) -> Option<String> {
        std::env::var(self.env_name(suffix)).ok().or_else(|| {
            (self.app_id != "cyberneurova")
                .then(|| std::env::var(format!("CYBERNEUROVA_{suffix}")).ok())
                .flatten()
        })
    }
}

static CURRENT: RwLock<Option<AppIdentity>> = RwLock::new(None);

/// The host identity, or the CyberNeurova default when the host has not set one.
pub fn identity() -> AppIdentity {
    CURRENT
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .unwrap_or_else(AppIdentity::cyberneurova)
}

/// Set this process's app identity. Call once at host startup, before any path,
/// keyring, or browser-bridge use.
pub fn set_identity(id: AppIdentity) {
    *CURRENT.write().unwrap_or_else(|e| e.into_inner()) = Some(id);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_is_the_desktop_namespace() {
        let id = AppIdentity::cyberneurova();
        assert_eq!(id.app_id, "cyberneurova");
        assert_eq!(id.home_dir_name, ".cyberneurova");
        assert_eq!(id.keyring_service, "ai.cyberneurova.CyberNeurova");
        assert_eq!(id.bridge_port, 8787);
        assert_eq!(id.env_name("BRIDGE_PORT"), "CYBERNEUROVA_BRIDGE_PORT");
    }

    #[test]
    fn a_product_identity_has_its_own_names() {
        let id = AppIdentity {
            app_id: "cnsecurity",
            display_name: "CN Security",
            home_dir_name: ".cnsecurity",
            data_dir_application: "CNSecurity",
            config_dir_name: "cnsecurity",
            cache_dir_name: "cnsecurity",
            logs_dir_name: "CNSecurity",
            keyring_service: "ai.cnsecurity.CNSecurity",
            user_agent_prefix: "CNSecurity",
            env_prefix: "CN",
            bridge_port: 8788,
            native_host_prefix: "cnsecurity-browser-",
            project_dir: ".cnsecurity",
            oauth_client_id: "cnsecurity_desktop",
            oauth_scopes: &["profile"],
            update_base: "https://cnsecurity.cyberneurova.ai",
            update_hosts: &["cnsecurity.cyberneurova.ai"],
            downloads_page: "https://cnsecurity.cyberneurova.ai/downloads",
        };
        assert_eq!(id.env_name("BRIDGE_PORT"), "CN_BRIDGE_PORT");
        assert_ne!(id.home_dir_name, AppIdentity::cyberneurova().home_dir_name);
        assert_ne!(id.keyring_service, AppIdentity::cyberneurova().keyring_service);
        assert_ne!(id.oauth_client_id, AppIdentity::cyberneurova().oauth_client_id);
        assert_ne!(id.update_base, AppIdentity::cyberneurova().update_base);
        assert_ne!(id.update_signature_prefix(), AppIdentity::cyberneurova().update_signature_prefix());
    }

    /// CyberNeurova Desktop's update path, hosts and signature stay exactly as
    /// its published releases expect.
    #[test]
    fn the_desktop_update_identity_is_unchanged() {
        let id = AppIdentity::cyberneurova();
        assert_eq!(id.update_base, "https://cyberneurova.ai");
        assert_eq!(id.update_hosts, &["chat.cyberneurova.ai", "cyberneurova.ai"]);
        assert_eq!(id.update_signature_prefix(), "cyberneurova-update-v1");
    }
}
