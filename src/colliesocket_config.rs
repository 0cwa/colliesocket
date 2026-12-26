use directories::ProjectDirs;
use figment::{providers::Env, Figment};
use std::{env, ffi::OsString, path::PathBuf};

/// Merge `COLLIESOCKET_*` environment configuration on top of the
/// backwards-compatible `MOLLY_*` prefix.
pub(crate) fn merge_env(figment: Figment) -> Figment {
    figment.merge(Env::prefixed("COLLIESOCKET_").ignore(&["conf"]))
}

/// Resolve an explicit configuration file path from `COLLIESOCKET_CONF`.
/// The caller falls back to `MOLLY_CONF` when this returns `None`.
pub(crate) fn env_config_path() -> Option<PathBuf> {
    env_config_path_from(env::var_os("COLLIESOCKET_CONF"))
}

fn env_config_path_from(colliesocket_conf: Option<OsString>) -> Option<PathBuf> {
    colliesocket_conf.map(PathBuf::from)
}

/// CollieSocket default config file locations checked ahead of the
/// backwards-compatible MollySocket fallback paths.
pub(crate) fn default_config_candidates() -> Vec<PathBuf> {
    let mut paths = Vec::new();

    if let Some(proj_dirs) = ProjectDirs::from("org", "0cwa", "colliesocket") {
        paths.push(proj_dirs.config_dir().join("config.toml"));
    }
    paths.push(PathBuf::from("./colliesocket.toml"));
    if cfg!(target_os = "linux") {
        paths.push(PathBuf::from("/etc/colliesocket/config.toml"));
    }

    paths
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde::Deserialize;
    use std::sync::Mutex;

    pub(crate) static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvGuard {
        saved: Vec<(&'static str, Option<OsString>)>,
    }

    impl EnvGuard {
        fn set(pairs: &[(&'static str, Option<&str>)]) -> Self {
            let mut saved = Vec::with_capacity(pairs.len());
            for (key, value) in pairs {
                saved.push((*key, env::var_os(key)));
                match value {
                    Some(v) => env::set_var(key, v),
                    None => env::remove_var(key),
                }
            }
            Self { saved }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (key, value) in self.saved.drain(..).rev() {
                match value {
                    Some(v) => env::set_var(key, v),
                    None => env::remove_var(key),
                }
            }
        }
    }

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    struct TestSettings {
        host: String,
        port: u16,
        db: String,
    }

    #[test]
    fn colliesocket_env_overrides_molly_env() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::set(&[
            ("MOLLY_HOST", Some("127.0.0.2")),
            ("MOLLY_PORT", Some("8020")),
            ("MOLLY_DB", Some("/var/lib/mollysocket/mollysocket.db")),
            ("COLLIESOCKET_HOST", Some("127.0.0.1")),
            ("COLLIESOCKET_PORT", None),
            (
                "COLLIESOCKET_DB",
                Some("/var/lib/colliesocket/colliesocket.db"),
            ),
        ]);

        let figment = Figment::new().merge(Env::prefixed("MOLLY_").ignore(&["conf"]));
        let settings: TestSettings = merge_env(figment).extract().unwrap();
        assert_eq!(
            settings,
            TestSettings {
                host: String::from("127.0.0.1"),
                port: 8020,
                db: String::from("/var/lib/colliesocket/colliesocket.db"),
            }
        );
    }

    #[test]
    fn molly_env_remains_supported_when_colliesocket_env_is_unset() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::set(&[
            ("MOLLY_HOST", Some("127.0.0.3")),
            ("MOLLY_PORT", Some("9090")),
            ("MOLLY_DB", Some("/var/lib/mollysocket/ms.db")),
            ("COLLIESOCKET_HOST", None),
            ("COLLIESOCKET_PORT", None),
            ("COLLIESOCKET_DB", None),
        ]);

        let figment = Figment::new().merge(Env::prefixed("MOLLY_").ignore(&["conf"]));
        let settings: TestSettings = merge_env(figment).extract().unwrap();
        assert_eq!(
            settings,
            TestSettings {
                host: String::from("127.0.0.3"),
                port: 9090,
                db: String::from("/var/lib/mollysocket/ms.db"),
            }
        );
    }

    #[test]
    fn colliesocket_conf_env_parses_when_present() {
        assert_eq!(
            env_config_path_from(Some(OsString::from("/etc/colliesocket/conf.toml"))),
            Some(PathBuf::from("/etc/colliesocket/conf.toml"))
        );
        assert_eq!(env_config_path_from(None), None);
    }

    #[test]
    fn default_config_candidates_include_colliesocket_paths() {
        let candidates = default_config_candidates();
        assert!(candidates.contains(&PathBuf::from("./colliesocket.toml")));
        if cfg!(target_os = "linux") {
            assert!(candidates.contains(&PathBuf::from("/etc/colliesocket/config.toml")));
        }
    }
}
