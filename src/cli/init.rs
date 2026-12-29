//! Zero-friction, fail-closed bootstrap for CollieSocket config, VAPID key,
//! state directory, and optional systemd user service.
use clap::Args;
use directories::ProjectDirs;
use figment::{
    providers::{Env, Format, Toml},
    Figment,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    env, fs,
    path::{Component, Path, PathBuf},
};

#[derive(Args, Debug, Clone)]
pub struct InitArgs {
    /// Directory for config.toml and vapid.key (default: platform config dir)
    #[arg(long, value_name = "DIR")]
    pub config_dir: Option<PathBuf>,

    /// Directory for colliesocket.db (default: platform data dir)
    #[arg(long, value_name = "DIR")]
    pub state_dir: Option<PathBuf>,

    /// Loopback readiness port written to a newly created config.toml
    #[arg(long, default_value_t = 8021)]
    pub ready_port: u16,

    /// Write ~/.config/systemd/user/colliesocket.service if absent
    #[arg(long)]
    pub systemd_user: bool,

    /// Reload systemd user daemon, enable/start the service, and verify readiness
    #[arg(long, requires = "systemd_user")]
    pub enable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ItemOutcome {
    Created,
    Kept,
}

#[derive(Debug, Default, Deserialize)]
struct EffectiveConfig {
    db: Option<String>,
    vapid_key_file: Option<String>,
    vapid_privkey: Option<String>,
    ready_port: Option<u16>,
}

pub async fn run(args: &InitArgs, cli_config: Option<&Path>) -> Result<Value, &'static str> {
    if args.ready_port == 0 {
        return Err("invalid_configuration");
    }

    let (config_dir, config_file) = resolve_config_paths(args.config_dir.as_deref(), cli_config)?;
    let state_dir = resolve_state_dir(args.state_dir.as_deref())?;
    let default_vapid_key_file = config_dir.join("vapid.key");
    let default_db_file = state_dir.join("colliesocket.db");

    let env_overrides = read_env_overrides()?;
    let planned_db_file = match &env_overrides.db {
        Some(db) => resolve_server_db_path(db)?,
        None => default_db_file.clone(),
    };
    let planned_state_dir = planned_db_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or("invalid_path")?
        .to_path_buf();
    let planned_vapid_file = match &env_overrides.vapid_key_file {
        Some(kp) => resolve_absolute_path(Path::new(kp))?,
        None => default_vapid_key_file.clone(),
    };

    validate_toml_path(&config_dir)?;
    validate_toml_path(&config_file)?;
    validate_toml_path(&planned_state_dir)?;
    validate_toml_path(&planned_vapid_file)?;
    validate_toml_path(&planned_db_file)?;

    // Validate systemd unit inputs before touching the filesystem.
    let systemd_plan = if args.systemd_user {
        let systemd_dir = systemd_user_dir()?;
        let unit_path = systemd_dir.join("colliesocket.service");
        let exe = env::current_exe()
            .and_then(fs::canonicalize)
            .map_err(|_| "invalid_path")?;
        let exe_str = exe.to_str().ok_or("invalid_path")?;
        let conf_str = config_file.to_str().ok_or("invalid_path")?;
        let unit_content = render_systemd_user_unit(exe_str, conf_str)?;
        Some((systemd_dir, unit_path, unit_content))
    } else {
        None
    };

    // Normalize existing ancestors so symlink aliases, equal paths, and file-ancestor
    // collisions (including env-selected DB/VAPID paths) are caught before creating anything.
    check_no_path_collisions(
        &[&config_dir, &state_dir, &planned_state_dir],
        &[
            &config_file,
            &default_vapid_key_file,
            &planned_vapid_file,
            &planned_db_file,
        ],
        systemd_plan
            .as_ref()
            .map(|(d, p, _)| (d.as_path(), p.as_path())),
    )?;

    #[cfg(unix)]
    {
        run_unix(
            args,
            &config_dir,
            &config_file,
            &default_vapid_key_file,
            &planned_db_file,
            &env_overrides,
            systemd_plan,
        )
        .await
    }

    #[cfg(not(unix))]
    {
        let _ = (
            args,
            &config_dir,
            &config_file,
            &default_vapid_key_file,
            &planned_db_file,
            &env_overrides,
            systemd_plan,
        );
        Err("unsafe_file")
    }
}

#[cfg(unix)]
async fn run_unix(
    args: &InitArgs,
    config_dir: &Path,
    config_file: &Path,
    default_vapid_key_file: &Path,
    planned_db_file: &Path,
    env_overrides: &EffectiveConfig,
    systemd_plan: Option<(PathBuf, PathBuf, String)>,
) -> Result<Value, &'static str> {
    let mut created: Vec<&'static str> = Vec::new();
    let mut kept: Vec<&'static str> = Vec::new();

    let (config_dir_fd, config_dir_outcome) = ensure_private_dir(config_dir)?;
    match config_dir_outcome {
        ItemOutcome::Created => created.push("config_dir"),
        ItemOutcome::Kept => kept.push("config_dir"),
    }

    let conf_name = file_name_str(config_file)?;
    let config_existed = entry_exists_at(&config_dir_fd, conf_name)?;

    let (effective_state_dir, effective_db, effective_vapid, effective_ready_port, toml_ready_port) =
        if config_existed {
            let toml_only = read_toml_config_at(&config_dir_fd, conf_name)?;
            let existing = read_effective_config_at(&config_dir_fd, conf_name)?;
            kept.push("config_file");

            let eff_db = existing.db.unwrap_or_else(default_server_db);
            if args.systemd_user {
                // Systemd user units do not inherit shell overrides and default WorkingDirectory
                // to $HOME, so the TOML file itself must specify absolute db and vapid_key_file paths.
                if !toml_only
                    .db
                    .as_deref()
                    .is_some_and(|p| Path::new(p).is_absolute())
                {
                    return Err("invalid_configuration");
                }
                if toml_only
                    .vapid_key_file
                    .as_deref()
                    .is_some_and(|p| !Path::new(p).is_absolute())
                {
                    return Err("invalid_configuration");
                }
            }

            let eff_ready_port = existing.ready_port.unwrap_or(8021);
            let svc_toml_port = toml_only.ready_port.unwrap_or(8021);
            if !args.enable && (svc_toml_port == 0 || eff_ready_port == 0) {
                return Err("invalid_configuration");
            }

            let eff_db_path = resolve_server_db_path(&eff_db)?;
            let eff_state_dir = eff_db_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .ok_or("invalid_path")?
                .to_path_buf();

            if let Some((ref sd, ref sp, _)) = systemd_plan {
                let mut kept_files: Vec<&Path> = vec![config_file, &eff_db_path];
                let kept_vapid_buf = existing.vapid_key_file.as_deref().map(PathBuf::from);
                if let Some(ref kv) = kept_vapid_buf {
                    kept_files.push(kv.as_path());
                }
                check_no_path_collisions(
                    &[config_dir, &eff_state_dir],
                    &kept_files,
                    Some((sd.as_path(), sp.as_path())),
                )?;
            }
            if eff_state_dir != config_dir {
                let (sfd, outcome) = ensure_private_dir(&eff_state_dir)?;
                match outcome {
                    ItemOutcome::Created => created.push("state_dir"),
                    ItemOutcome::Kept => kept.push("state_dir"),
                }
                let eff_db_name = file_name_str(&eff_db_path)?;
                if entry_exists_at(&sfd, eff_db_name)? {
                    verify_existing_file_at(&sfd, eff_db_name, 0o600, true)?;
                    kept.push("db");
                }
            } else {
                let eff_db_name = file_name_str(&eff_db_path)?;
                if entry_exists_at(&config_dir_fd, eff_db_name)? {
                    verify_existing_file_at(&config_dir_fd, eff_db_name, 0o600, true)?;
                    kept.push("db");
                }
            }

            let eff_vapid = if let Some(ref key_path) = existing.vapid_key_file {
                let _ = crate::enrollment::read_protected_file(Path::new(key_path), 4096)
                    .map_err(|_| "unsafe_file")?;
                kept.push("vapid_key_file");
                Some(key_path.clone())
            } else {
                None
            };

            (
                eff_state_dir,
                eff_db,
                eff_vapid,
                eff_ready_port,
                svc_toml_port,
            )
        } else {
            let target_state_dir = planned_db_file
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .ok_or("invalid_path")?
                .to_path_buf();

            let state_dir_fd = if target_state_dir == config_dir {
                None
            } else {
                let (fd, outcome) = ensure_private_dir(&target_state_dir)?;
                match outcome {
                    ItemOutcome::Created => created.push("state_dir"),
                    ItemOutcome::Kept => kept.push("state_dir"),
                }
                Some(fd)
            };
            let effective_state_fd = state_dir_fd.as_ref().unwrap_or(&config_dir_fd);

            let target_db_name = file_name_str(planned_db_file)?;
            let db_existed = entry_exists_at(effective_state_fd, target_db_name)?;
            if db_existed {
                verify_existing_file_at(effective_state_fd, target_db_name, 0o600, true)?;
                kept.push("db");
            }

            let env_supplies_vapid =
                env_overrides.vapid_key_file.is_some() || env_overrides.vapid_privkey.is_some();
            let vapid_name = file_name_str(default_vapid_key_file)?;
            let vapid_existed = entry_exists_at(&config_dir_fd, vapid_name)?;
            if db_existed && !vapid_existed && !env_supplies_vapid {
                return Err("invalid_configuration");
            }

            // Persist an inline env VAPID private key into vapid.key (0600) if supplied
            // without vapid_key_file, so config.toml always references a real protected file.
            let written_vapid_path = if let Some(ref key_path) = env_overrides.vapid_key_file {
                let abs_key_path = resolve_absolute_path(Path::new(key_path))?;
                let _ = crate::enrollment::read_protected_file(&abs_key_path, 4096)
                    .map_err(|_| "unsafe_file")?;
                kept.push("vapid_key_file");
                abs_key_path
            } else {
                let vapid_outcome =
                    ensure_file_atomic_at(&config_dir_fd, vapid_name, 0o600, true, || {
                        let mut key = env_overrides
                            .vapid_privkey
                            .clone()
                            .unwrap_or_else(crate::vapid::gen_vapid_key);
                        if !key.ends_with('\n') {
                            key.push('\n');
                        }
                        key.into_bytes()
                    })?;
                if vapid_outcome == ItemOutcome::Kept {
                    if let Some(ref inline_key) = env_overrides.vapid_privkey {
                        let existing_file =
                            open_existing_file_at(&config_dir_fd, vapid_name, 0o600, true)?;
                        let existing_bytes = crate::enrollment::bounded_read(existing_file, 4096)
                            .map_err(|_| "unsafe_file")?;
                        let existing_key = String::from_utf8(existing_bytes)
                            .map_err(|_| "invalid_configuration")?;
                        if existing_key.trim() != inline_key.trim() {
                            return Err("invalid_configuration");
                        }
                    }
                    kept.push("vapid_key_file");
                } else {
                    created.push("vapid_key_file");
                }
                default_vapid_key_file.to_path_buf()
            };

            let config_content =
                render_config_toml(planned_db_file, &written_vapid_path, args.ready_port)?;
            match ensure_file_atomic_at(&config_dir_fd, conf_name, 0o600, true, || {
                config_content.into_bytes()
            })? {
                ItemOutcome::Created => created.push("config_file"),
                ItemOutcome::Kept => kept.push("config_file"),
            }

            let effective = read_effective_config_at(&config_dir_fd, conf_name)?;
            let eff_ready_port = effective.ready_port.unwrap_or(args.ready_port);
            if !args.enable && eff_ready_port == 0 {
                return Err("invalid_configuration");
            }
            let published_db = effective
                .db
                .unwrap_or_else(|| planned_db_file.to_string_lossy().into_owned());
            let published_state_dir = resolve_server_db_path(&published_db)?
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or(target_state_dir);
            (
                published_state_dir,
                published_db,
                effective.vapid_key_file,
                eff_ready_port,
                args.ready_port,
            )
        };

    let mut response = json!({
        "config_dir": config_dir.to_string_lossy(),
        "state_dir": effective_state_dir.to_string_lossy(),
        "config_file": config_file.to_string_lossy(),
        "vapid_key_file": effective_vapid,
        "db": effective_db,
        "ready_port": effective_ready_port,
        "created": created,
        "kept": kept,
    });

    if let Some((systemd_dir, unit_path, unit_content)) = systemd_plan {
        let systemd_dir_fd = ensure_user_owned_non_writable_dir(&systemd_dir)?;
        let unit_name = file_name_str(&unit_path)?;
        let unit_outcome = ensure_file_atomic_at(&systemd_dir_fd, unit_name, 0o644, false, || {
            unit_content.into_bytes()
        })?;
        response["systemd_user_unit"] = json!(unit_path.to_string_lossy());
        match unit_outcome {
            ItemOutcome::Created => {
                if let Some(arr) = response["created"].as_array_mut() {
                    arr.push(json!("systemd_user_unit"));
                }
            }
            ItemOutcome::Kept => {
                if let Some(arr) = response["kept"].as_array_mut() {
                    arr.push(json!("systemd_user_unit"));
                }
            }
        }

        if args.enable {
            let conf_str = config_file.to_str().ok_or("invalid_path")?;
            let probed_port = enable_and_verify_systemd_user(toml_ready_port, conf_str).await?;
            response["ready_port"] = json!(probed_port);
            response["service_enabled"] = json!(true);
            response["ready"] = json!(true);
        }
    }

    Ok(response)
}

fn default_server_db() -> String {
    env::var("STATE_DIRECTORY")
        .ok()
        .as_deref()
        .and_then(|list| list.split(':').find(|dir| Path::new(dir).is_absolute()))
        .map_or_else(
            || String::from("./mollysocket.db"),
            |dir| format!("{dir}/mollysocket.db"),
        )
}

fn resolve_server_db_path(db: &str) -> Result<PathBuf, &'static str> {
    let path = Path::new(db);
    if path.as_os_str().is_empty() {
        return Err("invalid_path");
    }
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        let cwd = env::current_dir().map_err(|_| "invalid_path")?;
        Ok(cwd.join(path))
    }
}

fn resolve_config_paths(
    config_dir_arg: Option<&Path>,
    cli_config: Option<&Path>,
) -> Result<(PathBuf, PathBuf), &'static str> {
    // Precedence: -c > --config-dir > COLLIESOCKET_CONF > MOLLY_CONF > platform default.
    if let Some(conf) = cli_config {
        return split_config_file_path(conf);
    }

    if let Some(dir_arg) = config_dir_arg {
        let dir = resolve_absolute_path(dir_arg)?;
        return Ok((dir.clone(), dir.join("config.toml")));
    }

    if let Some(env_conf) = crate::colliesocket_config::env_config_path() {
        return split_config_file_path(&env_conf);
    }
    if let Some(env_conf) = env::var_os("MOLLY_CONF") {
        return split_config_file_path(&PathBuf::from(env_conf));
    }

    let dir = default_config_dir()?;
    Ok((dir.clone(), dir.join("config.toml")))
}

fn split_config_file_path(conf: &Path) -> Result<(PathBuf, PathBuf), &'static str> {
    let abs_conf = resolve_absolute_path(conf)?;
    let parent = abs_conf
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or("invalid_path")?
        .to_path_buf();
    Ok((parent, abs_conf))
}

fn resolve_state_dir(state_dir_arg: Option<&Path>) -> Result<PathBuf, &'static str> {
    match state_dir_arg {
        Some(path) => resolve_absolute_path(path),
        None => default_state_dir(),
    }
}

fn default_config_dir() -> Result<PathBuf, &'static str> {
    ProjectDirs::from("org", "0cwa", "colliesocket")
        .map(|dirs| dirs.config_dir().to_path_buf())
        .ok_or("invalid_path")
}

fn default_state_dir() -> Result<PathBuf, &'static str> {
    ProjectDirs::from("org", "0cwa", "colliesocket")
        .map(|dirs| dirs.data_local_dir().to_path_buf())
        .ok_or("invalid_path")
}

fn resolve_absolute_path(path: &Path) -> Result<PathBuf, &'static str> {
    if path.as_os_str().is_empty() {
        return Err("invalid_path");
    }
    for component in path.components() {
        if matches!(component, Component::ParentDir) {
            return Err("invalid_path");
        }
    }
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        let cwd = env::current_dir().map_err(|_| "invalid_path")?;
        Ok(cwd.join(path))
    }
}

fn normalize_through_existing_ancestor(path: &Path) -> PathBuf {
    let mut cur = path.to_path_buf();
    let mut tail = Vec::new();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent.to_path_buf();
    }
    let mut base = fs::canonicalize(&cur).unwrap_or(cur);
    for comp in tail.into_iter().rev() {
        base.push(comp);
    }
    base
}

fn check_no_path_collisions(
    raw_dirs: &[&Path],
    raw_files: &[&Path],
    systemd: Option<(&Path, &Path)>,
) -> Result<(), &'static str> {
    let mut dirs: Vec<PathBuf> = raw_dirs
        .iter()
        .map(|p| normalize_through_existing_ancestor(p))
        .collect();
    // Deduplicate identical planned/default file aliases before pairwise checks.
    let mut files: Vec<PathBuf> = Vec::new();
    for p in raw_files {
        let norm = normalize_through_existing_ancestor(p);
        files.push(norm);
    }
    if let Some((sd, sp)) = systemd {
        dirs.push(normalize_through_existing_ancestor(sd));
        files.push(normalize_through_existing_ancestor(sp));
    }

    // Indices: 0=config_file, 1=default_vapid, 2=planned_vapid, 3=planned_db, 4?=unit_path.
    // planned_vapid may equal default_vapid (same slot), all other pairs must be distinct
    // and non-ancestor.
    for i in 0..files.len() {
        for j in (i + 1)..files.len() {
            if (i == 1 && j == 2) && files[i] == files[j] {
                continue;
            }
            if files[i] == files[j]
                || files[i].starts_with(&files[j])
                || files[j].starts_with(&files[i])
            {
                return Err("invalid_configuration");
            }
        }
    }
    for f in &files {
        for d in &dirs {
            if d == f || d.starts_with(f) {
                return Err("invalid_configuration");
            }
        }
    }
    Ok(())
}

fn validate_toml_path(path: &Path) -> Result<(), &'static str> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        if path.as_os_str().as_bytes().contains(&0) {
            return Err("invalid_path");
        }
    }
    let text = path.to_str().ok_or("invalid_path")?;
    if text.is_empty() || text.chars().any(|c| c.is_control()) {
        return Err("invalid_path");
    }
    Ok(())
}

fn render_config_toml(
    db_file: &Path,
    vapid_key_file: &Path,
    ready_port: u16,
) -> Result<String, &'static str> {
    let db_quoted = serde_json::to_string(db_file.to_str().ok_or("invalid_path")?)
        .map_err(|_| "invalid_path")?;
    let vapid_quoted = serde_json::to_string(vapid_key_file.to_str().ok_or("invalid_path")?)
        .map_err(|_| "invalid_path")?;
    Ok(format!(
        "# Generated by `colliesocket init`\n\
         db = {db_quoted}\n\
         vapid_key_file = {vapid_quoted}\n\
         webserver = false\n\
         ready_port = {ready_port}\n\
         allowed_endpoints = [\"*\"]\n\
         allowed_uuids = [\"*\"]\n"
    ))
}

fn systemd_user_dir() -> Result<PathBuf, &'static str> {
    if let Some(xdg) = env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        let base = PathBuf::from(xdg);
        if base.is_absolute() {
            return Ok(base.join("systemd").join("user"));
        }
    }
    let home = env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or("invalid_path")?;
    Ok(home.join(".config").join("systemd").join("user"))
}

/// Escape a double-quoted systemd value (`Environment=` or `ExecStart=:` with no env expansion).
fn escape_systemd_quoted(value: &str) -> Result<String, &'static str> {
    if value.is_empty() || value.chars().any(|c| c.is_control()) {
        return Err("invalid_path");
    }
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            _ => out.push(ch),
        }
    }
    Ok(out)
}

fn render_systemd_user_unit(exe_path: &str, config_path: &str) -> Result<String, &'static str> {
    let escaped_exe = escape_systemd_quoted(exe_path)?;
    let escaped_conf = escape_systemd_quoted(config_path)?;
    Ok(format!(
        "[Unit]\n\
         Description=CollieSocket encrypted push relay\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         Environment=\"RUST_LOG=info\"\n\
         Environment=\"COLLIESOCKET_CONF={escaped_conf}\"\n\
         ExecStart=:\"{escaped_exe}\" server\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         TimeoutStopSec=5\n\
         UMask=0077\n\
         NoNewPrivileges=yes\n\
         MemoryMax=512M\n\
         TasksMax=64\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    ))
}

#[cfg(unix)]
fn file_name_str(path: &Path) -> Result<&str, &'static str> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && !n.contains('/') && !n.contains('\0'))
        .ok_or("invalid_path")?;
    Ok(name)
}

#[cfg(unix)]
fn cstring_name(name: &str) -> Result<std::ffi::CString, &'static str> {
    std::ffi::CString::new(name).map_err(|_| "invalid_path")
}

#[cfg(unix)]
fn ensure_private_dir(dir: &Path) -> Result<(fs::File, ItemOutcome), &'static str> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::time::{SystemTime, UNIX_EPOCH};

    let parent = dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or("invalid_path")?;
    let leaf = file_name_str(dir)?;
    let c_leaf = cstring_name(leaf)?;

    if !parent.exists() {
        fs::create_dir_all(parent).map_err(|_| "unsafe_file")?;
    }
    let parent_fd = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent)
        .map_err(|_| "unsafe_file")?;
    let parent_meta = parent_fd.metadata().map_err(|_| "unsafe_file")?;
    let uid = unsafe { libc::geteuid() };
    let parent_mode = parent_meta.mode();
    let parent_owner_ok = parent_meta.uid() == uid || parent_meta.uid() == 0;
    // mode_t is u16 on macOS and u32 on Linux.
    #[allow(clippy::unnecessary_cast)]
    let parent_protects_entries =
        (parent_mode & 0o022) == 0 || (parent_mode & (libc::S_ISVTX as u32)) != 0;
    if !parent_meta.is_dir() || !parent_owner_ok || !parent_protects_entries {
        return Err("unsafe_file");
    }

    if entry_exists_at(&parent_fd, leaf)? {
        let fd = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                c_leaf.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err("unsafe_file");
        }
        // SAFETY: fd was returned by openat and is owned by this File.
        let handle = unsafe { fs::File::from_raw_fd(fd) };
        let meta = handle.metadata().map_err(|_| "unsafe_file")?;
        if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o7777 != 0o700 {
            return Err("unsafe_file");
        }
        return Ok((handle, ItemOutcome::Kept));
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(".colliesocket-dir-{}-{nanos}.tmp", std::process::id());
    let c_tmp = cstring_name(&tmp_name)?;

    if unsafe { libc::mkdirat(parent_fd.as_raw_fd(), c_tmp.as_ptr(), 0o700) } != 0 {
        return Err("unsafe_file");
    }
    let tmp_fd = unsafe {
        libc::openat(
            parent_fd.as_raw_fd(),
            c_tmp.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if tmp_fd < 0 {
        let _ =
            unsafe { libc::unlinkat(parent_fd.as_raw_fd(), c_tmp.as_ptr(), libc::AT_REMOVEDIR) };
        return Err("unsafe_file");
    }
    // SAFETY: tmp_fd was returned by openat and is owned by this File.
    let tmp_handle = unsafe { fs::File::from_raw_fd(tmp_fd) };
    let prep = (|| -> Result<(), &'static str> {
        let meta = tmp_handle.metadata().map_err(|_| "unsafe_file")?;
        if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } {
            return Err("unsafe_file");
        }
        if unsafe { libc::fchmod(tmp_handle.as_raw_fd(), 0o700) } != 0 {
            return Err("unsafe_file");
        }
        let meta = tmp_handle.metadata().map_err(|_| "unsafe_file")?;
        if meta.mode() & 0o7777 != 0o700 {
            return Err("unsafe_file");
        }
        Ok(())
    })();
    if let Err(err) = prep {
        drop(tmp_handle);
        let _ =
            unsafe { libc::unlinkat(parent_fd.as_raw_fd(), c_tmp.as_ptr(), libc::AT_REMOVEDIR) };
        return Err(err);
    }

    match publish_no_clobber_at(&parent_fd, &c_tmp, &c_leaf) {
        Ok(()) => Ok((tmp_handle, ItemOutcome::Created)),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            drop(tmp_handle);
            let _ = unsafe {
                libc::unlinkat(parent_fd.as_raw_fd(), c_tmp.as_ptr(), libc::AT_REMOVEDIR)
            };
            let fd = unsafe {
                libc::openat(
                    parent_fd.as_raw_fd(),
                    c_leaf.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err("unsafe_file");
            }
            let handle = unsafe { fs::File::from_raw_fd(fd) };
            let meta = handle.metadata().map_err(|_| "unsafe_file")?;
            if !meta.is_dir()
                || meta.uid() != unsafe { libc::geteuid() }
                || meta.mode() & 0o7777 != 0o700
            {
                return Err("unsafe_file");
            }
            Ok((handle, ItemOutcome::Kept))
        }
        Err(_) => {
            drop(tmp_handle);
            let _ = unsafe {
                libc::unlinkat(parent_fd.as_raw_fd(), c_tmp.as_ptr(), libc::AT_REMOVEDIR)
            };
            Err("unsafe_file")
        }
    }
}

#[cfg(unix)]
fn ensure_user_owned_non_writable_dir(dir: &Path) -> Result<fs::File, &'static str> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|_| "unsafe_file")?;
    }
    let handle = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)
        .map_err(|_| "unsafe_file")?;
    let meta = handle.metadata().map_err(|_| "unsafe_file")?;
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
        return Err("unsafe_file");
    }
    Ok(handle)
}

#[cfg(unix)]
fn entry_exists_at(dir: &fs::File, name: &str) -> Result<bool, &'static str> {
    use std::os::fd::AsRawFd;

    let cname = cstring_name(name)?;
    let mut stat_buf: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            cname.as_ptr(),
            &mut stat_buf,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        Ok(true)
    } else {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            Ok(false)
        } else {
            Err("unsafe_file")
        }
    }
}

#[cfg(unix)]
fn open_existing_file_at(
    dir: &fs::File,
    name: &str,
    required_mode: u32,
    strict_mode: bool,
) -> Result<fs::File, &'static str> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::MetadataExt;

    let cname = cstring_name(name)?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err("unsafe_file");
    }
    // SAFETY: fd was returned by openat and is owned by this File.
    let file = unsafe { fs::File::from_raw_fd(fd) };
    let meta = file.metadata().map_err(|_| "unsafe_file")?;
    let mode_ok = if strict_mode {
        meta.mode() & 0o7777 == required_mode
    } else {
        meta.mode() & 0o7022 == 0
    };
    if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } || !mode_ok || meta.nlink() != 1
    {
        return Err("unsafe_file");
    }
    Ok(file)
}

#[cfg(unix)]
fn verify_existing_file_at(
    dir: &fs::File,
    name: &str,
    required_mode: u32,
    strict_mode: bool,
) -> Result<(), &'static str> {
    let _ = open_existing_file_at(dir, name, required_mode, strict_mode)?;
    Ok(())
}

#[cfg(unix)]
fn read_toml_config_at(dir: &fs::File, name: &str) -> Result<EffectiveConfig, &'static str> {
    let file = open_existing_file_at(dir, name, 0o600, true)?;
    let bytes = crate::enrollment::bounded_read(file, 64 * 1024).map_err(|_| "unsafe_file")?;
    let text = String::from_utf8(bytes).map_err(|_| "invalid_configuration")?;
    Figment::new()
        .merge(Toml::string(&text))
        .extract::<EffectiveConfig>()
        .map_err(|_| "invalid_configuration")
}

#[cfg(unix)]
fn read_effective_config_at(dir: &fs::File, name: &str) -> Result<EffectiveConfig, &'static str> {
    let file = open_existing_file_at(dir, name, 0o600, true)?;
    let bytes = crate::enrollment::bounded_read(file, 64 * 1024).map_err(|_| "unsafe_file")?;
    let text = String::from_utf8(bytes).map_err(|_| "invalid_configuration")?;
    let figment = Figment::new()
        .merge(Toml::string(&text))
        .merge(Env::prefixed("MOLLY_").ignore(&["conf"]));
    crate::colliesocket_config::merge_env(figment)
        .extract::<EffectiveConfig>()
        .map_err(|_| "invalid_configuration")
}

fn read_env_overrides() -> Result<EffectiveConfig, &'static str> {
    let figment = Figment::new().merge(Env::prefixed("MOLLY_").ignore(&["conf"]));
    crate::colliesocket_config::merge_env(figment)
        .extract::<EffectiveConfig>()
        .map_err(|_| "invalid_configuration")
}

#[cfg(target_os = "linux")]
fn publish_no_clobber_at(
    dir: &fs::File,
    c_tmp: &std::ffi::CString,
    c_final: &std::ffi::CString,
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            dir.as_raw_fd(),
            c_tmp.as_ptr(),
            dir.as_raw_fd(),
            c_final.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn publish_no_clobber_at(
    dir: &fs::File,
    c_tmp: &std::ffi::CString,
    c_final: &std::ffi::CString,
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    const RENAME_EXCL: libc::c_uint = 0x0000_0004;
    extern "C" {
        fn renameatx_np(
            fromfd: libc::c_int,
            from: *const libc::c_char,
            tofd: libc::c_int,
            to: *const libc::c_char,
            flags: libc::c_uint,
        ) -> libc::c_int;
    }

    let rc = unsafe {
        renameatx_np(
            dir.as_raw_fd(),
            c_tmp.as_ptr(),
            dir.as_raw_fd(),
            c_final.as_ptr(),
            RENAME_EXCL,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn publish_no_clobber_at(
    _dir: &fs::File,
    _c_tmp: &std::ffi::CString,
    _c_final: &std::ffi::CString,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "atomic no-clobber rename unsupported on this platform",
    ))
}

#[cfg(unix)]
fn ensure_file_atomic_at(
    dir: &fs::File,
    name: &str,
    mode: u32,
    strict_mode: bool,
    generate: impl FnOnce() -> Vec<u8>,
) -> Result<ItemOutcome, &'static str> {
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::MetadataExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    if entry_exists_at(dir, name)? {
        verify_existing_file_at(dir, name, mode, strict_mode)?;
        return Ok(ItemOutcome::Kept);
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(".colliesocket-init-{}-{nanos}.tmp", std::process::id());
    let c_tmp = cstring_name(&tmp_name)?;
    let c_final = cstring_name(name)?;

    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c_tmp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode as libc::mode_t,
        )
    };
    if fd < 0 {
        return Err("unsafe_file");
    }
    // SAFETY: fd was returned by openat and is owned by this File.
    let mut tmp_file = unsafe { fs::File::from_raw_fd(fd) };

    let write_result = (|| -> Result<(), &'static str> {
        if unsafe { libc::fchmod(tmp_file.as_raw_fd(), mode as libc::mode_t) } != 0 {
            return Err("unsafe_file");
        }
        let bytes = generate();
        tmp_file
            .write_all(&bytes)
            .map_err(|_| "state_unavailable")?;
        tmp_file.sync_all().map_err(|_| "state_unavailable")?;
        let meta = tmp_file.metadata().map_err(|_| "unsafe_file")?;
        if !meta.is_file()
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.mode() & 0o7777 != mode
            || meta.nlink() != 1
        {
            return Err("unsafe_file");
        }
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = unsafe { libc::unlinkat(dir.as_raw_fd(), c_tmp.as_ptr(), 0) };
        return Err(err);
    }

    match publish_no_clobber_at(dir, &c_tmp, &c_final) {
        Ok(()) => Ok(ItemOutcome::Created),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = unsafe { libc::unlinkat(dir.as_raw_fd(), c_tmp.as_ptr(), 0) };
            verify_existing_file_at(dir, name, mode, strict_mode)?;
            Ok(ItemOutcome::Kept)
        }
        Err(_) => {
            let _ = unsafe { libc::unlinkat(dir.as_raw_fd(), c_tmp.as_ptr(), 0) };
            Err("unsafe_file")
        }
    }
}

#[cfg(unix)]
async fn enable_and_verify_systemd_user(
    toml_ready_port: u16,
    expected_config_path: &str,
) -> Result<u16, &'static str> {
    use std::process::Command;

    let reload = Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .status()
        .map_err(|_| "systemd_unavailable")?;
    if !reload.success() {
        return Err("systemd_unavailable");
    }

    let enable = Command::new("systemctl")
        .args(["--user", "enable", "--now", "colliesocket.service"])
        .status()
        .map_err(|_| "systemd_unavailable")?;
    if !enable.success() {
        return Err("systemd_unavailable");
    }

    for _ in 0..20 {
        if let Some((pid, port, inode)) =
            active_service_listener(toml_ready_port, expected_config_path)
        {
            if crate::server::ready::probe_port(port).await.is_ok()
                && active_service_listener(toml_ready_port, expected_config_path)
                    == Some((pid, port, inode))
            {
                return Ok(port);
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }

    Err("service_not_ready")
}

#[cfg(unix)]
fn active_service_listener(
    toml_ready_port: u16,
    expected_config_path: &str,
) -> Option<(u32, u16, String)> {
    let pid = active_user_service_pid()?;
    if !process_uses_config(pid, expected_config_path) {
        return None;
    }
    let port = process_effective_ready_port(pid, toml_ready_port)?;
    let inode = process_loopback_listener_inode(pid, port)?;
    Some((pid, port, inode))
}

#[cfg(unix)]
fn active_user_service_pid() -> Option<u32> {
    use std::process::Command;

    let output = Command::new("systemctl")
        .args([
            "--user",
            "show",
            "-p",
            "ActiveState",
            "-p",
            "SubState",
            "-p",
            "MainPID",
            "colliesocket.service",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let mut active = None;
    let mut sub = None;
    let mut pid = None;
    for line in text.lines() {
        if let Some((key, val)) = line.split_once('=') {
            match key.trim() {
                "ActiveState" => active = Some(val.trim()),
                "SubState" => sub = Some(val.trim()),
                "MainPID" => pid = val.trim().parse::<u32>().ok(),
                _ => {}
            }
        }
    }
    if active == Some("active") && sub == Some("running") && pid.is_some_and(|p| p > 0) {
        pid
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn process_uses_config(pid: u32, expected_config_path: &str) -> bool {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let Ok(cmdline) = fs::read(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    let argv: Vec<OsString> = cmdline
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| OsString::from_vec(s.to_vec()))
        .collect();
    let Ok(cli_conf) = crate::cli::parse_config_from_argv(&argv) else {
        return false;
    };
    if let Some(conf) = cli_conf {
        return conf == Path::new(expected_config_path);
    }

    let Ok(bytes) = fs::read(format!("/proc/{pid}/environ")) else {
        return false;
    };
    let expected_collie = format!("COLLIESOCKET_CONF={expected_config_path}");
    let expected_molly = format!("MOLLY_CONF={expected_config_path}");
    let mut collie_val: Option<&[u8]> = None;
    let mut molly_val: Option<&[u8]> = None;
    for entry in bytes.split(|b| *b == 0) {
        if let Some(v) = entry.strip_prefix(b"COLLIESOCKET_CONF=") {
            collie_val = Some(v);
        } else if let Some(v) = entry.strip_prefix(b"MOLLY_CONF=") {
            molly_val = Some(v);
        }
    }
    if let Some(v) = collie_val {
        return v == expected_config_path.as_bytes();
    }
    if let Some(v) = molly_val {
        return v == expected_config_path.as_bytes();
    }
    let _ = (expected_collie, expected_molly);
    false
}

#[cfg(all(unix, not(target_os = "linux")))]
fn process_uses_config(_pid: u32, _expected_config_path: &str) -> bool {
    true
}

#[cfg(target_os = "linux")]
fn process_effective_ready_port(pid: u32, toml_ready_port: u16) -> Option<u16> {
    let bytes = fs::read(format!("/proc/{pid}/environ")).ok()?;
    let mut molly_port: Option<u16> = None;
    let mut collie_port: Option<u16> = None;
    for entry in bytes.split(|b| *b == 0) {
        if let Ok(text) = std::str::from_utf8(entry) {
            if let Some((key, val)) = text.split_once('=') {
                if key.eq_ignore_ascii_case("COLLIESOCKET_READY_PORT") {
                    collie_port = val.parse::<u16>().ok();
                } else if key.eq_ignore_ascii_case("MOLLY_READY_PORT") {
                    molly_port = val.parse::<u16>().ok();
                }
            }
        }
    }
    let port = collie_port.or(molly_port).unwrap_or(toml_ready_port);
    (port > 0).then_some(port)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn process_effective_ready_port(_pid: u32, toml_ready_port: u16) -> Option<u16> {
    (toml_ready_port > 0).then_some(toml_ready_port)
}

#[cfg(target_os = "linux")]
fn process_loopback_listener_inode(pid: u32, port: u16) -> Option<String> {
    let target_local = format!("0100007F:{port:04X}");
    let tcp = fs::read_to_string("/proc/net/tcp").ok()?;
    let mut inodes = std::collections::HashSet::new();
    for line in tcp.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // fields[1] = local_address, fields[3] = st (0A == TCP_LISTEN), fields[9] = inode
        if fields.len() >= 10 && fields[1] == target_local && fields[3] == "0A" {
            inodes.insert(fields[9].to_string());
        }
    }
    if inodes.is_empty() {
        return None;
    }
    let entries = fs::read_dir(format!("/proc/{pid}/fd")).ok()?;
    for entry in entries.flatten() {
        if let Ok(target) = fs::read_link(entry.path()) {
            if let Some(s) = target.to_str() {
                if let Some(inode) = s.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')) {
                    if inodes.contains(inode) {
                        return Some(inode.to_string());
                    }
                }
            }
        }
    }
    None
}

#[cfg(all(unix, not(target_os = "linux")))]
fn process_loopback_listener_inode(_pid: u32, _port: u16) -> Option<String> {
    Some(String::new())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = env::temp_dir().join(format!(
            "colliesocket-init-test-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn run_sync(args: &InitArgs, cli_config: Option<&Path>) -> Result<Value, &'static str> {
        let _lock = crate::colliesocket_config::tests::ENV_LOCK.lock().unwrap();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(run(args, cli_config))
    }

    #[test]
    fn init_rejects_unsafe_permissions_symlinks_and_overlapping_paths() {
        let root = unique_temp_dir("unsafe");
        let config_dir = root.join("config");
        let state_dir = root.join("state");

        // Overlapping -c .../vapid.key must fail before creating directories.
        let args = InitArgs {
            config_dir: None,
            state_dir: Some(state_dir.clone()),
            ready_port: 8021,
            systemd_user: false,
            enable: false,
        };
        assert_eq!(
            run_sync(&args, Some(&config_dir.join("vapid.key"))).unwrap_err(),
            "invalid_configuration"
        );
        assert!(!config_dir.exists());

        // Overlapping -c PATH --state-dir PATH or file ancestor must fail before creating anything.
        let collide = root.join("collide");
        for state_candidate in [collide.clone(), collide.join("state")] {
            let args = InitArgs {
                config_dir: None,
                state_dir: Some(state_candidate),
                ready_port: 8021,
                systemd_user: false,
                enable: false,
            };
            assert_eq!(
                run_sync(&args, Some(&collide)).unwrap_err(),
                "invalid_configuration"
            );
            assert!(!collide.exists());
        }

        // Non-sticky group/world-writable parent is rejected before creating a child dir.
        let writable_parent = root.join("world-writable");
        fs::create_dir(&writable_parent).unwrap();
        fs::set_permissions(&writable_parent, fs::Permissions::from_mode(0o777)).unwrap();
        let args = InitArgs {
            config_dir: Some(writable_parent.join("config")),
            state_dir: Some(state_dir.clone()),
            ready_port: 8021,
            systemd_user: false,
            enable: false,
        };
        assert_eq!(run_sync(&args, None).unwrap_err(), "unsafe_file");

        // Unsafe 0755 config dir is rejected.
        fs::create_dir(&config_dir).unwrap();
        fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let args = InitArgs {
            config_dir: Some(config_dir.clone()),
            state_dir: Some(state_dir.clone()),
            ready_port: 8021,
            systemd_user: false,
            enable: false,
        };
        assert_eq!(run_sync(&args, None).unwrap_err(), "unsafe_file");

        // Setgid 2700 existing dir is rejected.
        fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o2700)).unwrap();
        assert_eq!(run_sync(&args, None).unwrap_err(), "unsafe_file");

        // Fix config_dir mode, then plant a symlink at vapid.key.
        fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let target = root.join("elsewhere");
        fs::write(&target, "not-a-key").unwrap();
        std::os::unix::fs::symlink(&target, config_dir.join("vapid.key")).unwrap();
        assert_eq!(run_sync(&args, None).unwrap_err(), "unsafe_file");

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn init_refuses_new_vapid_key_for_existing_db() {
        let root = unique_temp_dir("existing-db");
        let config_dir = root.join("config");
        let state_dir = root.join("state");
        fs::create_dir(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let db = state_dir.join("colliesocket.db");
        fs::write(&db, b"existing").unwrap();
        fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).unwrap();

        let args = InitArgs {
            config_dir: Some(config_dir.clone()),
            state_dir: Some(state_dir.clone()),
            ready_port: 8021,
            systemd_user: false,
            enable: false,
        };
        assert_eq!(run_sync(&args, None).unwrap_err(), "invalid_configuration");
        assert!(!config_dir.join("vapid.key").exists());

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn init_clears_inherited_setgid_on_newly_created_dirs() {
        let root = unique_temp_dir("setgid");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o2700)).unwrap();
        let config_dir = root.join("config");
        let state_dir = root.join("state");
        let args = InitArgs {
            config_dir: Some(config_dir.clone()),
            state_dir: Some(state_dir.clone()),
            ready_port: 18021,
            systemd_user: false,
            enable: false,
        };

        let result = run_sync(&args, None).unwrap();
        assert_eq!(result["ready_port"], json!(18021));
        assert_eq!(
            fs::metadata(&config_dir).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        assert_eq!(
            fs::metadata(&state_dir).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn systemd_unit_preserves_dollar_and_disables_exec_env_expansion() {
        let unit = render_systemd_user_unit(
            "/opt/my $app/colliesocket",
            "/home/user/my $config/100%/config.toml",
        )
        .unwrap();
        assert!(unit.contains("ExecStart=:\"/opt/my $app/colliesocket\" server\n"));
        assert!(unit.contains(
            "Environment=\"COLLIESOCKET_CONF=/home/user/my $config/100%%/config.toml\"\n"
        ));
        assert!(render_systemd_user_unit("/tmp/bad\nExecStart=/bin/sh", "/etc/c.toml").is_err());
    }
}
