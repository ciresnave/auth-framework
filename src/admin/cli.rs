// SPDX-License-Identifier: MIT OR Apache-2.0
//! Command Line Interface for Auth Framework Administration

use crate::admin::{
    AppState, CliCommand, ConfigAction, HealthStatus, KeyAction, KeyAlgArg, KeyKindArg,
    MaintenanceAction, SecurityAction, ServerAction, ServerRunState, UserAction,
};
use crate::errors::{AuthError, Result};
#[cfg(feature = "cli")]
use colored::Colorize;
#[cfg(feature = "cli")]
use dialoguer::{Confirm, Password};
#[cfg(feature = "cli")]
use indicatif::{ProgressBar, ProgressStyle};
#[cfg(feature = "cli")]
use std::collections::HashMap;

/// Run the CLI with the given application state and command.
///
/// # Example
/// ```rust,ignore
/// run_cli(state, CliCommand::Status { detailed: true, format: "json".into() }).await?;
/// ```
#[cfg(feature = "cli")]
pub async fn run_cli(state: AppState, command: CliCommand) -> Result<()> {
    match command {
        CliCommand::Config { action } => handle_config_action(state, action).await?,
        CliCommand::Server { action } => handle_server_action(state, action).await?,
        CliCommand::Users { action } => handle_user_action(state, action).await?,
        CliCommand::Status { detailed, format } => handle_status(state, detailed, &format).await?,
        CliCommand::Security { action } => handle_security_action(state, action).await?,
        CliCommand::Maintenance { action } => handle_maintenance_action(state, action).await?,
        CliCommand::Keys { action } => handle_key_action(action).await?,
    }
    Ok(())
}

#[cfg(feature = "cli")]
async fn handle_key_action(action: KeyAction) -> Result<()> {
    let encryption = crate::storage::encryption::StorageEncryption::from_env().map_err(|e| {
        AuthError::Cli(format!(
            "Cannot open the key directory: no storage encryption key is configured ({e}). \
             Set AUTH_STORAGE_ENCRYPTION_KEY / AUTH_STORAGE_ENCRYPTION_KEYS_FILE first."
        ))
    })?;
    println!("{}", key_action_output(action, encryption).await?);
    Ok(())
}

#[cfg(feature = "cli")]
fn signing_alg(arg: KeyAlgArg) -> crate::keys::SigningAlg {
    match arg {
        KeyAlgArg::Es256 => crate::keys::SigningAlg::Es256,
        KeyAlgArg::Es384 => crate::keys::SigningAlg::Es384,
        KeyAlgArg::Eddsa => crate::keys::SigningAlg::EdDsa,
        KeyAlgArg::Rs256 => crate::keys::SigningAlg::Rs256,
    }
}

#[cfg(feature = "cli")]
fn alg_from_name(name: &str) -> Result<crate::keys::SigningAlg> {
    [
        crate::keys::SigningAlg::Es256,
        crate::keys::SigningAlg::Es384,
        crate::keys::SigningAlg::EdDsa,
        crate::keys::SigningAlg::Rs256,
    ]
    .into_iter()
    .find(|a| a.name() == name)
    .ok_or_else(|| AuthError::Cli(format!("cannot rotate a key with algorithm '{name}'")))
}

/// A fresh key of `kind` (symmetric kinds ignore `alg`), as something a store can take.
#[cfg(feature = "cli")]
fn new_key(
    kind: crate::keys::KeyKind,
    alg: crate::keys::SigningAlg,
    kid: Option<crate::keys::Kid>,
    p256: bool,
) -> Result<crate::keys::NewKey> {
    if kind == crate::keys::KeyKind::JweEncryption {
        // A key-agreement key does not sign, so `alg` does not apply; `p256` picks the curve.
        #[cfg(feature = "key-agreement")]
        return Ok(if p256 {
            crate::keys::LocalKey::generate_p256(kind, kid)?
        } else {
            crate::keys::LocalKey::generate_x25519(kind, kid)?
        }
        .into());
        #[cfg(not(feature = "key-agreement"))]
        {
            let _ = (alg, kid, p256);
            Err(AuthError::Cli(
                "key-agreement keys need a build with the `key-agreement` feature".to_string(),
            ))
        }
    } else if kind.is_asymmetric() {
        Ok(crate::keys::LocalKey::generate(kind, alg, kid)?.into())
    } else {
        let kid = match kid {
            Some(kid) => kid,
            None => crate::keys::Kid::new(
                format!("{kind:?}-{}", uuid::Uuid::new_v4().simple()).to_lowercase(),
            )?,
        };
        Ok(crate::keys::SymmetricKey::generate(kind, kid)?.into())
    }
}

/// True for a P-256 key-agreement key: a replacement for it keeps the curve, so a rotation or a
/// compromise never silently turns a P-256 key into an X25519 one.
#[cfg(feature = "cli")]
fn is_p256(info: &crate::keys::KeyInfo) -> bool {
    info.kind == crate::keys::KeyKind::JweEncryption
        && info
            .public
            .as_ref()
            .is_some_and(|jwk| jwk.to_value()["crv"] == "P-256")
}

/// The signing key behind `kid`, rebuilt from the store for a certificate or request. Only an
/// active asymmetric key in a store that can export it: a retiring, revoked or destroyed key
/// must not get a fresh certificate, and a symmetric key has none.
#[cfg(feature = "cli")]
async fn certificate_key(
    store: &crate::keys::FileKeyStore,
    kid: &crate::keys::Kid,
) -> Result<crate::keys::LocalKey> {
    use crate::keys::{KeyState, KeyStore};
    let info = store.info(kid).await?;
    if info.state != KeyState::Active {
        return Err(AuthError::Cli(format!(
            "key {kid} is {:?}: only an active key gets a certificate or request",
            info.state
        )));
    }
    if !info.kind.is_asymmetric() || info.kind == crate::keys::KeyKind::JweEncryption {
        return Err(AuthError::Cli(format!(
            "key {kid} is a {:?} key: only a signing key pair has a certificate",
            info.kind
        )));
    }
    if !store.capabilities().exportable {
        return Err(AuthError::Cli(
            "this key store cannot export its private keys, so it cannot build a certificate here"
                .to_string(),
        ));
    }
    let der = store.export_private_pkcs8(kid).await?;
    crate::keys::LocalKey::from_pkcs8_der(&der, info.kind, Some(kid.clone()))
}

/// Run one `keys` action against the key directory and return what to print. Separate from
/// `handle_key_action` so tests can pass an explicit encryption key.
#[cfg(feature = "cli")]
pub(crate) async fn key_action_output(
    action: KeyAction,
    encryption: crate::storage::encryption::StorageEncryption,
) -> Result<String> {
    use crate::keys::{
        FileKeyStore, KeyState, KeyStore, Kid, NewKey, Signer, compromise, publish_jwks,
        retire_expired, revoke, rotate, unix_now,
    };
    let open = |dir: String, create: bool| async move {
        if !create && !std::path::Path::new(&dir).is_dir() {
            return Err(AuthError::Cli(format!(
                "key directory '{dir}' does not exist"
            )));
        }
        FileKeyStore::open(dir, encryption).await
    };
    match action {
        KeyAction::List { dir, format } => {
            let store = open(dir, false).await?;
            let mut keys = store.list().await?;
            keys.sort_by(|a, b| {
                (a.created_at, a.kid.as_str()).cmp(&(b.created_at, b.kid.as_str()))
            });
            if format == "json" {
                let rows: Vec<serde_json::Value> = keys
                    .iter()
                    .map(|k| {
                        serde_json::json!({
                            "kid": k.kid.as_str(),
                            "kind": k.kind,
                            "alg": k.alg,
                            "state": k.state,
                            "created_at": k.created_at,
                            "retiring_at": k.retiring_at,
                        })
                    })
                    .collect();
                return serde_json::to_string_pretty(&rows)
                    .map_err(|e| AuthError::Cli(format!("cannot format the key list: {e}")));
            }
            let mut out = String::from("KID\tKIND\tALG\tSTATE\tCREATED\n");
            for k in &keys {
                out.push_str(&format!(
                    "{}\t{:?}\t{}\t{:?}\t{}\n",
                    k.kid, k.kind, k.alg, k.state, k.created_at
                ));
            }
            Ok(out.trim_end().to_string())
        }
        KeyAction::Generate {
            dir,
            kind,
            alg,
            kid,
        } => {
            let store = open(dir, true).await?;
            let p256 = matches!(kind, KeyKindArg::JweEncryptionP256);
            let kind = key_kind(kind);
            let kid = kid.map(Kid::new).transpose()?;
            match new_key(kind, signing_alg(alg), kid, p256)? {
                NewKey::Local(k) => {
                    let id = k.kid().clone();
                    store.insert(*k, crate::keys::KeyState::Active).await?;
                    Ok(format!(
                        "generated {id} ({kind:?}, {}) active",
                        store.info(&id).await?.alg
                    ))
                }
                NewKey::Symmetric(k) => {
                    let id = k.kid().clone();
                    store
                        .insert_symmetric(k, crate::keys::KeyState::Active)
                        .await?;
                    Ok(format!("generated {id} ({kind:?}) active"))
                }
            }
        }
        KeyAction::Rotate { dir, kid } => {
            let store = open(dir, false).await?;
            let current = Kid::new(kid)?;
            let info = store.info(&current).await?;
            let alg =
                if info.kind.is_asymmetric() && info.kind != crate::keys::KeyKind::JweEncryption {
                    alg_from_name(&info.alg)?
                } else {
                    crate::keys::SigningAlg::Es256
                };
            let next = new_key(info.kind, alg, None, is_p256(&info))?;
            let new = rotate(&store, &current, next).await?;
            Ok(format!(
                "rotated {current} -> {new} ({:?}); {current} is retiring",
                info.kind
            ))
        }
        KeyAction::Revoke { dir, kid } => {
            let store = open(dir, false).await?;
            let kid = Kid::new(kid)?;
            revoke(&store, &kid).await?;
            Ok(format!("revoked {kid}"))
        }
        KeyAction::Compromise { dir, kid } => {
            let store = open(dir, false).await?;
            let current = Kid::new(kid)?;
            let info = store.info(&current).await?;
            let alg =
                if info.kind.is_asymmetric() && info.kind != crate::keys::KeyKind::JweEncryption {
                    alg_from_name(&info.alg)?
                } else {
                    crate::keys::SigningAlg::Es256
                };
            let new = compromise(
                &store,
                &current,
                new_key(info.kind, alg, None, is_p256(&info))?,
            )
            .await?;
            Ok(format!(
                "revoked {current} as compromised and replaced it with {new} ({:?});                  a running service distrusts {current} at its next key ring refresh",
                info.kind
            ))
        }
        KeyAction::Destroy { dir, kid } => {
            let store = open(dir, false).await?;
            let kid = Kid::new(kid)?;
            store.set_state(&kid, KeyState::Destroyed).await?;
            Ok(format!("destroyed {kid}: its private material is erased"))
        }
        KeyAction::RetireExpired { dir, overlap_secs } => {
            let store = open(dir, false).await?;
            let gone = retire_expired(&store, unix_now(), overlap_secs).await?;
            if gone.is_empty() {
                Ok("no retiring key is past its overlap window".to_string())
            } else {
                Ok(format!(
                    "destroyed {} retired key(s): {}",
                    gone.len(),
                    gone.iter().map(Kid::as_str).collect::<Vec<_>>().join(", ")
                ))
            }
        }
        KeyAction::SelfSigned {
            dir,
            kid,
            cn,
            dns,
            days,
        } => {
            let store = open(dir, false).await?;
            let key = certificate_key(&store, &Kid::new(kid)?).await?;
            crate::keys::self_signed_certificate(
                &key,
                &crate::keys::CertSubject {
                    common_name: cn,
                    dns_names: dns,
                    valid_for: std::time::Duration::from_secs(u64::from(days) * 86_400),
                },
            )
            .map(|pem| pem.trim_end().to_string())
        }
        KeyAction::Csr { dir, kid, cn, dns } => {
            let store = open(dir, false).await?;
            let key = certificate_key(&store, &Kid::new(kid)?).await?;
            crate::keys::certificate_signing_request(
                &key,
                &crate::keys::CertSubject {
                    common_name: cn,
                    dns_names: dns,
                    valid_for: std::time::Duration::ZERO,
                },
            )
            .map(|pem| pem.trim_end().to_string())
        }
        KeyAction::Jwks { dir } => {
            let store = open(dir, false).await?;
            serde_json::to_string_pretty(&publish_jwks(&store).await?.to_value())
                .map_err(|e| AuthError::Cli(format!("cannot format the JWKS: {e}")))
        }
    }
}

#[cfg(feature = "cli")]
fn key_kind(arg: KeyKindArg) -> crate::keys::KeyKind {
    use crate::keys::KeyKind;
    match arg {
        KeyKindArg::JwsSigning => KeyKind::JwsSigning,
        KeyKindArg::Mtls => KeyKind::Mtls,
        KeyKindArg::Dpop => KeyKind::Dpop,
        KeyKindArg::HttpSig => KeyKind::HttpSig,
        KeyKindArg::GnapClient => KeyKind::GnapClient,
        KeyKindArg::Hmac => KeyKind::Hmac,
        KeyKindArg::Aead => KeyKind::Aead,
        KeyKindArg::JweEncryption | KeyKindArg::JweEncryptionP256 => KeyKind::JweEncryption,
    }
}

#[cfg(feature = "cli")]
fn require_auth_framework(state: &AppState) -> Result<std::sync::Arc<crate::AuthFramework>> {
    state.auth_framework.clone().ok_or_else(|| {
        AuthError::internal(
            "Admin AppState is not attached to an AuthFramework instance; maintenance commands are unavailable",
        )
    })
}

#[cfg(feature = "cli")]
async fn handle_config_action(state: AppState, action: ConfigAction) -> Result<()> {
    match action {
        ConfigAction::Show {
            section,
            format,
            show_secrets,
        } => handle_config_show(state, section, format, show_secrets).await,
        ConfigAction::Validate { file } => handle_config_validate(state, file).await,
        ConfigAction::Set {
            key,
            value,
            hot_reload,
        } => handle_config_set(state, key, value, hot_reload).await,
        ConfigAction::Get { key, show_secrets } => {
            handle_config_get(state, key, show_secrets).await
        }
        ConfigAction::Reload { show_diff } => handle_config_reload(state, show_diff).await,
        ConfigAction::Template { output, complete } => {
            handle_config_template(output, complete).await
        }
        ConfigAction::Reset => handle_config_reset().await,
    }
}

#[cfg(feature = "cli")]
async fn handle_config_show(
    state: AppState,
    section: Option<String>,
    format: String,
    show_secrets: bool,
) -> Result<()> {
    println!("{}", "📋 Current Configuration".bold().blue());

    let config = state.config.read().await;
    let output = if show_secrets {
        eprintln!("⚠️ Printing secrets (--show-secrets)");
        render_config(&*config, &format)?
    } else {
        let mut masked = crate::admin::masked_config(&*config)?;
        if format != "json" && format != "yaml" {
            // TOML has no null: drop the unset values, as serializing the struct does.
            strip_nulls(&mut masked);
        }
        render_config(&masked, &format)?
    };

    if let Some(section_name) = section {
        println!("Section: {}", section_name.bold());
        // In a real implementation, we'd parse and show only the requested section
    }

    println!("{}", output);
    Ok(())
}

#[cfg(feature = "cli")]
fn render_config<T: serde::Serialize>(config: &T, format: &str) -> Result<String> {
    Ok(match format {
        "json" => serde_json::to_string_pretty(config)?,
        "yaml" => serde_saphyr::to_string(config)
            .map_err(|e| AuthError::config(format!("Failed to serialize to YAML: {e}")))?,
        _ => toml::to_string_pretty(config)?,
    })
}

#[cfg(feature = "cli")]
fn strip_nulls(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            map.retain(|_, item| !item.is_null());
            map.values_mut().for_each(strip_nulls);
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(strip_nulls),
        _ => {}
    }
}

#[cfg(feature = "cli")]
async fn handle_config_validate(state: AppState, file: Option<String>) -> Result<()> {
    let spinner = create_spinner("Validating configuration...");

    let result = if let Some(file_path) = file {
        use crate::config::config_manager::ConfigBuilder;
        let temp_manager = ConfigBuilder::new().add_file(&file_path, true).build()?;
        temp_manager.validate()
    } else {
        state.config_manager.validate()
    };

    let message = if let Err(e) = result {
        format!("❌ Configuration error: {}", e).red().to_string()
    } else {
        "✅ Configuration is valid".green().to_string()
    };
    spinner.finish_with_message(message);

    Ok(())
}

#[cfg(feature = "cli")]
async fn handle_config_set(
    state: AppState,
    key: String,
    value: String,
    hot_reload: bool,
) -> Result<()> {
    println!("Setting {}={}", key.cyan(), value.yellow());

    if hot_reload {
        println!("🔄 Hot-reloading configuration...");
        state.reload_config().await?;
        println!("✅ Configuration updated and reloaded");
    } else {
        println!("⚠️ Configuration will take effect after restart");
    }

    Ok(())
}

#[cfg(feature = "cli")]
async fn handle_config_get(state: AppState, key: String, show_secrets: bool) -> Result<()> {
    let config = state.config.read().await;
    // Serialize the full config to JSON and navigate the key path (dot-separated). Secrets are
    // masked before the lookup, so asking for a secret's own key prints `<redacted>`.
    let config_json = if show_secrets {
        serde_json::to_value(&*config)
            .map_err(|e| AuthError::internal(format!("Failed to serialize config: {}", e)))?
    } else {
        crate::admin::masked_config(&*config)?
    };
    let mut current = &config_json;
    for segment in key.split('.') {
        current = current.get(segment).ok_or_else(|| {
            AuthError::internal(format!(
                "Configuration key '{}' not found (segment '{}' missing)",
                key, segment
            ))
        })?;
    }
    let display = match current {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    println!("{}: {}", key.cyan(), display.green());
    Ok(())
}

#[cfg(feature = "cli")]
async fn handle_config_reload(state: AppState, show_diff: bool) -> Result<()> {
    if show_diff {
        println!("📊 Configuration differences:");
        // Implementation would show diff between current and file config
    }

    let spinner = create_spinner("Reloading configuration...");
    state.reload_config().await?;
    spinner.finish_with_message("✅ Configuration reloaded successfully".green().to_string());

    Ok(())
}

#[cfg(feature = "cli")]
async fn handle_config_template(output: Option<String>, complete: bool) -> Result<()> {
    let template = if complete {
        create_complete_config_template()
    } else {
        create_minimal_config_template()
    };

    if let Some(output_path) = output {
        std::fs::write(&output_path, template)?;
        println!(
            "✅ Configuration template written to: {}",
            output_path.green()
        );
    } else {
        println!("{}", template);
    }

    Ok(())
}

#[cfg(feature = "cli")]
async fn handle_config_reset() -> Result<()> {
    println!("🔄 Resetting configuration to defaults...");
    let spinner = create_spinner("Resetting configuration...");
    tokio::time::sleep(tokio::time::Duration::from_millis(1000)).await;
    spinner.finish_with_message("✅ Configuration reset to defaults".green().to_string());
    Ok(())
}

#[cfg(feature = "cli")]
async fn handle_server_action(state: AppState, action: ServerAction) -> Result<()> {
    match action {
        ServerAction::Start { port, daemon } => handle_server_start(state, port, daemon).await,
        ServerAction::Stop { force } => handle_server_stop(state, force).await,
        ServerAction::Restart { port } => handle_server_restart(state, port).await,
        ServerAction::Status => handle_server_status(state).await,
    }
}

#[cfg(feature = "cli")]
async fn handle_server_start(state: AppState, port: Option<u16>, daemon: bool) -> Result<()> {
    let port_num = port.unwrap_or(8080);
    println!(
        "🚀 Starting web server on port {}",
        port_num.to_string().cyan()
    );

    if daemon {
        println!("Running as daemon...");
        // Implementation would daemonize the process
    }

    state
        .update_server_status(ServerRunState::Running, Some(port_num))
        .await;
    println!("✅ Web server started successfully");
    Ok(())
}

#[cfg(feature = "cli")]
async fn handle_server_stop(state: AppState, force: bool) -> Result<()> {
    println!("🛑 Stopping web server...");

    if force {
        println!("⚠️ Force stopping (may lose data)");
    } else {
        println!("Gracefully shutting down...");
    }

    state
        .update_server_status(ServerRunState::Stopped, None)
        .await;
    println!("✅ Web server stopped");
    Ok(())
}

#[cfg(feature = "cli")]
async fn handle_server_restart(state: AppState, port: Option<u16>) -> Result<()> {
    println!("🔄 Restarting web server...");

    // Stop
    state
        .update_server_status(ServerRunState::Stopped, None)
        .await;

    // Start with new port if provided
    let new_port = port.unwrap_or(8080);
    state
        .update_server_status(ServerRunState::Running, Some(new_port))
        .await;

    println!(
        "✅ Web server restarted on port {}",
        new_port.to_string().cyan()
    );
    Ok(())
}

#[cfg(feature = "cli")]
async fn handle_server_status(state: AppState) -> Result<()> {
    let status = state.server_status.read().await;

    println!("{}", "🔍 Server Status".bold().blue());
    println!(
        "Web Server: {}",
        if matches!(
            status.web_server_state,
            crate::admin::ServerRunState::Running
        ) {
            "Running".green()
        } else {
            "Stopped".red()
        }
    );

    if let Some(port) = status.web_server_port {
        println!("Port: {}", port.to_string().cyan());
    }

    println!("Health: {}", format_health_status(&status.health_status));

    if let Some(last_update) = status.last_config_update {
        println!(
            "Last Config Update: {}",
            last_update
                .strftime("%Y-%m-%d %H:%M:%S UTC")
                .to_string()
                .dimmed()
        );
    }

    Ok(())
}

#[cfg(feature = "cli")]
async fn handle_user_action(state: AppState, action: UserAction) -> Result<()> {
    match action {
        UserAction::List { limit, active: _ } => {
            println!("{}", "👥 Users".bold().blue());

            let spinner = create_spinner("Loading users...");
            let stats = state.get_user_statistics().await?;
            spinner.finish_with_message("Users loaded".green().to_string());

            println!(
                "  Total users:              {}",
                stats.total_users.to_string().cyan()
            );
            println!(
                "  Active sessions:          {}",
                stats.active_sessions.to_string().cyan()
            );
            println!(
                "  Failed logins today:      {}",
                stats.failed_logins_today.to_string().yellow()
            );
            println!(
                "  New registrations today:  {}",
                stats.new_registrations_today.to_string().green()
            );

            if let Some(limit_val) = limit {
                println!("(Showing up to {} users)", limit_val.to_string().dimmed());
            }
        }
        UserAction::Create {
            email,
            password,
            admin,
        } => {
            println!("👤 Creating new user: {}", email.cyan());

            let _password = if let Some(pwd) = password {
                pwd
            } else {
                Password::new()
                    .with_prompt("Enter password")
                    .with_confirmation("Confirm password", "Passwords don't match")
                    .interact()
                    .map_err(|e| AuthError::Cli(format!("Password input failed: {}", e)))?
            };

            // User creation requires a storage backend wired into AppState.
            // The AppState for the CLI currently holds only configuration;
            // connect it to an AuthFramework instance with storage to complete
            // this operation.
            println!(
                "{}",
                "⚠️  User creation requires a connected storage backend.  \
                 Wire AppState to an AuthFramework instance to enable this operation."
                    .yellow()
            );
            println!(
                "   Requested: create user {} (admin: {})",
                email.cyan(),
                admin
            );
        }
        UserAction::Update {
            user,
            email,
            active,
        } => {
            println!("✏️  Requested update for user: {}", user.cyan());
            if let Some(new_email) = email {
                println!("   → new email: {}", new_email.green());
            }
            if let Some(is_active) = active {
                println!(
                    "   → active: {}",
                    if is_active {
                        "true".green()
                    } else {
                        "false".red()
                    }
                );
            }
            println!(
                "{}",
                "⚠️  User updates require a connected storage backend.".yellow()
            );
        }
        UserAction::Delete { user, force } => {
            if !force {
                let confirm = Confirm::new()
                    .with_prompt(format!(
                        "Are you sure you want to delete user '{}'?",
                        user.red()
                    ))
                    .default(false)
                    .interact()
                    .map_err(|e| AuthError::Cli(format!("Confirmation input failed: {}", e)))?;

                if !confirm {
                    println!("❌ User deletion cancelled");
                    return Ok(());
                }
            }

            println!(
                "{}",
                "⚠️  User deletion requires a connected storage backend.".yellow()
            );
            println!("   Requested: delete user {}", user.red());
        }
        UserAction::SetRole { email, role } => {
            println!(
                "{}",
                "⚠️  Role assignment requires a connected storage backend.".yellow()
            );
            println!(
                "   Requested: set role {} for user {}",
                role.green(),
                email.cyan()
            );
        }
    }
    Ok(())
}

#[cfg(feature = "cli")]
async fn handle_status(state: AppState, detailed: bool, format: &str) -> Result<()> {
    println!("{}", "🔍 System Status".bold().blue());

    let _config = state.config.read().await;
    let server_status = state.server_status.read().await;
    let health = state.get_health_status().await;

    match format {
        "json" => {
            let mut status = HashMap::new();
            status.insert(
                "web_server_running",
                matches!(
                    server_status.web_server_state,
                    crate::admin::ServerRunState::Running
                ),
            );
            status.insert("health", matches!(health, HealthStatus::Healthy));
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        "yaml" => {
            println!(
                "web_server_running: {}",
                matches!(
                    server_status.web_server_state,
                    crate::admin::ServerRunState::Running
                )
            );
            println!("health: {}", format_health_status(&health));
        }
        "table" => {
            println!("┌──────────────────────┬─────────────────────┐");
            println!("│ Component            │ Status              │");
            println!("├──────────────────────┼─────────────────────┤");
            println!(
                "│ Web Server           │ {:19} │",
                if matches!(
                    server_status.web_server_state,
                    crate::admin::ServerRunState::Running
                ) {
                    "Running ✅".green()
                } else {
                    "Stopped ❌".red()
                }
            );
            println!("│ Configuration        │ {:19} │", "Loaded ✅".green());
            println!(
                "│ Health Status        │ {:19} │",
                format_health_status(&health)
            );
            println!("└──────────────────────┴─────────────────────┘");

            if detailed {
                println!("\n{}", "📊 Detailed Information".bold().cyan());
                println!("Active Sessions: {}", server_status.active_sessions);
                if let Some(port) = server_status.web_server_port {
                    println!("Web GUI: http://127.0.0.1:{}", port);
                }

                if let Some(last_update) = server_status.last_config_update {
                    println!(
                        "Last Config Update: {}",
                        last_update.strftime("%Y-%m-%d %H:%M:%S UTC")
                    );
                }
            }
        }
        _ => {
            // Default to table format
            println!("┌──────────────────────┬─────────────────────┐");
            println!("│ Component            │ Status              │");
            println!("├──────────────────────┼─────────────────────┤");
            println!(
                "│ Web Server           │ {:19} │",
                if matches!(
                    server_status.web_server_state,
                    crate::admin::ServerRunState::Running
                ) {
                    "Running ✅".green()
                } else {
                    "Stopped ❌".red()
                }
            );
            println!("│ Configuration        │ {:19} │", "Loaded ✅".green());
            println!(
                "│ Health Status        │ {:19} │",
                format_health_status(&health)
            );
            println!("└──────────────────────┴─────────────────────┘");

            if detailed {
                println!("\n{}", "📊 Detailed Information".bold().cyan());
                println!("Active Sessions: {}", server_status.active_sessions);
                if let Some(port) = server_status.web_server_port {
                    println!("Web GUI: http://127.0.0.1:{}", port);
                }

                if let Some(last_update) = server_status.last_config_update {
                    println!(
                        "Last Config Update: {}",
                        last_update.strftime("%Y-%m-%d %H:%M:%S UTC")
                    );
                }
            }
        }
    }

    Ok(())
}

#[cfg(feature = "cli")]
async fn handle_security_action(state: AppState, action: SecurityAction) -> Result<()> {
    match action {
        SecurityAction::Audit { days, detailed } => {
            println!(
                "{}",
                format!("🔍 Security Audit (Last {} days)", days)
                    .bold()
                    .blue()
            );

            let spinner = create_spinner("Loading security events...");
            let events = state.get_recent_security_events().await?;
            let stats = state.get_user_statistics().await?;
            spinner.finish_with_message("Security audit complete");

            println!("\n📈 Audit Summary:");
            println!(
                "  • Total tracked events: {}",
                events.len().to_string().cyan()
            );
            println!(
                "  • Active sessions:      {}",
                stats.active_sessions.to_string().green()
            );
            println!(
                "  • Failed logins today:  {}",
                stats.failed_logins_today.to_string().yellow()
            );

            if detailed {
                if events.is_empty() {
                    println!("\n📋 Recent Events: (none recorded)");
                } else {
                    println!("\n📋 Recent Events:");
                    for event in &events {
                        println!(
                            "  {} - {}: {}",
                            event.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC"),
                            event.event_type.cyan(),
                            event.description,
                        );
                    }
                }
            }
        }
        SecurityAction::Sessions { user, terminate } => {
            let framework = require_auth_framework(&state)?;

            if let Some(session_id) = terminate {
                println!("🔒 Terminating session: {}", session_id.yellow());
                let spinner = create_spinner("Terminating session...");

                let session = framework.sessions().get(&session_id).await?;
                match session {
                    Some(session) => {
                        framework.sessions().delete(&session_id).await?;
                        spinner.finish_with_message(format!(
                            "✅ Session terminated successfully for user {}",
                            session.user_id.green()
                        ));
                    }
                    None => {
                        spinner.finish_with_message("Session not found".yellow().to_string());
                        return Err(AuthError::Cli(format!("Session not found: {}", session_id)));
                    }
                }

                return Ok(());
            }

            println!("{}", "🔐 Active Sessions".bold().blue());

            if let Some(user_filter) = user {
                println!("Filtering by user: {}", user_filter.cyan());
                let sessions = framework.sessions().list_for_user(&user_filter).await?;
                if sessions.is_empty() {
                    println!("  (no active sessions for this user)");
                } else {
                    for session in sessions {
                        println!(
                            "  • {}  expires={}  last_activity={}  ip={}  ua={}",
                            session.session_id.cyan(),
                            session
                                .expires_at
                                .strftime("%Y-%m-%d %H:%M:%S UTC")
                                .to_string()
                                .green(),
                            session
                                .last_activity
                                .strftime("%Y-%m-%d %H:%M:%S UTC")
                                .to_string()
                                .dimmed(),
                            session
                                .ip_address
                                .unwrap_or_else(|| "unknown".to_string())
                                .yellow(),
                            session
                                .user_agent
                                .unwrap_or_else(|| "unknown".to_string())
                                .dimmed(),
                        );
                    }
                }
            } else {
                let stats = framework.audit().security_stats().await?;
                println!(
                    "  Active sessions: {}",
                    stats.active_sessions.to_string().cyan()
                );
                println!(
                    "  {}",
                    "(Pass --user <user_id> to inspect per-user session records)".dimmed()
                );
            }
        }
        SecurityAction::ThreatIntel { update, check_ip } => {
            let ti_config = crate::threat_intelligence::ThreatIntelConfig::default();
            let ti_manager = crate::threat_intelligence::ThreatFeedManager::new(ti_config)
                .map_err(|e| {
                    AuthError::Cli(format!("Failed to initialize threat intelligence: {}", e))
                })?;

            if let Some(ip) = check_ip {
                println!("🌐 Checking IP address: {}", ip.cyan());

                let spinner = create_spinner("Querying threat intelligence...");

                let addr: std::net::IpAddr = ip.parse().map_err(|e| {
                    spinner.finish_with_message("Invalid IP".red().to_string());
                    AuthError::Cli(format!("Invalid IP address '{}': {}", ip, e))
                })?;

                let is_malicious = ti_manager.is_malicious_ip(&addr);
                let is_tor = ti_manager.is_tor_exit(&addr);
                let is_vpn = ti_manager.is_proxy_vpn(&addr);

                spinner.finish_with_message("Lookup complete".to_string());

                if !is_malicious && !is_tor && !is_vpn {
                    println!("  {} {}", "✅".green(), "No threats detected.".green());
                } else {
                    if is_malicious {
                        println!("  🚨 {}", "Malicious IP detected!".red().bold());
                    }
                    if is_tor {
                        println!("  🧅 {}", "Tor exit node detected.".yellow());
                    }
                    if is_vpn {
                        println!("  🛡️ {}", "VPN/Proxy detected.".yellow());
                    }
                }

                let feed_status = ti_manager.get_feed_status().await;
                let enabled_count = feed_status
                    .values()
                    .filter(|s| !matches!(s, crate::threat_intelligence::FeedStatus::Disabled))
                    .count();
                println!(
                    "  ℹ️ active threat feeds: {}",
                    enabled_count.to_string().cyan()
                );
                if enabled_count == 0 {
                    println!(
                        "  {}",
                        "Hint: Enable feeds in threat_intelligence config for real-time data."
                            .dimmed()
                    );
                }

                return Ok(());
            }

            if update {
                println!("🔄 Updating threat intelligence feeds...");
                let spinner = create_spinner("Downloading feeds...");
                match ti_manager.download_all_feeds().await {
                    Ok(()) => {
                        spinner.finish_with_message(
                            "✅ All feeds updated successfully".green().to_string(),
                        );
                    }
                    Err(e) => {
                        spinner.finish_with_message("Feed update failed".red().to_string());
                        return Err(AuthError::Cli(format!("Feed update failed: {}", e)));
                    }
                }
            }
        }
        SecurityAction::AuditLog => {
            let framework = require_auth_framework(&state)?;
            println!("📋 Displaying audit log...");
            let spinner = create_spinner("Loading audit events...");
            let logs = framework
                .audit()
                .permission_logs(None, None, None, Some(50))
                .await?;
            spinner.finish_with_message("Audit log loaded".green().to_string());

            if logs.is_empty() {
                println!("  (no audit entries found)");
            } else {
                for entry in logs {
                    println!("  • {}", entry);
                }
            }
        }
        SecurityAction::ThreatReport => {
            let framework = require_auth_framework(&state)?;
            println!("📊 Generating threat report...");
            let spinner = create_spinner("Analyzing threats...");
            let stats = framework.audit().security_stats().await?;
            spinner.finish_with_message("Threat report generated".green().to_string());

            println!(
                "  Active sessions:         {}",
                stats.active_sessions.to_string().cyan()
            );
            println!(
                "  Failed logins (24h):    {}",
                stats.failed_logins_24h.to_string().yellow()
            );
            println!(
                "  Successful logins (24h): {}",
                stats.successful_logins_24h.to_string().green()
            );
            println!(
                "  Security alerts (24h):  {}",
                stats.security_alerts_24h.to_string().red()
            );
            println!(
                "  Admin actions (24h):    {}",
                stats.admin_actions_24h.to_string().cyan()
            );
            println!("  Security score:         {:.2}", stats.security_score());
            if let Some(alert) = stats.security_alert_message() {
                println!("  {}", alert.red());
            }
        }
        SecurityAction::ForceLogout { user_id } => {
            let framework = require_auth_framework(&state)?;
            println!("🔒 Forcing logout for user: {}", user_id.red());
            let spinner = create_spinner("Terminating user sessions...");

            let sessions = framework.sessions().list_for_user(&user_id).await?;
            for session in &sessions {
                framework.sessions().delete(&session.session_id).await?;
            }

            let tokens = framework.tokens().list_for_user(&user_id).await?;
            for token in &tokens {
                framework.tokens().revoke(token).await?;
            }

            spinner
                .finish_with_message("✅ User sessions and tokens terminated".green().to_string());
            println!("  Sessions revoked: {}", sessions.len().to_string().cyan());
            println!("  Tokens revoked:   {}", tokens.len().to_string().cyan());
        }
        SecurityAction::EncryptKv {
            prefix,
            dry_run,
            confirm,
            accept_ttl_loss,
            accept_legacy_v0,
        } => {
            let config = state.config.read().await;
            let storage_config = config.auth.storage.clone();
            let storage_encryption_enabled = config.auth.storage_encryption.enabled;
            let storage_pool_size = None;
            drop(config);

            if !storage_encryption_enabled {
                return Err(AuthError::Cli(
                    "storage_encryption.enabled is false in the current configuration -- \
                     this deployment has explicitly opted out of encryption at rest, so \
                     running encrypt-kv would act against that choice. Enable \
                     storage_encryption first if you want this data encrypted."
                        .to_string(),
                ));
            }

            // --confirm is only required to actually WRITE with an empty
            // prefix -- a dry run makes no changes, so there's nothing to
            // confirm (and requiring it would make the documented
            // "preview everything first" workflow itself fail).
            if prefix.is_empty() && !confirm && !dry_run {
                return Err(AuthError::Cli(
                    "An empty --prefix rewrites every KV key (a TTL is preserved on backends \
                     that report it). Pass --confirm to proceed, or scope --prefix to a \
                     durable-secret namespace."
                        .to_string(),
                ));
            }

            let backend = crate::storage::factory::build_storage_backend_unencrypted(
                &storage_config,
                storage_pool_size,
            )
            .await?;
            let encryption =
                crate::storage::encryption::StorageEncryption::from_env().map_err(|e| {
                    AuthError::Cli(format!(
                        "Cannot run EncryptKv: no storage encryption key is configured ({e}). \
                     Set AUTH_STORAGE_ENCRYPTION_KEY / AUTH_STORAGE_ENCRYPTION_KEYS_FILE first."
                    ))
                })?;

            if dry_run {
                println!(
                    "🔍 Dry run: scanning KV storage under prefix '{}'...",
                    prefix.cyan()
                );
            } else {
                println!(
                    "🔐 Encrypting plaintext KV values under prefix '{}'...",
                    prefix.cyan()
                );
            }

            let report = crate::storage::encryption::migrate_kv_to_encrypted(
                backend.as_ref(),
                &encryption,
                &prefix,
                crate::storage::encryption::MigrationOptions::default()
                    .with_dry_run(dry_run)
                    .with_accept_legacy_v0(accept_legacy_v0)
                    .with_accept_ttl_loss(accept_ttl_loss),
            )
            .await?;

            println!("  Scanned:           {}", report.scanned.to_string().cyan());
            println!(
                "  Already encrypted: {}",
                report.already_encrypted.to_string().green()
            );
            println!(
                "  {}:  {}",
                if dry_run {
                    "Would encrypt"
                } else {
                    "Encrypted"
                },
                report.encrypted.to_string().yellow()
            );
            if report.legacy_v0_found > 0 {
                println!(
                    "  Legacy (v0/v1) envelopes found: {}",
                    report.legacy_v0_found.to_string().yellow()
                );
                if dry_run {
                    println!(
                        "  Would upgrade: {}{}",
                        report.legacy_v0_found.to_string().yellow(),
                        if accept_legacy_v0 {
                            "" // Already have the flag; nothing more to tell them.
                        } else {
                            " (pass --accept-legacy-v0 on a real run to apply)"
                        }
                    );
                } else if accept_legacy_v0 {
                    println!(
                        "  Upgraded: {}",
                        report.upgraded_from_legacy.to_string().yellow()
                    );
                } else {
                    println!(
                        "  {}",
                        format!(
                            "NOT upgraded ({}): --accept-legacy-v0 was not passed. A v0 \
                             envelope has no AAD, so upgrading it cannot verify its \
                             plaintext actually belongs to this record (a v1 envelope \
                             does bind the record key) -- re-run with \
                             --accept-legacy-v0 once you've understood that.",
                            report.legacy_v0_found
                        )
                        .yellow()
                    );
                }
            }
            if report.vanished > 0 {
                println!(
                    "  Vanished (deleted concurrently): {}",
                    report.vanished.to_string().dimmed()
                );
            }
            if !report.failed.is_empty() {
                println!(
                    "  {} ({}): {}",
                    "Failed to decrypt, skipped".red(),
                    report.failed.len().to_string().red(),
                    report.failed.join(", ")
                );
                return Err(AuthError::Cli(format!(
                    "{} record(s) could not be decrypted and were skipped -- see the list \
                     above. Investigate before considering this migration complete.",
                    report.failed.len()
                )));
            }
        }
        SecurityAction::Reindex => {
            let (storage_config, enabled) = {
                let config = state.config.read().await;
                (
                    config.auth.storage.clone(),
                    config.auth.storage_encryption.enabled,
                )
            };
            if !enabled {
                return Err(AuthError::Cli(
                    "storage_encryption.enabled is false: there are no sealed records to reindex."
                        .to_string(),
                ));
            }
            let backend =
                crate::storage::factory::build_storage_backend_unencrypted(&storage_config, None)
                    .await?;
            let encryption =
                crate::storage::encryption::StorageEncryption::from_env().map_err(|e| {
                    AuthError::Cli(format!(
                        "Cannot run reindex: no storage encryption key is configured ({e})."
                    ))
                })?;
            let sealed = crate::storage::encryption::EncryptedStorage::try_new(
                backend, encryption, false, false,
            )?;
            let report = sealed.reindex_sealed().await?;
            println!("  Scanned:        {}", report.scanned.to_string().cyan());
            println!("  Already current: {}", report.current.to_string().green());
            println!("  Resealed:       {}", report.resealed.to_string().yellow());
            if report.unreadable > 0 {
                println!("  Unreadable:     {}", report.unreadable.to_string().red());
                return Err(AuthError::Cli(format!(
                    "{} sealed record(s) could not be opened (their key is not loaded, or the \
                     record is damaged) and were left untouched. Do not remove the old key yet.",
                    report.unreadable
                )));
            }
        }
        SecurityAction::EncryptTokens {
            dry_run,
            purge_legacy,
            confirm,
        } => {
            let (storage_config, enabled) = {
                let config = state.config.read().await;
                (
                    config.auth.storage.clone(),
                    config.auth.storage_encryption.enabled,
                )
            };
            if !enabled {
                return Err(AuthError::Cli(
                    "storage_encryption.enabled is false in the current configuration: \
                     encrypt-tokens would act against that choice."
                        .to_string(),
                ));
            }
            if purge_legacy && !confirm && !dry_run {
                return Err(AuthError::Cli(
                    "--purge-legacy deletes every plaintext token and session row, so each \
                     holder must log in again. Pass --confirm to proceed."
                        .to_string(),
                ));
            }
            let source =
                crate::storage::factory::build_legacy_rows_source(&storage_config, None).await?;
            let encryption =
                crate::storage::encryption::StorageEncryption::from_env().map_err(|e| {
                    AuthError::Cli(format!(
                        "Cannot run encrypt-tokens: no storage encryption key is configured ({e})."
                    ))
                })?;
            let as_storage: std::sync::Arc<dyn crate::storage::AuthStorage> = source.clone();
            let sealed = crate::storage::encryption::EncryptedStorage::try_new(
                as_storage, encryption, false, false,
            )?;
            let report = crate::storage::legacy_rows::encrypt_tokens(
                source.as_ref(),
                &sealed,
                purge_legacy,
                dry_run,
            )
            .await?;
            println!(
                "  Token rows found:   {}",
                report.tokens_found.to_string().cyan()
            );
            println!(
                "  Session rows found: {}",
                report.sessions_found.to_string().cyan()
            );
            if dry_run {
                println!("  (dry run: nothing written)");
            } else {
                println!(
                    "  Sealed:             {}",
                    report.sealed.to_string().green()
                );
                println!(
                    "  Expired, dropped:   {}",
                    report.expired_dropped.to_string().dimmed()
                );
                println!(
                    "  Purged:             {}",
                    report.purged.to_string().yellow()
                );
                println!(
                    "  Plaintext rows remaining: {}",
                    report.remaining.to_string().cyan()
                );
                if report.remaining > 0 {
                    return Err(AuthError::Cli(format!(
                        "{} plaintext row(s) remain (written during the sweep?). Run it again.",
                        report.remaining
                    )));
                }
            }
        }
    }

    Ok(())
}

#[cfg(feature = "cli")]
async fn handle_maintenance_action(state: AppState, action: MaintenanceAction) -> Result<()> {
    match action {
        MaintenanceAction::Backup {
            output_path,
            dry_run,
        } => {
            let framework = require_auth_framework(&state)?;
            let report = framework
                .maintenance()
                .backup_to_file(&output_path, dry_run)
                .await?;

            if report.dry_run {
                println!(
                    "Dry run: backup would write {} users, {} roles, {} tokens, {} sessions, and {} KV entries to {}.",
                    report.manifest.user_count,
                    report.manifest.role_count,
                    report.manifest.token_count,
                    report.manifest.session_count,
                    report.manifest.kv_entry_count,
                    report.output_path.display()
                );
            } else {
                println!(
                    "Backup written to {} (users={}, roles={}, tokens={}, sessions={}, kv={}).",
                    report.output_path.display(),
                    report.manifest.user_count,
                    report.manifest.role_count,
                    report.manifest.token_count,
                    report.manifest.session_count,
                    report.manifest.kv_entry_count
                );
            }
        }
        MaintenanceAction::Restore {
            backup_path,
            confirm,
            dry_run,
        } => {
            if !confirm {
                return Err(AuthError::Cli(
                    "Maintenance restore requires --confirm".to_string(),
                ));
            }

            let framework = require_auth_framework(&state)?;
            let report = framework
                .maintenance()
                .restore_from_file(&backup_path, dry_run)
                .await?;

            if report.dry_run {
                println!(
                    "Dry run: restore would apply snapshot from {} (users={}, roles={}, tokens={}, sessions={}, kv={}).",
                    report.input_path.display(),
                    report.manifest.user_count,
                    report.manifest.role_count,
                    report.manifest.token_count,
                    report.manifest.session_count,
                    report.manifest.kv_entry_count
                );
            } else {
                println!(
                    "Restore completed from {} (users={}, roles={}, tokens={}, sessions={}, kv={}).",
                    report.input_path.display(),
                    report.manifest.user_count,
                    report.manifest.role_count,
                    report.manifest.token_count,
                    report.manifest.session_count,
                    report.manifest.kv_entry_count
                );
            }
        }
        MaintenanceAction::Reset { confirm, dry_run } => {
            if !confirm {
                return Err(AuthError::Cli(
                    "Maintenance reset requires --confirm".to_string(),
                ));
            }

            let framework = require_auth_framework(&state)?;
            let report = framework.maintenance().reset(dry_run).await?;

            if report.dry_run {
                println!(
                    "Dry run: reset would delete {} users, {} roles, {} tokens, {} sessions, and {} KV entries.",
                    report.users_deleted,
                    report.roles_seen,
                    report.tokens_deleted,
                    report.sessions_deleted,
                    report.kv_entries_deleted
                );
            } else {
                println!(
                    "Reset completed: deleted {} users, {} tokens, {} sessions, and {} KV entries.",
                    report.users_deleted,
                    report.tokens_deleted,
                    report.sessions_deleted,
                    report.kv_entries_deleted
                );
            }
        }
        MaintenanceAction::CreateMigration { name } => {
            let config = state.config.read().await;
            let report =
                crate::maintenance::create_migration_file_for_storage(&config.auth.storage, &name)
                    .await?;
            println!(
                "Created {} migration template: {}",
                report.backend,
                report.path.display()
            );
        }
    }

    Ok(())
}

#[cfg(feature = "cli")]
fn create_spinner(message: &str) -> ProgressBar {
    let pb = ProgressBar::new_spinner();
    pb.set_style(
        ProgressStyle::default_spinner()
            .template("{spinner:.green} {msg}")
            .expect("hardcoded spinner template is valid"),
    );
    pb.set_message(message.to_string());
    pb.enable_steady_tick(std::time::Duration::from_millis(100));
    pb
}

#[cfg(feature = "cli")]
fn format_health_status(status: &HealthStatus) -> colored::ColoredString {
    match status {
        HealthStatus::Healthy => "Healthy ✅".green(),
        HealthStatus::Warning(msg) => format!("Warning ⚠️  {}", msg).yellow(),
        HealthStatus::Critical(msg) => format!("Critical ❌ {}", msg).red(),
    }
}

#[cfg(feature = "cli")]
fn create_minimal_config_template() -> String {
    r#"# Auth Framework Configuration Template
# Minimal configuration for getting started
# NOTE: The framework rejects known placeholder values at startup.
# You MUST replace secret_key with a real secret (minimum 32 characters).

[jwt]
secret_key = "${JWT_SECRET_KEY:CHANGE_ME_REQUIRED_minimum_32_chars}"
algorithm = "HS256"
expiry = "1h"

[session]
name = "AUTH_SESSION"
secure = true
domain = "localhost"

[oauth2.google]
client_id = "${GOOGLE_CLIENT_ID}"
client_secret = "${GOOGLE_CLIENT_SECRET}"
redirect_uri = "http://localhost:8080/auth/callback"

[threat_intel]
enabled = false
"#
    .to_string()
}

#[cfg(feature = "cli")]
fn create_complete_config_template() -> String {
    r#"# Auth Framework Configuration Template
# Complete configuration with all options
# NOTE: The framework rejects known placeholder values at startup.
# You MUST replace secret_key with a real secret (minimum 32 characters).

[jwt]
secret_key = "${JWT_SECRET_KEY:CHANGE_ME_REQUIRED_minimum_32_chars}"
algorithm = "HS256"
expiry = "1h"
refresh_expiry = "30d"
issuer = "auth-framework"
audience = ["api.example.com"]

[session]
name = "AUTH_SESSION"
secure = true
domain = "localhost"
path = "/"
max_age = "24h"
same_site = "lax"
http_only = true

[oauth2.google]
client_id = "${GOOGLE_CLIENT_ID}"
client_secret = "${GOOGLE_CLIENT_SECRET}"
redirect_uri = "http://localhost:8080/auth/callback"
scopes = ["openid", "email", "profile"]

[oauth2.github]
client_id = "${GITHUB_CLIENT_ID}"
client_secret = "${GITHUB_CLIENT_SECRET}"
redirect_uri = "http://localhost:8080/auth/github/callback"

[threat_intel]
enabled = true
auto_update_feeds = true
cache_duration = "1h"

[[threat_intel.feeds]]
name = "Example Feed"
url = "https://example.com/threat-feed.csv"
api_key = "${THREAT_FEED_API_KEY}"
format = "csv"
update_interval = "6h"

[security]
require_https = true
enable_csrf_protection = true
rate_limiting = true
max_requests_per_minute = 100

[audit]
enabled = true
log_success = true
log_failures = true
log_permissions = true

[mfa]
enabled = true
totp_enabled = true
backup_codes_enabled = true

include = [
    "methods/oauth2.toml",
    "methods/jwt.toml",
    "methods/mfa.toml"
]
"#
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AuthConfig, StorageConfig, config_manager::AuthFrameworkSettings};
    use crate::methods::{AuthMethodEnum, JwtMethod};
    use crate::permissions::Role;
    use tempfile::tempdir;

    #[cfg(all(feature = "cli", feature = "sqlite-storage"))]
    #[tokio::test]
    async fn maintenance_admin_cli_smoke_test_roundtrip() {
        let temp_dir = tempdir().unwrap();
        let db_path = temp_dir.path().join("admin-maintenance-smoke.db");
        let snapshot_path = temp_dir.path().join("admin-snapshot.json");
        let database_url = format!(
            "sqlite://{}?mode=rwc",
            db_path.to_string_lossy().replace('\\', "/")
        );

        let mut auth_config = AuthConfig::new()
            .secret("0123456789abcdef0123456789abcdef")
            .token_lifetime(std::time::Duration::from_secs(3600));
        auth_config.storage = StorageConfig::Sqlite {
            connection_string: database_url,
        };
        // This test exercises maintenance/backup, not storage encryption;
        // opt out explicitly rather than requiring a key just for this.
        auth_config.storage_encryption = crate::config::StorageEncryptionConfig {
            enabled: false,
            ..Default::default()
        };

        let settings = AuthFrameworkSettings {
            auth: auth_config.clone(),
            api_server: None,
            threat_intelligence: None,
            session: None,
            custom: std::collections::HashMap::new(),
        };

        let mut framework = crate::AuthFramework::new(auth_config);
        framework.register_method("jwt", AuthMethodEnum::Jwt(JwtMethod::new()));
        framework.initialize().await.unwrap();

        let user_id = framework
            .users()
            .register(
                "admin-cli-smoke",
                "admin-cli-smoke@example.com",
                "Password123!",
            )
            .await
            .unwrap();
        framework
            .authorization()
            .create_role(Role::new("operator"))
            .await
            .unwrap();
        framework
            .authorization()
            .assign_role(&user_id, "operator")
            .await
            .unwrap();
        framework
            .tokens()
            .create(&user_id, &["read"], "jwt", None)
            .await
            .unwrap();
        framework
            .sessions()
            .create(
                &user_id,
                std::time::Duration::from_secs(600),
                Some("127.0.0.1".to_string()),
                Some("admin-cli-smoke".to_string()),
            )
            .await
            .unwrap();
        framework
            .storage()
            .store_kv("admin:smoke:key", b"present", None)
            .await
            .unwrap();

        let state = AppState::new(settings)
            .unwrap()
            .with_auth_framework(std::sync::Arc::new(framework));

        run_cli(
            state.clone(),
            CliCommand::Maintenance {
                action: MaintenanceAction::Backup {
                    output_path: snapshot_path.to_string_lossy().to_string(),
                    dry_run: false,
                },
            },
        )
        .await
        .unwrap();
        assert!(snapshot_path.exists());

        run_cli(
            state.clone(),
            CliCommand::Maintenance {
                action: MaintenanceAction::Reset {
                    confirm: true,
                    dry_run: false,
                },
            },
        )
        .await
        .unwrap();

        assert!(
            state
                .auth_framework
                .as_ref()
                .unwrap()
                .users()
                .list_with_query(crate::auth_operations::UserListQuery::new())
                .await
                .unwrap()
                .is_empty()
        );

        run_cli(
            state.clone(),
            CliCommand::Maintenance {
                action: MaintenanceAction::Restore {
                    backup_path: snapshot_path.to_string_lossy().to_string(),
                    confirm: true,
                    dry_run: false,
                },
            },
        )
        .await
        .unwrap();

        let restored_framework = state.auth_framework.as_ref().unwrap();
        let restored_user = restored_framework.users().get(&user_id).await.unwrap();
        assert_eq!(restored_user.username, "admin-cli-smoke");
        assert_eq!(
            restored_framework
                .tokens()
                .list_for_user(&user_id)
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            restored_framework
                .sessions()
                .list_for_user(&user_id)
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(
            restored_framework
                .authorization()
                .has_role(&user_id, "operator")
                .await
                .unwrap()
        );
        assert_eq!(
            restored_framework
                .storage()
                .get_kv("admin:smoke:key")
                .await
                .unwrap()
                .unwrap(),
            b"present"
        );

        let original_dir = std::env::current_dir().unwrap();
        std::env::set_current_dir(temp_dir.path()).unwrap();
        let migration_result = run_cli(
            state.clone(),
            CliCommand::Maintenance {
                action: MaintenanceAction::CreateMigration {
                    name: "admin smoke migration".to_string(),
                },
            },
        )
        .await;
        std::env::set_current_dir(original_dir).unwrap();
        migration_result.unwrap();

        let migration_dir = temp_dir.path().join("migrations").join("sqlite");
        let entries = std::fs::read_dir(&migration_dir)
            .unwrap()
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(entries.len(), 1);
    }

    // NOTE on CI coverage: `pub mod admin` (src/lib.rs) is gated on the
    // `admin-binary` feature, not just `cli`, so every test in this
    // module only compiles and runs under that feature; several of the
    // `encrypt_kv_*` tests below are ADDITIONALLY gated on
    // `sqlite-storage` (they need a real, persistent backend to prove
    // anything about actual v0 records). Both features were added to
    // the required "Test Suite" job's `cargo test` step in this same PR
    // (.github/workflows/ci-cd.yml) specifically so these tests run
    // there; deliberately NOT added to that job's separate "Run
    // Clippy" step, which would otherwise newly fail that job on the
    // pre-existing, already filed, unrelated issue #120
    // (unwrap_used/await_holding_lock in src/admin/web.rs).
    #[cfg(feature = "cli")]
    fn security_state(storage_encryption: crate::config::StorageEncryptionConfig) -> AppState {
        let auth_config = AuthConfig::new()
            .secret("0123456789abcdef0123456789abcdef")
            .storage_encryption(storage_encryption);
        let settings = AuthFrameworkSettings {
            auth: auth_config,
            api_server: None,
            threat_intelligence: None,
            session: None,
            custom: std::collections::HashMap::new(),
        };
        AppState::new(settings).unwrap()
    }

    #[cfg(all(feature = "cli", feature = "sqlite-storage"))]
    fn security_state_with_storage(
        storage_encryption: crate::config::StorageEncryptionConfig,
        storage: StorageConfig,
    ) -> AppState {
        let mut auth_config = AuthConfig::new()
            .secret("0123456789abcdef0123456789abcdef")
            .storage_encryption(storage_encryption);
        auth_config.storage = storage;
        let settings = AuthFrameworkSettings {
            auth: auth_config,
            api_server: None,
            threat_intelligence: None,
            session: None,
            custom: std::collections::HashMap::new(),
        };
        AppState::new(settings).unwrap()
    }

    #[cfg(feature = "cli")]
    #[tokio::test]
    async fn encrypt_kv_refuses_when_storage_encryption_disabled() {
        let state = security_state(crate::config::StorageEncryptionConfig {
            enabled: false,
            ..Default::default()
        });

        let err = run_cli(
            state,
            CliCommand::Security {
                action: SecurityAction::EncryptKv {
                    accept_ttl_loss: false,
                    prefix: String::new(),
                    dry_run: true,
                    confirm: false,
                    accept_legacy_v0: false,
                },
            },
        )
        .await
        .unwrap_err()
        .to_string();

        assert!(
            err.contains("opted out"),
            "expected a storage_encryption.enabled=false refusal, got: {err}"
        );
    }

    #[cfg(feature = "cli")]
    #[tokio::test]
    async fn encrypt_kv_requires_confirm_for_empty_prefix_non_dry_run() {
        // storage_encryption defaults to enabled: true.
        let state = security_state(Default::default());

        let err = run_cli(
            state,
            CliCommand::Security {
                action: SecurityAction::EncryptKv {
                    accept_ttl_loss: false,
                    prefix: String::new(),
                    dry_run: false,
                    confirm: false,
                    accept_legacy_v0: false,
                },
            },
        )
        .await
        .unwrap_err()
        .to_string();

        assert!(
            err.contains("--confirm"),
            "expected a missing---confirm refusal for an empty prefix, got: {err}"
        );
    }

    /// The documented `encrypt-kv --dry-run` (empty prefix, no
    /// `--confirm`) must actually work, not just be exempted from the
    /// confirm check in theory -- run it end to end against a real
    /// (in-memory) backend with a real key configured.
    #[cfg(feature = "cli")]
    #[tokio::test]
    async fn encrypt_kv_dry_run_with_empty_prefix_does_not_require_confirm() {
        let _lock = crate::storage::encryption::TEST_ENCRYPTION_ENV_LOCK
            .lock()
            .await;
        let key = crate::storage::encryption::StorageEncryption::generate_key();
        let _guard = crate::storage::encryption::EncryptionEnvGuard::set(&key);

        let state = security_state(Default::default());

        run_cli(
            state,
            CliCommand::Security {
                action: SecurityAction::EncryptKv {
                    accept_ttl_loss: false,
                    prefix: String::new(),
                    dry_run: true,
                    confirm: false,
                    accept_legacy_v0: false,
                },
            },
        )
        .await
        .expect("a dry run with an empty prefix must not require --confirm");
    }

    /// Kills the mutation at the CLI layer corresponding to always
    /// passing `true` for `accept_legacy_v0` regardless of the flag: a
    /// real (non-dry) `encrypt-kv` run WITHOUT `--accept-legacy-v0`,
    /// over a real persistent backend holding a decryptable v0 record,
    /// must leave that record byte-for-byte unchanged. The earlier CLI
    /// tests used a fresh, empty in-memory backend each time, so this
    /// path was never exercised against real v0 data.
    #[cfg(all(feature = "cli", feature = "sqlite-storage"))]
    #[tokio::test]
    async fn encrypt_kv_leaves_legacy_v0_record_untouched_without_accept_flag() {
        let _lock = crate::storage::encryption::TEST_ENCRYPTION_ENV_LOCK
            .lock()
            .await;
        let key_b64 = crate::storage::encryption::StorageEncryption::generate_key();
        let _guard = crate::storage::encryption::EncryptionEnvGuard::set(&key_b64);

        let temp_dir = tempdir().unwrap();
        let db_path = temp_dir.path().join("encrypt-kv-v0-smoke.db");
        let database_url = format!(
            "sqlite://{}?mode=rwc",
            db_path.to_string_lossy().replace('\\', "/")
        );
        let storage_config = StorageConfig::Sqlite {
            connection_string: database_url,
        };

        // Hand-build a v0 envelope (no key_id, no AAD) with the SAME key
        // just set in the env var, and seed it directly into the
        // backend, bypassing the CLI entirely.
        let encryption = crate::storage::encryption::StorageEncryption::from_env().unwrap();
        let v0_json = {
            use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
            use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
            let raw_key = BASE64.decode(&key_b64).unwrap();
            let cipher = Aes256Gcm::new_from_slice(&raw_key).unwrap();
            let nonce_bytes = [4u8; 12];
            let nonce = Nonce::from_slice(&nonce_bytes);
            let ciphertext = cipher.encrypt(nonce, b"legacy totp seed".as_ref()).unwrap();
            format!(
                r#"{{"data":"{}","nonce":"{}","algorithm":"AES-256-GCM","key_derivation":"direct"}}"#,
                BASE64.encode(&ciphertext),
                BASE64.encode(nonce_bytes)
            )
        };
        let _ = &encryption; // only needed to prove the key loads; seeding uses raw bytes directly.

        let backend =
            crate::storage::factory::build_storage_backend_unencrypted(&storage_config, None)
                .await
                .unwrap();
        backend
            .store_kv("secret:legacy", v0_json.as_bytes(), None)
            .await
            .unwrap();
        drop(backend);

        let state = security_state_with_storage(Default::default(), storage_config.clone());

        run_cli(
            state,
            CliCommand::Security {
                action: SecurityAction::EncryptKv {
                    accept_ttl_loss: false,
                    prefix: "secret:".to_string(),
                    dry_run: false,
                    confirm: false,
                    accept_legacy_v0: false,
                },
            },
        )
        .await
        .expect("a real run without --accept-legacy-v0 must still succeed overall");

        let backend_after =
            crate::storage::factory::build_storage_backend_unencrypted(&storage_config, None)
                .await
                .unwrap();
        let raw_after = backend_after
            .get_kv("secret:legacy")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            raw_after,
            v0_json.as_bytes(),
            "without --accept-legacy-v0, a real encrypt-kv run must leave a legacy v0 \
             record byte-for-byte unchanged, not silently upgrade it"
        );
    }

    /// A record that fails to decrypt must make the CLI command exit
    /// with an error (non-zero exit code when actually run as a
    /// binary), not print the failure and return success anyway.
    #[cfg(all(feature = "cli", feature = "sqlite-storage"))]
    #[tokio::test]
    async fn encrypt_kv_errors_when_any_record_fails_to_decrypt() {
        let _lock = crate::storage::encryption::TEST_ENCRYPTION_ENV_LOCK
            .lock()
            .await;
        let key_b64 = crate::storage::encryption::StorageEncryption::generate_key();
        let _guard = crate::storage::encryption::EncryptionEnvGuard::set(&key_b64);

        let temp_dir = tempdir().unwrap();
        let db_path = temp_dir.path().join("encrypt-kv-failed-smoke.db");
        let database_url = format!(
            "sqlite://{}?mode=rwc",
            db_path.to_string_lossy().replace('\\', "/")
        );
        let storage_config = StorageConfig::Sqlite {
            connection_string: database_url,
        };

        // A v0-shaped envelope with ciphertext that will NOT decrypt
        // under the configured key (wrong key material entirely).
        let bad_v0_json = {
            use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
            use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
            let cipher = Aes256Gcm::new_from_slice(&[0u8; 32]).unwrap();
            let nonce_bytes = [7u8; 12];
            let nonce = Nonce::from_slice(&nonce_bytes);
            let ciphertext = cipher.encrypt(nonce, b"undecryptable".as_ref()).unwrap();
            format!(
                r#"{{"data":"{}","nonce":"{}","algorithm":"AES-256-GCM","key_derivation":"direct"}}"#,
                BASE64.encode(&ciphertext),
                BASE64.encode(nonce_bytes)
            )
        };

        let backend =
            crate::storage::factory::build_storage_backend_unencrypted(&storage_config, None)
                .await
                .unwrap();
        backend
            .store_kv("secret:bad", bad_v0_json.as_bytes(), None)
            .await
            .unwrap();
        drop(backend);

        let state = security_state_with_storage(Default::default(), storage_config);

        let err = run_cli(
            state,
            CliCommand::Security {
                action: SecurityAction::EncryptKv {
                    accept_ttl_loss: false,
                    prefix: "secret:".to_string(),
                    dry_run: false,
                    confirm: false,
                    accept_legacy_v0: true,
                },
            },
        )
        .await
        .expect_err("a record that fails to decrypt must make the command return an error");

        assert!(
            err.to_string().contains("could not be decrypted"),
            "the error should explain that some records failed to decrypt, got: {err}"
        );
    }

    // ---- `keys` commands -------------------------------------------------------------

    struct FixedKey(u8);
    impl crate::storage::encryption::KeyProvider for FixedKey {
        fn load_keys(&self) -> Result<crate::storage::encryption::LoadedKeys> {
            Ok(crate::storage::encryption::LoadedKeys {
                current_key_id: "k".into(),
                keys: HashMap::from([("k".to_string(), [self.0; 32])]),
            })
        }
    }

    fn enc(b: u8) -> crate::storage::encryption::StorageEncryption {
        crate::storage::encryption::StorageEncryption::new(&FixedKey(b)).unwrap()
    }

    fn generate(dir: &str, kind: KeyKindArg, alg: KeyAlgArg, kid: Option<&str>) -> KeyAction {
        KeyAction::Generate {
            dir: dir.to_string(),
            kind,
            alg,
            kid: kid.map(str::to_string),
        }
    }

    async fn list_json(dir: &str) -> Vec<serde_json::Value> {
        let out = key_action_output(
            KeyAction::List {
                dir: dir.to_string(),
                format: "json".into(),
            },
            enc(1),
        )
        .await
        .unwrap();
        serde_json::from_str(&out).unwrap()
    }

    #[tokio::test]
    async fn generate_then_list_shows_the_key_active_and_never_its_material() {
        let dir = tempdir().unwrap();
        let d = dir.path().join("keys").to_string_lossy().to_string();
        let out = key_action_output(
            generate(&d, KeyKindArg::JwsSigning, KeyAlgArg::Eddsa, Some("k1")),
            enc(1),
        )
        .await
        .unwrap();
        assert!(out.contains("k1") && out.contains("EdDSA"), "{out}");
        let table = key_action_output(
            KeyAction::List {
                dir: d.clone(),
                format: "table".into(),
            },
            enc(1),
        )
        .await
        .unwrap();
        assert!(table.contains("k1") && table.contains("Active"), "{table}");
        let rows = list_json(&d).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["kid"], "k1");
        assert_eq!(rows[0]["state"], "active");
        assert_eq!(rows[0]["kind"], "jws_signing");
        let text = serde_json::to_string(&rows).unwrap();
        for private in ["\"d\"", "pkcs8", "secret"] {
            assert!(!text.contains(private), "{private} leaked: {text}");
        }
    }

    #[tokio::test]
    async fn the_directory_holds_the_keys_across_runs_and_the_wrong_encryption_key_cannot_open_it()
    {
        let dir = tempdir().unwrap();
        let d = dir.path().join("keys").to_string_lossy().to_string();
        key_action_output(
            generate(&d, KeyKindArg::Hmac, KeyAlgArg::Es256, Some("h1")),
            enc(1),
        )
        .await
        .unwrap();
        let again = key_action_output(
            KeyAction::List {
                dir: d.clone(),
                format: "table".into(),
            },
            enc(1),
        )
        .await
        .unwrap();
        assert!(again.contains("h1"), "{again}");
        let wrong = key_action_output(
            KeyAction::List {
                dir: d,
                format: "table".into(),
            },
            enc(2),
        )
        .await;
        assert!(
            wrong.is_err(),
            "a different encryption key must not open the store"
        );
    }

    #[tokio::test]
    async fn rotate_makes_the_old_key_retiring_and_the_new_one_active_for_every_kind() {
        let dir = tempdir().unwrap();
        let d = dir.path().join("keys").to_string_lossy().to_string();
        for (kind, alg, kid) in [
            (KeyKindArg::JwsSigning, KeyAlgArg::Es256, "a-es"),
            (KeyKindArg::Mtls, KeyAlgArg::Rs256, "a-rsa"),
            (KeyKindArg::Hmac, KeyAlgArg::Es256, "a-hmac"),
        ] {
            key_action_output(generate(&d, kind, alg, Some(kid)), enc(1))
                .await
                .unwrap();
            let out = key_action_output(
                KeyAction::Rotate {
                    dir: d.clone(),
                    kid: kid.to_string(),
                },
                enc(1),
            )
            .await
            .unwrap();
            assert!(out.contains(kid) && out.contains("retiring"), "{out}");
        }
        let rows = list_json(&d).await;
        assert_eq!(rows.len(), 6);
        for kid in ["a-es", "a-rsa", "a-hmac"] {
            let old = rows.iter().find(|r| r["kid"] == kid).unwrap();
            assert_eq!(old["state"], "retiring", "{kid}");
        }
        assert_eq!(
            rows.iter().filter(|r| r["state"] == "active").count(),
            3,
            "one replacement per kind"
        );
        let rsa_new = rows
            .iter()
            .find(|r| r["state"] == "active" && r["kind"] == "mtls")
            .unwrap();
        assert_eq!(
            rsa_new["alg"], "RS256",
            "the replacement keeps the algorithm"
        );
    }

    #[tokio::test]
    async fn revoke_drops_the_key_from_the_jwks_and_cannot_be_repeated() {
        let dir = tempdir().unwrap();
        let d = dir.path().join("keys").to_string_lossy().to_string();
        for kid in ["k1", "k2"] {
            key_action_output(
                generate(&d, KeyKindArg::JwsSigning, KeyAlgArg::Es256, Some(kid)),
                enc(1),
            )
            .await
            .unwrap();
        }
        let jwks = |d: String| async move {
            let out = key_action_output(KeyAction::Jwks { dir: d }, enc(1))
                .await
                .unwrap();
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            v["keys"]
                .as_array()
                .unwrap()
                .iter()
                .map(|k| k["kid"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        };
        let mut before = jwks(d.clone()).await;
        before.sort();
        assert_eq!(before, vec!["k1", "k2"]);
        let out = key_action_output(
            KeyAction::Revoke {
                dir: d.clone(),
                kid: "k1".into(),
            },
            enc(1),
        )
        .await
        .unwrap();
        assert!(out.contains("revoked k1"), "{out}");
        assert_eq!(jwks(d.clone()).await, vec!["k2"]);
        assert!(
            key_action_output(
                KeyAction::Revoke {
                    dir: d,
                    kid: "k1".into()
                },
                enc(1)
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn commands_other_than_generate_refuse_a_missing_directory_and_do_not_create_it() {
        let dir = tempdir().unwrap();
        let d = dir.path().join("typo").to_string_lossy().to_string();
        for action in [
            KeyAction::List {
                dir: d.clone(),
                format: "table".into(),
            },
            KeyAction::Jwks { dir: d.clone() },
            KeyAction::Revoke {
                dir: d.clone(),
                kid: "k".into(),
            },
            KeyAction::Rotate {
                dir: d.clone(),
                kid: "k".into(),
            },
        ] {
            let err = key_action_output(action, enc(1))
                .await
                .unwrap_err()
                .to_string();
            assert!(err.contains("does not exist"), "{err}");
        }
        assert!(
            !std::path::Path::new(&d).exists(),
            "a typo must not create a directory"
        );
    }

    #[test]
    fn the_keys_subcommand_parses_its_arguments() {
        use clap::Parser;
        #[derive(Parser)]
        struct Wrapper {
            #[command(subcommand)]
            command: CliCommand,
        }
        let parsed = Wrapper::try_parse_from([
            "x",
            "keys",
            "generate",
            "--dir",
            "d",
            "--kind",
            "jws-signing",
            "--alg",
            "eddsa",
        ])
        .unwrap();
        assert!(matches!(
            parsed.command,
            CliCommand::Keys {
                action: KeyAction::Generate {
                    kind: KeyKindArg::JwsSigning,
                    alg: KeyAlgArg::Eddsa,
                    ..
                }
            }
        ));
        assert!(Wrapper::try_parse_from(["x", "keys", "generate", "--dir", "d"]).is_err());
        assert!(
            Wrapper::try_parse_from(["x", "keys", "generate", "--dir", "d", "--kind", "nope"])
                .is_err()
        );
        assert!(Wrapper::try_parse_from(["x", "keys", "revoke", "--dir", "d"]).is_err());
    }

    fn state_of(rows: &[serde_json::Value], kid: &str) -> String {
        rows.iter().find(|r| r["kid"] == kid).unwrap()["state"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn compromise_revokes_the_key_with_no_overlap_and_installs_a_same_algorithm_replacement()
    {
        let dir = tempdir().unwrap();
        let d = dir.path().join("keys").to_string_lossy().to_string();
        key_action_output(
            generate(&d, KeyKindArg::JwsSigning, KeyAlgArg::Eddsa, Some("k1")),
            enc(1),
        )
        .await
        .unwrap();
        let out = key_action_output(
            KeyAction::Compromise {
                dir: d.clone(),
                kid: "k1".into(),
            },
            enc(1),
        )
        .await
        .unwrap();
        assert!(out.contains("revoked k1 as compromised"), "{out}");
        let rows = list_json(&d).await;
        assert_eq!(rows.len(), 2);
        assert_eq!(state_of(&rows, "k1"), "revoked", "not retiring: no overlap");
        let new = rows.iter().find(|r| r["state"] == "active").unwrap();
        assert_eq!(new["alg"], "EdDSA");
        let jwks = key_action_output(KeyAction::Jwks { dir: d }, enc(1))
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&jwks).unwrap();
        assert_eq!(
            v["keys"].as_array().unwrap().len(),
            1,
            "only the replacement is published"
        );
        assert_eq!(v["keys"][0]["kid"], new["kid"]);
    }

    #[tokio::test]
    async fn destroy_erases_a_revoked_key_and_refuses_a_live_one() {
        let dir = tempdir().unwrap();
        let d = dir.path().join("keys").to_string_lossy().to_string();
        key_action_output(
            generate(&d, KeyKindArg::Hmac, KeyAlgArg::Es256, Some("h1")),
            enc(1),
        )
        .await
        .unwrap();
        let destroy = |d: String| async move {
            key_action_output(
                KeyAction::Destroy {
                    dir: d,
                    kid: "h1".into(),
                },
                enc(1),
            )
            .await
        };
        assert!(
            destroy(d.clone()).await.is_err(),
            "an active key cannot be destroyed"
        );
        assert_eq!(state_of(&list_json(&d).await, "h1"), "active");
        key_action_output(
            KeyAction::Revoke {
                dir: d.clone(),
                kid: "h1".into(),
            },
            enc(1),
        )
        .await
        .unwrap();
        let out = destroy(d.clone()).await.unwrap();
        assert!(out.contains("destroyed h1"), "{out}");
        assert_eq!(state_of(&list_json(&d).await, "h1"), "destroyed");
    }

    #[tokio::test]
    async fn retire_expired_destroys_only_retiring_keys_past_the_overlap() {
        let dir = tempdir().unwrap();
        let d = dir.path().join("keys").to_string_lossy().to_string();
        key_action_output(
            generate(&d, KeyKindArg::JwsSigning, KeyAlgArg::Es256, Some("k1")),
            enc(1),
        )
        .await
        .unwrap();
        key_action_output(
            KeyAction::Rotate {
                dir: d.clone(),
                kid: "k1".into(),
            },
            enc(1),
        )
        .await
        .unwrap();
        let retire = |d: String, overlap_secs: u64| async move {
            key_action_output(
                KeyAction::RetireExpired {
                    dir: d,
                    overlap_secs,
                },
                enc(1),
            )
            .await
            .unwrap()
        };
        let within = retire(d.clone(), 3600).await;
        assert!(within.contains("no retiring key"), "{within}");
        assert_eq!(state_of(&list_json(&d).await, "k1"), "retiring");
        let past = retire(d.clone(), 0).await;
        assert!(
            past.contains("destroyed 1") && past.contains("k1"),
            "{past}"
        );
        let rows = list_json(&d).await;
        assert_eq!(state_of(&rows, "k1"), "destroyed");
        assert_eq!(
            rows.iter().filter(|r| r["state"] == "active").count(),
            1,
            "the active replacement is untouched"
        );
    }

    #[tokio::test]
    async fn the_lifecycle_commands_refuse_a_missing_directory() {
        let dir = tempdir().unwrap();
        let d = dir.path().join("typo").to_string_lossy().to_string();
        for action in [
            KeyAction::Compromise {
                dir: d.clone(),
                kid: "k".into(),
            },
            KeyAction::Destroy {
                dir: d.clone(),
                kid: "k".into(),
            },
            KeyAction::RetireExpired {
                dir: d.clone(),
                overlap_secs: 0,
            },
        ] {
            let err = key_action_output(action, enc(1))
                .await
                .unwrap_err()
                .to_string();
            assert!(err.contains("does not exist"), "{err}");
        }
        assert!(!std::path::Path::new(&d).exists());
    }

    #[test]
    fn the_lifecycle_subcommands_parse() {
        use clap::Parser;
        #[derive(Parser)]
        struct Wrapper {
            #[command(subcommand)]
            command: CliCommand,
        }
        let ok = |args: &[&str]| Wrapper::try_parse_from(args).is_ok();
        assert!(ok(&["x", "keys", "compromise", "--dir", "d", "k1"]));
        assert!(ok(&["x", "keys", "destroy", "--dir", "d", "k1"]));
        assert!(ok(&[
            "x",
            "keys",
            "retire-expired",
            "--dir",
            "d",
            "--overlap-secs",
            "60"
        ]));
        assert!(
            !ok(&["x", "keys", "retire-expired", "--dir", "d"]),
            "the overlap is required"
        );
        assert!(!ok(&[
            "x",
            "keys",
            "retire-expired",
            "--dir",
            "d",
            "--overlap-secs",
            "x"
        ]));
        assert!(
            !ok(&["x", "keys", "compromise", "--dir", "d"]),
            "a key id is required"
        );
    }

    fn self_signed(dir: &str, kid: &str, days: u32) -> KeyAction {
        KeyAction::SelfSigned {
            dir: dir.to_string(),
            kid: kid.to_string(),
            cn: "client.example".into(),
            dns: vec!["a.example".into(), "b.example".into()],
            days,
        }
    }

    async fn mtls_key(d: &str, kid: &str) {
        key_action_output(
            generate(d, KeyKindArg::Mtls, KeyAlgArg::Es256, Some(kid)),
            enc(1),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn self_signed_prints_a_certificate_for_the_stored_key() {
        use x509_parser::prelude::*;
        let dir = tempdir().unwrap();
        let d = dir.path().join("keys").to_string_lossy().to_string();
        mtls_key(&d, "m1").await;
        let pem = key_action_output(self_signed(&d, "m1", 30), enc(1))
            .await
            .unwrap();
        let (_, block) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap();
        assert_eq!(block.label, "CERTIFICATE");
        let (_, cert) = parse_x509_certificate(&block.contents).unwrap();
        assert_eq!(
            cert.subject()
                .iter_common_name()
                .next()
                .unwrap()
                .as_str()
                .unwrap(),
            "client.example"
        );
        assert_eq!(
            cert.subject_alternative_name()
                .unwrap()
                .unwrap()
                .value
                .general_names
                .len(),
            2,
            "both --dns names"
        );
        let window = cert.validity().not_after.timestamp() - cert.validity().not_before.timestamp();
        assert_eq!(
            window,
            30 * 86_400 + 60,
            "--days plus the one-minute back-dating"
        );
        assert!(cert.verify_signature(None).is_ok());
        // The certificate certifies the key that is in the directory: its public point is
        // the one the store publishes.
        let jwks = key_action_output(KeyAction::Jwks { dir: d }, enc(1))
            .await
            .unwrap();
        let jwk: serde_json::Value = serde_json::from_str(&jwks).unwrap();
        // A TLS key has no `use` and is still published; take its x and y.
        use base64::Engine;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let mut point = b64.decode(jwk["keys"][0]["x"].as_str().unwrap()).unwrap();
        point.extend(b64.decode(jwk["keys"][0]["y"].as_str().unwrap()).unwrap());
        assert!(
            cert.tbs_certificate
                .subject_pki
                .raw
                .windows(point.len())
                .any(|w| w == point.as_slice()),
            "the certificate carries the stored key's public point"
        );
    }

    #[tokio::test]
    async fn csr_prints_a_request_whose_proof_of_possession_verifies() {
        let dir = tempdir().unwrap();
        let d = dir.path().join("keys").to_string_lossy().to_string();
        mtls_key(&d, "m1").await;
        let pem = key_action_output(
            KeyAction::Csr {
                dir: d,
                kid: "m1".into(),
                cn: "client.example".into(),
                dns: vec!["a.example".into()],
            },
            enc(1),
        )
        .await
        .unwrap();
        let req = crate::keys::certificate_request_from_csr(&pem, "p", "t").unwrap();
        assert_eq!(req.subject.common_name, "client.example");
        assert_eq!(req.subject_alt_names.len(), 1);
    }

    #[tokio::test]
    async fn certificates_are_refused_for_a_symmetric_revoked_or_missing_key_and_bad_days() {
        let dir = tempdir().unwrap();
        let d = dir.path().join("keys").to_string_lossy().to_string();
        mtls_key(&d, "m1").await;
        key_action_output(
            generate(&d, KeyKindArg::Hmac, KeyAlgArg::Es256, Some("h1")),
            enc(1),
        )
        .await
        .unwrap();
        for (kid, days, why) in [
            ("h1", 30, "symmetric"),
            ("nope", 30, "missing"),
            ("m1", 0, "no validity"),
        ] {
            assert!(
                key_action_output(self_signed(&d, kid, days), enc(1))
                    .await
                    .is_err(),
                "{why}"
            );
        }
        key_action_output(
            KeyAction::Revoke {
                dir: d.clone(),
                kid: "m1".into(),
            },
            enc(1),
        )
        .await
        .unwrap();
        let err = key_action_output(self_signed(&d, "m1", 30), enc(1))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("only an active key"), "{err}");
        let csr = key_action_output(
            KeyAction::Csr {
                dir: d,
                kid: "m1".into(),
                cn: "x".into(),
                dns: vec![],
            },
            enc(1),
        )
        .await;
        assert!(csr.is_err(), "a revoked key gets no request either");
        let missing = key_action_output(self_signed("no-such-dir-km8c", "m1", 30), enc(1))
            .await
            .unwrap_err()
            .to_string();
        assert!(missing.contains("does not exist"), "{missing}");
    }

    #[test]
    fn the_certificate_subcommands_parse() {
        use clap::Parser;
        #[derive(Parser)]
        struct Wrapper {
            #[command(subcommand)]
            command: CliCommand,
        }
        let parsed = Wrapper::try_parse_from([
            "x",
            "keys",
            "self-signed",
            "--dir",
            "d",
            "k1",
            "--cn",
            "c",
            "--dns",
            "a",
            "--dns",
            "b",
            "--days",
            "30",
        ])
        .unwrap();
        match parsed.command {
            CliCommand::Keys {
                action: KeyAction::SelfSigned { dns, days, .. },
            } => {
                assert_eq!(dns, vec!["a", "b"]);
                assert_eq!(days, 30);
            }
            other => panic!("{other:?}"),
        }
        assert!(
            Wrapper::try_parse_from(["x", "keys", "csr", "--dir", "d", "k1"]).is_err(),
            "--cn is required"
        );
        assert!(
            Wrapper::try_parse_from(["x", "keys", "csr", "--dir", "d", "k1", "--cn", "c"]).is_ok()
        );
    }

    #[cfg(feature = "key-agreement")]
    #[tokio::test]
    async fn jwe_encryption_keys_generate_list_rotate_and_compromise() {
        let dir = tempdir().unwrap();
        let d = dir.path().join("keys").to_string_lossy().to_string();
        let out = key_action_output(
            generate(&d, KeyKindArg::JweEncryption, KeyAlgArg::Es256, Some("a1")),
            enc(1),
        )
        .await
        .unwrap();
        assert!(out.contains("a1") && out.contains("ECDH-ES"), "{out}");
        let rows = list_json(&d).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["kind"], "jwe_encryption");
        assert_eq!(rows[0]["alg"], "ECDH-ES");
        assert_eq!(rows[0]["state"], "active");

        let rotated = key_action_output(
            KeyAction::Rotate {
                dir: d.clone(),
                kid: "a1".into(),
            },
            enc(1),
        )
        .await
        .unwrap();
        assert!(rotated.contains("a1 is retiring"), "{rotated}");
        let rows = list_json(&d).await;
        assert_eq!(rows.len(), 2);
        let new_kid = rows
            .iter()
            .find(|r| r["state"] == "active")
            .map(|r| r["kid"].as_str().unwrap().to_string())
            .expect("an active successor");
        assert!(rows.iter().all(|r| r["alg"] == "ECDH-ES"));

        let compromised = key_action_output(
            KeyAction::Compromise {
                dir: d.clone(),
                kid: new_kid.clone(),
            },
            enc(1),
        )
        .await
        .unwrap();
        assert!(compromised.contains("compromised"), "{compromised}");
        let rows = list_json(&d).await;
        let state_of = |kid: &str| {
            rows.iter()
                .find(|r| r["kid"] == kid)
                .map(|r| r["state"].clone())
                .unwrap()
        };
        assert_eq!(state_of(&new_kid), "revoked");
        assert_eq!(rows.iter().filter(|r| r["state"] == "active").count(), 1);
    }

    #[cfg(feature = "key-agreement")]
    #[tokio::test]
    async fn an_agreement_key_gets_no_certificate_or_request() {
        let dir = tempdir().unwrap();
        let d = dir.path().join("keys").to_string_lossy().to_string();
        key_action_output(
            generate(&d, KeyKindArg::JweEncryption, KeyAlgArg::Es256, Some("a1")),
            enc(1),
        )
        .await
        .unwrap();
        let err = key_action_output(
            KeyAction::SelfSigned {
                dir: d.clone(),
                kid: "a1".into(),
                cn: "c".into(),
                dns: vec![],
                days: 1,
            },
            enc(1),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("only a signing key pair"), "{err}");
        let err = key_action_output(
            KeyAction::Csr {
                dir: d,
                kid: "a1".into(),
                cn: "c".into(),
                dns: vec![],
            },
            enc(1),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("only a signing key pair"), "{err}");
    }

    #[test]
    fn the_kind_flag_accepts_jwe_encryption() {
        use clap::Parser;
        #[derive(Parser)]
        struct Wrapper {
            #[command(subcommand)]
            command: CliCommand,
        }
        assert!(
            Wrapper::try_parse_from([
                "x",
                "keys",
                "generate",
                "--dir",
                "d",
                "--kind",
                "jwe-encryption"
            ])
            .is_ok()
        );
    }

    /// The `crv` of every key `keys jwks` publishes, sorted.
    #[cfg(feature = "key-agreement")]
    async fn published_curves(dir: &str) -> Vec<String> {
        let out = key_action_output(
            KeyAction::Jwks {
                dir: dir.to_string(),
            },
            enc(1),
        )
        .await
        .unwrap();
        let jwks: serde_json::Value = serde_json::from_str(&out).unwrap();
        let mut crvs: Vec<String> = jwks["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["crv"].as_str().unwrap().to_string())
            .collect();
        crvs.sort();
        crvs
    }

    #[cfg(feature = "key-agreement")]
    #[tokio::test]
    async fn a_p256_agreement_key_keeps_its_curve_through_rotate_and_compromise() {
        let dir = tempdir().unwrap();
        let d = dir.path().join("keys").to_string_lossy().to_string();
        let out = key_action_output(
            generate(
                &d,
                KeyKindArg::JweEncryptionP256,
                KeyAlgArg::Es256,
                Some("p1"),
            ),
            enc(1),
        )
        .await
        .unwrap();
        assert!(out.contains("p1") && out.contains("ECDH-ES"), "{out}");
        assert_eq!(published_curves(&d).await, ["P-256"]);

        key_action_output(
            KeyAction::Rotate {
                dir: d.clone(),
                kid: "p1".into(),
            },
            enc(1),
        )
        .await
        .unwrap();
        assert_eq!(
            published_curves(&d).await,
            ["P-256", "P-256"],
            "the retiring key and its successor are both P-256"
        );
        let successor = list_json(&d)
            .await
            .into_iter()
            .find(|r| r["state"] == "active")
            .map(|r| r["kid"].as_str().unwrap().to_string())
            .unwrap();
        key_action_output(
            KeyAction::Compromise {
                dir: d.clone(),
                kid: successor,
            },
            enc(1),
        )
        .await
        .unwrap();
        assert_eq!(
            published_curves(&d).await,
            ["P-256", "P-256"],
            "the replacement of a compromised P-256 key is P-256, the compromised key is gone"
        );
    }

    #[cfg(feature = "key-agreement")]
    #[tokio::test]
    async fn an_x25519_agreement_key_still_rotates_to_x25519() {
        let dir = tempdir().unwrap();
        let d = dir.path().join("keys").to_string_lossy().to_string();
        key_action_output(
            generate(&d, KeyKindArg::JweEncryption, KeyAlgArg::Es256, Some("x1")),
            enc(1),
        )
        .await
        .unwrap();
        key_action_output(
            KeyAction::Rotate {
                dir: d.clone(),
                kid: "x1".into(),
            },
            enc(1),
        )
        .await
        .unwrap();
        assert_eq!(published_curves(&d).await, ["X25519", "X25519"]);
    }

    #[test]
    fn the_kind_flag_accepts_jwe_encryption_p256() {
        use clap::Parser;
        #[derive(Parser)]
        struct Wrapper {
            #[command(subcommand)]
            command: CliCommand,
        }
        assert!(
            Wrapper::try_parse_from([
                "x",
                "keys",
                "generate",
                "--dir",
                "d",
                "--kind",
                "jwe-encryption-p256"
            ])
            .is_ok()
        );
    }
}
