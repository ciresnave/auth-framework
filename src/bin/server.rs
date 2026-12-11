// SPDX-License-Identifier: MIT OR Apache-2.0
use anyhow::{Context, Result, anyhow, bail};
use auth_framework::{
    ApiKeyMethod, ApiServer, ApiServerSettings, AuthConfig, AuthFramework, AuthFrameworkSettings,
    ConfigManager, JwtMethod, LayeredConfigBuilder, OAuth2Method, PasswordMethod,
};
use std::{env, path::PathBuf, sync::Arc};
use tracing::info;
use tracing_subscriber::EnvFilter;

use auth_framework::api::server::ApiServerConfig;
use auth_framework::config::StorageConfig;
use auth_framework::methods::AuthMethodEnum;

const DEFAULT_ENV_PREFIX: &str = "AUTH_FRAMEWORK";
const HELP_TEXT: &str = "auth-framework standalone server\n\nUsage:\n  auth-framework [--config <path>] [--env-prefix <prefix>] [--host <host>] [--port <port>]\n\nOptions:\n  -c, --config <path>        Load an explicit configuration file\n      --env-prefix <prefix>  Environment prefix for layered config (default: AUTH_FRAMEWORK)\n      --host <host>          Override the bind host\n  -p, --port <port>          Override the bind port\n  -h, --help                 Show this help text\n  -V, --version              Print the version\n\nEnvironment:\n  JWT_SECRET, DATABASE_URL, REDIS_URL, AUTH_ISSUER, AUTH_AUDIENCE\n  AUTH_FRAMEWORK_API_SERVER__HOST\n  AUTH_FRAMEWORK_API_SERVER__PORT\n  AUTH_FRAMEWORK_API_SERVER__MAX_BODY_SIZE\n  AUTH_FRAMEWORK_API_SERVER__ENABLE_TRACING\n  AUTH_FRAMEWORK_SERVER__HOST, AUTH_FRAMEWORK_SERVER__PORT (same as [server])\n  SERVER_HOST, SERVER_PORT (used when [api_server] does not set them)\n";

#[derive(Debug, Clone, PartialEq, Eq)]
struct ServerCliArgs {
    config: Option<PathBuf>,
    env_prefix: String,
    host: Option<String>,
    port: Option<u16>,
}

impl Default for ServerCliArgs {
    fn default() -> Self {
        Self {
            config: None,
            env_prefix: DEFAULT_ENV_PREFIX.to_string(),
            host: None,
            port: None,
        }
    }
}

enum ServerCommand {
    Run(ServerCliArgs),
    Help,
    Version,
}

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();

    match parse_cli_args(env::args())? {
        ServerCommand::Help => {
            print!("{HELP_TEXT}");
            Ok(())
        }
        ServerCommand::Version => {
            println!("auth-framework {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        ServerCommand::Run(args) => run_server(args).await,
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

async fn run_server(args: ServerCliArgs) -> Result<()> {
    let settings = load_settings(&args)?;
    let auth_config = settings.auth.clone();
    let runtime_settings = apply_cli_overrides(settings.api_server.unwrap_or_default(), &args);

    let mut framework = AuthFramework::new(auth_config.clone());
    register_default_methods(&mut framework);
    framework.initialize().await?;

    let api_config = build_api_server_config(&auth_config, &runtime_settings);
    info!(
        host = %runtime_settings.host,
        port = runtime_settings.port,
        "Starting auth-framework API server"
    );

    let server = ApiServer::with_config(Arc::new(framework), api_config);
    server
        .start()
        .await
        .map_err(|error| anyhow!("API server exited with an error: {error}"))
}

fn parse_cli_args<I, S>(args: I) -> Result<ServerCommand>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut args = args.into_iter().map(Into::into);
    let _program = args.next();
    let mut parsed = ServerCliArgs::default();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(ServerCommand::Help),
            "-V" | "--version" => return Ok(ServerCommand::Version),
            "-c" | "--config" => {
                parsed.config = Some(PathBuf::from(next_value(&mut args, "--config")?));
            }
            "--env-prefix" => {
                parsed.env_prefix = next_value(&mut args, "--env-prefix")?;
            }
            "--host" => {
                parsed.host = Some(next_value(&mut args, "--host")?);
            }
            "-p" | "--port" => {
                parsed.port = Some(parse_port(&next_value(&mut args, "--port")?)?);
            }
            _ if arg.starts_with("--config=") => {
                parsed.config = Some(PathBuf::from(value_after_equals(&arg, "--config")?));
            }
            _ if arg.starts_with("--env-prefix=") => {
                parsed.env_prefix = value_after_equals(&arg, "--env-prefix")?;
            }
            _ if arg.starts_with("--host=") => {
                parsed.host = Some(value_after_equals(&arg, "--host")?);
            }
            _ if arg.starts_with("--port=") => {
                parsed.port = Some(parse_port(&value_after_equals(&arg, "--port")?)?);
            }
            _ => bail!("Unknown argument: {arg}\n\n{HELP_TEXT}"),
        }
    }

    Ok(ServerCommand::Run(parsed))
}

fn next_value<I>(args: &mut I, flag: &str) -> Result<String>
where
    I: Iterator<Item = String>,
{
    args.next()
        .filter(|value| !value.trim().is_empty())
        .with_context(|| format!("{flag} requires a value"))
}

fn value_after_equals(arg: &str, flag: &str) -> Result<String> {
    let value = arg
        .split_once('=')
        .map(|(_, value)| value)
        .unwrap_or_default()
        .trim();

    if value.is_empty() {
        bail!("{flag} requires a value");
    }

    Ok(value.to_string())
}

fn parse_port(value: &str) -> Result<u16> {
    value
        .parse::<u16>()
        .with_context(|| format!("Invalid port '{value}'"))
}

fn load_settings(args: &ServerCliArgs) -> Result<AuthFrameworkSettings> {
    let mut builder = LayeredConfigBuilder::new().with_env_prefix(&args.env_prefix);
    if let Some(config_path) = &args.config {
        builder = builder.add_file(config_path, true);
    }

    let manager = builder.build()?;

    let mut settings = manager.get_auth_settings()?;

    if let Ok(api_server) = manager.get_section::<ApiServerSettings>("api_server") {
        settings.api_server = Some(api_server);
    }

    apply_listen_aliases(&manager, &mut settings, |name| env::var(name).ok())?;

    apply_common_env_overrides(&mut settings.auth);
    Ok(settings)
}

/// Fills the listen host and port from `SERVER_HOST`/`SERVER_PORT`, then from a
/// `[server]` section, wherever `[api_server]` does not set them.
fn apply_listen_aliases(
    manager: &ConfigManager,
    settings: &mut AuthFrameworkSettings,
    env_var: impl Fn(&str) -> Option<String>,
) -> Result<()> {
    let env_var = |name: &str| env_var(name).filter(|value| !value.trim().is_empty());
    let mut api_server = settings.api_server.take().unwrap_or_default();

    if !manager.has_key("api_server.host") {
        if let Some(host) = env_var("SERVER_HOST") {
            api_server.host = host.trim().to_string();
        } else if manager.has_key("server.host") {
            let host: String = manager.get("server.host")?;
            if host.trim().is_empty() {
                bail!("[server] host must not be empty");
            }
            api_server.host = host.trim().to_string();
        }
    }

    if !manager.has_key("api_server.port") {
        if let Some(port) = env_var("SERVER_PORT") {
            api_server.port = parse_port(port.trim()).context("SERVER_PORT")?;
        } else if manager.has_key("server.port") {
            api_server.port = manager.get("server.port")?;
        }
    }

    settings.api_server = Some(api_server);
    Ok(())
}

fn apply_common_env_overrides(config: &mut AuthConfig) {
    if let Ok(secret) = env::var("JWT_SECRET") {
        config.secret = Some(secret.clone());
        config.security.secret_key = Some(secret.into());
    }

    if let Ok(issuer) = env::var("AUTH_ISSUER") {
        config.issuer = issuer;
    }

    if let Ok(audience) = env::var("AUTH_AUDIENCE") {
        config.audience = audience;
    }

    #[cfg(feature = "postgres-storage")]
    if let Ok(connection_string) = env::var("DATABASE_URL") {
        config.storage = StorageConfig::Postgres {
            connection_string,
            table_prefix: "auth_".to_string(),
        };
    }

    #[cfg(feature = "redis-storage")]
    if matches!(config.storage, StorageConfig::Memory)
        && let Ok(url) = env::var("REDIS_URL")
    {
        config.storage = StorageConfig::Redis {
            url,
            key_prefix: "auth:".to_string(),
        };
    }
}

fn apply_cli_overrides(
    mut runtime_settings: ApiServerSettings,
    args: &ServerCliArgs,
) -> ApiServerSettings {
    if let Some(host) = &args.host {
        runtime_settings.host = host.clone();
    }

    if let Some(port) = args.port {
        runtime_settings.port = port;
    }

    runtime_settings
}

fn build_api_server_config(
    auth_config: &AuthConfig,
    runtime_settings: &ApiServerSettings,
) -> ApiServerConfig {
    ApiServerConfig {
        host: runtime_settings.host.clone(),
        port: runtime_settings.port,
        cors: auth_config.cors.clone(),
        max_body_size: runtime_settings.max_body_size,
        enable_tracing: runtime_settings.enable_tracing,
    }
}

fn register_default_methods(framework: &mut AuthFramework) {
    framework.register_method("password", AuthMethodEnum::Password(PasswordMethod::new()));
    framework.register_method("jwt", AuthMethodEnum::Jwt(JwtMethod::new()));
    framework.register_method("api_key", AuthMethodEnum::ApiKey(ApiKeyMethod::new()));
    framework.register_method("oauth2", AuthMethodEnum::OAuth2(OAuth2Method::new()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_version_flag() {
        for flag in ["--version", "-V"] {
            let command = parse_cli_args(["auth-framework", flag]).expect("version should parse");
            assert!(matches!(command, ServerCommand::Version), "{flag}");
        }
    }

    fn aliased(toml: &str, env: &[(&str, &str)]) -> Result<ApiServerSettings> {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("config.toml");
        std::fs::write(&path, toml).expect("write config");
        let manager = LayeredConfigBuilder::new()
            .without_defaults()
            .with_env_prefix("AF_LISTEN_TEST")
            .add_file(&path, true)
            .build()
            .expect("config should build");
        let mut settings = manager.get_auth_settings().expect("auth settings");
        if let Ok(api_server) = manager.get_section::<ApiServerSettings>("api_server") {
            settings.api_server = Some(api_server);
        }
        apply_listen_aliases(&manager, &mut settings, |name| {
            env.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_string())
        })?;
        Ok(settings.api_server.unwrap_or_default())
    }

    #[test]
    fn server_env_vars_set_the_listen_address_over_the_server_section() {
        let settings = aliased(
            "[server]\nhost = \"10.0.0.1\"\nport = 9191\n",
            &[("SERVER_HOST", "127.0.0.1"), ("SERVER_PORT", "9292")],
        )
        .expect("aliases should apply");
        assert_eq!(settings.host, "127.0.0.1");
        assert_eq!(settings.port, 9292);
    }

    #[test]
    fn api_server_section_wins_over_the_aliases() {
        let settings = aliased(
            "[api_server]\nhost = \"127.0.0.1\"\nport = 9393\n[server]\nhost = \"10.0.0.1\"\nport = 9191\n",
            &[("SERVER_HOST", "10.0.0.2"), ("SERVER_PORT", "9292")],
        )
        .expect("aliases should apply");
        assert_eq!(settings.host, "127.0.0.1");
        assert_eq!(settings.port, 9393);
    }

    #[test]
    fn each_alias_fills_only_what_api_server_leaves_out() {
        let settings = aliased(
            "[api_server]\nport = 9393\n[server]\nhost = \"127.0.0.1\"\nport = 9191\n",
            &[],
        )
        .expect("aliases should apply");
        assert_eq!(settings.host, "127.0.0.1");
        assert_eq!(settings.port, 9393);
    }

    #[test]
    fn unreadable_server_port_is_an_error() {
        assert!(aliased("", &[("SERVER_PORT", "eighty")]).is_err());
    }

    #[test]
    fn prefixed_server_env_var_wins_over_the_server_section() {
        // SAFETY: the prefix is used by this test only.
        unsafe { env::set_var("AF_LISTEN_SRV_SERVER__HOST", "10.9.9.9") };
        let settings = load_with("[server]\nhost = \"10.0.0.1\"\n", "AF_LISTEN_SRV");
        assert_eq!(settings.host, "10.9.9.9");
    }

    #[test]
    fn prefixed_api_server_env_var_wins_over_the_server_section() {
        // SAFETY: the prefix is used by this test only.
        unsafe { env::set_var("AF_LISTEN_API_API_SERVER__HOST", "127.0.0.1") };
        let manager = LayeredConfigBuilder::new()
            .without_defaults()
            .with_env_prefix("AF_LISTEN_API")
            .build()
            .expect("config should build");
        let mut settings = manager.get_auth_settings().expect("auth settings");
        settings.api_server = manager.get_section::<ApiServerSettings>("api_server").ok();
        apply_listen_aliases(&manager, &mut settings, |name| {
            (name == "SERVER_HOST").then(|| "10.0.0.2".to_string())
        })
        .expect("aliases should apply");
        assert_eq!(settings.api_server.unwrap_or_default().host, "127.0.0.1");
    }

    #[test]
    fn command_line_wins_over_the_server_section() {
        let args = ServerCliArgs {
            host: Some("127.0.0.2".to_string()),
            port: Some(9494),
            ..ServerCliArgs::default()
        };
        let loaded = load_from("[server]\nhost = \"10.0.0.1\"\nport = 9191\n");
        let settings = apply_cli_overrides(loaded, &args);
        assert_eq!(settings.host, "127.0.0.2");
        assert_eq!(settings.port, 9494);
    }

    #[test]
    fn server_section_host_is_trimmed() {
        let settings =
            aliased("[server]\nhost = \" 127.0.0.1 \"\n", &[]).expect("aliases should apply");
        assert_eq!(settings.host, "127.0.0.1");
    }

    #[test]
    fn blank_server_section_host_is_an_error() {
        assert!(aliased("[server]\nhost = \"  \"\n", &[]).is_err());
    }

    fn load_from(toml: &str) -> ApiServerSettings {
        load_with(toml, "AF_LISTEN_TEST")
    }

    fn load_with(toml: &str, env_prefix: &str) -> ApiServerSettings {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("config.toml");
        std::fs::write(&path, toml).expect("write config");
        let args = ServerCliArgs {
            config: Some(path),
            env_prefix: env_prefix.to_string(),
            ..ServerCliArgs::default()
        };
        load_settings(&args)
            .expect("settings should load")
            .api_server
            .unwrap_or_default()
    }

    #[test]
    fn server_section_sets_the_listen_address() {
        let settings = load_from("[server]\nhost = \"127.0.0.1\"\nport = 9191\n");
        assert_eq!(settings.host, "127.0.0.1");
        assert_eq!(settings.port, 9191);
    }

    #[test]
    fn parse_help_flag() {
        let command = parse_cli_args(["auth-framework", "--help"]).expect("help should parse");
        assert!(matches!(command, ServerCommand::Help));
    }

    #[test]
    fn parse_cli_overrides() {
        let command = parse_cli_args([
            "auth-framework",
            "--config",
            "config/auth-framework.toml",
            "--env-prefix",
            "AUTH_FRAMEWORK_STAGING",
            "--host=127.0.0.1",
            "--port",
            "9090",
        ])
        .expect("cli args should parse");

        let ServerCommand::Run(args) = command else {
            panic!("expected run command");
        };

        assert_eq!(
            args.config,
            Some(PathBuf::from("config/auth-framework.toml"))
        );
        assert_eq!(args.env_prefix, "AUTH_FRAMEWORK_STAGING");
        assert_eq!(args.host.as_deref(), Some("127.0.0.1"));
        assert_eq!(args.port, Some(9090));
    }

    #[test]
    fn build_api_server_config_uses_runtime_and_auth_settings() {
        let mut auth_config = AuthConfig::default();
        auth_config.cors.enabled = true;
        auth_config.cors.allowed_origins = vec!["https://app.example.com".to_string()];

        let runtime_settings = ApiServerSettings {
            host: "127.0.0.1".to_string(),
            port: 9090,
            max_body_size: 4096,
            enable_tracing: false,
        };

        let config = build_api_server_config(&auth_config, &runtime_settings);

        assert_eq!(config.host, "127.0.0.1");
        assert_eq!(config.port, 9090);
        assert_eq!(config.max_body_size, 4096);
        assert!(!config.enable_tracing);
        assert_eq!(config.cors.allowed_origins, vec!["https://app.example.com"]);
    }
}
