//! Application bootstrap: wiring config, infrastructure and HTTP server startup.

use std::future::{Future, IntoFuture};
use std::sync::Arc;
use std::{
    io::{Read, Write},
    net::TcpStream,
    time::Duration as StdDuration,
};

use axum::serve::ListenerExt;
use tokio::net::TcpListener;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use crate::{
    app::router::build_router,
    platform::{
        config::Config,
        db::{assert_postgres_url, create_pool},
        idle_write::IdleWriteListener,
        state::{AppState, verify_opaque_setup_fingerprint},
        state_store::{ValkeyConfig, ValkeyStore},
    },
};

fn init_tracing() {
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "cloud_server=debug,tower_http=debug,axum=debug".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();
}

/// Connects PostgreSQL and Valkey, builds the state and checks that this
/// node's OPAQUE setup is the one the deployment registered.
pub async fn prepare(config: Config) -> anyhow::Result<AppState> {
    assert_postgres_url(&config.database_url)?;
    let pool = create_pool(&config.database_url, config.database_max_connections).await?;

    let valkey = ValkeyStore::new(ValkeyConfig::new(
        config.valkey_url.clone(),
        config.valkey_key_prefix.clone(),
        std::time::Duration::from_secs(config.valkey_ttl_seconds),
    ))?;
    let persistent_setup = config.opaque_server_setup_path.is_some();
    let state = AppState::new(pool, config, Arc::new(valkey))?;
    if persistent_setup {
        verify_opaque_setup_fingerprint(&state.pool, &state.opaque.setup_fingerprint()).await?;
    } else {
        // An ephemeral setup differs on every start and between nodes, so a
        // comparison would only fail; it is allowed for local use only.
        tracing::warn!("ephemeral OPAQUE setup: skipping the setup fingerprint check");
    }
    Ok(state)
}

/// Serves HTTP until `shutdown` completes, then drains.
///
/// On the signal the node reports "draining" on readiness, stops starting
/// maintenance cycles and stops accepting connections, and waits for requests
/// in flight. Maintenance is started by `run`, not here, so test servers do
/// not take the database-wide maintenance locks. After `shutdown_grace_seconds` it returns anyway; the process
/// then exits and PostgreSQL rolls back any transaction still open.
pub async fn serve(
    listener: TcpListener,
    state: AppState,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let grace = StdDuration::from_secs(state.config.shutdown_grace_seconds);
    let lifecycle = state.lifecycle.clone();
    let pool = state.pool.clone();
    let app = build_router(state.clone())?;

    let signal_lifecycle = lifecycle.clone();
    let signal_task = tokio::spawn(async move {
        shutdown.await;
        signal_lifecycle.begin_shutdown();
    });

    // `tap_io` keeps `ConnectInfo<SocketAddr>`, which axum provides for a
    // tapped listener whose address is a `SocketAddr`.
    let listener = IdleWriteListener::new(listener, state.config.idle_write_timeout).tap_io(|_| {});
    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(lifecycle.shutdown_requested())
    .into_future();
    tokio::pin!(server);
    let drained = async {
        lifecycle.shutdown_requested().await;
        tokio::time::sleep(grace).await;
    };
    let (result, drained_cleanly) = tokio::select! {
        result = &mut server => {
            tracing::info!("cloud-server stopped after draining");
            (result.map_err(anyhow::Error::from), true)
        }
        () = drained => {
            tracing::warn!(
                grace_seconds = grace.as_secs(),
                "grace period elapsed with requests still in flight; exiting"
            );
            (Ok(()), false)
        }
    };
    signal_task.abort();
    if drained_cleanly {
        // Nothing is in flight, so the pool can close; it would otherwise wait
        // for connections that requests past the grace period still hold.
        let _ = tokio::time::timeout(StdDuration::from_secs(2), pool.close()).await;
    }
    result
}

/// Waits for SIGTERM (container stop) or Ctrl-C.
async fn termination_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    () = ctrl_c => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(error) => {
                tracing::error!(%error, "cannot listen for SIGTERM; only Ctrl-C stops the server");
                ctrl_c.await;
            }
        }
    }
    #[cfg(not(unix))]
    ctrl_c.await;
}

pub async fn run() -> anyhow::Result<()> {
    init_tracing();

    let config = Config::load()?;
    let addr: std::net::SocketAddr = config.bind_addr.parse()?;
    #[cfg(feature = "log-v2")]
    crate::features::log_v2::ensure_stand(std::env::var("KAMORI_LOG_V2_STAND").ok().as_deref())?;
    let state = prepare(config).await?;
    #[cfg(feature = "log-v2")]
    crate::features::log_v2::schema::install(&state.pool).await?;
    // The loop ends by itself when `serve` starts the drain.
    tokio::spawn(crate::platform::maintenance::run(state.clone()));
    tracing::info!(%addr, "starting cloud-server");
    let listener = TcpListener::bind(addr).await?;
    serve(listener, state, termination_signal()).await
}

/// Applies embedded PostgreSQL migrations and exits without starting HTTP.
pub async fn migrate() -> anyhow::Result<()> {
    let _ = dotenvy::dotenv();
    let database_url = std::env::var("KAMORI_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .map_err(|_| anyhow::anyhow!("KAMORI_DATABASE_URL or DATABASE_URL must be set"))?;
    assert_postgres_url(&database_url)?;
    let pool = create_pool(&database_url, 2).await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    pool.close().await;
    Ok(())
}

/// Creates or rotates a one-time 15-minute operator enrollment credential.
pub async fn admin_bootstrap(username: &str) -> anyhow::Result<()> {
    let _ = dotenvy::dotenv();
    let username = username.trim();
    anyhow::ensure!(
        (3..=64).contains(&username.len())
            && username.chars().all(
                |character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_')
            ),
        "operator username must be 3-64 ASCII letters, digits, '-' or '_'"
    );
    let database_url = std::env::var("KAMORI_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .map_err(|_| anyhow::anyhow!("KAMORI_DATABASE_URL or DATABASE_URL must be set"))?;
    assert_postgres_url(&database_url)?;
    let pool = create_pool(&database_url, 2).await?;
    let totp_secret = crate::features::auth::services::support::generate_totp_manual_entry_key();
    let admin_totp_kek = Config::load_admin_totp_kek()?;
    let totp_secret_ciphertext =
        crate::platform::secret_box::encrypt_admin_totp(&admin_totp_kek, username, &totp_secret)?;
    let bootstrap = crate::features::admin::repositories::create_bootstrap(
        &pool,
        username,
        &totp_secret_ciphertext,
    )
    .await?;
    let otpauth_uri = crate::features::auth::services::support::build_totp_otpauth_uri(
        "Kamori Admin",
        username,
        &totp_secret,
    )
    .map_err(|error| anyhow::anyhow!(error.1.0.message))?;
    println!("operator_id={}", bootstrap.admin_user_id);
    println!("bootstrap_token={}", bootstrap.token);
    println!("totp_secret={totp_secret}");
    println!("otpauth_uri={otpauth_uri}");
    println!("expires_in=15 minutes");
    pool.close().await;
    Ok(())
}

/// Checks the local HTTP listener without requiring tooling in the runtime image.
pub fn healthcheck() -> anyhow::Result<()> {
    let mut stream =
        TcpStream::connect_timeout(&"127.0.0.1:8080".parse()?, StdDuration::from_secs(3))?;
    stream.set_read_timeout(Some(StdDuration::from_secs(3)))?;
    stream.set_write_timeout(Some(StdDuration::from_secs(3)))?;
    stream.write_all(
        b"GET /health/ready HTTP/1.1\r\nHost: api.kamori.oddbench.org\r\nConnection: close\r\n\r\n",
    )?;
    let mut response = [0_u8; 64];
    let read = stream.read(&mut response)?;
    let status_line = std::str::from_utf8(&response[..read])?
        .lines()
        .next()
        .unwrap_or_default();
    anyhow::ensure!(
        status_line.contains(" 200 "),
        "readiness returned {status_line:?}"
    );
    Ok(())
}
