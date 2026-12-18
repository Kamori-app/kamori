//! Cloud server entry point.
pub mod app;
pub mod features;
pub mod platform;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        None | Some("serve") => app::bootstrap::run().await,
        Some("migrate") => app::bootstrap::migrate().await,
        Some("healthcheck") => app::bootstrap::healthcheck(),
        Some("admin-bootstrap") => {
            let username = args
                .next()
                .ok_or_else(|| anyhow::anyhow!("admin-bootstrap requires a username"))?;
            if args.next().is_some() {
                anyhow::bail!("admin-bootstrap accepts exactly one username");
            }
            app::bootstrap::admin_bootstrap(&username).await
        }
        Some("opaque-setup") => match (args.next().as_deref(), args.next()) {
            (Some("generate"), None) => {
                use base64::Engine as _;
                let setup = platform::security::opaque::OpaqueServer::generate_serialized_setup();
                println!(
                    "{}",
                    base64::engine::general_purpose::STANDARD.encode(setup)
                );
                Ok(())
            }
            _ => anyhow::bail!("opaque-setup expects exactly one command: generate"),
        },
        Some("storage") => {
            let space_id = parse_storage_command(&args.collect::<Vec<_>>())?;
            storage_recount(space_id).await
        }
        Some(command) => anyhow::bail!(
            "unknown command {command:?}; expected serve, migrate, healthcheck, admin-bootstrap <username>, opaque-setup generate, or storage recount [--space <id>]"
        ),
    }
}

/// Reads `storage recount [--space <id>]`: the space to recount, or `None`
/// for every space.
fn parse_storage_command(args: &[String]) -> anyhow::Result<Option<uuid::Uuid>> {
    match args {
        [command] if command == "recount" => Ok(None),
        [command, flag, space_id] if command == "recount" && flag == "--space" => {
            let space_id = uuid::Uuid::parse_str(space_id)
                .map_err(|_| anyhow::anyhow!("--space expects a space id"))?;
            anyhow::ensure!(!space_id.is_nil(), "--space expects a non-nil space id");
            Ok(Some(space_id))
        }
        _ => anyhow::bail!("storage expects: recount [--space <id>]"),
    }
}

/// Sets operation-storage counters to the sum of the log, like `migrate`
/// connecting only to the database: no server and no maintenance start.
async fn storage_recount(space_id: Option<uuid::Uuid>) -> anyhow::Result<()> {
    let _ = dotenvy::dotenv();
    let database_url = std::env::var("KAMORI_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .map_err(|_| anyhow::anyhow!("KAMORI_DATABASE_URL or DATABASE_URL must be set"))?;
    platform::db::assert_postgres_url(&database_url)?;
    let pool = platform::db::create_pool(&database_url, 2).await?;
    let summary = features::spaces::repositories::recount_storage_usage(&pool, space_id).await;
    pool.close().await;
    let summary = summary?;
    if let Some(space_id) = space_id
        && summary.spaces == 0
    {
        anyhow::bail!("space {space_id} does not exist");
    }
    println!(
        "recounted {} spaces; corrected {} space and {} account counters",
        summary.spaces, summary.corrected_spaces, summary.corrected_accounts
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn storage_recount_takes_an_optional_space() {
        let space = uuid::Uuid::new_v4();
        assert_eq!(parse_storage_command(&args(&["recount"])).unwrap(), None);
        assert_eq!(
            parse_storage_command(&args(&["recount", "--space", &space.to_string()])).unwrap(),
            Some(space)
        );
        for invalid in [
            &[][..],
            &["count"][..],
            &["recount", "--space"][..],
            &["recount", "--space", "not-a-uuid"][..],
            &["recount", "--space", "00000000-0000-0000-0000-000000000000"][..],
            &["recount", "--other", "x"][..],
            &[
                "recount",
                "--space",
                "00000000-0000-0000-0000-000000000001",
                "extra",
            ][..],
        ] {
            assert!(
                parse_storage_command(&args(invalid)).is_err(),
                "{invalid:?} must be refused"
            );
        }
    }
}
