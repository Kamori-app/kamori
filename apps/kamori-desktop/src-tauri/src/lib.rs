#![allow(clippy::result_large_err)]

mod commands;
mod models;
mod state;

use state::{CACHE_KEY_ACCOUNT, CloseBehavior, DesktopState, cache_path_in};
use tauri::Manager;

/// Runs the Tauri desktop application.
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            // The folder of the app (`org.oddbench.kamori`), never the working directory.
            let cache_path = cache_path_in(&app.path().app_local_data_dir()?)?;
            app.manage(DesktopState::new(
                "https://api.kamori.oddbench.org",
                cache_path,
                CACHE_KEY_ACCOUNT,
            )?);
            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() != "main" {
                return;
            }

            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let Some(state) = window.try_state::<DesktopState>() else {
                    return;
                };
                match state.close_behavior() {
                    CloseBehavior::Quit => {}
                    CloseBehavior::Hide => {
                        api.prevent_close();
                        let _ = window.hide();
                    }
                    CloseBehavior::Minimize => {
                        api.prevent_close();
                        let _ = window.minimize();
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::window::configure_backend,
            commands::window::open_license,
            commands::window::apply_window_preferences,
            commands::auth::password_login,
            commands::auth::restore_session,
            commands::auth::browser_login_start,
            commands::auth::browser_login_poll,
            commands::bridge::start_local_server,
            commands::bridge::stop_local_server,
            commands::bridge::local_server_status,
            commands::bridge::dav_connection_info,
            commands::bridge::rotate_dav_credentials,
            commands::bridge::sync_now,
            commands::bridge::space_states,
            commands::bridge::held_edits,
            commands::bridge::retry_space,
            commands::bridge::discard_edit,
            commands::collections::create_collection,
            commands::collections::list_collections,
            commands::session::dashboard_snapshot,
            commands::session::logout,
            commands::session::reset_local_cache
        ])
        .build(tauri::generate_context!())
        .expect("failed to run kamori-desktop")
        .run(|app, event| {
            // A sign-out the server did not confirm is tried again only while Kamori is
            // open: its token goes with the process.
            if let tauri::RunEvent::Exit = event
                && let Some(state) = app.try_state::<DesktopState>()
            {
                state.abort_logout_retries();
            }
        });
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    /// A command missing from the permissions is refused by the real window, and the
    /// window may take that for "no session".
    #[test]
    fn every_registered_command_is_allowed() {
        let source = include_str!("lib.rs");
        let start = source.find("generate_handler![").expect("handler list") + 18;
        let end = start + source[start..].find(']').expect("end of handler list");
        let registered = source[start..end]
            .split(',')
            .map(str::trim)
            .filter(|path| !path.is_empty())
            .map(|path| path.rsplit("::").next().unwrap().to_string())
            .collect::<BTreeSet<_>>();

        let permissions = include_str!("../permissions/default.toml");
        let start = permissions.find("commands.allow = [").expect("allow list") + 18;
        let end = start + permissions[start..].find(']').expect("end of allow list");
        let allowed = permissions[start..end]
            .split(',')
            .map(|name| name.trim().trim_matches('"').to_string())
            .filter(|name| !name.is_empty())
            .collect::<BTreeSet<_>>();

        assert!(registered.len() > 10, "{registered:?}");
        assert_eq!(registered, allowed);
    }
}
