use crate::LocalBridgeState;
use std::sync::Arc;
use tracing::warn;

/// The one task that sends what the DAV handlers have saved.
#[derive(Default, PartialEq)]
pub(crate) enum BackgroundSending {
    #[default]
    Idle,
    Running,
    /// Something was saved since the pass began.
    Again,
}

impl LocalBridgeState {
    /// Sends what was saved, without making the caller wait. However much is saved
    /// during a pass, one more pass sends it.
    #[allow(clippy::disallowed_methods)] // Only the native DAV bridge sends in the background.
    pub(crate) fn send_in_background(self: &Arc<Self>) {
        use BackgroundSending::{Again, Idle, Running};
        let mut background = self.dav.background.lock().unwrap();
        if *background != Idle {
            *background = Again;
            return;
        }
        let Some(pass) = self.begin_pass() else {
            return;
        };
        *background = Running;
        tokio::spawn(async move {
            loop {
                let mut can_go_on = false;
                for (space_id, report) in pass.state.send_spaces().await {
                    can_go_on |= report.send_again;
                    if let Some(stop) = report.stopped {
                        warn!(%space_id, reason = ?stop.reason, "saved edits are still unsent");
                    }
                }
                // Only the next runner can go on where this one was stopped.
                can_go_on &= !pass.state.cloud.is_stopped();
                let mut background = pass.state.dav.background.lock().unwrap();
                if *background == Running && !can_go_on {
                    *background = Idle;
                    return;
                }
                *background = Running;
            }
        });
    }
}
