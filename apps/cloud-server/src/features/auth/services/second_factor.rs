//! The second factor of a user, in every place that asks for it: a TOTP code or a
//! backup code, after the password was verified.

use std::time::Duration;

use axum::http::StatusCode;
use uuid::Uuid;

use crate::{
    features::{
        auth::repositories::{UserRow, consume_totp_backup_code},
        common::{ApiError, ErrorResponse, MsgPack, internal_error, unauthenticated},
    },
    platform::{
        secret_box::decrypt_user_totp,
        security::{
            auth::TotpConfig,
            code_check::{self, CodeAttempts, CodeCheck},
        },
        state::AppState,
    },
};

use super::support::{hash_account_recovery_code, normalize_recovery_code};

/// A code is one of a million and three are valid at a time. Ten attempts an hour leave
/// someone who has the password one chance in 1 400 a day, and one in 700 with an open
/// session too.
const CODE_ATTEMPTS: u64 = 10;
const CODE_ATTEMPTS_WINDOW: Duration = Duration::from_secs(60 * 60);

/// Where a code is asked for. Each place has its own attempts: whoever has only the
/// password uses up those of the sign-in, and the owner still changes the password in an
/// open session with an ordinary code.
#[derive(Clone, Copy)]
pub(super) enum CodePlace {
    SignIn,
    OpenSession,
}

impl CodePlace {
    fn key(self) -> &'static str {
        match self {
            Self::SignIn => "sign-in",
            Self::OpenSession => "session",
        }
    }
}

// Each refusal has a status of its own, not only a code: the phone's core passes the
// status on and drops the body. None is a 401, on which the web app refreshes its
// session and sends the request again, and which the desktop's core reads as the end of
// the session.

fn code_wrong() -> ApiError {
    (
        StatusCode::FORBIDDEN,
        MsgPack(ErrorResponse::new(
            "two_factor_code_wrong",
            "the two-factor code was not accepted; try again with the current code",
        )),
    )
}

fn code_used() -> ApiError {
    (
        StatusCode::CONFLICT,
        MsgPack(ErrorResponse::new(
            "two_factor_code_used",
            "this two-factor code was already used; wait for the next one",
        )),
    )
}

fn codes_blocked(wait: Duration) -> ApiError {
    let seconds = wait.as_secs().max(1);
    let mut response = ErrorResponse::new(
        "two_factor_code_blocked",
        &format!(
            "too many wrong two-factor codes; try again in {} min or use a backup code",
            seconds.div_ceil(60)
        ),
    );
    response.retry_after_seconds = Some(seconds);
    (StatusCode::LOCKED, MsgPack(response))
}

pub(super) fn is_totp_code(code: &str) -> bool {
    code.len() == TotpConfig::default().digits as usize
        && code.bytes().all(|byte| byte.is_ascii_digit())
}

/// Takes a TOTP code or a backup code, each once. A backup code also works while the
/// codes are blocked: the owner must get in when someone else uses the attempts up. Its
/// 80 random bits need no longer limit than those per minute on the password steps and on
/// the code step.
pub(super) async fn verify(
    state: &AppState,
    user: &UserRow,
    place: CodePlace,
    code: &str,
) -> Result<(), ApiError> {
    let ciphertext = user
        .totp_secret_ciphertext
        .as_deref()
        .ok_or_else(|| unauthenticated("two-factor authentication is not enabled"))?;
    if is_totp_code(code) {
        let account = (user.id, user.auth_generation);
        return verify_totp_code(state, account, place, ciphertext, code, true).await;
    }
    let accepted = match normalize_recovery_code(code) {
        Ok(canonical) => {
            let hash = hash_account_recovery_code(&canonical);
            consume_totp_backup_code(&state.pool, user.id, &hash).await?
        }
        Err(_) => false,
    };
    if accepted { Ok(()) } else { Err(code_wrong()) }
}

/// Takes a TOTP code. A new password, a recovery and a new TOTP secret raise the
/// `auth_generation` of the account and so start the count of attempts over: whoever
/// used them up no longer gets this far. With `once`, no later check takes the same code
/// of this account.
pub(super) async fn verify_totp_code(
    state: &AppState,
    (user_id, auth_generation): (Uuid, i64),
    place: CodePlace,
    totp_secret_ciphertext: &[u8],
    code: &str,
    once: bool,
) -> Result<(), ApiError> {
    let attempts = CodeAttempts {
        key: format!(
            "auth:code-attempts:{}:{user_id}:{auth_generation}",
            place.key()
        ),
        limit: CODE_ATTEMPTS,
        window: CODE_ATTEMPTS_WINDOW,
    };
    let secret = decrypt_user_totp(
        &state.config.auth_totp_kek,
        &user_id.to_string(),
        totp_secret_ciphertext,
    )
    .map_err(internal_error)?;
    let used_codes = once.then(|| format!("auth:code-used:{user_id}"));
    let checked = code_check::check_code(
        state.state_store.as_ref(),
        &attempts,
        &secret,
        code,
        used_codes.as_deref(),
    )
    .await
    .map_err(internal_error)?;
    match checked {
        CodeCheck::Accepted => Ok(()),
        CodeCheck::Wrong => Err(code_wrong()),
        CodeCheck::Used => Err(code_used()),
        CodeCheck::Blocked { wait } => Err(codes_blocked(wait)),
    }
}
