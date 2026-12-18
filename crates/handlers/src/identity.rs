use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Redirect},
};
use axum_extra::{extract::Query, typed_header::TypedHeader};
use headers::{Authorization, authorization::Bearer};
use mas_data_model::{BoxClock, BoxRng, UlidExt as _};
use mas_tasks::convert::ConvertClient;
use rand::{Rng as _, distributions::Uniform};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use ulid::Ulid;

use crate::rate_limit::{Limiter, RequesterFingerprint};

#[derive(Deserialize)]
pub struct RequestToken {
    pub client_secret: String,
    pub country: String,
    pub phone_number: String,
    #[serde(default)]
    pub next_link: Option<String>,
}

#[derive(Serialize)]
pub struct TokenResponse {
    pub sid: String,
    pub submit_url: String,
}

#[derive(Deserialize)]
pub struct SubmitToken {
    pub sid: String,
    pub client_secret: String,
    pub token: String,
}

pub async fn request_token(
    State(pool): State<PgPool>,
    State(convert): State<ConvertClient>,
    State(limiter): State<Limiter>,
    clock: BoxClock,
    mut rng: BoxRng,
    fingerprint: RequesterFingerprint,
    Json(input): Json<RequestToken>,
) -> impl IntoResponse {
    if input.client_secret.is_empty()
        || input.client_secret.len() > 255
        || input.country.len() != 2
        || input.phone_number.trim().is_empty()
        || input.phone_number.len() > 32
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(
                serde_json::json!({"errcode":"M_INVALID_PARAM","error":"Invalid phone verification parameters"}),
            ),
        );
    }
    // ULIDs and the code both come from the workspace rng, not the thread's,
    // so a request's randomness is injectable like everywhere else.
    let sid = Ulid::from_datetime_with_rng(clock.now(), &mut rng).to_string();
    let code = format!("{:06}", rng.sample(Uniform::<u32>::from(0..1_000_000)));
    let secret_hash = sha256(&input.client_secret);
    // Convert only accepts E.164 for WhatsApp and SMS, so a national number has
    // to be composed with the country the client sent.
    let Some(phone) = normalize_phone(&input.country, &input.phone_number) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"errcode":"M_INVALID_PARAM","error":"Invalid phone number"})),
        );
    };
    // Every accepted request sends a real message on our Convert account, so
    // the limits are checked before anything is stored or sent.
    if let Err(error) = limiter.check_phone_verification(fingerprint, &phone) {
        tracing::warn!(%error, "Phone verification rate limited");
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(
                serde_json::json!({"errcode":"M_LIMIT_EXCEEDED","error":"Too many verification requests. Please try again later."}),
            ),
        );
    }
    let next_link = safe_next_link(input.next_link.as_deref());
    let inserted = sqlx::query("INSERT INTO matrix_msisdn_validations (sid, client_secret_hash, phone_number, token_hash, next_link, expires_at) VALUES ($1,$2,$3,$4,$5,now()+interval '5 minutes')")
        .bind(&sid).bind(secret_hash).bind(&phone).bind(sha256(&code)).bind(next_link).execute(&pool).await;
    if inserted.is_err() {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(
                serde_json::json!({"errcode":"M_UNKNOWN","error":"Could not create validation session"}),
            ),
        );
    }
    let Ok(receipt) = convert
        .send_phone_otp(&phone, &code, &format!("matrix-msisdn-{sid}"))
        .await
    else {
        return (
            StatusCode::BAD_GATEWAY,
            Json(
                serde_json::json!({"errcode":"M_UNKNOWN","error":"Could not deliver validation code"}),
            ),
        );
    };
    // Convert's message_id is acceptance, not delivery — recording it is what
    // lets a later delivery webhook find this session. Best effort: the message
    // is already sent, so a bookkeeping failure must not become a client retry
    // (which would send a second code).
    if let Some(message_id) = receipt.message_id.as_deref() {
        let _ = sqlx::query("UPDATE matrix_msisdn_validations SET convert_message_id=$2, delivery_status='accepted', delivery_updated_at=now() WHERE sid=$1")
            .bind(&sid).bind(message_id).execute(&pool).await;
    }
    (
        StatusCode::OK,
        Json(serde_json::json!(TokenResponse {
            sid,
            submit_url: "/_matrix/identity/api/v2/validate/msisdn/submitToken".to_owned()
        })),
    )
}

pub async fn submit_token(
    State(pool): State<PgPool>,
    State(limiter): State<Limiter>,
    Json(input): Json<SubmitToken>,
) -> impl IntoResponse {
    if let Err(error) = limiter.check_phone_verification_attempt(&input.sid) {
        tracing::warn!(%error, "Phone verification attempt rate limited");
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(
                serde_json::json!({"errcode":"M_LIMIT_EXCEEDED","error":"Too many attempts. Please request a new code."}),
            ),
        );
    }
    // The code must be entered within five minutes; once proved, the number
    // can be claimed for an hour, long enough to finish creating an account.
    let result = sqlx::query("UPDATE matrix_msisdn_validations SET validated_at=now(), expires_at=now()+interval '1 hour' WHERE sid=$1 AND client_secret_hash=$2 AND token_hash=$3 AND validated_at IS NULL AND expires_at>now()")
        .bind(input.sid).bind(sha256(&input.client_secret)).bind(sha256(&input.token)).execute(&pool).await;
    match result {
        Ok(r) if r.rows_affected() == 1 => {
            (StatusCode::OK, Json(serde_json::json!({"success":true})))
        }
        _ => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"success":false})),
        ),
    }
}

pub async fn submit_token_get(
    State(pool): State<PgPool>,
    State(limiter): State<Limiter>,
    Query(input): Query<SubmitToken>,
) -> impl IntoResponse {
    if let Err(error) = limiter.check_phone_verification_attempt(&input.sid) {
        tracing::warn!(%error, "Phone verification attempt rate limited");
        return (StatusCode::TOO_MANY_REQUESTS, "Too many attempts").into_response();
    }
    let result = sqlx::query_scalar::<_, Option<String>>("UPDATE matrix_msisdn_validations SET validated_at=now() WHERE sid=$1 AND client_secret_hash=$2 AND token_hash=$3 AND validated_at IS NULL AND expires_at>now() RETURNING next_link")
        .bind(input.sid).bind(sha256(&input.client_secret)).bind(sha256(&input.token)).fetch_optional(&pool).await;
    match result {
        Ok(Some(Some(next_link))) => Redirect::to(&next_link).into_response(),
        Ok(Some(None)) => (StatusCode::OK, "Phone number validated").into_response(),
        _ => (StatusCode::BAD_REQUEST, "Validation failed").into_response(),
    }
}

pub(crate) fn sha256(value: &str) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(value.as_bytes()).to_vec()
}

/// Only same-origin, relative `next_link` values are honoured.
///
/// `next_link` is client-supplied, so echoing an absolute URL back as a
/// redirect turns this endpoint into an open redirect: a phishing hop that
/// looks like it came from the homeserver. Anything that is not a plain
/// relative path is dropped, and the caller gets the normal success response
/// instead of a redirect.
#[must_use]
pub fn safe_next_link(next_link: Option<&str>) -> Option<String> {
    let link = next_link?.trim();
    if link.starts_with('/') && !link.starts_with("//") && !link.starts_with("/\\") {
        return Some(link.to_owned());
    }
    tracing::warn!(next_link = link, "Ignoring non-relative next_link");
    None
}

/// Dial codes for the markets we verify numbers in. Swap for libphonenumber
/// (`phonenumber` crate) if we ever need the full table.
fn dial_code(country: &str) -> Option<&'static str> {
    Some(match country.to_ascii_uppercase().as_str() {
        "NG" => "234",
        "GH" => "233",
        "KE" => "254",
        "ZA" => "27",
        "EG" => "20",
        "CI" => "225",
        "CM" => "237",
        "SN" => "221",
        "UG" => "256",
        "TZ" => "255",
        "RW" => "250",
        "US" | "CA" => "1",
        "GB" => "44",
        _ => return None,
    })
}

/// Normalise a submitted number to E.164, or `None` if it cannot be one.
///
/// A number that already carries its country code (`+234…`) is kept as-is;
/// otherwise the dial code for `country` is prepended. Punctuation is ignored.
#[must_use]
pub fn normalize_phone(country: &str, raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let has_plus = trimmed.starts_with('+');
    let digits: String = trimmed.chars().filter(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }

    let number = if has_plus {
        digits
    } else if let Some(rest) = digits.strip_prefix("00") {
        // The ITU international prefix means the number is already complete.
        rest.to_owned()
    } else {
        let code = dial_code(country)?;
        // Some clients send the country code without the plus.
        if digits.starts_with(code) {
            digits
        } else {
            // National numbers are usually written with a trunk prefix
            // ("0801…" in Nigeria, "07400…" in the UK). E.164 drops it.
            let national = digits.strip_prefix('0').unwrap_or(&digits);
            format!("{code}{national}")
        }
    };

    // E.164 is at most 15 digits; the shortest assigned numbers are 8.
    if !(8..=15).contains(&number.len()) {
        return None;
    }
    Some(format!("+{number}"))
}

#[cfg(test)]
mod tests {
    use super::{normalize_phone, safe_next_link, sha256};

    #[test]
    fn hashes_are_deterministic_and_not_plaintext() {
        assert_eq!(sha256("secret"), sha256("secret"));
        assert_ne!(sha256("secret"), b"secret");
    }

    #[test]
    fn national_numbers_get_their_country_code() {
        assert_eq!(
            normalize_phone("NG", "8012345678").as_deref(),
            Some("+2348012345678")
        );
        // The trunk prefix is dropped, or the carrier rejects the number.
        assert_eq!(
            normalize_phone("ng", "08012345678").as_deref(),
            Some("+2348012345678")
        );
        assert_eq!(
            normalize_phone("GB", "07400123456").as_deref(),
            Some("+447400123456")
        );
        assert_eq!(
            normalize_phone("GB", "7400123456").as_deref(),
            Some("+447400123456")
        );
    }

    #[test]
    fn international_numbers_are_left_alone() {
        assert_eq!(
            normalize_phone("NG", "+2348012345678").as_deref(),
            Some("+2348012345678")
        );
        assert_eq!(
            normalize_phone("NG", "002348012345678").as_deref(),
            Some("+2348012345678")
        );
        // Country code sent without the plus is not doubled up.
        assert_eq!(
            normalize_phone("NG", "2348012345678").as_deref(),
            Some("+2348012345678")
        );
        assert_eq!(
            normalize_phone("NG", "+234 801 234 5678").as_deref(),
            Some("+2348012345678")
        );
    }

    #[test]
    fn unusable_numbers_are_rejected() {
        assert_eq!(normalize_phone("NG", ""), None);
        assert_eq!(normalize_phone("NG", "abc"), None);
        assert_eq!(normalize_phone("NG", "123"), None);
        assert_eq!(normalize_phone("NG", "+1234567890123456"), None);
        // No dial code for this country and no international prefix.
        assert_eq!(normalize_phone("ZZ", "8012345678"), None);
    }

    #[test]
    fn only_relative_next_links_survive() {
        assert_eq!(safe_next_link(Some("/home")).as_deref(), Some("/home"));
        assert_eq!(
            safe_next_link(Some("  /settings  ")).as_deref(),
            Some("/settings")
        );
        assert_eq!(safe_next_link(None), None);
        // Absolute, protocol-relative and backslash tricks are all dropped.
        assert_eq!(safe_next_link(Some("https://evil.example/phish")), None);
        assert_eq!(safe_next_link(Some("//evil.example")), None);
        assert_eq!(safe_next_link(Some("/\\evil.example")), None);
        assert_eq!(safe_next_link(Some("javascript:alert(1)")), None);
    }
}

/// Attach a proved number to the account that proved it.
///
/// Attach the number proved in `sid` to the signed-in account.
///
/// The account comes from the bearer token, never from the request body, so
/// nobody can attach a number to someone else. An account has one number:
/// claiming a new one replaces the old. The validation row is consumed in the
/// same transaction so a proved code cannot be replayed. The unique
/// constraint on `user_phones` still decides two simultaneous claims.
#[derive(Debug, Deserialize)]
pub struct Claim {
    sid: String,
    client_secret: String,
    /// Accepted for older clients; it must name the signed-in account.
    #[serde(default)]
    user_id: Option<String>,
}

fn claim_error(status: StatusCode, error: &str) -> axum::response::Response {
    (
        status,
        Json(serde_json::json!({"success": false, "error": error})),
    )
        .into_response()
}

/// Resolve the account behind a compat or OAuth 2.0 access token.
async fn token_owner(
    repo: &mut mas_storage_pg::PgRepository,
    clock: &BoxClock,
    token: &str,
) -> Result<Option<mas_data_model::User>, mas_storage_pg::DatabaseError> {
    use mas_data_model::{Clock as _, TokenType};
    use mas_storage::{
        RepositoryAccess as _,
        compat::{CompatAccessTokenRepository as _, CompatSessionRepository as _},
        oauth2::{OAuth2AccessTokenRepository as _, OAuth2SessionRepository as _},
        user::UserRepository as _,
    };

    let now = clock.now();
    let user_id = match TokenType::check(token) {
        Ok(TokenType::CompatAccessToken) => {
            let Some(token) = repo
                .compat_access_token()
                .find_by_token(token)
                .await?
                .filter(|t| t.is_valid(now))
            else {
                return Ok(None);
            };
            repo.compat_session()
                .lookup(token.session_id)
                .await?
                .filter(|s| s.is_valid())
                .map(|s| s.user_id)
        }
        Ok(TokenType::AccessToken) => {
            let Some(token) = repo
                .oauth2_access_token()
                .find_by_token(token)
                .await?
                .filter(|t| t.is_valid(now))
            else {
                return Ok(None);
            };
            repo.oauth2_session()
                .lookup(token.session_id)
                .await?
                .filter(|s| s.is_valid())
                .and_then(|s| s.user_id)
        }
        _ => None,
    };
    let Some(user_id) = user_id else {
        return Ok(None);
    };
    Ok(repo
        .user()
        .lookup(user_id)
        .await?
        .filter(mas_data_model::User::is_valid))
}

/// Claim the number validated in `sid` for the signed-in account
pub async fn claim(
    State(pool): State<PgPool>,
    clock: BoxClock,
    mut rng: BoxRng,
    authorization: Option<TypedHeader<Authorization<Bearer>>>,
    Json(input): Json<Claim>,
) -> impl IntoResponse {
    use mas_storage::{
        RepositoryAccess as _, RepositoryTransaction as _, user::UserPhoneRepository as _,
    };

    let Some(TypedHeader(authorization)) = authorization else {
        return claim_error(StatusCode::UNAUTHORIZED, "Sign in to add a phone number");
    };
    let result = async {
        let mut repo = mas_storage_pg::PgRepository::from_pool(&pool).await?;
        let Some(user) = token_owner(&mut repo, &clock, authorization.token()).await? else {
            return Ok::<_, mas_storage_pg::DatabaseError>(Err((
                StatusCode::UNAUTHORIZED,
                "Invalid access token",
            )));
        };
        if let Some(claimed) = input.user_id.as_deref() {
            let localpart = claimed
                .strip_prefix('@')
                .and_then(|id| id.split(':').next())
                .unwrap_or(claimed);
            if localpart != user.username && claimed != user.id.to_string() {
                return Ok(Err((
                    StatusCode::FORBIDDEN,
                    "The number can only be added to your own account",
                )));
            }
        }

        // Consume the proof: one validated, unexpired row, used once.
        let phone_number = sqlx::query_scalar::<_, String>(
            "DELETE FROM matrix_msisdn_validations
              WHERE sid = $1 AND client_secret_hash = $2
                AND validated_at IS NOT NULL AND expires_at > now()
          RETURNING phone_number",
        )
        .bind(&input.sid)
        .bind(sha256(&input.client_secret))
        .fetch_optional(&mut **repo)
        .await?;
        let Some(phone_number) = phone_number else {
            return Ok(Err((
                StatusCode::BAD_REQUEST,
                "The code was not confirmed, or it expired. Request a new one.",
            )));
        };

        if let Some(existing) = repo
            .user_phone()
            .find_by_phone_number(&phone_number)
            .await?
        {
            if existing.user_id != user.id {
                return Ok(Err((
                    StatusCode::CONFLICT,
                    "Another account already uses this number",
                )));
            }
        } else {
            let previous = repo.user_phone().all(&user).await?;
            for old in previous {
                repo.user_phone().remove(old).await?;
            }
            repo.user_phone()
                .add(&mut rng, &clock, &user, phone_number.clone())
                .await?;
        }
        Box::new(repo).save().await?;
        Ok(Ok(phone_number))
    }
    .await;

    match result {
        Ok(Ok(phone_number)) => (
            StatusCode::OK,
            Json(serde_json::json!({"success": true, "phone_number": phone_number})),
        )
            .into_response(),
        Ok(Err((status, error))) => claim_error(status, error),
        Err(error) => {
            tracing::error!(
                error = &error as &dyn std::error::Error,
                "claiming a phone number failed"
            );
            claim_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        }
    }
}

#[cfg(test)]
mod claim_tests {
    use axum::{Json, extract::State, response::IntoResponse};
    use axum_extra::typed_header::TypedHeader;
    use headers::Authorization;
    use hyper::StatusCode;
    use mas_data_model::{Device, TokenType};
    use mas_storage::{
        RepositoryAccess as _,
        compat::{CompatAccessTokenRepository as _, CompatSessionRepository as _},
        user::{UserPhoneRepository as _, UserRepository as _},
    };
    use sqlx::PgPool;

    use super::{Claim, claim, sha256};
    use crate::test_utils::{TestState, setup};

    async fn validated(pool: &PgPool, sid: &str, secret: &str, phone: &str) {
        sqlx::query(
            "INSERT INTO matrix_msisdn_validations
               (sid, client_secret_hash, phone_number, token_hash, expires_at, validated_at)
             VALUES ($1, $2, $3, $4, now() + interval '5 minutes', now())",
        )
        .bind(sid)
        .bind(sha256(secret))
        .bind(phone)
        .bind(sha256("123456"))
        .execute(pool)
        .await
        .unwrap();
    }

    /// A user with a compat access token, as the app holds after login.
    async fn signed_in(state: &mut TestState, username: &str) -> (mas_data_model::User, String) {
        let mut rng = state.rng();
        let mut repo = state.repository().await.unwrap();
        let user = repo
            .user()
            .add(&mut rng, &state.clock, username.to_owned())
            .await
            .unwrap();
        let device = Device::generate(&mut rng);
        let session = repo
            .compat_session()
            .add(&mut rng, &state.clock, &user, device, None, false, None)
            .await
            .unwrap();
        let token = TokenType::CompatAccessToken.generate(&mut rng);
        repo.compat_access_token()
            .add(&mut rng, &state.clock, &session, token.clone(), None)
            .await
            .unwrap();
        repo.save().await.unwrap();
        (user, token)
    }

    async fn call(
        state: &TestState,
        pool: &PgPool,
        token: Option<&str>,
        sid: &str,
        secret: &str,
        user_id: Option<&str>,
    ) -> StatusCode {
        claim(
            State(pool.clone()),
            Box::new(state.clock.clone()),
            Box::new(state.rng()),
            token.map(|t| TypedHeader(Authorization::bearer(t).unwrap())),
            Json(Claim {
                sid: sid.to_owned(),
                client_secret: secret.to_owned(),
                user_id: user_id.map(str::to_owned),
            }),
        )
        .await
        .into_response()
        .status()
    }

    #[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
    async fn claims_need_the_owner_and_replace_the_old_number(pool: PgPool) {
        setup();
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let (alice, token) = signed_in(&mut state, "alice").await;

        validated(&pool, "s1", "secret", "+2348010000001").await;
        assert_eq!(
            call(&state, &pool, None, "s1", "secret", None).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(
                &state,
                &pool,
                Some(&token),
                "s1",
                "secret",
                Some("@bob:tween.im")
            )
            .await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                &state,
                &pool,
                Some(&token),
                "s1",
                "secret",
                Some("@alice:tween.im")
            )
            .await,
            StatusCode::OK
        );
        // The proof is consumed.
        assert_eq!(
            call(&state, &pool, Some(&token), "s1", "secret", None).await,
            StatusCode::BAD_REQUEST
        );

        validated(&pool, "s2", "secret", "+2348010000002").await;
        assert_eq!(
            call(&state, &pool, Some(&token), "s2", "secret", None).await,
            StatusCode::OK
        );
        let mut repo = state.repository().await.unwrap();
        let phones = repo.user_phone().all(&alice).await.unwrap();
        assert_eq!(phones.len(), 1);
        assert_eq!(phones[0].phone_number, "+2348010000002");
    }

    #[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
    async fn a_number_stays_with_its_owner(pool: PgPool) {
        setup();
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let (_, alice) = signed_in(&mut state, "alice").await;
        let (_, bob) = signed_in(&mut state, "bob").await;

        validated(&pool, "a", "secret", "+2348010000003").await;
        assert_eq!(
            call(&state, &pool, Some(&alice), "a", "secret", None).await,
            StatusCode::OK
        );
        validated(&pool, "b", "secret", "+2348010000003").await;
        assert_eq!(
            call(&state, &pool, Some(&bob), "b", "secret", None).await,
            StatusCode::CONFLICT
        );
    }

    #[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
    async fn a_wrong_secret_proves_nothing(pool: PgPool) {
        setup();
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let (_, token) = signed_in(&mut state, "alice").await;
        validated(&pool, "s", "secret", "+2348010000004").await;
        assert_eq!(
            call(&state, &pool, Some(&token), "s", "guess", None).await,
            StatusCode::BAD_REQUEST
        );
    }
}
