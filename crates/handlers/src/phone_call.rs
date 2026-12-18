//! Phone verification by inbound call (Ruut Voice).
//!
//! The alternative to an SMS/WhatsApp code: the app shows a number, the user
//! calls it from the phone being verified, and Ruut confirms the caller ID.
//! A proved session lives in `matrix_msisdn_validations` like an SMS one, so
//! the existing `claim` endpoint attaches it to the account unchanged.

use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use chrono::{DateTime, Duration, Utc};
use mas_data_model::{BoxClock, BoxRng, UlidExt as _};
use mas_tasks::ruut_voice::{CallStatus, RuutVoiceClient, RuutVoiceError};
use rand::{Rng as _, distributions::Alphanumeric};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgPool;
use ulid::Ulid;

use crate::{
    identity::{normalize_phone, sha256},
    rate_limit::{Limiter, RequesterFingerprint},
};

const SIGNATURE_HEADER: &str = "x-ruut-signature";

/// Longest session we accept from Ruut, whatever it says.
const MAX_SESSION: Duration = Duration::minutes(10);

#[derive(Deserialize)]
pub struct RequestCall {
    pub client_secret: String,
    pub country: String,
    pub phone_number: String,
}

#[derive(Deserialize)]
pub struct CallStatusRequest {
    pub sid: String,
    pub client_secret: String,
}

fn error(status: StatusCode, errcode: &str, message: &str) -> axum::response::Response {
    (status, Json(json!({"errcode": errcode, "error": message}))).into_response()
}

fn session_body(sid: &str, number: &str, expires_at: DateTime<Utc>) -> axum::response::Response {
    (
        StatusCode::OK,
        Json(json!({
            "sid": sid,
            "channel": "inbound_call",
            "inbound_call_number": number,
            "expires_at": expires_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        })),
    )
        .into_response()
}

/// Start (or resume) an inbound-call verification for a number.
pub async fn request_call(
    State(pool): State<PgPool>,
    State(ruut): State<RuutVoiceClient>,
    State(limiter): State<Limiter>,
    clock: BoxClock,
    mut rng: BoxRng,
    fingerprint: RequesterFingerprint,
    Json(input): Json<RequestCall>,
) -> axum::response::Response {
    if input.client_secret.is_empty()
        || input.client_secret.len() > 255
        || input.country.len() != 2
        || input.phone_number.trim().is_empty()
        || input.phone_number.len() > 32
    {
        return error(
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            "Invalid phone verification parameters",
        );
    }
    if !ruut.enabled() {
        // The app falls back to a code when calls are not on offer.
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "M_UNKNOWN",
            "Call verification is not available",
        );
    }
    let Some(phone) = normalize_phone(&input.country, &input.phone_number) else {
        return error(
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            "Invalid phone number",
        );
    };
    let secret_hash = sha256(&input.client_secret);

    // One live call session per number. Ruut hands the same session back for
    // a number while it is pending, so a second requester sharing it would be
    // proved by the owner's call. A retry from the same client resumes it.
    let existing = sqlx::query_as::<_, (String, Vec<u8>, Option<String>, DateTime<Utc>)>(
        "SELECT sid, client_secret_hash, inbound_call_number, expires_at
           FROM matrix_msisdn_validations
          WHERE phone_number = $1 AND channel = 'inbound_call'
            AND validated_at IS NULL AND expires_at > now()
          ORDER BY expires_at DESC LIMIT 1",
    )
    .bind(&phone)
    .fetch_optional(&pool)
    .await;
    match existing {
        Ok(Some((sid, hash, Some(number), expires_at))) if hash == secret_hash => {
            return session_body(&sid, &number, expires_at);
        }
        Ok(Some(_)) => {
            return error(
                StatusCode::TOO_MANY_REQUESTS,
                "M_LIMIT_EXCEEDED",
                "A call verification for this number is already in progress. Try again in a few minutes, or get a code instead.",
            );
        }
        Ok(None) => {}
        Err(e) => {
            tracing::error!(
                error = &e as &dyn std::error::Error,
                "reading call sessions failed"
            );
            return error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "M_UNKNOWN",
                "Could not create validation session",
            );
        }
    }

    if let Err(e) = limiter.check_phone_verification(fingerprint, &phone) {
        tracing::warn!(error = %e, "Call verification rate limited");
        return error(
            StatusCode::TOO_MANY_REQUESTS,
            "M_LIMIT_EXCEEDED",
            "Too many verification requests. Please try again later.",
        );
    }

    let session = match ruut.start(&phone).await {
        Ok(session) => session,
        Err(RuutVoiceError::Rejected { status, body }) => {
            tracing::warn!(%status, %body, "Ruut Voice refused a verification session");
            return if status == StatusCode::TOO_MANY_REQUESTS {
                error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "M_LIMIT_EXCEEDED",
                    "Too many verification requests. Please try again later.",
                )
            } else if status.is_client_error() {
                error(
                    StatusCode::BAD_REQUEST,
                    "M_INVALID_PARAM",
                    "Invalid phone number",
                )
            } else {
                error(
                    StatusCode::BAD_GATEWAY,
                    "M_UNKNOWN",
                    "Call verification is unavailable",
                )
            };
        }
        Err(e) => {
            tracing::error!(
                error = &e as &dyn std::error::Error,
                "Ruut Voice is unreachable"
            );
            return error(
                StatusCode::BAD_GATEWAY,
                "M_UNKNOWN",
                "Call verification is unavailable",
            );
        }
    };
    let Some(number) = session.inbound_call_number.clone() else {
        tracing::error!(sid = %session.sid, "Ruut Voice gave no number to call");
        return error(
            StatusCode::BAD_GATEWAY,
            "M_UNKNOWN",
            "Call verification is unavailable",
        );
    };
    let now = clock.now();
    let expires_at = session
        .expires_at
        .filter(|at| *at > now)
        .map_or(now + Duration::minutes(5), |at| at.min(now + MAX_SESSION));

    let sid = Ulid::from_datetime_with_rng(now, &mut rng).to_string();
    // No code exists for a call, so store one nobody knows: `submitToken` can
    // then never prove this session.
    let unusable: String = (&mut rng)
        .sample_iter(&Alphanumeric)
        .take(48)
        .map(char::from)
        .collect();
    let inserted = sqlx::query(
        "INSERT INTO matrix_msisdn_validations
            (sid, client_secret_hash, phone_number, token_hash, expires_at,
             channel, ruut_session_sid, inbound_call_number)
         VALUES ($1,$2,$3,$4,$5,'inbound_call',$6,$7)",
    )
    .bind(&sid)
    .bind(secret_hash)
    .bind(&phone)
    .bind(sha256(&unusable))
    .bind(expires_at)
    .bind(&session.sid)
    .bind(&number)
    .execute(&pool)
    .await;
    if let Err(e) = inserted {
        tracing::error!(
            error = &e as &dyn std::error::Error,
            "storing a call session failed"
        );
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "M_UNKNOWN",
            "Could not create validation session",
        );
    }
    session_body(&sid, &number, expires_at)
}

/// Mark the session Ruut proved. Returns whether a session changed.
async fn mark_verified(
    pool: &PgPool,
    ruut_sid: &str,
    phone: Option<&str>,
    verified_at: DateTime<Utc>,
) -> Result<bool, sqlx::Error> {
    // Once proved, the number can be claimed for an hour, as with a code.
    let result = sqlx::query(
        "UPDATE matrix_msisdn_validations
            SET validated_at = now(), expires_at = now() + interval '1 hour'
          WHERE ruut_session_sid = $1 AND channel = 'inbound_call'
            AND ($2::text IS NULL OR phone_number = $2)
            AND validated_at IS NULL AND expires_at >= $3",
    )
    .bind(ruut_sid)
    .bind(phone)
    .bind(verified_at)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Where a call session stands, for the app to poll while the user calls.
///
/// The webhook normally decides; if it has not arrived, Ruut is asked
/// directly, at most every few seconds per session.
pub async fn call_status(
    State(pool): State<PgPool>,
    State(ruut): State<RuutVoiceClient>,
    clock: BoxClock,
    Json(input): Json<CallStatusRequest>,
) -> axum::response::Response {
    let row = sqlx::query_as::<_, (Option<String>, String, bool, bool, DateTime<Utc>)>(
        "SELECT ruut_session_sid, phone_number, validated_at IS NOT NULL,
                expires_at > now(), expires_at
           FROM matrix_msisdn_validations
          WHERE sid = $1 AND client_secret_hash = $2 AND channel = 'inbound_call'",
    )
    .bind(&input.sid)
    .bind(sha256(&input.client_secret))
    .fetch_optional(&pool)
    .await;
    let (ruut_sid, phone, validated, live, expires_at) = match row {
        Ok(Some(row)) => row,
        Ok(None) => {
            return error(
                StatusCode::NOT_FOUND,
                "M_NOT_FOUND",
                "Unknown verification session",
            );
        }
        Err(e) => {
            tracing::error!(
                error = &e as &dyn std::error::Error,
                "reading a call session failed"
            );
            return error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "M_UNKNOWN",
                "Internal error",
            );
        }
    };
    let status = |s: &str| (StatusCode::OK, Json(json!({"status": s}))).into_response();
    if validated {
        return status("approved");
    }
    if !live {
        return status("expired");
    }

    if let (Some(ruut_sid), true) = (ruut_sid.as_deref(), ruut.enabled()) {
        // Claim the right to ask Ruut, so concurrent polls do not all call out.
        let interval = if ruut.webhooks_enabled() {
            "15 seconds"
        } else {
            "4 seconds"
        };
        let due = sqlx::query(&format!(
            "UPDATE matrix_msisdn_validations SET ruut_checked_at = now()
              WHERE sid = $1 AND (ruut_checked_at IS NULL
                                  OR ruut_checked_at < now() - interval '{interval}')"
        ))
        .bind(&input.sid)
        .execute(&pool)
        .await
        .is_ok_and(|r| r.rows_affected() == 1);
        if due {
            match ruut.fetch(ruut_sid).await {
                Ok(session) if session.status == CallStatus::Approved => {
                    if mark_verified(&pool, ruut_sid, Some(&phone), clock.now())
                        .await
                        .unwrap_or(false)
                    {
                        return status("approved");
                    }
                }
                Ok(session)
                    if matches!(session.status, CallStatus::Expired | CallStatus::Canceled) =>
                {
                    let _ = sqlx::query(
                        "UPDATE matrix_msisdn_validations SET expires_at = least(expires_at, now())
                          WHERE sid = $1 AND validated_at IS NULL",
                    )
                    .bind(&input.sid)
                    .execute(&pool)
                    .await;
                    return status("expired");
                }
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "polling Ruut Voice failed"),
            }
        }
    }
    (
        StatusCode::OK,
        Json(json!({
            "status": "pending",
            "expires_at": expires_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        })),
    )
        .into_response()
}

/// Verify and apply a Ruut Voice webhook delivery.
pub async fn webhook(
    State(pool): State<PgPool>,
    State(ruut): State<RuutVoiceClient>,
    clock: BoxClock,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if !ruut.webhooks_enabled() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "Ruut Voice webhooks are not configured",
        );
    }
    let signature = headers.get(SIGNATURE_HEADER).and_then(|v| v.to_str().ok());
    if !ruut.verify_webhook(signature, &body, clock.now().timestamp()) {
        return (StatusCode::UNAUTHORIZED, "Invalid signature");
    }
    let Ok(payload) = serde_json::from_slice::<Value>(&body) else {
        return (StatusCode::BAD_REQUEST, "Malformed payload");
    };
    let Some(id) = payload.get("id").and_then(Value::as_str) else {
        return (StatusCode::BAD_REQUEST, "Missing event id");
    };
    let event = payload
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let data = payload.get("data").cloned().unwrap_or(Value::Null);
    let text = |key: &str| data.get(key).and_then(Value::as_str);

    let result = async {
        let mut tx = pool.begin().await?;
        // Ruut retries with the same id; a repeat is acknowledged and ignored.
        let fresh = sqlx::query(
            "INSERT INTO ruut_voice_webhook_events (id, event, payload) VALUES ($1,$2,$3)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(id)
        .bind(event)
        .bind(&payload)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            == 1;
        if fresh {
            match (event, text("session_id")) {
                ("phone_verification.verified", Some(session))
                    if text("verification_method").is_none_or(|m| m == "inbound_call") =>
                {
                    let verified_at = text("verified_at")
                        .and_then(|at| DateTime::parse_from_rfc3339(at).ok())
                        .map_or_else(|| clock.now(), |at| at.with_timezone(&Utc));
                    sqlx::query(
                        "UPDATE matrix_msisdn_validations
                            SET validated_at = now(), expires_at = now() + interval '1 hour'
                          WHERE ruut_session_sid = $1 AND channel = 'inbound_call'
                            AND ($2::text IS NULL OR phone_number = $2)
                            AND validated_at IS NULL AND expires_at >= $3",
                    )
                    .bind(session)
                    .bind(text("phone_number"))
                    .bind(verified_at)
                    .execute(&mut *tx)
                    .await?;
                }
                ("phone_verification.expired", Some(session)) => {
                    sqlx::query(
                        "UPDATE matrix_msisdn_validations SET expires_at = least(expires_at, now())
                          WHERE ruut_session_sid = $1 AND validated_at IS NULL",
                    )
                    .bind(session)
                    .execute(&mut *tx)
                    .await?;
                }
                // `phone_verification.test` and anything new: recorded only.
                _ => {}
            }
        }
        tx.commit().await?;
        Ok::<_, sqlx::Error>(())
    }
    .await;

    match result {
        Ok(()) => (StatusCode::OK, "ok"),
        Err(e) => {
            tracing::error!(
                error = &e as &dyn std::error::Error,
                "recording a Ruut webhook failed"
            );
            // Ask Ruut to retry rather than drop a verification.
            (StatusCode::INTERNAL_SERVER_ERROR, "Could not record event")
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::{Json, body::Bytes, extract::State, http::HeaderMap, response::IntoResponse};
    use hmac::{Hmac, Mac as _};
    use hyper::StatusCode;
    use mas_config::RuutVoiceConfig;
    use mas_data_model::{Clock as _, clock::MockClock};
    use mas_tasks::ruut_voice::RuutVoiceClient;
    use sha2::Sha256;
    use sqlx::PgPool;

    use super::{CallStatusRequest, call_status, webhook};
    use crate::identity::sha256;

    fn ruut() -> RuutVoiceClient {
        crate::test_utils::setup();
        RuutVoiceClient::new(&RuutVoiceConfig {
            webhook_secret: Some("whsec_test".to_owned()),
            ..RuutVoiceConfig::default()
        })
    }

    async fn pending_call(pool: &PgPool, sid: &str, phone: &str, ruut_sid: &str) {
        sqlx::query(
            "INSERT INTO matrix_msisdn_validations
                (sid, client_secret_hash, phone_number, token_hash, expires_at,
                 channel, ruut_session_sid, inbound_call_number)
             VALUES ($1,$2,$3,$4,now()+interval '5 minutes','inbound_call',$5,'+2347001347888')",
        )
        .bind(sid)
        .bind(sha256("secret"))
        .bind(phone)
        .bind(sha256("nobody-knows"))
        .bind(ruut_sid)
        .execute(pool)
        .await
        .unwrap();
    }

    async fn deliver(pool: &PgPool, body: &str, secret: &str) -> StatusCode {
        let clock = MockClock::default();
        let t = clock.now().timestamp();
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(format!("{t}.{body}").as_bytes());
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-ruut-signature",
            format!("t={t},v1={}", hex::encode(mac.finalize().into_bytes()))
                .parse()
                .unwrap(),
        );
        webhook(
            State(pool.clone()),
            State(ruut()),
            Box::new(clock),
            headers,
            Bytes::from(body.to_owned()),
        )
        .await
        .into_response()
        .status()
    }

    async fn status(pool: &PgPool, sid: &str) -> String {
        let response = call_status(
            State(pool.clone()),
            // No credentials: decide from what the webhook recorded.
            State(ruut()),
            Box::new(MockClock::default()),
            Json(CallStatusRequest {
                sid: sid.to_owned(),
                client_secret: "secret".to_owned(),
            }),
        )
        .await;
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        body["status"].as_str().unwrap_or_default().to_owned()
    }

    fn verified(id: &str, session: &str, phone: &str) -> String {
        serde_json::json!({
            "id": format!("{id}:phone_verification.verified"),
            "type": "phone_verification.verified",
            "data": {
                "session_id": session,
                "phone_number": phone,
                "verification_method": "inbound_call",
            }
        })
        .to_string()
    }

    #[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
    async fn a_verified_call_proves_only_its_own_session(pool: PgPool) {
        pending_call(&pool, "mine", "+2348010000001", "ruut-a").await;
        pending_call(&pool, "other", "+2348010000002", "ruut-b").await;
        assert_eq!(status(&pool, "mine").await, "pending");

        let body = verified("e1", "ruut-a", "+2348010000001");
        assert_eq!(deliver(&pool, &body, "whsec_test").await, StatusCode::OK);
        assert_eq!(status(&pool, "mine").await, "approved");
        assert_eq!(status(&pool, "other").await, "pending");

        // Ruut retries with the same id: acknowledged, applied once.
        assert_eq!(deliver(&pool, &body, "whsec_test").await, StatusCode::OK);
        let events: i64 = sqlx::query_scalar("SELECT count(*) FROM ruut_voice_webhook_events")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(events, 1);
    }

    #[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
    async fn a_bad_signature_or_another_number_proves_nothing(pool: PgPool) {
        pending_call(&pool, "mine", "+2348010000001", "ruut-a").await;

        let forged = verified("e1", "ruut-a", "+2348010000001");
        assert_eq!(
            deliver(&pool, &forged, "not-the-secret").await,
            StatusCode::UNAUTHORIZED
        );
        let wrong_phone = verified("e2", "ruut-a", "+2348019999999");
        assert_eq!(
            deliver(&pool, &wrong_phone, "whsec_test").await,
            StatusCode::OK
        );
        assert_eq!(status(&pool, "mine").await, "pending");
    }

    #[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
    async fn an_expired_event_ends_the_session(pool: PgPool) {
        pending_call(&pool, "mine", "+2348010000001", "ruut-a").await;
        let body = serde_json::json!({
            "id": "ruut-a:phone_verification.expired",
            "type": "phone_verification.expired",
            "data": {"session_id": "ruut-a", "phone_number": "+2348010000001"}
        })
        .to_string();
        assert_eq!(deliver(&pool, &body, "whsec_test").await, StatusCode::OK);
        assert_eq!(status(&pool, "mine").await, "expired");
    }

    #[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
    async fn unknown_sessions_and_secrets_are_refused(pool: PgPool) {
        pending_call(&pool, "mine", "+2348010000001", "ruut-a").await;
        let response = call_status(
            State(pool.clone()),
            State(ruut()),
            Box::new(MockClock::default()),
            Json(CallStatusRequest {
                sid: "mine".to_owned(),
                client_secret: "guess".to_owned(),
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
}
