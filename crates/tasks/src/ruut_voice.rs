//! Ruut Voice: phone verification by inbound call.
//!
//! The user calls a Ruut number from the phone being verified. Ruut matches
//! the caller ID, rejects the call before it is answered (so it costs the user
//! nothing) and reports the result by signed webhook. The API is Twilio
//! Verify compatible: HTTP Basic auth and form-encoded bodies.

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use mas_config::RuutVoiceConfig;
use mas_http::RequestBuilderExt as _;
use reqwest::{Client, StatusCode};
use serde::Deserialize;
use sha2::Sha256;
use thiserror::Error;

/// How far a webhook timestamp may drift from our clock, in seconds.
const SIGNATURE_TOLERANCE_SECS: i64 = 300;

/// Errors returned while talking to Ruut Voice.
#[derive(Debug, Error)]
pub enum RuutVoiceError {
    /// Ruut Voice is not configured.
    #[error("Ruut Voice is not configured")]
    NotConfigured,
    /// Ruut rejected the request (for example a rate limit or a bad number).
    #[error("Ruut Voice rejected the request ({status}): {body}")]
    Rejected { status: StatusCode, body: String },
    /// The response did not have the fields we need.
    #[error("Ruut Voice returned an unexpected response")]
    Malformed,
    /// A network or serialization error occurred.
    #[error(transparent)]
    Request(#[from] reqwest::Error),
}

/// Where a Ruut verification session stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallStatus {
    /// Waiting for the user to call.
    Pending,
    /// The user called from the right number.
    Approved,
    /// Nobody called in time.
    Expired,
    /// The session was cancelled.
    Canceled,
}

impl CallStatus {
    fn parse(value: &str) -> Self {
        match value {
            "approved" | "verified" => Self::Approved,
            "expired" => Self::Expired,
            "canceled" | "cancelled" => Self::Canceled,
            _ => Self::Pending,
        }
    }
}

/// A Ruut verification session.
#[derive(Debug, Clone)]
pub struct CallSession {
    /// Ruut's session id.
    pub sid: String,
    /// Where it stands.
    pub status: CallStatus,
    /// The number the user must call.
    pub inbound_call_number: Option<String>,
    /// When the session stops accepting calls.
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
struct SessionResponse {
    sid: Option<String>,
    status: Option<String>,
    inbound_call_number: Option<String>,
    expires_at: Option<String>,
}

impl TryFrom<SessionResponse> for CallSession {
    type Error = RuutVoiceError;

    fn try_from(value: SessionResponse) -> Result<Self, Self::Error> {
        Ok(Self {
            sid: value.sid.ok_or(RuutVoiceError::Malformed)?,
            status: CallStatus::parse(value.status.as_deref().unwrap_or("pending")),
            inbound_call_number: value.inbound_call_number,
            expires_at: value
                .expires_at
                .as_deref()
                .and_then(|at| DateTime::parse_from_rfc3339(at).ok())
                .map(|at| at.with_timezone(&Utc)),
        })
    }
}

/// Small Ruut Voice API client for phone verification.
#[derive(Clone)]
pub struct RuutVoiceClient {
    client: Client,
    base_url: String,
    account_sid: Option<String>,
    auth_token: Option<String>,
    service_sid: Option<String>,
    webhook_secret: Option<String>,
}

impl RuutVoiceClient {
    /// Build a client from application configuration.
    #[must_use]
    pub fn new(config: &RuutVoiceConfig) -> Self {
        Self {
            client: mas_http::reqwest_client(),
            base_url: config.base_url.trim_end_matches('/').to_owned(),
            account_sid: config.account_sid.clone(),
            auth_token: config.auth_token.clone(),
            service_sid: config.service_sid.clone(),
            webhook_secret: config.webhook_secret.clone(),
        }
    }

    /// Whether inbound-call verification can be offered.
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.credentials().is_some()
    }

    /// Whether webhook deliveries can be verified.
    #[must_use]
    pub fn webhooks_enabled(&self) -> bool {
        self.webhook_secret
            .as_deref()
            .is_some_and(|secret| !secret.trim().is_empty())
    }

    fn credentials(&self) -> Option<(&str, &str, &str)> {
        let account = self
            .account_sid
            .as_deref()
            .filter(|v| !v.trim().is_empty())?;
        let token = self
            .auth_token
            .as_deref()
            .filter(|v| !v.trim().is_empty())?;
        let service = self
            .service_sid
            .as_deref()
            .filter(|v| !v.trim().is_empty())?;
        Some((account, token, service))
    }

    /// Start a session for `to` (E.164). Starting again for the same number
    /// while one is pending returns that same session.
    ///
    /// # Errors
    ///
    /// Returns [`RuutVoiceError::NotConfigured`] without credentials,
    /// [`RuutVoiceError::Rejected`] when Ruut refuses (rate limits included)
    /// and [`RuutVoiceError::Request`] when it cannot be reached.
    pub async fn start(&self, to: &str) -> Result<CallSession, RuutVoiceError> {
        let (account, token, service) = self.credentials().ok_or(RuutVoiceError::NotConfigured)?;
        let response = self
            .client
            .post(format!(
                "{}/Services/{service}/Verifications",
                self.base_url
            ))
            .basic_auth(account, Some(token))
            .form(&[("To", to), ("Channel", "inbound_call")])
            .send_traced()
            .await?;
        Self::session_from(response).await
    }

    /// Read a session, as a fallback when no webhook arrives.
    ///
    /// # Errors
    ///
    /// As for [`Self::start`].
    pub async fn fetch(&self, sid: &str) -> Result<CallSession, RuutVoiceError> {
        let (account, token, service) = self.credentials().ok_or(RuutVoiceError::NotConfigured)?;
        let response = self
            .client
            .get(format!(
                "{}/Services/{service}/Verifications/{sid}",
                self.base_url
            ))
            .basic_auth(account, Some(token))
            .send_traced()
            .await?;
        Self::session_from(response).await
    }

    async fn session_from(response: reqwest::Response) -> Result<CallSession, RuutVoiceError> {
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(RuutVoiceError::Rejected { status, body });
        }
        response.json::<SessionResponse>().await?.try_into()
    }

    /// Verify `X-Ruut-Signature: t=<unix>,v1=<hex>` over the raw body.
    ///
    /// The MAC covers `"<t>.<body>"`, is compared in constant time, and a
    /// timestamp more than five minutes from `now` is refused so a captured
    /// delivery cannot be replayed later.
    #[must_use]
    pub fn verify_webhook(&self, header: Option<&str>, body: &[u8], now: i64) -> bool {
        let Some(secret) = self
            .webhook_secret
            .as_deref()
            .filter(|secret| !secret.trim().is_empty())
        else {
            return false;
        };
        let Some(header) = header else {
            return false;
        };
        let mut timestamp = None;
        let mut signature = None;
        for part in header.split(',') {
            match part.trim().split_once('=') {
                Some(("t", value)) => timestamp = Some(value),
                Some(("v1", value)) => signature = Some(value),
                _ => {}
            }
        }
        let (Some(timestamp), Some(signature)) = (timestamp, signature) else {
            return false;
        };
        let Ok(sent_at) = timestamp.parse::<i64>() else {
            return false;
        };
        if (now - sent_at).abs() > SIGNATURE_TOLERANCE_SECS {
            return false;
        }
        let Ok(provided) = hex::decode(signature) else {
            return false;
        };
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
            return false;
        };
        mac.update(timestamp.as_bytes());
        mac.update(b".");
        mac.update(body);
        mac.verify_slice(&provided).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn install_crypto_provider() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }

    fn client() -> RuutVoiceClient {
        install_crypto_provider();
        RuutVoiceClient::new(&RuutVoiceConfig {
            webhook_secret: Some("whsec_test".to_owned()),
            ..RuutVoiceConfig::default()
        })
    }

    fn sign(t: i64, body: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(b"whsec_test").unwrap();
        mac.update(format!("{t}.").as_bytes());
        mac.update(body);
        format!("t={t},v1={}", hex::encode(mac.finalize().into_bytes()))
    }

    #[test]
    fn accepts_a_fresh_valid_signature() {
        let body = br#"{"type":"phone_verification.verified"}"#;
        let now = 1_766_052_072;
        assert!(client().verify_webhook(Some(&sign(now, body)), body, now));
        assert!(client().verify_webhook(Some(&sign(now - 299, body)), body, now));
    }

    #[test]
    fn refuses_tampered_stale_or_malformed_signatures() {
        let body = br#"{"type":"phone_verification.verified"}"#;
        let now = 1_766_052_072;
        let client = client();
        assert!(!client.verify_webhook(Some(&sign(now, body)), b"{}", now));
        assert!(!client.verify_webhook(Some(&sign(now - 301, body)), body, now));
        assert!(!client.verify_webhook(Some(&sign(now + 301, body)), body, now));
        assert!(!client.verify_webhook(Some("t=1,v1=zz"), body, now));
        assert!(!client.verify_webhook(Some("v1=00"), body, now));
        assert!(!client.verify_webhook(None, body, now));
    }

    #[test]
    fn needs_a_secret_and_credentials() {
        install_crypto_provider();
        let bare = RuutVoiceClient::new(&RuutVoiceConfig::default());
        assert!(!bare.enabled());
        assert!(!bare.webhooks_enabled());
        let body = b"{}";
        assert!(!bare.verify_webhook(Some(&sign(10, body)), body, 10));
    }

    #[test]
    fn parses_a_session() {
        let session: CallSession = SessionResponse {
            sid: Some("4c1f".to_owned()),
            status: Some("pending".to_owned()),
            inbound_call_number: Some("+2347001347888".to_owned()),
            expires_at: Some("2026-12-18T10:05:00Z".to_owned()),
        }
        .try_into()
        .unwrap();
        assert_eq!(session.status, CallStatus::Pending);
        assert_eq!(
            session.inbound_call_number.as_deref(),
            Some("+2347001347888")
        );
        assert!(session.expires_at.is_some());
        assert_eq!(CallStatus::parse("approved"), CallStatus::Approved);
        assert_eq!(CallStatus::parse("expired"), CallStatus::Expired);
    }
}
