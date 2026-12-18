use schemars::JsonSchema;
use serde::{Deserialize, Serialize, de::Error as _};
use url::Url;

use super::ConfigurationSection;

/// Configuration for Ruut Voice phone verification by inbound call.
///
/// The user proves a number by calling a Ruut number from it. Ruut matches
/// the caller ID, rejects the call before it is answered and notifies us.
/// When this section is not configured, only SMS/WhatsApp codes are offered.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct RuutVoiceConfig {
    /// Ruut Voice API base URL.
    #[serde(default = "default_base_url")]
    pub base_url: String,
    /// Account SID (`AC...`) used for HTTP Basic auth.
    #[serde(default)]
    pub account_sid: Option<String>,
    /// Account auth token used for HTTP Basic auth.
    #[serde(default, skip_serializing)]
    pub auth_token: Option<String>,
    /// Verification service SID (`VA...`).
    #[serde(default)]
    pub service_sid: Option<String>,
    /// Secret Ruut signs webhook deliveries with (`X-Ruut-Signature`).
    ///
    /// Without it the webhook endpoint stays disabled and results are only
    /// learned by polling Ruut.
    #[serde(default, skip_serializing)]
    pub webhook_secret: Option<String>,
}

fn default_base_url() -> String {
    "https://api.voice.ruut.chat/v2".to_owned()
}

fn present(value: Option<&str>) -> bool {
    value.is_some_and(|value| !value.trim().is_empty())
}

impl Default for RuutVoiceConfig {
    fn default() -> Self {
        Self {
            base_url: default_base_url(),
            account_sid: None,
            auth_token: None,
            service_sid: None,
            webhook_secret: None,
        }
    }
}

impl RuutVoiceConfig {
    /// Whether this section has only its defaults.
    #[must_use]
    pub fn is_default(&self) -> bool {
        self.base_url == default_base_url()
            && self.account_sid.is_none()
            && self.auth_token.is_none()
            && self.service_sid.is_none()
            && self.webhook_secret.is_none()
    }

    /// Whether inbound-call verification can be offered.
    #[must_use]
    pub fn enabled(&self) -> bool {
        present(self.account_sid.as_deref())
            && present(self.auth_token.as_deref())
            && present(self.service_sid.as_deref())
    }
}

impl ConfigurationSection for RuutVoiceConfig {
    const PATH: Option<&'static str> = Some("ruut_voice");

    fn validate(
        &self,
        figment: &figment::Figment,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
        if Url::parse(&self.base_url).is_err() {
            let metadata = figment.find_metadata(Self::PATH.unwrap());
            let mut error = figment::error::Error::custom("base_url must be a valid URL");
            error.metadata = metadata.cloned();
            error.path = vec!["ruut_voice".to_owned(), "base_url".to_owned()];
            return Err(error.into());
        }
        Ok(())
    }
}
