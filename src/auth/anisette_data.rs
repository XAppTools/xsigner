use std::collections::HashMap;
use std::time::SystemTime;

use omnisette::{AnisetteConfiguration, AnisetteHeaders, adi_proxy::authkit_client_info};

use crate::SigningError as Error;
pub mod local;

const CLIENT_INFO: &str = "X-Mme-Client-Info";

#[derive(Debug, Clone)]
pub struct AnisetteData {
    pub base_headers: HashMap<String, String>,
    pub generated_at: SystemTime,
    pub config: AnisetteConfiguration,
}

impl AnisetteData {
    // The local ADI libraries describe Apple Music for Android. The Xcode token
    // belongs to the desktop AuthKit client. Change only this request's snapshot.
    pub(super) fn for_app_token(mut self, app_name: &str) -> Self {
        if app_name == super::XCODE_AUTH
            && let Some(agent) = self.local_user_agent()
        {
            self.base_headers.insert(
                CLIENT_INFO.into(),
                omnisette::adi_proxy::LOOKUP_CLIENT_INFO.into(),
            );
            self.base_headers.insert("User-Agent".into(), agent.into());
        }
        self
    }

    pub(super) fn local_user_agent(&self) -> Option<&'static str> {
        (self.base_headers.get(CLIENT_INFO).map(String::as_str)
            == Some(omnisette::adi_proxy::ANDROID_CLIENT_INFO))
        .then_some(omnisette::adi_proxy::AKD_USER_AGENT)
    }

    async fn provider(
        config: &AnisetteConfiguration,
    ) -> Result<omnisette::AnisetteHeadersProviderRes, Error> {
        let config = config
            .clone()
            .with_provisioning_roots(crate::signing::APPLE_ROOTS);
        if !config.remote_v3_only() {
            local::prepare(config.configuration_path())
                .await
                .map_err(|e| Error::Provisioning(crate::tr!("Anisette locale: {e:#}",)))?;
            return Ok(AnisetteHeaders::get_ssc_anisette_headers_provider(config)?);
        }
        Ok(AnisetteHeaders::get_anisette_headers_provider(config)?)
    }

    pub async fn new(config: AnisetteConfiguration) -> Result<Self, Error> {
        let mut b = Self::provider(&config).await?;
        let base_headers = tokio::time::timeout(
            std::time::Duration::from_secs(90),
            b.provider.get_authentication_headers(),
        )
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                crate::tr!(
                    "Anisette provisioning timed out. Check Apple connectivity and proxy settings."
                ),
            )
        })??;

        if ["X-Apple-I-MD", "X-Apple-I-MD-M", CLIENT_INFO]
            .iter()
            .any(|key| base_headers.get(*key).is_none_or(String::is_empty))
        {
            return Err(Error::Provisioning(
                crate::tr!("Dati Anisette incompleti").into(),
            ));
        }
        Ok(AnisetteData {
            base_headers,
            generated_at: SystemTime::now(),
            config,
        })
    }

    pub fn needs_refresh(&self) -> bool {
        let elapsed = self
            .generated_at
            .elapsed()
            .unwrap_or(std::time::Duration::MAX);
        elapsed.as_secs() > 60
    }

    pub fn is_valid(&self) -> bool {
        let elapsed = self
            .generated_at
            .elapsed()
            .unwrap_or(std::time::Duration::MAX);
        elapsed.as_secs() < 90
    }

    pub async fn refresh(&self) -> Result<Self, crate::SigningError> {
        let next = Self::new(self.config.clone()).await?;
        self.check_identity(&next, false)?;
        Ok(next)
    }

    pub async fn check_rotation(&self) -> Result<(), Error> {
        // Back-to-back OTPs can match. Check again beyond the 30 s window.
        let next = self.refresh().await?;
        tokio::time::sleep(std::time::Duration::from_secs(35)).await;
        self.check_identity(&next.refresh().await?, true)
    }

    pub(super) fn check_identity(&self, other: &Self, rotated: bool) -> Result<(), Error> {
        if self.base_headers.get("User-Agent") != other.base_headers.get("User-Agent") {
            return Err(Error::Provisioning(
                crate::tr!("Lo User-Agent Anisette è cambiato durante il rinnovo.").into(),
            ));
        }
        for key in [
            CLIENT_INFO,
            "X-Mme-Device-Id",
            "X-Apple-I-SRL-NO",
            "X-Apple-I-MD-LU",
            "X-Apple-I-MD-M",
            "X-Apple-I-MD",
        ] {
            let first = self
                .base_headers
                .get(key)
                .filter(|s| !s.is_empty())
                .ok_or(Error::Parse)?;
            let second = other
                .base_headers
                .get(key)
                .filter(|s| !s.is_empty())
                .ok_or(Error::Parse)?;
            if key == "X-Apple-I-MD" {
                if rotated && first == second {
                    return Err(Error::Provisioning(
                        crate::tr!("Anisette non ha rinnovato i dati temporanei.").into(),
                    ));
                }
            } else if first != second {
                return Err(Error::Provisioning(
                    crate::tr!("L’identità Anisette è cambiata durante il rinnovo.").into(),
                ));
            }
        }
        Ok(())
    }

    pub fn generate_headers(
        &self,
        cpd: bool,
        client_info: bool,
        app_info: bool,
    ) -> HashMap<String, String> {
        if !self.is_valid() {
            panic!("Invalid data!")
        }

        let mut headers = self.base_headers.clone();
        let old_client_info = headers.remove(CLIENT_INFO);

        if client_info {
            let Some(value) = old_client_info.as_deref().and_then(authkit_client_info) else {
                return headers;
            };
            headers.insert(CLIENT_INFO.to_owned(), value);
        }

        if app_info {
            headers.insert("X-Apple-App-Info".to_owned(), super::XCODE_AUTH.to_owned());
            headers.insert("X-Xcode-Version".to_owned(), "11.2 (11B41)".to_owned());
        }

        if cpd {
            if client_info && let Some(agent) = self.local_user_agent() {
                headers.insert("User-Agent".into(), agent.into());
            }
            headers.insert("bootstrap".to_owned(), "true".to_owned());
            headers.insert("icscrec".to_owned(), "true".to_owned());
            let locale = headers
                .get("X-Apple-Locale")
                .cloned()
                .unwrap_or_else(|| "en_US".into());
            headers.insert("loc".to_owned(), locale);
            headers.insert("pbe".to_owned(), "false".to_owned());
            headers.insert("prkgen".to_owned(), "true".to_owned());
            headers.insert("svct".to_owned(), "iCloud".to_owned());
        }

        headers
    }

    pub fn to_plist(&self, cpd: bool, client_info: bool, app_info: bool) -> plist::Dictionary {
        let mut plist = plist::Dictionary::new();
        for (key, value) in self.generate_headers(cpd, client_info, app_info) {
            let field = match key.as_str() {
                "bootstrap" | "icscrec" | "pbe" | "prkgen" if cpd => {
                    plist::Value::Boolean(value == "true")
                }
                "X-Apple-I-MD-RINFO" if cpd => match value.parse::<u64>() {
                    Ok(n) => plist::Value::Integer(n.into()),
                    Err(_) => plist::Value::String(value),
                },
                _ => plist::Value::String(value),
            };
            plist.insert(key, field);
        }
        if cpd {
            plist.insert("capp".into(), super::CLIENT_APP_NAME.into());
        }

        plist
    }

    pub fn get_header(&self, header: &str) -> Result<String, Error> {
        self.generate_headers(true, true, true)
            .into_iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(header))
            .map(|(_, value)| value)
            .ok_or(Error::DeveloperSessionRequestFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn remote_mac_skips_local_libraries_and_never_acts_as_a_fallback() {
        let root = tempfile::tempdir().unwrap();
        let config =
            AnisetteConfiguration::default().set_configuration_path(root.path().to_owned());
        let local = crate::auth::transport::DIAGNOSTIC
            .scope((), AnisetteData::provider(&config))
            .await;
        assert!(matches!(local, Err(Error::Provisioning(_))));
        let provider = AnisetteData::provider(&config.with_remote_v3())
            .await
            .unwrap();
        assert!(matches!(
            provider.provider_type,
            omnisette::AnisetteHeadersProviderType::Remote
        ));
        assert_eq!(root.path().read_dir().unwrap().count(), 0);
    }

    fn provider(value: &str) -> AnisetteData {
        AnisetteData {
            base_headers: HashMap::from([(CLIENT_INFO.into(), value.into())]),
            generated_at: SystemTime::now(),
            config: AnisetteConfiguration::default(),
        }
    }

    #[test]
    fn provisioning_values_keep_their_plist_types() {
        let mut data = provider(omnisette::adi_proxy::ANDROID_CLIENT_INFO);
        data.base_headers
            .insert("X-Apple-I-MD-RINFO".into(), "17106176".into());
        data.base_headers
            .insert("X-Apple-Locale".into(), "it_IT".into());
        let fields = data.to_plist(true, true, false);
        assert_eq!(fields["capp"].as_string(), Some("XApp Signer"));
        assert!(!data.to_plist(false, true, false).contains_key("capp"));
        assert_eq!(fields["bootstrap"].as_boolean(), Some(true));
        assert_eq!(fields["pbe"].as_boolean(), Some(false));
        assert_eq!(
            fields["X-Apple-I-MD-RINFO"].as_unsigned_integer(),
            Some(17106176)
        );
        assert_eq!(fields["loc"].as_string(), Some("it_IT"));
        assert!(fields.contains_key(CLIENT_INFO));
    }

    #[test]
    fn authkit_os_label_is_consistent_across_apple_requests() {
        let original = "<MacTest,1> <macOS;27.0;TestBuild> <provider/1>";
        let data = provider(original);
        let expected =
            "<MacTest,1> <Mac OS X;27.0;TestBuild> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
        assert_eq!(data.get_header("x-mme-client-info").unwrap(), expected);
        assert_eq!(
            data.generate_headers(false, true, true)[CLIENT_INFO],
            expected
        );
        assert!(!data.to_plist(true, false, false).contains_key(CLIENT_INFO));
        assert_eq!(data.base_headers[CLIENT_INFO], original);
    }

    #[test]
    fn rotation_requires_fresh_data_on_the_same_device() {
        let mut first = provider(omnisette::adi_proxy::ANDROID_CLIENT_INFO);
        for key in [
            "X-Mme-Device-Id",
            "X-Apple-I-SRL-NO",
            "X-Apple-I-MD-LU",
            "X-Apple-I-MD-M",
            "X-Apple-I-MD",
        ] {
            first.base_headers.insert(key.into(), "test".into());
        }
        assert!(first.check_identity(&first, false).is_ok());
        assert!(first.check_identity(&first, true).is_err());
        let mut next = first.clone();
        next.base_headers
            .insert("X-Apple-I-MD".into(), "next".into());
        assert!(first.check_identity(&next, true).is_ok());
        let mut changed = next.clone();
        changed
            .base_headers
            .insert("X-Apple-I-SRL-NO".into(), "different".into());
        assert!(first.check_identity(&changed, false).is_err());
        let mut changed = next.clone();
        changed
            .base_headers
            .insert("User-Agent".into(), "different".into());
        assert!(first.check_identity(&changed, false).is_err());
        let mut changed = next.clone();
        changed
            .base_headers
            .insert(CLIENT_INFO.into(), "other".into());
        assert!(first.check_identity(&changed, false).is_err());
        next.base_headers
            .insert("X-Mme-Device-Id".into(), "other".into());
        assert!(first.check_identity(&next, true).is_err());
    }

    #[test]
    fn authkit_retains_other_systems_and_rejects_invalid_metadata() {
        let android = omnisette::adi_proxy::ANDROID_CLIENT_INFO;
        assert_eq!(provider(android).get_header(CLIENT_INFO).unwrap(), android);
        for system in ["Mac OS X;14.1;Test", "iOS;27.3;Test"] {
            let value = format!("<Test> <{system}> <com.apple.AuthKit/1 (com.apple.akd/1.0)>");
            assert_eq!(provider(&value).get_header(CLIENT_INFO).unwrap(), value);
        }
        for bad in [
            "missing fields",
            "<Test> <macOS;27;A> <>",
            "<Test\r\n> <macOS;27;A> <client>",
        ] {
            assert!(provider(bad).get_header(CLIENT_INFO).is_err());
        }
    }
}
