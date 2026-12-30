//! Generate Anisette data with the local provider or a remote v3 provider.
//!
//! Disable default features for the asynchronous API. Enable `async` for the
//! local provider or `remote-anisette-v3` for both providers.

use crate::adi_proxy::{ADIProxyAnisetteProvider, DEFAULT_SERIAL};
use crate::anisette_headers_provider::AnisetteHeadersProvider;
use adi_proxy::ADIError;
use std::io;
use std::path::PathBuf;
use thiserror::Error;

pub mod adi_proxy;
pub mod anisette_headers_provider;
#[cfg(windows)]
mod protected;
pub mod store_services_core;

#[cfg(feature = "remote-anisette-v3")]
pub mod remote_anisette_v3;

#[allow(dead_code)]
pub struct AnisetteHeaders;

#[allow(dead_code)]
#[derive(Debug, Error)]
pub enum AnisetteError {
    #[allow(dead_code)]
    #[error("Unsupported device")]
    UnsupportedDevice,
    #[error("Invalid argument {0}")]
    InvalidArgument(String),
    #[error("Anisette not provisioned!")]
    AnisetteNotProvisioned,
    #[error("Plist serialization error {0}")]
    PlistError(#[from] plist::Error),
    #[error("Request Error {0}")]
    ReqwestError(#[from] reqwest::Error),
    #[cfg(feature = "remote-anisette-v3")]
    #[error("Provisioning socket error {0}")]
    WsError(#[from] tokio_tungstenite::tungstenite::error::Error),
    #[cfg(feature = "remote-anisette-v3")]
    #[error("JSON error {0}")]
    SerdeError(#[from] serde_json::Error),
    #[error("IO error {0}")]
    IOError(#[from] io::Error),
    #[error("ADI error {0}")]
    ADIError(#[from] ADIError),
    #[error("Invalid library format")]
    InvalidLibraryFormat,
    #[error("Misc")]
    Misc,
    #[error("Missing Libraries")]
    MissingLibraries,
    #[error("{0}")]
    Anyhow(#[from] anyhow::Error),
}

pub const DEFAULT_ANISETTE_URL: &str = "https://ani.f1sh.me/";

pub const DEFAULT_ANISETTE_URL_V3: &str = "https://mac-ani.jkcoxson.com";

#[derive(Clone, Debug)]
pub struct AnisetteConfiguration {
    provisioning_roots: &'static [&'static [u8]],
    anisette_url: String,
    #[cfg(feature = "remote-anisette-v3")]
    anisette_url_v3: String,
    #[cfg(feature = "remote-anisette-v3")]
    remote_v3_only: bool,
    configuration_path: PathBuf,
    serial_provisioning: bool,
    macos_serial: Option<String>,
}

impl Default for AnisetteConfiguration {
    fn default() -> Self {
        AnisetteConfiguration::new()
    }
}

impl AnisetteConfiguration {
    pub fn new() -> AnisetteConfiguration {
        AnisetteConfiguration {
            provisioning_roots: &[],
            anisette_url: DEFAULT_ANISETTE_URL.to_string(),
            #[cfg(feature = "remote-anisette-v3")]
            anisette_url_v3: DEFAULT_ANISETTE_URL_V3.to_string(),
            #[cfg(feature = "remote-anisette-v3")]
            remote_v3_only: false,
            configuration_path: PathBuf::new(),
            serial_provisioning: true,
            macos_serial: None,
        }
    }

    pub fn anisette_url(&self) -> &String {
        &self.anisette_url
    }

    #[cfg(feature = "remote-anisette-v3")]
    pub fn with_remote_v3(mut self) -> Self {
        self.remote_v3_only = true;
        self
    }

    #[cfg(feature = "remote-anisette-v3")]
    pub fn remote_v3_only(&self) -> bool {
        self.remote_v3_only
    }

    pub fn with_provisioning_roots(mut self, der: &'static [&'static [u8]]) -> Self {
        self.provisioning_roots = der;
        self
    }

    pub fn configuration_path(&self) -> &PathBuf {
        &self.configuration_path
    }

    pub fn set_anisette_url(mut self, anisette_url: String) -> AnisetteConfiguration {
        self.anisette_url = anisette_url;
        self
    }

    pub fn set_macos_serial(mut self, macos_serial: String) -> AnisetteConfiguration {
        self.macos_serial = Some(macos_serial);
        self
    }

    /// Only sessions saved before serial-aware provisioning use the original state.
    pub fn with_serial_provisioning(mut self, enabled: bool) -> Self {
        self.serial_provisioning = enabled;
        self
    }

    pub fn serial_provisioning(&self) -> bool {
        self.serial_provisioning
    }

    fn default_serial(&self) -> &'static str {
        if self.serial_provisioning {
            DEFAULT_SERIAL
        } else {
            "0"
        }
    }

    pub fn provisioning_path(&self) -> PathBuf {
        if self.serial_provisioning {
            self.configuration_path.join("adi-v2")
        } else {
            self.configuration_path.clone()
        }
    }

    pub fn set_configuration_path(mut self, configuration_path: PathBuf) -> AnisetteConfiguration {
        self.configuration_path = configuration_path;
        self
    }
}

pub enum AnisetteHeadersProviderType {
    Local,
    Remote,
}

pub struct AnisetteHeadersProviderRes {
    pub provider: Box<dyn AnisetteHeadersProvider>,
    pub provider_type: AnisetteHeadersProviderType,
}

impl AnisetteHeadersProviderRes {
    pub fn local(provider: Box<dyn AnisetteHeadersProvider>) -> AnisetteHeadersProviderRes {
        AnisetteHeadersProviderRes {
            provider,
            provider_type: AnisetteHeadersProviderType::Local,
        }
    }

    pub fn remote(provider: Box<dyn AnisetteHeadersProvider>) -> AnisetteHeadersProviderRes {
        AnisetteHeadersProviderRes {
            provider,
            provider_type: AnisetteHeadersProviderType::Remote,
        }
    }
}

impl AnisetteHeaders {
    pub fn get_anisette_headers_provider(
        configuration: AnisetteConfiguration,
    ) -> Result<AnisetteHeadersProviderRes, AnisetteError> {
        #[cfg(not(feature = "remote-anisette-v3"))]
        return Self::get_ssc_anisette_headers_provider(configuration);
        #[cfg(feature = "remote-anisette-v3")]
        if !configuration.remote_v3_only {
            match Self::get_ssc_anisette_headers_provider(configuration.clone()) {
                Ok(provider) => return Ok(provider),
                Err(err @ AnisetteError::ADIError(ADIError::IOError(_))) => return Err(err),
                Err(_) => {}
            }
        }

        #[cfg(feature = "remote-anisette-v3")]
        {
            let path = configuration.provisioning_path();
            let default = configuration.default_serial();
            let serial = configuration
                .macos_serial
                .unwrap_or_else(|| default.to_owned());
            Ok(AnisetteHeadersProviderRes::remote(Box::new(
                remote_anisette_v3::RemoteAnisetteProviderV3::new(
                    configuration.anisette_url_v3,
                    path,
                    serial,
                )
                .with_provisioning_roots(configuration.provisioning_roots),
            )))
        }
    }

    pub fn get_ssc_anisette_headers_provider(
        configuration: AnisetteConfiguration,
    ) -> Result<AnisetteHeadersProviderRes, AnisetteError> {
        // Keep the verified Apple libraries in place across provisioning versions.
        let path = configuration.provisioning_path();
        std::fs::create_dir_all(&path)?;
        let mut ssc_adi_proxy =
            store_services_core::StoreServicesCoreADIProxy::with_custom_provisioning_path(
                configuration.configuration_path(),
                &path,
            )?;
        ssc_adi_proxy.serial = configuration.default_serial();
        let mut provider = ADIProxyAnisetteProvider::new(ssc_adi_proxy, path)?;
        provider.provisioning_roots = configuration.provisioning_roots;
        Ok(AnisetteHeadersProviderRes::local(Box::new(provider)))
    }
}

#[cfg(test)]
mod tests {
    use log::LevelFilter;
    use simplelog::{ColorChoice, ConfigBuilder, TermLogger, TerminalMode};

    pub fn init_logger() {
        if TermLogger::init(
            LevelFilter::Trace,
            ConfigBuilder::new()
                .set_target_level(LevelFilter::Error)
                .add_filter_allow_str("omnisette")
                .build(),
            TerminalMode::Mixed,
            ColorChoice::Auto,
        )
        .is_ok()
        {}
    }

    #[cfg(not(feature = "async"))]
    #[test]
    fn fetch_anisette_auto() -> Result<()> {
        use crate::{AnisetteConfiguration, AnisetteHeaders};
        use log::info;
        use std::path::PathBuf;

        crate::tests::init_logger();

        let mut provider = AnisetteHeaders::get_anisette_headers_provider(
            AnisetteConfiguration::new()
                .set_configuration_path(PathBuf::new().join("anisette_test")),
        )?;
        info!(
            "Headers: {:?}",
            provider.provider.get_authentication_headers()?
        );
        Ok(())
    }
}
