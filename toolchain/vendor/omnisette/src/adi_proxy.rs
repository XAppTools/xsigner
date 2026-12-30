use crate::AnisetteError;
use crate::adi_proxy::ProvisioningError::InvalidResponse;
use crate::anisette_headers_provider::AnisetteHeadersProvider;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as base64_engine;
use log::debug;
use plist::{Dictionary, Value};
#[cfg(not(feature = "async"))]
use reqwest::blocking::{Client, ClientBuilder, Response};
use reqwest::header::{HeaderMap, HeaderValue, InvalidHeaderValue};
#[cfg(feature = "async")]
use reqwest::{Client, ClientBuilder, Response};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt::{Display, Formatter};
use std::io;
#[cfg(not(windows))]
use std::io::{Read, Write};
use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug)]
pub struct ServerError {
    pub code: i64,
    pub description: String,
}

#[derive(Debug)]
pub enum ProvisioningError {
    InvalidResponse,
    MachineRejected { status: u16, code: Option<i64> },
    ServerError(ServerError),
}

impl std::fmt::Display for ProvisioningError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        if let Self::MachineRejected { status, code } = self {
            write!(
                f,
                "Apple ha rifiutato il provisioning Anisette locale (HTTP {status}"
            )?;
            if let Some(value) = code {
                write!(f, ", codice {value}")?;
            }
            return write!(
                f,
                "). L’accesso all’account non è iniziato. Per la firma locale usa un certificato e profili validi per il dispositivo."
            );
        }
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ProvisioningError {}

#[derive(Debug, Error)]
pub enum ADIError {
    Unknown(i32),
    ProvisioningError(#[from] ProvisioningError),
    PlistError(#[from] plist::Error),
    ReqwestError(#[from] reqwest::Error),
    Base64Error(#[from] base64::DecodeError),
    InvalidHeaderValue(#[from] InvalidHeaderValue),
    IOError(#[from] io::Error),
}

impl ADIError {
    pub fn resolve(error_number: i32) -> ADIError {
        ADIError::Unknown(error_number)
    }
}

#[cfg_attr(feature = "async", async_trait::async_trait)]
trait ToPlist {
    #[cfg_attr(not(feature = "async"), remove_async_await::remove_async_await)]
    async fn plist(self) -> Result<Dictionary, ADIError>;
}

#[cfg_attr(feature = "async", async_trait::async_trait)]
impl ToPlist for Response {
    #[cfg_attr(not(feature = "async"), remove_async_await::remove_async_await)]
    async fn plist(self) -> Result<Dictionary, ADIError> {
        Ok(plist::from_bytes(&self.bytes().await?)?)
    }
}

impl Display for ADIError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        if let Self::ProvisioningError(error) = self {
            return Display::fmt(error, f);
        }
        write!(f, "{self:?}")
    }
}

pub struct SynchronizeData {
    pub mid: Vec<u8>,
    pub srm: Vec<u8>,
}

pub struct StartProvisioningData {
    pub cpim: Vec<u8>,
    pub session: u32,
}

pub struct RequestOTPData {
    pub otp: Vec<u8>,
    pub mid: Vec<u8>,
}

#[cfg_attr(feature = "async", async_trait::async_trait(?Send))]
pub trait ADIProxy: Send + Sync {
    fn erase_provisioning(&mut self, ds_id: i64) -> Result<(), ADIError>;
    fn synchronize(&mut self, ds_id: i64, sim: &[u8]) -> Result<SynchronizeData, ADIError>;
    fn destroy_provisioning_session(&mut self, session: u32) -> Result<(), ADIError>;
    fn end_provisioning(&mut self, session: u32, ptm: &[u8], tk: &[u8]) -> Result<(), ADIError>;
    fn start_provisioning(
        &mut self,
        ds_id: i64,
        spim: &[u8],
    ) -> Result<StartProvisioningData, ADIError>;
    fn is_machine_provisioned(&self, ds_id: i64) -> bool;
    fn request_otp(&self, ds_id: i64) -> Result<RequestOTPData, ADIError>;

    fn set_local_user_uuid(&mut self, local_user_uuid: String);
    fn set_device_identifier(&mut self, device_identifier: String) -> Result<(), ADIError>;

    fn get_local_user_uuid(&self) -> String;
    fn get_device_identifier(&self) -> String;
    fn get_serial_number(&self) -> String;
}

pub trait ConfigurableADIProxy: ADIProxy {
    fn set_identifier(&mut self, identifier: &str) -> Result<(), ADIError>;
    fn set_provisioning_path(&mut self, path: &str) -> Result<(), ADIError>;
}

pub const AKD_USER_AGENT: &str = "akd/1.0 CFNetwork/1404.0.5 Darwin/22.3.0";
pub const LOOKUP_CLIENT_INFO: &str =
    "<MacBookPro13,2> <Mac OS X;13.1;22C65> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
// Local StoreServicesCore uses the Apple Music Android backend. The remote
// provider has a separate client description. See kt3k/sideload, local_adi.
pub const ANDROID_CLIENT_INFO: &str =
    "<Android> <Android;14;UQ1A.240205.004> <com.apple.AuthKit/1 (com.apple.android.music/4.9.6)>";
// Public placeholder used by isideload 1.0.1 for clients without a hardware serial.
// Apple can reject a machine provisioned with a missing or zero serial (-29004).
pub const DEFAULT_SERIAL: &str = "C02000000000";
pub const DS_ID: i64 = -2;
pub const IDENTIFIER_LENGTH: usize = 16;
pub type Identifier = [u8; IDENTIFIER_LENGTH];

// GrandSlam expects the legacy OS label in the second field. Keep the
// provider's hardware model, system version and build intact.
pub fn authkit_client_info(raw: &str) -> Option<String> {
    if raw == ANDROID_CLIENT_INFO {
        return Some(raw.to_owned());
    }
    let (model, rest) = raw.strip_prefix('<')?.split_once("> <")?;
    let (system, client) = rest.split_once("> <")?;
    if model.is_empty() || system.is_empty() || client.strip_suffix('>')?.is_empty() {
        return None;
    }
    let (os, version) = system.split_once(';')?;
    let os = if os == "macOS" { "Mac OS X" } else { os };
    let value = format!("<{model}> <{os};{version}> <com.apple.AuthKit/1 (com.apple.akd/1.0)>");
    HeaderValue::from_str(&value).ok()?;
    Some(value)
}

trait AppleRequestResult {
    fn check_status(&self) -> Result<(), ADIError>;
    fn get_response(&self) -> Result<&Dictionary, ADIError>;
}

impl AppleRequestResult for Dictionary {
    fn check_status(&self) -> Result<(), ADIError> {
        let status = self
            .get("Status")
            .ok_or(InvalidResponse)?
            .as_dictionary()
            .ok_or(InvalidResponse)?;
        let code = status
            .get("ec")
            .and_then(Value::as_signed_integer)
            .ok_or(InvalidResponse)?;
        if code != 0 {
            let description = status
                .get("em")
                .and_then(Value::as_string)
                .ok_or(InvalidResponse)?
                .to_string();
            Err(ProvisioningError::ServerError(ServerError { code, description }).into())
        } else {
            Ok(())
        }
    }

    fn get_response(&self) -> Result<&Dictionary, ADIError> {
        if let Some(response) = self.get("Response") {
            let response = response.as_dictionary().ok_or(InvalidResponse)?;
            response.check_status()?;
            Ok(response)
        } else {
            Err(InvalidResponse.into())
        }
    }
}

fn client_metadata() -> [(&'static str, String); 4] {
    [
        ("X-Mme-Client-Info", ANDROID_CLIENT_INFO.into()),
        (
            "X-Apple-I-Client-Time",
            chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        ),
        ("X-Apple-I-TimeZone", "UTC".into()),
        ("X-Apple-Locale", "en_US".into()),
    ]
}

pub(crate) fn apple_endpoint(urls: &Dictionary, key: &str) -> Result<reqwest::Url, ADIError> {
    let url = reqwest::Url::parse(
        urls.get(key)
            .and_then(Value::as_string)
            .ok_or(InvalidResponse)?,
    )
    .map_err(|_| InvalidResponse)?;
    if url.scheme() != "https"
        || !url
            .host_str()
            .is_some_and(|host| host.ends_with(".apple.com"))
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(InvalidResponse.into());
    }
    Ok(url)
}

#[test]
fn offline_state_apple_provisioning() {
    let message = ADIError::from(ProvisioningError::MachineRejected {
        status: 401,
        code: Some(-29003),
    })
    .to_string();
    assert!(
        message.contains("HTTP 401")
            && message.contains("-29003")
            && message.contains("non è iniziato")
    );
    let mut urls = Dictionary::new();
    assert!(apple_endpoint(&urls, "url").is_err());
    for bad in [
        "https://apple.com.example.org",
        "http://gsa.apple.com",
        "https://gsa.apple.com@other.example",
        "https://example.org",
    ] {
        urls.insert("url".into(), bad.into());
        assert!(apple_endpoint(&urls, "url").is_err());
    }
    urls.insert("url".into(), "https://gsa.apple.com/grandslam/".into());
    assert!(apple_endpoint(&urls, "url").is_ok());
    let fields = HashMap::from(client_metadata());
    assert_eq!(fields["X-Mme-Client-Info"], ANDROID_CLIENT_INFO);
    let request = provisioning_headers("device", "user", DEFAULT_SERIAL).unwrap();
    assert_eq!(request["X-Mme-Client-Info"], fields["X-Mme-Client-Info"]);
    assert_eq!(request["X-Apple-I-SRL-NO"], "C02000000000");
    assert_eq!(request["X-Apple-Client-App-Name"], "Setup");
    assert_eq!(request["Content-Type"], "application/x-www-form-urlencoded");
    assert!(chrono::DateTime::parse_from_rfc3339(&fields["X-Apple-I-Client-Time"]).is_ok());
    assert_eq!(fields["X-Apple-I-TimeZone"], "UTC");
    assert_eq!(fields["X-Apple-Locale"], "en_US");
}

fn provisioning_headers(device: &str, user: &str, serial: &str) -> Result<HeaderMap, ADIError> {
    let mut headers = HeaderMap::new();
    headers.insert(
        "Content-Type",
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    headers.insert("X-Apple-Client-App-Name", HeaderValue::from_static("Setup"));
    headers.insert("X-Apple-I-SRL-NO", HeaderValue::from_str(serial)?);

    headers.insert("X-Mme-Device-Id", HeaderValue::from_str(device)?);
    headers.insert("X-Apple-I-MD-LU", HeaderValue::from_str(user)?);
    for (key, value) in client_metadata() {
        headers.insert(key, HeaderValue::from_str(&value)?);
    }
    Ok(headers)
}

impl dyn ADIProxy {
    fn make_http_client(&mut self, roots: &[&[u8]]) -> Result<Client, ADIError> {
        let headers = provisioning_headers(
            &self.get_device_identifier(),
            &self.get_local_user_uuid(),
            &self.get_serial_number(),
        )?;
        let mut builder = ClientBuilder::new();
        for der in roots {
            builder = builder.add_root_certificate(reqwest::Certificate::from_der(der)?);
        }
        let http_client = builder
            .redirect(reqwest::redirect::Policy::none())
            .http1_title_case_headers()
            .connect_timeout(std::time::Duration::from_secs(12))
            .timeout(std::time::Duration::from_secs(45))
            .user_agent(AKD_USER_AGENT)
            .default_headers(headers)
            .build()?;

        Ok(http_client)
    }

    #[cfg_attr(not(feature = "async"), remove_async_await::remove_async_await)]
    async fn provision_device(&mut self, roots: &[&[u8]]) -> Result<(), ADIError> {
        let client = self.make_http_client(roots)?;

        let url_bag_res = client
            .get("https://gsa.apple.com/grandslam/GsService2/lookup")
            .send()
            .await?
            .error_for_status()?
            .plist()
            .await?;

        let urls = url_bag_res
            .get("urls")
            .and_then(Value::as_dictionary)
            .ok_or(InvalidResponse)?;
        let start_provisioning_url = apple_endpoint(urls, "midStartProvisioning")?;
        let finish_provisioning_url = apple_endpoint(urls, "midFinishProvisioning")?;

        let mut body = plist::Dictionary::new();
        body.insert(
            "Header".to_string(),
            plist::Value::Dictionary(plist::Dictionary::new()),
        );
        body.insert(
            "Request".to_string(),
            plist::Value::Dictionary(plist::Dictionary::new()),
        );

        let mut sp_request = Vec::new();
        plist::Value::Dictionary(body).to_writer_xml(&mut sp_request)?;

        debug!("First provisioning request...");
        let response = client
            .post(start_provisioning_url)
            .body(sp_request)
            .send()
            .await?
            .error_for_status()?
            .plist()
            .await?;

        let response = response.get_response()?;

        let spim = response
            .get("spim")
            .and_then(Value::as_string)
            .ok_or(InvalidResponse)?
            .to_owned();

        let spim = base64_engine.decode(spim)?;
        let first_step = self.start_provisioning(DS_ID, spim.as_slice())?;

        let session = first_step.session;
        let result = finish_request(&client, finish_provisioning_url, first_step.cpim)
            .await
            .and_then(|(ptm, tk)| self.end_provisioning(session, &ptm, &tk));
        if let Err(error) = result {
            if self.destroy_provisioning_session(session).is_err() {
                log::warn!("Failed to release local Apple provisioning session");
            }
            return Err(error);
        }
        if !self.is_machine_provisioned(DS_ID) {
            return Err(InvalidResponse.into());
        }
        Ok(())
    }
}

#[cfg_attr(not(feature = "async"), remove_async_await::remove_async_await)]
async fn finish_request(
    client: &Client,
    finish_provisioning_url: reqwest::Url,
    cpim: Vec<u8>,
) -> Result<(Vec<u8>, Vec<u8>), ADIError> {
    let mut body = Dictionary::new();
    let mut request = Dictionary::new();
    request.insert("cpim".to_owned(), Value::String(base64_engine.encode(cpim)));
    body.insert("Header".to_owned(), Value::Dictionary(Dictionary::new()));
    body.insert("Request".to_owned(), Value::Dictionary(request));

    let mut fp_request = Vec::new();
    Value::Dictionary(body).to_writer_xml(&mut fp_request)?;

    debug!("Second provisioning request...");
    let response = client
        .post(finish_provisioning_url)
        .body(fp_request)
        .send()
        .await?;
    if !response.status().is_success() {
        let status = response.status().as_u16();
        let code = plist::from_bytes::<Dictionary>(&response.bytes().await?)
            .ok()
            .and_then(|d| {
                d.get("Response")?
                    .as_dictionary()?
                    .get("Status")?
                    .as_dictionary()?
                    .get("ec")?
                    .as_signed_integer()
            });
        return Err(ProvisioningError::MachineRejected { status, code }.into());
    }
    let response = response.plist().await?;
    let response = response.get_response()?;

    let ptm = base64_engine.decode(
        response
            .get("ptm")
            .and_then(Value::as_string)
            .ok_or(InvalidResponse)?,
    )?;
    let tk = base64_engine.decode(
        response
            .get("tk")
            .and_then(Value::as_string)
            .ok_or(InvalidResponse)?,
    )?;

    Ok((ptm, tk))
}

#[cfg(windows)]
fn load_identifier(dir: &std::path::Path) -> io::Result<Identifier> {
    if let Some(id) = crate::protected::load(dir, "identifier", |data| {
        data.try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Invalid Anisette identifier"))
    })? {
        return Ok(id);
    }
    let id: Identifier = rand::random();
    crate::protected::stage(dir, &id)?
        .persist_noclobber(dir.join("identifier.dpapi"))
        .map_err(|e| e.error)?;
    Ok(id)
}

#[cfg(not(windows))]
fn load_identifier(configuration_path: &std::path::Path) -> io::Result<Identifier> {
    let identifier_file_path = configuration_path.join("identifier");
    use std::os::unix::fs::OpenOptionsExt;
    match std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&identifier_file_path)
    {
        Ok(mut file) => {
            let id: Identifier = rand::random();
            file.write_all(&id)?;
            Ok(id)
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let mut file = std::fs::File::open(identifier_file_path)?;
            if file.metadata()?.len() != IDENTIFIER_LENGTH as u64 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Invalid Anisette identifier",
                ));
            }
            let mut id = [0; IDENTIFIER_LENGTH];
            file.read_exact(&mut id)?;
            Ok(id)
        }
        Err(e) => Err(e),
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn offline_state_local_identifier() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let file = dir.join("identifier");
    let id = load_identifier(dir).unwrap();
    assert_eq!(load_identifier(dir).unwrap(), id);
    assert_eq!(file.metadata().unwrap().permissions().mode() & 0o077, 0);
    std::fs::write(&file, [1; 17]).unwrap();
    assert!(load_identifier(dir).is_err());
    assert_eq!(std::fs::read(file).unwrap(), [1; 17]);
}

#[cfg(all(test, windows))]
#[test]
fn offline_state_local_identifier() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let legacy = dir.join("identifier");
    let encrypted = dir.join("identifier.dpapi");
    std::fs::write(&legacy, [7; 16]).unwrap();
    assert_eq!(load_identifier(dir).unwrap(), [7; 16]);
    assert!(!legacy.exists());
    assert_ne!(std::fs::read(&encrypted).unwrap(), [7; 16]);
    assert_eq!(load_identifier(dir).unwrap(), [7; 16]);
    let config = crate::AnisetteConfiguration::default().set_configuration_path(dir.to_owned());
    let current = config.provisioning_path();
    assert_eq!(config.default_serial(), "C02000000000");
    assert_eq!(current, dir.join("adi-v2"));
    std::fs::create_dir(&current).unwrap();
    let id = load_identifier(&current).unwrap();
    assert_ne!(id, [7; 16]);
    assert_eq!(load_identifier(&config.provisioning_path()).unwrap(), id);
    let previous = config.with_serial_provisioning(false);
    assert_eq!(previous.default_serial(), "0");
    assert_eq!(
        load_identifier(&previous.provisioning_path()).unwrap(),
        [7; 16]
    );
    std::fs::write(&encrypted, b"broken").unwrap();
    assert!(load_identifier(dir).is_err());
    let fresh = tempfile::tempdir().unwrap();
    assert_eq!(
        load_identifier(fresh.path()).unwrap(),
        load_identifier(fresh.path()).unwrap()
    );
}

pub struct ADIProxyAnisetteProvider<ProxyType: ADIProxy + 'static> {
    adi_proxy: ProxyType,
    pub(crate) provisioning_roots: &'static [&'static [u8]],
}

impl<ProxyType: ADIProxy + 'static> ADIProxyAnisetteProvider<ProxyType> {
    /// If you use this method, you are expected to set the identifier yourself.
    pub fn without_identifier(
        adi_proxy: ProxyType,
    ) -> Result<ADIProxyAnisetteProvider<ProxyType>, ADIError> {
        Ok(ADIProxyAnisetteProvider {
            adi_proxy,
            provisioning_roots: &[],
        })
    }

    pub fn new(
        mut adi_proxy: ProxyType,
        configuration_path: PathBuf,
    ) -> Result<ADIProxyAnisetteProvider<ProxyType>, ADIError> {
        let identifier = load_identifier(&configuration_path)?;

        let mut local_user_uuid_hasher = Sha256::new();
        local_user_uuid_hasher.update(identifier);

        adi_proxy.set_device_identifier(
            uuid::Uuid::from_bytes(identifier)
                .to_string()
                .to_uppercase(),
        )?; // UUID, uppercase
        adi_proxy
            .set_local_user_uuid(hex::encode(local_user_uuid_hasher.finalize()).to_uppercase()); // 64 uppercase character hex

        Ok(ADIProxyAnisetteProvider {
            adi_proxy,
            provisioning_roots: &[],
        })
    }

    pub fn adi_proxy(&mut self) -> &mut ProxyType {
        &mut self.adi_proxy
    }
}

#[cfg_attr(feature = "async", async_trait::async_trait)]
impl<ProxyType: ADIProxy + 'static> AnisetteHeadersProvider
    for ADIProxyAnisetteProvider<ProxyType>
{
    #[cfg_attr(not(feature = "async"), remove_async_await::remove_async_await)]
    async fn get_anisette_headers(
        &mut self,
        skip_provisioning: bool,
    ) -> Result<HashMap<String, String>, AnisetteError> {
        let adi_proxy = &mut self.adi_proxy as &mut dyn ADIProxy;

        if !adi_proxy.is_machine_provisioned(DS_ID) && !skip_provisioning {
            adi_proxy.provision_device(self.provisioning_roots).await?;
        }

        let machine_data = adi_proxy.request_otp(DS_ID)?;
        if machine_data.mid.is_empty() || machine_data.otp.is_empty() {
            return Err(AnisetteError::AnisetteNotProvisioned);
        }

        let mut headers = HashMap::new();
        headers.extend(client_metadata().map(|(key, value)| (key.to_string(), value)));
        headers.insert(
            "X-Apple-I-MD".to_string(),
            base64_engine.encode(machine_data.otp),
        );
        headers.insert(
            "X-Apple-I-MD-M".to_string(),
            base64_engine.encode(machine_data.mid),
        );
        headers.insert("X-Apple-I-MD-RINFO".to_string(), "17106176".to_string());
        headers.insert(
            "X-Apple-I-MD-LU".to_string(),
            adi_proxy.get_local_user_uuid(),
        );
        headers.insert(
            "X-Apple-I-SRL-NO".to_string(),
            adi_proxy.get_serial_number(),
        );
        headers.insert(
            "X-Mme-Device-Id".to_string(),
            adi_proxy.get_device_identifier(),
        );

        Ok(headers)
    }
}
