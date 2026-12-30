// Implementing the SideStore Anisette v3 protocol

use std::{
    collections::HashMap,
    fs,
    io::Cursor,
    path::{Path, PathBuf},
};

use crate::adi_proxy::{DEFAULT_SERIAL, apple_endpoint, authkit_client_info};
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose;
use chrono::{DateTime, SubsecRound, Utc};
use futures_util::{SinkExt, stream::StreamExt};
use log::debug;
use plist::{Data, Dictionary};
use reqwest::{Client, ClientBuilder, RequestBuilder, header::HeaderValue};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use tokio_tungstenite::{
    connect_async_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};
use uuid::Uuid;

use crate::{AnisetteError, anisette_headers_provider::AnisetteHeadersProvider};

const RESPONSE_LIMIT: usize = 1024 * 1024;

fn plist_to_buf<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, plist::Error> {
    let mut buf: Vec<u8> = Vec::new();
    let writer = Cursor::new(&mut buf);
    plist::to_writer_xml(writer, &value)?;
    Ok(buf)
}

fn bin_serialize<S>(x: &[u8], s: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    s.serialize_bytes(x)
}

fn bin_serialize_opt<S>(x: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    x.clone().map(|i| Data::new(i)).serialize(s)
}

fn bin_deserialize_opt<'de, D>(d: D) -> Result<Option<Vec<u8>>, D::Error>
where
    D: Deserializer<'de>,
{
    let s: Option<Data> = Deserialize::deserialize(d)?;
    Ok(s.map(|i| i.into()))
}

fn bin_deserialize_16<'de, D>(d: D) -> Result<[u8; 16], D::Error>
where
    D: Deserializer<'de>,
{
    let s: Data = Deserialize::deserialize(d)?;
    let s: Vec<u8> = s.into();
    s.try_into()
        .map_err(|_| serde::de::Error::custom("Invalid Anisette identifier length"))
}

fn base64_encode(data: &[u8]) -> String {
    general_purpose::STANDARD.encode(data)
}

fn provisioning_field<'a>(dict: &'a Dictionary, key: &str) -> Result<&'a str, AnisetteError> {
    dict.get(key)
        .and_then(plist::Value::as_string)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            AnisetteError::InvalidArgument(format!("Missing Apple provisioning field {key}"))
        })
}
fn provisioning_response(data: &plist::Value) -> Result<&Dictionary, AnisetteError> {
    data.as_dictionary()
        .and_then(|d| d.get("Response"))
        .and_then(plist::Value::as_dictionary)
        .ok_or_else(|| AnisetteError::InvalidArgument("Apple provisioning response".into()))
}

#[derive(Deserialize)]
struct AnisetteClientInfo {
    client_info: String,
    user_agent: String,
}

fn valid_header(value: &str) -> bool {
    !value.trim().is_empty() && HeaderValue::from_str(value).is_ok()
}

impl AnisetteClientInfo {
    fn parse(body: &[u8]) -> Result<Self, AnisetteError> {
        let invalid = || AnisetteError::InvalidArgument("Invalid Anisette client info".into());
        let mut info: Self = serde_json::from_slice(body).map_err(|_| invalid())?;
        if !valid_header(&info.user_agent) || !valid_header(&info.client_info) {
            return Err(invalid());
        }
        info.client_info = authkit_client_info(&info.client_info).ok_or_else(invalid)?;
        {
            let system = info.client_info.split("> <").nth(1).ok_or_else(invalid)?;
            let mut fields = system.split(';');
            if fields.next() != Some("Mac OS X")
                || fields.next().is_none_or(|v| v.trim().is_empty())
                || fields.next().is_none_or(|v| v.trim().is_empty())
                || fields.next().is_some()
            {
                return Err(invalid());
            }
        }
        Ok(info)
    }
}

#[derive(Serialize, Deserialize)]
pub struct AnisetteState {
    #[serde(
        serialize_with = "bin_serialize",
        deserialize_with = "bin_deserialize_16"
    )]
    keychain_identifier: [u8; 16],
    #[serde(
        serialize_with = "bin_serialize_opt",
        deserialize_with = "bin_deserialize_opt"
    )]
    adi_pb: Option<Vec<u8>>,
}

impl Default for AnisetteState {
    fn default() -> Self {
        AnisetteState {
            keychain_identifier: rand::random::<[u8; 16]>(),
            adi_pb: None,
        }
    }
}

impl AnisetteState {
    fn load(dir: &Path) -> Result<Self, AnisetteError> {
        #[cfg(windows)]
        {
            let state = crate::protected::load(dir, "state.plist", |bytes| {
                plist::from_bytes(bytes).map_err(AnisetteError::from)
            })?;
            Ok(state.unwrap_or_default())
        }
        #[cfg(not(windows))]
        {
            let path = dir.join("state.plist");
            if path.try_exists()? {
                Ok(plist::from_file(path)?)
            } else {
                Ok(Self::new())
            }
        }
    }

    fn save(&self, dir: &Path) -> Result<(), AnisetteError> {
        #[cfg(windows)]
        crate::protected::stage(dir, &plist_to_buf(self)?)?
            .persist(dir.join("state.dpapi"))
            .map_err(|e| e.error)?;
        #[cfg(not(windows))]
        plist::to_file_xml(dir.join("state.plist"), self)?;
        Ok(())
    }

    pub fn new() -> AnisetteState {
        AnisetteState::default()
    }

    pub fn is_provisioned(&self) -> bool {
        self.adi_pb.as_ref().is_some_and(|data| !data.is_empty())
    }

    fn md_lu(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(&self.keychain_identifier);
        hasher.finalize().into()
    }

    fn device_id(&self) -> String {
        Uuid::from_bytes(self.keychain_identifier).to_string()
    }
}
pub struct AnisetteClient {
    client_info: AnisetteClientInfo,
    serial: String,
    url: String,
    provider_client: Client,
    provisioning_roots: &'static [&'static [u8]],
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct ProvisionBodyData {
    header: Dictionary,
    request: Dictionary,
}

#[derive(Debug)]
pub struct AnisetteData {
    machine_id: String,
    one_time_password: String,
    routing_info: String,
    device_description: String,
    user_agent: String,
    local_user_id: String,
    device_unique_identifier: String,
}

impl AnisetteData {
    pub fn get_headers(&self, serial: String) -> HashMap<String, String> {
        let dt: DateTime<Utc> = Utc::now().round_subsecs(0);

        HashMap::from_iter(
            [
                (
                    "X-Apple-I-Client-Time".to_string(),
                    dt.format("%+").to_string().replace("+00:00", "Z"),
                ),
                ("X-Apple-I-SRL-NO".to_string(), serial),
                ("X-Apple-I-TimeZone".to_string(), "UTC".to_string()),
                ("X-Apple-Locale".to_string(), "en_US".to_string()),
                ("User-Agent".to_string(), self.user_agent.clone()),
                ("X-Apple-I-MD-RINFO".to_string(), self.routing_info.clone()),
                ("X-Apple-I-MD-LU".to_string(), self.local_user_id.clone()),
                (
                    "X-Mme-Device-Id".to_string(),
                    self.device_unique_identifier.clone(),
                ),
                ("X-Apple-I-MD".to_string(), self.one_time_password.clone()),
                ("X-Apple-I-MD-M".to_string(), self.machine_id.clone()),
                (
                    "X-Mme-Client-Info".to_string(),
                    self.device_description.clone(),
                ),
            ]
            .into_iter(),
        )
    }
}

fn make_reqwest(roots: &[&[u8]]) -> Result<Client, AnisetteError> {
    let mut builder = ClientBuilder::new();
    for der in roots {
        builder = builder.add_root_certificate(reqwest::Certificate::from_der(der)?);
    }
    Ok(builder
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .http1_title_case_headers()
        .connect_timeout(std::time::Duration::from_secs(12))
        .timeout(std::time::Duration::from_secs(45))
        .build()?)
}

async fn request_body(request: RequestBuilder) -> Result<Vec<u8>, AnisetteError> {
    let mut response = request.send().await?.error_for_status()?;
    if !response.status().is_success() {
        return Err(AnisetteError::InvalidArgument(format!(
            "Unexpected Anisette response (HTTP {})",
            response.status().as_u16()
        )));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > RESPONSE_LIMIT {
            return Err(AnisetteError::InvalidArgument(
                "Anisette response too large".into(),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

impl AnisetteClient {
    pub async fn new(url: String) -> Result<AnisetteClient, AnisetteError> {
        let url = reqwest::Url::parse(&url)
            .ok()
            .filter(|u| {
                u.scheme() == "https"
                    && u.username().is_empty()
                    && u.password().is_none()
                    && u.query().is_none()
                    && u.fragment().is_none()
            })
            .ok_or_else(|| AnisetteError::InvalidArgument("Anisette HTTPS URL".into()))?;
        let url = url.as_str().trim_end_matches('/').to_owned();
        let provider_client = make_reqwest(&[])?;
        let body = request_body(provider_client.get(format!("{url}/v3/client_info"))).await?;
        let client_info = AnisetteClientInfo::parse(&body)?;
        Ok(AnisetteClient {
            client_info,
            serial: DEFAULT_SERIAL.to_owned(),
            url,
            provider_client,
            provisioning_roots: &[],
        })
    }

    fn build_apple_request(
        &self,
        state: &AnisetteState,
        builder: RequestBuilder,
    ) -> RequestBuilder {
        let dt: DateTime<Utc> = Utc::now().round_subsecs(0);

        builder
            .header("X-Mme-Client-Info", &self.client_info.client_info)
            .header("User-Agent", &self.client_info.user_agent)
            .header("Content-Type", "text/x-xml-plist")
            .header("X-Apple-I-SRL-NO", &self.serial)
            .header("X-Apple-I-MD-LU", hex::encode(state.md_lu()))
            .header("X-Mme-Device-Id", state.device_id())
            .header("X-Apple-I-Client-Time", dt.format("%+").to_string())
            .header("X-Apple-I-TimeZone", "UTC")
            .header("X-Apple-Locale", "en_US")
    }

    pub async fn get_headers(&self, state: &AnisetteState) -> Result<AnisetteData, AnisetteError> {
        let path = format!("{}/v3/get_headers", self.url);

        #[derive(Serialize)]
        struct GetHeadersBody {
            identifier: String,
            adi_pb: String,
        }
        let body = GetHeadersBody {
            identifier: base64_encode(&state.keychain_identifier),
            adi_pb: base64_encode(
                state
                    .adi_pb
                    .as_ref()
                    .filter(|data| !data.is_empty())
                    .ok_or(AnisetteError::AnisetteNotProvisioned)?,
            ),
        };

        let reply = request_body(self.provider_client.post(path).json(&body)).await?;
        self.parse_headers(state, &reply)
    }

    fn parse_headers(
        &self,
        state: &AnisetteState,
        body: &[u8],
    ) -> Result<AnisetteData, AnisetteError> {
        #[derive(Deserialize)]
        #[serde(tag = "result")]
        enum AnisetteHeaders {
            GetHeadersError {
                message: String,
            },
            Headers {
                #[serde(rename = "X-Apple-I-MD-M")]
                machine_id: String,
                #[serde(rename = "X-Apple-I-MD")]
                one_time_password: String,
                #[serde(rename = "X-Apple-I-MD-RINFO")]
                routing_info: String,
            },
        }

        let invalid = || AnisetteError::InvalidArgument("Invalid Anisette headers".into());
        let headers: AnisetteHeaders = serde_json::from_slice(body).map_err(|_| invalid())?;
        match headers {
            AnisetteHeaders::GetHeadersError { message } => {
                if message.contains("-45061") {
                    Err(AnisetteError::AnisetteNotProvisioned)
                } else {
                    Err(AnisetteError::InvalidArgument(
                        "Anisette provider rejected the request".into(),
                    ))
                }
            }
            AnisetteHeaders::Headers {
                machine_id,
                one_time_password,
                routing_info,
            } if valid_header(&machine_id)
                && valid_header(&one_time_password)
                && routing_info.parse::<u64>().is_ok() =>
            {
                Ok(AnisetteData {
                    machine_id,
                    one_time_password,
                    routing_info,
                    device_description: self.client_info.client_info.clone(),
                    user_agent: self.client_info.user_agent.clone(),
                    local_user_id: hex::encode(state.md_lu()),
                    device_unique_identifier: state.device_id(),
                })
            }
            _ => Err(invalid()),
        }
    }

    pub async fn provision(&self, state: &mut AnisetteState) -> Result<(), AnisetteError> {
        debug!("Provisioning Anisette");
        // The extra Apple CAs apply only to the fixed lookup and its validated Apple routes.
        let http_client = make_reqwest(self.provisioning_roots)?;
        let lookup = self.build_apple_request(
            state,
            http_client.get("https://gsa.apple.com/grandslam/GsService2/lookup"),
        );
        let protocol_val: plist::Value = plist::from_bytes(&request_body(lookup).await?)?;
        let urls = protocol_val
            .as_dictionary()
            .and_then(|d| d.get("urls"))
            .and_then(plist::Value::as_dictionary)
            .ok_or_else(|| AnisetteError::InvalidArgument("Apple provisioning lookup".into()))?;
        let start_provisioning_url = apple_endpoint(urls, "midStartProvisioning")?;
        let end_provisioning_url = apple_endpoint(urls, "midFinishProvisioning")?;

        let provision_ws_url =
            format!("{}/v3/provisioning_session", self.url).replacen("https://", "wss://", 1);
        let config = WebSocketConfig::default()
            .max_message_size(Some(RESPONSE_LIMIT))
            .max_frame_size(Some(RESPONSE_LIMIT));
        let (mut connection, _) =
            connect_async_with_config(&provision_ws_url, Some(config), false).await?;

        #[derive(Deserialize)]
        #[serde(tag = "result")]
        enum ProvisionInput {
            GiveIdentifier,
            GiveStartProvisioningData,
            GiveEndProvisioningData { cpim: String },
            ProvisioningSuccess { adi_pb: String },
        }

        let mut step = 0;
        let invalid =
            || AnisetteError::InvalidArgument("Invalid Anisette provisioning response".into());
        loop {
            let data = connection
                .next()
                .await
                .ok_or(AnisetteError::AnisetteNotProvisioned)??;
            if data.is_text() {
                let txt = data.to_text()?;
                let msg: ProvisionInput = serde_json::from_str(txt).map_err(|_| invalid())?;
                match (step, msg) {
                    (0, ProvisionInput::GiveIdentifier) => {
                        #[derive(Serialize)]
                        struct Identifier {
                            identifier: String, // base64
                        }
                        let identifier = Identifier {
                            identifier: base64_encode(&state.keychain_identifier),
                        };
                        connection
                            .send(Message::Text(serde_json::to_string(&identifier)?.into()))
                            .await?;
                    }
                    (1, ProvisionInput::GiveStartProvisioningData) => {
                        let body_data = ProvisionBodyData {
                            header: Dictionary::new(),
                            request: Dictionary::new(),
                        };
                        let start = self
                            .build_apple_request(
                                state,
                                http_client.post(start_provisioning_url.clone()),
                            )
                            .body(plist_to_buf(&body_data)?);
                        let protocol_val = plist::from_bytes(&request_body(start).await?)?;
                        let spim =
                            provisioning_field(provisioning_response(&protocol_val)?, "spim")?;
                        debug!("GiveStartProvisioningData");
                        #[derive(Serialize)]
                        struct Spim {
                            spim: String, // base64
                        }
                        let spim = Spim {
                            spim: spim.to_string(),
                        };
                        connection
                            .send(Message::Text(serde_json::to_string(&spim)?.into()))
                            .await?;
                    }
                    (2, ProvisionInput::GiveEndProvisioningData { cpim })
                        if !cpim.trim().is_empty() =>
                    {
                        let body_data = ProvisionBodyData {
                            header: Dictionary::new(),
                            request: Dictionary::from_iter([("cpim", cpim)].into_iter()),
                        };
                        let finish = self
                            .build_apple_request(
                                state,
                                http_client.post(end_provisioning_url.clone()),
                            )
                            .body(plist_to_buf(&body_data)?);
                        let protocol_val = plist::from_bytes(&request_body(finish).await?)?;
                        let response = provisioning_response(&protocol_val)?;
                        debug!("GiveEndProvisioningData");

                        #[derive(Serialize)]
                        struct EndProvisioning<'t> {
                            ptm: &'t str,
                            tk: &'t str,
                        }
                        let end_provisioning = EndProvisioning {
                            ptm: provisioning_field(response, "ptm")?,
                            tk: provisioning_field(response, "tk")?,
                        };
                        connection
                            .send(Message::Text(
                                serde_json::to_string(&end_provisioning)?.into(),
                            ))
                            .await?;
                    }
                    (3, ProvisionInput::ProvisioningSuccess { adi_pb })
                        if !adi_pb.trim().is_empty() =>
                    {
                        debug!("ProvisioningSuccess");
                        let data = general_purpose::STANDARD
                            .decode(adi_pb.trim())
                            .map_err(|_| invalid())?;
                        connection.close(None).await?;
                        state.adi_pb = Some(data);
                        return Ok(());
                    }
                    _ => return Err(invalid()),
                }
                step += 1;
            } else if data.is_close() {
                return Err(AnisetteError::AnisetteNotProvisioned);
            }
        }
    }
}

pub struct RemoteAnisetteProviderV3 {
    client_url: String,
    client: Option<AnisetteClient>,
    pub state: Option<AnisetteState>,
    configuration_path: PathBuf,
    serial: String,
    provisioning_roots: &'static [&'static [u8]],
}

impl RemoteAnisetteProviderV3 {
    pub fn new(
        url: String,
        configuration_path: PathBuf,
        serial: String,
    ) -> RemoteAnisetteProviderV3 {
        RemoteAnisetteProviderV3 {
            client_url: url,
            client: None,
            state: None,
            configuration_path,
            serial,
            provisioning_roots: &[],
        }
    }

    pub fn with_provisioning_roots(mut self, roots: &'static [&'static [u8]]) -> Self {
        self.provisioning_roots = roots;
        self
    }
}

#[async_trait]
impl AnisetteHeadersProvider for RemoteAnisetteProviderV3 {
    async fn get_anisette_headers(
        &mut self,
        _skip_provisioning: bool,
    ) -> Result<HashMap<String, String>, AnisetteError> {
        fs::create_dir_all(&self.configuration_path)?;

        if self.state.is_none() {
            self.state = Some(AnisetteState::load(&self.configuration_path)?);
        }

        if self.client.is_none() {
            let mut client = AnisetteClient::new(self.client_url.clone()).await?;
            client.serial.clone_from(&self.serial);
            client.provisioning_roots = self.provisioning_roots;
            self.client = Some(client);
        }
        let client = self.client.as_ref().unwrap();

        let state = self.state.as_mut().unwrap();
        if !state.is_provisioned() {
            client.provision(state).await?;
            if let Err(err) = state.save(&self.configuration_path) {
                self.state = None;
                return Err(err);
            }
        }
        let data = match client.get_headers(&state).await {
            Ok(data) => data,
            Err(err) => {
                if matches!(err, AnisetteError::AnisetteNotProvisioned) {
                    state.adi_pb = None;
                    client.provision(state).await?;
                    if let Err(err) = state.save(&self.configuration_path) {
                        self.state = None;
                        return Err(err);
                    }
                    client.get_headers(&state).await?
                } else {
                    return Err(err);
                }
            }
        };
        Ok(data.get_headers(client.serial.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn offline_state_serial_provisioning_keeps_saved_sessions_separate() {
        let dir = tempfile::tempdir().unwrap();
        let config = crate::AnisetteConfiguration::default()
            .with_remote_v3()
            .set_configuration_path(dir.path().to_owned());
        let mut saved = AnisetteState::new();
        saved.adi_pb = Some(vec![1]);
        saved.save(dir.path()).unwrap();

        let path = config.provisioning_path();
        fs::create_dir_all(&path).unwrap();
        let mut current = AnisetteState::load(&path).unwrap();
        assert!(!current.is_provisioned());
        current.adi_pb = Some(vec![2]);
        current.save(&path).unwrap();
        let loaded = AnisetteState::load(&config.provisioning_path()).unwrap();
        assert_eq!(loaded.adi_pb, current.adi_pb);
        assert_eq!(loaded.keychain_identifier, current.keychain_identifier);
        let previous = config.with_serial_provisioning(false);
        let restored = AnisetteState::load(&previous.provisioning_path()).unwrap();
        assert_eq!(restored.adi_pb, saved.adi_pb);
        assert_eq!(restored.keychain_identifier, saved.keychain_identifier);
    }

    #[test]
    fn offline_state_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let mut state = AnisetteState::load(dir).unwrap();
        state.adi_pb = Some(vec![1, 2, 3]);
        plist::to_file_xml(dir.join("state.plist"), &state).unwrap();
        let mut loaded = AnisetteState::load(dir).unwrap();
        assert_eq!(loaded.keychain_identifier, state.keychain_identifier);
        assert_eq!(loaded.adi_pb, state.adi_pb);
        loaded.adi_pb = Some(vec![4, 5]);
        loaded.save(dir).unwrap();
        assert_eq!(AnisetteState::load(dir).unwrap().adi_pb, loaded.adi_pb);
        #[cfg(windows)]
        {
            let file = dir.join("state.dpapi");
            assert!(!dir.join("state.plist").exists());
            assert!(plist::from_file::<_, AnisetteState>(&file).is_err());
            let mut blob = std::fs::read(&file).unwrap();
            blob.truncate(blob.len() / 2);
            std::fs::write(&file, &blob).unwrap();
            plist::to_file_xml(dir.join("state.plist"), &state).unwrap();
            assert!(AnisetteState::load(dir).is_err());
            assert_eq!(std::fs::read(file).unwrap(), blob);
        }
    }

    #[test]
    fn offline_state_invalid_legacy_is_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("state.plist");
        std::fs::write(&file, b"broken").unwrap();
        assert!(super::AnisetteState::load(dir.path()).is_err());
        assert_eq!(std::fs::read(file).unwrap(), b"broken");
        assert!(!dir.path().join("state.dpapi").exists());
    }

    fn client() -> AnisetteClient {
        let body = json!({
            "client_info": "<MacTest,1> <macOS;27.0;TestBuild> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
            "user_agent": "TestAgent/1"
        });
        AnisetteClient {
            client_info: AnisetteClientInfo::parse(body.to_string().as_bytes()).unwrap(),
            serial: "test-serial".into(),
            url: "https://example.invalid".into(),
            provider_client: make_reqwest(&[]).unwrap(),
            provisioning_roots: &[],
        }
    }

    #[test]
    fn offline_state_remote_identity_matches_provisioning() {
        let client = client();
        let state = AnisetteState::new();
        let result = client.parse_headers(
            &state,
            br#"{"result":"Headers","X-Apple-I-MD":"otp","X-Apple-I-MD-M":"mid","X-Apple-I-MD-RINFO":"17106176","other":"ignored"}"#,
        ).unwrap().get_headers(client.serial.clone());
        assert_eq!(result["X-Apple-I-SRL-NO"], "test-serial");
        assert_eq!(result["User-Agent"], "TestAgent/1");
        assert_eq!(
            result["X-Mme-Client-Info"],
            "<MacTest,1> <Mac OS X;27.0;TestBuild> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
        );
        assert!(!result.contains_key("other"));
        let apple = make_reqwest(&[]).unwrap();
        for request in [
            apple.get("https://example.invalid"),
            apple.post("https://example.invalid"),
        ] {
            let request = client.build_apple_request(&state, request).build().unwrap();
            for key in [
                "User-Agent",
                "X-Mme-Client-Info",
                "X-Mme-Device-Id",
                "X-Apple-I-MD-LU",
                "X-Apple-I-SRL-NO",
            ] {
                assert_eq!(request.headers()[key].to_str().unwrap(), result[key]);
            }
        }
    }

    #[test]
    fn offline_state_invalid_remote_metadata_and_header_replies() {
        let valid = "<Test> <Mac OS X;27.0;Test> <client>";
        for (description, agent) in [
            ("invalid", "test"),
            (valid, " "),
            (valid, "agent\r\nTest: value"),
            ("<Test> <iOS;27.0;Test> <client>", "test"),
            ("<Test> <macOS;27.0;> <client>", "test"),
        ] {
            let body = json!({"client_info": description, "user_agent": agent});
            assert!(AnisetteClientInfo::parse(body.to_string().as_bytes()).is_err());
        }
        let client = client();
        let state = AnisetteState::new();
        for reply in [
            json!({"result":"GetHeadersError","message":"private"}),
            json!({"result":"private"}),
            json!({"result":"Headers","X-Apple-I-MD":"","X-Apple-I-MD-M":"mid","X-Apple-I-MD-RINFO":"1"}),
            json!({"result":"Headers","X-Apple-I-MD":"otp","X-Apple-I-MD-M":"mid\n","X-Apple-I-MD-RINFO":"1"}),
            json!({"result":"Headers","X-Apple-I-MD":"otp","X-Apple-I-MD-M":"mid","X-Apple-I-MD-RINFO":"invalid"}),
        ] {
            let err = client
                .parse_headers(&state, reply.to_string().as_bytes())
                .unwrap_err();
            assert!(matches!(err, AnisetteError::InvalidArgument(_)));
            assert!(!err.to_string().contains("private"));
        }
        assert!(matches!(
            client.parse_headers(
                &state,
                br#"{"result":"GetHeadersError","message":"-45061"}"#
            ),
            Err(AnisetteError::AnisetteNotProvisioned)
        ));
    }
}
