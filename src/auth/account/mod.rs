mod login;
mod token;
mod two_factor_auth;

use aes::cipher::BlockModeDecrypt;
use cbc::cipher::{KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::Response;
use sha2::Sha256;
use srp::ClientVerifier;

use super::{Account, CLIENT_APP_NAME, GSA_ENDPOINT, anisette_data::AnisetteData};
use crate::SigningError as Error;
use reqwest::header::{HeaderMap, HeaderValue};

#[derive(Debug)]
pub(super) struct Endpoints {
    service: String,
    secondary: String,
    trusted: String,
    validate: String,
}

impl Endpoints {
    async fn lookup(client: &reqwest::Client, headers: HeaderMap) -> Result<Self, Error> {
        let url = format!("{GSA_ENDPOINT}/lookup");
        let mut reply = super::transport::send("lookup", client.get(&url).headers(headers)).await?;
        if !reply.status().is_success() {
            return Err(Error::GeneralHttpError {
                url,
                status: reply.status().as_u16(),
            });
        }
        let mut body = Vec::new();
        while let Some(chunk) = reply.chunk().await? {
            if body.len() + chunk.len() > 1024 * 1024 {
                return Err(Error::Parse);
            }
            body.extend_from_slice(&chunk);
        }
        Self::from_lookup(&body)
    }

    fn from_lookup(body: &[u8]) -> Result<Self, Error> {
        let plist: plist::Dictionary = plist::from_bytes(body)?;
        Self::parse(
            plist
                .get("urls")
                .and_then(plist::Value::as_dictionary)
                .ok_or(Error::Parse)?,
        )
    }

    fn parse(urls: &plist::Dictionary) -> Result<Self, Error> {
        let endpoint = |key: &str, path: &str| {
            let value = urls
                .get(key)
                .and_then(plist::Value::as_string)
                .ok_or(Error::Parse)?;
            for host in ["https://gsa.apple.com", "https://gsd.apple.com"] {
                if let Some(actual) = value.strip_prefix(host)
                    && (actual == path
                        || (key == "gsService" && actual.strip_suffix('/') == Some(path)))
                {
                    return Ok(value.to_owned());
                }
            }
            Err(Error::Provisioning(crate::tr!(
                "Indirizzo Apple non valido per {key}",
            )))
        };
        // GSA expects the path returned by lookup with the machine ID header.
        // Only GSD needs the legacy trailing slash.
        let mut service = endpoint("gsService", "/grandslam/GsService2")?;
        if service.starts_with("https://gsd.apple.com/") && !service.ends_with('/') {
            service.push('/');
        }
        Ok(Self {
            service,
            secondary: endpoint("secondaryAuth", "/auth")?,
            trusted: endpoint("trustedDeviceSecondaryAuth", "/auth/verify/trusteddevice")?,
            validate: endpoint("validateCode", "/grandslam/GsService2/validate")?,
        })
    }
}

fn anonymous_lookup_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("Accept", HeaderValue::from_static("text/x-xml-plist"));
    headers.insert(
        "User-Agent",
        HeaderValue::from_static(concat!("XApp-Signer/", env!("CARGO_PKG_VERSION"))),
    );
    // The URL bag requires a client description even without a device identity.
    headers.insert(
        "X-Mme-Client-Info",
        HeaderValue::from_static(omnisette::adi_proxy::ANDROID_CLIENT_INFO),
    );
    headers
}

/// Anonymous discovery only. Never cache these routes for an account.
pub async fn apple_routing() -> Result<[(&'static str, String); 4], Error> {
    let routes = Endpoints::lookup(&super::auth_client()?, anonymous_lookup_headers()).await?;
    Ok([
        ("gsService", routes.service),
        ("secondaryAuth", routes.secondary),
        ("trustedDeviceSecondaryAuth", routes.trusted),
        ("validateCode", routes.validate),
    ])
}

#[test]
fn anonymous_lookup_uses_only_public_client_metadata() {
    let headers = anonymous_lookup_headers();
    assert_eq!(headers.len(), 3);
    assert_eq!(headers["Accept"], "text/x-xml-plist");
    assert_eq!(
        headers["X-Mme-Client-Info"],
        omnisette::adi_proxy::ANDROID_CLIENT_INFO
    );
    assert!(
        headers["User-Agent"]
            .to_str()
            .unwrap()
            .starts_with("XApp-Signer/")
    );
}

pub(crate) fn anisette_headers(data: &AnisetteData) -> Result<HeaderMap, Error> {
    let mut headers = HeaderMap::new();
    for (key, value) in data.generate_headers(false, true, true) {
        let name =
            reqwest::header::HeaderName::from_bytes(key.as_bytes()).map_err(|_| Error::Parse)?;
        let mut field = HeaderValue::from_str(&value).map_err(|_| Error::Parse)?;
        field.set_sensitive(true);
        headers.insert(name, field);
    }
    for key in [
        "X-Mme-Client-Info",
        "X-Mme-Device-Id",
        "X-Apple-I-SRL-NO",
        "X-Apple-I-MD",
        "X-Apple-I-MD-M",
        "X-Apple-I-MD-RINFO",
    ] {
        if headers.get(key).is_none_or(|v| v.is_empty()) {
            return Err(Error::Parse);
        }
    }
    headers["X-Apple-I-MD-RINFO"]
        .to_str()
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .ok_or(Error::Parse)?;
    Ok(headers)
}

fn gsa_headers(data: &AnisetteData) -> Result<HeaderMap, Error> {
    let mut headers = anisette_headers(data)?;
    let agent = data
        .local_user_agent()
        .unwrap_or("akd/1.0 CFNetwork/978.0.7 Darwin/18.7.0");
    headers
        .entry("User-Agent")
        .or_insert(HeaderValue::from_static(agent));
    headers.insert("Accept", HeaderValue::from_static("text/x-xml-plist"));
    Ok(headers)
}

const EMPTY_REPLY: &str = " (risposta vuota)";
const HTML_REPLY: &str = " (risposta HTML senza codice Apple)";

// Retry decisions use the original reply markers regardless of the interface language.
pub(crate) fn reply_detail(code: &str) -> &str {
    match code {
        EMPTY_REPLY => crate::tr!(" (risposta vuota)"),
        HTML_REPLY => crate::tr!(" (risposta HTML senza codice Apple)"),
        _ => code,
    }
}

fn auth_failure(stage: &'static str, status: u16, body: &[u8]) -> Error {
    let code = plist::from_bytes::<plist::Dictionary>(body)
        .ok()
        .and_then(|p| {
            let response = p
                .get("Response")
                .and_then(plist::Value::as_dictionary)
                .unwrap_or(&p);
            response
                .get("Status")?
                .as_dictionary()?
                .get("ec")?
                .as_signed_integer()
        })
        .inspect(|ec| super::transport::apple_status(*ec, None))
        .filter(|n| *n != 0)
        .map(|ec| crate::tr!(" (codice Apple {ec})",))
        .unwrap_or_else(|| {
            let trimmed = body.trim_ascii_start();
            if body.is_empty() {
                EMPTY_REPLY.into()
            } else if [b"<!doctype html".as_slice(), b"<html"].iter().any(|tag| {
                trimmed
                    .get(..tag.len())
                    .is_some_and(|s| s.eq_ignore_ascii_case(tag))
            }) {
                HTML_REPLY.into()
            } else {
                crate::tr!(" (senza codice Apple)").into()
            }
        });
    Error::AppleAuthHttp {
        stage,
        status,
        code,
    }
}

#[cfg(test)]
pub(crate) fn local_test_data() -> AnisetteData {
    AnisetteData {
        base_headers: [
            (
                "X-Mme-Client-Info",
                omnisette::adi_proxy::ANDROID_CLIENT_INFO,
            ),
            ("X-Mme-Device-Id", "test-device"),
            ("X-Apple-I-SRL-NO", omnisette::adi_proxy::DEFAULT_SERIAL),
            ("X-Apple-I-MD", "test-otp"),
            ("X-Apple-I-MD-M", "test-mid"),
            ("X-Apple-I-MD-RINFO", "17106176"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect(),
        generated_at: std::time::SystemTime::now(),
        config: Default::default(),
    }
}

#[cfg(test)]
fn remote_test_data() -> AnisetteData {
    let mut data = local_test_data();
    data.config = data.config.with_remote_v3();
    data.base_headers
        .insert("User-Agent".into(), "Provider/1".into());
    data.base_headers.insert(
        "X-Mme-Client-Info".into(),
        "<MacTest,1> <macOS;27.0;TestBuild> <provider/1>".into(),
    );
    data
}

#[test]
fn login_includes_local_anisette_and_rejects_invalid_routing() {
    let mut data = local_test_data();
    let client = crate::client().unwrap();
    let packet = super::InitRequest::new("test@example.invalid".into(), vec![1; 256], &data);
    let request = gsa_xml_request(client.post(format!("{GSA_ENDPOINT}/")), &data, &packet)
        .unwrap()
        .build()
        .unwrap();
    let headers = request.headers();
    assert_eq!(headers.get_all("Content-Type").iter().count(), 1);
    assert_eq!(headers["Content-Type"], "text/xml");
    assert_eq!(headers["Accept"], "text/x-xml-plist");
    let body = request.body().unwrap().as_bytes().unwrap();
    assert!(body.starts_with(b"<?xml"));
    let decoded: plist::Dictionary = plist::from_bytes(body).unwrap();
    let init = decoded["Request"].as_dictionary().unwrap();
    assert_eq!(init["o"].as_string(), Some("init"));
    assert_eq!(init["A2k"].as_data().unwrap().len(), 256);
    let cpd = init["cpd"].as_dictionary().unwrap();
    assert_eq!(cpd["capp"].as_string(), Some("XApp Signer"));
    assert_eq!(headers["X-Apple-Client-App-Name"], "XApp Signer");
    for key in [
        "X-Mme-Device-Id",
        "X-Mme-Client-Info",
        "X-Apple-I-SRL-NO",
        "X-Apple-I-MD",
        "X-Apple-I-MD-M",
        "User-Agent",
    ] {
        assert_eq!(
            cpd.get(key).and_then(plist::Value::as_string),
            headers[key].to_str().ok(),
            "{key}"
        );
    }
    assert!(!gsa_headers(&data).unwrap().contains_key("Content-Type"));
    assert_eq!(headers["X-Apple-I-MD"], "test-otp");
    assert!(headers["X-Apple-I-MD"].is_sensitive());
    assert_eq!(headers["X-Apple-I-MD-M"], "test-mid");
    assert_eq!(headers["X-Apple-I-SRL-NO"], "C02000000000");
    assert!(headers["X-Apple-I-SRL-NO"].is_sensitive());
    assert_eq!(headers["User-Agent"], omnisette::adi_proxy::AKD_USER_AGENT);
    data.base_headers
        .insert("X-Apple-I-MD-RINFO".into(), "bad".into());
    assert!(gsa_headers(&data).is_err());
    let mut missing_serial = local_test_data();
    missing_serial.base_headers.remove("X-Apple-I-SRL-NO");
    assert!(gsa_headers(&missing_serial).is_err());
}

#[test]
fn denial_is_not_a_2fa_prompt_or_service_outage() {
    let body=br#"<plist version="1.0"><dict><key>Response</key><dict><key>Status</key><dict><key>ec</key><integer>-123</integer><key>em</key><string>private</string></dict></dict></dict></plist>"#;
    let message = auth_failure("inizio", 403, body).to_string();
    assert!(message.contains("403") && message.contains("inizio") && message.contains("-123"));
    assert!(!message.contains("private") && !message.contains("503"));
    let html = auth_failure("inizio", 403, b"\n <!DOCTYPE HTML>private").to_string();
    assert!(html.contains("HTML") && !html.contains("private"));
    assert!(
        auth_failure("inizio", 403, b"")
            .to_string()
            .contains("vuota")
    );
    let unavailable =
        auth_failure("la conferma delle credenziali", 503, b"<html>private").to_string();
    for expected in ["503", "conferma delle credenziali", "HTML", "doctor"] {
        assert!(unavailable.contains(expected));
    }
    assert!(!unavailable.contains("private"));
}

fn gsa_xml_request(
    request: reqwest::RequestBuilder,
    data: &AnisetteData,
    packet: &impl serde::Serialize,
) -> Result<reqwest::RequestBuilder, Error> {
    let mut body = Vec::new();
    plist::to_writer_xml(&mut body, packet)?;
    let mut headers = gsa_headers(data)?;
    headers.insert(
        "X-Apple-Client-App-Name",
        HeaderValue::from_static(CLIENT_APP_NAME),
    );
    headers.insert(
        reqwest::header::CONTENT_TYPE,
        HeaderValue::from_static("text/xml"),
    );
    Ok(request.headers(headers).body(body))
}

impl Account {
    async fn post_gsa(
        &self,
        stage: &'static str,
        data: &AnisetteData,
        packet: &impl serde::Serialize,
    ) -> Result<plist::Dictionary, Error> {
        let request = self.client.post(&self.endpoints().await?.service);
        let mut reply =
            super::transport::send(stage, gsa_xml_request(request, data, packet)?).await?;
        if !reply.status().is_success() {
            let status = reply.status().as_u16();
            let mut payload = Vec::new();
            loop {
                let chunk = match reply.chunk().await {
                    Ok(Some(chunk)) => chunk,
                    Ok(None) => break,
                    Err(_) => {
                        return Err(Error::AppleAuthHttp {
                            stage,
                            status,
                            code: crate::tr!(" (risposta incompleta)").into(),
                        });
                    }
                };
                if payload.len() + chunk.len() > 65536 {
                    return Err(Error::AppleAuthHttp {
                        stage,
                        status,
                        code: crate::tr!(" (risposta incompleta)").into(),
                    });
                }
                payload.extend_from_slice(&chunk);
            }
            return Err(auth_failure(stage, status, &payload));
        }
        parse_response(Ok(reply)).await
    }

    async fn endpoints(&self) -> Result<&Endpoints, Error> {
        self.endpoints
            .get_or_try_init(|| async {
                let data = self.get_anisette().await?;
                Endpoints::lookup(&self.client, gsa_headers(&data)?).await
            })
            .await
    }
}

#[test]
fn service_and_verification_can_use_different_apple_hosts() {
    let mut urls = plist::Dictionary::new();
    for (name, url) in [
        ("gsService", "https://gsd.apple.com/grandslam/GsService2"),
        ("secondaryAuth", "https://gsd.apple.com/auth"),
        (
            "trustedDeviceSecondaryAuth",
            "https://gsd.apple.com/auth/verify/trusteddevice",
        ),
        (
            "validateCode",
            "https://gsa.apple.com/grandslam/GsService2/validate",
        ),
    ] {
        urls.insert(name.into(), url.into());
    }
    let endpoints = Endpoints::parse(&urls).unwrap();
    assert_eq!(
        endpoints.service,
        "https://gsd.apple.com/grandslam/GsService2/"
    );
    assert_eq!(
        endpoints.validate,
        "https://gsa.apple.com/grandslam/GsService2/validate"
    );
    let gsa_slash = format!("{GSA_ENDPOINT}/");
    let gsd = "https://gsd.apple.com/grandslam/GsService2";
    let gsd_slash = format!("{gsd}/");
    for (value, expected) in [
        (GSA_ENDPOINT, GSA_ENDPOINT),
        (gsa_slash.as_str(), gsa_slash.as_str()),
        (gsd, gsd_slash.as_str()),
        (gsd_slash.as_str(), gsd_slash.as_str()),
    ] {
        urls.insert("gsService".into(), value.into());
        let routes = Endpoints::parse(&urls).unwrap();
        assert_eq!(routes.service, expected);
        assert_eq!(routes.trusted, endpoints.trusted);
        assert_eq!(routes.validate, endpoints.validate);
    }
    urls.remove("gsService");
    assert!(Endpoints::parse(&urls).is_err());
    for bad in [
        "https://gsd.apple.com:444/grandslam/GsService2",
        "https://gsd.apple.com/grandslam/GsService2//",
        "https://gsa.apple.com/grandslam/GsService2//",
        "https://gsd.apple.com/grandslam/GsService2/#fragment",
        "https://gsa.apple.com/grandslam/GsService2/lookup",
        "https://gsd.apple.com/grandslam/GsService2?redirect=1",
    ] {
        urls.insert("gsService".into(), bad.into());
        assert!(Endpoints::parse(&urls).is_err());
    }
    urls.insert("gsService".into(), GSA_ENDPOINT.into());
    let mut lookup = plist::Dictionary::new();
    lookup.insert("urls".into(), urls.clone().into());
    let mut xml = Vec::new();
    plist::to_writer_xml(&mut xml, &lookup).unwrap();
    let routes = Endpoints::from_lookup(&xml).unwrap();
    assert_eq!(routes.service, GSA_ENDPOINT);
    assert_eq!(routes.secondary, "https://gsd.apple.com/auth");
    let remote = remote_test_data();
    let packet = super::ChallengeRequest {
        header: super::RequestHeader {
            version: "1.0.1".into(),
        },
        request: super::ChallengeRequestBody {
            m: plist::Value::Data(vec![1; 32]),
            c: "test-challenge".into(),
            cpd: remote.to_plist(true, true, false),
            operation: "complete".into(),
            username: "test@example.invalid".into(),
        },
    };
    let client = super::auth_client().unwrap();
    let request = gsa_xml_request(client.post(&routes.service), &remote, &packet)
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(request.url().as_str(), GSA_ENDPOINT);
    let xml = request.body().unwrap().as_bytes().unwrap();
    let decoded: plist::Dictionary = plist::from_bytes(xml).unwrap();
    let cpd = decoded["Request"].as_dictionary().unwrap()["cpd"]
        .as_dictionary()
        .unwrap();
    assert_eq!(cpd["capp"].as_string(), Some("XApp Signer"));
    assert_eq!(request.headers()["X-Apple-Client-App-Name"], "XApp Signer");
    let info = request.headers()["X-Mme-Client-Info"].to_str().unwrap();
    assert!(info.contains("<Mac OS X;27.0;TestBuild>"));
    assert_eq!(cpd["X-Mme-Client-Info"].as_string(), Some(info));
    assert_eq!(request.headers()["X-Apple-I-MD-M"], "test-mid");
    assert_eq!(request.headers()["User-Agent"], "Provider/1");
    assert!(!request.headers().contains_key("Connection"));
    assert!(Endpoints::from_lookup(b"<html>Forbidden</html>").is_err());
    for bad in [
        "https://gsd.apple.com.example.org/auth",
        "http://gsd.apple.com/auth",
        "https://gsd.apple.com/auth?redirect=1",
        "https://gsd.apple.com@other.example/auth",
    ] {
        urls.insert("secondaryAuth".into(), bad.into());
        assert!(Endpoints::parse(&urls).is_err());
    }
    urls.remove("secondaryAuth");
    assert!(Endpoints::parse(&urls).is_err());
}

pub async fn parse_response(
    res: Result<Response, reqwest::Error>,
) -> Result<plist::Dictionary, Error> {
    let res = res?;
    let status = res.status();

    if !status.is_success() {
        return Err(Error::GeneralHttpError {
            url: res.url().to_string(),
            status: status.as_u16(),
        });
    }

    let mut res: plist::Dictionary = plist::from_bytes(&res.bytes().await?)?;
    match res.remove("Response") {
        Some(plist::Value::Dictionary(dict)) => Ok(dict),
        _ => Err(crate::SigningError::Parse),
    }
}

fn auth_stage_error(error: Error, stage: &'static str) -> Error {
    match error {
        Error::AuthSrpWithMessage(-29004, _) => Error::AuthSrpWithMessage(
            -29004,
            crate::tr!(
                "{stage}. Apple segnala un possibile problema con l’ambiente di accesso. Verifica di usare la versione aggiornata di XAppStudio. Non cancellare i dati Anisette.",
            ),
        ),
        Error::AuthSrpWithMessage(-80046, _) => Error::AuthSrpWithMessage(
            -80046,
            crate::tr!("{stage}. Apple non ha completato la richiesta. Evita tentativi ripetuti.",),
        ),
        Error::AuthSrpWithMessage(code, message) => {
            Error::AuthSrpWithMessage(code, format!("{stage}. {message}"))
        }
        other => other,
    }
}

#[test]
fn apple_refusal_keeps_the_stage_and_does_not_trigger_a_code_retry() {
    let mut status = plist::Dictionary::new();
    status.insert("ec".into(), (-80046i64).into());
    status.insert("em".into(), "private".into());
    for stage in [
        "Verifica del codice",
        "Ripresa dell’accesso",
        "Token di sviluppo",
    ] {
        let error = auth_stage_error(check_error(&status).unwrap_err(), stage);
        assert!(matches!(error, Error::AuthSrpWithMessage(-80046, _)));
        assert!(error.to_string().contains(stage));
        assert!(!error.to_string().contains("private"));
    }
    status.insert("ec".into(), (-29004i64).into());
    let error = auth_stage_error(check_error(&status).unwrap_err(), "Accesso iniziale");
    assert!(matches!(error, Error::AuthSrpWithMessage(-29004, _)));
    let message = error.to_string();
    assert!(message.contains("Accesso iniziale") && message.contains("Anisette"));
    assert!(!message.contains("private"));
    status.insert("ec".into(), (-21669i64).into());
    assert!(matches!(
        auth_stage_error(check_error(&status).unwrap_err(), "Verifica del codice"),
        Error::AuthSrpWithMessage(-21669, _)
    ));
}

pub fn check_error(res: &plist::Dictionary) -> Result<(), Error> {
    let res = match res.get("Status") {
        Some(plist::Value::Dictionary(d)) => d,
        _ => res,
    };

    let code = res
        .get("ec")
        .and_then(plist::Value::as_signed_integer)
        .ok_or(Error::Parse)?;
    super::transport::apple_status(
        code,
        res.get("hsc").and_then(plist::Value::as_signed_integer),
    );
    if code != 0 {
        return Err(Error::AuthSrpWithMessage(
            code,
            res.get("em")
                .and_then(plist::Value::as_string)
                .ok_or(Error::Parse)?
                .to_owned(),
        ));
    }

    Ok(())
}

pub fn decrypt_cbc(usr: &ClientVerifier<Sha256>, data: &[u8]) -> Result<Vec<u8>, Error> {
    let extra_data_key = create_session_key(usr, "extra data key:");
    let extra_data_iv = create_session_key(usr, "extra data iv:");
    let extra_data_iv = &extra_data_iv[..16];

    cbc::Decryptor::<aes::Aes256>::new_from_slices(&extra_data_key, extra_data_iv)
        .map_err(|_| Error::Parse)?
        .decrypt_padded_vec::<Pkcs7>(data)
        .map_err(|_| Error::Parse)
}

pub fn create_session_key(usr: &ClientVerifier<Sha256>, name: &str) -> Vec<u8> {
    Hmac::<Sha256>::new_from_slice(usr.key())
        .unwrap()
        .chain_update(name.as_bytes())
        .finalize()
        .into_bytes()
        .to_vec()
}
