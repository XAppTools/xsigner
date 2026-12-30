use omnisette::AnisetteConfiguration;
use reqwest::{
    Client, Response,
    header::{HeaderMap, HeaderValue},
};
use serde::Deserialize;
use std::sync::Arc;
use tokio::sync::{Mutex, OnceCell};

use plist::{Dictionary, Value};
use uuid::Uuid;

use crate::SigningError as Error;

use crate::auth::anisette_data::AnisetteData;
use crate::auth::{Account, XCODE_AUTH};
use crate::developer::qh::{
    QHResponseMeta,
    teams::{LIST_TEAMS, Team},
};
use crate::developer::v1::V1ErrorResponse;

pub struct DeveloperSession {
    anisette: Arc<Mutex<AnisetteData>>,
    signing_teams: OnceCell<Vec<Team>>,
    client: Client,
    adsid: String,          // from grandslam's SPD "adsid"
    xcode_gs_token: String, // requested from spd initially // com.apple.gs.xcode.auth
}

impl DeveloperSession {
    pub async fn using_account(account: Account) -> Result<Self, Error> {
        let adsid = account.session_field("adsid")?;
        let xcode_gs_token = account.get_app_token(XCODE_AUTH).await?.auth_token;

        Ok(DeveloperSession {
            adsid: adsid.into(),
            signing_teams: OnceCell::new(),
            anisette: account.anisette,
            client: account.client,
            xcode_gs_token,
        })
    }

    pub async fn new(
        adsid: String,
        xcode_gs_token: String,
        config: AnisetteConfiguration,
    ) -> Result<Self, Error> {
        let anisette = AnisetteData::new(config).await?;
        Self::new_with_anisette(adsid, xcode_gs_token, Arc::new(Mutex::new(anisette))).await
    }

    pub async fn new_with_anisette(
        adsid: String,
        xcode_gs_token: String,
        anisette: Arc<Mutex<AnisetteData>>,
    ) -> Result<Self, Error> {
        let client = crate::auth::auth_client()?;

        let s = Self {
            anisette,
            signing_teams: OnceCell::new(),
            client,
            adsid,
            xcode_gs_token,
        };

        // Verify the restored session before using it for signing.
        s.signing_teams().await?;

        Ok(s)
    }

    /// Reuse the list verified on restore for the team prompt in this signing operation.
    pub async fn signing_teams(&self) -> Result<&[Team], Error> {
        let teams = self
            .signing_teams
            .get_or_try_init(|| async { Ok::<_, Error>(self.qh_list_teams().await?.teams) })
            .await?;
        if teams.is_empty() || teams.iter().any(|team| team.team_id.trim().is_empty()) {
            return Err(Error::NoDeveloperTeam);
        }
        Ok(teams)
    }

    pub fn adsid(&self) -> &String {
        &self.adsid
    }

    pub fn xcode_gs_token(&self) -> &String {
        &self.xcode_gs_token
    }
}

impl DeveloperSession {
    pub async fn qh_send_request(
        &self,
        url: &str,
        body: Option<Dictionary>,
    ) -> Result<Dictionary, Error> {
        let mut headers = self.headers().await?;
        headers.insert("Content-Type", HeaderValue::from_static("text/x-xml-plist"));
        headers.insert("Accept", HeaderValue::from_static("text/x-xml-plist"));

        let mut body = body.unwrap_or_default();
        body.insert(
            "requestId".into(),
            Value::String(Uuid::new_v4().to_string().to_uppercase()),
        );

        let request_builder = self.client.post(url).headers(headers);

        let mut buffer = Vec::new();
        plist::to_writer_xml(&mut buffer, &body)?;

        let request = request_builder.body(buffer);
        // This is the only Developer route included in the login diagnostic.
        let response = if url == crate::developer_endpoint!(LIST_TEAMS) {
            crate::auth::transport::send(crate::tr!("Team Apple Developer"), request).await?
        } else {
            request.send().await?
        };
        developer_response(url, response, decode_qh).await
    }

    pub async fn v1_send_request(
        &self,
        url: &str,
        body: serde_json::Value,
        request_type: RequestType,
    ) -> Result<serde_json::Value, Error> {
        let mut headers = self.headers().await?;
        headers.insert(
            "Content-Type",
            HeaderValue::from_static("application/vnd.api+json"),
        );
        headers.insert(
            "Accept",
            HeaderValue::from_static("application/json, text/plain, */*"),
        );
        headers.insert(
            "X-Requested-With",
            HeaderValue::from_static("XMLHttpRequest"),
        );
        if request_type == RequestType::Get {
            headers.insert("X-HTTP-Method-Override", HeaderValue::from_static("GET"));
        }

        let request = match request_type {
            RequestType::Get => self.client.post(url),
            RequestType::Patch => self.client.patch(url),
        };
        let response = request.headers(headers).json(&body).send().await?;
        developer_response(url, response, decode_v1).await
    }

    async fn headers(&self) -> Result<HeaderMap, Error> {
        let identity = |value: &str| {
            if value.trim().is_empty() {
                return Err(Error::IncompleteAppleSession);
            }
            let mut field =
                HeaderValue::from_str(value).map_err(|_| Error::IncompleteAppleSession)?;
            field.set_sensitive(true);
            Ok(field)
        };
        let adsid = identity(&self.adsid)?;
        let token = identity(&self.xcode_gs_token)?;
        let mut headers = crate::auth::account::anisette_headers(&self.get_anisette().await?)?;
        headers.insert("Accept-Language", HeaderValue::from_static("en-us"));
        headers
            .entry("User-Agent")
            .or_insert(HeaderValue::from_static("Xcode"));
        headers.insert("X-Apple-I-Identity-Id", adsid);
        headers.insert("X-Apple-GS-Token", token);
        Ok(headers)
    }

    pub async fn get_anisette(&self) -> Result<AnisetteData, Error> {
        let mut locked = self.anisette.lock().await;
        if locked.needs_refresh() {
            *locked = locked.refresh().await?;
        }
        Ok(locked.clone())
    }
}

fn decode_qh(url: &str, body: &[u8]) -> Result<Dictionary, Error> {
    let response = Value::Dictionary(plist::from_bytes(body)?);
    let meta: QHResponseMeta = plist::from_value(&response)?;
    if meta.result_code.as_signed().ok_or(Error::Parse)? != 0 {
        return Err(meta.to_error(url.to_owned()));
    }
    response.into_dictionary().ok_or(Error::Parse)
}

fn decode_v1(url: &str, body: &[u8]) -> Result<serde_json::Value, Error> {
    let response = serde_json::from_slice(body)?;
    if let Ok(errors) = V1ErrorResponse::deserialize(&response)
        && let Some(error) = errors.errors.first()
    {
        return Err(error.to_error(url.to_owned()));
    }
    Ok(response)
}

async fn developer_response<T>(
    url: &str,
    mut response: Response,
    decode: fn(&str, &[u8]) -> Result<T, Error>,
) -> Result<T, Error> {
    let status = response.status();
    if status.is_success() {
        return decode(url, &response.bytes().await?);
    }

    // Read only a bounded error envelope. Non-API responses must keep the HTTP status.
    let status = status.as_u16();
    let http_error = || developer_failure(url, status, None);
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| http_error())? {
        if body.len() + chunk.len() > 65536 {
            return Err(http_error());
        }
        body.extend_from_slice(&chunk);
    }
    Err(developer_failure(url, status, decode(url, &body).err()))
}

fn developer_failure(url: &str, status: u16, api: Option<Error>) -> Error {
    match api {
        Some(Error::DeveloperApi {
            url,
            result_code,
            message,
            ..
        }) => Error::DeveloperApi {
            url,
            result_code,
            http_code: Some(status),
            message,
        },
        _ => Error::GeneralHttpError {
            url: url.to_owned(),
            status,
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestType {
    Get,
    Patch,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offline_session() -> DeveloperSession {
        DeveloperSession {
            client: crate::auth::auth_client().unwrap(),
            signing_teams: OnceCell::new(),
            adsid: "test-id".into(),
            xcode_gs_token: "test-token".into(),
            anisette: Arc::new(Mutex::new(crate::auth::account::local_test_data())),
        }
    }

    #[tokio::test]
    async fn signing_requires_a_team_and_reuses_the_verified_list() {
        let mut session = offline_session();
        session.signing_teams = Vec::new().into();
        assert!(matches!(
            session.signing_teams().await,
            Err(Error::NoDeveloperTeam)
        ));
        let team = |id: &str, free: bool, roles: Option<&[&str]>| {
            serde_json::from_value::<Team>(serde_json::json!({
                "status":"active","name":"Example","teamId":id,"type":"Individual",
                "memberships":[],"xcodeFreeOnly":free,
                "currentTeamMember":{"teamMemberId":"member","personId":1,"roles":roles,
                    "firstName":"","lastName":"","email":"test@example.invalid"}
            }))
            .unwrap()
        };
        session.signing_teams = vec![team(" ", true, None)].into();
        assert!(matches!(
            session.signing_teams().await,
            Err(Error::NoDeveloperTeam)
        ));
        session.signing_teams = vec![team("TEAM654321", true, None)].into();
        assert!(session.signing_teams().await.unwrap()[0].is_personal());
        let selected = crate::developer::teams(&session, |_| panic!("only one team"))
            .await
            .unwrap();
        assert_eq!(selected, "TEAM654321");
        session.signing_teams = vec![
            team("TEAM123456", false, None),
            team("TEAM654321", false, Some(&["XCODE_FREE_USER"])),
        ]
        .into();
        let selected = crate::developer::teams(&session, |choices| {
            assert_eq!(
                choices,
                [
                    "Example (TEAM123456)",
                    "Personal Team gratuito · Example (TEAM654321)"
                ]
            );
            Ok(1)
        })
        .await
        .unwrap();
        assert_eq!(selected, "TEAM654321");
    }

    #[tokio::test]
    async fn developer_headers_protect_session_and_provider_values() {
        let mut session = offline_session();
        let headers = session.headers().await.unwrap();
        for name in ["X-Apple-I-Identity-Id", "X-Apple-GS-Token", "X-Apple-I-MD"] {
            assert!(headers[name].is_sensitive());
        }
        assert_eq!(headers["User-Agent"], "Xcode");
        session
            .anisette
            .lock()
            .await
            .base_headers
            .insert("User-Agent".into(), "test-provider".into());
        assert_eq!(
            session.headers().await.unwrap()["User-Agent"],
            "test-provider"
        );
        session
            .anisette
            .lock()
            .await
            .base_headers
            .insert("X-Apple-I-MD".into(), "bad\r\nvalue".into());
        assert!(matches!(session.headers().await, Err(Error::Parse)));
        session.adsid.clear();
        assert!(matches!(
            session.headers().await,
            Err(Error::IncompleteAppleSession)
        ));
        session.adsid = "test-id".into();
        session.xcode_gs_token = "bad\r\ntoken".into();
        assert!(matches!(
            session.headers().await,
            Err(Error::IncompleteAppleSession)
        ));
    }

    #[test]
    fn developer_rejection_keeps_the_http_status_for_both_protocols() {
        let url = crate::developer_endpoint!(LIST_TEAMS);
        for (status, body) in [
            (302, b"<html>private</html>".as_slice()),
            (401, b""),
            (403, br#"{"data":"private"}"#),
            (503, b"private"),
        ] {
            for result in [decode_qh(&url, body).err(), decode_v1(&url, body).err()] {
                let error = developer_failure(&url, status, result);
                assert!(
                    matches!(error, Error::GeneralHttpError {status: code, ..} if code == status)
                );
                assert!(!error.to_string().contains("private"));
            }
        }
    }

    #[test]
    fn developer_rejection_preserves_structured_apple_codes() {
        let url = crate::developer_endpoint!("/QH65B2/ios/submitDevelopmentCSR.action");
        let mut meta = Dictionary::new();
        for key in [
            "creationTimestamp",
            "userLocale",
            "protocolVersion",
            "responseId",
        ] {
            meta.insert(key.into(), "test".into());
        }
        meta.insert("resultCode".into(), 7460_i64.into());
        let mut body = Vec::new();
        plist::to_writer_xml(&mut body, &meta).unwrap();
        let qh = decode_qh(&url, &body).unwrap_err();
        assert!(matches!(
            qh,
            Error::DeveloperApi {
                result_code: 7460,
                ..
            }
        ));
        assert!(matches!(
            developer_failure(&url, 403, Some(qh)),
            Error::DeveloperApi {
                result_code: 7460,
                http_code: Some(403),
                ..
            }
        ));
        let json =
            br#"{"errors":[{"id":"test","code":"example","resultCode":123,"status":"400"}]}"#;
        assert!(matches!(
            developer_failure(&url, 400, decode_v1(&url, json).err()),
            Error::DeveloperApi {
                result_code: 123,
                http_code: Some(400),
                ..
            }
        ));
        assert!(decode_v1(&url, br#"{"data":[]}"#).is_ok());
    }
}
