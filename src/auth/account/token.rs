use aes::cipher::consts::U16;
use aes_gcm::AesGcm;
use aes_gcm::aes::Aes256;
use aes_gcm::{AeadInOut, Nonce};
use hmac::digest::KeyInit;
use hmac::{Hmac, Mac};

use crate::SigningError as Error;
use sha2::Sha256;

use crate::auth::account::check_error;
use crate::auth::anisette_data::AnisetteData;
use crate::auth::{Account, AppToken, AuthTokenRequest, AuthTokenRequestBody, RequestHeader};

#[cfg(test)]
fn token_fields() -> plist::Dictionary {
    let mut fields = plist::Dictionary::new();
    fields.insert("adsid".into(), "test-id".into());
    fields.insert("GsIdmsToken".into(), "example".into());
    fields.insert("sk".into(), plist::Value::Data(vec![0; 32]));
    fields.insert("c".into(), plist::Value::Data(vec![1]));
    fields
}

#[cfg(test)]
#[tokio::test]
async fn developer_token_uses_the_request_client_without_changing_provider_state() {
    use crate::auth::{GSA_ENDPOINT, LoginState, XCODE_AUTH};
    use omnisette::adi_proxy::{AKD_USER_AGENT, ANDROID_CLIENT_INFO, LOOKUP_CLIENT_INFO};

    let local = super::local_test_data();
    let remote = super::remote_test_data();
    let mac = "<MacTest,1> <Mac OS X;27.0;TestBuild> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
    for (provider, app, info, agent) in [
        (
            local.clone(),
            XCODE_AUTH,
            LOOKUP_CLIENT_INFO,
            AKD_USER_AGENT,
        ),
        (local, "other.test", ANDROID_CLIENT_INFO, AKD_USER_AGENT),
        (remote, XCODE_AUTH, mac, "Provider/1"),
    ] {
        let original = provider.base_headers.clone();
        let mut account = Account::new_with_anisette(provider).unwrap();
        account.install_session(&LoginState::LoggedIn, token_fields());
        let (packet, data, _) = account.token_request(app).await.unwrap();
        let request = super::gsa_xml_request(account.client.post(GSA_ENDPOINT), &data, &packet)
            .unwrap()
            .build()
            .unwrap();
        let xml = request.body().unwrap().as_bytes().unwrap();
        let plist: plist::Dictionary = plist::from_bytes(xml).unwrap();
        let body = plist["Request"].as_dictionary().unwrap();
        assert_eq!(body["o"].as_string(), Some("apptokens"));
        assert_eq!(body["app"].as_array().unwrap()[0].as_string(), Some(app));
        let cpd = body["cpd"].as_dictionary().unwrap();
        assert_eq!(cpd["capp"].as_string(), Some("XApp Signer"));
        assert_eq!(request.headers()["X-Apple-Client-App-Name"], "XApp Signer");
        for (name, value) in [
            ("X-Mme-Client-Info", info),
            ("User-Agent", agent),
            ("X-Mme-Device-Id", "test-device"),
            ("X-Apple-I-MD", "test-otp"),
            ("X-Apple-I-MD-M", "test-mid"),
            ("X-Apple-I-SRL-NO", original["X-Apple-I-SRL-NO"].as_str()),
        ] {
            assert_eq!(request.headers()[name], value);
            assert_eq!(cpd[name].as_string(), Some(value));
        }
        assert_eq!(account.anisette.lock().await.base_headers, original);
    }
}

#[cfg(test)]
#[tokio::test]
async fn incomplete_session_stops_before_requesting_a_developer_token() {
    let mut account = Account::new_with_anisette(super::local_test_data()).unwrap();
    assert_eq!(account.get_name(), (String::new(), String::new()));
    let mut fields = token_fields();
    fields.insert("fn".into(), "Test".into());
    for (field, invalid) in [
        ("adsid", " ".into()),
        ("GsIdmsToken", false.into()),
        ("sk", plist::Value::Data(vec![0; 31])),
        ("c", plist::Value::Data(vec![])),
    ] {
        let mut partial = fields.clone();
        partial.insert(field.into(), invalid);
        account.install_session(&crate::auth::LoginState::LoggedIn, partial);
        assert_eq!(account.get_name().0, "Test");
        assert!(matches!(
            account.get_app_token("com.apple.gs.xcode.auth").await,
            Err(Error::IncompleteAppleSession)
        ));
        assert!(account.endpoints.get().is_none());
    }
}

impl Account {
    pub(crate) fn session_field(&self, name: &'static str) -> Result<&str, Error> {
        self.spd
            .as_ref()
            .and_then(|d| d.get(name))
            .and_then(plist::Value::as_string)
            .filter(|s| !s.trim().is_empty())
            .ok_or(Error::IncompleteAppleSession)
    }

    async fn token_request(
        &self,
        app_name: &str,
    ) -> Result<(AuthTokenRequest, AnisetteData, &[u8]), Error> {
        if !self.session_confirmed {
            return Err(Error::IncompleteAppleSession);
        }
        let dsid = self.session_field("adsid")?;
        let auth_token = self.session_field("GsIdmsToken")?;
        let data = |key: &str| {
            self.spd
                .as_ref()
                .and_then(|d| d.get(key))
                .and_then(plist::Value::as_data)
                .filter(|bytes| !bytes.is_empty())
                .ok_or(Error::IncompleteAppleSession)
        };
        let sk = data("sk")?;
        if sk.len() != 32 {
            return Err(Error::IncompleteAppleSession);
        }
        let c = data("c")?;

        let valid_anisette = self.get_anisette().await?.for_app_token(app_name);

        let checksum = Self::create_checksum(sk, dsid, app_name);

        let header = RequestHeader {
            version: "1.0.1".to_string(),
        };
        let body = AuthTokenRequestBody {
            cpd: valid_anisette.to_plist(true, true, false),
            app: vec![app_name.to_string()],
            c: plist::Value::Data(c.to_vec()),
            operation: "apptokens".to_owned(),
            t: auth_token.to_string(),
            u: dsid.to_string(),
            checksum: plist::Value::Data(checksum),
        };

        let packet = AuthTokenRequest {
            header,
            request: body,
        };
        Ok((packet, valid_anisette, sk))
    }

    pub async fn get_app_token(&self, app_name: &str) -> Result<AppToken, Error> {
        let (packet, valid_anisette, sk) = self.token_request(app_name).await?;
        let res = self
            .post_gsa(
                crate::tr!("la richiesta del token di sviluppo"),
                &valid_anisette,
                &packet,
            )
            .await?;
        check_error(&res).map_err(|e| {
            super::auth_stage_error(e, crate::tr!("Richiesta del token di sviluppo"))
        })?;

        let encrypted_token = res
            .get("et")
            .ok_or(Error::Parse)?
            .as_data()
            .ok_or(Error::Parse)?;

        if encrypted_token.len() < 3 + 16 + 16 {
            return Err(Error::Parse);
        }
        let header = &encrypted_token[0..3];
        if header != b"XYZ" {
            return Err(Error::AuthSrpWithMessage(
                0,
                crate::tr!("Encrypted token is in an unknown format.").to_string(),
            ));
        }
        let iv = &encrypted_token[3..19];
        let ciphertext_and_tag = &encrypted_token[19..];

        let key = aes_gcm::Key::<AesGcm<Aes256, U16>>::try_from(sk)?;
        let cipher = AesGcm::<Aes256, U16>::new(&key);
        let nonce = Nonce::<U16>::try_from(iv)?;

        let mut buf = ciphertext_and_tag.to_vec();

        cipher.decrypt_in_place(&nonce, header, &mut buf)?;

        let decrypted_token: plist::Dictionary =
            plist::from_bytes(&buf).map_err(|_| Error::Parse)?;

        let t_val = decrypted_token.get("t").ok_or(Error::Parse)?;
        let app_tokens = t_val.as_dictionary().ok_or(Error::Parse)?;
        let app_token_dict = app_tokens.get(app_name).ok_or(Error::Parse)?;
        let app_token = app_token_dict.as_dictionary().ok_or(Error::Parse)?;
        let token = app_token
            .get("token")
            .and_then(|v| v.as_string())
            .filter(|s| !s.trim().is_empty())
            .ok_or(Error::IncompleteAppleSession)?;

        Ok(AppToken {
            app_tokens: app_tokens.clone(),
            auth_token: token.to_string(),
            app: app_name.to_string(),
        })
    }

    fn create_checksum(session_key: &[u8], dsid: &str, app_name: &str) -> Vec<u8> {
        Hmac::<Sha256>::new_from_slice(session_key)
            .unwrap()
            .chain_update("apptokens".as_bytes())
            .chain_update(dsid.as_bytes())
            .chain_update(app_name.as_bytes())
            .finalize()
            .into_bytes()
            .to_vec()
    }
}
