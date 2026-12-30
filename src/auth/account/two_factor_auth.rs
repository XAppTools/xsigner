use crate::SigningError as Error;
use base64::{Engine, engine::general_purpose};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

use crate::auth::{Account, AuthenticationExtras, LoginState, PhoneNumber, VerifyBody, VerifyCode};
use serde_json::Value;

fn paused(response: &Value) -> bool {
    [
        "securityCodeLocked",
        "securityCodeCooldown",
        "tooManyCodesValidated",
    ]
    .iter()
    .any(|key| response["securityCode"][key] == true || response[key] == true)
}

fn invalid_code(response: &Value) -> bool {
    !paused(response)
        && ["serviceErrors", "validationErrors"].iter().any(|key| {
            response[key].as_array().is_some_and(|errors| {
                errors.len() == 1 && (errors[0]["code"] == "-21669" || errors[0]["code"] == -21669)
            })
        })
}

// Apple can return 412 with an active SMS challenge. This is only a request
// for a code. Verification must still succeed before the account can be used.
fn sms_challenge(body: VerifyBody, response: &Value) -> Result<LoginState, Error> {
    let refused = || {
        Error::ExtraStep(
            crate::tr!("Apple non ha confermato l’invio del codice SMS (HTTP 412).").into(),
        )
    };
    if paused(response) {
        return Err(Error::ExtraStep(
            crate::tr!("Apple ha sospeso i codici di verifica. Riprova più tardi.").into(),
        ));
    }
    if response["mode"] != "sms"
        || response["securityCode"]["length"] != 6
        || ["serviceErrors", "validationErrors"]
            .iter()
            .any(|key| response[key].as_array().is_some_and(|e| !e.is_empty()))
    {
        return Err(refused());
    }
    let id = match response.pointer("/phoneNumber/id") {
        Some(value) => value
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(refused)?,
        None => body.phone_number.id,
    };
    if let Some(phones) = response.get("trustedPhoneNumbers") {
        let phones = phones.as_array().ok_or_else(refused)?;
        if !phones.iter().any(|p| p["id"] == id) {
            return Err(refused());
        }
    }
    if id != body.phone_number.id {
        return Err(refused());
    }
    Ok(LoginState::NeedsSMS2FAVerification(body))
}

fn verification_code(input: &str) -> Result<String, Error> {
    let code: String = input.chars().filter(|c| !matches!(c, ' ' | '-')).collect();
    if code.len() != 6 || !code.bytes().all(|c| c.is_ascii_digit()) {
        return Err(Error::Bad2faCode);
    }
    Ok(code)
}

impl Account {
    pub async fn send_2fa_to_devices(&self) -> Result<LoginState, Error> {
        let headers = self.build_2fa_headers(false).await?;

        let res = super::super::transport::send(
            crate::tr!("2FA dispositivo"),
            self.client
                .get(&self.endpoints().await?.trusted)
                .headers(headers),
        )
        .await?;

        let status_code = res.status();
        if status_code.is_server_error() {
            res.error_for_status_ref()?;
        }

        if !status_code.is_success() {
            return Err(Error::AuthSrpWithMessage(
                status_code.as_u16() as i64,
                crate::tr!("Failed to send 2FA to devices").to_string(),
            ));
        }

        Ok(LoginState::Needs2FAVerification)
    }

    pub async fn send_sms_2fa_to_devices(&self, phone_id: u32) -> Result<LoginState, Error> {
        let headers = self.build_2fa_headers(true).await?;

        let body = VerifyBody {
            phone_number: PhoneNumber { id: phone_id },
            mode: "sms".to_string(),
            security_code: None,
        };

        let res = super::super::transport::send(
            crate::tr!("2FA invio SMS"),
            self.client
                .put(format!(
                    "{}/verify/phone",
                    self.endpoints().await?.secondary
                ))
                .headers(headers)
                .json(&body),
        )
        .await?;

        let status = res.status();
        if status == reqwest::StatusCode::PRECONDITION_FAILED {
            let response = res.json::<serde_json::Value>().await?;
            return sms_challenge(body, &response);
        }
        res.error_for_status_ref()?;
        if !status.is_success() {
            return Err(Error::Parse);
        }
        Ok(LoginState::NeedsSMS2FAVerification(body))
    }

    pub async fn get_auth_extras(&self) -> Result<AuthenticationExtras, Error> {
        let headers = self.build_2fa_headers(true);

        let req = super::super::transport::send(
            crate::tr!("2FA canali"),
            self.client
                .get(&self.endpoints().await?.secondary)
                .headers(headers.await?),
        )
        .await?;
        let req = req.error_for_status()?;
        // GET /auth lists the channels. HTTP 201 alone does not confirm delivery.
        Ok(req.json::<AuthenticationExtras>().await?)
    }

    pub async fn verify_2fa(&self, code: String) -> Result<LoginState, Error> {
        let code = verification_code(&code)?;
        let headers = self.build_2fa_headers(false);
        let res = super::super::transport::send(
            crate::tr!("2FA verifica dispositivo"),
            self.client
                .get(&self.endpoints().await?.validate)
                .headers(headers.await?)
                .header(
                    HeaderName::from_static("security-code"),
                    HeaderValue::from_str(&code).map_err(|_| Error::Bad2faCode)?,
                ),
        )
        .await?;

        let res: plist::Dictionary = plist::from_bytes(&res.error_for_status()?.bytes().await?)?;
        let status = match res.get("Response") {
            Some(value) => value.as_dictionary().ok_or(Error::Parse)?,
            None => &res,
        };
        super::check_error(status).map_err(|e| {
            super::auth_stage_error(e, crate::tr!("Verifica del codice sul dispositivo"))
        })?;

        Ok(LoginState::NeedsLogin)
    }

    pub async fn verify_sms_2fa(
        &self,
        code: String,
        mut body: VerifyBody,
    ) -> Result<LoginState, Error> {
        body.security_code = Some(VerifyCode {
            code: verification_code(&code)?,
        });
        let headers = self.build_2fa_headers(true).await?;
        let res = super::super::transport::send(
            crate::tr!("2FA verifica SMS"),
            self.client
                .post(format!(
                    "{}/verify/phone/securitycode",
                    self.endpoints().await?.secondary
                ))
                .headers(headers)
                .json(&body),
        )
        .await?;

        if res.status() == reqwest::StatusCode::BAD_REQUEST {
            let response = res.json::<serde_json::Value>().await?;
            if invalid_code(&response) {
                return Err(Error::Bad2faCode);
            }
            return Err(Error::ExtraStep(
                crate::tr!("Apple ha rifiutato la verifica SMS (HTTP 400).").into(),
            ));
        }
        res.error_for_status_ref()?;
        if !res.status().is_success() {
            return Err(Error::Parse);
        }
        Ok(LoginState::NeedsLogin)
    }

    async fn build_2fa_headers(&self, sms: bool) -> Result<HeaderMap, Error> {
        let dsid = self.session_field("adsid")?;
        let token = self.session_field("GsIdmsToken")?;

        let identity_token = general_purpose::STANDARD.encode(format!("{}:{}", dsid, token));

        let valid_anisette = self.get_anisette().await?;
        let mut headers = super::anisette_headers(&valid_anisette)?;
        headers.insert(
            "X-Apple-Client-App-Name",
            HeaderValue::from_static(super::CLIENT_APP_NAME),
        );
        // Only requests with a JSON body set Content-Type, via RequestBuilder::json.
        let accept = if sms {
            "application/json"
        } else {
            "text/x-xml-plist"
        };
        headers.insert("Accept", HeaderValue::from_static(accept));
        headers.entry("User-Agent").or_insert_with(|| {
            HeaderValue::from_static(valid_anisette.local_user_agent().unwrap_or("Xcode"))
        });
        headers.insert("Accept-Language", HeaderValue::from_static("en-us"));
        let mut identity = HeaderValue::from_str(&identity_token).map_err(|_| Error::Parse)?;
        identity.set_sensitive(true);
        headers.insert("X-Apple-Identity-Token", identity);

        if let Ok(locale) = valid_anisette.get_header("x-apple-locale") {
            headers.insert(
                "Loc",
                HeaderValue::from_str(&locale).map_err(|_| Error::Parse)?,
            );
        }

        Ok(headers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn remote_mac_keeps_the_same_identity_for_login_and_verification() {
        let data = super::super::remote_test_data();
        let login = super::super::gsa_headers(&data).unwrap();
        let fields = data.to_plist(true, true, false);
        assert_eq!(login["User-Agent"], "Provider/1");
        let mut account = Account::new_with_anisette(data).unwrap();
        let mut spd = plist::Dictionary::new();
        spd.insert("adsid".into(), "test-id".into());
        spd.insert("GsIdmsToken".into(), "test-token".into());
        account.spd = Some(spd);
        for sms in [false, true] {
            let headers = account.build_2fa_headers(sms).await.unwrap();
            assert_eq!(headers["X-Apple-Client-App-Name"], "XApp Signer");
            for name in [
                "User-Agent",
                "X-Mme-Client-Info",
                "X-Mme-Device-Id",
                "X-Apple-I-SRL-NO",
                "X-Apple-I-MD",
            ] {
                assert_eq!(headers[name], login[name]);
                assert_eq!(fields[name].as_string(), headers[name].to_str().ok());
            }
        }
    }

    #[tokio::test]
    async fn two_factor_keeps_local_provider_metadata_and_sets_type_only_for_json_bodies() {
        let data = super::super::local_test_data();
        let login = super::super::gsa_headers(&data).unwrap();
        let mut account = Account::new_with_anisette(data).unwrap();
        let mut spd = plist::Dictionary::new();
        spd.insert("adsid".into(), "test".into());
        spd.insert("GsIdmsToken".into(), "example".into());
        account.spd = Some(spd);
        for sms in [false, true] {
            let headers = account.build_2fa_headers(sms).await.unwrap();
            assert_eq!(headers["X-Apple-Client-App-Name"], "XApp Signer");
            for name in [
                "User-Agent",
                "X-Mme-Client-Info",
                "X-Mme-Device-Id",
                "X-Apple-I-SRL-NO",
            ] {
                assert_eq!(headers[name], login[name]);
            }
            assert!(headers["X-Apple-Identity-Token"].is_sensitive());
            assert!(headers["X-Apple-I-MD"].is_sensitive());
            assert_eq!(headers.get_all("Accept").iter().count(), 1);
            assert!(!headers.contains_key("Content-Type"));
            if sms {
                let request = account
                    .client
                    .put("https://example.invalid")
                    .headers(headers)
                    .json(&json!({"mode":"sms"}))
                    .build()
                    .unwrap();
                assert_eq!(request.headers()["Content-Type"], "application/json");
                assert_eq!(request.headers()["Accept"], "application/json");
            } else {
                assert_eq!(headers["Accept"], "text/x-xml-plist");
            }
        }
    }

    #[test]
    fn sms_request_uses_the_selected_phone_and_no_empty_code() {
        let extras: AuthenticationExtras = serde_json::from_value(json!({
            "trustedPhoneNumbers":[{"id":7,"lastTwoDigits":"23"}]
        }))
        .unwrap();
        let body = VerifyBody {
            phone_number: PhoneNumber {
                id: extras.trusted_phone_numbers[0].id,
            },
            mode: "sms".into(),
            security_code: None,
        };
        assert_eq!(
            serde_json::to_value(&body).unwrap(),
            json!({"phoneNumber":{"id":7},"mode":"sms"})
        );
        let mut open =
            json!({"mode":"sms","securityCode":{"length":6},"trustedPhoneNumbers":[{"id":7}]});
        assert!(matches!(
            sms_challenge(body.clone(), &open),
            Ok(LoginState::NeedsSMS2FAVerification(_))
        ));
        open["securityCode"]["securityCodeLocked"] = json!(true);
        assert!(sms_challenge(body.clone(), &open).is_err());
        open["securityCode"]["securityCodeLocked"] = json!(false);
        open["phoneNumber"] = json!({"id":8});
        assert!(sms_challenge(body.clone(), &open).is_err());
        assert!(sms_challenge(body, &json!({})).is_err());
    }

    #[test]
    fn code_retry_keeps_leading_zeroes_and_respects_lockout() {
        assert_eq!(verification_code("012 345").unwrap(), "012345");
        for invalid in ["12345", "1234567", "12345x"] {
            assert!(verification_code(invalid).is_err());
        }
        let mut response = json!({"validationErrors":[{"code":"-21669"}]});
        assert!(invalid_code(&response));
        response["securityCode"] = json!({"tooManyCodesValidated":true});
        assert!(!invalid_code(&response));
        assert!(!invalid_code(&json!({"serviceErrors":[{"code":"-20209"}]})));
    }
}
