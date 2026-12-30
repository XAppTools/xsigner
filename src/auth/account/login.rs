use omnisette::AnisetteConfiguration;
use plist::{Dictionary, Value};

use sha2::{Digest, Sha256};
use srp::groups::G2048;

use crate::SigningError as Error;

use crate::auth::account::check_error;
use crate::auth::anisette_data::AnisetteData;
use crate::auth::{
    Account, ChallengeRequest, ChallengeRequestBody, InitRequest, InitRequestBody, LoginState,
    RequestHeader, TrustedPhoneNumber, TwoFactorAction, TwoFactorMethod, TwoFactorRequest,
};

#[macro_export]
macro_rules! plist_get_string {
    ($base:expr, $( $path:literal )+, $final_key:literal) => {{
        let mut current_val = $base;
        $(
            current_val = current_val
                .get($path)
                .expect(concat!("Missing dictionary key: ", $path))
                .as_dictionary()
                .expect(concat!("Key value is not a dictionary: ", $path));
        )+
        current_val
            .get($final_key)
            .expect(concat!("Missing string key: ", $final_key))
            .as_string()
            .expect(concat!("Value is not a string: ", $final_key))
            .to_string()
    }};

    ($base:expr, $key:literal) => {{
        $base
            .get($key)
            .expect(concat!("Missing key: ", $key))
            .as_string()
            .expect(concat!("Value is not a string: ", $key))
            .to_string()
    }};
}

fn password_key(
    password: &str,
    scheme: &str,
    salt: &[u8],
    iterations: u32,
) -> Result<[u8; 32], Error> {
    let digest = Sha256::digest(password.as_bytes());
    let encoded;
    let input: &[u8] = match scheme {
        "s2k" => &digest,
        "s2k_fo" => {
            encoded = hex::encode(digest);
            encoded.as_bytes()
        }
        _ => {
            return Err(Error::ExtraStep(
                crate::tr!("Metodo di accesso Apple non supportato.").into(),
            ));
        }
    };
    let mut key = [0; 32];
    pbkdf2::pbkdf2::<hmac::Hmac<Sha256>>(input, salt, iterations, &mut key)?;
    Ok(key)
}

fn transient_start_error(error: &Error) -> bool {
    match error {
        Error::Reqwest(e) => e.is_timeout() || e.is_connect(),
        Error::GeneralHttpError {
            status: 502..=504, ..
        } => true,
        Error::AppleAuthHttp {
            status: 502..=504,
            code,
            ..
        } => {
            matches!(code.as_str(), super::HTML_REPLY | super::EMPTY_REPLY)
        }
        _ => false,
    }
}

async fn start_exchange<T>(
    local: bool,
    mut request: impl AsyncFnMut() -> Result<T, Error>,
    mut sleep: impl AsyncFnMut(std::time::Duration),
) -> Result<T, Error> {
    let mut delays = [1, 2, 4].into_iter();
    loop {
        match request().await {
            Err(error) if local && transient_start_error(&error) => {
                let Some(delay) = delays.next() else {
                    return Err(error);
                };
                sleep(std::time::Duration::from_secs(delay)).await;
            }
            result => return result,
        }
    }
}

fn check_login(response: &Dictionary) -> Result<(), Error> {
    match check_error(response) {
        Err(Error::AuthSrpWithMessage(-20970, _)) => Err(Error::AuthSrpWithMessage(-20970,
            crate::tr!("Apple ha rifiutato il primo fattore. Il codice -20970 da solo non identifica la causa.").into())),
        result => result,
    }
}

fn login_state(status: &Dictionary) -> Result<LoginState, Error> {
    check_login(status)?;
    let hsc = match status.get("hsc") {
        None => None,
        Some(value) => Some(value.as_signed_integer().ok_or(Error::Parse)?),
    };
    if let Some(code) = hsc
        && !matches!(code, 200 | 409)
    {
        return Err(Error::ExtraStep(crate::tr!(
            "Accesso Apple incompleto (hsc {code}).",
        )));
    }
    match status.get("au") {
        Some(Value::String(method)) => match method.as_str() {
            "trustedDeviceSecondaryAuth" => Ok(LoginState::NeedsDevice2FA),
            "secondaryAuth" => Ok(LoginState::NeedsSMS2FA),
            _ => Ok(LoginState::NeedsExtraStep(method.clone())),
        },
        Some(_) => Err(Error::Parse),
        None if hsc == Some(409) => Ok(LoginState::Needs2FAVerification),
        None => Ok(LoginState::LoggedIn),
    }
}

impl InitRequest {
    pub(super) fn new(username: String, public: Vec<u8>, data: &AnisetteData) -> Self {
        Self {
            header: RequestHeader {
                version: "1.0.1".into(),
            },
            request: InitRequestBody {
                a_pub: Value::Data(public),
                cpd: data.to_plist(true, true, false),
                operation: "init".into(),
                ps: vec!["s2k".into(), "s2k_fo".into()],
                username,
            },
        }
    }
}

impl Account {
    async fn complete_two_factor(
        &self,
        mut state: LoginState,
        phones: Vec<TrustedPhoneNumber>,
        prompt: &impl Fn(TwoFactorRequest) -> Result<TwoFactorAction, String>,
    ) -> Result<LoginState, Error> {
        let mut retry = false;
        loop {
            let method = match state {
                LoginState::NeedsSMS2FA if !phones.is_empty() => TwoFactorMethod::ChoosePhone,
                LoginState::Needs2FAVerification => TwoFactorMethod::Device,
                LoginState::NeedsSMS2FAVerification(_) => TwoFactorMethod::Sms,
                _ => return Err(Error::Parse),
            };
            let action = prompt(TwoFactorRequest {
                method,
                trusted_phone_numbers: phones.clone(),
                retry,
            })
            .map_err(Error::ExtraStep)?;
            match action {
                TwoFactorAction::SendSms(id) => {
                    if !phones.iter().any(|phone| phone.id == id) {
                        return Err(Error::Parse);
                    }
                    state = self.send_sms_2fa_to_devices(id).await?;
                    retry = false;
                }
                TwoFactorAction::SubmitCode(code) => {
                    if matches!(state, LoginState::NeedsSMS2FA) {
                        return Err(Error::ExtraStep(
                            crate::tr!("Seleziona un numero per ricevere il codice SMS.").into(),
                        ));
                    }
                    let result = if let LoginState::NeedsSMS2FAVerification(body) = &state {
                        self.verify_sms_2fa(code, body.clone()).await
                    } else {
                        self.verify_2fa(code).await
                    };
                    match result {
                        Err(Error::Bad2faCode | Error::AuthSrpWithMessage(-21669, _)) => {
                            retry = true
                        }
                        other => return other,
                    }
                }
            }
        }
    }
    pub async fn login(
        appleid_closure: impl Fn() -> Result<(String, String), String>,
        tfa_closure: impl Fn(TwoFactorRequest) -> Result<TwoFactorAction, String>,
        config: AnisetteConfiguration,
    ) -> Result<Account, Error> {
        let anisette = AnisetteData::new(config).await?;
        Account::login_with_anisette(appleid_closure, tfa_closure, anisette).await
    }

    pub async fn login_with_anisette<
        F: Fn() -> Result<(String, String), String>,
        G: Fn(TwoFactorRequest) -> Result<TwoFactorAction, String>,
    >(
        appleid_closure: F,
        tfa_closure: G,
        anisette: AnisetteData,
    ) -> Result<Account, Error> {
        let account = Account::new_with_anisette(anisette)?;
        let (username, password) = appleid_closure().map_err(|e| {
            Error::AuthSrpWithMessage(0, crate::tr!("Failed to get Apple ID credentials: {}", e))
        })?;

        account
            .login_with_prompt(&username, || Ok(password), tfa_closure)
            .await
    }

    pub async fn login_with_prompt(
        mut self,
        username: &str,
        password_prompt: impl FnOnce() -> Result<String, Error>,
        tfa_closure: impl Fn(TwoFactorRequest) -> Result<TwoFactorAction, String>,
    ) -> Result<Account, Error> {
        let (mut response, password) = self
            .first_factor(username, password_prompt, true)
            .await
            .map_err(|e| super::auth_stage_error(e, crate::tr!("Accesso iniziale")))?;
        let mut verified = false;
        loop {
            match response {
                LoginState::NeedsDevice2FA
                | LoginState::NeedsSMS2FA
                | LoginState::Needs2FAVerification => {
                    if verified {
                        return Err(Error::ExtraStep(crate::tr!("Apple richiede ancora la verifica dopo aver accettato il codice. Riprova più tardi.").into()));
                    }
                    let mut phones = Vec::new();
                    match response {
                        LoginState::NeedsDevice2FA => {
                            response = self.send_2fa_to_devices().await?;
                        }
                        LoginState::NeedsSMS2FA => {
                            phones = self.get_auth_extras().await?.trusted_phone_numbers;
                            match phones.as_slice() {
                                [] => {
                                    return Err(Error::ExtraStep(
                                        crate::tr!(
                                            "Apple non ha fornito un numero attendibile per l’SMS."
                                        )
                                        .into(),
                                    ));
                                }
                                [only] => response = self.send_sms_2fa_to_devices(only.id).await?,
                                _ => {}
                            }
                        }
                        _ => {}
                    }
                    if matches!(response, LoginState::Needs2FAVerification) {
                        // A device code can be verified without the optional SMS list.
                        match self.get_auth_extras().await {
                            Ok(extras) => phones = extras.trusted_phone_numbers,
                            Err(_) => log::warn!(
                                "{}",
                                crate::tr!(
                                    "Elenco SMS non disponibile. Usa il codice del dispositivo."
                                )
                            ),
                        }
                    }
                    response = self
                        .complete_two_factor(response, phones, &tfa_closure)
                        .await?;
                    verified = true;
                }
                LoginState::NeedsSMS2FAVerification(_) => return Err(Error::Parse),
                LoginState::NeedsLogin => {
                    response = self
                        .login_email_pass(username, &password)
                        .await
                        .map_err(|e| {
                            super::auth_stage_error(
                                e,
                                crate::tr!("Ripresa dell’accesso dopo la 2FA"),
                            )
                        })?
                }
                LoginState::LoggedIn => return Ok(self),
                LoginState::NeedsExtraStep(step) => return Err(Error::ExtraStep(step)),
            }
        }
    }

    pub async fn login_email_pass(
        &mut self,
        username: &str,
        password: &str,
    ) -> Result<LoginState, Error> {
        Ok(self.first_factor(username, || Ok(password), false).await?.0)
    }

    async fn first_factor<P: AsRef<str>>(
        &mut self,
        username: &str,
        password_prompt: impl FnOnce() -> Result<P, Error>,
        initial: bool,
    ) -> Result<(LoginState, P), Error> {
        // A failed or cancelled exchange must not leave the previous session usable.
        self.spd = None;
        self.session_confirmed = false;
        let username_for_spd = username.to_string().to_lowercase();
        let srp_client = srp::Client::<G2048, Sha256>::new_with_options(false);
        let a: Vec<u8> = (0..32).map(|_| rand::random::<u8>()).collect();
        let a_pub = srp_client.compute_public_ephemeral(&a);

        let local = initial && !self.anisette.lock().await.config.remote_v3_only();
        let (res, header) = start_exchange(
            local,
            async || {
                self.endpoints().await?;
                let anisette = self.get_anisette().await?;
                let packet = InitRequest::new(username_for_spd.clone(), a_pub.clone(), &anisette);
                let response = self
                    .post_gsa(
                        crate::tr!("la richiesta iniziale di accesso"),
                        &anisette,
                        &packet,
                    )
                    .await?;
                Ok((response, packet.header))
            },
            tokio::time::sleep,
        )
        .await?;
        check_login(&res)?;

        let salt = res.get("s").and_then(Value::as_data).ok_or(Error::Parse)?;
        let b_pub = res.get("B").and_then(Value::as_data).ok_or(Error::Parse)?;
        let iters = res
            .get("i")
            .and_then(Value::as_unsigned_integer)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| *n > 0)
            .ok_or(Error::Parse)?;
        let c = res
            .get("c")
            .and_then(Value::as_string)
            .ok_or(Error::Parse)?;
        let scheme = res
            .get("sp")
            .and_then(Value::as_string)
            .ok_or(Error::Parse)?;
        let password = password_prompt()?;
        let password_buf = password_key(password.as_ref(), scheme, salt, iters)?;

        let verifier = srp_client
            .process_reply(&a, username_for_spd.as_bytes(), &password_buf, salt, b_pub)
            .map_err(|_| Error::Parse)?;

        let anisette = self.get_anisette().await?;
        let challenge_body = ChallengeRequestBody {
            m: plist::Value::Data(verifier.proof().to_vec()),
            c: c.to_string(),
            cpd: anisette.to_plist(true, true, false),
            operation: "complete".to_string(),
            username: username_for_spd.clone(),
        };

        let challenge_packet = ChallengeRequest {
            header,
            request: challenge_body,
        };

        let res = self
            .post_gsa(
                crate::tr!("la conferma delle credenziali"),
                &anisette,
                &challenge_packet,
            )
            .await?;
        let state = login_state(
            res.get("Status")
                .and_then(Value::as_dictionary)
                .ok_or(Error::Parse)?,
        )?;

        let m2 = res.get("M2").and_then(Value::as_data).ok_or(Error::Parse)?;
        verifier.verify_server(m2).map_err(|_| Error::Parse)?;

        let spd_encrypted = res
            .get("spd")
            .and_then(Value::as_data)
            .ok_or(Error::Parse)?;
        let spd_decrypted = super::decrypt_cbc(&verifier, spd_encrypted)?;
        let mut spd: Dictionary = plist::from_bytes(&spd_decrypted)?;

        if !spd.contains_key("appleId") {
            spd.insert(
                "appleId".to_string(),
                plist::Value::String(username_for_spd),
            );
        }

        self.install_session(&state, spd);
        Ok((state, password))
    }

    pub(super) fn install_session(&mut self, state: &LoginState, spd: Dictionary) {
        self.session_confirmed = matches!(state, LoginState::LoggedIn);
        self.spd = Some(spd);
    }

    pub fn get_pet(&self) -> Option<String> {
        let base = self.spd.as_ref()?;
        let token = base.get("t")?.as_dictionary()?;
        token
            .get("com.apple.gs.idms.pet")?
            .as_dictionary()?
            .get("token")?
            .as_string()
            .map(str::to_owned)
    }

    pub fn get_name(&self) -> (String, String) {
        let name = |key: &str| {
            self.spd
                .as_ref()
                .and_then(|d| d.get(key))
                .and_then(Value::as_string)
                .unwrap_or_default()
                .to_owned()
        };
        (name("fn"), name("ln"))
    }

    pub async fn get_anisette(&self) -> Result<AnisetteData, Error> {
        let mut locked = self.anisette.lock().await;
        // Local requests renew after lookup. A remote snapshot is shared
        // within its validity window, as for the other V3 client.
        let renew_local = !locked.config.remote_v3_only() && self.endpoints.get().is_some();
        if renew_local || locked.needs_refresh() {
            *locked = locked.refresh().await?;
        }
        Ok(locked.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn local_start_shares_four_attempts_across_lookup_and_init() {
        for recover in [true, false] {
            let mut attempts = 0;
            let mut waits = Vec::new();
            let result = start_exchange(
                true,
                async || {
                    attempts += 1;
                    match attempts {
                        1 => Err(Error::GeneralHttpError {
                            url: "lookup".into(),
                            status: 502,
                        }),
                        2 => Err(super::super::auth_failure("init", 503, b"<html>")),
                        4 if recover => Ok(()),
                        _ => Err(super::super::auth_failure("init", 504, b"")),
                    }
                },
                async |delay| waits.push(delay.as_secs()),
            )
            .await;
            assert_eq!(attempts, 4);
            assert_eq!(waits, [1, 2, 4]);
            if recover {
                result.unwrap();
            } else {
                assert!(matches!(
                    result,
                    Err(Error::AppleAuthHttp { status: 504, .. })
                ));
            }
        }
    }

    #[tokio::test]
    async fn remote_outage_and_explicit_refusals_stop_immediately() {
        let denied = br#"<plist version="1.0"><dict><key>Status</key><dict><key>ec</key><integer>-29004</integer></dict></dict></plist>"#;
        for (local, status, body) in [
            (false, 503, b"<html>".as_slice()),
            (true, 503, denied.as_slice()),
            (true, 429, b""),
            (true, 403, b"<html>"),
        ] {
            let result: Result<(), _> = start_exchange(
                local,
                async || Err(super::super::auth_failure("init", status, body)),
                async |_| panic!("unexpected retry"),
            )
            .await;
            assert!(matches!(result, Err(Error::AppleAuthHttp { status: s, .. }) if s == status));
        }
        assert!(!transient_start_error(&Error::AuthSrpWithMessage(
            -29004,
            String::new()
        )));
    }

    fn status(hsc: i64) -> Dictionary {
        let mut status = Dictionary::new();
        status.insert("ec".into(), 0i64.into());
        status.insert("hsc".into(), hsc.into());
        status
    }

    fn offline_account() -> Account {
        Account::new_with_anisette(AnisetteData {
            base_headers: Default::default(),
            generated_at: std::time::SystemTime::now(),
            config: Default::default(),
        })
        .unwrap()
    }

    fn fields(label: &str) -> Dictionary {
        let mut fields = Dictionary::new();
        fields.insert("adsid".into(), "test-id".into());
        fields.insert("GsIdmsToken".into(), label.into());
        fields.insert("sk".into(), Value::Data(vec![0; 32]));
        fields.insert("c".into(), Value::Data(vec![1]));
        fields
    }

    #[test]
    fn second_complete_replaces_all_provisional_fields() {
        let mut account = offline_account();
        let mut first = fields("first");
        first.insert("only_before_verification".into(), true.into());
        account.install_session(&login_state(&status(409)).unwrap(), first);
        assert!(!account.session_confirmed);
        assert_eq!(account.session_field("GsIdmsToken").unwrap(), "first");
        account.install_session(&login_state(&status(200)).unwrap(), fields("second"));
        assert!(account.session_confirmed);
        assert_eq!(account.session_field("GsIdmsToken").unwrap(), "second");
        assert!(
            !account
                .spd
                .unwrap()
                .contains_key("only_before_verification")
        );
    }

    #[tokio::test]
    async fn provisional_session_with_all_token_fields_is_still_blocked() {
        let mut account = offline_account();
        for state in [
            LoginState::NeedsDevice2FA,
            LoginState::NeedsSMS2FA,
            LoginState::Needs2FAVerification,
            LoginState::NeedsLogin,
        ] {
            account.install_session(&state, fields("provisional"));
            assert!(matches!(
                account.get_app_token("com.apple.gs.xcode.auth").await,
                Err(Error::IncompleteAppleSession)
            ));
            assert!(account.endpoints.get().is_none());
        }
    }

    #[tokio::test]
    async fn failed_reauthentication_discards_previous_session() {
        let mut account = offline_account();
        account.install_session(&LoginState::LoggedIn, fields("old"));
        assert!(matches!(
            account
                .login_email_pass("test@example.invalid", "unused")
                .await,
            Err(Error::Parse)
        ));
        assert!(account.spd.is_none());
        assert!(!account.session_confirmed);
    }

    #[tokio::test]
    async fn extra_step_with_pet_is_not_a_developer_session() {
        let mut account = offline_account();
        let mut pending = status(200);
        pending.insert("au".into(), "additionalAction".into());
        let state = login_state(&pending).unwrap();
        assert!(matches!(state, LoginState::NeedsExtraStep(_)));
        let mut spd = fields("pending");
        let mut pet = Dictionary::new();
        pet.insert("token".into(), "example".into());
        let mut tokens = Dictionary::new();
        tokens.insert("com.apple.gs.idms.pet".into(), pet.into());
        spd.insert("t".into(), tokens.into());
        account.install_session(&state, spd);
        assert!(account.get_pet().is_some());
        assert!(matches!(
            account.get_app_token("com.apple.gs.xcode.auth").await,
            Err(Error::IncompleteAppleSession)
        ));
    }

    #[test]
    fn unexpected_or_malformed_hsc_does_not_confirm_login() {
        assert!(matches!(
            login_state(&status(403)),
            Err(Error::ExtraStep(_))
        ));
        let mut malformed = status(200);
        malformed.insert("hsc".into(), "200".into());
        assert!(matches!(login_state(&malformed), Err(Error::Parse)));
    }

    #[tokio::test]
    async fn failed_initial_request_never_prompts_for_secrets() {
        let account = offline_account();
        let result = account
            .login_with_prompt(
                "test@example.invalid",
                || panic!("unexpected password prompt"),
                |_| panic!("unexpected verification prompt"),
            )
            .await;
        assert!(matches!(result, Err(Error::Parse)));
    }

    #[tokio::test]
    async fn sms_requires_a_trusted_destination_before_code_entry() {
        let account = Account::new_with_anisette(AnisetteData {
            base_headers: Default::default(),
            generated_at: std::time::SystemTime::now(),
            config: Default::default(),
        })
        .unwrap();
        let phones = || {
            [2, 7]
                .into_iter()
                .map(|id| TrustedPhoneNumber {
                    id,
                    last_two_digits: String::new(),
                    number_with_dial_code: String::new(),
                    push_mode: String::new(),
                })
                .collect()
        };
        let result = account
            .complete_two_factor(LoginState::NeedsSMS2FA, phones(), &|req| {
                assert_eq!(req.method, TwoFactorMethod::ChoosePhone);
                assert_eq!(req.trusted_phone_numbers.len(), 2);
                Ok(TwoFactorAction::SubmitCode("123456".into()))
            })
            .await;
        assert!(matches!(result, Err(Error::ExtraStep(_))));
        let result = account
            .complete_two_factor(LoginState::NeedsSMS2FA, phones(), &|_| {
                Ok(TwoFactorAction::SendSms(99))
            })
            .await;
        assert!(matches!(result, Err(Error::Parse)));
    }

    #[tokio::test]
    async fn malformed_code_reprompts_and_allows_cancellation() {
        let account = Account::new_with_anisette(AnisetteData {
            base_headers: Default::default(),
            generated_at: std::time::SystemTime::now(),
            config: Default::default(),
        })
        .unwrap();
        let attempts = std::cell::Cell::new(0);
        let result = account
            .complete_two_factor(LoginState::Needs2FAVerification, vec![], &|request| {
                assert!(matches!(request.method, TwoFactorMethod::Device));
                assert_eq!(request.retry, attempts.get() == 1);
                attempts.set(attempts.get() + 1);
                if request.retry {
                    Err("annullato".into())
                } else {
                    Ok(TwoFactorAction::SubmitCode("123".into()))
                }
            })
            .await;
        assert!(matches!(result, Err(Error::ExtraStep(message)) if message == "annullato"));
        assert_eq!(attempts.get(), 2);
    }

    #[test]
    fn password_key_uses_the_negotiated_scheme() {
        // Independent vectors from hashlib.pbkdf2_hmac with synthetic inputs.
        for (scheme, expected) in [
            (
                "s2k",
                "5475856e81d28f5b381b573f73d931a90af278e32187071e762736bcb9d6c938",
            ),
            (
                "s2k_fo",
                "edb6692b410c4ba8959cfe01380f97dddb2e42feb3d6222032f26a57c7e15e49",
            ),
        ] {
            assert_eq!(
                hex::encode(password_key("example", scheme, b"test", 3).unwrap()),
                expected
            );
        }
        assert!(password_key("example", "unknown", b"test", 3).is_err());
    }

    #[test]
    fn apple_must_accept_the_first_factor_before_requesting_a_code() {
        let mut status = Dictionary::new();
        status.insert("ec".into(), 0i64.into());
        assert!(matches!(login_state(&status), Ok(LoginState::LoggedIn)));
        status.insert("hsc".into(), 409i64.into());
        assert!(matches!(
            login_state(&status),
            Ok(LoginState::Needs2FAVerification)
        ));
        status.insert("au".into(), "trustedDeviceSecondaryAuth".into());
        assert!(matches!(
            login_state(&status),
            Ok(LoginState::NeedsDevice2FA)
        ));
        status.insert("au".into(), "secondaryAuth".into());
        assert!(matches!(login_state(&status), Ok(LoginState::NeedsSMS2FA)));
        status.insert("ec".into(), (-20970i64).into());
        status.insert("em".into(), "Rejected".into());
        assert!(matches!(
            login_state(&status),
            Err(Error::AuthSrpWithMessage(-20970, _))
        ));
    }
}
