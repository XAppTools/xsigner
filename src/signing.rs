use thiserror::Error as ThisError;

#[derive(Debug, ThisError)]
pub enum SigningError {
    #[error("{kind}: {0}", kind = crate::tr!("Provisioning"))]
    Provisioning(String),
    #[error("{}", crate::tr!("Entitlements not found"))]
    ProvisioningEntitlementsUnknown,
    #[error("{}", crate::tr!("Missing certificate PEM data"))]
    CertificatePemMissing,
    #[error("{kind}: {0}", kind = crate::tr!("Certificate error"))]
    Certificate(String),
    #[error("{kind} {result_code} (HTTP {http_code:?}): {message} [URL: {url}]", kind = crate::tr!("Developer API error"))]
    DeveloperApi {
        url: String,
        result_code: i64,
        http_code: Option<u16>,
        message: String,
    },
    #[error("{}", crate::tr!("HTTP {status} da {url}{}", http_hint(*status)))]
    GeneralHttpError { url: String, status: u16 },
    #[error("{}", crate::tr!("HTTP {status} durante {stage}{}{}", crate::auth::account::reply_detail(code), http_hint(*status)))]
    AppleAuthHttp {
        status: u16,
        stage: &'static str,
        code: String,
    },
    #[error("{}", crate::tr!("Sessione Apple incompleta. Ripeti l’accesso prima di firmare."))]
    IncompleteAppleSession,
    #[error(
        "{}", crate::tr!("Apple Developer non ha restituito un team. Verifica la registrazione e l’accordo su developer.apple.com/account.")
    )]
    NoDeveloperTeam,
    #[error("{}", crate::tr!("Request to developer session failed"))]
    DeveloperSessionRequestFailed,
    #[error("{kind} {0}: {1}", kind = crate::tr!("Authentication SRP error"))]
    AuthSrpWithMessage(i64, String),
    #[error("{kind}: {0}", kind = crate::tr!("Authentication extra step required"))]
    ExtraStep(String),
    #[error("{}", crate::tr!("Bad 2FA code"))]
    Bad2faCode,
    #[error("{}", crate::tr!("Failed to parse"))]
    Parse, // TODO: better parsing errors
    #[error("{kind}: {0}", kind = crate::tr!("I/O error"))]
    Io(#[from] std::io::Error),
    #[error("{kind}: {0}", kind = crate::tr!("Plist error"))]
    Plist(#[from] plist::Error),
    #[error("{kind}: {0}", kind = crate::tr!("Codesign error"))]
    Codesign(#[from] apple_codesign::AppleCodesignError),
    #[error("{kind}: {0}", kind = crate::tr!("CodeSignBuilder error"))]
    CodeSignBuilder(#[from] apple_codesign::UniversalMachOError),
    #[error("{kind}: {0}", kind = crate::tr!("Certificate PEM error"))]
    Pem(#[from] pem::PemError),
    #[error("{kind}: {0}", kind = crate::tr!("X509 certificate error"))]
    X509(#[from] x509_certificate::X509CertificateError),
    #[error("{kind}: {0}", kind = crate::tr!("Reqwest error"))]
    Reqwest(#[from] reqwest::Error),
    #[error("{kind}: {0}", kind = crate::tr!("Anisette error"))]
    Anisette(#[from] omnisette::AnisetteError),
    #[error("{kind}: {0}", kind = crate::tr!("Serde JSON error"))]
    SerdeJson(#[from] serde_json::Error),
    #[error("{kind}: {0}", kind = crate::tr!("RSA error"))]
    Rsa(#[from] rsa::Error),
    #[error("{kind}: {0}", kind = crate::tr!("PKCS1 RSA error"))]
    PKCS1(#[from] rsa::pkcs1::Error),
    #[error("{kind}: {0}", kind = crate::tr!("PKCS8 RSA error"))]
    PKCS8(#[from] rsa::pkcs8::Error),
    #[error("{kind}: {0}", kind = crate::tr!("RCGen error"))]
    RcGen(#[from] rcgen::Error),
    #[error("{kind}: {0}", kind = crate::tr!("AES-GCM error"))]
    AesGcm(#[from] aes_gcm::Error),
    #[error("{kind}: {0}", kind = crate::tr!("AES-GCM slice error"))]
    Slice(#[from] std::array::TryFromSliceError),
    #[error("{kind}: {0}", kind = crate::tr!("Invalid key length for AES-GCM"))]
    SHA2(#[from] sha2::digest::InvalidLength),
}

fn http_hint(status: u16) -> &'static str {
    match status {
        403 => crate::tr!(". Apple ha negato la richiesta."),
        503 => {
            crate::tr!(
                ". Servizio non disponibile. Controlla la rete con xapp-signer doctor e riprova più tardi."
            )
        }
        429 => crate::tr!(". Troppe richieste. Attendi prima di riprovare."),
        _ => "",
    }
}

// https://www.apple.com/certificateauthority/
pub(crate) const APPLE_ROOTS: &[&[u8]] = &[
    include_bytes!("./apple_root.der"),
    include_bytes!("./apple_root_g3.der"),
];
pub fn client() -> Result<reqwest::Client, SigningError> {
    Ok(client_builder()?.build()?)
}

pub(crate) fn client_builder() -> Result<reqwest::ClientBuilder, SigningError> {
    let mut builder = reqwest::ClientBuilder::new();
    for der in APPLE_ROOTS {
        builder = builder.add_root_certificate(reqwest::Certificate::from_der(der)?);
    }
    let client = builder
        .http1_title_case_headers()
        .connect_timeout(std::time::Duration::from_secs(12))
        .timeout(std::time::Duration::from_secs(45));
    #[cfg(windows)]
    let client = client.tls_backend_native();

    Ok(client)
}
