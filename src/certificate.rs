use std::{fs, path::PathBuf, vec};

use apple_codesign::{
    SigningSettings,
    cryptography::{InMemoryPrivateKey, PrivateKey},
};
use rand::rngs::OsRng;
use rcgen::{DnType, KeyPair, PKCS_RSA_SHA256};
use rsa::{
    RsaPrivateKey,
    pkcs1::EncodeRsaPublicKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey},
};
use x509_certificate::CapturedX509Certificate;

use crate::{
    SigningError as Error,
    developer::{DeveloperSession, qh::certs::Cert},
};

pub struct CertificateIdentity {
    pub cert: Option<CapturedX509Certificate>,
    pub key: Option<Box<dyn PrivateKey>>,
}

/// A reusable development key for one App Store Connect issuer.
/// Keep the lock through provisioning so simultaneous builds cannot issue twice.
pub struct DevelopmentKey {
    key: RsaPrivateKey,
    _lock: fs::File,
}

impl DevelopmentKey {
    pub fn open(root: PathBuf, issuer: uuid::Uuid) -> anyhow::Result<Self> {
        use anyhow::Context;
        use std::io::Write;
        let dir = root.join("connect").join(issuer.to_string());
        fs::create_dir_all(&dir)?;
        let lock = fs::File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(dir.join("signing.lock"))?;
        lock.try_lock()
            .context("Cannot lock this issuer's signing key. Check for another signing job")?;
        let path = dir.join(if cfg!(windows) {
            "key.dpapi"
        } else {
            "key.pem"
        });
        let key = if path.try_exists()? {
            let bytes = xstore::secrets::decode(&fs::read(&path)?)?;
            RsaPrivateKey::from_pkcs8_pem(std::str::from_utf8(&bytes)?)?
        } else {
            let key = RsaPrivateKey::new(&mut OsRng, 2048)?;
            let pem = key.to_pkcs8_pem(Default::default())?;
            // Persist before submitting a CSR so an interrupted request is recoverable.
            let mut file = tempfile::NamedTempFile::new_in(&dir)?;
            file.write_all(&xstore::secrets::encode(pem.as_bytes())?)?;
            file.as_file().sync_all()?;
            file.persist_noclobber(path)?;
            key
        };
        Ok(Self { key, _lock: lock })
    }

    pub fn request(&self) -> Result<String, Error> {
        certificate_request(&self.key)
    }

    pub fn identity(&self, der: &[u8]) -> Result<Option<CertificateIdentity>, Error> {
        let cert = CapturedX509Certificate::from_der(der)?;
        if !cert.time_constraints_valid(None)
            || self.key.to_public_key().to_pkcs1_der()?.as_bytes()
                != cert.public_key_data().as_ref()
        {
            return Ok(None);
        }
        CertificateIdentity::from_session_key(cert, &self.key).map(Some)
    }
}

fn certificate_request(priv_key: &RsaPrivateKey) -> Result<String, Error> {
    let priv_key_der = priv_key.to_pkcs8_der()?;
    let priv_key_pair = KeyPair::from_der(priv_key_der.as_bytes())?;

    let mut params = rcgen::CertificateParams::new(vec![]);
    params.alg = &PKCS_RSA_SHA256;
    params.key_pair = Some(priv_key_pair);

    let dn = &mut params.distinguished_name;
    dn.push(DnType::CountryName, "US");
    dn.push(DnType::StateOrProvinceName, "STATE");
    dn.push(DnType::LocalityName, "LOCAL");
    dn.push(DnType::OrganizationName, "ORGNIZATION");
    dn.push(DnType::CommonName, "CN");

    Ok(rcgen::Certificate::from_params(params)?.serialize_request_pem()?)
}

impl CertificateIdentity {
    pub fn from_pkcs12(data: &[u8], password: &str) -> Result<Self, Error> {
        use p12_keystore::{KeyStore, KeyStoreEntry};
        let store = KeyStore::from_pkcs12(data, password).map_err(|_| {
            Error::Certificate(
                crate::tr!("Impossibile aprire il P12. Controlla il formato e la password.").into(),
            )
        })?;
        let mut identities = store.entries().filter_map(|(_, entry)| match entry {
            KeyStoreEntry::PrivateKeyChain(chain) => Some(chain),
            _ => None,
        });
        let chain = identities.next().ok_or_else(|| {
            Error::Certificate(
                crate::tr!("Il P12 deve contenere il certificato e la chiave privata.").into(),
            )
        })?;
        if identities.next().is_some() {
            return Err(Error::Certificate(
                crate::tr!("Esporta una sola identità per file P12.").into(),
            ));
        }
        let leaf = chain
            .chain()
            .first()
            .ok_or_else(|| Error::Certificate(crate::tr!("Certificato P12 mancante.").into()))?;
        let cert = CapturedX509Certificate::from_der(leaf.as_der())?;
        let key = InMemoryPrivateKey::from_pkcs8_der(chain.key())?;
        if key.as_key_info_signer().public_key_data() != cert.public_key_data() {
            return Err(Error::Certificate(
                crate::tr!("La chiave privata non corrisponde al certificato P12.").into(),
            ));
        }
        Ok(Self {
            cert: Some(cert),
            key: Some(Box::new(key)),
        })
    }

    pub async fn new_with_paths(paths: Option<Vec<PathBuf>>) -> Result<Self, Error> {
        let mut cert = Self {
            cert: None,
            key: None,
        };

        if let Some(paths) = paths {
            for path in &paths {
                let pem_data = fs::read(path)?;
                cert.resolve_certificate_from_contents(pem_data)?;
            }
        }

        Ok(cert)
    }

    pub async fn new_with_session(
        session: &DeveloperSession,
        config_path: PathBuf,
        machine_name: &str,
        team_id: &String,
    ) -> Result<Self, Error> {
        let key_path = Self::key_dir(config_path, team_id)?.join(if cfg!(windows) {
            "key.dpapi"
        } else {
            "key.pem"
        });

        let certs = session.qh_list_certs(team_id).await?.certificates;
        if key_path.try_exists()? {
            let key_pem = xstore::secrets::decode(&fs::read(&key_path)?)?;
            let key = RsaPrivateKey::from_pkcs8_pem(
                std::str::from_utf8(&key_pem).map_err(|_| Error::CertificatePemMissing)?,
            )?;
            if let Some(cert) = Self::find_certificate(certs, &key, machine_name)? {
                return Self::from_session_key(cert, &key);
            }
        }

        let (certificate, key) =
            Self::request_new_certificate(session, team_id, machine_name).await?;
        let der = certificate
            .cert_content
            .ok_or(Error::CertificatePemMissing)?;
        let identity =
            Self::from_session_key(CapturedX509Certificate::from_der(der.as_ref())?, &key)?;
        let pem = key.to_pkcs8_pem(Default::default())?;
        fs::write(key_path, xstore::secrets::encode(pem.as_bytes())?)?;
        Ok(identity)
    }

    fn from_session_key(cert: CapturedX509Certificate, key: &RsaPrivateKey) -> Result<Self, Error> {
        let der = key.to_pkcs8_der()?;
        Ok(Self {
            cert: Some(cert),
            key: Some(Box::new(InMemoryPrivateKey::from_pkcs8_der(
                der.as_bytes(),
            )?)),
        })
    }

    // <config_path>/keys/<team_id>
    fn key_dir(path: PathBuf, team_id: &str) -> Result<PathBuf, Error> {
        if team_id.len() != 10 || !team_id.bytes().all(|c| c.is_ascii_alphanumeric()) {
            return Err(Error::Certificate(crate::tr!("Invalid team ID").into()));
        }
        let dir = path.join("keys").join(team_id);

        fs::create_dir_all(&dir)?;

        Ok(dir)
    }

    pub fn create_pkcs12(&self, data: &[Vec<u8>; 2]) -> Option<Vec<u8>> {
        let cert_der = pem::parse(&data[0]).ok()?.contents().to_vec();
        let key_der = pem::parse(&data[1]).ok()?.contents().to_vec();

        let cert = p12_keystore::Certificate::from_der(&cert_der).ok()?;

        let local_key_id = {
            use sha1::{Digest, Sha1};
            let mut hasher = Sha1::new();
            hasher.update(&key_der);
            let hash = hasher.finalize();
            hash[..8].to_vec()
        };

        let key_chain = p12_keystore::PrivateKeyChain::new(key_der, local_key_id, vec![cert]);

        let mut keystore = p12_keystore::KeyStore::new();
        keystore.add_entry(
            "xapp-signer",
            p12_keystore::KeyStoreEntry::PrivateKeyChain(key_chain),
        );

        keystore.writer("").write().ok()
    }

    fn resolve_certificate_from_contents(&mut self, contents: Vec<u8>) -> Result<(), Error> {
        for pem in pem::parse_many(contents).map_err(Error::Pem)? {
            match pem.tag() {
                "CERTIFICATE" => {
                    self.cert = Some(CapturedX509Certificate::from_der(pem.contents())?);
                }
                "PRIVATE KEY" => {
                    self.key = Some(Box::new(InMemoryPrivateKey::from_pkcs8_der(
                        pem.contents(),
                    )?));
                }
                "RSA PRIVATE KEY" => {
                    self.key = Some(Box::new(InMemoryPrivateKey::from_pkcs1_der(
                        pem.contents(),
                    )?));
                }
                tag => log::debug!("(unhandled PEM tag {}; ignoring)", tag),
            }
        }

        Ok(())
    }
}

impl CertificateIdentity {
    fn find_certificate(
        certs: Vec<Cert>,
        priv_key: &RsaPrivateKey,
        machine_name: &str,
    ) -> Result<Option<CapturedX509Certificate>, Error> {
        let public_key = priv_key.to_public_key().to_pkcs1_der()?;
        for cert in certs {
            if cert.machine_name.as_deref() != Some(machine_name) {
                continue;
            }
            let Some(data) = cert.cert_content else {
                continue;
            };
            let parsed = CapturedX509Certificate::from_der(data.as_ref())?;
            if public_key.as_bytes() == parsed.public_key_data().as_ref() {
                return Ok(Some(parsed));
            }
        }
        Ok(None)
    }

    async fn request_new_certificate(
        session: &DeveloperSession,
        team_id: &String,
        machine_name: &str,
    ) -> Result<(Cert, RsaPrivateKey), Error> {
        let priv_key = RsaPrivateKey::new(&mut OsRng, 2048)?;
        let cert_csr = certificate_request(&priv_key)?;

        let cert_id = match session
            .qh_submit_cert_csr(team_id, cert_csr, machine_name)
            .await
        {
            Ok(response) => response.cert_request.certificate_id,
            Err(Error::DeveloperApi {
                result_code: 7460, ..
            }) => {
                return Err(Error::Certificate(crate::tr!("Apple certificate limit reached. No certificates revoked. Review them before retrying.").into()));
            }
            Err(error) => return Err(error),
        };

        let certs = session
            .qh_list_certs(team_id)
            .await?
            .certificates
            .into_iter()
            .find(|c| c.certificate_id == cert_id);

        Ok((certs.ok_or(Error::CertificatePemMissing)?, priv_key))
    }
}

impl CertificateIdentity {
    pub fn load_into_signing_settings<'settings, 'slf: 'settings>(
        &'slf self,
        settings: &'settings mut SigningSettings<'slf>,
    ) -> Result<(), Error> {
        let signing_cert = self.cert.clone().ok_or(Error::CertificatePemMissing)?;
        let signing_key = self.key.as_ref().ok_or(Error::CertificatePemMissing)?;

        settings.set_signing_key(signing_key.as_key_info_signer(), signing_cert);
        settings.chain_apple_certificates();
        settings.set_team_id_from_signing_certificate();

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issuer_key_survives_retry_and_rejects_another_identity() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let issuer = uuid::Uuid::new_v4();
        let open = || DevelopmentKey::open(dir.path().to_owned(), issuer);
        let key = open()?;
        assert!(open().is_err());
        let csr = key.request()?;
        assert!(csr.contains("BEGIN CERTIFICATE REQUEST"));
        let mut params = rcgen::CertificateParams::new(vec![]);
        params.alg = &PKCS_RSA_SHA256;
        params.key_pair = Some(KeyPair::from_der(key.key.to_pkcs8_der()?.as_bytes())?);
        let der = rcgen::Certificate::from_params(params)?.serialize_der()?;
        drop(key);
        let restored = open()?;
        assert_eq!(restored.request()?, csr);
        assert!(restored.identity(&der)?.is_some());
        let other =
            rcgen::generate_simple_self_signed(vec!["localhost".into()])?.serialize_der()?;
        assert!(restored.identity(&other)?.is_none());
        drop(restored);
        let path = dir
            .path()
            .join("connect")
            .join(issuer.to_string())
            .join(if cfg!(windows) {
                "key.dpapi"
            } else {
                "key.pem"
            });
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o077, 0);
        }
        fs::write(&path, b"broken")?;
        assert!(open().is_err());
        assert_eq!(fs::read(path)?, b"broken");
        Ok(())
    }

    #[test]
    fn session_reuses_only_the_matching_machine_and_key() {
        use plist::{Dictionary, Value};
        let key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
        let der = key.to_pkcs8_der().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![]);
        params.alg = &PKCS_RSA_SHA256;
        params.key_pair = Some(KeyPair::from_der(der.as_bytes()).unwrap());
        let cert = rcgen::Certificate::from_params(params).unwrap();
        let mut fields = Dictionary::new();
        for field in ["name", "certificateId", "serialNumber", "status"] {
            fields.insert(field.into(), Value::String("test".into()));
        }
        fields.insert("statusCode".into(), Value::Integer(0.into()));
        fields.insert(
            "expirationDate".into(),
            Value::Date(std::time::UNIX_EPOCH.into()),
        );
        fields.insert("machineName".into(), Value::String("XAppSigner".into()));
        fields.insert(
            "certContent".into(),
            Value::Data(cert.serialize_der().unwrap()),
        );
        let record: Cert = plist::from_value(&Value::Dictionary(fields)).unwrap();
        assert!(
            CertificateIdentity::find_certificate(vec![record.clone()], &key, "other")
                .unwrap()
                .is_none()
        );
        let mut unrelated = record.clone();
        unrelated.cert_content = Some(plist::Data::new(
            rcgen::generate_simple_self_signed(vec!["localhost".into()])
                .unwrap()
                .serialize_der()
                .unwrap(),
        ));
        let found =
            CertificateIdentity::find_certificate(vec![unrelated, record], &key, "XAppSigner")
                .unwrap()
                .unwrap();
        let identity = CertificateIdentity::from_session_key(found, &key).unwrap();
        assert_eq!(
            identity.cert.unwrap().public_key_data().as_ref(),
            identity
                .key
                .unwrap()
                .as_key_info_signer()
                .public_key_data()
                .as_ref()
        );
    }

    #[test]
    fn import_p12_checks_password_and_key_pair() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let make = |key| {
            let leaf = p12_keystore::Certificate::from_der(&cert.serialize_der().unwrap()).unwrap();
            let chain = p12_keystore::PrivateKeyChain::new(key, vec![1u8], vec![leaf]);
            let mut store = p12_keystore::KeyStore::new();
            store.add_entry("test", p12_keystore::KeyStoreEntry::PrivateKeyChain(chain));
            store
        };
        let store = make(cert.serialize_private_key_der());
        for password in ["", "test password"] {
            let data = store.writer(password).write().unwrap();
            let id = CertificateIdentity::from_pkcs12(&data, password).unwrap();
            id.load_into_signing_settings(&mut SigningSettings::default())
                .unwrap();
            assert!(CertificateIdentity::from_pkcs12(&data, "wrong").is_err());
        }
        let invalid = make(other.serialize_private_key_der())
            .writer("")
            .write()
            .unwrap();
        assert!(CertificateIdentity::from_pkcs12(&invalid, "").is_err());
        assert!(CertificateIdentity::from_pkcs12(b"invalid", "").is_err());
    }
}
