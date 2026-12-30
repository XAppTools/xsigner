//! Local Apple libraries. Only the pinned pair for the host ABI is loaded.
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, Write},
    path::Path,
};

const SOURCE: &str = "https://apps.mzstatic.com/content/android-apple-music-apk/applemusic.apk";
const NAMES: [&str; 2] = ["libCoreADI.so", "libstoreservicescore.so"];
#[cfg(target_arch = "aarch64")]
const HOST: (&str, [&str; 2]) = (
    "arm64-v8a",
    [
        "9D5B557CF3FAF88C34C394AB2CD7FC1A3B4ACF3AED51F28CD0BC093858107C22",
        "BD335E6963BA5AE2F5BABCA613435AD56D2660A9AEE37DF35F876C458D105CE4",
    ],
);
#[cfg(target_arch = "x86_64")]
const HOST: (&str, [&str; 2]) = (
    "x86_64",
    [
        "ECE4FFA6BBE4239E8F0D4714DA57E62CE5E3C581D19553A83D78AC897783B905",
        "D8BE230DF34C0044758D43E33A8DABD3236B9A4258C4D48CB366911224D52F68",
    ],
);

fn verified(reader: impl Read, expected: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(4 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= 4 * 1024 * 1024 && hex::encode_upper(Sha256::digest(&bytes)) == expected,
        crate::tr!(
            "Libreria Apple non riconosciuta. Verifica la versione del pacchetto e aggiorna XAppStudio."
        )
    );
    Ok(bytes)
}

pub fn ready(root: &Path) -> Result<bool> {
    let dir = root.join("lib").join(HOST.0);
    let mut complete = true;
    for (name, hash) in NAMES.into_iter().zip(HOST.1) {
        let path = dir.join(name);
        if path.try_exists()? {
            verified(File::open(&path)?, hash).with_context(|| path.display().to_string())?;
        } else {
            complete = false;
        }
    }
    Ok(complete)
}

pub fn install(root: &Path, source: impl Read + Seek) -> Result<()> {
    let mut archive = zip::ZipArchive::new(source)?;
    let dir = root.join("lib").join(HOST.0);
    let mut files = Vec::new();
    for (name, hash) in NAMES.into_iter().zip(HOST.1) {
        let entry = format!("lib/{}/{name}", HOST.0);
        files.push((
            dir.join(name),
            verified(archive.by_name(&entry)?, hash).with_context(|| entry)?,
        ));
    }
    std::fs::create_dir_all(&dir)?;
    for (path, bytes) in files {
        if path.try_exists()? {
            continue;
        }
        let mut file = tempfile::NamedTempFile::new_in(&dir)?;
        file.write_all(&bytes)?;
        file.flush()?;
        if let Err(e) = file.persist_noclobber(path)
            && e.error.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(e.error.into());
        }
    }
    ensure!(
        ready(root)?,
        crate::tr!("Installazione Anisette incompleta")
    );
    Ok(())
}

pub(super) async fn prepare(root: &Path) -> Result<()> {
    if ready(root)? {
        return Ok(());
    }
    anyhow::ensure!(
        crate::auth::transport::DIAGNOSTIC.try_with(|_| ()).is_err(),
        crate::tr!("Diagnosi sospesa. Provider locale assente.")
    );
    log::info!(
        "{}",
        crate::tr!(
            "Download delle librerie Anisette da Apple. In alternativa usa xapp-signer anisette --apk <file>."
        )
    );
    let client = reqwest::Client::builder();
    #[cfg(windows)]
    let client = client.tls_backend_native();
    let mut response = client
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(420))
        .build()?
        .get(SOURCE)
        .send()
        .await?
        .error_for_status()?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        crate::tr!("Download Apple non disponibile ({})", response.status())
    );
    let mut file = tempfile::tempfile_in(root)?;
    let mut size = 0;
    while let Some(chunk) = response.chunk().await? {
        size += chunk.len();
        ensure!(
            size <= 350 * 1024 * 1024,
            crate::tr!("Pacchetto Apple troppo grande")
        );
        file.write_all(&chunk)?;
    }
    file.rewind()?;
    install(root, file)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_modified_libraries_and_incomplete_packages() {
        let root = tempfile::tempdir().unwrap();
        assert!(!ready(root.path()).unwrap());
        let dir = root.path().join("lib").join(HOST.0);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(NAMES[1]);
        std::fs::write(&path, b"invalid").unwrap();
        assert!(ready(root.path()).is_err());
        assert!(install(root.path(), std::io::Cursor::new(b"bad zip")).is_err());
        assert_eq!(std::fs::read(path).unwrap(), b"invalid");
        assert!(!dir.join(NAMES[0]).exists());
    }
}
