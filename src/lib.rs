//! Signing and provisioning for Apple applications.
#[cfg(not(any(windows, target_os = "linux")))]
compile_error!("XApp Signer supports Windows and Linux hosts only.");

pub use xlocale::tr;
pub mod auth;
mod bundle;
mod certificate;
mod cgbi;
pub mod developer;
mod device;
mod macho;
mod macos;
mod options;
mod package;
mod provision;
mod signer;
mod signing;
mod tweak;

pub use bundle::{Bundle, BundleType, PlistInfoTrait, copy_dir_recursively};
pub use certificate::{CertificateIdentity, DevelopmentKey};
pub use device::Device;
pub use macho::{MachO, MachOExt};
pub use macos::{MacSigningOptions, sign_macos_app, verify_macos_app};
pub use options::{SignerMode, SignerOptions};
pub use package::{Package, archive_macos_app};
pub use provision::MobileProvision;
pub use signer::Signer;
pub use signing::SigningError;
pub use tweak::Tweak;

use apple_codesign::{SettingsScope, SigningSettings, UnifiedSigner};
pub use omnisette::AnisetteConfiguration;
pub use signing::client;
use std::{
    env, fs,
    path::{Path, PathBuf},
};

/// Resolve the data path without creating it, for read-only preferences.
pub fn data_directory() -> anyhow::Result<PathBuf> {
    let base = if cfg!(windows) {
        PathBuf::from(env::var("LOCALAPPDATA")?)
    } else if let Some(dir) = env::var_os("XDG_CONFIG_HOME").filter(|p| Path::new(p).is_absolute())
    {
        PathBuf::from(dir)
    } else {
        Path::new(&env::var("HOME")?).join(".config")
    };
    anyhow::ensure!(
        base.is_absolute(),
        crate::tr!("Configura una cartella utente assoluta.")
    );
    Ok(base.join("XAppSigner"))
}

pub fn get_data_path() -> anyhow::Result<PathBuf> {
    let dir = data_directory()?;
    #[cfg(windows)]
    fs::create_dir_all(&dir)?;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        let metadata = dir.symlink_metadata()?;
        anyhow::ensure!(
            metadata.is_dir(),
            crate::tr!("Usa una cartella dati XAppSigner senza collegamenti simbolici.")
        );
        if metadata.permissions().mode() & 0o077 != 0 {
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(dir)
}

use thiserror::Error as ThisError;
#[derive(Debug, ThisError)]
pub enum Error {
    #[error("{}", crate::tr!("Info.plist not found"))]
    BundleInfoPlistMissing,
    // Device
    #[error("{kind}: {0}", kind = crate::tr!("Bundle failed to rename, make sure its available"))]
    BundleFailedToCopy(String),
    // Tweak
    #[error("{}", crate::tr!("Invalid tweak file path"))]
    TweakInvalidPath,
    #[error("{kind}: {0}", kind = crate::tr!("Tweak extraction failed"))]
    TweakExtractionFailed(String),
    #[error("{kind}: {0}", kind = crate::tr!("Unsupported file type"))]
    UnsupportedFileType(String),

    #[error("{kind}: {0}", kind = crate::tr!("Zip error"))]
    Zip(#[from] zip::result::ZipError),
    #[error("{}", crate::tr!("Info.plist not found"))]
    PackageInfoPlistMissing,
    #[error("{kind}: {0}", kind = crate::tr!("I/O error"))]
    Io(#[from] std::io::Error),
    #[error("{kind}: {0}", kind = crate::tr!("Plist error"))]
    Plist(#[from] plist::Error),
    #[error("{kind}: {0}", kind = crate::tr!("Signing error"))]
    Signing(#[from] SigningError),
    #[error("{kind}: {0}", kind = crate::tr!("Idevice error"))]
    Idevice(#[from] idevice::IdeviceError),
    #[error("{kind}: {0}", kind = crate::tr!("Codesign error"))]
    Codesign(#[from] apple_codesign::AppleCodesignError),
    #[error("{kind}: {0}", kind = crate::tr!("Other error"))]
    Other(String),
    #[error("{kind}: {0}", kind = crate::tr!("Image error"))]
    Image(#[from] image::ImageError),
}
