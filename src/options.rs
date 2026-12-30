use std::path::PathBuf;

/// Settings for the signer process.
#[derive(Clone, Debug, Default)]
pub struct SignerOptions {
    /// Require exact host and extension profiles and preserve original App Groups.
    pub preserve_capabilities: bool,
    /// Custom app name override.
    pub custom_name: Option<String>,
    /// Custom bundle identifier override.
    pub custom_identifier: Option<String>,
    /// Custom version override.
    pub custom_version: Option<String>,
    pub custom_icon: Option<PathBuf>,
    pub support_file_sharing: bool,
    /// Mode.
    pub mode: SignerMode,
    /// Tweaks to apply before signing.
    pub tweaks: Option<Vec<PathBuf>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SignerMode {
    #[default]
    Pem,
    Adhoc,
    None,
}

impl std::fmt::Display for SignerMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignerMode::Pem => write!(f, "Apple ID"),
            SignerMode::Adhoc => write!(f, "Adhoc"),
            SignerMode::None => f.write_str(crate::tr!("No Modify")),
        }
    }
}
