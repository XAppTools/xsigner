//! Re-sign a disposable macOS fixture and export its verified bundle.
use anyhow::{Context, Result, ensure};
use std::path::PathBuf;
use xsigner::{MacSigningOptions, archive_macos_app, sign_macos_app, verify_macos_app};

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let app = PathBuf::from(args.next().context("Supply a disposable .app bundle")?);
    let output = PathBuf::from(args.next().context("Supply a new .zip output")?);
    ensure!(args.next().is_none(), "Expected APP and OUTPUT only");
    sign_macos_app(&app, &MacSigningOptions::default())?;
    verify_macos_app(&app)?;
    archive_macos_app(&app, &output)
}
