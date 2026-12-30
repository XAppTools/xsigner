use super::{Bundle, PlistInfoTrait};
use crate::{Error, cgbi};
use plist::Dictionary;
use std::path::{Path, PathBuf};
use std::{env, fs, io::Read};
use uuid::Uuid;
use zip::ZipArchive;
use zip::write::FileOptions;

#[derive(Debug, Clone)]
pub struct Package {
    package_file: PathBuf,
    stage_dir: PathBuf,
    stage_payload_dir: PathBuf,
    info_plist_dictionary: Dictionary,
    pub app_icon_data: Option<Vec<u8>>,
}

impl Package {
    pub fn new(package_file: PathBuf) -> Result<Self, Error> {
        let stage_dir = env::temp_dir().join(format!("xapp_stage_{}", Uuid::new_v4()));
        fs::create_dir(&stage_dir)?;
        let result = Self::stage(package_file, &stage_dir);
        if result.is_err()
            && let Err(e) = fs::remove_dir_all(&stage_dir)
        {
            log::warn!("{}", crate::tr!("Failed to clean up invalid IPA: {e}",));
        }
        result
    }

    fn stage(package_file: PathBuf, stage_dir: &Path) -> Result<Self, Error> {
        let out_package_file = stage_dir.join("stage.ipa");
        fs::copy(&package_file, &out_package_file)?;

        let file = fs::File::open(&out_package_file)?;
        let mut archive = ZipArchive::new(file)?;
        let info_plist_path = (0..archive.len())
            .find_map(|i| {
                let entry = archive.by_index(i).ok()?;
                let name = entry.name();
                (name.starts_with("Payload/")
                    && name.ends_with("/Info.plist")
                    && name.matches('/').count() == 2)
                    .then(|| name.to_owned())
            })
            .ok_or(Error::PackageInfoPlistMissing)?;

        let info_plist_dictionary =
            Self::get_info_plist_from_archive(&out_package_file, &info_plist_path)?;
        let app_icon_data = Self::extract_icon_from_archive(
            &out_package_file,
            info_plist_path.trim_end_matches("/Info.plist"),
            &info_plist_dictionary,
        );

        Ok(Self {
            package_file: out_package_file,
            stage_dir: stage_dir.to_owned(),
            stage_payload_dir: stage_dir.join("Payload"),
            info_plist_dictionary,
            app_icon_data,
        })
    }

    pub fn package_file(&self) -> &PathBuf {
        &self.package_file
    }

    fn get_info_plist_from_archive(
        archive_path: &Path,
        info_plist_path: &str,
    ) -> Result<Dictionary, Error> {
        let file = fs::File::open(archive_path)?;
        let mut archive = ZipArchive::new(file)?;

        let mut plist_file = archive.by_name(info_plist_path)?;
        let mut plist_data = Vec::new();
        plist_file.read_to_end(&mut plist_data)?;

        Ok(plist::from_bytes(&plist_data)?)
    }

    fn extract_icon_from_archive(
        archive_path: &Path,
        app_prefix: &str,
        plist: &Dictionary,
    ) -> Option<Vec<u8>> {
        // Collects all candidate icon base names from the plist, in order of preference.
        // CFBundleIcons (iPhone) takes priority, fall back to CFBundleIcons~ipad, then
        // top-level CFBundleIconFiles.
        let mut icon_names: Vec<String> = Vec::new();

        let primary_from = |d: &Dictionary| -> Vec<String> {
            d.get("CFBundlePrimaryIcon")
                .and_then(|v| v.as_dictionary())
                .and_then(|d| d.get("CFBundleIconFiles"))
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_string())
                        .map(|s| s.to_string())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        };

        if let Some(d) = plist.get("CFBundleIcons").and_then(|v| v.as_dictionary()) {
            icon_names.extend(primary_from(d));
        }
        if let Some(d) = plist
            .get("CFBundleIcons~ipad")
            .and_then(|v| v.as_dictionary())
        {
            for n in primary_from(d) {
                if !icon_names.contains(&n) {
                    icon_names.push(n);
                }
            }
        }
        if let Some(arr) = plist.get("CFBundleIconFiles").and_then(|v| v.as_array()) {
            for n in arr
                .iter()
                .filter_map(|v| v.as_string())
                .map(|s| s.to_string())
            {
                if !icon_names.contains(&n) {
                    icon_names.push(n);
                }
            }
        }

        if icon_names.is_empty() {
            return None;
        }

        let file = fs::File::open(archive_path).ok()?;
        let mut archive = ZipArchive::new(file).ok()?;

        let suffixes = ["@3x.png", "@2x.png", "@1x.png", ".png"];

        for name in &icon_names {
            for suffix in &suffixes {
                let candidate = format!("{app_prefix}/{name}{suffix}");
                if let Ok(mut entry) = archive.by_name(&candidate) {
                    let mut data = Vec::new();
                    if entry.read_to_end(&mut data).is_ok() && !data.is_empty() {
                        return Some(cgbi::normalize(data));
                    }
                }
            }
        }

        None
    }

    pub fn get_package_bundle(&self) -> Result<Bundle, Error> {
        let file = fs::File::open(&self.package_file)?;
        let mut archive = ZipArchive::new(file)?;
        let mut apps = std::collections::HashSet::new();
        for index in 0..archive.len() {
            let item = archive.by_index(index)?;
            if let Some(dir) = item
                .name()
                .strip_prefix("Payload/")
                .and_then(|s| s.split('/').next())
                && dir.ends_with(".app")
            {
                apps.insert(dir.to_owned());
            }
            if item.enclosed_name().is_none()
                || item.is_symlink()
                || item.name().contains(['\\', ':'])
                || item.name().split('/').any(|p| p == "..")
            {
                return Err(Error::Other(crate::tr!("Unsafe IPA entry").into()));
            }
        }
        if apps.len() != 1 {
            return Err(Error::Other(
                crate::tr!("Expected exactly one app in Payload").into(),
            ));
        }
        archive.extract(&self.stage_dir)?;

        let app_dir = fs::read_dir(&self.stage_payload_dir)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .find(|p| p.is_dir() && p.extension().and_then(|e| e.to_str()) == Some("app"))
            .ok_or_else(|| Error::PackageInfoPlistMissing)?;

        Bundle::new(app_dir)
    }

    pub fn get_archive_based_on_path(&self, path: &PathBuf) -> Result<PathBuf, Error> {
        if path.is_dir() {
            Self::archive_payload(&self.stage_dir)
        } else {
            Ok(self.package_file.clone())
        }
    }

    /// Package a fresh Payload directory created by a local build or re-signing.
    pub fn archive_payload(stage_dir: &std::path::Path) -> Result<PathBuf, Error> {
        let zip_file_path = stage_dir.join("resigned.ipa");
        let file = fs::File::create_new(&zip_file_path)?;
        let mut zip = zip::ZipWriter::new(file);
        let options = FileOptions::default().compression_method(zip::CompressionMethod::Deflated);

        let payload_dir = stage_dir.join("Payload");

        fn add_dir_to_zip(
            zip: &mut zip::ZipWriter<fs::File>,
            path: &PathBuf,
            prefix: &std::path::Path,
            options: &FileOptions<'_, zip::write::ExtendedFileOptions>,
        ) -> Result<(), Error> {
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                let entry_path = entry.path();
                if entry.file_type()?.is_symlink() {
                    return Err(Error::Other(
                        crate::tr!("Links are not supported in a device bundle").into(),
                    ));
                }
                let name = entry_path
                    .strip_prefix(prefix)
                    .map_err(|_| Error::PackageInfoPlistMissing)?
                    .to_string_lossy()
                    .replace('\\', "/");

                if entry_path.is_file() {
                    use std::io::BufRead;
                    let mut f = std::io::BufReader::new(fs::File::open(&entry_path)?);
                    // Windows does not supply POSIX mode bits for the iOS installer.
                    let executable = f
                        .fill_buf()?
                        .first_chunk::<4>()
                        .is_some_and(|magic| crate::bundle::is_macho_magic(*magic));
                    let mode = if executable { 0o755 } else { 0o644 };
                    zip.start_file(&name, options.clone().unix_permissions(mode))?;
                    std::io::copy(&mut f, zip)?;
                } else if entry_path.is_dir() {
                    zip.add_directory(&name, options.clone())?;
                    add_dir_to_zip(zip, &entry_path, prefix, options)?;
                }
            }
            Ok(())
        }

        add_dir_to_zip(&mut zip, &payload_dir, stage_dir, &options)?;
        zip.finish()?;

        Ok(zip_file_path)
    }

    pub fn remove_package_stage(&self) {
        if let Err(e) = fs::remove_dir_all(&self.stage_dir) {
            log::warn!(
                "{}",
                crate::tr!(
                    "Cannot remove staging directory {}: {e}",
                    self.stage_dir.display()
                )
            );
        }
    }
}

impl PlistInfoTrait for Package {
    fn plist_string(&self, key: &str) -> Result<Option<String>, plist::Error> {
        Ok(self
            .info_plist_dictionary
            .get(key)
            .and_then(plist::Value::as_string)
            .map(str::to_owned))
    }
}
