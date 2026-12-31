use crate::Error;
use goblin::mach::{
    fat::FAT_MAGIC,
    header::{MH_MAGIC, MH_MAGIC_64},
};
use plist::Value;
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone)]
pub struct Bundle {
    bundle_dir: PathBuf,
    bundle_type: BundleType,
    info_plist_path: PathBuf,
}

impl Bundle {
    pub fn new<P: Into<PathBuf>>(bundle_path: P) -> Result<Self, Error> {
        let path = bundle_path.into();
        let info_plist_path = path.join("Info.plist");

        if !info_plist_path.exists() {
            return Err(Error::BundleInfoPlistMissing);
        }

        let bundle_type = path
            .extension()
            .and_then(|ext| ext.to_str())
            .and_then(BundleType::from_extension)
            .unwrap_or(BundleType::Unknown);

        Ok(Self {
            bundle_dir: path,
            bundle_type,
            info_plist_path,
        })
    }

    pub fn bundle_dir(&self) -> &PathBuf {
        &self.bundle_dir
    }

    pub fn bundle_type(&self) -> &BundleType {
        &self.bundle_type
    }

    pub fn collect_nested_bundles(&self) -> Result<Vec<Bundle>, Error> {
        collect_embeded_bundles_from_dir(&self.bundle_dir)
    }

    pub fn collect_bundles_sorted(&self) -> Result<Vec<Bundle>, Error> {
        let mut bundles = self.collect_nested_bundles()?;
        bundles.push(self.clone());
        bundles.sort_by_key(|b| b.bundle_dir().components().count());
        bundles.reverse();

        Ok(bundles)
    }
}

impl Bundle {
    pub fn set_info_plist_key<V: Into<Value>>(&self, key: &str, value: V) -> Result<(), Error> {
        let mut plist = Value::from_file(&self.info_plist_path)?;
        if let Some(dict) = plist.as_dictionary_mut() {
            dict.insert(key.to_string(), value.into());
        }
        plist.to_file_xml(&self.info_plist_path)?;

        Ok(())
    }

    // TODO: we need to support changing lproj infoplist strings so localized names change as well
    pub fn set_name(&self, new_name: &str) -> Result<(), Error> {
        self.set_info_plist_key("CFBundleDisplayName", new_name)?;
        self.set_info_plist_key("CFBundleName", new_name)
    }

    pub fn set_version(&self, new_version: &str) -> Result<(), Error> {
        self.set_info_plist_key("CFBundleShortVersionString", new_version)?;
        self.set_info_plist_key("CFBundleVersion", new_version)
    }

    pub fn set_matching_identifier(
        &self,
        old_identifier: &str,
        new_identifier: &str,
    ) -> Result<(), Error> {
        let mut did_change = false;
        let mut plist = Value::from_file(&self.info_plist_path)?;

        // CFBundleIdentifier
        if let Some(dict) = plist.as_dictionary_mut() {
            if let Some(Value::String(old_value)) = dict.get("CFBundleIdentifier") {
                let new_value = old_value.replace(old_identifier, new_identifier);
                if old_value != &new_value {
                    dict.insert("CFBundleIdentifier".to_string(), Value::String(new_value));
                    did_change = true;
                }
            }

            // WKCompanionAppBundleIdentifier
            if let Some(Value::String(old_value)) = dict.get("WKCompanionAppBundleIdentifier") {
                let new_value = old_value.replace(old_identifier, new_identifier);
                if old_value != &new_value {
                    dict.insert(
                        "WKCompanionAppBundleIdentifier".to_string(),
                        Value::String(new_value),
                    );
                    did_change = true;
                }
            }

            // NSExtension → NSExtensionAttributes → WKAppBundleIdentifier
            if let Some(Value::Dictionary(extension_dict)) = dict.get_mut("NSExtension")
                && let Some(Value::Dictionary(attributes)) =
                    extension_dict.get_mut("NSExtensionAttributes")
                && let Some(Value::String(old_value)) = attributes.get("WKAppBundleIdentifier")
            {
                let new_value = old_value.replace(old_identifier, new_identifier);
                if old_value != &new_value {
                    attributes.insert(
                        "WKAppBundleIdentifier".to_string(),
                        Value::String(new_value),
                    );
                    did_change = true;
                }
            }
        }

        if did_change {
            plist.to_file_xml(&self.info_plist_path)?;
        }

        Ok(())
    }
}

fn collect_embeded_bundles_from_dir(dir: &PathBuf) -> Result<Vec<Bundle>, Error> {
    let mut bundles = Vec::new();

    fn is_bundle_dir(name: &str) -> bool {
        if let Some((_, ext)) = name.rsplit_once('.') {
            BundleType::from_extension(ext).is_some()
        } else {
            false
        }
    }

    fn is_library_file(name: &str) -> bool {
        name.ends_with(".dylib") || name.ends_with(".so")
    }

    for entry in fs::read_dir(dir)? {
        let entry = entry.map_err(Error::Io)?;
        let path = entry.path();

        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            // Handle library files as bundles (even though they don't have Info.plist)
            if path.is_file()
                && is_library_file(name)
                && !path.is_symlink()
                && is_macho_dylib(&path)
            {
                // Create a pseudo-bundle for dylib files
                bundles.push(Bundle {
                    bundle_dir: path,
                    bundle_type: BundleType::Dylib,
                    info_plist_path: PathBuf::new(), // Empty for dylibs
                });
                continue;
            }

            if is_bundle_dir(name)
                && let Ok(bundle) = Bundle::new(&path)
            {
                bundles.push(bundle.clone());

                if bundle.bundle_type != BundleType::App
                    && let Ok(embedded) = bundle.collect_nested_bundles()
                {
                    bundles.extend(embedded);
                }
                continue;
            }
        }

        if path.is_dir()
            && let Ok(mut sub_bundles) = collect_embeded_bundles_from_dir(&path)
        {
            bundles.append(&mut sub_bundles);
        }
    }

    Ok(bundles)
}

fn is_macho_dylib(path: &std::path::Path) -> bool {
    use std::fs::File;
    use std::io::Read;

    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };

    let mut magic = [0u8; 4];
    if file.read_exact(&mut magic).is_err() {
        return false;
    }

    is_macho_magic(magic)
}

pub(crate) fn is_macho_magic(magic: [u8; 4]) -> bool {
    let be = u32::from_be_bytes(magic);
    let le = u32::from_le_bytes(magic);

    matches!(be, MH_MAGIC | MH_MAGIC_64 | FAT_MAGIC)
        || matches!(le, MH_MAGIC | MH_MAGIC_64 | FAT_MAGIC)
}

pub(crate) fn desktop_macho_magic(magic: [u8; 4]) -> bool {
    // FAT_MAGIC_64 in LLVM's BinaryFormat/MachO.h.
    const FAT_MAGIC_64: u32 = 0xCAFE_BABF;
    is_macho_magic(magic) || u32::from_be_bytes(magic) == FAT_MAGIC_64
}

/// Enumerate a canonical staged desktop bundle without following its symbolic links.
pub(crate) fn desktop_entries(root: &Path) -> anyhow::Result<Vec<(PathBuf, fs::FileType)>> {
    use anyhow::ensure;
    use std::path::Component;

    fn visit(
        root: &Path,
        dir: &Path,
        entries: &mut Vec<(PathBuf, fs::FileType)>,
    ) -> anyhow::Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let ty = entry.file_type()?;
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                // FILE_ATTRIBUTE_REPARSE_POINT in WinNT.h. Do not follow junctions
                // or other reparse points as ordinary bundle directories.
                const REPARSE_POINT: u32 = 0x400;
                ensure!(
                    ty.is_symlink()
                        || fs::symlink_metadata(&path)?.file_attributes() & REPARSE_POINT == 0,
                    "Unsupported bundle reparse point {}",
                    path.display()
                );
            }
            if ty.is_symlink() {
                let target = fs::read_link(&path)?;
                let mut depth = dir.strip_prefix(root)?.components().count();
                for component in target.components() {
                    match component {
                        Component::Normal(_) => depth += 1,
                        Component::CurDir => (),
                        Component::ParentDir if depth > 0 => depth -= 1,
                        _ => anyhow::bail!(
                            "Bundle symlink escapes the application: {}",
                            path.display()
                        ),
                    }
                }
                ensure!(
                    path.canonicalize()?.starts_with(root),
                    "Bundle symlink escapes the application: {}",
                    path.display()
                );
            } else if ty.is_dir() {
                visit(root, &path, entries)?;
            } else {
                ensure!(ty.is_file(), "Unsupported bundle entry {}", path.display());
            }
            entries.push((path, ty));
        }
        Ok(())
    }
    let mut entries = Vec::new();
    visit(root, root, &mut entries)?;
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

#[derive(Debug, Clone, PartialEq)]
pub enum BundleType {
    App,
    AppExtension,
    XCTest,
    Framework,
    Dylib,
    Unknown,
}

impl BundleType {
    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext {
            "app" => Some(BundleType::App),
            "appex" => Some(BundleType::AppExtension),
            "xctest" => Some(BundleType::XCTest),
            "framework" => Some(BundleType::Framework),
            "dylib" => Some(BundleType::Dylib),
            _ => Some(BundleType::Unknown),
        }
    }

    /// Returns true if this bundle type should be signed with entitlements
    pub fn should_have_entitlements(&self) -> bool {
        matches!(self, BundleType::App | BundleType::AppExtension)
    }

    /// Returns true if this bundle type should be code signed
    pub fn should_be_signed(&self) -> bool {
        !matches!(self, BundleType::Unknown)
    }
}

#[test]
fn xctest_is_signed_without_an_app_profile() {
    let kind = BundleType::from_extension("xctest").unwrap();
    assert!(kind.should_be_signed());
    assert!(!kind.should_have_entitlements());
}

pub trait PlistInfoTrait {
    fn plist_string(&self, key: &str) -> Result<Option<String>, plist::Error>;

    fn get_name(&self) -> Option<String> {
        self.plist_string("CFBundleDisplayName")
            .ok()?
            .or_else(|| self.get_bundle_name())
            .or_else(|| self.get_executable())
    }

    fn get_executable(&self) -> Option<String> {
        self.plist_string("CFBundleExecutable").ok()?
    }

    fn get_bundle_identifier(&self) -> Option<String> {
        self.plist_string("CFBundleIdentifier").ok()?
    }

    fn get_bundle_name(&self) -> Option<String> {
        self.plist_string("CFBundleName").ok()?
    }

    fn get_version(&self) -> Option<String> {
        self.plist_string("CFBundleShortVersionString").ok()?
    }

    fn get_build_version(&self) -> Option<String> {
        self.plist_string("CFBundleVersion").ok()?
    }
}

impl PlistInfoTrait for Bundle {
    fn plist_string(&self, key: &str) -> Result<Option<String>, plist::Error> {
        let plist = Value::from_file(&self.info_plist_path)?;
        Ok(plist
            .as_dictionary()
            .and_then(|dict| dict.get(key))
            .and_then(Value::as_string)
            .map(str::to_owned))
    }
}

pub async fn copy_dir_recursively(src: &Path, dst: &Path) -> Result<(), Error> {
    use tokio::fs;

    fs::create_dir_all(dst).await?;
    let mut entries = fs::read_dir(src).await?;

    while let Some(entry) = entries.next_entry().await? {
        let file_type = entry.file_type().await?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());

        if file_type.is_symlink() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::symlink;
                let target = fs::read_link(&src_path).await?;
                symlink(&target, &dst_path)?;
            }
        } else if file_type.is_dir() {
            Box::pin(copy_dir_recursively(&src_path, &dst_path)).await?;
        } else if file_type.is_file() {
            fs::copy(&src_path, &dst_path).await?;
        }
    }

    Ok(())
}
