use std::{
    env,
    path::{Path, PathBuf},
};

use crate::MachO;
use uuid::Uuid;

use crate::{Bundle, Error, PlistInfoTrait, copy_dir_recursively};

const ELLEKIT_BYTES: &[u8] = include_bytes!("./ellekit.deb");

pub struct Tweak {
    path: PathBuf,
    app_bundle: PathBuf,
    stage_dir: PathBuf,
}

impl Tweak {
    pub async fn install_ellekit(app_bundle: &Bundle) -> Result<(), Error> {
        let stage_dir = env::temp_dir().join(format!("xapp_ellekit_{}", Uuid::new_v4()));
        tokio::fs::create_dir_all(&stage_dir).await?;

        let deb_path = stage_dir.join("ellekit.deb");
        tokio::fs::write(&deb_path, ELLEKIT_BYTES).await?;

        let tweak = Tweak::new(&deb_path, app_bundle).await?;
        let result = tweak.apply().await;
        tokio::fs::remove_dir_all(&stage_dir).await?;
        result
    }

    pub async fn new<P: AsRef<Path>>(tweak_path: P, app_bundle: &Bundle) -> Result<Self, Error> {
        let path = tweak_path.as_ref();
        if !path.exists() {
            return Err(Error::TweakInvalidPath);
        }

        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(Error::TweakInvalidPath)?;

        if !file_name.ends_with(".deb")
            && !file_name.ends_with(".dylib")
            && !file_name.ends_with(".framework")
            && !file_name.ends_with(".bundle")
            && !file_name.ends_with(".appex")
        {
            return Err(Error::UnsupportedFileType(file_name.to_string()));
        }

        let stage_dir = env::temp_dir().join(format!("xapp_tweak_{}", Uuid::new_v4()));
        tokio::fs::create_dir_all(&stage_dir).await?;

        Ok(Self {
            path: path.to_path_buf(),
            app_bundle: app_bundle.bundle_dir().clone(),
            stage_dir,
        })
    }

    pub async fn apply(&self) -> Result<(), Error> {
        let file_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(Error::TweakInvalidPath)?;

        let result = if file_name.ends_with(".deb") {
            self.install_deb().await
        } else if file_name.ends_with(".framework") {
            self.install_framework(&self.path).await
        } else if file_name.ends_with(".bundle") {
            self.install_bundle(&self.path).await
        } else if file_name.ends_with(".appex") {
            self.install_appex(&self.path).await
        } else {
            self.install_dylib(&self.path).await
        };
        tokio::fs::remove_dir_all(&self.stage_dir).await?;
        result
    }

    async fn install_deb(&self) -> Result<(), Error> {
        use decompress::ExtractOpts;

        let extract_dir = self.stage_dir.join("deb_contents");
        tokio::fs::create_dir_all(&extract_dir).await?;

        let ar_extract_dir = self.stage_dir.join("ar_contents");
        tokio::fs::create_dir_all(&ar_extract_dir).await?;

        let ar_path_sync = self.path.clone();
        let ar_extract_dir_sync = ar_extract_dir.clone();

        tokio::task::spawn_blocking(move || {
            decompress::decompress(
                &ar_path_sync,
                &ar_extract_dir_sync,
                &ExtractOpts {
                    strip: 0,
                    detect_content: false,
                    filter: Box::new(|_: &std::path::Path| true),
                    map: Box::new(|p| std::borrow::Cow::Borrowed(p)),
                },
            )
        })
        .await
        .ok()
        .and_then(|r| r.ok())
        .ok_or_else(|| {
            Error::TweakExtractionFailed(crate::tr!("Failed to extract .ar archive").to_string())
        })?;

        for archive_name in [
            "data.tar.lzma",
            "data.tar.gz",
            "data.tar.xz",
            "data.tar.bz2",
            "data.tar",
        ] {
            let data_path = ar_extract_dir.join(archive_name);
            if data_path.exists() {
                let extract_dir_sync = extract_dir.clone();
                let data_path_sync = data_path.clone();

                tokio::task::spawn_blocking(move || {
                    decompress::decompress(
                        &data_path_sync,
                        &extract_dir_sync,
                        &ExtractOpts {
                            strip: 0,
                            detect_content: false,
                            filter: Box::new(|_: &std::path::Path| true),
                            map: Box::new(|p| std::borrow::Cow::Borrowed(p)),
                        },
                    )
                })
                .await
                .map_err(|e| {
                    Error::TweakExtractionFailed(crate::tr!("Failed to extract data.tar: {}", e))
                })?
                .map_err(|e| {
                    Error::TweakExtractionFailed(crate::tr!("Failed to extract data.tar: {}", e))
                })?;

                break;
            }
        }

        self.scan_and_install(&extract_dir).await
    }

    async fn scan_and_install(&self, root: &Path) -> Result<(), Error> {
        let search_paths = [
            "Library/MobileSubstrate/DynamicLibraries",
            "usr/lib",
            "Library/Frameworks",
            "Library/Application Support",
            "var/jb/Library/MobileSubstrate/DynamicLibraries",
            "var/jb/usr/lib",
            "var/jb/Library/Frameworks",
            "var/jb/Library/Application Support",
        ];

        for search_path in search_paths {
            let dir = root.join(search_path);
            if dir.exists() {
                self.scan_directory(&dir).await?;
            }
        }

        Ok(())
    }

    async fn scan_directory(&self, dir: &Path) -> Result<(), Error> {
        let mut entries = tokio::fs::read_dir(dir).await?;

        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            let metadata = tokio::fs::symlink_metadata(&path).await?;

            if metadata.is_symlink() {
                continue;
            }

            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if path.is_file() && name.ends_with(".dylib") {
                    self.install_dylib(&path).await?;
                } else if path.is_dir() {
                    if name.ends_with(".framework") {
                        self.install_framework(&path).await?;
                    } else if name.ends_with(".bundle") {
                        self.install_bundle(&path).await?;
                    } else if name.ends_with(".appex") {
                        self.install_appex(&path).await?;
                    } else {
                        Box::pin(self.scan_directory(&path)).await?;
                    }
                }
            }
        }

        Ok(())
    }

    async fn install_dylib(&self, dylib_path: &Path) -> Result<(), Error> {
        let frameworks_dir = self.app_bundle.join("Frameworks");
        tokio::fs::create_dir_all(&frameworks_dir).await?;

        let dylib_name = dylib_path.file_name().ok_or(Error::TweakInvalidPath)?;
        let dest = frameworks_dir.join(dylib_name);

        tokio::fs::copy(dylib_path, &dest).await?;

        Self::patch_cydiasubstrate(&dest)?;
        self.inject_dylib(&dest, false)
    }

    async fn install_framework(&self, framework_path: &Path) -> Result<(), Error> {
        let frameworks_dir = self.app_bundle.join("Frameworks");
        tokio::fs::create_dir_all(&frameworks_dir).await?;

        let framework_name = framework_path.file_name().ok_or(Error::TweakInvalidPath)?;
        let dest = frameworks_dir.join(framework_name);

        let exec_name = Bundle::new(framework_path)?
            .get_executable()
            .filter(|name| {
                Path::new(name).file_name() == Some(name.as_ref()) && !name.contains(':')
            })
            .ok_or_else(|| {
                Error::Other(crate::tr!(
                    "Invalid CFBundleExecutable in {}",
                    framework_path.display()
                ))
            })?;
        copy_dir_recursively(framework_path, &dest).await?;
        let exec_path = dest.join(exec_name);
        if !exec_path.is_file() || exec_path.is_symlink() {
            return Err(Error::Other(crate::tr!(
                "Missing framework executable: {}",
                exec_path.display()
            )));
        }
        Self::patch_cydiasubstrate(&exec_path)?;
        self.inject_dylib(&exec_path, true)
    }

    async fn install_bundle(&self, bundle_path: &Path) -> Result<(), Error> {
        let bundle_name = bundle_path.file_name().ok_or(Error::TweakInvalidPath)?;
        let dest = self.app_bundle.join(bundle_name);

        copy_dir_recursively(bundle_path, &dest).await
    }

    async fn install_appex(&self, appex_path: &Path) -> Result<(), Error> {
        let plugins_dir = self.app_bundle.join("PlugIns");
        tokio::fs::create_dir_all(&plugins_dir).await?;

        let appex_name = appex_path.file_name().ok_or(Error::TweakInvalidPath)?;
        let dest = plugins_dir.join(appex_name);

        copy_dir_recursively(appex_path, &dest).await
    }

    fn inject_dylib(&self, dylib_path: &Path, is_framework: bool) -> Result<(), Error> {
        let bundle = Bundle::new(&self.app_bundle)?;
        let executable_name = bundle
            .get_executable()
            .ok_or(Error::BundleInfoPlistMissing)?;

        let executable_path = self.app_bundle.join(&executable_name);
        if !executable_path.exists() {
            return Err(Error::BundleInfoPlistMissing);
        }

        let file_name = dylib_path
            .file_name()
            .and_then(|f| f.to_str())
            .ok_or(Error::TweakInvalidPath)?;
        let inject_path = if is_framework {
            let framework = dylib_path
                .parent()
                .and_then(Path::file_name)
                .and_then(|f| f.to_str())
                .ok_or(Error::TweakInvalidPath)?;
            format!("@rpath/{framework}/{file_name}")
        } else {
            format!("@rpath/{file_name}")
        };

        let mut macho = MachO::new(&executable_path)?;
        macho.add_dylib(&inject_path)?;

        Ok(())
    }

    fn patch_cydiasubstrate(binary_path: &Path) -> Result<(), Error> {
        let mut macho = MachO::new(binary_path)?;
        if !macho.macho_file().iter_macho().any(|slice| {
            slice.macho.header.cputype == goblin::mach::cputype::CPU_TYPE_ARM64
                && slice.macho.header.filetype == goblin::mach::header::MH_DYLIB
        }) {
            return Err(Error::Other(crate::tr!(
                "Expected an ARM64 dynamic library: {}",
                binary_path.display()
            )));
        }
        macho.replace_dylib(
            "/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate",
            "@rpath/CydiaSubstrate.framework/CydiaSubstrate",
        )?;
        Ok(())
    }
}

#[cfg(test)]
#[tokio::test]
async fn nested_tweak_packages_keep_their_contents_and_destinations() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let app = root.join("Host.app");
    let nested = root.join("var/jb/Library/Application Support/Example");
    let tweak = Tweak {
        path: root.join("Example.deb"),
        app_bundle: app.clone(),
        stage_dir: root.to_owned(),
    };
    for package in ["Resources.bundle", "Widget.appex"] {
        let path = nested.join(package);
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join("item"), package).unwrap();
    }

    tweak.scan_and_install(root).await.unwrap();

    for path in ["Resources.bundle", "PlugIns/Widget.appex"] {
        let package = app.join(path);
        assert_eq!(
            std::fs::read_to_string(package.join("item")).unwrap(),
            package.file_name().unwrap().to_str().unwrap()
        );
    }
}
