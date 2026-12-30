use futures::{StreamExt, TryStreamExt, stream};
use plist::Value;
use std::sync::Arc;

use crate::{
    CertificateIdentity, MobileProvision, SettingsScope, SigningSettings, UnifiedSigner,
    developer::DeveloperSession,
};

use crate::{Bundle, BundleType, Error, PlistInfoTrait, SignerMode, SignerOptions};

pub struct Signer {
    certificate: Option<CertificateIdentity>,
    pub options: SignerOptions,
    pub provisioning_files: Vec<MobileProvision>,
}

impl Signer {
    pub fn new(certificate: Option<CertificateIdentity>, options: SignerOptions) -> Self {
        Self {
            certificate,
            options,
            provisioning_files: Vec::new(),
        }
    }

    pub async fn modify_bundle(
        &mut self,
        bundle: &Bundle,
        team_id: &Option<String>,
    ) -> Result<(), Error> {
        if self.options.mode == SignerMode::None {
            return Ok(());
        }

        let bundles = bundle
            .collect_bundles_sorted()?
            .into_iter()
            .filter(|b| b.bundle_type().should_have_entitlements())
            .collect::<Vec<_>>();

        if let Some(new_name) = self.options.custom_name.as_ref() {
            bundle.set_name(new_name)?;
        }

        if let Some(new_version) = self.options.custom_version.as_ref() {
            bundle.set_version(new_version)?;
        }

        if self.options.support_file_sharing {
            bundle.set_info_plist_key("UIFileSharingEnabled", true)?;
            bundle.set_info_plist_key("LSSupportsOpeningDocumentsInPlace", true)?;
            bundle.set_info_plist_key("UISupportsDocumentBrowser", true)?;
        }

        let identifier = bundle.get_bundle_identifier();

        if self.options.mode != SignerMode::Adhoc
            && self.options.custom_identifier.is_none()
            && let (Some(identifier), Some(team_id)) = (identifier.as_ref(), team_id.as_ref())
        {
            self.options.custom_identifier = Some(format!("{identifier}.{team_id}"));
        }

        if let Some(new_identifier) = self.options.custom_identifier.as_ref()
            && let Some(orig_identifier) = identifier
        {
            for embedded_bundle in &bundles {
                embedded_bundle.set_matching_identifier(&orig_identifier, new_identifier)?;
            }
        }

        if let Some(custom_icon) = &self.options.custom_icon {
            let image_sizes: &[(&str, u32)] = &[
                ("FRIcon60x60@2x.png", 120),
                ("FRIcon60x60@3x.png", 180),
                ("FRIcon76x76@2x~ipad.png", 152),
            ];

            let img = image::open(custom_icon)?;

            for &(file_name, size) in image_sizes {
                let filled = img.resize_to_fill(size, size, image::imageops::FilterType::Lanczos3);

                let out_path = bundle.bundle_dir().join(file_name);
                filled.save_with_format(&out_path, image::ImageFormat::Png)?;
            }

            let cf_bundle_icons = Value::Dictionary({
                let mut primary = plist::Dictionary::new();
                primary.insert(
                    "CFBundleIconFiles".to_string(),
                    Value::Array(vec![Value::String("FRIcon60x60".to_string())]),
                );
                primary.insert(
                    "CFBundleIconName".to_string(),
                    Value::String("FRIcon".to_string()),
                );
                let mut d = plist::Dictionary::new();
                d.insert(
                    "CFBundlePrimaryIcon".to_string(),
                    Value::Dictionary(primary),
                );
                d
            });

            let cf_bundle_icons_ipad = Value::Dictionary({
                let mut primary = plist::Dictionary::new();
                primary.insert(
                    "CFBundleIconFiles".to_string(),
                    Value::Array(vec![
                        Value::String("FRIcon60x60".to_string()),
                        Value::String("FRIcon76x76".to_string()),
                    ]),
                );
                primary.insert(
                    "CFBundleIconName".to_string(),
                    Value::String("FRIcon".to_string()),
                );
                let mut d = plist::Dictionary::new();
                d.insert(
                    "CFBundlePrimaryIcon".to_string(),
                    Value::Dictionary(primary),
                );
                d
            });

            bundle.set_info_plist_key("CFBundleIcons", cf_bundle_icons)?;
            bundle.set_info_plist_key("CFBundleIcons~ipad", cf_bundle_icons_ipad)?;
        }

        if let Some(tweak_files) = self
            .options
            .tweaks
            .as_ref()
            .filter(|files| !files.is_empty())
        {
            crate::Tweak::install_ellekit(bundle).await?;
            for tweak_file in tweak_files {
                let tweak = crate::Tweak::new(tweak_file, bundle).await?;
                tweak.apply().await?;
            }
        }

        Ok(())
    }

    pub async fn register_bundle(
        &mut self,
        bundle: &Bundle,
        session: &DeveloperSession,
        team_id: &String,
    ) -> Result<(), Error> {
        if self.options.mode != SignerMode::Pem {
            return Ok(());
        }

        let bundles = bundle
            .collect_bundles_sorted()?
            .into_iter()
            .filter(|b| b.bundle_type().should_have_entitlements())
            .collect::<Vec<_>>();
        let preserve_capabilities = self.options.preserve_capabilities;

        let session_arc = Arc::new(session);
        let team_id_arc = Arc::new(team_id.clone());

        let futures = bundles.iter().filter_map(|sub_bundle| {
            let sub_bundle = sub_bundle.clone();
            let session = session_arc.clone();
            let team_id = team_id_arc.clone();
            if *sub_bundle.bundle_type() != BundleType::AppExtension
                && *sub_bundle.bundle_type() != BundleType::App
            {
                return None;
            }

            Some(async move {
                let bundle_executable_name = sub_bundle.get_executable().ok_or_else(|| {
                    Error::Other(crate::tr!("Failed to get bundle executable name.").into())
                })?;
                let bundle_executable_path = sub_bundle.bundle_dir().join(&bundle_executable_name);

                let macho = crate::MachO::new(&bundle_executable_path)?;

                let id = sub_bundle.get_bundle_identifier().ok_or_else(|| {
                    Error::Other(crate::tr!("Failed to get bundle identifier.").into())
                })?;

                let name = sub_bundle.get_bundle_name().unwrap_or_else(|| id.clone());

                session.qh_ensure_app_id(&team_id, &name, &id).await?;

                let app_id_id = session.qh_get_app_id(&team_id, &id).await?.ok_or_else(|| {
                    Error::Other(crate::tr!("Failed to get ensured app ID.").into())
                })?;

                if let Some(e) = macho.entitlements().as_ref() {
                    session
                        .v1_request_capabilities_for_entitlements(
                            &team_id,
                            &id,
                            e,
                            preserve_capabilities,
                        )
                        .await?;
                }

                if let Some(app_groups) = macho.app_groups_for_entitlements() {
                    let mut app_group_ids: Vec<String> = Vec::new();

                    for group in &app_groups {
                        if !group.starts_with("group.") {
                            continue;
                        }
                        let mut group_name = format!("{group}.{team_id}");

                        if preserve_capabilities {
                            group_name = group.clone();
                        }
                        let group_id = session
                            .qh_ensure_app_group(&team_id, &group_name, &group_name)
                            .await?;
                        app_group_ids.push(group_id.application_group);
                    }

                    let default_group = format!("group.{}.{}", id, team_id);
                    if !preserve_capabilities && !app_group_ids.contains(&default_group) {
                        let default_group_id = session
                            .qh_ensure_app_group(&team_id, &default_group, &default_group)
                            .await?;
                        app_group_ids.push(default_group_id.application_group);
                    }

                    session
                        .qh_assign_app_group(&team_id, &app_id_id.app_id_id, &app_group_ids)
                        .await?;
                }

                let profiles = session
                    .qh_get_profile(&team_id, &app_id_id.app_id_id)
                    .await?;
                let profile_data = profiles.provisioning_profile.encoded_profile;

                tokio::fs::write(
                    sub_bundle.bundle_dir().join("embedded.mobileprovision"),
                    &profile_data,
                )
                .await?;
                let mobile_provision =
                    MobileProvision::load_with_bytes(profile_data.as_ref().to_vec())?;
                Ok::<_, Error>(mobile_provision)
            })
        });

        // Provision sequentially so the host sees the group created for the widget.
        let provisionings: Vec<MobileProvision> = stream::iter(futures)
            .buffered(if self.options.preserve_capabilities {
                1
            } else {
                bundles.len().max(1)
            })
            .try_collect()
            .await?;
        self.provisioning_files = provisionings;

        Ok(())
    }

    pub async fn sign_bundle(&self, bundle: &Bundle) -> Result<(), Error> {
        if self.options.mode == SignerMode::None {
            return Ok(());
        }

        let bundles = bundle.collect_bundles_sorted()?;

        let settings = Self::build_base_settings(self.certificate.as_ref())?;
        let entitlements_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict/>
</plist>
"#;

        for bundle in &bundles {
            log::info!(
                "{}",
                crate::tr!("Signing bundle: {}", bundle.bundle_dir().display())
            );
            Self::sign_single_bundle(
                self,
                bundle,
                &self.provisioning_files,
                settings.clone(),
                entitlements_xml,
            )?;
        }

        if let Some(cert) = &self.certificate
            && let Some(key) = &cert.key
        {
            key.finish()?;
        }

        Ok(())
    }

    fn sign_single_bundle(
        &self,
        bundle: &Bundle,
        provisioning_files: &[MobileProvision],
        mut settings: SigningSettings<'_>,
        entitlements_xml: &str,
    ) -> Result<(), Error> {
        if *bundle.bundle_type() == BundleType::Unknown {
            return Ok(());
        }

        let mut entitlements_xml = entitlements_xml.to_owned();

        // Only Apps and AppExtensions should have entitlements from provisioning profiles
        // Dylibs, frameworks, and other components should be signed without entitlements
        // Skip provisioning profile handling for adhoc signing
        if self.options.mode != SignerMode::Adhoc
            && bundle.bundle_type().should_have_entitlements()
            && !provisioning_files.is_empty()
        {
            let mut matched_prov = None;

            for prov in provisioning_files {
                if let (Some(bundle_id), Some(team_id)) =
                    (bundle.get_bundle_identifier(), prov.bundle_id())
                    && team_id == bundle_id
                {
                    matched_prov = Some(prov);
                    break;
                }
            }

            if self.options.preserve_capabilities && matched_prov.is_none() {
                return Err(Error::Other(crate::tr!(
                    "No matching profile for {}",
                    bundle.bundle_dir().display()
                )));
            }
            if let Some(prov) = matched_prov.or_else(|| provisioning_files.first()) {
                let mut prov = prov.clone();

                if let Some(bundle_executable) = bundle.get_executable()
                    && let Some(bundle_id) = bundle.get_bundle_identifier()
                {
                    let binary_path = bundle.bundle_dir().join(bundle_executable);
                    prov.merge_entitlements(binary_path, &bundle_id)?;
                }

                std::fs::write(
                    bundle.bundle_dir().join("embedded.mobileprovision"),
                    &prov.data,
                )?;

                entitlements_xml = String::from_utf8(prov.entitlements_as_bytes()?)
                    .map_err(|_| Error::Other(crate::tr!("Invalid profile XML encoding").into()))?;
            }
        }

        if self.options.mode != SignerMode::Adhoc {
            settings.set_entitlements_xml(SettingsScope::Main, entitlements_xml)?;
        }

        UnifiedSigner::new(settings).sign_path_in_place(bundle.bundle_dir())?;

        Ok(())
    }

    fn build_base_settings(
        certificate: Option<&CertificateIdentity>,
    ) -> Result<SigningSettings<'_>, Error> {
        let mut settings = SigningSettings::default();

        if let Some(cert) = certificate {
            cert.load_into_signing_settings(&mut settings)?;
        }

        settings.set_for_notarization(false);
        settings.set_shallow(true);

        Ok(settings)
    }
}
