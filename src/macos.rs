//! Desktop package signing using the shared Mach-O and bundle signer.
use crate::{CertificateIdentity, MachOExt};
use anyhow::{Context, Result, ensure};
use apple_codesign::cryptography::DigestType;
use apple_codesign::{
    AppleCertificate, Blob, CodeSignatureFlags, CodeSigningCertificateExtension, CodeSigningSlot,
    ExtendedKeyUsagePurpose, KnownCertificate, MachFile, Platform, SettingsScope, SignedMachOInfo,
    SigningSettings, UnifiedSigner, VerificationProblemType, cms_original_certificates,
    verify_macho, verify_timestamp_token,
};
use cryptographic_message_syntax::SignedData;
use plist::{Dictionary, Value};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{ErrorKind, Read},
    path::{Component, Path, PathBuf},
    time::SystemTime,
};

/// Local signing options for a staged macOS application.
#[derive(Default)]
pub struct MacSigningOptions<'a> {
    /// Omit the identity to request ad hoc signing.
    pub identity: Option<&'a CertificateIdentity>,
    pub entitlements: Option<&'a Path>,
    /// Path within the application to each nested executable and its entitlements.
    pub nested_entitlements: BTreeMap<PathBuf, Dictionary>,
    pub provisioning_profile: Option<&'a Path>,
    pub hardened_runtime: bool,
    pub secure_timestamp: bool,
}

/// Sign an application and all nested code, then check its signatures and sealed resources.
/// The caller owns staging and publication. On failure discard the staged bundle.
pub fn sign_macos_app(path: &Path, options: &MacSigningOptions<'_>) -> Result<()> {
    let path = path.canonicalize()?;
    let files = application_files(&path)?;
    let (info, main_executable) = desktop_application(&path)?;
    ensure!(
        is_macho(&main_executable)?,
        "Application executable is not Mach-O"
    );
    let mut settings = SigningSettings::default();
    settings.set_shallow(false);
    if let Some(identity) = options.identity {
        validate_identity(identity)?;
        identity.load_into_signing_settings(&mut settings)?;
    }
    let team = options.identity.and_then(|identity| {
        identity
            .cert
            .as_ref()
            .filter(|cert| cert.chains_to_apple_root_ca())
            .and_then(AppleCertificate::apple_team_id)
    });
    let mut entitlements = Dictionary::new();
    if let Some(file) = options.entitlements {
        entitlements = Value::from_file(file)?
            .into_dictionary()
            .context("Entitlements must be a plist dictionary")?;
    }
    let mut xml = Vec::new();
    Value::Dictionary(entitlements.clone()).to_writer_xml(&mut xml)?;
    settings.set_entitlements_xml(SettingsScope::Main, std::str::from_utf8(&xml)?)?;
    for (relative, entitlements) in &options.nested_entitlements {
        ensure!(
            relative
                .components()
                .all(|part| matches!(part, Component::Normal(_))),
            "Invalid nested entitlement path {}",
            relative.display()
        );
        let target = path.join(relative);
        ensure!(
            files.contains(&target) && is_macho(&target)?,
            "Nested entitlement executable does not exist: {}",
            relative.display()
        );
        if !has_embedded_profile(&target) {
            validate_unprovisioned_entitlements(entitlements, team.as_deref())
                .with_context(|| format!("Nested entitlements for {}", relative.display()))?;
        }
        let mut xml = Vec::new();
        Value::Dictionary(entitlements.clone()).to_writer_xml(&mut xml)?;
        settings.set_entitlements_xml(
            SettingsScope::Path(relative.to_string_lossy().replace('\\', "/")),
            std::str::from_utf8(&xml)?,
        )?;
    }

    ensure!(
        options.identity.is_some() || !options.secure_timestamp,
        "A secure timestamp requires certificate signing"
    );
    if options.secure_timestamp {
        settings.set_time_stamp_url("http://timestamp.apple.com/ts01")?;
    }

    for file in &files {
        if is_macho(file)? {
            let data = fs::read(file)?;
            let mach = validate_platform(file, &data)?;
            for slice in mach.iter_macho() {
                if file == &main_executable {
                    ensure!(
                        slice.is_executable(),
                        "Main application resource is not a Mach-O executable"
                    );
                }
                if let Some(signature) = slice.code_signature()? {
                    for (_, directory) in signature.all_code_directories()? {
                        ensure!(
                            directory.signing_limit() == slice.code_limit_binary_offset()?,
                            "Invalid code directory signing limit in {}",
                            file.display()
                        );
                    }
                }
            }
            if file != &main_executable
                && !options
                    .nested_entitlements
                    .contains_key(file.strip_prefix(&path)?)
                && !has_embedded_profile(file)
            {
                // The shared signer preserves embedded entitlements when no
                // explicit override is supplied. Validate those rights too.
                for slice in mach.iter_macho() {
                    if let Some(entitlements) = slice.embedded_entitlements()? {
                        validate_unprovisioned_entitlements(&entitlements, team.as_deref())
                            .with_context(|| {
                                format!("Embedded entitlements for {}", file.display())
                            })?;
                    }
                }
            }
            if options.hardened_runtime {
                let relative = file
                    .strip_prefix(&path)?
                    .to_string_lossy()
                    .replace('\\', "/");
                settings.add_code_signature_flags(
                    SettingsScope::Path(relative),
                    CodeSignatureFlags::RUNTIME,
                );
            }
        }
    }
    if options.hardened_runtime {
        settings.add_code_signature_flags(SettingsScope::Main, CodeSignatureFlags::RUNTIME);
    }

    // macOS embeds the provisioned rights in Contents and signs the profile as a resource.
    let embedded_profile = path.join("Contents/embedded.provisionprofile");
    ensure!(
        !embedded_profile.is_symlink(),
        "Embedded provisioning profile must be a regular file"
    );
    if let Some(profile) = options.provisioning_profile {
        let data = fs::read(profile)?;
        validate_profile(&data, options.identity, &info, &entitlements)?;
        fs::write(&embedded_profile, data)?;
    } else if embedded_profile.exists() {
        validate_profile(
            &fs::read(&embedded_profile)?,
            options.identity,
            &info,
            &entitlements,
        )?;
    } else {
        validate_unprovisioned_entitlements(&entitlements, team.as_deref())?;
    }
    for file in &files {
        ensure!(
            file.file_name()
                .is_none_or(|name| name != "embedded.mobileprovision"),
            "An iOS provisioning profile was embedded in {}",
            file.display()
        );
        if file != &embedded_profile
            && file
                .file_name()
                .is_some_and(|name| name == "embedded.provisionprofile")
        {
            let contents = file.parent().context("Invalid nested profile path")?;
            ensure!(
                contents.file_name().is_some_and(|name| name == "Contents"),
                "Unexpected nested profile location {}",
                file.display()
            );
            let nested_info = Value::from_file(contents.join("Info.plist"))?
                .into_dictionary()
                .context("Invalid nested Info.plist")?;
            let executable = nested_info
                .get("CFBundleExecutable")
                .and_then(Value::as_string)
                .context("Missing nested CFBundleExecutable")?;
            ensure!(single_name(executable), "Invalid nested CFBundleExecutable");
            let nested_executable = contents.join("MacOS").join(executable);
            let profile = fs::read(file)?;
            if let Some(nested_entitlements) = options
                .nested_entitlements
                .get(nested_executable.strip_prefix(&path)?)
            {
                validate_profile(
                    &profile,
                    options.identity,
                    &nested_info,
                    nested_entitlements,
                )?;
            } else {
                let binary = fs::read(&nested_executable)?;
                for slice in MachFile::parse(&binary)?.iter_macho() {
                    let nested_entitlements = slice.embedded_entitlements()?.unwrap_or_default();
                    validate_profile(
                        &profile,
                        options.identity,
                        &nested_info,
                        &nested_entitlements,
                    )?;
                }
            }
        }
    }
    UnifiedSigner::new(settings).sign_path_in_place(&path)?;
    verify_application(&path, options.secure_timestamp)?;
    if let Some(identity) = options.identity {
        identity
            .key
            .as_ref()
            .context("Missing signing key")?
            .finish()?;
    }
    Ok(())
}

fn has_embedded_profile(executable: &Path) -> bool {
    executable
        .parent()
        .filter(|parent| parent.file_name().is_some_and(|name| name == "MacOS"))
        .and_then(Path::parent)
        .filter(|contents| contents.file_name().is_some_and(|name| name == "Contents"))
        .map(|contents| contents.join("embedded.provisionprofile"))
        .is_some_and(|profile| profile.is_file() && !profile.is_symlink())
}

fn validate_unprovisioned_entitlements(
    entitlements: &Dictionary,
    team: Option<&str>,
) -> Result<()> {
    ensure!(
        !entitlements.contains_key("keychain-access-groups"),
        "Keychain access groups require a matching macOS provisioning profile"
    );
    validate_app_groups(entitlements, team, None)
}

fn validate_app_groups(
    entitlements: &Dictionary,
    team: Option<&str>,
    profile_entitlements: Option<&Dictionary>,
) -> Result<()> {
    const KEY: &str = "com.apple.security.application-groups";
    let Some(groups) = entitlements.get(KEY) else {
        return Ok(());
    };
    let groups = groups
        .as_array()
        .context("Application groups must be an array")?;
    for group in groups {
        let group = group
            .as_string()
            .context("Application group must be a string")?;
        let (prefix, name) = group
            .split_once('.')
            .context("Invalid application group identifier")?;
        ensure!(
            !prefix.is_empty() && !name.is_empty() && !group.contains('*'),
            "Invalid application group identifier: {group}"
        );
        if prefix == "group" {
            let allowed = profile_entitlements
                .and_then(|entitlements| entitlements.get(KEY))
                .and_then(Value::as_array)
                .context(
                    "Registered application groups require a matching macOS provisioning profile",
                )?;
            ensure!(
                allowed.iter().any(|entry| entry
                    .as_string()
                    .is_some_and(|pattern| allows_string(pattern, group))),
                "Provisioning profile does not authorize application group {group}"
            );
        } else {
            ensure!(
                team == Some(prefix),
                "Application group {group} must use the signing Apple team's identifier"
            );
        }
    }
    Ok(())
}

fn validate_identity(identity: &CertificateIdentity) -> Result<()> {
    let cert = identity
        .cert
        .as_ref()
        .context("Supply a signing certificate")?;
    let key = identity
        .key
        .as_ref()
        .context("Supply the private key for the signing certificate")?;
    ensure!(
        key.as_key_info_signer().public_key_data() == cert.public_key_data(),
        "Private key does not match the signing certificate"
    );
    ensure!(
        cert.time_constraints_valid(None),
        "Signing certificate is outside its validity period"
    );
    let extensions = cert.apple_code_signing_extensions();
    let apple_chain = cert.chains_to_apple_root_ca();
    let mac_identity = extensions.contains(&CodeSigningCertificateExtension::MacDeveloper)
        || extensions.contains(&CodeSigningCertificateExtension::DeveloperIdApplication);
    let local_identity = extensions.is_empty()
        && !apple_chain
        && cert
            .apple_extended_key_usage_purposes()
            .contains(&ExtendedKeyUsagePurpose::CodeSigning);
    ensure!(
        mac_identity || local_identity,
        "Use a macOS development, Developer ID Application or local code signing certificate"
    );
    ensure!(
        !mac_identity || apple_chain,
        "The macOS Apple signing certificate has no verified chain to a known Apple root"
    );
    if local_identity && cert.issuer_name() == cert.subject_name() {
        cert.verify_signed_by_certificate(cert)
            .context("The self-signed local certificate has an invalid certificate signature")?;
    }
    Ok(())
}

fn validate_profile(
    data: &[u8],
    identity: Option<&CertificateIdentity>,
    info: &Dictionary,
    entitlements: &Dictionary,
) -> Result<()> {
    let cert = identity
        .and_then(|id| id.cert.as_ref())
        .context("A provisioning profile requires a signing certificate")?;
    let cms = SignedData::parse_ber(data).context("Invalid macOS provisioning profile CMS")?;
    let mut signers = cms.signers();
    let signer = signers.next().context("Missing profile signer")?;
    ensure!(
        signers.next().is_none(),
        "Unexpected multiple profile signers"
    );
    signer.verify_signature_with_signed_data(&cms)?;
    signer.verify_message_digest_with_signed_data(&cms)?;
    let (issuer, serial) = signer
        .certificate_issuer_and_serial()
        .context("Missing profile signer certificate identifier")?;
    let certificates = cms_original_certificates(data)?;
    let mut matching = certificates
        .iter()
        .filter(|c| c.issuer_name() == issuer && c.serial_number_asn1() == serial);
    let issuer_cert = matching
        .next()
        .context("Missing profile signing certificate")?;
    ensure!(
        matching.next().is_none(),
        "Ambiguous profile signing certificate"
    );
    // Apple WWDR CPS identifies the Mac provisioning profile signing certificate by this extension.
    let issuer_asn1: &x509_certificate::rfc5280::Certificate = issuer_cert.as_ref();
    ensure!(
        issuer_asn1
            .iter_extensions()
            .any(|e| e.id.to_string() == "1.2.840.113635.4.11")
            && issuer_cert
                .resolve_signing_chain(
                    certificates
                        .iter()
                        .chain(KnownCertificate::all().iter().copied())
                )
                .into_iter()
                .any(AppleCertificate::is_apple_root_ca),
        "Provisioning profile has no trusted macOS signing certificate"
    );
    let profile = Value::from_reader(std::io::Cursor::new(
        cms.signed_content()
            .context("Missing signed profile content")?,
    ))?
    .into_dictionary()
    .context("Invalid profile content")?;
    validate_profile_contents(
        &profile,
        cert.constructed_data(),
        cert.apple_team_id().as_deref(),
        info,
        entitlements,
        SystemTime::now(),
    )
}

fn validate_profile_contents(
    profile: &Dictionary,
    certificate_der: &[u8],
    certificate_team: Option<&str>,
    info: &Dictionary,
    entitlements: &Dictionary,
    now: SystemTime,
) -> Result<()> {
    let expires = profile
        .get("ExpirationDate")
        .and_then(Value::as_date)
        .context("Missing profile expiration date")?;
    ensure!(
        SystemTime::from(expires) > now,
        "The provisioning profile has expired"
    );
    let certificates = profile
        .get("DeveloperCertificates")
        .and_then(Value::as_array)
        .context("Missing profile certificates")?;
    ensure!(
        certificates.iter().any(|item| item
            .as_data()
            .is_some_and(|cert_bytes| cert_bytes == certificate_der)),
        "Provisioning profile does not authorize the selected signing certificate"
    );
    let allowed = profile
        .get("Entitlements")
        .and_then(Value::as_dictionary)
        .context("Missing profile entitlements")?;
    let bundle_id = info
        .get("CFBundleIdentifier")
        .and_then(Value::as_string)
        .context("Missing app identifier")?;
    let identifier = allowed
        .get("com.apple.application-identifier")
        .and_then(Value::as_string)
        .context("Missing macOS profile application identifier")?;
    let (prefix, _) = identifier
        .split_once('.')
        .context("Invalid profile identifier")?;
    let expected = format!("{prefix}.{bundle_id}");
    ensure!(
        allows_string(identifier, &expected),
        "Provisioning profile does not authorize {bundle_id}"
    );
    let team = certificate_team.context("The profile requires an Apple signing team")?;
    if let Some(teams) = profile.get("TeamIdentifier") {
        ensure!(
            teams
                .as_array()
                .is_some_and(|teams| teams.iter().any(|entry| entry.as_string() == Some(team))),
            "Provisioning profile has a different Apple team"
        );
    }
    if let Some(allowed_team) = allowed.get("com.apple.developer.team-identifier") {
        ensure!(
            allowed_team.as_string() == Some(team),
            "Provisioning profile entitlements have a different Apple team"
        );
    }
    validate_app_groups(entitlements, Some(team), Some(allowed))?;
    if let Some(groups) = entitlements.get("keychain-access-groups") {
        for name in groups
            .as_array()
            .context("Keychain access groups must be an array")?
        {
            let name = name
                .as_string()
                .context("Keychain access group must be a string")?;
            ensure!(
                !name.is_empty() && !name.contains('*'),
                "A code signature must claim concrete keychain access groups"
            );
        }
    }
    // macOS uses the explicit application identifier to associate restricted
    // claims with the embedded provisioning profile.
    let registered_app_group = entitlements
        .get("com.apple.security.application-groups")
        .and_then(Value::as_array)
        .is_some_and(|groups| {
            groups.iter().any(|group| {
                group
                    .as_string()
                    .is_some_and(|group| group.starts_with("group."))
            })
        });
    if registered_app_group || entitlements.contains_key("keychain-access-groups") {
        ensure!(
            entitlements
                .get("com.apple.application-identifier")
                .and_then(Value::as_string)
                == Some(expected.as_str()),
            "Restricted entitlements require com.apple.application-identifier = {expected}"
        );
        ensure!(
            entitlements
                .get("com.apple.developer.team-identifier")
                .and_then(Value::as_string)
                == Some(team),
            "Restricted entitlements require com.apple.developer.team-identifier = {team}"
        );
    }
    for (name, value) in entitlements {
        if name == "com.apple.security.application-groups" {
            continue; // Each group was checked against its authorization above.
        }
        if name == "com.apple.application-identifier" {
            ensure!(
                value.as_string() == Some(&expected),
                "Entitlements have a different application identifier"
            );
        }
        if name == "com.apple.developer.team-identifier" {
            ensure!(
                value.as_string() == Some(team),
                "Entitlements have a different Apple team identifier"
            );
        }
        if let Some(allowed_value) = allowed.get(name) {
            ensure!(
                allows_value(allowed_value, value),
                "Provisioning profile does not authorize entitlement {name}"
            );
        } else {
            ensure!(
                name != "keychain-access-groups"
                    && name != "com.apple.application-identifier"
                    && name != "com.apple.developer.team-identifier",
                "Provisioning profile does not contain entitlement {name}"
            );
        }
    }
    Ok(())
}

fn allows_string(pattern: &str, value: &str) -> bool {
    pattern == value
        || pattern
            .strip_suffix('*')
            .is_some_and(|prefix| value.starts_with(prefix))
}

fn allows_value(allowed: &Value, requested: &Value) -> bool {
    match (allowed, requested) {
        (Value::String(pattern), Value::String(value)) => allows_string(pattern, value),
        (Value::Array(allowed), Value::Array(requested)) => requested
            .iter()
            .all(|value| allowed.iter().any(|item| allows_value(item, value))),
        _ => allowed == requested,
    }
}

fn desktop_application(path: &Path) -> Result<(Dictionary, PathBuf)> {
    ensure!(
        path.extension().is_some_and(|ext| ext == "app"),
        "Select a macOS .app directory"
    );
    let info = Value::from_file(path.join("Contents/Info.plist"))?
        .into_dictionary()
        .context("Invalid application Info.plist")?;
    let executable = info
        .get("CFBundleExecutable")
        .and_then(Value::as_string)
        .context("Missing CFBundleExecutable")?;
    ensure!(
        single_name(executable),
        "Invalid CFBundleExecutable in {}",
        path.display()
    );
    let executable = path.join("Contents/MacOS").join(executable);
    ensure!(
        executable.is_file() && !executable.is_symlink(),
        "Missing application executable {}",
        executable.display()
    );
    Ok((info, executable))
}

fn single_name(value: &str) -> bool {
    !value.contains(['/', '\\', ':'])
        && matches!(
            Path::new(value).components().collect::<Vec<_>>().as_slice(),
            [Component::Normal(_)]
        )
}

fn application_files(root: &Path) -> Result<Vec<PathBuf>> {
    Ok(crate::bundle::desktop_entries(root)?
        .into_iter()
        .filter_map(|(path, ty)| ty.is_file().then_some(path))
        .collect())
}

fn is_macho(file: &Path) -> Result<bool> {
    let mut magic = [0; 4];
    match File::open(file)?.read_exact(&mut magic) {
        Ok(()) => Ok(crate::bundle::desktop_macho_magic(magic)),
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn validate_platform<'a>(file: &Path, data: &'a [u8]) -> Result<MachFile<'a>> {
    use goblin::mach::{
        cputype::{CPU_TYPE_ARM64, CPU_TYPE_X86_64},
        header::{MH_BUNDLE, MH_DYLIB, MH_EXECUTE},
    };
    let mach =
        MachFile::parse(data).with_context(|| format!("Invalid Mach-O {}", file.display()))?;
    ensure!(
        !mach.has_archive_slices() && mach.iter_macho().next().is_some(),
        "Expected only Mach-O executable slices in {}",
        file.display()
    );
    for slice in mach.iter_macho() {
        ensure!(
            slice.macho.is_64
                && matches!(slice.macho.header.cputype, CPU_TYPE_ARM64 | CPU_TYPE_X86_64)
                && matches!(
                    slice.macho.header.filetype,
                    MH_EXECUTE | MH_DYLIB | MH_BUNDLE
                ),
            "Unsupported macOS Mach-O slice in {}",
            file.display()
        );
        ensure!(
            slice
                .find_targeting()?
                .is_some_and(|target| target.platform == Platform::MacOs),
            "Mach-O slice in {} does not target macOS",
            file.display()
        );
    }
    Ok(mach)
}

/// Verify each Mach-O slice and the resource envelopes of a macOS application.
/// Checks local integrity. Apple trust, Gatekeeper, revocation and runtime policy require macOS.
pub fn verify_macos_app(path: &Path) -> Result<()> {
    verify_application(path, false)
}

fn verify_application(path: &Path, require_timestamp: bool) -> Result<()> {
    let path = path.canonicalize()?;
    let files = application_files(&path)?;
    let (_, executable) = desktop_application(&path)?;
    ensure!(
        is_macho(&executable)?,
        "Application executable is not Mach-O"
    );
    ensure!(
        path.join("Contents/_CodeSignature/CodeResources").is_file(),
        "Missing application CodeResources"
    );
    for file in &files {
        if is_macho(file)? {
            verify_binary(file, file == &executable, require_timestamp)?;
        }
        if file.ends_with("_CodeSignature/CodeResources") {
            verify_resources(file)?;
        }
    }
    Ok(())
}

fn verify_binary(file: &Path, is_main: bool, require_timestamp: bool) -> Result<()> {
    let data = fs::read(file)?;
    let mach = validate_platform(file, &data)?;
    for slice in mach.iter_macho() {
        if is_main {
            ensure!(
                slice.is_executable(),
                "Main application resource is not a Mach-O executable"
            );
        }
        let signature = slice.code_signature()?.context("Missing code signature")?;
        let directory = signature
            .code_directory()?
            .context("Missing code directory")?;
        let adhoc = directory.flags.contains(CodeSignatureFlags::ADHOC);
        if directory
            .slot_digests()
            .get(&CodeSigningSlot::ResourceDir)
            .is_some_and(|digest| !digest.is_null())
        {
            let parent = file.parent().context("Missing binary parent")?;
            let base = if parent.file_name().is_some_and(|name| name == "MacOS") {
                parent.parent().context("Missing binary bundle")?
            } else {
                parent
            };
            ensure!(
                base.join("_CodeSignature/CodeResources").is_file(),
                "Missing resource envelope for {}",
                file.display()
            );
        }
        for problem in verify_macho(slice) {
            ensure!(
                adhoc
                    && matches!(
                        problem.problem,
                        VerificationProblemType::NoCryptographicSignature
                    ),
                "Signature check failed for {}: {problem}",
                file.display()
            );
        }
        if let Some(cms) = signature.signed_data()? {
            ensure!(
                !adhoc && cms.signers().count() > 0,
                "Invalid CMS in {}",
                file.display()
            );
            for signer in cms.signers() {
                signer.verify_message_digest_with_content(&directory.to_blob_bytes()?)?;
                if let Some(token) = signer.time_stamp_token_signed_data()? {
                    verify_timestamp_token(&token, signer.signature()).with_context(|| {
                        format!("Timestamp verification failed for {}", file.display())
                    })?;
                } else {
                    ensure!(
                        !require_timestamp,
                        "Requested secure timestamp missing for {}",
                        file.display()
                    );
                }
            }
        } else {
            ensure!(adhoc, "Missing certificate signature in {}", file.display());
            ensure!(
                !require_timestamp,
                "Requested secure timestamp missing for {}",
                file.display()
            );
        }
        for (_, code_directory) in signature.all_code_directories()? {
            ensure!(
                code_directory.signing_limit() == slice.code_limit_binary_offset()?,
                "Invalid code directory signing limit in {}",
                file.display()
            );
            let actual = slice.code_digests(
                code_directory.digest_type,
                code_directory.page_size as usize,
            )?;
            ensure!(
                actual
                    == code_directory
                        .code_digests
                        .iter()
                        .map(|d| d.to_vec())
                        .collect::<Vec<_>>(),
                "Alternate code directory mismatch for {}",
                file.display()
            );
        }
    }
    Ok(())
}

fn verify_resources(resources: &Path) -> Result<()> {
    let base = resources
        .parent()
        .and_then(Path::parent)
        .context("Invalid CodeResources path")?;
    let info_path = if base.join("Info.plist").is_file() {
        base.join("Info.plist")
    } else {
        base.join("Resources/Info.plist")
    };
    let info_data = fs::read(&info_path)?;
    let info = Value::from_reader(std::io::Cursor::new(&info_data))?
        .into_dictionary()
        .context("Invalid bundle Info.plist")?;
    let data = fs::read(resources)?;
    let mut main = None;
    if let Some(name) = info.get("CFBundleExecutable").and_then(Value::as_string) {
        ensure!(single_name(name), "Invalid bundle executable name {name}");
        let executable = if base.join("MacOS").is_dir() {
            base.join("MacOS").join(name)
        } else {
            base.join(name)
        };
        let binary = fs::read(&executable)?;
        main = Some(executable);
        for slice in MachFile::parse(&binary)?.iter_macho() {
            let sig = slice
                .code_signature()?
                .context("Missing bundle signature")?;
            for (_, directory) in sig.all_code_directories()? {
                for (slot, content) in [
                    (CodeSigningSlot::Info, &info_data),
                    (CodeSigningSlot::ResourceDir, &data),
                ] {
                    let digest = directory
                        .slot_digests()
                        .get(&slot)
                        .context("Missing external code directory digest")?
                        .to_vec();
                    ensure!(
                        digest == directory.digest_type.digest_data(content)?,
                        "Bundle seal mismatch at {}",
                        resources.display()
                    );
                }
            }
        }
    }
    let manifest = Value::from_reader(std::io::Cursor::new(data))?
        .into_dictionary()
        .context("Invalid resource envelope")?;
    let entries = manifest
        .get("files2")
        .and_then(Value::as_dictionary)
        .context("Missing modern resource envelope")?;
    for (name, record) in entries {
        let relative = Path::new(name);
        ensure!(
            relative
                .components()
                .all(|part| matches!(part, Component::Normal(_)))
                && !name.contains(['\\', ':']),
            "Invalid sealed resource path {name}"
        );
        let path = base.join(relative);
        let record = record
            .as_dictionary()
            .context("Invalid sealed resource record")?;
        if !path.try_exists()? && record.get("optional").and_then(Value::as_boolean) == Some(true) {
            continue;
        }
        if let Some(link) = record.get("symlink").and_then(Value::as_string) {
            ensure!(
                fs::read_link(&path)?.to_string_lossy().replace('\\', "/") == link,
                "Changed symlink at {}",
                path.display()
            );
        } else if let Some(cdhash) = record.get("cdhash").and_then(Value::as_data) {
            let executable = if path.is_dir() {
                nested_bundle_executable(&path)?
            } else {
                path.clone()
            };
            let bundle_info = SignedMachOInfo::parse_data(&fs::read(executable)?)?;
            let digest =
                DigestType::Sha256Truncated.digest_data(&bundle_info.code_directory_blob)?;
            ensure!(
                digest == cdhash,
                "Nested signature changed at {}",
                path.display()
            );
        } else {
            let bytes = fs::read(&path)?;
            let mut verified = false;
            for (name, digest_type) in [("hash", DigestType::Sha1), ("hash2", DigestType::Sha256)] {
                if let Some(hash) = record.get(name).and_then(Value::as_data) {
                    ensure!(
                        digest_type.digest_data(&bytes)? == hash,
                        "Sealed resource changed at {}",
                        path.display()
                    );
                    verified = true;
                }
            }
            ensure!(verified, "Missing resource hash for {}", path.display());
        }
    }
    let rules = manifest
        .get("rules2")
        .and_then(Value::as_dictionary)
        .context("Missing modern resource rules")?;
    verify_resource_inventory(base, base, entries, rules, main.as_deref())?;
    Ok(())
}

fn verify_resource_inventory(
    base: &Path,
    dir: &Path,
    entries: &Dictionary,
    rules: &Dictionary,
    main: Option<&Path>,
) -> Result<()> {
    let mut matcher = Vec::new();
    for (pattern, rule) in rules {
        let (weight, omit) = rule.as_dictionary().map_or((1.0, false), |dict| {
            (
                dict.get("weight").and_then(Value::as_real).unwrap_or(1.0),
                dict.get("omit")
                    .and_then(Value::as_boolean)
                    .unwrap_or(false),
            )
        });
        matcher.push((weight, omit, regex::Regex::new(pattern)?));
    }
    matcher.sort_by(|a, b| b.0.total_cmp(&a.0));
    fn walk(
        base: &Path,
        dir: &Path,
        entries: &Dictionary,
        matcher: &[(f64, bool, regex::Regex)],
        main: Option<&Path>,
    ) -> Result<()> {
        for item in fs::read_dir(dir)? {
            let item = item?;
            let path = item.path();
            let name = path
                .strip_prefix(base)?
                .to_string_lossy()
                .replace('\\', "/");
            if matches!(
                name.as_ref(),
                "_CodeSignature" | "CodeResources" | "_MASReceipt"
            ) || main == Some(path.as_path())
            {
                continue;
            }
            if matcher
                .iter()
                .find(|(_, _, rule)| rule.is_match(&name))
                .is_some_and(|(_, omit, _)| *omit)
            {
                continue;
            }
            if entries.contains_key(name.as_ref()) {
                continue;
            }
            if item.file_type()?.is_dir() {
                walk(base, &path, entries, matcher, main)?;
            } else {
                ensure!(false, "Unsealed resource in {}", path.display());
            }
        }
        Ok(())
    }
    walk(base, dir, entries, &matcher, main)
}

fn nested_bundle_executable(path: &Path) -> Result<PathBuf> {
    for (info, bin) in [
        ("Contents/Info.plist", "Contents/MacOS"),
        ("Resources/Info.plist", ""),
        ("Info.plist", ""),
        ("Versions/Current/Resources/Info.plist", "Versions/Current"),
    ] {
        let info = path.join(info);
        if info.is_file() {
            let value = Value::from_file(info)?;
            let name = value
                .as_dictionary()
                .and_then(|d| d.get("CFBundleExecutable"))
                .and_then(Value::as_string)
                .context("Missing nested bundle executable")?;
            ensure!(
                single_name(name),
                "Invalid nested bundle executable name {name}"
            );
            return Ok(path.join(bin).join(name));
        }
    }
    anyhow::bail!("No Info.plist in nested bundle {}", path.display())
}

#[cfg(test)]
mod tests {
    use super::*;
    use apple_codesign::{
        MachOSigner, MachoTarget, UniversalBinaryBuilder, cryptography::InMemoryPrivateKey,
        macho_builder::MachOBuilder, path_is_macho, universal_slices,
    };
    use goblin::mach::{
        Mach,
        cputype::{CPU_TYPE_ARM64, CPU_TYPE_X86_64},
        header::{MH_DYLIB, MH_EXECUTE},
    };

    const FAT64_MAGIC: [u8; 4] = [0xca, 0xfe, 0xba, 0xbf];

    // Widen a small, genuine FAT32 test fixture's architecture records.
    // The existing 16 KiB first-slice alignment leaves room for FAT64.
    fn force_fat64(mut data: Vec<u8>) -> Result<Vec<u8>> {
        let Mach::Fat(fat) = Mach::parse(&data)? else {
            anyhow::bail!("Expected FAT32 test input");
        };
        let arches = fat.arches()?;
        let mut header = FAT64_MAGIC.to_vec();
        header.extend_from_slice(&(arches.len() as u32).to_be_bytes());
        for arch in &arches {
            header.extend_from_slice(&arch.cputype.to_be_bytes());
            header.extend_from_slice(&arch.cpusubtype.to_be_bytes());
            header.extend_from_slice(&u64::from(arch.offset).to_be_bytes());
            header.extend_from_slice(&u64::from(arch.size).to_be_bytes());
            header.extend_from_slice(&arch.align.to_be_bytes());
            header.extend_from_slice(&0u32.to_be_bytes());
        }
        assert!(
            arches
                .iter()
                .all(|arch| arch.offset as usize >= header.len())
        );
        data[..header.len()].copy_from_slice(&header);
        Ok(data)
    }

    fn binary(universal: bool, platform: Platform, file_type: u32) -> Result<Vec<u8>> {
        let target = || MachoTarget {
            platform,
            minimum_os_version: "13.0.0".parse().unwrap(),
            sdk_version: "14.0.0".parse().unwrap(),
        };
        let intel = MachOBuilder::new_x86_64(file_type)
            .macho_target(target())
            .write_macho()?;
        if !universal {
            return Ok(intel);
        }
        let arm = MachOBuilder::new_aarch64(file_type)
            .macho_target(target())
            .write_macho()?;
        let mut builder = UniversalBinaryBuilder::default();
        builder.add_binary(&intel)?;
        builder.add_binary(&arm)?;
        let mut data = Vec::new();
        builder.write(&mut data)?;
        Ok(data)
    }

    fn app(path: &Path, binary: &[u8]) -> Result<()> {
        let contents = path.join("Contents");
        fs::create_dir_all(contents.join("Resources"))?;
        fs::create_dir_all(contents.join("MacOS"))?;
        let info = Dictionary::from_iter([
            ("CFBundleIdentifier", Value::from("example.Test")),
            ("CFBundleExecutable", Value::from("Test")),
            ("CFBundleName", Value::from("Test")),
            ("CFBundlePackageType", Value::from("APPL")),
        ]);
        Value::Dictionary(info).to_file_xml(contents.join("Info.plist"))?;
        fs::write(contents.join("MacOS/Test"), binary)?;
        fs::write(contents.join("Resources/hello.txt"), b"hello")?;
        Ok(())
    }

    #[test]
    fn macos_fat64_signs_and_verifies_nested_universal_code() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("Test.app");
        let fat32 = binary(true, Platform::MacOs, MH_EXECUTE)?;
        let fat64 = force_fat64(fat32.clone())?;
        let original_slices = universal_slices(&fat32)?.unwrap();
        let slices = universal_slices(&fat64)?.unwrap();
        assert_eq!(slices, original_slices);
        assert_eq!(
            slices.iter().map(|slice| slice.cputype).collect::<Vec<_>>(),
            vec![CPU_TYPE_X86_64, CPU_TYPE_ARM64]
        );
        let mut builder = UniversalBinaryBuilder::default();
        assert_eq!(builder.add_binary(&fat64)?, 2);
        let mut rebuilt = Vec::new();
        builder.write(&mut rebuilt)?;
        assert_eq!(rebuilt, fat64);
        app(&path, &fat64)?;
        let frameworks = path.join("Contents/Frameworks");
        fs::create_dir(&frameworks)?;
        let dylib = frameworks.join("libTest.dylib");
        fs::write(
            &dylib,
            force_fat64(binary(true, Platform::MacOs, MH_DYLIB)?)?,
        )?;
        assert!(path_is_macho(&dylib)?);
        sign_macos_app(&path, &MacSigningOptions::default())?;
        verify_macos_app(&path)?;
        for file in [path.join("Contents/MacOS/Test"), dylib] {
            let data = fs::read(file)?;
            assert_eq!(data[..4], FAT64_MAGIC);
            let mach = MachFile::parse(&data)?;
            assert_eq!(mach.iter_macho().count(), 2);
            for slice in mach.iter_macho() {
                assert!(
                    slice
                        .code_signature()?
                        .unwrap()
                        .code_directory()?
                        .unwrap()
                        .flags
                        .contains(CodeSignatureFlags::ADHOC)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn universal_slice_parser_rejects_bad_fat64_records_and_selects_archives() -> Result<()> {
        let fat64 = force_fat64(binary(true, Platform::MacOs, MH_EXECUTE)?)?;
        // FAT64 records consist of 8-byte cpu metadata, 64-bit offset and
        // size, then 32-bit alignment and 32-bit reserved values.
        let first = 8;
        let second = first + 32;
        let first_offset = u64::from_be_bytes(fat64[first + 8..first + 16].try_into().unwrap());
        for (start, bytes) in [
            (first + 8, u64::MAX.to_be_bytes().to_vec()),
            (first + 8, 1u64.to_be_bytes().to_vec()),
            (first + 8, (first_offset + 1).to_be_bytes().to_vec()),
            (first + 16, 0u64.to_be_bytes().to_vec()),
            (first + 16, u64::MAX.to_be_bytes().to_vec()),
            (first + 24, 64u32.to_be_bytes().to_vec()),
            (first + 28, 1u32.to_be_bytes().to_vec()),
            (second + 8, first_offset.to_be_bytes().to_vec()),
            (second, fat64[first..first + 8].to_vec()),
        ] {
            let mut damaged = fat64.clone();
            damaged[start..start + bytes.len()].copy_from_slice(&bytes);
            assert!(
                universal_slices(&damaged).is_err(),
                "accepted damaged record at {start}"
            );
        }
        assert!(universal_slices(&fat64[..7]).is_err());
        assert!(universal_slices(&fat64[..second + 31]).is_err());
        assert!(universal_slices(&binary(false, Platform::MacOs, MH_EXECUTE)?)?.is_none());

        // An empty ar archive is valid. Its bytes and outer architecture
        // metadata must remain selectable even though archives cannot be signed.
        let mut mixed = fat64;
        let archive = b"!<arch>\n";
        mixed[first + 16..first + 24].copy_from_slice(&(archive.len() as u64).to_be_bytes());
        let offset = first_offset as usize;
        mixed[offset..offset + archive.len()].copy_from_slice(archive);
        let slices = universal_slices(&mixed)?.unwrap();
        assert_eq!(slices[0].cputype, CPU_TYPE_X86_64);
        assert_eq!(slices[0].data, archive);
        assert_eq!(slices[1].cputype, CPU_TYPE_ARM64);
        let mach = MachFile::parse(&mixed)?;
        assert!(mach.has_archive_slices());
        assert_eq!(mach.iter_macho().next().unwrap().index, Some(1));
        assert!(MachOSigner::new(&mixed).is_err());
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("Mixed.app");
        app(&path, &mixed)?;
        assert!(sign_macos_app(&path, &MacSigningOptions::default()).is_err());
        Ok(())
    }

    #[test]
    fn macos_adhoc_universal_nested_and_resources() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("Test.app");
        let data = binary(true, Platform::MacOs, MH_EXECUTE)?;
        app(&path, &data)?;
        app(&path.join("Contents/Helpers/Helper.app"), &data)?;
        let dylib = binary(true, Platform::MacOs, MH_DYLIB)?;
        fs::create_dir_all(path.join("Contents/Frameworks"))?;
        fs::write(path.join("Contents/Frameworks/libTest.dylib"), &dylib)?;
        let entitlements = dir.path().join("App.entitlements");
        let dictionary =
            Dictionary::from_iter([("com.apple.security.app-sandbox", Value::from(true))]);
        Value::Dictionary(dictionary.clone()).to_file_xml(&entitlements)?;
        let nested_dictionary =
            Dictionary::from_iter([("com.apple.security.network.client", Value::from(true))]);
        let nested_executable = PathBuf::from("Contents/Helpers/Helper.app/Contents/MacOS/Test");
        let restricted = Dictionary::from_iter([(
            "keychain-access-groups",
            Value::Array(vec![Value::from("example.group")]),
        )]);
        assert!(
            sign_macos_app(
                &path,
                &MacSigningOptions {
                    nested_entitlements: BTreeMap::from([(nested_executable.clone(), restricted)]),
                    ..Default::default()
                }
            )
            .is_err()
        );
        sign_macos_app(
            &path,
            &MacSigningOptions {
                entitlements: Some(&entitlements),
                nested_entitlements: BTreeMap::from([(
                    nested_executable.clone(),
                    nested_dictionary.clone(),
                )]),
                hardened_runtime: true,
                ..Default::default()
            },
        )?;
        let data = fs::read(path.join("Contents/MacOS/Test"))?;
        let slices = MachFile::parse(&data)?;
        assert_eq!(slices.iter_macho().count(), 2);
        for slice in slices.iter_macho() {
            let sig = slice.code_signature()?.unwrap();
            assert!(
                sig.code_directory()?
                    .unwrap()
                    .flags
                    .contains(CodeSignatureFlags::ADHOC | CodeSignatureFlags::RUNTIME)
            );
            assert_eq!(
                Value::from_reader_xml(sig.entitlements()?.unwrap().to_string().as_bytes())?
                    .into_dictionary(),
                Some(dictionary.clone())
            );
        }
        let helper_data = fs::read(path.join(nested_executable))?;
        for slice in MachFile::parse(&helper_data)?.iter_macho() {
            let sig = slice.code_signature()?.unwrap();
            assert!(
                sig.code_directory()?
                    .unwrap()
                    .flags
                    .contains(CodeSignatureFlags::ADHOC | CodeSignatureFlags::RUNTIME)
            );
            assert_eq!(
                Value::from_reader_xml(sig.entitlements()?.unwrap().to_string().as_bytes())?
                    .into_dictionary(),
                Some(nested_dictionary.clone())
            );
        }
        verify_macos_app(&path)?;
        let added = path.join("Contents/Resources/added.txt");
        fs::write(&added, b"unsigned")?;
        assert!(verify_macos_app(&path).is_err());
        fs::remove_file(added)?;
        fs::write(
            path.join("Contents/Helpers/Helper.app/Contents/Resources/hello.txt"),
            b"changed",
        )?;
        assert!(verify_macos_app(&path).is_err());
        Ok(())
    }

    #[test]
    fn macos_local_certificate_and_invalid_inputs() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("Test.app");
        app(&path, &binary(false, Platform::MacOs, MH_EXECUTE)?)?;
        app(
            &path.join("Contents/Helpers/Helper.app"),
            &binary(false, Platform::MacOs, MH_EXECUTE)?,
        )?;
        let mut params = rcgen::CertificateParams::new(vec![]);
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::CodeSigning];
        let cert = rcgen::Certificate::from_params(params)?;
        let mut identity = CertificateIdentity {
            cert: Some(x509_certificate::CapturedX509Certificate::from_der(
                cert.serialize_der()?,
            )?),
            key: Some(Box::new(InMemoryPrivateKey::from_pkcs8_der(
                &cert.serialize_private_key_der(),
            )?)),
        };
        let invalid = dir.path().join("invalid.provisionprofile");
        fs::write(&invalid, b"unsigned invalid profile")?;
        let options = MacSigningOptions {
            identity: Some(&identity),
            provisioning_profile: Some(&invalid),
            ..Default::default()
        };
        assert!(sign_macos_app(&path, &options).is_err());
        sign_macos_app(
            &path,
            &MacSigningOptions {
                identity: Some(&identity),
                ..Default::default()
            },
        )?;
        verify_macos_app(&path)?;
        assert!(verify_application(&path, true).is_err());
        let expected = identity.cert.as_ref().unwrap();
        let mut digest = x509_certificate::DigestAlgorithm::Sha1.digester();
        digest.update(expected.constructed_data());
        let fingerprint = hex::encode(digest.finish().as_ref());
        let resources = Value::from_file(path.join("Contents/_CodeSignature/CodeResources"))?;
        let requirement = resources.as_dictionary().unwrap()["files2"]
            .as_dictionary()
            .unwrap()["Helpers/Helper.app"]
            .as_dictionary()
            .unwrap()["requirement"]
            .as_string()
            .unwrap();
        assert!(
            requirement.contains(&format!("certificate root = H\"{fingerprint}\"")),
            "Nested code requirement does not pin the original certificate: {requirement}"
        );
        let signed_binary = fs::read(path.join("Contents/MacOS/Test"))?;
        for slice in MachFile::parse(&signed_binary)?.iter_macho() {
            let signature = slice.code_signature()?.unwrap();
            let cms_der = signature
                .find_slot(CodeSigningSlot::Signature)
                .unwrap()
                .payload()?;
            let original_der = expected.constructed_data();
            let embedded_der = cms_der
                .windows(original_der.len())
                .find(|window| *window == original_der)
                .context("CMS must preserve the original signed DER certificate")?;
            let embedded =
                x509_certificate::CapturedX509Certificate::from_der(embedded_der.to_vec())?;
            embedded.verify_signed_by_certificate(&embedded)?;
            let cms = cryptographic_message_syntax::asn1::rfc5652::SignedData::decode_ber(cms_der)?;
            assert!(cms.signer_infos[0].signature_algorithm.parameters.is_none());
        }
        identity.key = None;
        assert!(
            sign_macos_app(
                &path,
                &MacSigningOptions {
                    identity: Some(&identity),
                    ..Default::default()
                }
            )
            .is_err()
        );
        let incompatible = dir.path().join("Phone.app");
        app(&incompatible, &binary(false, Platform::IOs, MH_EXECUTE)?)?;
        assert!(sign_macos_app(&incompatible, &MacSigningOptions::default()).is_err());
        Ok(())
    }

    #[test]
    fn macos_application_groups_require_the_correct_authorization() -> Result<()> {
        const KEY: &str = "com.apple.security.application-groups";
        fn groups(values: &[&str]) -> Dictionary {
            Dictionary::from_iter([(
                KEY,
                Value::Array(values.iter().map(|value| Value::from(*value)).collect()),
            )])
        }
        let registered = groups(&["group.example.shared"]);
        let legacy = groups(&["ABCDE12345.example.shared"]);
        let allowed = groups(&["group.example.*"]);
        assert!(validate_unprovisioned_entitlements(&registered, None).is_err());
        assert!(validate_unprovisioned_entitlements(&legacy, None).is_err());
        assert!(validate_unprovisioned_entitlements(&legacy, Some("OTHER12345")).is_err());
        validate_unprovisioned_entitlements(&legacy, Some("ABCDE12345"))?;
        validate_app_groups(&registered, None, Some(&allowed))?;
        validate_app_groups(
            &groups(&["group.example.shared", "ABCDE12345.example.shared"]),
            Some("ABCDE12345"),
            Some(&allowed),
        )?;
        assert!(validate_app_groups(&groups(&["group.unrelated"]), None, Some(&allowed)).is_err());
        assert!(validate_app_groups(&groups(&["group.example.*"]), None, Some(&allowed)).is_err());
        assert!(validate_app_groups(&registered, None, Some(&Dictionary::new())).is_err());
        assert!(
            validate_unprovisioned_entitlements(
                &Dictionary::from_iter([(KEY, Value::from("invalid"))]),
                None
            )
            .is_err()
        );

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("Test.app");
        let executable = binary(false, Platform::MacOs, MH_EXECUTE)?;
        app(&path, &executable)?;
        app(&path.join("Contents/Helpers/Helper.app"), &executable)?;
        let entitlements = dir.path().join("groups.entitlements");
        Value::Dictionary(registered.clone()).to_file_xml(&entitlements)?;
        assert!(
            sign_macos_app(
                &path,
                &MacSigningOptions {
                    entitlements: Some(&entitlements),
                    ..Default::default()
                }
            )
            .is_err()
        );
        assert!(
            sign_macos_app(
                &path,
                &MacSigningOptions {
                    nested_entitlements: BTreeMap::from([(
                        PathBuf::from("Contents/Helpers/Helper.app/Contents/MacOS/Test"),
                        registered.clone()
                    )]),
                    ..Default::default()
                }
            )
            .is_err()
        );
        // A pre-signed nested executable can carry rights that are imported by
        // the shared signer even when the caller provides no explicit override.
        let nested = path.join("Contents/Helpers/Helper.app");
        let mut settings = SigningSettings::default();
        let mut xml = Vec::new();
        Value::Dictionary(registered).to_writer_xml(&mut xml)?;
        settings.set_entitlements_xml(SettingsScope::Main, std::str::from_utf8(&xml)?)?;
        UnifiedSigner::new(settings).sign_path_in_place(&nested)?;
        assert!(sign_macos_app(&path, &MacSigningOptions::default()).is_err());
        Ok(())
    }

    #[test]
    fn malformed_embedded_signatures_are_rejected_without_panics() -> Result<()> {
        use goblin::mach::load_command::CommandVariant;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("Test.app");
        app(&path, &binary(false, Platform::MacOs, MH_EXECUTE)?)?;
        sign_macos_app(&path, &MacSigningOptions::default())?;
        let executable = path.join("Contents/MacOS/Test");
        let signed = fs::read(&executable)?;
        let mach = MachFile::parse(&signed)?;
        let slice = mach.iter_macho().next().unwrap();
        let command = slice
            .macho
            .load_commands
            .iter()
            .find(|command| matches!(command.command, CommandVariant::CodeSignature(_)))
            .unwrap()
            .offset;
        let embedded = slice
            .find_signature_data()?
            .unwrap()
            .signature_file_start_offset;
        let signature = slice.code_signature()?.unwrap();
        let directory = embedded
            + signature
                .find_slot(CodeSigningSlot::CodeDirectory)
                .unwrap()
                .offset;
        for (offset, bytes) in [
            (command + 8, 0u32.to_le_bytes().to_vec()),
            (command + 12, u32::MAX.to_le_bytes().to_vec()),
            (embedded + 4, u32::MAX.to_be_bytes().to_vec()),
            (embedded + 8, u32::MAX.to_be_bytes().to_vec()),
            (embedded + 16, 0u32.to_be_bytes().to_vec()),
            (embedded + 16, u32::MAX.to_be_bytes().to_vec()),
            (directory + 16, 0u32.to_be_bytes().to_vec()),
            (directory + 20, u32::MAX.to_be_bytes().to_vec()),
            (directory + 24, u32::MAX.to_be_bytes().to_vec()),
            (directory + 28, u32::MAX.to_be_bytes().to_vec()),
            (directory + 32, 1u32.to_be_bytes().to_vec()),
            (directory + 36, vec![0]),
            (directory + 39, vec![u8::MAX]),
            (directory + 56, u64::MAX.to_be_bytes().to_vec()),
        ] {
            let mut damaged = signed.clone();
            damaged[offset..offset + bytes.len()].copy_from_slice(&bytes);
            fs::write(&executable, damaged)?;
            assert!(
                verify_macos_app(&path).is_err(),
                "verified malformed signature at offset {offset}"
            );
            assert!(
                sign_macos_app(&path, &MacSigningOptions::default()).is_err(),
                "signed malformed signature at offset {offset}"
            );
        }
        let bad_type = dir.path().join("Library.app");
        app(&bad_type, &binary(false, Platform::MacOs, MH_DYLIB)?)?;
        assert!(sign_macos_app(&bad_type, &MacSigningOptions::default()).is_err());
        Ok(())
    }

    #[test]
    fn macos_cms_preserves_original_certificate_chain_der_order() -> Result<()> {
        use x509_certificate::CapturedX509Certificate;
        let mut ca_params = rcgen::CertificateParams::new(vec![]);
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Local Test CA");
        ca_params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, "Local Test Organization");
        let ca = rcgen::Certificate::from_params(ca_params)?;
        let mut leaf_params = rcgen::CertificateParams::new(vec![]);
        leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::CodeSigning];
        leaf_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Local Test Leaf");
        leaf_params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, "Local Test Organization");
        let leaf = rcgen::Certificate::from_params(leaf_params)?;
        let root = CapturedX509Certificate::from_der(ca.serialize_der()?)?;
        let leaf_der = CapturedX509Certificate::from_der(leaf.serialize_der_with_signer(&ca)?)?;
        let mut root_digest = x509_certificate::DigestAlgorithm::Sha1.digester();
        root_digest.update(root.constructed_data());
        assert_eq!(
            apple_codesign::derive_designated_requirements(
                &leaf_der,
                std::slice::from_ref(&root),
                None
            )?
            .to_string(),
            format!(
                "certificate root = H\"{}\"",
                hex::encode(root_digest.finish().as_ref())
            )
        );
        let identity = CertificateIdentity {
            cert: Some(leaf_der.clone()),
            key: Some(Box::new(InMemoryPrivateKey::from_pkcs8_der(
                &leaf.serialize_private_key_der(),
            )?)),
        };
        let mut settings = SigningSettings::default();
        identity.load_into_signing_settings(&mut settings)?;
        settings.chain_certificate(root.clone());
        let dir = tempfile::tempdir()?;
        let app_path = dir.path().join("Chain.app");
        app(&app_path, &binary(false, Platform::MacOs, MH_EXECUTE)?)?;
        UnifiedSigner::new(settings).sign_path_in_place(&app_path)?;
        verify_macos_app(&app_path)?;

        let data = fs::read(app_path.join("Contents/MacOS/Test"))?;
        let mach = MachFile::parse(&data)?;
        let signature = mach.iter_macho().next().unwrap().code_signature()?.unwrap();
        let cms = signature
            .find_slot(CodeSigningSlot::Signature)
            .unwrap()
            .payload()?;
        let mut values = [root.constructed_data(), leaf_der.constructed_data()];
        values.sort();
        let mut positions = Vec::new();
        for value in values {
            positions.push(
                cms.windows(value.len())
                    .position(|window| window == value)
                    .context("Missing original certificate in CMS")?,
            );
        }
        assert!(
            positions[0] < positions[1],
            "DER certificate set is not canonically ordered"
        );
        let embedded_root = CapturedX509Certificate::from_der(root.constructed_data().to_vec())?;
        let embedded_leaf =
            CapturedX509Certificate::from_der(leaf_der.constructed_data().to_vec())?;
        embedded_root.verify_signed_by_certificate(&embedded_root)?;
        embedded_leaf.verify_signed_by_certificate(&embedded_root)?;
        let extracted = cms_original_certificates(cms)?;
        assert_eq!(
            extracted
                .iter()
                .map(|cert| cert.constructed_data())
                .collect::<Vec<_>>(),
            values
        );
        Ok(())
    }

    #[test]
    fn profile_contents_authorize_only_the_requested_bundle_team_and_groups() -> Result<()> {
        const TEAM: &str = "ABCDE12345";
        let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(2_000_000_000);
        let certificate = b"local fixture certificate bytes";
        let info = Dictionary::from_iter([("CFBundleIdentifier", Value::from("org.example.App"))]);
        let allowed = Dictionary::from_iter([
            (
                "com.apple.application-identifier",
                Value::from("ABCDE12345.org.example.*"),
            ),
            ("com.apple.developer.team-identifier", Value::from(TEAM)),
            (
                "keychain-access-groups",
                Value::Array(vec![Value::from("ABCDE12345.*")]),
            ),
            (
                "com.apple.security.application-groups",
                Value::Array(vec![Value::from("group.org.example.*")]),
            ),
        ]);
        let profile = Dictionary::from_iter([
            (
                "ExpirationDate",
                Value::Date(plist::Date::from(now + std::time::Duration::from_secs(600))),
            ),
            (
                "DeveloperCertificates",
                Value::Array(vec![Value::Data(certificate.to_vec())]),
            ),
            ("TeamIdentifier", Value::Array(vec![Value::from(TEAM)])),
            ("Entitlements", Value::Dictionary(allowed)),
        ]);
        let rights = Dictionary::from_iter([
            (
                "com.apple.application-identifier",
                Value::from("ABCDE12345.org.example.App"),
            ),
            ("com.apple.developer.team-identifier", Value::from(TEAM)),
            (
                "keychain-access-groups",
                Value::Array(vec![Value::from("ABCDE12345.org.example.shared")]),
            ),
            (
                "com.apple.security.application-groups",
                Value::Array(vec![Value::from("group.org.example.shared")]),
            ),
            ("com.apple.security.app-sandbox", Value::from(true)),
        ]);
        validate_profile_contents(&profile, certificate, Some(TEAM), &info, &rights, now)?;
        assert!(
            validate_profile_contents(&profile, b"other cert", Some(TEAM), &info, &rights, now)
                .is_err()
        );
        assert!(
            validate_profile_contents(
                &profile,
                certificate,
                Some("OTHER12345"),
                &info,
                &rights,
                now
            )
            .is_err()
        );
        assert!(
            validate_profile_contents(
                &profile,
                certificate,
                Some(TEAM),
                &info,
                &rights,
                now + std::time::Duration::from_secs(601)
            )
            .is_err()
        );
        assert!(
            validate_profile_contents(
                &profile,
                certificate,
                Some(TEAM),
                &Dictionary::from_iter([("CFBundleIdentifier", Value::from("org.unrelated.App"))]),
                &rights,
                now
            )
            .is_err()
        );
        for key in [
            "com.apple.application-identifier",
            "com.apple.developer.team-identifier",
        ] {
            let mut missing = rights.clone();
            missing.remove(key);
            assert!(
                validate_profile_contents(&profile, certificate, Some(TEAM), &info, &missing, now)
                    .is_err()
            );
        }
        for value in [
            Value::from("not an array"),
            Value::Array(vec![Value::from("ABCDE12345.*")]),
            Value::Array(vec![Value::from("OTHER12345.private")]),
        ] {
            let mut invalid = rights.clone();
            invalid.insert("keychain-access-groups".into(), value);
            assert!(
                validate_profile_contents(&profile, certificate, Some(TEAM), &info, &invalid, now)
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn local_signing_cannot_claim_an_apple_issuer_or_use_a_corrupt_self_signed_cert() -> Result<()>
    {
        use x509_certificate::CapturedX509Certificate;
        for oid in [
            [1, 2, 840, 113635, 100, 6, 1, 2],
            [1, 2, 840, 113635, 100, 6, 1, 12],
            [1, 2, 840, 113635, 100, 6, 1, 13],
        ] {
            let mut params = rcgen::CertificateParams::new(vec![]);
            params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::CodeSigning];
            params
                .custom_extensions
                .push(rcgen::CustomExtension::from_oid_content(&oid, vec![5, 0]));
            let cert = rcgen::Certificate::from_params(params)?;
            let identity = CertificateIdentity {
                cert: Some(CapturedX509Certificate::from_der(cert.serialize_der()?)?),
                key: Some(Box::new(InMemoryPrivateKey::from_pkcs8_der(
                    &cert.serialize_private_key_der(),
                )?)),
            };
            assert!(validate_identity(&identity).is_err());
        }
        let mut params = rcgen::CertificateParams::new(vec![]);
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::CodeSigning];
        let cert = rcgen::Certificate::from_params(params)?;
        let mut der = cert.serialize_der()?;
        let final_byte = der.last_mut().unwrap();
        *final_byte ^= 1;
        let identity = CertificateIdentity {
            cert: Some(CapturedX509Certificate::from_der(der)?),
            key: Some(Box::new(InMemoryPrivateKey::from_pkcs8_der(
                &cert.serialize_private_key_der(),
            )?)),
        };
        assert!(validate_identity(&identity).is_err());

        // A CMS signature and Apple's profile-signer extension alone cannot
        // make a disposable local certificate an authorized Apple issuer.
        let mut params = rcgen::CertificateParams::new(vec![]);
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::CodeSigning];
        params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[1, 2, 840, 113635, 4, 11],
                vec![5, 0],
            ));
        let cert = rcgen::Certificate::from_params(params)?;
        let fake = CertificateIdentity {
            cert: Some(CapturedX509Certificate::from_der(cert.serialize_der()?)?),
            key: Some(Box::new(InMemoryPrivateKey::from_pkcs8_der(
                &cert.serialize_private_key_der(),
            )?)),
        };
        let cms = cryptographic_message_syntax::SignedDataBuilder::default()
            .content_inline(b"<plist version=\"1.0\"><dict/></plist>".to_vec())
            .signer(cryptographic_message_syntax::SignerBuilder::new(
                fake.key.as_ref().unwrap().as_key_info_signer(),
                fake.cert.as_ref().unwrap().clone(),
            ))
            .build_der()?;
        let error = validate_profile(&cms, Some(&fake), &Dictionary::new(), &Dictionary::new())
            .unwrap_err();
        assert!(format!("{error:#}").contains("no trusted macOS signing certificate"));
        Ok(())
    }

    #[test]
    fn secure_timestamp_validates_the_signed_imprint_offline() -> Result<()> {
        use cryptographic_message_syntax::{
            Oid, SignedDataBuilder, SignerBuilder, asn1::rfc3161::OID_CONTENT_TYPE_TST_INFO,
        };
        // RFC 3161 TSTInfo v1, small test policy OID and fixed time, with a
        // SHA-256 imprint for the actual signature value in this fixture.
        let signature = b"CMS signature value for offline timestamp regression";
        let mut tst_info =
            hex::decode("304f02010106032a03043031300d060960864801650304020105000420")?;
        tst_info.extend(x509_certificate::DigestAlgorithm::Sha256.digest_data(signature));
        tst_info.extend(hex::decode("020101180f32303236303130313030303030305a")?);
        let mut params = rcgen::CertificateParams::new(vec![]);
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::TimeStamping];
        let certificate = rcgen::Certificate::from_params(params)?;
        let identity = CertificateIdentity {
            cert: Some(x509_certificate::CapturedX509Certificate::from_der(
                certificate.serialize_der()?,
            )?),
            key: Some(Box::new(InMemoryPrivateKey::from_pkcs8_der(
                &certificate.serialize_private_key_der(),
            )?)),
        };
        let make_token = |content_type: Oid| -> Result<Vec<u8>> {
            let signer = SignerBuilder::new(
                identity.key.as_ref().unwrap().as_key_info_signer(),
                identity.cert.as_ref().unwrap().clone(),
            )
            .content_type(content_type.clone());
            Ok(SignedDataBuilder::default()
                .content_type(content_type)
                .content_inline(tst_info.clone())
                .signer(signer)
                .build_der()?)
        };
        let raw = make_token(Oid(OID_CONTENT_TYPE_TST_INFO.as_ref().into()))?;
        let token = SignedData::parse_ber(&raw)?;
        verify_timestamp_token(&token, signature)?;
        let attribute = apple_codesign::validated_timestamp_attribute(&raw, signature, false)?;
        assert_eq!(attribute.values[0].as_slice(), raw.as_slice());
        assert!(apple_codesign::validated_timestamp_attribute(&raw, signature, true).is_err());
        assert!(verify_timestamp_token(&token, b"different signature value").is_err());
        assert!(
            apple_codesign::validated_timestamp_attribute(
                &raw,
                b"different signature value",
                false
            )
            .is_err()
        );
        let wrong_type = make_token(Oid(
            cryptographic_message_syntax::asn1::rfc5652::OID_ID_DATA
                .as_ref()
                .into(),
        ))?;
        assert!(verify_timestamp_token(&SignedData::parse_ber(&wrong_type)?, signature).is_err());
        let token_signature = token.signers().next().unwrap().signature();
        let signature_offset = raw
            .windows(token_signature.len())
            .position(|value| value == token_signature)
            .unwrap();
        let mut damaged = raw.clone();
        damaged[signature_offset + token_signature.len() - 1] ^= 1;
        assert!(verify_timestamp_token(&SignedData::parse_ber(&damaged)?, signature).is_err());

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("Timestamp.app");
        app(&path, &binary(false, Platform::MacOs, MH_EXECUTE)?)?;
        assert!(
            sign_macos_app(
                &path,
                &MacSigningOptions {
                    secure_timestamp: true,
                    ..Default::default()
                }
            )
            .is_err()
        );
        Ok(())
    }
}
