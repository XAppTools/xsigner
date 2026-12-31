// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Code signing verification.
//!
//! This module implements functionality for verifying code signatures on
//! Mach-O binaries.
//!
//! # Verification Caveats
//!
//! **Verification performed by this code will vary from what Apple tools
//! do. Do not use successful verification from this code as validation that
//! Apple software will accept a signature.**
//!
//! We aim for our verification code to be as comprehensive as possible. But
//! there are things it doesn't yet or won't ever do. For example, we have
//! no clue of the full extent of verification that Apple performs because
//! that code is proprietary. We know some of the things that are done and
//! we have verification for a subset of them. Read the code or the set of
//! verification problem types enumerated by [VerificationProblemType] to get
//! a sense of what we do.

use {
    crate::{
        apple_certificates::KnownCertificate,
        certificate::{AppleCertificate, CertificateAuthorityExtension},
        code_directory::CodeDirectoryBlob,
        embedded_signature::{CodeSigningSlot, EmbeddedSignature},
        error::AppleCodesignError,
        macho::{MachFile, MachOBinary},
    },
    bcder::{decode::Constructed, Integer, Mode, Oid, Tag},
    cryptographic_message_syntax::{
        asn1::{
            rfc3161::{TstInfo, OID_CONTENT_TYPE_TST_INFO},
            rfc5652::{
                CmsVersion, DigestAlgorithmIdentifiers, EncapsulatedContentInfo, SignerInfos,
                OID_ID_SIGNED_DATA,
            },
        },
        CmsError, SignedData,
    },
    std::path::PathBuf,
    x509_certificate::{CapturedX509Certificate, DigestAlgorithm, SignatureAlgorithm},
};

/// Extract the original X.509 certificate encodings from CMS SignedData.
/// Re-encoding a parsed certificate can change its signed body.
pub fn cms_original_certificates(
    data: &[u8],
) -> Result<Vec<CapturedX509Certificate>, AppleCodesignError> {
    let certificates = Constructed::decode(data, Mode::Ber, |cons| {
        cons.take_sequence(|cons| {
            if Oid::take_from(cons)? != OID_ID_SIGNED_DATA {
                return Err(cons.content_err("expected CMS SignedData"));
            }
            cons.take_constructed_if(Tag::CTX_0, |cons| {
                cons.take_sequence(|cons| {
                    CmsVersion::take_from(cons)?;
                    DigestAlgorithmIdentifiers::take_from(cons)?;
                    EncapsulatedContentInfo::take_from(cons)?;
                    let certificates = cons
                        .take_opt_constructed_if(Tag::CTX_0, |cons| {
                            let mut certificates = Vec::new();
                            loop {
                                let mut present = false;
                                let certificate = cons.capture(|cons| {
                                    present = cons
                                        .take_opt_sequence(|sequence| sequence.skip_all())?
                                        .is_some();
                                    Ok(())
                                })?;
                                if !present {
                                    break;
                                }
                                certificates.push(certificate);
                            }
                            Ok(certificates)
                        })?
                        .unwrap_or_default();
                    cons.take_opt_constructed_if(Tag::CTX_1, |cons| cons.skip_all())?;
                    SignerInfos::take_from(cons)?;
                    Ok(certificates)
                })
            })
        })
    })
    .map_err(AppleCodesignError::CertificateDecode)?;
    certificates
        .into_iter()
        .map(|cert| CapturedX509Certificate::from_der(cert.as_slice().to_vec()).map_err(Into::into))
        .collect()
}

/// Verify an RFC 3161 token's local cryptographic integrity and its binding to
/// the signature that was sent for timestamping. This does not evaluate TSA
/// certificate trust or revocation policy.
pub fn verify_timestamp_token(
    token: &SignedData,
    signature: &[u8],
) -> Result<(), AppleCodesignError> {
    let invalid = |message: &str| AppleCodesignError::InvalidBinary(message.to_string());
    let mut signers = token.signers();
    let signer = signers
        .next()
        .ok_or_else(|| invalid("timestamp token has no signer"))?;
    if signers.next().is_some() {
        return Err(invalid("timestamp token has multiple signers"));
    }
    if !signer
        .signed_attributes()
        .is_some_and(|attrs| attrs.content_type() == &OID_CONTENT_TYPE_TST_INFO)
    {
        return Err(invalid("timestamp token has invalid content type"));
    }
    signer.verify_signature_with_signed_data(token)?;
    signer.verify_message_digest_with_signed_data(token)?;
    let info = timestamp_info(token)?;
    if info.version != Integer::from(1) {
        return Err(invalid("unsupported timestamp TSTInfo version"));
    }
    let algorithm = DigestAlgorithm::try_from(&info.message_imprint.hash_algorithm)?;
    if info.message_imprint.hashed_message.to_bytes().as_ref() != algorithm.digest_data(signature) {
        return Err(invalid("timestamp token does not match the code signature"));
    }
    Ok(())
}

fn timestamp_info(token: &SignedData) -> Result<TstInfo, AppleCodesignError> {
    let content = token.signed_content().ok_or_else(|| {
        AppleCodesignError::InvalidBinary("timestamp token is missing TSTInfo".into())
    })?;
    Constructed::decode(content, Mode::Der, TstInfo::take_from).map_err(|error| {
        AppleCodesignError::InvalidBinary(format!("invalid timestamp TSTInfo: {error}"))
    })
}

/// Verify that an explicitly requested Apple timestamp came from an Apple
/// Timestamp CA chain. The raw certs must be used for issuer-signature checks.
/// Revocation checking remains the responsibility of Apple's platform policy.
pub(crate) fn verify_apple_timestamp_chain(
    token: &SignedData,
    token_der: &[u8],
) -> Result<(), AppleCodesignError> {
    let invalid = |message: &str| AppleCodesignError::InvalidBinary(message.to_string());
    let signer = token
        .signers()
        .next()
        .ok_or_else(|| invalid("timestamp token has no signer"))?;
    let (issuer, serial) = signer
        .certificate_issuer_and_serial()
        .ok_or_else(|| invalid("timestamp token has no signer certificate identifier"))?;
    let certificates = cms_original_certificates(token_der)?;
    let mut matching = certificates
        .iter()
        .filter(|cert| cert.issuer_name() == issuer && cert.serial_number_asn1() == serial);
    let certificate = matching
        .next()
        .ok_or_else(|| invalid("timestamp signer certificate missing"))?;
    if matching.next().is_some() {
        return Err(invalid("ambiguous timestamp signer certificate"));
    }
    let chain = certificate.resolve_signing_chain(
        certificates
            .iter()
            .chain(KnownCertificate::all().iter().copied()),
    );
    if !chain.iter().any(|cert| cert.is_apple_root_ca())
        || !chain.iter().any(|cert| {
            cert.apple_ca_extensions()
                .contains(&CertificateAuthorityExtension::AppleTimestamp)
        })
    {
        return Err(invalid(
            "timestamp signer does not chain to a known Apple Timestamp CA and Apple root",
        ));
    }
    let time = chrono::DateTime::<chrono::Utc>::from(timestamp_info(token)?.gen_time);
    if !certificate.time_constraints_valid(Some(time))
        || chain
            .iter()
            .filter(|cert| !cert.is_apple_root_ca())
            .any(|cert| !cert.time_constraints_valid(Some(time)))
    {
        return Err(invalid(
            "Apple timestamp certificate was outside its validity period",
        ));
    }
    let raw: &x509_certificate::rfc5280::Certificate = certificate.as_ref();
    if !raw.iter_extensions().any(|ext| {
        ext.id.to_string() == "2.5.29.37"
            && ext.critical == Some(true)
            && ext
                .try_decode_sequence_single_oid()
                .is_some_and(|oid| oid.to_string() == "1.3.6.1.5.5.7.3.8")
    }) {
        return Err(invalid(
            "Apple timestamp signer certificate has no exclusive critical timestamp EKU",
        ));
    }
    Ok(())
}

/// Context for a verification issue.
#[derive(Clone, Debug)]
pub struct VerificationContext {
    /// Path of binary.
    pub path: Option<PathBuf>,

    /// Index of Mach-O binary within a fat binary that is problematic.
    pub fat_index: Option<usize>,
}

/// Describes a problem with verification.
#[derive(Debug)]
pub enum VerificationProblemType {
    IoError(std::io::Error),
    MachOParseError(AppleCodesignError),
    NoMachOSignatureData,
    MachOSignatureError(AppleCodesignError),
    LinkeditNotLastSegment,
    SignatureNotLastLinkeditData,
    NoCryptographicSignature,
    CmsError(CmsError),
    CmsOldDigestAlgorithm(DigestAlgorithm),
    CmsOldSignatureAlgorithm(SignatureAlgorithm),
    NoCodeDirectory,
    CodeDigestError(AppleCodesignError),
    CodeDigestMissingEntry(usize, Vec<u8>),
    CodeDigestExtraEntry(usize, Vec<u8>),
    CodeDigestMismatch(usize, Vec<u8>, Vec<u8>),
    SlotDigestMissing(CodeSigningSlot),
    ExtraSlotDigest(CodeSigningSlot, Vec<u8>),
    SlotDigestMismatch(CodeSigningSlot, Vec<u8>, Vec<u8>),
    SlotDigestError(AppleCodesignError),
}

#[derive(Debug)]
pub struct VerificationProblem {
    pub context: VerificationContext,
    pub problem: VerificationProblemType,
}

impl std::fmt::Display for VerificationProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let context = match (&self.context.path, &self.context.fat_index) {
            (None, None) => None,
            (Some(path), None) => Some(format!("{}", path.display())),
            (None, Some(index)) => Some(format!("@{index}")),
            (Some(path), Some(index)) => Some(format!("{}@{}", path.display(), index)),
        };

        let message = match &self.problem {
            VerificationProblemType::IoError(e) => format!("I/O error: {e}"),
            VerificationProblemType::MachOParseError(e) => format!("Mach-O parse failure: {e}"),
            VerificationProblemType::NoMachOSignatureData => {
                "Mach-O signature data not found".to_string()
            }
            VerificationProblemType::MachOSignatureError(e) => {
                format!("error parsing Mach-O signature data: {e:?}")
            }
            VerificationProblemType::LinkeditNotLastSegment => {
                "__LINKEDIT isn't last Mach-O segment".to_string()
            }
            VerificationProblemType::SignatureNotLastLinkeditData => {
                "signature isn't last data in __LINKEDIT segment".to_string()
            }
            VerificationProblemType::NoCryptographicSignature => {
                "no cryptographic signature present".to_string()
            }
            VerificationProblemType::CmsError(e) => format!("CMS error: {e}"),
            VerificationProblemType::CmsOldDigestAlgorithm(alg) => {
                format!("insecure digest algorithm used: {alg:?}")
            }
            VerificationProblemType::CmsOldSignatureAlgorithm(alg) => {
                format!("insecure signature algorithm used: {alg:?}")
            }
            VerificationProblemType::NoCodeDirectory => "no code directory".to_string(),
            VerificationProblemType::CodeDigestError(e) => {
                format!("error computing code digests: {e:?}")
            }
            VerificationProblemType::CodeDigestMissingEntry(index, digest) => {
                format!(
                    "code digest missing entry at index {} for digest {}",
                    index,
                    hex::encode(digest)
                )
            }
            VerificationProblemType::CodeDigestExtraEntry(index, digest) => {
                format!(
                    "code digest contains extra entry index {} with digest {}",
                    index,
                    hex::encode(digest)
                )
            }
            VerificationProblemType::CodeDigestMismatch(index, cd_digest, actual_digest) => {
                format!(
                    "code digest mismatch for entry {}; recorded digest {}, actual {}",
                    index,
                    hex::encode(cd_digest),
                    hex::encode(actual_digest)
                )
            }
            VerificationProblemType::SlotDigestMissing(slot) => {
                format!("missing digest for slot {slot:?}")
            }
            VerificationProblemType::ExtraSlotDigest(slot, digest) => {
                format!(
                    "slot digest contains digest for slot not in signature: {:?} with digest {}",
                    slot,
                    hex::encode(digest)
                )
            }
            VerificationProblemType::SlotDigestMismatch(slot, cd_digest, actual_digest) => {
                format!(
                    "slot digest mismatch for slot {:?}; recorded digest {}, actual {}",
                    slot,
                    hex::encode(cd_digest),
                    hex::encode(actual_digest)
                )
            }
            VerificationProblemType::SlotDigestError(e) => {
                format!("error computing slot digest: {e:?}")
            }
        };

        match context {
            Some(context) => f.write_fmt(format_args!("{context}: {message}")),
            None => f.write_str(&message),
        }
    }
}

/// Verifies unparsed Mach-O data.
///
/// Returns a vector of problems detected. An empty vector means no
/// problems were found.
pub fn verify_macho_data(data: impl AsRef<[u8]>) -> Vec<VerificationProblem> {
    let context = VerificationContext {
        path: None,
        fat_index: None,
    };

    verify_macho_data_internal(data, context)
}

fn verify_macho_data_internal(
    data: impl AsRef<[u8]>,
    context: VerificationContext,
) -> Vec<VerificationProblem> {
    match MachFile::parse(data.as_ref()) {
        Ok(mach) => {
            let mut problems = vec![];

            for macho in mach.into_iter() {
                let mut context = context.clone();
                context.fat_index = macho.index;

                problems.extend(verify_macho_internal(&macho, context));
            }

            problems
        }
        Err(e) => {
            vec![VerificationProblem {
                context,
                problem: VerificationProblemType::MachOParseError(e),
            }]
        }
    }
}

/// Verifies a parsed Mach-O binary.
///
/// Returns a vector of problems detected. An empty vector means no
/// problems were found.
pub fn verify_macho(macho: &MachOBinary) -> Vec<VerificationProblem> {
    verify_macho_internal(
        macho,
        VerificationContext {
            path: None,
            fat_index: None,
        },
    )
}

fn verify_macho_internal(
    macho: &MachOBinary,
    context: VerificationContext,
) -> Vec<VerificationProblem> {
    let signature_data = match macho.find_signature_data() {
        Ok(Some(data)) => data,
        Ok(None) => {
            return vec![VerificationProblem {
                context,
                problem: VerificationProblemType::NoMachOSignatureData,
            }];
        }
        Err(e) => {
            return vec![VerificationProblem {
                context,
                problem: VerificationProblemType::MachOSignatureError(e),
            }];
        }
    };

    let mut problems = vec![];

    // __LINKEDIT segment should be the last segment.
    if signature_data.linkedit_segment_index != macho.macho.segments.len() - 1 {
        problems.push(VerificationProblem {
            context: context.clone(),
            problem: VerificationProblemType::LinkeditNotLastSegment,
        });
    }

    // Signature data should be the last data in the __LINKEDIT segment.
    if signature_data.signature_segment_end_offset != signature_data.linkedit_segment_data.len() {
        problems.push(VerificationProblem {
            context: context.clone(),
            problem: VerificationProblemType::SignatureNotLastLinkeditData,
        });
    }

    let signature = match macho.code_signature() {
        Ok(Some(signature)) => signature,
        Ok(None) => {
            panic!("no signature should have been handled above");
        }
        Err(e) => {
            problems.push(VerificationProblem {
                context,
                problem: VerificationProblemType::MachOSignatureError(e),
            });

            // Can't do anything more if we couldn't parse the signature data.
            return problems;
        }
    };

    match signature.signature_data() {
        Ok(Some(cms_blob)) if !cms_blob.is_empty() => {
            problems.extend(verify_cms_signature(cms_blob, context.clone()));
        }
        Ok(_) => problems.push(VerificationProblem {
            context: context.clone(),
            problem: VerificationProblemType::NoCryptographicSignature,
        }),
        Err(e) => {
            problems.push(VerificationProblem {
                context: context.clone(),
                problem: VerificationProblemType::MachOSignatureError(e),
            });
        }
    }

    match signature.code_directory() {
        Ok(Some(cd)) => {
            problems.extend(verify_code_directory(macho, &signature, &cd, context));
        }
        Ok(None) => {
            problems.push(VerificationProblem {
                context,
                problem: VerificationProblemType::NoCodeDirectory,
            });
        }
        Err(e) => {
            problems.push(VerificationProblem {
                context,
                problem: VerificationProblemType::MachOSignatureError(e),
            });
        }
    }

    problems
}

fn verify_cms_signature(data: &[u8], context: VerificationContext) -> Vec<VerificationProblem> {
    let signed_data = match SignedData::parse_ber(data) {
        Ok(signed_data) => signed_data,
        Err(e) => {
            return vec![VerificationProblem {
                context,
                problem: VerificationProblemType::CmsError(e),
            }];
        }
    };

    let mut problems = vec![];

    for signer in signed_data.signers() {
        match signer.digest_algorithm() {
            DigestAlgorithm::Sha1 => {
                problems.push(VerificationProblem {
                    context: context.clone(),
                    problem: VerificationProblemType::CmsOldDigestAlgorithm(
                        signer.digest_algorithm(),
                    ),
                });
            }
            DigestAlgorithm::Sha384 => {}
            DigestAlgorithm::Sha256 => {}
            DigestAlgorithm::Sha512 => {}
        }

        match signer.signature_algorithm() {
            SignatureAlgorithm::RsaSha256
            | SignatureAlgorithm::RsaSha384
            | SignatureAlgorithm::RsaSha512
            | SignatureAlgorithm::EcdsaSha256
            | SignatureAlgorithm::EcdsaSha384
            | SignatureAlgorithm::Ed25519
            | SignatureAlgorithm::NoSignature(_) => {}
            SignatureAlgorithm::RsaSha1 => {
                problems.push(VerificationProblem {
                    context: context.clone(),
                    problem: VerificationProblemType::CmsOldSignatureAlgorithm(
                        signer.signature_algorithm(),
                    ),
                });
            }
        }

        match signer.verify_signature_with_signed_data(&signed_data) {
            Ok(()) => {}
            Err(e) => {
                problems.push(VerificationProblem {
                    context: context.clone(),
                    problem: VerificationProblemType::CmsError(e),
                });
            }
        }

        // TODO verify key length meets standards.
        // TODO verify CA chain is fully present.
        // TODO verify signing cert chains to Apple?
    }

    problems
}

fn verify_code_directory(
    macho: &MachOBinary,
    signature: &EmbeddedSignature,
    cd: &CodeDirectoryBlob,
    context: VerificationContext,
) -> Vec<VerificationProblem> {
    let mut problems = vec![];

    match macho.code_digests(cd.digest_type, cd.page_size as _) {
        Ok(digests) => {
            let mut cd_iter = cd.code_digests.iter().enumerate();
            let mut actual_iter = digests.iter().enumerate();

            loop {
                match (cd_iter.next(), actual_iter.next()) {
                    (None, None) => {
                        break;
                    }
                    (Some((cd_index, cd_digest)), Some((_, actual_digest))) => {
                        if &cd_digest.data != actual_digest {
                            problems.push(VerificationProblem {
                                context: context.clone(),
                                problem: VerificationProblemType::CodeDigestMismatch(
                                    cd_index,
                                    cd_digest.to_vec(),
                                    actual_digest.clone(),
                                ),
                            });
                        }
                    }
                    (None, Some((actual_index, actual_digest))) => {
                        problems.push(VerificationProblem {
                            context: context.clone(),
                            problem: VerificationProblemType::CodeDigestMissingEntry(
                                actual_index,
                                actual_digest.clone(),
                            ),
                        });
                    }
                    (Some((cd_index, cd_digest)), None) => {
                        problems.push(VerificationProblem {
                            context: context.clone(),
                            problem: VerificationProblemType::CodeDigestExtraEntry(
                                cd_index,
                                cd_digest.to_vec(),
                            ),
                        });
                    }
                }
            }
        }
        Err(e) => {
            problems.push(VerificationProblem {
                context: context.clone(),
                problem: VerificationProblemType::CodeDigestError(e),
            });
        }
    }

    // All slots beneath some threshold should have a special hash.
    // It isn't clear where this threshold is. But the alternate code directory and
    // CMS slots appear to start at 0x1000. We set our limit at 32, which seems
    // reasonable considering there are ~10 defined slots starting at value 0.
    //
    // The code directory doesn't have a digest because one cannot hash self.
    for blob in &signature.blobs {
        let slot = blob.slot;

        if u32::from(slot) < 32
            && !cd.slot_digests().contains_key(&slot)
            && slot != CodeSigningSlot::CodeDirectory
        {
            problems.push(VerificationProblem {
                context: context.clone(),
                problem: VerificationProblemType::SlotDigestMissing(slot),
            });
        }
    }

    let max_slot = cd
        .slot_digests()
        .keys()
        .map(|slot| u32::from(*slot))
        .filter(|slot| *slot < 32)
        .max()
        .unwrap_or(0);

    let null_digest = b"\0".repeat(cd.digest_size as usize);

    // Verify the special/slot digests we do have match reality.
    for (slot, cd_digest) in cd.slot_digests().iter() {
        match signature.find_slot(*slot) {
            Some(entry) => match entry.digest_with(cd.digest_type) {
                Ok(actual_digest) => {
                    if actual_digest != cd_digest.to_vec() {
                        problems.push(VerificationProblem {
                            context: context.clone(),
                            problem: VerificationProblemType::SlotDigestMismatch(
                                *slot,
                                cd_digest.to_vec(),
                                actual_digest,
                            ),
                        });
                    }
                }
                Err(e) => {
                    problems.push(VerificationProblem {
                        context: context.clone(),
                        problem: VerificationProblemType::SlotDigestError(e),
                    });
                }
            },
            None => {
                // Some slots have external provided from somewhere that isn't a blob.
                if slot.has_external_content() {
                    // TODO need to validate this external content somewhere.
                }
                // But slots with a null digest (all 0s) exist as placeholders when there
                // is a higher numbered slot present.
                else if u32::from(*slot) >= max_slot || cd_digest.to_vec() != null_digest {
                    problems.push(VerificationProblem {
                        context: context.clone(),
                        problem: VerificationProblemType::ExtraSlotDigest(
                            *slot,
                            cd_digest.to_vec(),
                        ),
                    });
                }
            }
        }
    }

    // TODO verify code_limit[_64] is appropriate.
    // TODO verify exec_seg_base is appropriate.

    problems
}
