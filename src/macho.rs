use std::fs;
use std::path::Path;

use apple_codesign::{MachFile, MachOBinary, UniversalBinaryBuilder};
use goblin::mach::{
    cputype::CPU_TYPE_ARM64,
    load_command::{
        CommandVariant, LC_LAZY_LOAD_DYLIB, LC_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB,
        LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LoadCommand,
    },
};
use plist::{Dictionary, Value};

use crate::SigningError as Error;

/// Represents a Mach-O file and its entitlements.
pub struct MachO {
    data: Vec<u8>,
    path: std::path::PathBuf,
    entitlements: Option<Dictionary>,
}

impl MachO {
    pub fn new<P: AsRef<Path>>(path: P) -> Result<Self, Error> {
        let data = fs::read(&path)?;
        let macho_file = MachFile::parse(&data)?;
        let entitlements = macho_file.nth_macho(0)?.embedded_entitlements()?;

        Ok(MachO {
            data,
            path: path.as_ref().to_path_buf(),
            entitlements,
        })
    }

    pub fn macho_file(&self) -> MachFile<'_> {
        MachFile::parse(&self.data).expect("MachO struct should contain valid data")
    }

    pub fn entitlements(&self) -> &Option<Dictionary> {
        &self.entitlements
    }

    pub fn app_groups_for_entitlements(&self) -> Option<Vec<String>> {
        self.entitlements
            .as_ref()
            .and_then(|e| e.get("com.apple.security.application-groups")?.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_string().map(|s| s.to_string()))
                    .collect()
            })
    }

    fn modify_binaries<F>(&mut self, mut f: F) -> Result<(), Error>
    where
        F: FnMut(&MachOBinary<'_>) -> Result<Vec<u8>, Error>,
    {
        let macho_file = self.macho_file();
        let mut builder = UniversalBinaryBuilder::default();
        for binary in macho_file.iter_macho() {
            builder.add_binary(&f(binary)?)?;
        }
        self.data.clear();
        builder.write(&mut self.data)?;
        fs::write(&self.path, &self.data)?;
        Ok(())
    }

    pub fn add_dylib(&mut self, path: &str) -> Result<(), Error> {
        self.modify_binaries(|macho| macho.add_dylib_load_path(path))
    }

    pub fn replace_dylib(&mut self, old_path: &str, new_path: &str) -> Result<(), Error> {
        self.modify_binaries(|macho| macho.replace_dylib_load_path(old_path, new_path))
    }

    pub fn replace_sdk_version(&mut self, new_version: &str) -> Result<(), Error> {
        self.modify_binaries(|macho| macho.replace_sdk_version(new_version))
    }
}

pub trait MachOExt {
    fn embedded_entitlements(&self) -> Result<Option<Dictionary>, Error>;
    fn dylib_load_paths(&self) -> Result<Vec<String>, Error>;
    fn add_dylib_load_path(&self, path: &str) -> Result<Vec<u8>, Error>;
    fn replace_dylib_load_path(&self, old_path: &str, new_path: &str) -> Result<Vec<u8>, Error>;
    fn replace_sdk_version(&self, new_version: &str) -> Result<Vec<u8>, Error>;
}

impl<'a> MachOExt for MachOBinary<'a> {
    fn embedded_entitlements(&self) -> Result<Option<Dictionary>, Error> {
        if let Some(embedded_sig) = self.code_signature()?
            && let Some(slot) = embedded_sig.entitlements()?
        {
            let value = Value::from_reader_xml(slot.to_string().as_bytes())?;
            if let Value::Dictionary(dict) = value {
                return Ok(Some(dict));
            }
            return Err(Error::ProvisioningEntitlementsUnknown);
        }

        Ok(None)
    }

    fn dylib_load_paths(&self) -> Result<Vec<String>, Error> {
        Ok(self
            .macho
            .load_commands
            .iter()
            .filter(|cmd| DYLIB_COMMANDS.contains(&cmd.command.cmd()))
            .filter_map(|cmd| dylib_path(self.data, cmd).map(str::to_owned))
            .collect())
    }

    fn add_dylib_load_path(&self, path: &str) -> Result<Vec<u8>, Error> {
        let macho = &self.macho;
        let dylib_exists = macho
            .load_commands
            .iter()
            .any(|cmd| dylib_path(self.data, cmd) == Some(path));
        let is_64 = matches!(macho.header.cputype, CPU_TYPE_ARM64);
        let current_sizeofcmds = read_u32_le(self.data, 20);
        let current_ncmds = read_u32_le(self.data, 16);
        let mut data = self.data.to_vec();

        if dylib_exists {
            log::warn!("{}", crate::tr!("Dylib already exists in binary: {}", path));
            return Ok(data);
        }

        let header_size = if is_64 { 32 } else { 28 };

        // Calculate new load command size (must be 8-byte aligned)
        let dylib_path_len = path.len();
        let dylib_command_size = 24 + (dylib_path_len + 1).next_multiple_of(8);

        // Find the position to insert the new load command
        let sizeofcmds_offset = 20;
        let ncmds_offset = 16;

        // Find the minimum non-zero file offset from segments
        let min_fileoff = macho
            .load_commands
            .iter()
            .filter_map(|load_cmd| match &load_cmd.command {
                CommandVariant::Segment64(seg) if seg.filesize > 0 && seg.fileoff > 0 => {
                    Some(seg.fileoff)
                }
                CommandVariant::Segment32(seg) if seg.filesize > 0 && seg.fileoff > 0 => {
                    Some(seg.fileoff as u64)
                }
                _ => None,
            })
            .min()
            .unwrap_or(u64::MAX);

        // Calculate available space
        let load_commands_end = header_size + current_sizeofcmds as usize;
        let data_start = if min_fileoff < u64::MAX {
            min_fileoff as usize
        } else {
            data.len()
        };

        let available_space = data_start.saturating_sub(load_commands_end);

        if dylib_command_size > available_space {
            return Err(Error::Parse);
        }

        // Write the new load command into the available space (no splice needed!)
        let insert_offset = load_commands_end;
        let mut new_command = Vec::with_capacity(dylib_command_size);
        new_command.extend_from_slice(&LC_LOAD_WEAK_DYLIB.to_le_bytes()); // cmd
        new_command.extend_from_slice(&(dylib_command_size as u32).to_le_bytes()); // cmdsize

        // dylib_command structure:
        // struct dylib {
        //     uint32_t name;          // offset from start of load command to start of name string
        //     uint32_t timestamp;     // date/time stamp
        //     uint32_t current_version;
        //     uint32_t compatibility_version;
        // };
        new_command.extend_from_slice(&24u32.to_le_bytes()); // name.offset (sizeof dylib_command header = 8 + 16 = 24)
        new_command.extend_from_slice(&2u32.to_le_bytes()); // timestamp
        new_command.extend_from_slice(&0x00010000u32.to_le_bytes()); // current_version (1.0.0)
        new_command.extend_from_slice(&0x00010000u32.to_le_bytes()); // compatibility_version (1.0.0)
        new_command.extend_from_slice(path.as_bytes());
        new_command.resize(dylib_command_size, 0); // terminator and padding

        // Write directly into the existing padding space
        data[insert_offset..insert_offset + dylib_command_size].copy_from_slice(&new_command);

        // Update header fields
        let new_sizeofcmds = current_sizeofcmds + dylib_command_size as u32;
        let new_ncmds = current_ncmds + 1;

        data[sizeofcmds_offset..sizeofcmds_offset + 4]
            .copy_from_slice(&new_sizeofcmds.to_le_bytes());
        data[ncmds_offset..ncmds_offset + 4].copy_from_slice(&new_ncmds.to_le_bytes());

        Ok(data)
    }

    fn replace_dylib_load_path(&self, old_path: &str, new_path: &str) -> Result<Vec<u8>, Error> {
        let macho = &self.macho;
        let mut data = self.data.to_vec();

        let mut replacements = macho
            .load_commands
            .iter()
            .filter(|cmd| DYLIB_COMMANDS.contains(&cmd.command.cmd()))
            .filter(|cmd| dylib_path(self.data, cmd) == Some(old_path))
            .peekable();

        if replacements.peek().is_none() {
            log::warn!(
                "{}",
                crate::tr!(
                    "No matching dylib load commands found for path: {}",
                    old_path
                )
            );
            return Ok(data);
        }

        let required_space = (new_path.len() + 1).next_multiple_of(8);
        let old_total_size = (old_path.len() + 1).next_multiple_of(8);
        for cmd in replacements {
            let cmdsize = read_u32_le(self.data, cmd.offset + 4) as usize;
            let dylib_name_offset = cmd.offset + 24;
            let available_space = cmdsize - 24;
            if required_space > available_space {
                return Err(Error::Parse);
            }

            let name = &mut data[dylib_name_offset..];
            name[..old_total_size.min(available_space)].fill(0);
            name[..new_path.len()].copy_from_slice(new_path.as_bytes());
        }

        Ok(data)
    }

    fn replace_sdk_version(&self, new_version: &str) -> Result<Vec<u8>, Error> {
        let macho = &self.macho;
        let mut data = self.data.to_vec();

        let version_parts: Vec<&str> = new_version.split('.').collect();
        if version_parts.len() != 3 {
            return Err(Error::Parse);
        }
        let major: u32 = version_parts[0].parse().map_err(|_| Error::Parse)?;
        let minor: u32 = version_parts[1].parse().map_err(|_| Error::Parse)?;
        let patch: u32 = version_parts[2].parse().map_err(|_| Error::Parse)?;
        let new_version_encoded = (major << 16) | (minor << 8) | patch;

        for load_cmd in &macho.load_commands {
            if load_cmd.command.cmd() == goblin::mach::load_command::LC_BUILD_VERSION {
                let sdk_offset = load_cmd.offset + 16;

                if sdk_offset + 4 > data.len() {
                    return Err(Error::Parse);
                }

                data[sdk_offset..sdk_offset + 4]
                    .copy_from_slice(&new_version_encoded.to_le_bytes());
            }
        }

        Ok(data)
    }
}

const DYLIB_COMMANDS: &[u32] = &[
    LC_LOAD_DYLIB,
    LC_LOAD_WEAK_DYLIB,
    LC_REEXPORT_DYLIB,
    LC_LAZY_LOAD_DYLIB,
    LC_LOAD_UPWARD_DYLIB,
];

fn read_u32_le(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

fn dylib_path<'a>(data: &'a [u8], cmd: &LoadCommand) -> Option<&'a str> {
    let relative = match &cmd.command {
        CommandVariant::LoadDylib(dylib) => dylib.dylib.name,
        _ => u32::from_le_bytes(data.get(cmd.offset + 8..cmd.offset + 12)?.try_into().ok()?),
    };
    let start = cmd.offset.checked_add(relative as usize)?;
    if start >= data.len() {
        return None;
    }
    let name = data[start..].split(|&byte| byte == 0).next()?;
    std::str::from_utf8(name).ok()
}
