// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use {
    goblin::mach::MachO,
    object::{
        endian::BigEndian,
        macho::{FatArch32, FatArch64, FatHeader, CPU_SUBTYPE_MASK, FAT_MAGIC, FAT_MAGIC_64},
        read::macho::{FatArch, MachOFatFile32, MachOFatFile64},
    },
    std::{collections::BTreeSet, io::Write, mem::size_of},
    thiserror::Error,
};

#[derive(Debug, Error)]
pub enum UniversalMachOError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("mach-o parse error: {0}")]
    Goblin(#[from] goblin::error::Error),
    #[error("scroll error: {0}")]
    Scroll(#[from] scroll::Error),
    #[error("fat Mach-O parse error: {0}")]
    Object(#[from] object::Error),
    #[error("invalid universal Mach-O: {0}")]
    Invalid(String),
}

/// One raw architecture slice from a universal Mach-O or archive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UniversalSlice<'a> {
    pub cputype: u32,
    pub cpusubtype: u32,
    pub data: &'a [u8],
}

fn magic(data: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(data.get(..4)?.try_into().ok()?))
}

pub(crate) fn is_fat64(data: &[u8]) -> bool {
    magic(data) == Some(FAT_MAGIC_64)
}

/// Read the slices of a FAT32 or FAT64 container in its original record order.
///
/// Returns `None` if the data does not have a universal magic. The caller
/// can then parse it as a thin Mach-O. Validates the architecture records,
/// offsets, sizes, declared alignment, and non-overlapping slice ranges.
/// Slice contents are returned unchanged, including static archives.
pub fn universal_slices(
    data: &[u8],
) -> Result<Option<Vec<UniversalSlice<'_>>>, UniversalMachOError> {
    match magic(data) {
        Some(FAT_MAGIC) => {
            let file = MachOFatFile32::parse(data)?;
            parse_slices(data, file.arches()).map(Some)
        }
        Some(FAT_MAGIC_64) => {
            let file = MachOFatFile64::parse(data)?;
            if file
                .arches()
                .iter()
                .any(|arch| arch.reserved.get(BigEndian) != 0)
            {
                return Err(UniversalMachOError::Invalid(
                    "nonzero FAT64 reserved field".into(),
                ));
            }
            parse_slices(data, file.arches()).map(Some)
        }
        _ => Ok(None),
    }
}

fn parse_slices<'a, A: FatArch>(
    data: &'a [u8],
    arches: &[A],
) -> Result<Vec<UniversalSlice<'a>>, UniversalMachOError> {
    if arches.is_empty() {
        return Err(UniversalMachOError::Invalid(
            "no architecture records".into(),
        ));
    }
    // The dependency already checked that the complete table fits in data.
    let table_end = (size_of::<FatHeader>() + std::mem::size_of_val(arches)) as u64;
    let mut ranges = Vec::with_capacity(arches.len());
    let mut slices = Vec::with_capacity(arches.len());
    let mut architectures = BTreeSet::new();
    for (index, arch) in arches.iter().enumerate() {
        let (offset, size) = arch.file_range();
        let alignment = 1u64.checked_shl(arch.align()).ok_or_else(|| {
            UniversalMachOError::Invalid(format!("invalid alignment for slice {index}"))
        })?;
        let end = offset.checked_add(size).ok_or_else(|| {
            UniversalMachOError::Invalid(format!("overflow in slice {index} range"))
        })?;
        if size == 0 || offset < table_end || offset % alignment != 0 || end > data.len() as u64 {
            return Err(UniversalMachOError::Invalid(format!(
                "invalid range or alignment for slice {index}: offset {offset}, size {size}, alignment {alignment}"
            )));
        }
        if !architectures.insert((arch.cputype(), arch.cpusubtype())) {
            return Err(UniversalMachOError::Invalid(format!(
                "duplicate architecture record for slice {index}"
            )));
        }
        ranges.push((offset, end, index));
        slices.push(UniversalSlice {
            cputype: arch.cputype(),
            cpusubtype: arch.cpusubtype(),
            data: arch.data(data)?,
        });
    }
    ranges.sort_unstable_by_key(|range| range.0);
    for pair in ranges.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(UniversalMachOError::Invalid(format!(
                "overlapping slices {} and {}",
                pair[0].2, pair[1].2
            )));
        }
    }
    Ok(slices)
}

pub(crate) fn validate_slice_header(
    slice: &UniversalSlice<'_>,
    macho: &MachO<'_>,
) -> Result<(), UniversalMachOError> {
    // Capability bits do not change the Mach-O CPU subtype's identity.
    if slice.cputype != macho.header.cputype
        || (slice.cpusubtype & !CPU_SUBTYPE_MASK) != (macho.header.cpusubtype & !CPU_SUBTYPE_MASK)
    {
        return Err(UniversalMachOError::Invalid(
            "slice CPU does not match the fat architecture record".into(),
        ));
    }
    Ok(())
}

#[derive(Clone)]
struct OwnedSlice {
    cputype: u32,
    cpusubtype: u32,
    data: Vec<u8>,
}

impl From<UniversalSlice<'_>> for OwnedSlice {
    fn from(slice: UniversalSlice<'_>) -> Self {
        Self {
            cputype: slice.cputype,
            cpusubtype: slice.cpusubtype,
            data: slice.data.to_owned(),
        }
    }
}

/// Interface for constructing a universal Mach-O binary.
#[derive(Clone, Default)]
pub struct UniversalBinaryBuilder {
    binaries: Vec<OwnedSlice>,
    force_fat64: bool,
}

impl UniversalBinaryBuilder {
    pub fn add_binary(&mut self, data: impl AsRef<[u8]>) -> Result<usize, UniversalMachOError> {
        let data = data.as_ref();
        if let Some(slices) = universal_slices(data)? {
            for slice in &slices {
                if slice.data.starts_with(goblin::archive::MAGIC) {
                    goblin::archive::Archive::parse(slice.data)?;
                } else {
                    validate_slice_header(slice, &MachO::parse(slice.data, 0)?)?;
                }
            }
            self.force_fat64 |= is_fat64(data);
            let count = slices.len();
            self.binaries
                .extend(slices.into_iter().map(OwnedSlice::from));
            Ok(count)
        } else {
            self.binaries.push(thin_slice(data)?.into());
            Ok(1)
        }
    }

    /// Write a universal Mach-O to the given writer.
    pub fn write(&self, writer: &mut impl Write) -> Result<(), UniversalMachOError> {
        let slices = self
            .binaries
            .iter()
            .map(|binary| UniversalSlice {
                cputype: binary.cputype,
                cpusubtype: binary.cpusubtype,
                data: &binary.data,
            })
            .collect::<Vec<_>>();
        write_slices(writer, &slices, self.force_fat64)
    }
}

fn thin_slice(data: &[u8]) -> Result<UniversalSlice<'_>, UniversalMachOError> {
    if data.starts_with(goblin::archive::MAGIC) {
        let archive = goblin::archive::Archive::parse(data)?;
        let mut architecture = None;
        for index in 0..archive.len() {
            let member = archive
                .get_at(index)
                .ok_or_else(|| UniversalMachOError::Invalid("missing archive member".into()))?;
            let name = member.extended_name();
            let start = usize::try_from(member.offset).map_err(|_| {
                UniversalMachOError::Invalid(format!("archive member {name} has an invalid offset"))
            })?;
            let bytes = start
                .checked_add(member.size())
                .and_then(|end| data.get(start..end))
                .ok_or_else(|| {
                    UniversalMachOError::Invalid(format!(
                        "archive member {name} exceeds input bounds"
                    ))
                })?;
            let object = MachO::parse(bytes, 0)?;
            if object.header.filetype != goblin::mach::header::MH_OBJECT {
                return Err(UniversalMachOError::Invalid(format!(
                    "archive member {name} is not a Mach-O object"
                )));
            }
            let current = (
                object.header.cputype,
                object.header.cpusubtype & !CPU_SUBTYPE_MASK,
            );
            if architecture.is_some_and(|previous| previous != current) {
                return Err(UniversalMachOError::Invalid(format!(
                    "archive member {name} has a different CPU architecture"
                )));
            }
            architecture = Some(current);
        }
        let (cputype, cpusubtype) = architecture.ok_or_else(|| {
            UniversalMachOError::Invalid("static archive has no Mach-O object members".into())
        })?;
        return Ok(UniversalSlice {
            cputype,
            cpusubtype,
            data,
        });
    }
    let macho = MachO::parse(data, 0)?;
    Ok(UniversalSlice {
        cputype: macho.header.cputype,
        cpusubtype: macho.header.cpusubtype,
        data,
    })
}

/// Create a universal Mach-O or static archive from existing thin inputs.
/// Automatically use FAT64 if any slice size or offset cannot fit in FAT32.
pub fn create_universal_macho<'a>(
    writer: &mut impl Write,
    binaries: impl Iterator<Item = &'a [u8]>,
) -> Result<(), UniversalMachOError> {
    create_universal_macho_with_format(writer, binaries, false)
}

pub(crate) fn create_universal_macho_with_format<'a>(
    writer: &mut impl Write,
    binaries: impl Iterator<Item = &'a [u8]>,
    force_fat64: bool,
) -> Result<(), UniversalMachOError> {
    let slices = binaries.map(thin_slice).collect::<Result<Vec<_>, _>>()?;
    write_slices(writer, &slices, force_fat64)
}

// Preserve the 16 KiB slice alignment used by the original writer.
const ALIGN_VALUE: u32 = 14;
const ALIGNMENT: u64 = 1 << ALIGN_VALUE;
const FAT32_RECORD_SIZE: u64 = size_of::<FatArch32>() as u64;
const FAT64_RECORD_SIZE: u64 = size_of::<FatArch64>() as u64;
const HEADER_SIZE: u64 = size_of::<FatHeader>() as u64;

#[derive(Debug, Eq, PartialEq)]
struct Layout {
    fat64: bool,
    offsets: Vec<u64>,
}

fn align_offset(offset: u64) -> Result<u64, UniversalMachOError> {
    offset
        .checked_add((ALIGNMENT - offset % ALIGNMENT) % ALIGNMENT)
        .ok_or_else(|| UniversalMachOError::Invalid("universal output size overflow".into()))
}

fn plan_layout(sizes: &[u64], force_fat64: bool) -> Result<Layout, UniversalMachOError> {
    let count = u32::try_from(sizes.len()).map_err(|_| {
        UniversalMachOError::Invalid("too many universal architecture records".into())
    })?;
    if sizes.is_empty() || sizes.contains(&0) {
        return Err(UniversalMachOError::Invalid(
            "universal output requires nonempty slices".into(),
        ));
    }

    let layout = |fat64| -> Result<Layout, UniversalMachOError> {
        let record_size = if fat64 {
            FAT64_RECORD_SIZE
        } else {
            FAT32_RECORD_SIZE
        };
        let mut offset = HEADER_SIZE + u64::from(count) * record_size;
        let mut offsets = Vec::with_capacity(sizes.len());
        for &size in sizes {
            offset = align_offset(offset)?;
            offsets.push(offset);
            offset = offset.checked_add(size).ok_or_else(|| {
                UniversalMachOError::Invalid("universal output size overflow".into())
            })?;
        }
        Ok(Layout { fat64, offsets })
    };

    if !force_fat64 {
        let fat32 = layout(false)?;
        if sizes
            .iter()
            .chain(&fat32.offsets)
            .all(|&value| value <= u64::from(u32::MAX))
        {
            return Ok(fat32);
        }
    }
    layout(true)
}

fn write_slices(
    writer: &mut impl Write,
    slices: &[UniversalSlice<'_>],
    force_fat64: bool,
) -> Result<(), UniversalMachOError> {
    let mut architectures = BTreeSet::new();
    let mut sizes = Vec::with_capacity(slices.len());
    for slice in slices {
        if !architectures.insert((slice.cputype, slice.cpusubtype)) {
            return Err(UniversalMachOError::Invalid(
                "duplicate universal architecture".into(),
            ));
        }
        sizes.push(slice.data.len() as u64);
    }
    let layout = plan_layout(&sizes, force_fat64)?;
    let magic = if layout.fat64 {
        FAT_MAGIC_64
    } else {
        FAT_MAGIC
    };

    writer.write_all(&magic.to_be_bytes())?;
    writer.write_all(&(slices.len() as u32).to_be_bytes())?;
    for ((slice, &offset), &size) in slices.iter().zip(&layout.offsets).zip(&sizes) {
        writer.write_all(&slice.cputype.to_be_bytes())?;
        writer.write_all(&slice.cpusubtype.to_be_bytes())?;
        if layout.fat64 {
            writer.write_all(&offset.to_be_bytes())?;
            writer.write_all(&size.to_be_bytes())?;
        } else {
            // plan_layout guarantees both fields fit.
            writer.write_all(&(offset as u32).to_be_bytes())?;
            writer.write_all(&(size as u32).to_be_bytes())?;
        }
        writer.write_all(&ALIGN_VALUE.to_be_bytes())?;
        if layout.fat64 {
            writer.write_all(&0u32.to_be_bytes())?;
        }
    }

    let record_size = if layout.fat64 {
        FAT64_RECORD_SIZE
    } else {
        FAT32_RECORD_SIZE
    };
    let mut written = HEADER_SIZE + record_size * slices.len() as u64;
    let zeroes = [0u8; ALIGNMENT as usize];
    for (slice, offset) in slices.iter().zip(layout.offsets) {
        writer.write_all(&zeroes[..(offset - written) as usize])?;
        writer.write_all(slice.data)?;
        written = offset + slice.data.len() as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_crosses_fat32_boundaries_without_allocating_large_slices() {
        let small = plan_layout(&[10, 20], false).unwrap();
        assert_eq!(
            small,
            Layout {
                fat64: false,
                offsets: vec![ALIGNMENT, ALIGNMENT * 2]
            }
        );
        let forced = plan_layout(&[10, 20], true).unwrap();
        assert_eq!(
            forced,
            Layout {
                fat64: true,
                offsets: small.offsets.clone()
            }
        );
        let huge_size = plan_layout(&[u64::from(u32::MAX) + 1], false).unwrap();
        assert!(huge_size.fat64);
        assert_eq!(huge_size.offsets, vec![ALIGNMENT]);
        let huge_offset = plan_layout(&[u64::from(u32::MAX), 1], false).unwrap();
        assert!(huge_offset.fat64);
        assert_eq!(huge_offset.offsets[1], (1u64 << 32) + ALIGNMENT);
        let large_header = plan_layout(&vec![1; 900], false).unwrap();
        assert_eq!(large_header.offsets[0], 2 * ALIGNMENT);
        assert!(plan_layout(&[u64::MAX], false).is_err());
        assert!(plan_layout(&[], false).is_err());
    }
}
