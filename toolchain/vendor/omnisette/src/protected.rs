//! Windows user-scoped storage shared by the two Anisette providers.
use std::{
    fs,
    io::{self, Write},
    path::Path,
};

pub fn stage(dir: &Path, bytes: &[u8]) -> io::Result<tempfile::NamedTempFile> {
    let encrypted = xstore::secrets::encode(bytes)?;
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(&encrypted)?;
    file.as_file().sync_all()?;
    Ok(file)
}

pub fn load<T, E: From<io::Error>>(
    dir: &Path,
    name: &str,
    parse: impl FnOnce(&[u8]) -> Result<T, E>,
) -> Result<Option<T>, E> {
    let legacy = dir.join(name);
    let protected = legacy.with_extension("dpapi");
    let value = match fs::read(&protected) {
        Ok(blob) => parse(&xstore::secrets::decode(&blob)?)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let bytes = match fs::read(&legacy) {
                Ok(data) => data,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e.into()),
            };
            let value = parse(&bytes)?;
            stage(dir, &bytes)?
                .persist_noclobber(protected)
                .map_err(|e| e.error)?;
            value
        }
        Err(e) => return Err(e.into()),
    };
    // Retry cleanup if migration was interrupted after publication.
    if let Err(e) = fs::remove_file(legacy)
        && e.kind() != io::ErrorKind::NotFound
    {
        return Err(e.into());
    }
    Ok(Some(value))
}
