use super::open::open_cache;
use crate::sqlite::{open_caches, registry_path};
use crate::types::{CacheKey, CacheOpenError};
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// The suffix under which [`reset_unreadable_cache`] set the cache files aside. The
/// caller keeps the cache key, if there was one, under the same suffix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetAside {
    /// `.unreadable-<unix ms>`, appended to the name of every file that was moved.
    pub suffix: String,
}

/// Sets aside a cache file that cannot be opened, so that the next open creates a
/// new one. Nothing is deleted: the main file, `-wal` and `-shm` are renamed with
/// [`SetAside::suffix`], and the main file goes last.
///
/// With a key, the file is set aside only if that key does not open it, and the
/// open is repeated a second time. Without a key (the key was lost), only a file
/// that is not open in this process is set aside. The file may hold edits that were
/// never sent: call this only after the user confirmed it, and pass `None` only
/// after the key store answered that there is no key. Every answer other than
/// [`CacheOpenError::Unreadable`], and any failure to read the files from disk, is
/// an error and moves nothing. A cache without any file is a success that moves
/// nothing.
///
/// A `-wal` or `-shm` left without its main file is still a cache (both apps count
/// it as one) and is set aside as well, with or without a key: there is no database
/// file the key could open, and a `-wal` is never read on its own; an open would
/// only create a new, empty main file next to it.
pub fn reset_unreadable_cache(path: &Path, key: Option<CacheKey>) -> Result<SetAside> {
    // Held to the end: nobody in this process can open the file between the checks
    // and the renames.
    let caches = open_caches();
    let suffix = format!(".unreadable-{}", crate::rt::now_unix_ms());
    let exists = |extra: &str| {
        let mut file = path.as_os_str().to_owned();
        file.push(extra);
        let file = PathBuf::from(file);
        file.try_exists()
            .with_context(|| format!("look for the local cache at {}", file.display()))
    };
    let has_main = exists("")?;
    // Opening a missing file would create it.
    if !has_main && !exists("-wal")? && !exists("-shm")? {
        return Ok(SetAside { suffix });
    }
    let path = registry_path(path)?;
    anyhow::ensure!(
        caches
            .get(&path)
            .is_none_or(|inner| inner.strong_count() == 0),
        "the local cache is in use and was not set aside"
    );
    let named = |extra: &str, ending: &str| {
        let mut file = path.clone().into_os_string();
        file.push(extra);
        file.push(ending);
        PathBuf::from(file)
    };
    // A disk that cannot be read must not look like a damaged file: the data may
    // be fine, and the answer "unreadable" would invite the user to set it aside.
    let read_everything = || -> Result<()> {
        for extra in ["", "-wal"] {
            match std::fs::read(named(extra, "")) {
                Err(error)
                    if (extra == "-wal" || !has_main)
                        && error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("read {}", named(extra, "").display()));
                }
                Ok(_) => {}
            }
        }
        Ok(())
    };
    read_everything()?;
    if let Some(key) = key.filter(|_| has_main) {
        // The same steps as a normal open: some damage is met only by the schema
        // setup. Twice, because one failed read must not decide.
        for _ in 0..2 {
            match open_cache(&path, Some(&key)) {
                Ok(_) => anyhow::bail!("the local cache can be opened and was not set aside"),
                Err(error) if matches!(error.downcast_ref(), Some(CacheOpenError::Unreadable)) => {}
                Err(error) => return Err(error),
            }
            read_everything()?;
        }
    }
    // The main file goes last. A crash before that leaves the old unreadable file,
    // and the reset can be repeated. The other way round, the next start would
    // create a new main file next to the old `-wal`.
    for extra in ["-wal", "-shm", ""] {
        let (from, to) = (named(extra, ""), named(extra, &suffix));
        match std::fs::symlink_metadata(&from) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("look for {}", from.display()));
            }
            Ok(_) => {}
        }
        anyhow::ensure!(
            !to.try_exists().unwrap_or(true),
            "{} already exists",
            to.display()
        );
        std::fs::rename(&from, &to).with_context(|| format!("set {} aside", from.display()))?;
    }
    Ok(SetAside { suffix })
}
