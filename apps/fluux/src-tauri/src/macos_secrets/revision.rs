// @scope.file native.keychain.revision_file
// @hash sha256:c31d3405a4a9850b
// @implements spec.native_recovery sha256:d8f223679d484ea7
// A separate lock inode survives atomic revision replacement across processes.

use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

pub(super) enum LockMode {
    Shared,
    Exclusive,
    TryExclusive,
}

pub(super) fn lock(path: &Path, mode: LockMode) -> Result<(File, u64), String> {
    let parent = path.parent().ok_or("Missing revision directory")?;
    fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path.with_extension("lock"))
        .map_err(|error| error.to_string())?;

    match mode {
        LockMode::Shared => file.lock_shared().map_err(|error| error.to_string())?,
        LockMode::Exclusive => file.lock().map_err(|error| error.to_string())?,
        LockMode::TryExclusive => file.try_lock().map_err(|error| {
            format!("Secrets are busy or unavailable; cleanup deferred: {error}")
        })?,
    }
    let revision = match fs::read_to_string(path) {
        Ok(value) => value
            .trim()
            .parse()
            .map_err(|_| "Invalid secrets revision".to_string())?,
        Err(error) if error.kind() == ErrorKind::NotFound => 0,
        Err(error) => return Err(error.to_string()),
    };
    Ok((file, revision))
}

pub(super) fn advance(path: &Path, revision: u64) -> Result<u64, String> {
    let next = revision.checked_add(1).ok_or("Secrets revision overflow")?;
    let temporary = path.with_extension(format!("revision-{}.tmp", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(|error| error.to_string())?;
    writeln!(file, "{next}").map_err(|error| error.to_string())?;
    file.sync_all().map_err(|error| error.to_string())?;
    fs::rename(&temporary, path).map_err(|error| error.to_string())?;
    File::open(path.parent().ok_or("Missing revision directory")?)
        .and_then(|dir| dir.sync_all())
        .map_err(|error| error.to_string())?;
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revision_publication_keeps_the_original_lock_held() {
        let directory =
            std::env::temp_dir().join(format!("fluux-revision-{}", uuid::Uuid::new_v4()));
        let path = directory.join(".secrets-revision");

        let (held, before) = lock(&path, LockMode::Exclusive).unwrap();
        assert_eq!(before, 0);
        assert_eq!(advance(&path, before).unwrap(), 1);
        assert!(lock(&path, LockMode::TryExclusive).is_err());
        drop(held);

        let (observed, after) = lock(&path, LockMode::Shared).unwrap();
        assert_eq!(after, 1);
        drop(observed);
        fs::remove_dir_all(directory).unwrap();
    }
}
