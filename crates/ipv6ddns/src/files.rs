//! Writing the files kept in the state folder, and the wall clock they record times by.

use std::path::Path;

/// The seconds since the Unix epoch, or 0 when the clock is set before it.
pub(crate) fn seconds_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Writes a file completely or not at all, readable by its owner only: first beside it, synced to
/// disk, then moved into place.
pub(crate) fn write_whole(file: &Path, text: &str) -> std::io::Result<()> {
    write(file, text.as_bytes(), Some(0o600))
}

/// Writes a file completely or not at all, as [`write_whole`] does, but with the mode the umask
/// gives: for files that hold nothing secret.
pub(crate) fn write_whole_public(file: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write(file, bytes, None)
}

fn write(file: &Path, bytes: &[u8], mode: Option<u32>) -> std::io::Result<()> {
    use std::io::Write;
    let mut beside = file.as_os_str().to_owned();
    beside.push(".new");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if let Some(mode) = mode {
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let written = options.open(&beside).and_then(|mut written| {
        written.write_all(bytes)?;
        written.sync_all()
    });
    let result = written.and_then(|()| std::fs::rename(&beside, file));
    // A failure leaves nothing behind.
    if result.is_err() {
        let _ = std::fs::remove_file(&beside);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certs::testing::folder;

    #[test]
    fn a_file_is_written_whole_or_not_at_all() {
        let folder = folder("acme-whole");
        let file = folder.join("file");
        write_whole(&file, "one").unwrap();
        write_whole(&file, "two").unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "two");

        // Over a folder: it fails, and the folder keeps its contents.
        let over = folder.join("over");
        std::fs::create_dir_all(&over).unwrap();
        std::fs::write(over.join("inside"), "kept").unwrap();
        assert!(write_whole(&over, "text").is_err());
        assert_eq!(
            std::fs::read_to_string(over.join("inside")).unwrap(),
            "kept"
        );
        let left: Vec<_> = std::fs::read_dir(&folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name.to_string_lossy().ends_with(".new"))
            .collect();
        assert_eq!(left, Vec::<std::ffi::OsString>::new(), "nothing beside");
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[cfg(unix)]
    #[test]
    fn a_private_file_is_its_owners_alone_and_a_public_one_follows_the_umask() {
        use std::os::unix::fs::PermissionsExt;
        let folder = folder("files-mode");
        let private = folder.join("private");
        write_whole(&private, "secret").unwrap();
        let mode = std::fs::metadata(&private).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        let public = folder.join("public");
        write_whole_public(&public, b"list").unwrap();
        let plain = folder.join("plain");
        std::fs::write(&plain, "list").unwrap();
        let mode = |file| std::fs::metadata(file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&public), mode(&plain));
        let _ = std::fs::remove_dir_all(&folder);
    }
}
