//! Private, atomic persistence shared by configuration and vault storage.
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

/// Prepares the directory that holds a private file and returns its resolved
/// path.
///
/// The directory, and the directory it resolves to, must be a real directory
/// owned by the effective user and not writable by its group or by others:
/// whoever can write a directory can replace the files in it. Each ancestor
/// must be owned by the user or by root, and not group- or other-writable
/// unless it is a root-owned sticky directory such as `/tmp`. A missing
/// directory is created with mode 0700.
///
/// Windows has no owner and mode of this kind, and only the kind of the
/// directory is checked there: the machine is expected to have one user.
pub fn prepare_parent(path: &Path) -> anyhow::Result<PathBuf> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    if !parent.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        builder.create(parent)?;
    }
    check_directory(parent)?;
    // Resolve once and write relative to the resolved path: it contains no
    // symbolic links, and every component is checked below, so no other user
    // can redirect it between the check and the write.
    let resolved = resolve(parent)?;
    check_directory(&resolved)?;
    #[cfg(unix)]
    for ancestor in resolved.ancestors().skip(1) {
        let meta = fs::metadata(ancestor)?;
        let euid = unsafe { libc::geteuid() };
        let owner_trusted = meta.uid() == 0 || meta.uid() == euid;
        let protected = meta.mode() & 0o022 == 0 || (meta.uid() == 0 && meta.mode() & 0o1000 != 0);
        if !(owner_trusted && protected) {
            let fix = if meta.uid() == euid {
                format!("run 'chmod go-w {}' or use a directory outside it", ancestor.display())
            } else {
                "use a directory whose ancestors are owned by you or root".to_string()
            };
            anyhow::bail!(
                "persistence directory {} is inside {} (mode {:04o}, owner uid {}), which another user can \
                 modify; {fix}",
                resolved.display(),
                ancestor.display(),
                meta.mode() & 0o7777,
                meta.uid()
            );
        }
    }
    Ok(resolved)
}

fn check_directory(dir: &Path) -> anyhow::Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    anyhow::ensure!(
        meta.is_dir() && !meta.file_type().is_symlink(),
        "persistence directory {} must be a real directory, not a symbolic link",
        dir.display()
    );
    #[cfg(unix)]
    {
        let euid = unsafe { libc::geteuid() };
        anyhow::ensure!(
            meta.uid() == euid,
            "persistence directory {} is owned by uid {}, not by the current user (uid {euid}); \
             use a directory you own",
            dir.display(),
            meta.uid()
        );
        let mode = meta.mode() & 0o7777;
        anyhow::ensure!(
            mode & 0o022 == 0,
            "persistence directory {} is writable by {} (mode {mode:04o}); run 'chmod go-w {}' \
             or use a private directory",
            dir.display(),
            if mode & 0o002 != 0 { "other users" } else { "its group" },
            dir.display()
        );
    }
    Ok(())
}

fn check_target(path: &Path) -> anyhow::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            anyhow::ensure!(
                meta.is_file() && !meta.file_type().is_symlink(),
                "persistence target must be a regular file"
            );
            #[cfg(unix)]
            {
                anyhow::ensure!(
                    meta.uid() == unsafe { libc::geteuid() } && meta.nlink() == 1,
                    "persistence target must be operator-owned with one link"
                );
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

/// The absolute path of an existing entry, without links. Windows answers in a form
/// that starts with `\\?\`, in which '/' separates nothing and whose '?' ends the path of
/// a vault URL; the usual form of the same path is returned where there is one.
pub fn resolve(path: &Path) -> std::io::Result<PathBuf> {
    let resolved = fs::canonicalize(path)?;
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        let on_disk = matches!(
            resolved.components().next(),
            Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::VerbatimDisk(_))
        );
        // From 260 characters on a path works in the other form only, and names are still
        // added to this one.
        let usual = resolved.to_str().filter(|text| on_disk && text.len() < 180);
        if let Some(usual) = usual.and_then(|text| text.strip_prefix(r"\\?\")) {
            return Ok(PathBuf::from(usual));
        }
    }
    Ok(resolved)
}

/// Refuse a second name of the file `path`, whose lock file is named after it: under two
/// names one file would have two locks. Windows also opens a file under its short name
/// and under its name with dots or spaces at the end, and ':' names a part of a file.
/// Elsewhere the callers check the number of links themselves.
#[cfg(windows)]
pub fn refuse_other_names(path: &Path) -> anyhow::Result<()> {
    use std::{mem::MaybeUninit, os::windows::io::AsRawHandle};
    use winapi::um::fileapi::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION};
    let name = path.file_name().and_then(|name| name.to_str());
    let name = name.ok_or_else(|| anyhow::anyhow!("{} names no file", path.display()))?;
    anyhow::ensure!(
        !name.ends_with(['.', ' ']) && !name.contains(':'),
        "the file name '{name}' must not end with a dot or a space, nor contain ':'"
    );
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
        // The callers say what is wrong with it.
        Ok(meta) if !meta.is_file() => return Ok(()),
        Ok(_) => {}
    }
    let own = fs::canonicalize(path)?;
    let own = own.file_name().unwrap_or_default().to_string_lossy();
    anyhow::ensure!(
        own.to_lowercase() == name.to_lowercase(),
        "'{name}' is another name of the file '{own}'; use that one"
    );
    let file = fs::File::open(path)?;
    let mut info = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
    // SAFETY: the handle is open, and the structure is plain data of the stated type.
    let info = unsafe {
        if GetFileInformationByHandle(file.as_raw_handle().cast(), info.as_mut_ptr()) == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        info.assume_init()
    };
    anyhow::ensure!(
        info.nNumberOfLinks == 1,
        "{} has {} names (hard links); keep one",
        path.display(),
        info.nNumberOfLinks
    );
    Ok(())
}

#[cfg(not(windows))]
pub fn refuse_other_names(_path: &Path) -> anyhow::Result<()> {
    Ok(())
}

/// Returns once the directory entry of `placed`, a file that was just renamed
/// into its place, is on the disk.
pub fn sync_entry(placed: &Path) -> std::io::Result<()> {
    #[cfg(not(windows))]
    {
        let parent = placed.parent().filter(|p| !p.as_os_str().is_empty());
        fs::File::open(parent.unwrap_or(Path::new(".")))?.sync_all()
    }
    // A directory cannot be flushed on Windows. Flushing the file under its new
    // name writes the log of the file system, and the rename with it.
    #[cfg(windows)]
    if fs::metadata(placed)?.is_dir() {
        Ok(())
    } else {
        fs::OpenOptions::new().write(true).open(placed)?.sync_all()
    }
}

/// Returns once the entries of `directory` are on the disk. On Windows a file that
/// was flushed after it was created is there with its entry, and a directory
/// cannot be flushed.
pub fn sync_directory(directory: &Path) -> std::io::Result<()> {
    #[cfg(not(windows))]
    fs::File::open(directory)?.sync_all()?;
    #[cfg(windows)]
    let _ = directory;
    Ok(())
}

pub fn write_private_atomic(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    persist_private(path, data, true)
}

/// As `write_private_atomic`, for a file that must not exist yet: an existing target is
/// refused and left as it is.
pub fn write_private_new_atomic(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    persist_private(path, data, false)
}

fn persist_private(path: &Path, data: &[u8], replace: bool) -> anyhow::Result<()> {
    let parent = prepare_parent(path)?;
    let name = path.file_name().ok_or_else(|| anyhow::anyhow!("missing persistence filename"))?;
    let target = parent.join(name);
    check_target(&target)?;
    let mut file = tempfile::Builder::new().prefix(".private-write-").tempfile_in(&parent)?;
    #[cfg(unix)]
    file.as_file().set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(data)?;
    file.as_file().sync_all()?;
    check_target(&target)?;
    if replace {
        file.persist(&target).map_err(|e| e.error)?;
    } else {
        file.persist_noclobber(&target).map_err(|e| e.error)?;
    }
    sync_entry(&target)?;
    Ok(())
}

pub fn read_regular(path: &Path) -> anyhow::Result<String> {
    use std::io::Read;
    #[cfg(windows)]
    check_target(path)?;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = options.open(path)?;
    let meta = file.metadata()?;
    anyhow::ensure!(meta.is_file(), "vault must be a regular file");
    #[cfg(unix)]
    anyhow::ensure!(
        meta.uid() == unsafe { libc::geteuid() } && meta.nlink() == 1,
        "vault must be operator-owned with one link"
    );
    let mut data = String::new();
    file.read_to_string(&mut data)?;
    Ok(data)
}

pub fn write_private_backup(path: &Path, data: &[u8], version: u32) -> anyhow::Result<PathBuf> {
    let parent = prepare_parent(path)?;
    let prefix = format!(
        "{}.backup_v{version}_",
        path.file_name()
            .ok_or_else(|| anyhow::anyhow!("missing vault filename"))?
            .to_string_lossy()
    );
    let mut backup = tempfile::Builder::new().prefix(&prefix).tempfile_in(&parent)?;
    backup.write_all(data)?;
    backup.as_file().sync_all()?;
    let (_, name) = backup.keep().map_err(|e| e.error)?;
    sync_entry(&name)?;
    Ok(name)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    #[test]
    fn atomic_write_is_private_and_refuses_links() {
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let target = dir.path().join("config.json");
        write_private_atomic(&target, b"fake-secret").unwrap();
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o600);
        write_private_atomic(&target, b"updated").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"updated");
        let victim = dir.path().join("victim");
        fs::write(&victim, b"unchanged").unwrap();
        fs::remove_file(&target).unwrap();
        symlink(&victim, &target).unwrap();
        assert!(write_private_atomic(&target, b"attack").is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"unchanged");
    }
    #[test]
    fn writable_directories_are_refused_with_the_fix() {
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        for mode in [0o770, 0o775, 0o757, 0o777] {
            let shared = dir.path().join(format!("shared-{mode:o}"));
            fs::create_dir(&shared).unwrap();
            fs::set_permissions(&shared, fs::Permissions::from_mode(mode)).unwrap();
            let error = write_private_atomic(&shared.join("config.json"), b"secret").unwrap_err();
            assert!(error.to_string().contains("chmod go-w"), "{error}");
            assert!(!shared.join("config.json").exists());
        }
        // A directory that others can read but not modify is accepted: the
        // file itself is 0600.
        let readable = dir.path().join("readable");
        fs::create_dir(&readable).unwrap();
        fs::set_permissions(&readable, fs::Permissions::from_mode(0o755)).unwrap();
        write_private_atomic(&readable.join("vault.json"), b"secret").unwrap();
        assert_eq!(fs::metadata(readable.join("vault.json")).unwrap().mode() & 0o777, 0o600);
        // An ancestor the user made group-writable is refused with its fix;
        // a protected one is accepted.
        let shared_ancestor = dir.path().join("checkout");
        fs::create_dir(&shared_ancestor).unwrap();
        fs::set_permissions(&shared_ancestor, fs::Permissions::from_mode(0o775)).unwrap();
        let private_child = shared_ancestor.join("conf");
        fs::create_dir(&private_child).unwrap();
        fs::set_permissions(&private_child, fs::Permissions::from_mode(0o700)).unwrap();
        let error =
            write_private_atomic(&private_child.join("config.json"), b"secret").unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains(&format!(
                "chmod go-w {}",
                fs::canonicalize(&shared_ancestor).unwrap().display()
            )),
            "{message}"
        );
        fs::set_permissions(&shared_ancestor, fs::Permissions::from_mode(0o755)).unwrap();
        write_private_atomic(&private_child.join("config.json"), b"secret").unwrap();
        // A directory reached through a link is refused.
        let link = dir.path().join("link");
        symlink(&readable, &link).unwrap();
        assert!(write_private_atomic(&link.join("vault.json"), b"secret").is_err());
    }

    #[test]
    fn vault_ignores_planted_temp_and_creates_private_backup() {
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let target = dir.path().join("vault.json");
        let victim = dir.path().join("victim");
        fs::write(&victim, b"unchanged").unwrap();
        symlink(&victim, target.with_extension("tmp")).unwrap();
        write_private_atomic(&target, b"vault").unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"unchanged");
        let backup = write_private_backup(&target, b"vault", 1).unwrap();
        assert_eq!(fs::read(&backup).unwrap(), b"vault");
        assert_eq!(fs::metadata(backup).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(dir.path()).unwrap().mode() & 0o777, 0o700);
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn a_private_file_is_written_replaced_and_read() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("new").join("vault.json");
        write_private_new_atomic(&path, b"one").unwrap();
        assert!(write_private_new_atomic(&path, b"two").is_err());
        assert_eq!(read_regular(&path).unwrap().as_bytes(), b"one");
        write_private_atomic(&path, b"two").unwrap();
        assert_eq!(read_regular(&path).unwrap().as_bytes(), b"two");
        sync_directory(directory.path()).unwrap();
        let resolved = resolve(&path).unwrap();
        assert!(resolved.is_absolute() && !resolved.to_str().unwrap().contains('?'));
        assert_eq!(fs::canonicalize(&resolved).unwrap(), fs::canonicalize(&path).unwrap());
    }

    #[test]
    fn a_file_has_one_name() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("signing ledger.json");
        refuse_other_names(&path).unwrap();
        fs::write(&path, b"{}").unwrap();
        refuse_other_names(&path).unwrap();
        refuse_other_names(&directory.path().join("Signing Ledger.json")).unwrap();
        for other in ["signing ledger.json.", "signing ledger.json ", "signing ledger.json::$DATA"]
        {
            assert!(refuse_other_names(&directory.path().join(other)).is_err(), "{other}");
        }
        // Not every drive has short names.
        let short = directory.path().join("SIGNIN~1.JSO");
        if short.exists() {
            assert!(refuse_other_names(&short).is_err());
        }
        let second = directory.path().join("second.json");
        fs::hard_link(&path, &second).unwrap();
        for name in [&path, &second] {
            assert!(refuse_other_names(name).unwrap_err().to_string().contains("hard links"));
        }
    }

    #[test]
    fn a_directory_is_not_read_as_a_file() {
        let directory = tempfile::tempdir().unwrap();
        assert!(read_regular(directory.path()).is_err());
    }
}
