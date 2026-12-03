use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, File, Metadata, OpenOptions};
use std::ffi::OsStr;
use std::io;
use std::path::{Component, Path, PathBuf};

use crate::{Failure, Verdict};

fn is_link(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use cap_std::fs::MetadataExt;
        const REPARSE_POINT: u32 = 0x400;
        meta.file_attributes() & REPARSE_POINT != 0
    }
    #[cfg(unix)]
    {
        meta.is_symlink()
    }
}

#[derive(PartialEq, Eq)]
pub struct Stamp {
    id: (u64, u64),
    size: u64,
    modified: cap_std::time::SystemTime,
    #[cfg(unix)]
    changed: (i64, i64),
}

impl Stamp {
    pub fn from(meta: &Metadata) -> Result<Self, Failure> {
        #[cfg(unix)]
        use cap_std::fs::MetadataExt;
        #[cfg(unix)]
        let id = (meta.dev(), meta.ino());
        #[cfg(windows)]
        let id = {
            use cap_primitives::fs::_WindowsByHandle;
            let missing = Failure(Verdict::Unsupported, "file_identity_unavailable");
            (
                meta.volume_serial_number().ok_or(missing)? as u64,
                meta.file_index().ok_or(missing)?,
            )
        };
        Ok(Self {
            id,
            size: meta.len(),
            modified: meta.modified()?,
            #[cfg(unix)]
            changed: (meta.ctime(), meta.ctime_nsec()),
        })
    }

    pub fn verify(&self, meta: &Metadata) -> Result<(), Failure> {
        if is_link(meta) || self != &Self::from(meta)? {
            return Err(Failure(Verdict::Error, "changed_during_scan"));
        }
        Ok(())
    }
}

pub fn inspect(dir: &Dir, name: &OsStr) -> Result<Metadata, Failure> {
    let meta = dir.symlink_metadata(name)?;
    if is_link(&meta) {
        return Err(Failure(Verdict::Skipped, "link_or_reparse_point"));
    }
    Ok(meta)
}

pub fn open_regular(dir: &Dir, name: &OsStr, stamp: &Stamp) -> Result<File, Failure> {
    let mut opts = OpenOptions::new();
    opts.read(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let file = dir.open_with(name, &opts)?;
    let opened = file.metadata()?;
    if !opened.is_file() {
        return Err(Failure(Verdict::Error, "changed_during_scan"));
    }
    stamp.verify(&opened)?;
    Ok(file)
}

pub fn open_directory(dir: &Dir, name: &OsStr, meta: &Metadata) -> Result<Dir, Failure> {
    let opened = dir.open_dir_nofollow(name)?;
    let after = opened.dir_metadata()?;
    if is_link(&after) || Stamp::from(meta)?.id != Stamp::from(&after)?.id {
        return Err(Failure(Verdict::Error, "changed_during_scan"));
    }
    Ok(opened)
}

// Open the chosen scope one component at a time, anchored at the drive root or cwd.
pub fn parent_of(path: &Path) -> Result<(Dir, Option<&OsStr>), Failure> {
    if path.as_os_str().is_empty() {
        return Err(Failure(Verdict::Error, "empty_path"));
    }
    let mut anchor = PathBuf::new();
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => {
                if !matches!(prefix.kind(), std::path::Prefix::Disk(_)) || !path.is_absolute() {
                    return Err(Failure(Verdict::Unsupported, "unsupported_path_prefix"));
                }
                anchor.push(prefix.as_os_str());
            }
            Component::RootDir => {
                #[cfg(windows)]
                if anchor.as_os_str().is_empty() {
                    return Err(Failure(Verdict::Unsupported, "drive_required"));
                }
                anchor.push(component.as_os_str());
            }
            Component::Normal(name) => {
                #[cfg(windows)]
                if name.to_string_lossy().contains(':') {
                    return Err(Failure(Verdict::Unsupported, "alternate_stream"));
                }
                parts.push(name);
            }
            Component::CurDir => {}
            Component::ParentDir => return Err(Failure(Verdict::Unsupported, "parent_component")),
        }
    }
    if anchor.as_os_str().is_empty() {
        anchor.push(".");
    }
    let mut dir = Dir::open_ambient_dir(anchor, cap_std::ambient_authority())?;
    let leaf = parts.pop();
    for part in parts {
        let meta = inspect(&dir, part)?;
        dir = open_directory(&dir, part, &meta)?;
    }
    Ok((dir, leaf))
}

fn identity(path: &Path) -> Result<(u64, u64), Failure> {
    let (parent, leaf) = parent_of(path)?;
    let meta = match leaf {
        Some(name) => inspect(&parent, name)?,
        None => parent.dir_metadata()?,
    };
    Ok(Stamp::from(&meta)?.id)
}

/// Check lexical containment and existing identities without resolving target links.
pub fn scopes_overlap(first: &Path, second: &Path) -> io::Result<bool> {
    let first = std::path::absolute(first)?;
    let second = std::path::absolute(second)?;
    if first.starts_with(&second) || second.starts_with(&first) {
        return Ok(true);
    }
    let contains = |root: &Path, path: &Path| {
        identity(root).is_ok_and(|id| {
            path.ancestors()
                .any(|parent| identity(parent).ok() == Some(id))
        })
    };
    Ok(contains(&first, &second) || contains(&second, &first))
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self(
            Verdict::Error,
            match error.kind() {
                io::ErrorKind::NotFound => "not_found",
                io::ErrorKind::PermissionDenied => "permission_denied",
                io::ErrorKind::NotADirectory => "not_directory",
                _ => "io_error",
            },
        )
    }
}
