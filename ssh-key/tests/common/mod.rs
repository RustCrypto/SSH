//! Temporary directories for file-based integration tests.

use std::{
    env, fs, io,
    path::{Path, PathBuf},
};

pub(super) struct TempDir(PathBuf);

impl TempDir {
    pub(super) fn new() -> io::Result<Self> {
        let id = getrandom::u64().map_err(io::Error::other)?;
        let path = env::temp_dir().join(format!("ssh-key-{id:016x}"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&path)?;
        }

        #[cfg(not(unix))]
        fs::create_dir(&path)?;
        Ok(Self(path))
    }

    pub(super) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
