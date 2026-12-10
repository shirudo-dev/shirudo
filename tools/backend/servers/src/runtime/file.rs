// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Reads of a file whose size the reader caps.

use std::fs::Metadata;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use tokio::io::AsyncReadExt;

/// Reads the regular file at `path`, of at most `max` bytes. Of a
/// larger file it reads `max + 1` bytes and refuses it. It refuses a
/// FIFO, a device or a directory: reading a FIFO waits for a writer,
/// and a device such as /dev/zero never ends. The open does not block
/// on a FIFO, and the type is read from the file it opened, so a path
/// swapped after the check is not read either. O_NONBLOCK changes
/// nothing in the read of a regular file.
pub fn read(path: &Path, max: usize) -> Result<Vec<u8>, String> {
    let cannot = |e: std::io::Error| format!("cannot read {}: {e}", path.display());
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(cannot)?;
    regular(path, &file.metadata().map_err(cannot)?)?;
    let mut bytes = Vec::new();
    file.take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(cannot)?;
    capped(path, bytes, max)
}

/// `read` for a request handler: the file system calls run on
/// Tokio's blocking threads, not on the thread that serves requests.
pub async fn read_async(path: &Path, max: usize) -> Result<Vec<u8>, String> {
    let cannot = |e: std::io::Error| format!("cannot read {}: {e}", path.display());
    let file = tokio::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .await
        .map_err(cannot)?;
    regular(path, &file.metadata().await.map_err(cannot)?)?;
    let mut bytes = Vec::new();
    file.take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(cannot)?;
    capped(path, bytes, max)
}

fn regular(path: &Path, metadata: &Metadata) -> Result<(), String> {
    if metadata.is_file() {
        Ok(())
    } else {
        Err(format!("{} is not a regular file", path.display()))
    }
}

fn capped(path: &Path, bytes: Vec<u8>, max: usize) -> Result<Vec<u8>, String> {
    if bytes.len() > max {
        return Err(format!("{} is larger than {max} bytes", path.display()));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_over_its_cap_is_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");
        std::fs::write(&path, b"12345").unwrap();
        assert_eq!(read(&path, 5).unwrap(), b"12345");
        assert!(read(&path, 4).unwrap_err().contains("larger than 4 bytes"));
        assert!(
            read(&dir.path().join("none"), 4)
                .unwrap_err()
                .contains("cannot read")
        );
    }

    #[test]
    fn only_a_regular_file_is_read() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            read(dir.path(), 4)
                .unwrap_err()
                .contains("is not a regular file")
        );
        assert!(
            read(Path::new("/dev/zero"), 4)
                .unwrap_err()
                .contains("is not a regular file")
        );
    }

    #[test]
    fn a_fifo_without_a_writer_is_refused_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fifo");
        let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a valid C string, and mkfifo keeps no pointer to it.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(
            read(&path, 4)
                .unwrap_err()
                .contains("is not a regular file")
        );
    }

    #[tokio::test]
    async fn the_async_read_keeps_the_same_cap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cert.der");
        std::fs::write(&path, b"12345").unwrap();
        assert_eq!(read_async(&path, 5).await.unwrap(), b"12345");
        assert!(
            read_async(&path, 4)
                .await
                .unwrap_err()
                .contains("larger than 4 bytes")
        );
        assert!(
            read_async(Path::new("/dev/zero"), 4)
                .await
                .unwrap_err()
                .contains("is not a regular file")
        );
    }
}
