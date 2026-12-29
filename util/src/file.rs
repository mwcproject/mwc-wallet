// Copyright 2024 The Mwc Developers
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Wallet-specific secure file helpers.

use std::fs;
use std::io;
use std::path::Path;

/// Remove a file and make the directory-entry removal durable.
///
/// On Unix, the containing directory is synchronized after the file is
/// removed. A synchronization failure is reported even though the file has
/// already been unlinked. Other supported platforms currently provide no
/// portable directory-synchronization operation.
pub fn remove_file_and_sync_parent<P: AsRef<Path>>(path: P) -> io::Result<()> {
	let path = path.as_ref();
	fs::remove_file(path)?;
	sync_parent_dir(path)
}

/// Remove a directory tree and make the root directory-entry removal durable.
///
/// On Unix, the containing directory is synchronized after the tree is
/// removed. A synchronization failure is reported even though the tree has
/// already been removed. Other supported platforms currently provide no
/// portable directory-synchronization operation.
pub fn remove_dir_all_and_sync_parent<P: AsRef<Path>>(path: P) -> io::Result<()> {
	let path = path.as_ref();
	fs::remove_dir_all(path)?;
	sync_parent_dir(path)
}

/// A failed replacement, classified by whether the new file was installed.
#[derive(Debug, thiserror::Error)]
pub enum FileReplacementError {
	/// Creating, writing, syncing or renaming the temporary file failed.
	#[error("File replacement failed before installation, {0}")]
	BeforeRename(#[source] io::Error),
	/// The new file is installed, but syncing the containing directory failed.
	#[error("File replaced but directory synchronization failed, {0}")]
	AfterRename(#[source] io::Error),
}

/// Atomically replace a file by streaming complete contents into an owner-only
/// temporary file in the destination directory.
///
/// The temporary file is synchronized before it is renamed over the
/// destination. On Unix, its classic permission bits are set to `0600` before
/// `write` is called, and the containing directory is synchronized after the
/// rename. Platform-specific ACLs are not inspected or modified.
///
/// If preparation or rename fails, the original destination remains intact.
/// Errors include any failure to remove the temporary file. A parent-directory
/// synchronization failure is reported after the replacement has been installed.
pub fn replace_owner_only_file_with<P, F>(path: P, write: F) -> io::Result<()>
where
	P: AsRef<Path>,
	F: FnOnce(&mut fs::File) -> io::Result<()>,
{
	replace_owner_only_file_with_status(path.as_ref(), write).map_err(|error| match error {
		FileReplacementError::BeforeRename(e) | FileReplacementError::AfterRename(e) => e,
	})
}

/// Like [`replace_owner_only_file_with`], preserving whether the rename succeeded.
pub fn replace_owner_only_file_with_status(
	path: &Path,
	write: impl FnOnce(&mut fs::File) -> io::Result<()>,
) -> Result<(), FileReplacementError> {
	write_and_rename(path, write).map_err(FileReplacementError::BeforeRename)?;
	sync_parent_dir(path).map_err(FileReplacementError::AfterRename)
}

fn write_and_rename(
	path: &Path,
	write: impl FnOnce(&mut fs::File) -> io::Result<()>,
) -> io::Result<()> {
	let mut replacement = mwc_crates::tempfile::Builder::new()
		.prefix(".mwc-owner-only-")
		.tempfile_in(normalized_parent(path))?;

	let prepare = |file: &mut fs::File| {
		#[cfg(unix)]
		{
			use std::os::unix::fs::PermissionsExt;
			file.set_permissions(fs::Permissions::from_mode(0o600))?;
		}
		write(file)?;
		file.sync_all()
	};
	if let Err(error) = prepare(replacement.as_file_mut()) {
		return Err(cleanup_replacement(replacement, error));
	}
	replacement
		.persist(path)
		.map_err(|e| cleanup_replacement(e.file, e.error))?;
	Ok(())
}

fn cleanup_replacement(
	replacement: mwc_crates::tempfile::NamedTempFile,
	primary: io::Error,
) -> io::Error {
	let path = replacement.path().to_owned();
	match replacement.close() {
		Ok(()) => primary,
		Err(cleanup) => io::Error::new(
			primary.kind(),
			format!(
				"{primary}. Unable to remove temporary file {}: {cleanup}",
				path.display()
			),
		),
	}
}

#[cfg(unix)]
fn sync_parent_dir(path: &Path) -> io::Result<()> {
	fs::File::open(normalized_parent(path))?.sync_all()
}

#[cfg(not(unix))]
fn sync_parent_dir(_path: &Path) -> io::Result<()> {
	Ok(())
}

fn normalized_parent(path: &Path) -> &Path {
	let parent = path.parent().unwrap_or_else(|| Path::new("."));
	if parent.as_os_str().is_empty() {
		Path::new(".")
	} else {
		parent
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::io::Write;

	#[test]
	fn removal_deletes_file_before_synchronizing_parent() {
		let directory = mwc_crates::tempfile::tempdir().unwrap();
		let path = directory.path().join("secret");
		fs::write(&path, b"old contents").unwrap();

		remove_file_and_sync_parent(&path).unwrap();

		assert!(!path.exists());
	}

	#[test]
	fn recursive_removal_deletes_directory_before_synchronizing_parent() {
		let directory = mwc_crates::tempfile::tempdir().unwrap();
		let path = directory.path().join("wallet");
		fs::create_dir(&path).unwrap();
		fs::write(path.join("wallet.seed"), b"encrypted seed").unwrap();

		remove_dir_all_and_sync_parent(&path).unwrap();

		assert!(!path.exists());
	}

	#[test]
	fn replacement_streams_complete_contents() {
		let directory = mwc_crates::tempfile::tempdir().unwrap();
		let path = directory.path().join("secret");
		fs::write(&path, b"old contents").unwrap();

		replace_owner_only_file_with(&path, |file| file.write_all(b"new contents")).unwrap();

		assert_eq!(fs::read(&path).unwrap(), b"new contents");
		#[cfg(unix)]
		{
			use std::os::unix::fs::PermissionsExt;
			assert_eq!(
				fs::metadata(&path).unwrap().permissions().mode() & 0o777,
				0o600
			);
		}
	}

	#[test]
	fn failed_rename_preserves_destination_and_removes_temporary_file() {
		let directory = mwc_crates::tempfile::tempdir().unwrap();
		let path = directory.path().join("existing-directory");
		fs::create_dir(&path).unwrap();

		let result = replace_owner_only_file_with_status(&path, |file| file.write_all(b"new"));
		assert!(matches!(result, Err(FileReplacementError::BeforeRename(_))));
		assert!(path.is_dir());
		assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
	}

	#[test]
	fn failed_stream_preserves_destination_and_removes_temporary_file() {
		let directory = mwc_crates::tempfile::tempdir().unwrap();
		let path = directory.path().join("secret");
		fs::write(&path, b"old contents").unwrap();

		let error = replace_owner_only_file_with(&path, |file| {
			file.write_all(b"partial contents")?;
			Err(io::Error::new(io::ErrorKind::Other, "injected failure"))
		})
		.unwrap_err();

		assert_eq!(error.kind(), io::ErrorKind::Other);
		assert_eq!(fs::read(&path).unwrap(), b"old contents");
		assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
	}
}
