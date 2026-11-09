// Copyright 2019 The Grin Developers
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

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::path::MAIN_SEPARATOR;

use crate::blake2;
use rand::{thread_rng, Rng};
use ring::aead;
use ring::pbkdf2;
use serde_json;
use util::ZeroingString;
use zeroize::Zeroize;

use crate::keychain::{mnemonic, Keychain};
use crate::util::{self, ToHex};
use crate::Error;
use std::num::NonZeroU32;

pub const SEED_FILE: &str = "wallet.seed";

/// Temporary file a new seed file is written to before it replaces
/// [`SEED_FILE`].
const SEED_TMP_FILE: &str = "wallet.seed.tmp";

/// PBKDF2-HMAC-SHA512 iterations for newly written seed files.
pub const SEED_KDF_ITERATIONS: u32 = 210_000;

/// Iterations used by seed files that do not record a count.
const LEGACY_SEED_KDF_ITERATIONS: u32 = 100;

/// Upper bound on a recorded count, so a damaged or hostile file cannot make
/// opening the wallet take arbitrarily long.
const MAX_SEED_KDF_ITERATIONS: u32 = 10_000_000;

/// Salt length for newly written seed files.
const SEED_SALT_BYTES: usize = 16;

fn read_encrypted_seed(seed_file_path: &str) -> Result<EncryptedWalletSeed, Error> {
	let buffer = fs::read_to_string(seed_file_path)
		.map_err(|e| Error::IO(format!("Unable to read file {}, {}", seed_file_path, e)))?;
	serde_json::from_str(&buffer).map_err(|e| {
		Error::Format(format!(
			"Json to EncryptedWalletSeed conversion error, {}",
			e
		))
	})
}

/// Creates `path` for writing, readable and writable only by its owner where
/// the platform supports it.
fn create_private_file(path: &Path) -> std::io::Result<File> {
	let mut opts = OpenOptions::new();
	opts.write(true).create(true).truncate(true);
	#[cfg(unix)]
	{
		use std::os::unix::fs::OpenOptionsExt;
		opts.mode(0o600);
	}
	opts.open(path)
}

/// Writes `enc_seed` as the seed file of `data_file_dir`.
///
/// The content goes to a temporary file that is synced and then renamed over
/// the seed file, so a failure at any point leaves either the old seed file
/// or the complete new one.
fn write_seed_file(data_file_dir: &str, enc_seed: &EncryptedWalletSeed) -> Result<(), Error> {
	let seed_path = Path::new(data_file_dir).join(SEED_FILE);
	let tmp_path = Path::new(data_file_dir).join(SEED_TMP_FILE);
	let json = serde_json::to_string_pretty(enc_seed).map_err(|e| {
		Error::Format(format!(
			"EncryptedWalletSeed to json conversion error, {}",
			e
		))
	})?;
	// The mode applies only to a new file, so drop any leftover.
	let _ = fs::remove_file(&tmp_path);
	let write_tmp = || -> std::io::Result<()> {
		let mut file = create_private_file(&tmp_path)?;
		file.write_all(json.as_bytes())?;
		file.sync_all()
	};
	if let Err(e) = write_tmp() {
		let _ = fs::remove_file(&tmp_path);
		return Err(Error::IO(format!(
			"Unable to write {}, {}",
			tmp_path.display(),
			e
		)));
	}
	if let Err(e) = fs::rename(&tmp_path, &seed_path) {
		let _ = fs::remove_file(&tmp_path);
		return Err(Error::IO(format!(
			"Unable to replace {}, {}",
			seed_path.display(),
			e
		)));
	}
	// Make the rename itself durable. Not supported on every platform.
	#[cfg(unix)]
	{
		if let Ok(d) = File::open(data_file_dir) {
			let _ = d.sync_all();
		}
	}
	Ok(())
}

#[derive(Clone, PartialEq)]
pub struct WalletSeed(Vec<u8>);

impl Drop for WalletSeed {
	fn drop(&mut self) {
		self.0.zeroize();
	}
}

impl std::fmt::Debug for WalletSeed {
	// Never prints the seed bytes.
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "WalletSeed({} bytes)", self.0.len())
	}
}

pub fn show_recovery_phrase(phrase: ZeroingString) {
	println!("Your recovery phrase is:");
	println!();
	println!("{}", &*phrase);
	println!();
	println!("Please back-up these words in a non-digital format.");
}

impl WalletSeed {
	pub fn from_bytes(bytes: &[u8]) -> WalletSeed {
		WalletSeed(bytes.to_vec())
	}

	pub fn from_mnemonic(word_list: util::ZeroingString) -> Result<WalletSeed, Error> {
		let res = mnemonic::to_entropy(&word_list);
		match res {
			Ok(s) => Ok(WalletSeed::from_bytes(&s)),
			Err(e) => Err(Error::Mnemonic(format!(
				"Unable to convert mnemonic passphrase into seed, {}",
				e
			))),
		}
	}

	pub fn _from_hex(hex: &str) -> Result<WalletSeed, Error> {
		let bytes = util::from_hex(hex)
			.map_err(|e| Error::GenericError(format!("Invalid hex {}, {}", hex, e)))?;
		Ok(WalletSeed::from_bytes(&bytes))
	}

	pub fn _to_hex(&self) -> String {
		self.0.to_vec().to_hex()
	}

	pub fn to_mnemonic(&self) -> Result<String, Error> {
		let result = mnemonic::from_entropy(&self.0);
		match result {
			Ok(r) => Ok(r),
			Err(e) => Err(Error::Mnemonic(format!(
				"Unable convert seed to mnemonic, {}",
				e
			))),
		}
	}

	pub fn _derive_keychain_old(old_wallet_seed: [u8; 32], password: &str) -> Vec<u8> {
		let seed = blake2::blake2b::blake2b(64, password.as_bytes(), &old_wallet_seed);
		seed.as_bytes().to_vec()
	}

	pub fn derive_keychain<K: Keychain>(&self, is_floonet: bool) -> Result<K, Error> {
		let result = K::from_seed(&self.0, is_floonet)?;
		Ok(result)
	}

	pub fn init_new(seed_length: usize) -> WalletSeed {
		let mut seed: Vec<u8> = vec![];
		let mut rng = thread_rng();
		for _ in 0..seed_length {
			seed.push(rng.gen());
		}
		WalletSeed(seed)
	}

	pub fn seed_file_exists(data_file_dir: &str) -> Result<bool, Error> {
		let seed_file_path = &format!("{}{}{}", data_file_dir, MAIN_SEPARATOR, SEED_FILE,);
		debug!("Seed file path: {}", seed_file_path);
		if Path::new(seed_file_path).exists() {
			Ok(true)
		} else {
			Ok(false)
		}
	}

	pub fn backup_seed(data_file_dir: &str) -> Result<String, Error> {
		let seed_file_name = &format!("{}{}{}", data_file_dir, MAIN_SEPARATOR, SEED_FILE,);

		let mut path = Path::new(seed_file_name).to_path_buf();
		path.pop();
		let mut backup_seed_file_name =
			format!("{}{}{}.bak", data_file_dir, MAIN_SEPARATOR, SEED_FILE);
		let mut i = 1;
		while Path::new(&backup_seed_file_name).exists() {
			backup_seed_file_name =
				format!("{}{}{}.bak.{}", data_file_dir, MAIN_SEPARATOR, SEED_FILE, i);
			i += 1;
		}
		path.push(backup_seed_file_name.clone());
		// Copy rather than move, so the seed file stays in place until a
		// complete replacement is renamed over it.
		if let Err(e) = fs::copy(seed_file_name, backup_seed_file_name.as_str()) {
			let _ = fs::remove_file(&backup_seed_file_name);
			return Err(Error::GenericError(format!(
				"Unable to back up wallet seed file, {}",
				e
			)));
		}
		#[cfg(unix)]
		{
			use std::os::unix::fs::PermissionsExt;
			let _ = fs::set_permissions(&backup_seed_file_name, fs::Permissions::from_mode(0o600));
		}

		warn!("{} backed up as {}", seed_file_name, backup_seed_file_name);
		Ok(backup_seed_file_name)
	}

	pub fn recover_from_phrase(
		data_file_dir: &str,
		word_list: util::ZeroingString,
		password: util::ZeroingString,
	) -> Result<(), Error> {
		let seed_file_path = &format!("{}{}{}", data_file_dir, MAIN_SEPARATOR, SEED_FILE,);
		debug!("data file dir: {}", data_file_dir);
		if let Ok(true) = WalletSeed::seed_file_exists(data_file_dir) {
			debug!("seed file exists");
			WalletSeed::backup_seed(data_file_dir)?;
		}
		if !Path::new(&data_file_dir).exists() {
			return Err(Error::WalletDoesntExist(
				data_file_dir.to_owned(),
				"To create a new wallet from a recovery phrase, use 'mwc-wallet init -r'"
					.to_owned(),
			));
		}
		let seed = WalletSeed::from_mnemonic(word_list)?;
		let enc_seed = EncryptedWalletSeed::from_seed(&seed, password)?;
		debug!("Writing seed file at: {}", seed_file_path);
		write_seed_file(data_file_dir, &enc_seed)?;
		warn!("Seed created from word list");
		Ok(())
	}

	// mwc-wallet interface
	pub fn init_file(
		data_file_dir: &str,
		seed_length: usize,
		recovery_phrase: Option<util::ZeroingString>,
		password: util::ZeroingString,
		show_seed: bool,
		test_mode: bool,
	) -> Result<WalletSeed, Error> {
		WalletSeed::init_file_impl(
			data_file_dir,
			seed_length,
			recovery_phrase,
			password,
			true,
			show_seed,
			None,
			test_mode,
		)
	}

	// mwc713 interface

	pub fn init_file_impl(
		data_file_dir: &str,
		seed_length: usize,
		recovery_phrase: Option<util::ZeroingString>,
		password: util::ZeroingString,
		write_seed: bool,
		show_seed: bool,
		passed_seed: Option<WalletSeed>,
		test_mode: bool,
	) -> Result<WalletSeed, Error> {
		// create directory if it doesn't exist
		fs::create_dir_all(data_file_dir)
			.map_err(|e| Error::IO(format!("Unable create dir {}, {}", data_file_dir, e)))?;

		let seed_file_path = &format!("{}{}{}", data_file_dir, MAIN_SEPARATOR, SEED_FILE,);

		warn!("Generating wallet seed file at: {}", seed_file_path);
		let exists = WalletSeed::seed_file_exists(data_file_dir)?;
		if exists && !test_mode {
			return Err(Error::WalletSeedExists(format!(
				"Wallet seed already exists at: {}",
				data_file_dir
			)))?;
		}

		let mut seed = match recovery_phrase {
			Some(p) => WalletSeed::from_mnemonic(p)?,
			None => WalletSeed::init_new(seed_length),
		};

		if let Some(s) = passed_seed {
			seed = s;
		}

		if write_seed {
			let enc_seed = EncryptedWalletSeed::from_seed(&seed, password)?;
			debug!("Writing seed file at: {}", seed_file_path);
			write_seed_file(data_file_dir, &enc_seed)?;
		}

		if show_seed {
			show_recovery_phrase(ZeroingString::from(seed.to_mnemonic()?));
		}

		Ok(seed)
	}

	/// Re-encrypts the seed file of `data_file_dir` with `password` and
	/// checks the result before returning. The file is replaced atomically.
	pub fn rewrite_file(
		data_file_dir: &str,
		seed: &WalletSeed,
		password: util::ZeroingString,
	) -> Result<(), Error> {
		let enc_seed = EncryptedWalletSeed::from_seed(seed, password.clone())?;
		if enc_seed.decrypt(&password)? != *seed {
			return Err(Error::Encryption(
				"New seed encryption did not round trip".to_owned(),
			));
		}
		write_seed_file(data_file_dir, &enc_seed)?;
		if WalletSeed::from_file(data_file_dir, password)? != *seed {
			return Err(Error::Encryption(
				"New seed file does not match the seed".to_owned(),
			));
		}
		Ok(())
	}

	/// Rewrites the seed file with the current key derivation parameters if
	/// it uses weaker ones. Returns whether it was rewritten.
	pub fn upgrade_file(data_file_dir: &str, password: util::ZeroingString) -> Result<bool, Error> {
		let seed_file_path = &format!("{}{}{}", data_file_dir, MAIN_SEPARATOR, SEED_FILE,);
		let enc_seed = read_encrypted_seed(seed_file_path)?;
		if enc_seed.kdf_iterations()? >= SEED_KDF_ITERATIONS {
			return Ok(false);
		}
		let seed = enc_seed.decrypt(&password)?;
		WalletSeed::rewrite_file(data_file_dir, &seed, password)?;
		Ok(true)
	}

	pub fn from_file(
		data_file_dir: &str,
		password: util::ZeroingString,
	) -> Result<WalletSeed, Error> {
		// create directory if it doesn't exist
		fs::create_dir_all(data_file_dir)
			.map_err(|e| Error::IO(format!("Unable to create dir {}, {}", data_file_dir, e)))?;

		let seed_file_path = &format!("{}{}{}", data_file_dir, MAIN_SEPARATOR, SEED_FILE,);

		debug!("Using wallet seed file at: {}", seed_file_path);

		if Path::new(seed_file_path).exists() {
			let mut file = File::open(seed_file_path)
				.map_err(|e| Error::IO(format!("Unable to open file {}, {}", seed_file_path, e)))?;
			let mut buffer = String::new();
			file.read_to_string(&mut buffer).map_err(|e| {
				Error::IO(format!(
					"Unable to read from file {}, {}",
					seed_file_path, e
				))
			})?;
			let enc_seed: EncryptedWalletSeed = serde_json::from_str(&buffer).map_err(|e| {
				Error::Format(format!(
					"Json to EncryptedWalletSeed conversion error, {}",
					e
				))
			})?;
			let wallet_seed = enc_seed.decrypt(&password)?;
			Ok(wallet_seed)
		} else {
			error!(
				"wallet seed file {} could not be opened (mwc wallet init). \
				 Run \"mwc wallet init\" to initialize a new wallet.",
				seed_file_path
			);
			Err(Error::WalletSeedDoesntExist)
		}
	}

	pub fn delete_seed_file(data_file_dir: &str) -> Result<(), Error> {
		let seed_file_path = &format!("{}{}{}", data_file_dir, MAIN_SEPARATOR, SEED_FILE,);
		if Path::new(seed_file_path).exists() {
			debug!("Deleting wallet seed file at: {}", seed_file_path);
			fs::remove_file(seed_file_path).map_err(|e| {
				Error::IO(format!("Unable to remove file {}, {}", seed_file_path, e))
			})?;
		}
		Ok(())
	}
}

/// Derives the seed encryption key from a password.
fn seed_key(password: &[u8], salt: &[u8], iterations: u32) -> Result<[u8; 32], Error> {
	let iterations = NonZeroU32::new(iterations)
		.ok_or(Error::Format("Zero key derivation iterations".to_owned()))?;
	let mut key = [0; 32];
	pbkdf2::derive(
		pbkdf2::PBKDF2_HMAC_SHA512,
		iterations,
		salt,
		password,
		&mut key,
	);
	Ok(key)
}

/// Encrypted wallet seed, for storing on disk and decrypting
/// with provided password

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct EncryptedWalletSeed {
	encrypted_seed: String,
	/// Salt, not so useful in single case but include anyhow for situations
	/// where someone wants to store many of these
	pub salt: String,
	/// Nonce
	pub nonce: String,
	/// PBKDF2-HMAC-SHA512 iterations. Files written before this field
	/// existed use 100.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub kdf_iterations: Option<u32>,
}

impl EncryptedWalletSeed {
	/// Create a new encrypted seed from the given seed + password
	pub fn from_seed(
		seed: &WalletSeed,
		password: util::ZeroingString,
	) -> Result<EncryptedWalletSeed, Error> {
		EncryptedWalletSeed::from_seed_with(seed, password, SEED_KDF_ITERATIONS)
	}

	fn from_seed_with(
		seed: &WalletSeed,
		password: util::ZeroingString,
		iterations: u32,
	) -> Result<EncryptedWalletSeed, Error> {
		let salt: [u8; SEED_SALT_BYTES] = thread_rng().gen();
		let nonce: [u8; 12] = thread_rng().gen();
		let key = seed_key(password.as_bytes(), &salt, iterations)?;
		let content = seed.0.to_vec();
		let mut enc_bytes = content;
		/*let suffix_len = aead::CHACHA20_POLY1305.tag_len();
		for _ in 0..suffix_len {
			enc_bytes.push(0);
		}*/
		let unbound_key = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &key)
			.map_err(|e| Error::GenericError(format!("Fail to build unbound key, {}", e)))?;
		let sealing_key: aead::LessSafeKey = aead::LessSafeKey::new(unbound_key);
		let aad = aead::Aad::from(&[]);
		sealing_key
			.seal_in_place_append_tag(
				aead::Nonce::assume_unique_for_key(nonce),
				aad,
				&mut enc_bytes,
			)
			.map_err(|e| Error::Encryption(format!("Seal in place error, {}", e)))?;

		Ok(EncryptedWalletSeed {
			encrypted_seed: enc_bytes.to_hex(),
			salt: salt.to_hex(),
			nonce: nonce.to_hex(),
			kdf_iterations: Some(iterations),
		})
	}

	/// The iteration count this seed was encrypted with.
	pub fn kdf_iterations(&self) -> Result<u32, Error> {
		match self.kdf_iterations {
			None => Ok(LEGACY_SEED_KDF_ITERATIONS),
			Some(n) if n >= 1 && n <= MAX_SEED_KDF_ITERATIONS => Ok(n),
			Some(n) => Err(Error::Format(format!(
				"Key derivation iterations {} out of range",
				n
			))),
		}
	}

	/// Decrypt seed
	pub fn decrypt(&self, password: &str) -> Result<WalletSeed, Error> {
		let mut encrypted_seed = util::from_hex(&self.encrypted_seed)
			.map_err(|e| Error::Encryption(format!("Failed to convert seed HEX, {}", e)))?;
		let salt = util::from_hex(&self.salt)
			.map_err(|e| Error::Encryption(format!("Failed to convert salt HEX, {}", e)))?;
		let nonce = util::from_hex(&self.nonce)
			.map_err(|e| Error::Encryption(format!("Failed to convert nonce HEX, {}", e)))?;

		let key = seed_key(password.as_bytes(), &salt, self.kdf_iterations()?)?;

		if nonce.len() != 12 {
			return Err(Error::Encryption(format!(
				"Nonce is {} bytes, expected 12",
				nonce.len()
			)));
		}
		let mut n = [0u8; 12];
		n.copy_from_slice(&nonce[0..12]);
		let unbound_key = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &key)
			.map_err(|e| Error::GenericError(format!("Fail to build unbound key, {}", e)))?;
		let opening_key: aead::LessSafeKey = aead::LessSafeKey::new(unbound_key);
		let aad = aead::Aad::from(&[]);
		opening_key
			.open_in_place(
				aead::Nonce::assume_unique_for_key(n),
				aad,
				&mut encrypted_seed,
			)
			.map_err(|e| Error::Encryption(format!("Open in place error, {}", e)))?;

		for _ in 0..aead::AES_256_GCM.tag_len() {
			encrypted_seed.pop();
		}

		let seed = WalletSeed::from_bytes(&encrypted_seed);
		encrypted_seed.zeroize();
		Ok(seed)
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::util::ZeroingString;
	#[test]
	fn wallet_seed_encrypt() {
		let password = ZeroingString::from("passwoid");
		let wallet_seed = WalletSeed::init_new(32);
		let mut enc_wallet_seed =
			EncryptedWalletSeed::from_seed(&wallet_seed, password.clone()).unwrap();
		println!("EWS: {:?}", enc_wallet_seed);
		let decrypted_wallet_seed = enc_wallet_seed.decrypt(&password).unwrap();
		assert_eq!(wallet_seed, decrypted_wallet_seed);

		// Wrong password
		let decrypted_wallet_seed = enc_wallet_seed.decrypt("");
		assert!(decrypted_wallet_seed.is_err());

		// Wrong nonce
		enc_wallet_seed.nonce = "wrongnonce".to_owned();
		let decrypted_wallet_seed = enc_wallet_seed.decrypt(&password);
		assert!(decrypted_wallet_seed.is_err());

		// Nonce of the wrong length
		enc_wallet_seed.nonce = "00".to_owned();
		let decrypted_wallet_seed = enc_wallet_seed.decrypt(&password);
		assert!(decrypted_wallet_seed.is_err());
	}

	struct TempDir(std::path::PathBuf);

	impl TempDir {
		fn new(name: &str) -> TempDir {
			let mut p = std::env::temp_dir();
			let n: u64 = thread_rng().gen();
			p.push(format!("{}-{}-{:x}", name, std::process::id(), n));
			fs::create_dir_all(&p).unwrap();
			TempDir(p)
		}

		fn path(&self) -> &str {
			self.0.to_str().unwrap()
		}

		fn file(&self, name: &str) -> std::path::PathBuf {
			self.0.join(name)
		}
	}

	impl Drop for TempDir {
		fn drop(&mut self) {
			let _ = fs::remove_dir_all(&self.0);
		}
	}

	fn new_seed_file(dir: &TempDir, password: &ZeroingString) -> WalletSeed {
		WalletSeed::init_file_impl(
			dir.path(),
			32,
			None,
			password.clone(),
			true,
			false,
			None,
			false,
		)
		.unwrap()
	}

	#[test]
	fn new_seed_file_is_private_and_complete() {
		let dir = TempDir::new("mwc-seed-new");
		let password = ZeroingString::from("passwoid");
		let seed = new_seed_file(&dir, &password);
		assert_eq!(WalletSeed::from_file(dir.path(), password).unwrap(), seed);
		assert!(!dir.file(SEED_TMP_FILE).exists());
		#[cfg(unix)]
		{
			use std::os::unix::fs::PermissionsExt;
			let mode = fs::metadata(dir.file(SEED_FILE))
				.unwrap()
				.permissions()
				.mode();
			assert_eq!(mode & 0o777, 0o600);
		}
	}

	#[test]
	fn failed_rewrite_keeps_old_seed_file() {
		let dir = TempDir::new("mwc-seed-fail");
		let old = ZeroingString::from("old");
		let seed = new_seed_file(&dir, &old);
		let before = fs::read(dir.file(SEED_FILE)).unwrap();
		// A directory where the temporary file goes makes the write fail.
		fs::create_dir(dir.file(SEED_TMP_FILE)).unwrap();
		assert!(WalletSeed::rewrite_file(dir.path(), &seed, ZeroingString::from("new")).is_err());
		assert_eq!(fs::read(dir.file(SEED_FILE)).unwrap(), before);
		assert_eq!(WalletSeed::from_file(dir.path(), old).unwrap(), seed);
	}

	#[test]
	fn rewrite_changes_password() {
		let dir = TempDir::new("mwc-seed-rewrite");
		let old = ZeroingString::from("old");
		let new = ZeroingString::from("new");
		let seed = new_seed_file(&dir, &old);
		WalletSeed::rewrite_file(dir.path(), &seed, new.clone()).unwrap();
		assert!(WalletSeed::from_file(dir.path(), old).is_err());
		assert_eq!(WalletSeed::from_file(dir.path(), new).unwrap(), seed);
		assert!(!dir.file(SEED_TMP_FILE).exists());
	}

	/// Writes a seed file the way versions before `kdf_iterations` did.
	fn write_legacy_seed(dir: &TempDir, seed: &WalletSeed, password: &ZeroingString) {
		let mut enc =
			EncryptedWalletSeed::from_seed_with(seed, password.clone(), LEGACY_SEED_KDF_ITERATIONS)
				.unwrap();
		enc.kdf_iterations = None;
		let json = serde_json::to_string_pretty(&enc).unwrap();
		assert!(!json.contains("kdf_iterations"));
		fs::write(dir.file(SEED_FILE), json).unwrap();
	}

	fn stored_iterations(dir: &TempDir) -> u32 {
		read_encrypted_seed(dir.file(SEED_FILE).to_str().unwrap())
			.unwrap()
			.kdf_iterations()
			.unwrap()
	}

	#[test]
	fn new_seed_file_records_iterations() {
		let dir = TempDir::new("mwc-seed-iterations");
		let password = ZeroingString::from("passwoid");
		let seed = new_seed_file(&dir, &password);
		assert_eq!(stored_iterations(&dir), SEED_KDF_ITERATIONS);
		assert_eq!(WalletSeed::from_file(dir.path(), password).unwrap(), seed);
	}

	#[test]
	fn legacy_seed_file_opens_and_upgrades() {
		let dir = TempDir::new("mwc-seed-legacy");
		let password = ZeroingString::from("passwoid");
		let seed = WalletSeed::init_new(32);
		write_legacy_seed(&dir, &seed, &password);
		assert_eq!(stored_iterations(&dir), LEGACY_SEED_KDF_ITERATIONS);
		assert_eq!(
			WalletSeed::from_file(dir.path(), password.clone()).unwrap(),
			seed
		);

		assert!(WalletSeed::upgrade_file(dir.path(), password.clone()).unwrap());
		assert_eq!(stored_iterations(&dir), SEED_KDF_ITERATIONS);
		assert_eq!(
			WalletSeed::from_file(dir.path(), password.clone()).unwrap(),
			seed
		);
		assert!(!WalletSeed::upgrade_file(dir.path(), password).unwrap());
	}

	#[test]
	fn upgrade_with_wrong_password_leaves_file() {
		let dir = TempDir::new("mwc-seed-wrongpw");
		let password = ZeroingString::from("passwoid");
		let seed = WalletSeed::init_new(32);
		write_legacy_seed(&dir, &seed, &password);
		let before = fs::read(dir.file(SEED_FILE)).unwrap();
		assert!(WalletSeed::upgrade_file(dir.path(), ZeroingString::from("nope")).is_err());
		assert_eq!(fs::read(dir.file(SEED_FILE)).unwrap(), before);
	}

	#[test]
	fn out_of_range_iterations_are_rejected() {
		let seed = WalletSeed::init_new(32);
		let password = ZeroingString::from("passwoid");
		let mut enc = EncryptedWalletSeed::from_seed(&seed, password.clone()).unwrap();
		enc.kdf_iterations = Some(0);
		assert!(enc.decrypt(&password).is_err());
		enc.kdf_iterations = Some(MAX_SEED_KDF_ITERATIONS + 1);
		assert!(enc.decrypt(&password).is_err());
	}

	#[test]
	fn backup_keeps_the_seed_file() {
		let dir = TempDir::new("mwc-seed-backup");
		let password = ZeroingString::from("passwoid");
		new_seed_file(&dir, &password);
		let before = fs::read(dir.file(SEED_FILE)).unwrap();
		let backup = WalletSeed::backup_seed(dir.path()).unwrap();
		assert_eq!(fs::read(dir.file(SEED_FILE)).unwrap(), before);
		assert_eq!(fs::read(&backup).unwrap(), before);
	}
}
