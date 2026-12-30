// Copyright 2026 The MWC Developers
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

//! Storage of core types using LMDB.

pub use lmdb_zero;
use lmdb_zero::traits::CreateCursor;
use lmdb_zero::LmdbResultExt;
use std::sync::Arc;
use std::time::Duration;

use self::Error::NotFoundErr;
use mwc_core::global;
use mwc_core::ser::{self, ProtocolVersion};
use mwc_crates::log::{debug, info, trace};
use mwc_crates::parking_lot::{
	MappedRecursiveRwLockReadGuard, RecursiveRwLock, RecursiveRwLockReadGuard,
};

/// number of bytes to grow the database by when needed
pub const ALLOC_CHUNK_SIZE_DEFAULT: usize = 134_217_728; //128 MB
/// And for test mode, to avoid too much disk allocation on windows
pub const ALLOC_CHUNK_SIZE_DEFAULT_TEST: usize = 1_048_576; //1 MB
const RESIZE_PERCENT_NUMERATOR: usize = 9;
const RESIZE_PERCENT_DENOMINATOR: usize = 10;
/// Want to ensure that each resize gives us at least this %
/// of total space free
const RESIZE_MIN_TARGET_PERCENT_NUMERATOR: usize = 65;
const RESIZE_MIN_TARGET_PERCENT_DENOMINATOR: usize = 100;

/// Main error type for this lmdb
#[derive(Debug, thiserror::Error)]
pub enum Error {
	/// Couldn't find what we were looking for
	#[error("DB Not Found Error: {0}")]
	NotFoundErr(String),
	/// Database handle is not currently available.
	#[error("Database unavailable: {0}")]
	DbUnavailable(String),
	/// Wraps an error originating from LMDB
	#[error("LMDB error, {0}")]
	LmdbErr(#[from] lmdb_zero::error::Error),
	/// Wraps a wallet serialization error.
	#[error("LMDB Serialization Error, {0}")]
	SerErr(#[from] ser::Error),
	/// File handling error
	#[error("File handling Error: {0}")]
	FileErr(String),
	/// Other error
	#[error("Other Error: {0}")]
	OtherErr(String),
	/// Batch type error
	#[error("Incorrect batch type: {0}")]
	BatchTypeError(String),
	/// IO error
	#[error("IO Error: {0}")]
	IOErr(#[from] std::io::Error),
	/// Data overflow occurred.
	#[error("Data overflow error, {0}")]
	DataOverflow(String),
}

impl Error {
	/// Check if error related to DB related not found error
	pub fn store_error_is_not_found(&self) -> bool {
		match &self {
			NotFoundErr(_) => true,
			self::Error::LmdbErr(lmdb_zero::error::Error::Code(code)) => {
				*code == lmdb_zero::error::NOTFOUND
			}
			_ => false,
		}
	}
}

/// unwraps the inner option by converting the none case to a not found error
pub fn option_to_not_found<T, F>(res: Result<Option<T>, Error>, field_name: F) -> Result<T, Error>
where
	F: Fn() -> String,
{
	match res {
		Ok(None) => Err(Error::NotFoundErr(field_name())),
		Ok(Some(o)) => Ok(o),
		Err(e) => Err(e),
	}
}

fn prepare_lmdb_env_dir(full_path: &str) -> Result<(), Error> {
	// Ownership is intentionally not checked here. We only reject directories
	// that are writable by group/other and then tighten accepted directories to
	// owner-only permissions.
	// O_NOFOLLOW applies to the final path component opened above. LMDB is also
	// opened later by path, so this function does not try to defend against an
	// attacker who can modify ancestor directories, replace intermediate path
	// components, or swap this path after validation. If an attacker controls
	// the filesystem namespace above the database directory, this storage layer
	// cannot reliably preserve the intended directory binding.
	// This check is based on Unix mode bits only. Platform ACLs can grant access
	// independently of those bits, and if an attacker controls filesystem ACL
	// policy there is not much this layer can do to prevent access to the data.
	mwc_util::file::ensure_owner_only_dir_all_no_owner_check(full_path).map_err(|e| {
		Error::FileErr(format!(
			"Unable to secure LMDB directory '{}': {}",
			full_path, e
		))
	})
}

fn lmdb_size_used_bytes(page_size: usize, last_page: usize) -> Result<usize, Error> {
	last_page
		.checked_add(1)
		.and_then(|lp| page_size.checked_mul(lp))
		.ok_or_else(|| {
			Error::OtherErr(format!(
				"LMDB used size overflow, page_size={}, last_page={}",
				page_size, last_page
			))
		})
}

fn resize_threshold_exceeded(
	size_used: usize,
	mapsize: usize,
	numerator: usize,
	denominator: usize,
) -> Result<bool, Error> {
	let lhs = (size_used as u128)
		.checked_mul(denominator as u128)
		.ok_or_else(|| {
			Error::OtherErr(format!(
				"LMDB resize threshold overflow, size_used={}, denominator={}",
				size_used, denominator
			))
		})?;
	let rhs = (mapsize as u128)
		.checked_mul(numerator as u128)
		.ok_or_else(|| {
			Error::OtherErr(format!(
				"LMDB resize threshold overflow, mapsize={}, numerator={}",
				mapsize, numerator
			))
		})?;
	Ok(lhs > rhs)
}

// Existing wallet records use the protocol v3 encoding, independent of the node DB format.
const DEFAULT_DB_VERSION: ProtocolVersion = ProtocolVersion(3);
const RESIZE_FAILED: &str = "LMDB resize failed. Recreate the store before continuing.";

type EnvGuard<'a> = MappedRecursiveRwLockReadGuard<'a, Arc<lmdb_zero::Environment>>;

/// LMDB-backed store facilitating data access and serialization. All writes
/// are done through a Batch abstraction providing atomicity.
pub struct Store {
	// Transactions hold a read guard for their entire lifetime. A failed remap
	// permanently removes the environment for all versions of this store.
	env: Arc<RecursiveRwLock<Option<Arc<lmdb_zero::Environment>>>>,
	db: Arc<RecursiveRwLock<Option<Arc<lmdb_zero::Database<'static>>>>>,
	name: String,
	version: ProtocolVersion,
	alloc_chunk_size: usize,
	context_id: u32,
}

impl Store {
	/// Create a new LMDB env under the provided directory.
	/// By default creates an environment named "lmdb".
	/// Be aware of transactional semantics in lmdb
	/// (transactions are per environment, not per database).
	pub fn new(
		context_id: u32,
		root_path: &str,
		env_name: Option<&str>,
		db_name: Option<&str>,
		max_readers: Option<u32>,
	) -> Result<Store, Error> {
		let name = match env_name {
			Some(n) => n.to_owned(),
			None => "lmdb".to_owned(),
		};
		let db_name = match db_name {
			Some(n) => n.to_owned(),
			None => "lmdb".to_owned(),
		};
		// env_name is supplied by local, reviewable constants in current callers
		// ("lmdb" or test environment names), not by user input. Keep that
		// invariant rather than accepting path-like values here.
		let full_path = [root_path.to_owned(), name].join("/");
		prepare_lmdb_env_dir(&full_path)?;

		let mut env_builder = lmdb_zero::EnvBuilder::new()?;
		env_builder.set_maxdbs(8)?;

		if let Some(max_readers) = max_readers {
			env_builder.set_maxreaders(max_readers)?;
		}

		let alloc_chunk_size = match global::is_production_mode(context_id) {
			true => ALLOC_CHUNK_SIZE_DEFAULT,
			false => ALLOC_CHUNK_SIZE_DEFAULT_TEST,
		};

		let env = unsafe { env_builder.open(&full_path, lmdb_zero::open::NOTLS, 0o600)? };

		debug!("DB Mapsize for {} is {}", full_path, env.info()?.mapsize);
		let res = Store {
			env: Arc::new(RecursiveRwLock::new(Some(Arc::new(env)))),
			db: Arc::new(RecursiveRwLock::new(None)),
			name: db_name,
			version: DEFAULT_DB_VERSION,
			alloc_chunk_size,
			context_id,
		};

		res.open()?;
		Ok(res)
	}

	/// Construct a new store using a specific protocol version.
	/// Permits access to the db with legacy protocol versions for db migrations.
	pub fn with_version(&self, context_id: u32, version: ProtocolVersion) -> Store {
		let alloc_chunk_size = match global::is_production_mode(context_id) {
			true => ALLOC_CHUNK_SIZE_DEFAULT,
			false => ALLOC_CHUNK_SIZE_DEFAULT_TEST,
		};
		Store {
			env: self.env.clone(),
			db: self.db.clone(),
			name: self.name.clone(),
			version,
			alloc_chunk_size,
			context_id,
		}
	}

	/// Protocol version for the store.
	pub fn protocol_version(&self) -> ProtocolVersion {
		self.version
	}

	/// Context Id for this store
	pub fn get_context_id(&self) -> u32 {
		self.context_id
	}

	fn read_env(&self) -> Result<EnvGuard<'_>, Error> {
		RecursiveRwLockReadGuard::try_map(self.env.read(), Option::as_ref)
			.map_err(|_| Error::DbUnavailable(RESIZE_FAILED.to_owned()))
	}

	/// Opens the database in the current environment. A failed remap requires a new store.
	pub fn open(&self) -> Result<(), Error> {
		let env = self.read_env()?;
		let mut w = self.db.write();
		if w.is_some() {
			return Ok(());
		}
		*w = Some(Arc::new(lmdb_zero::Database::open(
			Arc::clone(&env),
			Some(&self.name),
			&lmdb_zero::DatabaseOptions::new(lmdb_zero::db::CREATE),
		)?));
		Ok(())
	}

	/// Determines whether the environment needs a resize based on a simple percentage threshold
	pub fn needs_resize(&self) -> Result<bool, Error> {
		let env = self.read_env()?;
		let env_info = env.info()?;
		let stat = env.stat()?;

		let size_used = lmdb_size_used_bytes(stat.psize as usize, env_info.last_pgno)?;
		trace!("DB map size: {}", env_info.mapsize);
		trace!("Space used: {}", size_used);
		if size_used >= env_info.mapsize {
			trace!("Space remaining: 0");
			trace!("Resize threshold met (LMDB reports used size >= map size)");
			return Ok(true);
		}
		trace!("Space remaining: {}", env_info.mapsize - size_used);
		trace!(
			"Percent used: {:.*}  Percent threshold: {}/{}",
			4,
			size_used as f64 / env_info.mapsize as f64,
			RESIZE_PERCENT_NUMERATOR,
			RESIZE_PERCENT_DENOMINATOR
		);

		if resize_threshold_exceeded(
			size_used,
			env_info.mapsize,
			RESIZE_PERCENT_NUMERATOR,
			RESIZE_PERCENT_DENOMINATOR,
		)? || env_info.mapsize < self.alloc_chunk_size
		{
			trace!("Resize threshold met (percent-based)");
			Ok(true)
		} else {
			trace!("Resize threshold not met (percent-based)");
			Ok(false)
		}
	}

	/// Increments the database size by as many ALLOC_CHUNK_SIZES
	/// to give a minimum threshold of free space
	pub fn do_resize(&self) -> Result<(), Error> {
		// Allow nested readers to finish while waiting for exclusive access.
		let mut env_guard = loop {
			if let Some(guard) = self.env.try_write() {
				break guard;
			}
			std::thread::sleep(Duration::from_millis(25));
		};
		let env = env_guard
			.as_ref()
			.ok_or_else(|| Error::DbUnavailable(RESIZE_FAILED.to_owned()))?;
		let env_info = env.info()?;
		let stat = env.stat()?;
		let size_used = lmdb_size_used_bytes(stat.psize as usize, env_info.last_pgno)?;

		let new_mapsize = if env_info.mapsize < self.alloc_chunk_size {
			self.alloc_chunk_size
		} else {
			let mut tot = env_info.mapsize;
			while resize_threshold_exceeded(
				size_used,
				tot,
				RESIZE_MIN_TARGET_PERCENT_NUMERATOR,
				RESIZE_MIN_TARGET_PERCENT_DENOMINATOR,
			)? {
				tot = tot.checked_add(self.alloc_chunk_size).ok_or_else(|| {
					Error::OtherErr(format!(
						"LMDB resize overflow, current mapsize={}, alloc_chunk_size={}",
						tot, self.alloc_chunk_size
					))
				})?;
			}
			tot
		};

		// Keep the database closed until both remapping and reopening succeed.
		let mut w = self.db.write();
		*w = None;

		// SAFETY: The exclusive environment guard excludes all transactions.
		if let Err(err) = unsafe { env.set_mapsize(new_mapsize) } {
			// LMDB may already have unmapped the old pages. Even querying
			// metadata on this environment is no longer safe.
			*env_guard = None;
			return Err(err.into());
		}

		*w = Some(Arc::new(lmdb_zero::Database::open(
			Arc::clone(env),
			Some(&self.name),
			&lmdb_zero::DatabaseOptions::new(lmdb_zero::db::CREATE),
		)?));

		info!(
			"Resized database from {} to {}",
			env_info.mapsize, new_mapsize
		);
		Ok(())
	}

	/// Gets a value from the db, provided its key.
	/// Deserializes the retrieved data using the provided function.
	pub fn get_with<F, T>(
		&self,
		key: &[u8],
		access: &lmdb_zero::ConstAccessor<'_>,
		db: &lmdb_zero::Database<'_>,
		deserialize: F,
	) -> Result<Option<T>, Error>
	where
		F: Fn(&[u8], &[u8]) -> Result<T, Error>,
	{
		let res: Option<&[u8]> = access.get(db, key).to_opt()?;
		match res {
			None => Ok(None),
			Some(res) => deserialize(key, res).map(Some),
		}
	}

	/// Gets a wallet value from the db, provided its key.
	/// Database values use the full block format, including block extras.
	/// Note: Creates a new read transaction so will *not* see any uncommitted data.
	pub fn get_ser<T: ser::NetworkReadable>(&self, key: &[u8]) -> Result<Option<T>, Error> {
		let env = self.read_env()?;
		let lock = self.db.read();
		let db = lock
			.as_ref()
			.ok_or_else(|| Error::DbUnavailable("chain db is None".to_string()))?;
		let txn = lmdb_zero::ReadTransaction::new(Arc::clone(&env))?;
		let access = txn.access();
		self.get_with(key, &access, &db, |_, mut data| {
			ser::deserialize_network_strict(
				&mut data,
				self.protocol_version(),
				self.context_id,
				true,
			)
			.map_err(From::from)
		})
	}

	/// Whether the provided key exists
	pub fn exists(&self, key: &[u8]) -> Result<bool, Error> {
		let env = self.read_env()?;
		let lock = self.db.read();
		let db = lock
			.as_ref()
			.ok_or_else(|| Error::DbUnavailable("chain db is None".to_string()))?;
		let txn = lmdb_zero::ReadTransaction::new(Arc::clone(&env))?;
		let access = txn.access();

		let res: Option<&lmdb_zero::Ignore> = access.get(db, key).to_opt()?;
		Ok(res.is_some())
	}

	/// Produces an iterator from the provided key prefix.
	pub fn iter<F, T>(
		&self,
		prefix: &[u8],
		deserialize: F,
	) -> Result<PrefixIterator<'_, 'static, F, T>, Error>
	where
		F: Fn(&[u8], &[u8]) -> Result<T, Error>,
	{
		let resize_guard = self.read_env()?;
		let lock = self.db.read();
		let db = lock
			.as_ref()
			.ok_or_else(|| Error::DbUnavailable("chain db is None".to_string()))?;
		let tx = Arc::new(lmdb_zero::ReadTransaction::new(Arc::clone(&resize_guard))?);
		let cursor = tx.cursor(db.clone())?;
		Ok(PrefixIterator::new_owned_read(
			tx,
			cursor,
			Some(resize_guard),
			prefix,
			deserialize,
		))
	}

	/// Builds a new read only batch to be used with this store.
	pub fn batch_read(&self) -> Result<Batch<'_>, Error> {
		let resize_guard = self.read_env()?;
		let tx = lmdb_zero::ReadTransaction::new(Arc::clone(&resize_guard))?;
		Ok(Batch {
			store: self,
			tx_w: None,
			tx_r: Some(tx),
			_resize_guard: Some(resize_guard),
		})
	}

	/// Builds a new batch with write access to be used with this store.
	pub fn batch_write(&self) -> Result<Batch<'_>, Error> {
		// check if the db needs resizing before returning the batch
		if self.needs_resize()? {
			self.do_resize()?;
		}
		let resize_guard = self.read_env()?;
		let tx = lmdb_zero::WriteTransaction::new(Arc::clone(&resize_guard))?;
		Ok(Batch {
			store: self,
			tx_w: Some(tx),
			tx_r: None,
			_resize_guard: Some(resize_guard),
		})
	}
}

/// Batch to write multiple Writeables to db in an atomic manner.
pub struct Batch<'a> {
	store: &'a Store,
	tx_w: Option<lmdb_zero::WriteTransaction<'a>>,
	tx_r: Option<lmdb_zero::ReadTransaction<'a>>,
	_resize_guard: Option<EnvGuard<'a>>,
}

impl<'a> Batch<'a> {
	/// Writes a single key/value pair to the db
	pub fn put(&self, key: &[u8], value: &[u8]) -> Result<(), Error> {
		self.put_with_flags(key, value, lmdb_zero::put::Flags::empty())
	}

	/// Insert in one LMDB operation, leaving any existing value untouched.
	pub fn put_if_absent(&self, key: &[u8], value: &[u8]) -> Result<(), Error> {
		match self.put_with_flags(key, value, lmdb_zero::put::NOOVERWRITE) {
			Err(Error::LmdbErr(lmdb_zero::Error::Code(lmdb_zero::error::KEYEXIST))) => Ok(()),
			result => result,
		}
	}

	fn put_with_flags(
		&self,
		key: &[u8],
		value: &[u8],
		flags: lmdb_zero::put::Flags,
	) -> Result<(), Error> {
		let lock = self.store.db.read();
		let db = lock
			.as_ref()
			.ok_or_else(|| Error::DbUnavailable("chain db is None".to_string()))?;
		if let Some(tx) = &self.tx_w {
			tx.access().put(db, key, value, flags)?;
			Ok(())
		} else {
			return Err(Error::BatchTypeError(
				"expected write batch, got read".to_string(),
			));
		}
	}

	/// Writes a single key and its wallet value to the db.
	/// Encapsulates serialization using the (default) version configured on the store instance.
	pub fn put_ser<W: ser::NetworkWriteable>(&self, key: &[u8], value: &W) -> Result<(), Error> {
		self.put_ser_with_version(key, value, self.store.protocol_version())
	}

	/// Protocol version used by this batch.
	pub fn protocol_version(&self) -> ProtocolVersion {
		self.store.protocol_version()
	}

	/// Context id
	pub fn get_context_id(&self) -> u32 {
		self.store.get_context_id()
	}

	/// Writes a single key and its wallet value to the db.
	/// Encapsulates serialization using the specified protocol version.
	/// Database values use the full block format, including block extras.
	pub fn put_ser_with_version<W: ser::NetworkWriteable>(
		&self,
		key: &[u8],
		value: &W,
		version: ProtocolVersion,
	) -> Result<(), Error> {
		let ser_value = ser::serialize_network_vec(self.get_context_id(), value, version, true);
		match ser_value {
			Ok(data) => self.put(key, &data),
			Err(err) => Err(err.into()),
		}
	}

	/// Low-level access for retrieving data by key.
	/// Takes a function for flexible deserialization.
	pub fn get_with<F, T>(&self, key: &[u8], deserialize: F) -> Result<Option<T>, Error>
	where
		F: Fn(&[u8], &[u8]) -> Result<T, Error>,
	{
		let lock = self.store.db.read();
		let db = lock
			.as_ref()
			.ok_or_else(|| Error::DbUnavailable("chain db is None".to_string()))?;

		if let Some(tx) = &self.tx_r {
			self.store.get_with(key, &tx.access(), &db, deserialize)
		} else if let Some(tx) = &self.tx_w {
			self.store.get_with(key, &tx.access(), &db, deserialize)
		} else {
			Err(Error::BatchTypeError(
				"No Read/Write transaction is found".to_string(),
			))
		}
	}

	/// Whether the provided key exists.
	/// This is in the context of the current write transaction.
	pub fn exists(&self, key: &[u8]) -> Result<bool, Error> {
		let lock = self.store.db.read();
		let db = lock
			.as_ref()
			.ok_or_else(|| Error::DbUnavailable("chain db is None".to_string()))?;

		if let Some(tx) = &self.tx_r {
			Ok(tx.access().get::<[u8], [u8]>(db, key).to_opt()?.is_some())
		} else if let Some(tx) = &self.tx_w {
			Ok(tx.access().get::<[u8], [u8]>(db, key).to_opt()?.is_some())
		} else {
			Err(Error::BatchTypeError(
				"No Read/Write transaction is found".to_string(),
			))
		}
	}

	/// Produces an iterator from the provided key prefix.
	pub fn iter<F, T>(
		&self,
		prefix: &[u8],
		deserialize: F,
	) -> Result<PrefixIterator<'_, 'a, F, T>, Error>
	where
		F: Fn(&[u8], &[u8]) -> Result<T, Error>,
	{
		self.iter_from(prefix, prefix, deserialize)
	}

	/// Produces an iterator from `start`, restricted to keys with the provided
	/// prefix. The first returned key is greater than or equal to `start`.
	pub fn iter_from<F, T>(
		&self,
		prefix: &[u8],
		start: &[u8],
		deserialize: F,
	) -> Result<PrefixIterator<'_, 'a, F, T>, Error>
	where
		F: Fn(&[u8], &[u8]) -> Result<T, Error>,
	{
		let lock = self.store.db.read();
		let db = lock
			.as_ref()
			.ok_or_else(|| Error::DbUnavailable("chain db is None".to_string()))?;
		let seek_key = if start < prefix { prefix } else { start }.to_vec();

		if let Some(tx) = &self.tx_r {
			let cursor = tx.cursor(db.clone())?;
			Ok(PrefixIterator {
				tx: PrefixIteratorTransaction::BorrowedRead(tx),
				cursor,
				seek: false,
				prefix: prefix.to_vec(),
				seek_key,
				deserialize,
				_resize_guard: None,
			})
		} else if let Some(tx) = &self.tx_w {
			let cursor = tx.cursor(db.clone())?;
			Ok(PrefixIterator {
				tx: PrefixIteratorTransaction::BorrowedWrite(tx),
				cursor,
				seek: false,
				prefix: prefix.to_vec(),
				seek_key,
				deserialize,
				_resize_guard: None,
			})
		} else {
			Err(Error::BatchTypeError(
				"No Read/Write transaction is found".to_string(),
			))
		}
	}

	/// Gets a wallet value from the db by provided key and provided deserialization strategy.
	/// Database values use the full block format, including block extras.
	pub fn get_ser<T: ser::NetworkReadable>(&self, key: &[u8]) -> Result<Option<T>, Error> {
		self.get_with(key, |_, mut data| {
			match ser::deserialize_network_strict(
				&mut data,
				self.protocol_version(),
				self.store.get_context_id(),
				true,
			) {
				Ok(res) => Ok(res),
				Err(e) => Err(From::from(e)),
			}
		})
	}

	/// Deletes a key/value pair from the db
	pub fn delete(&self, key: &[u8]) -> Result<(), Error> {
		let lock = self.store.db.read();
		let db = lock
			.as_ref()
			.ok_or_else(|| Error::DbUnavailable("chain db is None".to_string()))?;
		if let Some(tx) = &self.tx_w {
			tx.access().del_key(db, key)?;
			Ok(())
		} else {
			Err(Error::BatchTypeError(
				"expected write batch, got read".to_string(),
			))
		}
	}

	/// Writes the batch to db
	pub fn commit(self) -> Result<(), Error> {
		if let Some(tx) = self.tx_w {
			tx.commit()?;
			Ok(())
		} else {
			Err(Error::BatchTypeError(
				"expected write batch, got read".to_string(),
			))
		}
	}

	/// Creates a child of this batch. It will be merged with its parent on
	/// commit, abandoned otherwise.
	pub fn child(&mut self) -> Result<Batch<'_>, Error> {
		if self.tx_r.is_some() {
			return Err(Error::BatchTypeError(
				"Method 'child' called for read batch".to_string(),
			));
		}

		Ok(Batch {
			store: self.store,
			tx_r: None,
			tx_w: match self.tx_w.as_mut() {
				Some(tx) => Some(tx.child_tx()?),
				None => None,
			},
			_resize_guard: None,
		})
	}
}

/// An iterator based on key prefix.
/// Caller is responsible for deserialization of the data.
pub struct PrefixIterator<'txn, 'env, F, T>
where
	F: Fn(&[u8], &[u8]) -> Result<T, Error>,
{
	tx: PrefixIteratorTransaction<'txn, 'env>,
	cursor: lmdb_zero::Cursor<'txn, 'static>,
	seek: bool,
	prefix: Vec<u8>,
	seek_key: Vec<u8>,
	deserialize: F,
	_resize_guard: Option<EnvGuard<'txn>>,
}

enum PrefixIteratorTransaction<'txn, 'env> {
	OwnedRead(Arc<lmdb_zero::ReadTransaction<'static>>),
	BorrowedRead(&'txn lmdb_zero::ReadTransaction<'env>),
	BorrowedWrite(&'txn lmdb_zero::WriteTransaction<'env>),
}

impl<F, T> Iterator for PrefixIterator<'_, '_, F, T>
where
	F: Fn(&[u8], &[u8]) -> Result<T, Error>,
{
	type Item = Result<T, Error>;

	fn next(&mut self) -> Option<Self::Item> {
		let cursor = &mut self.cursor;
		let seek = &mut self.seek;
		let prefix = &self.prefix;
		let seek_key = &self.seek_key;
		let deserialize = &self.deserialize;

		match &self.tx {
			PrefixIteratorTransaction::OwnedRead(tx) => {
				let access = tx.access();
				next_with_access(cursor, seek, prefix, seek_key, deserialize, &access)
			}
			PrefixIteratorTransaction::BorrowedRead(tx) => {
				let access = tx.access();
				next_with_access(cursor, seek, prefix, seek_key, deserialize, &access)
			}
			PrefixIteratorTransaction::BorrowedWrite(tx) => {
				let access = tx.access();
				next_with_access(cursor, seek, prefix, seek_key, deserialize, &access)
			}
		}
	}
}

fn next_with_access<F, T>(
	cursor: &mut lmdb_zero::Cursor<'_, 'static>,
	seek: &mut bool,
	prefix: &[u8],
	seek_key: &[u8],
	deserialize: &F,
	access: &lmdb_zero::ConstAccessor<'_>,
) -> Option<Result<T, Error>>
where
	F: Fn(&[u8], &[u8]) -> Result<T, Error>,
{
	let kv: Result<(&[u8], &[u8]), lmdb_zero::error::Error> = if *seek {
		cursor.next(access)
	} else {
		*seek = true;
		cursor.seek_range_k(access, seek_key)
	};

	match kv.to_opt() {
		Ok(Some((k, v))) => {
			if !k.starts_with(prefix) {
				return None;
			}
			Some((deserialize)(k, v))
		}
		Ok(None) => None,
		Err(e) => Some(Err(e.into())),
	}
}

impl<'txn, 'env, F, T> PrefixIterator<'txn, 'env, F, T>
where
	F: Fn(&[u8], &[u8]) -> Result<T, Error>,
{
	fn new_owned_read(
		tx: Arc<lmdb_zero::ReadTransaction<'static>>,
		cursor: lmdb_zero::Cursor<'txn, 'static>,
		resize_guard: Option<EnvGuard<'txn>>,
		prefix: &[u8],
		deserialize: F,
	) -> PrefixIterator<'txn, 'env, F, T> {
		PrefixIterator {
			tx: PrefixIteratorTransaction::OwnedRead(tx),
			cursor,
			seek: false,
			prefix: prefix.to_vec(),
			seek_key: prefix.to_vec(),
			deserialize,
			_resize_guard: resize_guard,
		}
	}
}

const SEP: u8 = b':';

use mwc_crates::byteorder::{BigEndian, WriteBytesExt};

/// Build a db key from a prefix and a byte vector identifier.
pub fn to_key<K: AsRef<[u8]>>(prefix: u8, k: K) -> Vec<u8> {
	let k = k.as_ref();
	let mut res = Vec::with_capacity(k.len() + 2);
	res.push(prefix);
	res.push(SEP);
	res.extend_from_slice(k);
	res
}

/// Build a db key from a prefix and a byte vector identifier and numeric identifier
pub fn to_key_u64<K: AsRef<[u8]>>(prefix: u8, k: K, val: u64) -> Result<Vec<u8>, Error> {
	let k = k.as_ref();
	let mut res = Vec::with_capacity(k.len() + 10);
	res.push(prefix);
	res.push(SEP);
	res.extend_from_slice(k);
	res.write_u64::<BigEndian>(val)?;
	Ok(res)
}
/// Build a db key from a prefix and a numeric identifier.
pub fn u64_to_key(prefix: u8, val: u64) -> Result<Vec<u8>, Error> {
	let mut res = Vec::with_capacity(10);
	res.push(prefix);
	res.push(SEP);
	res.write_u64::<BigEndian>(val)?;
	Ok(res)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[cfg(all(unix, target_pointer_width = "64"))]
	#[test]
	fn failed_remap_disables_all_store_versions_until_recreated() -> Result<(), Error> {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		let dir = mwc_crates::tempfile::tempdir()?;
		let path = dir.path().to_str().unwrap();
		let mut store = Store::new(0, path, None, None, None)?;
		let legacy = store.with_version(0, ProtocolVersion(2));
		let batch = store.batch_write()?;
		batch.put(b"key", b"value")?;
		batch.commit()?;

		// On Unix without WRITEMAP, LMDB maps the file without extending it.
		// Request more than the user address space so mmap rejects the resize.
		store.alloc_chunk_size = 1usize << 63;
		assert!(matches!(store.do_resize(), Err(Error::LmdbErr(_))));

		for view in [&store, &legacy] {
			assert!(matches!(view.open(), Err(Error::DbUnavailable(_))));
			assert!(matches!(view.needs_resize(), Err(Error::DbUnavailable(_))));
			assert!(matches!(view.do_resize(), Err(Error::DbUnavailable(_))));
			assert!(matches!(view.batch_read(), Err(Error::DbUnavailable(_))));
			assert!(matches!(view.batch_write(), Err(Error::DbUnavailable(_))));
			assert!(matches!(view.exists(b"key"), Err(Error::DbUnavailable(_))));
			assert!(matches!(
				view.get_ser::<ProtocolVersion>(b"key"),
				Err(Error::DbUnavailable(_))
			));
			assert!(matches!(
				view.iter(b"k", |_, _| Ok(())),
				Err(Error::DbUnavailable(_))
			));
		}

		drop(legacy);
		drop(store);
		let recreated = Store::new(0, path, None, None, None)?;
		assert!(recreated.exists(b"key")?);
		Ok(())
	}

	#[test]
	fn successful_resize_preserves_data_across_store_versions() -> Result<(), Error> {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		let dir = mwc_crates::tempfile::tempdir()?;
		let mut store = Store::new(0, dir.path().to_str().unwrap(), None, None, None)?;
		let legacy = store.with_version(0, ProtocolVersion(2));
		let batch = legacy.batch_write()?;
		batch.put(b"before", b"value")?;
		batch.commit()?;

		// Force real growth on the next write without filling the map.
		let original_size = store.read_env()?.info()?.mapsize;
		store.alloc_chunk_size = original_size + ALLOC_CHUNK_SIZE_DEFAULT_TEST;
		assert!(store.needs_resize()?);
		let batch = store.batch_write()?;
		batch.put(b"after", b"value")?;
		batch.commit()?;
		assert!(legacy.read_env()?.info()?.mapsize > original_size);
		assert!(store.batch_read()?.exists(b"before")?);
		assert!(legacy.exists(b"after")?);
		Ok(())
	}
}
