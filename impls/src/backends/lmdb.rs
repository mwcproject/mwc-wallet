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

use std::cell::RefCell;
use std::{fs, path};

// for writing stored transaction files
use std::fs::File;
use std::io::{Read, Write};
use std::marker::PhantomData;
use std::path::Path;

use crate::blake2::blake2b::{Blake2b, Blake2bResult};

use crate::keychain::{ChildNumber, ExtKeychain, Identifier, Keychain, SwitchCommitmentType};
use crate::store::{self, option_to_not_found, to_key, to_key_u64, u64_to_key};

use crate::core::core::Transaction;
use crate::core::ser;
#[cfg(feature = "swaps")]
use crate::libwallet::swap::ethereum::EthereumWallet;
use crate::libwallet::{
	AcctPathMapping, Context, Error, NodeClient, OutputData, ScannedBlockInfo, TxLogEntry, TxProof,
	WalletBackend, WalletOutputBatch, CONTEXT_STORAGE_VERSION,
};
use crate::util::secp::constants::SECRET_KEY_SIZE;
use crate::util::secp::key::SecretKey;
use crate::util::{self, ToHex};

#[cfg(feature = "libp2p")]
use mwc_wallet_libwallet::IntegrityContext;
use mwc_wallet_util::mwc_core::ser::{DeserializationMode, Readable};
use mwc_wallet_util::mwc_util::secp::pedersen::Commitment;
use rand::rngs::mock::StepRng;
use rand::thread_rng;

pub const DB_DIR: &str = "db";
pub const TX_SAVE_DIR: &str = "saved_txs";
pub const TX_ARCHIVE_DIR: &str = "archived_txs";

const OUTPUT_PREFIX: u8 = b'o';
const OUTPUT_ARCHIVE_PREFIX: u8 = b'O';
const DERIV_PREFIX: u8 = b'd';
const CONFIRMED_HEIGHT_PREFIX: u8 = b'c';
const PRIVATE_TX_CONTEXT_PREFIX: u8 = b'p';
const TX_LOG_ENTRY_PREFIX: u8 = b't';
const TX_ARCHIVE_LOG_ENTRY_PREFIX: u8 = b'T';
const TX_LOG_ID_PREFIX: u8 = b'i';
const ACCOUNT_PATH_MAPPING_PREFIX: u8 = b'a';
const LAST_SCANNED_BLOCK: u8 = b'm'; // pre v3.0 was l
									 // Single u64 values. See U64_DATA_IDX_ for available indexes
const U64_DATA: u8 = b'n';
#[cfg(feature = "libp2p")]
const INTEGRITY_CONTEXT_PREFIX: u8 = b'g';
const FLAGS: u8 = b'f'; // pre v3.0 was l

/// test to see if database files exist in the current directory. If so,
/// use a DB backend for all operations
pub fn wallet_db_exists(data_file_dir: &str) -> bool {
	let db_path = path::Path::new(data_file_dir).join(DB_DIR);
	db_path.exists()
}

/// XOR masks for the secret fields of a stored private transaction context.
struct PrivateCtxMasks {
	blind: [u8; SECRET_KEY_SIZE],
	nonce: [u8; SECRET_KEY_SIZE],
	initial_blind: [u8; SECRET_KEY_SIZE],
	initial_nonce: [u8; SECRET_KEY_SIZE],
}

impl PrivateCtxMasks {
	/// Masks or unmasks (XOR is its own inverse) the secret fields of `ctx`
	/// that are masked in records of the given storage version.
	fn apply(&self, ctx: &mut Context, storage_version: u8) {
		for i in 0..SECRET_KEY_SIZE {
			ctx.sec_key.0[i] ^= self.blind[i];
			ctx.sec_nonce.0[i] ^= self.nonce[i];
		}
		if storage_version >= 1 {
			for i in 0..SECRET_KEY_SIZE {
				ctx.initial_sec_key.0[i] ^= self.initial_blind[i];
				ctx.initial_sec_nonce.0[i] ^= self.initial_nonce[i];
			}
		}
	}
}

/// h(root_key|slate_id|label), truncated to a secret key's length.
fn private_ctx_mask(root_key: &SecretKey, slate_id: &[u8], label: &[u8]) -> [u8; SECRET_KEY_SIZE] {
	let mut hasher = Blake2b::new(SECRET_KEY_SIZE);
	hasher.update(&root_key.0[..]);
	hasher.update(&slate_id[..]);
	hasher.update(label);
	let hash = hasher.finalize();
	let mut ret = [0; SECRET_KEY_SIZE];
	ret.copy_from_slice(&hash.as_bytes()[0..SECRET_KEY_SIZE]);
	ret
}

fn private_ctx_masks<K>(keychain: &K, slate_id: &[u8]) -> Result<PrivateCtxMasks, Error>
where
	K: Keychain,
{
	let root_key = keychain.derive_key(0, &K::root_key_id()?, SwitchCommitmentType::Regular)?;
	// "blind" and "nonce" are the labels used since the first version of this
	// format and must not change, or existing records stop decoding.
	Ok(PrivateCtxMasks {
		blind: private_ctx_mask(&root_key, slate_id, b"blind"),
		nonce: private_ctx_mask(&root_key, slate_id, b"nonce"),
		initial_blind: private_ctx_mask(&root_key, slate_id, b"initial_blind"),
		initial_nonce: private_ctx_mask(&root_key, slate_id, b"initial_nonce"),
	})
}

/// Helper to derive XOR keys for storing private transaction keys in the DB
/// (blind_xor_key, nonce_xor_key)
#[cfg(feature = "libp2p")]
fn private_ctx_xor_keys<K>(
	keychain: &K,
	slate_id: &[u8],
) -> Result<([u8; SECRET_KEY_SIZE], [u8; SECRET_KEY_SIZE]), Error>
where
	K: Keychain,
{
	let m = private_ctx_masks(keychain, slate_id)?;
	Ok((m.blind, m.nonce))
}

pub struct LMDBBackend<'ck, C, K>
where
	C: NodeClient + 'ck,
	K: Keychain + 'ck,
{
	context_id: u32,
	db: store::Store,
	data_file_dir: String,
	/// Keychain
	pub keychain: Option<K>,
	/// Check value for XORed keychain seed
	pub master_checksum: Box<Option<Blake2bResult>>,
	/// Parent path to use by default for output operations
	parent_key_id: Identifier,
	/// wallet to node client
	w2n_client: C,
	/// ethereum wallet instance
	#[cfg(feature = "swaps")]
	ethereum_wallet: Option<EthereumWallet>,
	///phantom
	_phantom: &'ck PhantomData<C>,
}

impl<'ck, C, K> LMDBBackend<'ck, C, K>
where
	C: NodeClient + 'ck,
	K: Keychain + 'ck,
{
	pub fn new(context_id: u32, data_file_dir: &str, n_client: C) -> Result<Self, Error> {
		let db_path = path::Path::new(data_file_dir).join(DB_DIR);
		fs::create_dir_all(&db_path).map_err(|e| {
			Error::Backend(format!(
				"Couldn't create wallet backend directory {}, {}",
				db_path.to_string_lossy(),
				e
			))
		})?;
		let stored_tx_path = path::Path::new(data_file_dir).join(TX_SAVE_DIR);
		fs::create_dir_all(&stored_tx_path).map_err(|e| {
			Error::Backend(format!(
				"Couldn't create wallet backend tx storage directory {}, {}",
				stored_tx_path.to_string_lossy(),
				e
			))
		})?;
		let stored_tx_path = path::Path::new(data_file_dir).join(TX_ARCHIVE_DIR);
		fs::create_dir_all(&stored_tx_path).map_err(|e| {
			Error::Backend(format!(
				"Couldn't create wallet backend tx storage directory {}, {}",
				stored_tx_path.to_string_lossy(),
				e
			))
		})?;

		let store = store::Store::new(
			context_id,
			db_path
				.to_str()
				.ok_or(Error::Backend("Couldn't build db_path value".into()))?,
			None,
			Some(DB_DIR),
			None,
		)?;

		// Make sure default wallet derivation path always exists
		// as well as path (so it can be retrieved by batches to know where to store
		// completed transactions, for reference
		let default_account = AcctPathMapping {
			label: "default".to_owned(),
			path: LMDBBackend::<C, K>::default_path()?,
		};
		let acct_key = to_key(
			ACCOUNT_PATH_MAPPING_PREFIX,
			&mut default_account.label.as_bytes().to_vec(),
		);

		{
			let batch = store.batch_write()?;
			batch.put_ser(&acct_key, &default_account)?;
			batch.commit()?;
		}

		TxProof::init_proof_backend(data_file_dir)?;

		let res = LMDBBackend {
			context_id,
			db: store,
			data_file_dir: data_file_dir.to_owned(),
			keychain: None,
			master_checksum: Box::new(None),
			parent_key_id: LMDBBackend::<C, K>::default_path()?,
			w2n_client: n_client,
			#[cfg(feature = "swaps")]
			ethereum_wallet: None,
			_phantom: &PhantomData,
		};
		Ok(res)
	}

	fn default_path() -> Result<Identifier, Error> {
		// return the default parent wallet path, corresponding to the default account
		// in the BIP32 spec. Parent is account 0 at level 2, child output identifiers
		// are all at level 3
		Ok(ExtKeychain::derive_key_id(2, 0, 0, 0, 0)?)
	}

	/// Just test to see if database files exist in the current directory. If
	/// so, use a DB backend for all operations
	pub fn exists(data_file_dir: &str) -> bool {
		let db_path = path::Path::new(data_file_dir).join(DB_DIR);
		db_path.exists()
	}

	fn iter_impl<'a, T: Readable + 'a>(
		&'a self,
		prefix: u8,
	) -> Result<Box<dyn Iterator<Item = T> + 'a>, Error> {
		let protocol_version = self.db.protocol_version();
		let prefix_iter = self.db.iter(&[prefix], move |_, mut v| {
			ser::deserialize(
				&mut v,
				protocol_version,
				self.context_id,
				ser::DeserializationMode::default(),
			)
			.map_err(From::from)
		});
		let iter = prefix_iter?.into_iter();
		Ok(Box::new(iter))
	}

	pub fn archive_mwctx_data(&self, tx: &TxLogEntry) -> Result<(), Error> {
		let filename = match tx.stored_tx.clone() {
			Some(f) => f,
			None => match tx.tx_slate_id {
				Some(uuid) => format!("{}.mwctx", uuid),
				None => return Ok(()),
			},
		};

		let path_from = path::Path::new(&self.data_file_dir)
			.join(TX_SAVE_DIR)
			.join(filename.clone());

		if !path_from.exists() {
			return Ok(());
		}

		let path_to = path::Path::new(&self.data_file_dir)
			.join(TX_ARCHIVE_DIR)
			.join(filename);

		fs::rename(&path_from, &path_to)?;

		Ok(())
	}
}

impl<'ck, C, K> WalletBackend<'ck, C, K> for LMDBBackend<'ck, C, K>
where
	C: NodeClient + 'ck,
	K: Keychain + 'ck,
{
	fn get_context_id(&self) -> u32 {
		self.context_id
	}

	/// data file directory. mwc713 needs it
	fn get_data_file_dir(&self) -> &str {
		&self.data_file_dir
	}

	/// Set the keychain, which should already have been opened
	fn set_keychain(
		&mut self,
		mut k: Box<K>,
		mask: bool,
		use_test_rng: bool,
	) -> Result<Option<SecretKey>, Error> {
		// store hash of master key, so it can be verified later after unmasking
		let root_key = k.derive_key(0, &K::root_key_id()?, SwitchCommitmentType::Regular)?;
		let mut hasher = Blake2b::new(SECRET_KEY_SIZE);
		hasher.update(&root_key.0[..]);
		self.master_checksum = Box::new(Some(hasher.finalize()));

		let mask_value = {
			match mask {
				true => {
					// Random value that must be XORed against the stored wallet seed
					// before it is used
					let mask_value = match use_test_rng {
						true => {
							let mut test_rng = StepRng::new(1_234_567_890_u64, 1);
							SecretKey::new(k.secp(), &mut test_rng)
						}
						false => SecretKey::new(k.secp(), &mut thread_rng()),
					};
					k.mask_master_key(&mask_value)?;
					Some(mask_value)
				}
				false => None,
			}
		};

		self.keychain = Some(*k);
		Ok(mask_value)
	}

	/// Close wallet
	fn close(&mut self) -> Result<(), Error> {
		self.keychain = None;
		Ok(())
	}

	/// Return the keychain being used, cloned with XORed token value
	/// for temporary use
	fn keychain(&self, mask: Option<&SecretKey>) -> Result<K, Error> {
		match self.keychain.as_ref() {
			Some(k) => {
				let mut k_masked = k.clone();
				if let Some(m) = mask {
					k_masked.mask_master_key(m)?;
				}
				// Check if master seed is what is expected (especially if it's been xored)
				let root_key =
					k_masked.derive_key(0, &K::root_key_id()?, SwitchCommitmentType::Regular)?;
				let mut hasher = Blake2b::new(SECRET_KEY_SIZE);
				hasher.update(&root_key.0[..]);
				if *self.master_checksum != Some(hasher.finalize()) {
					error!("Supplied keychain mask is invalid");
					return Err(Error::InvalidKeychainMask);
				}
				Ok(k_masked)
			}
			None => Err(Error::KeychainDoesntExist),
		}
	}

	/// Return the node client being used
	fn w2n_client(&mut self) -> &mut C {
		&mut self.w2n_client
	}

	/// return the version of the commit for caching
	fn calc_commit(
		&self,
		keychain_mask: Option<&SecretKey>,
		amount: u64,
		id: &Identifier,
	) -> Result<Commitment, Error> {
		Ok(self
			.keychain(keychain_mask)?
			.commit(amount, &id, SwitchCommitmentType::Regular)?)
	}

	/// Set parent path by account name
	fn set_parent_key_id_by_name(&mut self, label: &str) -> Result<(), Error> {
		let label = label.to_owned();
		let res = self.acct_path_iter()?.find(|l| l.label == label);
		if let Some(a) = res {
			self.set_parent_key_id(a.path);
			Ok(())
		} else {
			Err(Error::UnknownAccountLabel(label))
		}
	}

	/// set parent path
	fn set_parent_key_id(&mut self, id: Identifier) {
		self.parent_key_id = id;
	}

	fn parent_key_id(&self) -> Identifier {
		self.parent_key_id.clone()
	}

	fn get(&self, id: &Identifier, mmr_index: &Option<u64>) -> Result<OutputData, Error> {
		let key = match mmr_index {
			Some(i) => to_key_u64(OUTPUT_PREFIX, &mut id.to_bytes().to_vec(), *i)?,
			None => to_key(OUTPUT_PREFIX, &mut id.to_bytes().to_vec()),
		};
		option_to_not_found(self.db.get_ser(&key, None), || format!("Key Id: {}", id))
			.map_err(|e| e.into())
	}

	fn iter<'a>(&'a self) -> Result<Box<dyn Iterator<Item = OutputData> + 'a>, Error> {
		self.iter_impl(OUTPUT_PREFIX)
	}

	fn archive_iter<'a>(&'a self) -> Result<Box<dyn Iterator<Item = OutputData> + 'a>, Error> {
		self.iter_impl(OUTPUT_ARCHIVE_PREFIX)
	}

	fn tx_log_iter<'a>(&'a self) -> Result<Box<dyn Iterator<Item = TxLogEntry> + 'a>, Error> {
		self.iter_impl(TX_LOG_ENTRY_PREFIX)
	}

	fn tx_log_archive_iter<'a>(
		&'a self,
	) -> Result<Box<dyn Iterator<Item = TxLogEntry> + 'a>, Error> {
		self.iter_impl(TX_ARCHIVE_LOG_ENTRY_PREFIX)
	}

	fn get_private_context(
		&mut self,
		keychain_mask: Option<&SecretKey>,
		slate_id: &[u8],
		participant_id: usize,
	) -> Result<Context, Error> {
		let ctx_key = to_key_u64(
			PRIVATE_TX_CONTEXT_PREFIX,
			&mut slate_id.to_vec(),
			participant_id as u64,
		)?;
		let masks = private_ctx_masks(&self.keychain(keychain_mask)?, slate_id)?;

		let mut ctx: Context = option_to_not_found(self.db.get_ser(&ctx_key, None), || {
			format!("Slate id: {:x?}", slate_id.to_vec())
		})?;

		let stored_version = ctx.storage_version;
		masks.apply(&mut ctx, stored_version);
		ctx.storage_version = CONTEXT_STORAGE_VERSION;

		Ok(ctx)
	}

	fn acct_path_iter<'a>(
		&'a self,
	) -> Result<Box<dyn Iterator<Item = AcctPathMapping> + 'a>, Error> {
		let protocol_version = self.db.protocol_version();
		let prefix_iter = self
			.db
			.iter(&[ACCOUNT_PATH_MAPPING_PREFIX], move |_, mut v| {
				ser::deserialize(
					&mut v,
					protocol_version,
					self.context_id,
					ser::DeserializationMode::default(),
				)
				.map_err(From::from)
			});
		let iter = prefix_iter?.into_iter();
		Ok(Box::new(iter))
	}

	fn get_acct_path(&self, label: String) -> Result<Option<AcctPathMapping>, Error> {
		let acct_key = to_key(ACCOUNT_PATH_MAPPING_PREFIX, &mut label.as_bytes().to_vec());
		self.db.get_ser(&acct_key, None).map_err(|e| e.into())
	}

	fn store_tx(&self, uuid: &str, tx: &Transaction) -> Result<(), Error> {
		let filename = format!("{}.mwctx", uuid);
		let path = path::Path::new(&self.data_file_dir)
			.join(TX_SAVE_DIR)
			.join(filename);
		let path_buf = Path::new(&path).to_path_buf();
		// Private to the owner on Unix: the file holds the wallet's inputs,
		// outputs and kernel for this transaction.
		let mut opts = fs::OpenOptions::new();
		opts.write(true).create(true).truncate(true);
		#[cfg(unix)]
		{
			use std::os::unix::fs::OpenOptionsExt;
			opts.mode(0o600);
		}
		let mut stored_tx = opts.open(path_buf)?;
		let tx_hex = ser::ser_vec(tx, ser::ProtocolVersion(1))?.to_hex();
		stored_tx.write_all(&tx_hex.as_bytes())?;
		stored_tx.sync_all()?;
		Ok(())
	}

	fn get_stored_tx(&self, entry: &TxLogEntry) -> Result<Option<Transaction>, Error> {
		let filename = match entry.stored_tx.clone() {
			Some(f) => f,
			None => match entry.tx_slate_id {
				Some(uuid) => format!("{}.mwctx", uuid),
				None => return Ok(None),
			},
		};

		let path_save = path::Path::new(&self.data_file_dir)
			.join(TX_SAVE_DIR)
			.join(filename.clone());

		let path_archive = path::Path::new(&self.data_file_dir)
			.join(TX_ARCHIVE_DIR)
			.join(filename);

		match path_save.to_str() {
			Some(s) => {
				if let Ok(tx) = self.load_stored_tx(s) {
					return Ok(Some(tx));
				}
			}
			None => {
				return Err(Error::GenericError(
					"Unable to build transaction path".to_string(),
				))?
			}
		}

		match path_archive.to_str() {
			Some(s) => Ok(Some(self.load_stored_tx(s)?)),
			None => Err(Error::GenericError(
				"Unable to build transaction path".to_string(),
			))?,
		}
	}

	// mwc need to suport extentions mwctx and mwctx because 2.4 version has mwctx, 3.0 mwctx
	fn get_stored_tx_by_uuid(&self, uuid: &str, archived: bool) -> Result<Transaction, Error> {
		let get_stored_tx_by_uuid_ext =
			|uuid: &str, extention: &str| -> Result<Transaction, Error> {
				let filename = format!("{}.{}", uuid, extention);

				let dir = if archived {
					TX_ARCHIVE_DIR
				} else {
					TX_SAVE_DIR
				};

				let path = path::Path::new(&self.data_file_dir)
					.join(dir)
					.join(filename);

				let trans = self.load_stored_tx(path.to_str().ok_or(Error::GenericError(
					"Unable to build transaction path".to_string(),
				))?)?;
				Ok(trans)
			};

		get_stored_tx_by_uuid_ext(uuid, "mwctx")
			.or_else(|_| get_stored_tx_by_uuid_ext(uuid, "mwctx"))
	}

	fn load_stored_tx(&self, path: &str) -> Result<Transaction, Error> {
		let tx_file = Path::new(&path).to_path_buf();
		let mut tx_f = File::open(tx_file)?;
		let mut content = String::new();
		tx_f.read_to_string(&mut content)?;
		let tx_bin = util::from_hex(&content).map_err(|e| {
			Error::StoredTransactionError(format!("Unable to decode the data, {}", e))
		})?;
		Ok(ser::deserialize(
			&mut &tx_bin[..],
			ser::ProtocolVersion(1),
			self.context_id,
			ser::DeserializationMode::default(),
		)
		.map_err(|e| {
			Error::StoredTransactionError(format!("Unable to deserialize the data, {}", e))
		})?)
	}

	fn batch<'a>(
		&'a mut self,
		keychain_mask: Option<&SecretKey>,
	) -> Result<Box<dyn WalletOutputBatch<K> + 'a>, Error> {
		Ok(Box::new(Batch {
			store: self,
			db: RefCell::new(Some(self.db.batch_write()?)),
			keychain: Some(self.keychain(keychain_mask)?),
		}))
	}

	fn batch_no_mask<'a>(&'a mut self) -> Result<Box<dyn WalletOutputBatch<K> + 'a>, Error> {
		Ok(Box::new(Batch {
			store: self,
			db: RefCell::new(Some(self.db.batch_write()?)),
			keychain: None,
		}))
	}

	fn current_child_index<'a>(&mut self, parent_key_id: &Identifier) -> Result<u32, Error> {
		let index = {
			let batch = self.db.batch_read()?;
			let deriv_key = to_key(DERIV_PREFIX, &mut parent_key_id.to_bytes().to_vec());
			match batch.get_ser(&deriv_key, None)? {
				Some(idx) => idx,
				None => 0,
			}
		};
		Ok(index)
	}

	fn next_child<'a>(
		&mut self,
		parent_key_id: Option<&Identifier>,
		height: Option<u64>,
	) -> Result<Identifier, Error> {
		let parent_key_id = parent_key_id.unwrap_or(&self.parent_key_id).clone();
		// Locking DB to the read - update - write workflow. Need make it atomic, so no child duplicaiton will be possible
		let batch = self.db.batch_write()?;
		let child_db_key = to_key(DERIV_PREFIX, &mut parent_key_id.to_bytes().to_vec());
		let mut deriv_idx = {
			match batch.get_ser(&child_db_key, None)? {
				Some(idx) => idx,
				None => 0,
			}
		};
		let mut return_path = parent_key_id.to_path()?;
		return_path.depth += 1;
		return_path.path[return_path.depth as usize - 1] = ChildNumber::from(deriv_idx);
		if let Some(hei) = height {
			//u32::max is 4294967295 based on the block generating speed(1 min/block)
			//it will take about 837 years for the height to go over the u32 range.
			return_path.path[3] = ChildNumber::from(hei as u32); //put the height in the last index.
		}
		deriv_idx += 1;
		batch.put_ser(&child_db_key, &deriv_idx)?;
		batch.commit()?;
		Ok(Identifier::from_path(&return_path)?)
	}

	fn last_confirmed_height<'a>(&mut self) -> Result<u64, Error> {
		let batch = self.db.batch_read()?;
		let height_key = to_key(
			CONFIRMED_HEIGHT_PREFIX,
			&mut self.parent_key_id.to_bytes().to_vec(),
		);
		let last_confirmed_height = match batch.get_ser(&height_key, None)? {
			Some(h) => h,
			None => 0,
		};
		Ok(last_confirmed_height)
	}

	fn last_scanned_blocks<'a>(&mut self) -> Result<Vec<ScannedBlockInfo>, Error> {
		let batch = self.db.batch_read()?;
		let protocol_version = self.db.protocol_version();
		let context_id = self.context_id;
		let mut blocks: Vec<ScannedBlockInfo> = batch
			.iter(&[LAST_SCANNED_BLOCK], move |k, mut v| {
				ser::deserialize(
					&mut v,
					protocol_version,
					context_id,
					DeserializationMode::default(),
				)
				.map(|pos| (k.to_vec(), pos))
				.map_err(From::from)
			})?
			.map(|o| o.1)
			.collect();

		blocks.sort_by(|a, b| b.height.cmp(&a.height));

		debug!("last_scanned_blocks: {:?}", blocks);

		Ok(blocks)
	}

	/// set ethereum wallet instance
	#[cfg(feature = "swaps")]
	fn set_ethereum_wallet(
		&mut self,
		ethereum_wallet: Option<EthereumWallet>,
	) -> Result<(), Error> {
		self.ethereum_wallet = ethereum_wallet;
		Ok(())
	}

	/// get ethereum wallet instance
	#[cfg(feature = "swaps")]
	fn get_ethereum_wallet(&self) -> Result<EthereumWallet, Error> {
		Ok(self
			.ethereum_wallet
			.clone()
			.ok_or(Error::SwapError("Ethereum Wallet Not Generated!!!".into()))?)
	}
}

/// An atomic batch in which all changes can be committed all at once or
/// discarded on error.
pub struct Batch<'a, C, K>
where
	C: NodeClient,
	K: Keychain,
{
	store: &'a LMDBBackend<'a, C, K>,
	db: RefCell<Option<store::Batch<'a>>>,
	/// Keychain
	keychain: Option<K>,
}

impl<'a, C, K> Batch<'a, C, K>
where
	C: NodeClient,
	K: Keychain,
{
	fn iter_impl<T: Readable + 'static>(
		&self,
		prefix: u8,
	) -> Result<Box<dyn Iterator<Item = T>>, Error> {
		let db = self.db.borrow();
		let db = db
			.as_ref()
			.ok_or(Error::Backend("db is not initialized".into()))?;
		let protocol_version = db.protocol_version();
		let context_id = self.store.get_context_id();
		let prefix_iter = db.iter(&[prefix], move |_, mut v| {
			ser::deserialize(
				&mut v,
				protocol_version,
				context_id,
				ser::DeserializationMode::default(),
			)
			.map_err(From::from)
		});
		let iter = prefix_iter?.into_iter();
		Ok(Box::new(iter))
	}
}

#[allow(missing_docs)]
impl<'a, C, K> WalletOutputBatch<K> for Batch<'a, C, K>
where
	C: NodeClient,
	K: Keychain,
{
	fn keychain(&mut self) -> Result<&mut K, Error> {
		Ok(self
			.keychain
			.as_mut()
			.ok_or(Error::Backend("keychain is not set".into()))?)
	}

	fn save(&mut self, out: OutputData) -> Result<(), Error> {
		// Save the output data to the db.
		let key = match out.mmr_index {
			Some(i) => to_key_u64(OUTPUT_PREFIX, &mut out.key_id.to_bytes().to_vec(), i)?,
			None => to_key(OUTPUT_PREFIX, &mut out.key_id.to_bytes().to_vec()),
		};
		self.db
			.borrow()
			.as_ref()
			.ok_or(Error::Backend("db is not initialized".into()))?
			.put_ser(&key, &out)?;

		Ok(())
	}

	fn get(&self, id: &Identifier, mmr_index: &Option<u64>) -> Result<OutputData, Error> {
		let key = match mmr_index {
			Some(i) => to_key_u64(OUTPUT_PREFIX, &mut id.to_bytes().to_vec(), *i)?,
			None => to_key(OUTPUT_PREFIX, &mut id.to_bytes().to_vec()),
		};
		option_to_not_found(
			self.db
				.borrow()
				.as_ref()
				.ok_or(Error::Backend("db is not initialized".into()))?
				.get_ser(&key, None),
			|| format!("Key ID: {}", id),
		)
		.map_err(|e| e.into())
	}

	fn iter(&self) -> Result<Box<dyn Iterator<Item = OutputData>>, Error> {
		self.iter_impl(OUTPUT_PREFIX)
	}

	fn archive_output(&mut self, out: &OutputData) -> Result<(), Error> {
		let mut key = match out.mmr_index {
			Some(i) => to_key_u64(OUTPUT_PREFIX, out.key_id.to_bytes().to_vec(), i)?,
			None => to_key(OUTPUT_PREFIX, out.key_id.to_bytes().to_vec()),
		};

		let db = self.db.borrow();
		let db = db
			.as_ref()
			.ok_or(Error::Backend("db is not initialized".into()))?;

		db.delete(&key)?;

		key[0] = OUTPUT_ARCHIVE_PREFIX;
		db.put_ser(&key, &out)?;

		Ok(())
	}

	fn delete(&mut self, id: &Identifier, mmr_index: &Option<u64>) -> Result<(), Error> {
		// Delete the output data.
		let key = match mmr_index {
			Some(i) => to_key_u64(OUTPUT_PREFIX, &mut id.to_bytes().to_vec(), *i)?,
			None => to_key(OUTPUT_PREFIX, &mut id.to_bytes().to_vec()),
		};
		let _ = self
			.db
			.borrow()
			.as_ref()
			.ok_or(Error::Backend("db is not initialized".into()))?
			.delete(&key);

		let key = match mmr_index {
			Some(i) => to_key_u64(OUTPUT_ARCHIVE_PREFIX, &mut id.to_bytes().to_vec(), *i)?,
			None => to_key(OUTPUT_ARCHIVE_PREFIX, &mut id.to_bytes().to_vec()),
		};
		let _ = self
			.db
			.borrow()
			.as_ref()
			.ok_or(Error::Backend("db is not initialized".into()))?
			.delete(&key);

		Ok(())
	}

	fn next_tx_log_id(&mut self, parent_key_id: &Identifier) -> Result<u32, Error> {
		let tx_id_key = to_key(TX_LOG_ID_PREFIX, &mut parent_key_id.to_bytes().to_vec());
		let last_tx_log_id = match self
			.db
			.borrow()
			.as_ref()
			.ok_or(Error::Backend("db is not initialized".into()))?
			.get_ser(&tx_id_key, None)?
		{
			Some(t) => t,
			None => 0,
		};
		self.db
			.borrow()
			.as_ref()
			.ok_or(Error::Backend("db is not initialized".into()))?
			.put_ser(&tx_id_key, &(last_tx_log_id + 1))?;
		Ok(last_tx_log_id)
	}

	fn tx_log_iter(&self) -> Result<Box<dyn Iterator<Item = TxLogEntry>>, Error> {
		self.iter_impl(TX_LOG_ENTRY_PREFIX)
	}

	fn tx_log_archive_iter(&self) -> Result<Box<dyn Iterator<Item = TxLogEntry>>, Error> {
		self.iter_impl(TX_ARCHIVE_LOG_ENTRY_PREFIX)
	}

	/// Move transaction into archive
	fn archive_transaction(&mut self, tx: &TxLogEntry) -> Result<(), Error> {
		let mut tx_log_key = to_key_u64(
			TX_LOG_ENTRY_PREFIX,
			tx.parent_key_id.to_bytes().to_vec(),
			tx.id as u64,
		)?;

		let db = self.db.borrow();
		let db = db
			.as_ref()
			.ok_or(Error::Backend("db is not initialized".into()))?;

		db.delete(&tx_log_key)?;

		tx_log_key[0] = TX_ARCHIVE_LOG_ENTRY_PREFIX;
		db.put_ser(&tx_log_key, &tx)?;

		self.store.archive_mwctx_data(tx)?;

		Ok(())
	}

	fn save_last_confirmed_height(
		&mut self,
		parent_key_id: &Identifier,
		height: u64,
	) -> Result<(), Error> {
		let height_key = to_key(
			CONFIRMED_HEIGHT_PREFIX,
			&mut parent_key_id.to_bytes().to_vec(),
		);
		self.db
			.borrow()
			.as_ref()
			.ok_or(Error::Backend("db is not initialized".into()))?
			.put_ser(&height_key, &height)?;
		Ok(())
	}

	fn save_last_scanned_blocks(
		&mut self,
		first_scanned_block_height: u64,
		block_info: &Vec<ScannedBlockInfo>,
	) -> Result<(), Error> {
		debug_assert!(block_info.first().unwrap().height >= block_info.last().unwrap().height);

		let br = self.db.borrow();
		let db = br
			.as_ref()
			.ok_or(Error::Backend("db is not initialized".into()))?;
		let protocol_version = db.protocol_version();
		let context_id = self.store.get_context_id();

		// Cleaning up the head blocks...
		let mut heights: Vec<u64> = db
			.iter(&[LAST_SCANNED_BLOCK], move |k, mut v| {
				ser::deserialize(
					&mut v,
					protocol_version,
					context_id,
					DeserializationMode::default(),
				)
				.map(|pos| (k.to_vec(), pos))
				.map_err(From::from)
			})?
			.map(|o: (Vec<u8>, ScannedBlockInfo)| o.1.height)
			.collect();

		for h in &heights {
			if *h >= first_scanned_block_height {
				db.delete(&u64_to_key(LAST_SCANNED_BLOCK, *h)?)?;
			}
		}

		heights.retain(|h| *h < first_scanned_block_height);

		// Inserting the new data
		for bl_info in block_info {
			let scan_block_key = u64_to_key(LAST_SCANNED_BLOCK, bl_info.height)?;
			db.put_ser(&scan_block_key, bl_info)?;
		}

		heights.extend(block_info.iter().map(|b| b.height));
		heights.sort();

		let mut step = 4;
		let mut start = heights.pop().unwrap_or(1);

		while let Some(h) = heights.pop() {
			assert!(h < start);
			if start - h < step {
				db.delete(&u64_to_key(LAST_SCANNED_BLOCK, h)?)?;
			} else {
				start = h;
				step *= 2;
			}
		}

		Ok(())
	}

	/// Save safe flag into DB
	fn save_flag(&mut self, flag: u64) -> Result<(), Error> {
		let key = u64_to_key(FLAGS, flag)?;

		self.db
			.borrow()
			.as_ref()
			.ok_or(Error::Backend("db is not initialized".into()))?
			.put_ser(&key, &flag)?;

		Ok(())
	}

	/// Load and optionally delete the flag from DB
	fn load_flag(&mut self, flag: u64, delete: bool) -> Result<bool, Error> {
		let br = self.db.borrow();
		let db = br
			.as_ref()
			.ok_or(Error::Backend("db is not initialized".into()))?;

		let key = u64_to_key(FLAGS, flag)?;
		let index: Option<u64> = db.get_ser(&key, None)?;

		let has_flag = index.is_some();

		if has_flag & delete {
			db.delete(&key)?;
		}
		Ok(has_flag)
	}

	/// Save the last used good node index
	fn save_u64(&mut self, index: u64, value: u64) -> Result<(), Error> {
		let node_index_key = u64_to_key(U64_DATA, index)?;
		self.db
			.borrow()
			.as_ref()
			.ok_or(Error::Backend("db is not initialized".into()))?
			.put_ser(&node_index_key, &value)?;
		Ok(())
	}

	/// Save the last used good node index
	fn load_u64(&mut self, index: u64, default: u64) -> Result<u64, Error> {
		let node_index_key = u64_to_key(U64_DATA, index)?;

		let index: Option<u64> = self
			.db
			.borrow()
			.as_ref()
			.ok_or(Error::Backend("db is not initialized".into()))?
			.get_ser(&node_index_key, None)?;
		let last_working_node_index = match index {
			Some(ind) => ind, //the normal index started from 1. 0 is error
			None => default,
		};
		Ok(last_working_node_index)
	}

	fn save_child_index(&mut self, parent_id: &Identifier, child_n: u32) -> Result<(), Error> {
		let deriv_key = to_key(DERIV_PREFIX, &mut parent_id.to_bytes().to_vec());
		self.db
			.borrow()
			.as_ref()
			.ok_or(Error::Backend("db is not initialized".into()))?
			.put_ser(&deriv_key, &child_n)?;
		Ok(())
	}

	fn save_tx_log_entry(
		&mut self,
		tx_in: TxLogEntry,
		parent_id: &Identifier,
	) -> Result<(), Error> {
		let tx_log_key = to_key_u64(
			TX_LOG_ENTRY_PREFIX,
			&mut parent_id.to_bytes().to_vec(),
			tx_in.id as u64,
		)?;
		self.db
			.borrow()
			.as_ref()
			.ok_or(Error::Backend("db is not initialized".into()))?
			.put_ser(&tx_log_key, &tx_in)?;
		Ok(())
	}

	fn delete_tx_log_entry(&mut self, tx_id: u32, parent_id: &Identifier) -> Result<(), Error> {
		let tx_log_key = to_key_u64(
			TX_LOG_ENTRY_PREFIX,
			&mut parent_id.to_bytes().to_vec(),
			tx_id as u64,
		)?;
		let res1 = self
			.db
			.borrow()
			.as_ref()
			.ok_or(Error::Backend("db is not initialized".into()))?
			.delete(&tx_log_key);

		let tx_log_key = to_key_u64(
			TX_ARCHIVE_LOG_ENTRY_PREFIX,
			&mut parent_id.to_bytes().to_vec(),
			tx_id as u64,
		)?;
		let res2 = self
			.db
			.borrow()
			.as_ref()
			.ok_or(Error::Backend("db is not initialized".into()))?
			.delete(&tx_log_key);

		if res1.is_ok() || res2.is_ok() {
			Ok(())
		} else {
			res1.map_err(|e| e.into())
		}
	}

	fn rename_acct_path(
		&mut self,
		accounts: Vec<AcctPathMapping>,
		old_name: &str,
		new_name: &str,
	) -> Result<(), Error> {
		for acc in accounts {
			if acc.label == old_name {
				let mut nacc = acc.clone();
				let old_key = to_key(
					ACCOUNT_PATH_MAPPING_PREFIX,
					&mut acc.label.as_bytes().to_vec(),
				);
				self.db
					.borrow()
					.as_ref()
					.ok_or(Error::Backend("db is not initialized".into()))?
					.delete(&old_key)?;
				nacc.label = new_name.to_string();
				let acct_key = to_key(
					ACCOUNT_PATH_MAPPING_PREFIX,
					&mut nacc.label.as_bytes().to_vec(),
				);
				self.db
					.borrow()
					.as_ref()
					.ok_or(Error::Backend("db is not initialized".into()))?
					.put_ser(&acct_key, &nacc)?;

				break;
			}
		}
		if mwc_wallet_util::mwc_util::is_console_output_enabled() {
			println!("rename acct from '{}' to '{}'", old_name, new_name);
		}
		Ok(())
	}

	fn save_acct_path(&mut self, mapping: AcctPathMapping) -> Result<(), Error> {
		let acct_key = to_key(
			ACCOUNT_PATH_MAPPING_PREFIX,
			&mut mapping.label.as_bytes().to_vec(),
		);
		self.db
			.borrow()
			.as_ref()
			.ok_or(Error::Backend("db is not initialized".into()))?
			.put_ser(&acct_key, &mapping)?;
		Ok(())
	}

	fn acct_path_iter(&self) -> Result<Box<dyn Iterator<Item = AcctPathMapping>>, Error> {
		let db = self.db.borrow();
		let db = db
			.as_ref()
			.ok_or(Error::Backend("db is not initialized".into()))?;
		let protocol_version = db.protocol_version();
		let context_id = self.store.get_context_id();

		let prefix_iter = db.iter(&[ACCOUNT_PATH_MAPPING_PREFIX], move |_, mut v| {
			ser::deserialize(
				&mut v,
				protocol_version,
				context_id,
				ser::DeserializationMode::default(),
			)
			.map_err(From::from)
		});
		let iter = prefix_iter?.into_iter();
		Ok(Box::new(iter))
	}

	fn lock_output(&mut self, out: &mut OutputData) -> Result<(), Error> {
		out.lock();
		self.save(out.clone())
	}

	fn save_private_context(
		&mut self,
		slate_id: &[u8],
		participant_id: usize,
		ctx: &Context,
	) -> Result<(), Error> {
		let ctx_key = to_key_u64(
			PRIVATE_TX_CONTEXT_PREFIX,
			&mut slate_id.to_vec(),
			participant_id as u64,
		)?;
		let masks = private_ctx_masks(self.keychain()?, slate_id)?;

		let mut s_ctx = ctx.clone();
		s_ctx.storage_version = CONTEXT_STORAGE_VERSION;
		masks.apply(&mut s_ctx, CONTEXT_STORAGE_VERSION);

		self.db
			.borrow()
			.as_ref()
			.ok_or(Error::Backend("db is not initialized".into()))?
			.put_ser(&ctx_key, &s_ctx)?;
		Ok(())
	}

	fn upgrade_private_contexts(&mut self) -> Result<usize, Error> {
		let legacy: Vec<(Vec<u8>, Context)> = self
			.private_context_iter()?
			.filter(|(_, ctx)| ctx.storage_version < CONTEXT_STORAGE_VERSION)
			.collect();
		let mut count = 0;
		for (slate_id, mut ctx) in legacy {
			let masks = private_ctx_masks(self.keychain()?, &slate_id)?;
			let stored_version = ctx.storage_version;
			masks.apply(&mut ctx, stored_version);
			// save_private_context writes the current layout.
			self.save_private_context(&slate_id, ctx.participant_id, &ctx)?;
			count += 1;
		}
		Ok(count)
	}

	fn delete_private_context(
		&mut self,
		slate_id: &[u8],
		participant_id: usize,
	) -> Result<(), Error> {
		let ctx_key = to_key_u64(
			PRIVATE_TX_CONTEXT_PREFIX,
			&mut slate_id.to_vec(),
			participant_id as u64,
		)?;
		self.db
			.borrow()
			.as_ref()
			.ok_or(Error::Backend("db is not initialized".into()))?
			.delete(&ctx_key)
			.map_err(|e| e.into())
	}

	fn private_context_iter(&self) -> Result<Box<dyn Iterator<Item = (Vec<u8>, Context)>>, Error> {
		let db = self.db.borrow();
		let db = db
			.as_ref()
			.ok_or(Error::Backend("db is not initialized".into()))?;
		let protocol_version = db.protocol_version();
		let context_id = self.store.get_context_id();

		let prefix_iter = db.iter(&[PRIVATE_TX_CONTEXT_PREFIX], move |ctx_key, mut v| {
			let prefix_len = 2;
			let slate_id_len = ctx_key.len() - prefix_len - 8;
			let slate_id = ctx_key[prefix_len..prefix_len + slate_id_len].to_vec();

			let context = ser::deserialize(
				&mut v,
				protocol_version,
				context_id,
				ser::DeserializationMode::default(),
			)?;
			Ok((slate_id, context))
		});
		let iter = prefix_iter?.into_iter();
		Ok(Box::new(iter))
	}

	fn commit(&self) -> Result<(), Error> {
		let db = self.db.replace(None);
		db.ok_or(Error::Backend("db is not initialized".into()))?
			.commit()?;
		Ok(())
	}

	#[cfg(feature = "libp2p")]
	fn save_integrity_context(
		&mut self,
		slate_id: &[u8],
		ctx: &IntegrityContext,
	) -> Result<(), Error> {
		let ctx_key = to_key(INTEGRITY_CONTEXT_PREFIX, &mut slate_id.to_vec());
		let (blind_xor_key, _nonce_xor_key) = private_ctx_xor_keys(self.keychain()?, slate_id)?;

		let mut s_ctx = ctx.clone();
		for i in 0..SECRET_KEY_SIZE {
			s_ctx.sec_key.0[i] ^= blind_xor_key[i];
		}

		self.db
			.borrow()
			.as_ref()
			.ok_or(Error::Backend("db is not initialized".into()))?
			.put_ser(&ctx_key, &s_ctx)?;
		Ok(())
	}

	#[cfg(feature = "libp2p")]
	fn load_integrity_context(&mut self, slate_id: &[u8]) -> Result<IntegrityContext, Error> {
		let ctx_key = to_key(INTEGRITY_CONTEXT_PREFIX, &mut slate_id.to_vec());
		let (blind_xor_key, _nonce_xor_key) = private_ctx_xor_keys(self.keychain()?, slate_id)?;

		let mut ctx: IntegrityContext = option_to_not_found(
			self.db
				.borrow()
				.as_ref()
				.ok_or(Error::Backend("db is not initialized".into()))?
				.get_ser(&ctx_key, None),
			|| format!("Slate id: {:x?}", slate_id.to_vec()),
		)?;

		for i in 0..SECRET_KEY_SIZE {
			ctx.sec_key.0[i] ^= blind_xor_key[i];
		}

		Ok(ctx)
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::core::global;
	use crate::node_clients::HTTPNodeClient;
	use uuid::Uuid;

	struct TempDir(std::path::PathBuf);

	impl TempDir {
		fn new(name: &str) -> TempDir {
			let mut p = std::env::temp_dir();
			p.push(format!(
				"{}-{}-{}",
				name,
				std::process::id(),
				Uuid::new_v4()
			));
			fs::create_dir_all(&p).unwrap();
			TempDir(p)
		}
	}

	impl Drop for TempDir {
		fn drop(&mut self) {
			let _ = fs::remove_dir_all(&self.0);
		}
	}

	type Backend = LMDBBackend<'static, HTTPNodeClient, ExtKeychain>;

	fn open_wallet(dir: &TempDir) -> Backend {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		// Nothing in these tests contacts the node.
		let client = HTTPNodeClient::new(0, vec!["http://127.0.0.1:1".to_owned()], None).unwrap();
		let mut w = LMDBBackend::new(0, dir.0.to_str().unwrap(), client).unwrap();
		let k = ExtKeychain::from_random_seed(true).unwrap();
		w.set_keychain(Box::new(k), false, false).unwrap();
		w
	}

	/// A context whose four secret fields all differ.
	fn test_context(w: &Backend) -> Context {
		let k = w.keychain(None).unwrap();
		let secp = k.secp();
		let mut ctx = Context::new(
			secp,
			&ExtKeychain::root_key_id().unwrap(),
			false,
			true,
			0,
			0,
			0,
			None,
			0,
			0,
			None,
			true,
		)
		.unwrap();
		ctx.initial_sec_key = SecretKey::new(secp, &mut thread_rng());
		ctx.initial_sec_nonce = SecretKey::new(secp, &mut thread_rng());
		ctx
	}

	fn ctx_key(slate_id: &Uuid) -> Vec<u8> {
		to_key_u64(
			PRIVATE_TX_CONTEXT_PREFIX,
			&mut slate_id.as_bytes().to_vec(),
			0,
		)
		.unwrap()
	}

	fn stored(w: &Backend, slate_id: &Uuid) -> Context {
		w.db.get_ser(&ctx_key(slate_id), None).unwrap().unwrap()
	}

	fn assert_secrets_eq(a: &Context, b: &Context) {
		assert_eq!(a.sec_key, b.sec_key);
		assert_eq!(a.sec_nonce, b.sec_nonce);
		assert_eq!(a.initial_sec_key, b.initial_sec_key);
		assert_eq!(a.initial_sec_nonce, b.initial_sec_nonce);
	}

	fn assert_no_secret_stored_in_clear(stored: &Context, ctx: &Context) {
		for secret in &[
			&ctx.sec_key,
			&ctx.sec_nonce,
			&ctx.initial_sec_key,
			&ctx.initial_sec_nonce,
		] {
			for field in &[
				&stored.sec_key,
				&stored.sec_nonce,
				&stored.initial_sec_key,
				&stored.initial_sec_nonce,
			] {
				assert_ne!(*secret, *field);
			}
		}
	}

	#[test]
	fn stored_context_has_no_secret_in_clear() {
		let dir = TempDir::new("mwc-ctx-storage");
		let mut w = open_wallet(&dir);
		let ctx = test_context(&w);
		let slate_id = Uuid::new_v4();
		{
			let mut batch = w.batch(None).unwrap();
			batch
				.save_private_context(slate_id.as_bytes(), 0, &ctx)
				.unwrap();
			batch.commit().unwrap();
		}

		let raw = stored(&w, &slate_id);
		assert_eq!(raw.storage_version, CONTEXT_STORAGE_VERSION);
		assert_no_secret_stored_in_clear(&raw, &ctx);

		let loaded = w.get_private_context(None, slate_id.as_bytes(), 0).unwrap();
		assert_secrets_eq(&loaded, &ctx);
	}

	#[test]
	fn version_0_context_loads_and_upgrades() {
		let dir = TempDir::new("mwc-ctx-upgrade");
		let mut w = open_wallet(&dir);
		let ctx = test_context(&w);
		let slate_id = Uuid::new_v4();

		// Write the record the way versions before the storage_version field
		// did: only sec_key and sec_nonce masked, and no version field.
		let masks = private_ctx_masks(&w.keychain(None).unwrap(), slate_id.as_bytes()).unwrap();
		let mut legacy = ctx.clone();
		masks.apply(&mut legacy, 0);
		let mut json = serde_json::to_value(&legacy).unwrap();
		json.as_object_mut().unwrap().remove("storage_version");
		let legacy: Context = serde_json::from_value(json).unwrap();
		assert_eq!(legacy.storage_version, 0);
		{
			let b = w.db.batch_write().unwrap();
			b.put_ser(&ctx_key(&slate_id), &legacy).unwrap();
			b.commit().unwrap();
		}

		let loaded = w.get_private_context(None, slate_id.as_bytes(), 0).unwrap();
		assert_secrets_eq(&loaded, &ctx);

		let upgraded = {
			let mut batch = w.batch(None).unwrap();
			let n = batch.upgrade_private_contexts().unwrap();
			batch.commit().unwrap();
			n
		};
		assert_eq!(upgraded, 1);

		let raw = stored(&w, &slate_id);
		assert_eq!(raw.storage_version, CONTEXT_STORAGE_VERSION);
		assert_no_secret_stored_in_clear(&raw, &ctx);
		let loaded = w.get_private_context(None, slate_id.as_bytes(), 0).unwrap();
		assert_secrets_eq(&loaded, &ctx);

		let again = {
			let mut batch = w.batch(None).unwrap();
			batch.upgrade_private_contexts().unwrap()
		};
		assert_eq!(again, 0);
	}

	#[cfg(unix)]
	#[test]
	fn stored_tx_file_is_private() {
		use std::os::unix::fs::PermissionsExt;
		let dir = TempDir::new("mwc-stored-tx");
		let w = open_wallet(&dir);
		let uuid = Uuid::new_v4().to_string();
		w.store_tx(&uuid, &Transaction::empty()).unwrap();
		let file = dir.0.join(TX_SAVE_DIR).join(format!("{}.mwctx", uuid));
		let mode = fs::metadata(file).unwrap().permissions().mode();
		assert_eq!(mode & 0o777, 0o600);
	}
}
