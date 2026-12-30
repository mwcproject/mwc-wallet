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
//! Functions to restore a wallet's outputs from just the master seed

use crate::api_impl::foreign;
use crate::api_impl::owner;
use crate::api_impl::types::InitTxArgs;
use crate::internal::chain_session::NodeReadSession;
use crate::internal::tx;
use crate::internal::{keys, output_proof};
use crate::status::{send_status, StatusCallback, StatusMessage};
use crate::types::*;
use crate::wallet_lock;
use crate::Error;
use crate::ReplayMitigationConfig;
use mwc_wallet_util::mwc_api;
use mwc_wallet_util::mwc_core::consensus::{
	BLOCK_TIME_SEC, CUT_THROUGH_HORIZON, DAY_HEIGHT, WEEK_HEIGHT,
};
use mwc_wallet_util::mwc_core::core::Committed;
use mwc_wallet_util::mwc_core::core::{Transaction, ValidatedCommitment};
use mwc_wallet_util::mwc_core::global;
use mwc_wallet_util::mwc_core::libtx::proof;
use mwc_wallet_util::mwc_crates::chrono;
use mwc_wallet_util::mwc_crates::chrono::{Duration, Utc};
use mwc_wallet_util::mwc_crates::lazy_static::lazy_static;
use mwc_wallet_util::mwc_crates::log::{debug, info, warn};
use mwc_wallet_util::mwc_crates::secp::key::SecretKey;
use mwc_wallet_util::mwc_crates::secp::pedersen::{self, Commitment};
use mwc_wallet_util::mwc_crates::secp::{self, Secp256k1};
use mwc_wallet_util::mwc_crates::uuid::Uuid;
use mwc_wallet_util::mwc_crates::zeroize::Zeroizing;
use mwc_wallet_util::mwc_keychain::{Identifier, Keychain, SwitchCommitmentType};
use mwc_wallet_util::mwc_util;
use mwc_wallet_util::mwc_util::ToHex;
use mwc_wallet_util::{Mutex, RecursiveRwLock};
use std::cmp;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
// Wallet - node sync up strategy. We can request blocks from the node and analyze them. 1 week of blocks can be requested in theory.
// Or we can validate tx kernels, outputs e.t.c

// for 10, using blocks strategy
const SYNC_BLOCKS_DEEPNESS: usize = 8;

// For every 100 outputs trade one additional block. It is make sense for the mining wallets with thousands of blocks.
const OUTPUT_TO_BLOCK: usize = 100;

// How many parallel requests to use for the blocks. We don't want to be very aggressive because
// of the node load. 4 is a reasonable number
const SYNC_BLOCKS_THREADS: usize = 4;

// Keep defensive replay self-spends small enough that one account with many
// replay candidates can always be processed through several valid transactions.
// Each transaction also contains one receiver output.
const REPLAY_SELF_SPEND_BATCH_SIZE: usize = 50;

// Maximum tolerated output build-to-inclusion gap before replay detection:
// two nominal days (2,880 blocks).
const REPLAY_HEIGHT_GAP: u64 = 2 * DAY_HEIGHT;

// For records without a block height, use the nominal duration of the
// consensus horizon. The shorter test-chain horizon applies only to heights.
const TX_ARCHIVE_AGE: Duration =
	Duration::seconds(CUT_THROUGH_HORIZON as i64 * BLOCK_TIME_SEC as i64);

lazy_static! {
	static ref SCAN_INTERRUPT: RecursiveRwLock<HashMap<u32, bool>> = RecursiveRwLock::new(HashMap::new());
}

/// Clean up the scan interruption flag
pub fn release_interrupt_scan(context_id: u32) {
	SCAN_INTERRUPT.write().remove(&context_id);
}

/// Set interruption flag, so all scans will be interrupted, so no waiting will be introduced
pub fn interrupt_scan(context_id: u32) -> Result<(), Error> {
	// Keep the process-global interruption registry bounded to allocated wallet
	// contexts. In particular, do not retain arbitrary ids supplied through the
	// JSON/FFI stop-running-scan request.
	mwc_wallet_util::mwc_node_workflow::context::get_chain_type(context_id).map_err(|e| {
		Error::Lifecycle(format!(
			"Unable to interrupt scan for context {}: {}",
			context_id, e
		))
	})?;
	SCAN_INTERRUPT.write().insert(context_id, true);
	Ok(())
}

pub(super) fn is_scan_interrupted(context_id: u32) -> bool {
	SCAN_INTERRUPT
		.read()
		.get(&context_id)
		.cloned()
		.unwrap_or(false)
}

/// Utility struct for return values from below
#[derive(Debug, Clone)]
pub struct OutputResult {
	///
	pub commit: ValidatedCommitment,
	///
	pub key_id: Identifier,
	///
	pub n_child: u32,
	///
	pub mmr_index: u64,
	///
	pub value: u64,
	///
	pub height: u64,
	///
	pub lock_height: u64,
	///
	pub is_coinbase: bool,
}

pub(super) type NodeOutput = (ValidatedCommitment, pedersen::RangeProof, bool, u64, u64);

#[derive(Clone, Copy, Debug)]
enum PmmrEndExpectation {
	Unbounded,
	AtMost(u64),
	Exact(u64),
}

impl PmmrEndExpectation {
	fn requested_end(self) -> Option<u64> {
		match self {
			Self::Unbounded => None,
			Self::AtMost(end) | Self::Exact(end) => Some(end),
		}
	}
}

/// Validates the structural claims in paginated PMMR responses before any
/// output is rewound or persisted. The node supplies these fields, so page
/// progress alone is not sufficient to trust them.
#[derive(Default)]
struct PmmrPageValidator {
	highest_index: Option<u64>,
	seen_commitments: HashSet<ValidatedCommitment>,
	seen_mmr_indices: HashSet<u64>,
}

impl PmmrPageValidator {
	fn validate(
		&mut self,
		operation: &str,
		page_start: u64,
		end_expectation: PmmrEndExpectation,
		max_outputs: u64,
		highest_index: u64,
		last_retrieved_index: u64,
		outputs: &[NodeOutput],
	) -> Result<(), Error> {
		match end_expectation {
			PmmrEndExpectation::Unbounded => {}
			PmmrEndExpectation::AtMost(end) if highest_index > end => {
				return Err(Error::Node(format!(
					"{}, node returned highest PMMR index {} above requested end {}",
					operation, highest_index, end
				)));
			}
			PmmrEndExpectation::Exact(end) if highest_index != end => {
				return Err(Error::Node(format!(
					"{}, node returned highest PMMR index {}, expected exact anchored end {}",
					operation, highest_index, end
				)));
			}
			_ => {}
		}

		match self.highest_index {
			Some(expected) if highest_index != expected => {
				return Err(Error::Node(format!(
					"{}, node changed highest PMMR index between pages, expected {} got {}",
					operation, expected, highest_index
				)));
			}
			None => self.highest_index = Some(highest_index),
			_ => {}
		}

		if last_retrieved_index > highest_index {
			return Err(Error::Node(format!(
				"{}, node returned last PMMR index {} above highest index {}",
				operation, last_retrieved_index, highest_index
			)));
		}
		if last_retrieved_index < page_start {
			return Err(Error::Node(format!(
				"{}, node returned a non-advancing output page, last_retrieved_index={} start_index={}",
				operation, last_retrieved_index, page_start
			)));
		}

		let output_count = u64::try_from(outputs.len()).map_err(|e| {
			Error::DataOverflow(format!(
				"{}, output page length does not fit u64, output_count={} error={}",
				operation,
				outputs.len(),
				e
			))
		})?;
		if output_count > max_outputs {
			return Err(Error::Node(format!(
				"{}, node returned {} outputs, exceeding requested maximum {}",
				operation, output_count, max_outputs
			)));
		}

		let mut previous_index = None;
		for (commit, _, _, _, mmr_index) in outputs {
			if *mmr_index == 0 || *mmr_index < page_start || *mmr_index > last_retrieved_index {
				return Err(Error::Node(format!(
					"{}, node returned output {} at PMMR index {} outside current page {}-{}",
					operation,
					mwc_util::ToHex::to_hex(commit),
					mmr_index,
					page_start,
					last_retrieved_index
				)));
			}
			if !self.seen_mmr_indices.insert(*mmr_index) {
				return Err(Error::Node(format!(
					"{}, node returned PMMR index {} more than once",
					operation, mmr_index
				)));
			}
			if previous_index.is_some_and(|previous| previous >= *mmr_index) {
				return Err(Error::Node(format!(
					"{}, node returned outputs out of PMMR order at index {}",
					operation, mmr_index
				)));
			}
			previous_index = Some(*mmr_index);

			if !self.seen_commitments.insert(*commit) {
				return Err(Error::Node(format!(
					"{}, node returned output {} more than once",
					operation,
					mwc_util::ToHex::to_hex(commit)
				)));
			}
		}

		Ok(())
	}
}

impl OutputResult {
	/// Compare parameters.
	pub fn params_equal_to(&self, output: &OutputData) -> bool {
		// Skipping commit because caller does selection by that
		self.key_id == output.key_id
			&& self.mmr_index == output.mmr_index.unwrap_or(0)
			&& self.n_child == output.n_child
			&& self.value == output.value
			&& self.height == output.height
			&& self.lock_height == output.lock_height
			&& self.is_coinbase == output.is_coinbase
	}

	/// Copy self params into output
	pub fn params_push_to(&self, output: &mut OutputData) {
		output.mmr_index = Some(self.mmr_index);
		output.key_id = self.key_id.clone();
		output.n_child = self.n_child;
		output.value = self.value;
		output.height = self.height;
		output.lock_height = self.lock_height;
		output.is_coinbase = self.is_coinbase;
	}
}

#[derive(Debug, Clone)]
/// Collect stats in case we want to just output a single tx log entry
/// for restored non-coinbase outputs
pub struct RestoredTxStats {
	///
	pub log_id: u32,
	///
	pub amount_credited: u64,
	///
	pub num_outputs: usize,
	/// Height of the output. Just want to know for transaction
	pub output_height: u64,
}

lazy_static! {
	/// Global config in memory storage.
	pub static ref REPLAY_MITIGATION_CONFIG: Mutex<HashMap<u32,ReplayMitigationConfig>> = Mutex::new(HashMap::new());
}

#[cfg(feature = "test-support")]
lazy_static! {
	/// Test-only build-to-inclusion threshold overrides, keyed by chain context.
	static ref REPLAY_HEIGHT_GAP_FOR_TESTS: Mutex<Option<u64>> = Mutex::new(None);
}

/// Clean up context
pub fn scan_clean_context(context_id: u32) {
	let _ = REPLAY_MITIGATION_CONFIG.lock().remove(&context_id);
}

/// Set address derivative index
pub fn set_replay_config(context_id: u32, config: ReplayMitigationConfig) {
	let mut lock = REPLAY_MITIGATION_CONFIG.lock();
	lock.insert(context_id, config);
}
/// Get address derivative index
pub fn get_replay_config(context_id: u32) -> ReplayMitigationConfig {
	REPLAY_MITIGATION_CONFIG
		.lock()
		.get(&context_id)
		.cloned()
		.unwrap_or(ReplayMitigationConfig::default())
}

/// Override the two-day replay detection gap for integration tests.
///
/// Production builds cannot change this threshold. The hook lets an
/// end-to-end test exercise a delayed replay without mining 2,880 blocks.
#[cfg(feature = "test-support")]
pub fn set_replay_height_gap_for_tests(height_gap: u64) {
	*REPLAY_HEIGHT_GAP_FOR_TESTS.lock() = Some(height_gap);
}

fn replay_height_gap() -> u64 {
	#[cfg(feature = "test-support")]
	if let Some(height_gap) = *REPLAY_HEIGHT_GAP_FOR_TESTS.lock() {
		return height_gap;
	}

	REPLAY_HEIGHT_GAP
}

// Each worker owns its mutable secp context. Use the available CPU parallelism;
// small pages reduce this count further to keep enough work in each batch.
fn scan_worker_count() -> usize {
	std::thread::available_parallelism()
		.map(|n| n.get())
		.unwrap_or(1)
}

// A job borrows a range of one immutable page through Arc. Range proofs are
// large, so splitting a page must not copy them into per-worker vectors.
type OutputChunk = (Arc<Vec<NodeOutput>>, std::ops::Range<usize>);
type ProcessPage<'a, T> = dyn FnMut(Vec<NodeOutput>) -> Result<Vec<T>, Error> + 'a;

struct OutputWorker<'scope, T> {
	jobs: std::sync::mpsc::SyncSender<OutputChunk>,
	results: std::sync::mpsc::Receiver<T>,
	handle: std::thread::ScopedJoinHandle<'scope, Result<(), Error>>,
}

fn with_output_workers<T, R>(
	secp: &mut Secp256k1,
	context_id: u32,
	max_workers: usize,
	process_chunk: impl Fn(&mut Secp256k1, &[NodeOutput]) -> Result<T, Error> + Sync,
	run: impl FnOnce(&mut ProcessPage<'_, T>) -> Result<R, Error>,
) -> Result<R, Error>
where
	T: Send,
{
	let process_chunk = &process_chunk;
	std::thread::scope(|scope| {
		let mut workers: Vec<OutputWorker<T>> = Vec::new();
		let result = run(&mut |outputs| {
			let count = max_workers.min(outputs.len() / 64);
			if count <= 1 {
				return Ok(vec![process_chunk(secp, &outputs)?]);
			}

			// Start workers lazily. A small first or last page needs no extra
			// threads. Each context and its proof generators stay on one thread.
			while workers.len() < count {
				let chain_type = global::get_chain_type(context_id);
				let (jobs, inbox) = std::sync::mpsc::sync_channel::<OutputChunk>(1);
				let (reply, results) = std::sync::mpsc::sync_channel(1);
				let handle = std::thread::Builder::new()
					.name(format!("wallet-scan-{}", workers.len()))
					.spawn_scoped(scope, move || -> Result<(), Error> {
						global::set_local_chain_type(chain_type);
						let mut secp = Secp256k1::with_caps(secp::ContextFlag::Commit)?;
						for (page, range) in inbox {
							let chunk = process_chunk(&mut secp, &page[range])?;
							if reply.send(chunk).is_err() {
								break;
							}
						}
						Ok(())
					})?;
				workers.push(OutputWorker {
					jobs,
					results,
					handle,
				});
			}

			// Dispatch the whole page before receiving results in PMMR order.
			// At most one job and one reply per worker can be outstanding.
			let page = Arc::new(outputs);
			let chunk_size = page.len().div_ceil(count);
			let starts = (0..page.len()).step_by(chunk_size);
			let active = &workers[..starts.len()];
			let disconnected = || Error::GenericError("Output scan worker stopped".to_owned());
			for (worker, start) in active.iter().zip(starts) {
				let end = start.saturating_add(chunk_size).min(page.len());
				worker
					.jobs
					.send((Arc::clone(&page), start..end))
					.map_err(|_| disconnected())?;
			}
			active
				.iter()
				.map(|worker| worker.results.recv().map_err(|_| disconnected()))
				.collect()
		});

		// Close all work queues and join even on scan failure. A disconnected
		// channel above is reported as the original worker error or panic here.
		let mut status = Ok(());
		for worker in workers {
			drop(worker.jobs);
			drop(worker.results);
			let joined = worker.handle.join().unwrap_or_else(|_| {
				Err(Error::GenericError(
					"Output scan worker panicked".to_owned(),
				))
			});
			status = status.and(joined);
		}
		status?;
		result
	})
}

// Block-based scans already have all their outputs in a single page.
fn process_output_chunks<T: Send>(
	secp: &mut Secp256k1,
	context_id: u32,
	outputs: Vec<NodeOutput>,
	process_chunk: impl Fn(&mut Secp256k1, &[NodeOutput]) -> Result<T, Error> + Sync,
) -> Result<Vec<T>, Error> {
	with_output_workers(
		secp,
		context_id,
		scan_worker_count(),
		process_chunk,
		|process| process(outputs),
	)
}

fn identify_utxo_outputs<'a, K: Keychain + 'a>(
	secp: &mut Secp256k1,
	context_id: u32,
	keychain: &K,
	outputs: Vec<NodeOutput>,
	end_height: Option<u64>,
	should_self_spend: bool,
	self_spend_amount: u64,
) -> Result<(Vec<OutputResult>, Vec<OutputResult>), Error> {
	let results = process_output_chunks(secp, context_id, outputs, |secp, chunk| {
		identify_utxo_outputs_serial(
			secp,
			context_id,
			keychain,
			chunk,
			end_height,
			should_self_spend,
			self_spend_amount,
		)
	})?;
	let mut owned = Vec::new();
	let mut replay = Vec::new();
	for (mut found, mut candidates) in results {
		owned.append(&mut found);
		replay.append(&mut candidates);
	}
	Ok((owned, replay))
}

fn identify_utxo_outputs_serial<'a, K>(
	secp: &mut Secp256k1,
	context_id: u32,
	keychain: &K,
	outputs: &[NodeOutput],
	end_height: Option<u64>,
	should_self_spend: bool,
	self_spend_amount: u64,
) -> Result<(Vec<OutputResult>, Vec<OutputResult>), Error>
where
	K: Keychain + 'a,
{
	let mut wallet_outputs: Vec<OutputResult> = Vec::new();
	let mut self_spend_outputs: Vec<OutputResult> = Vec::new();

	let builder = proof::ProofBuilder::new(secp, keychain)?;

	for chunk in outputs.chunks(64) {
		let matches = output_proof::rewind_wallet_batch(secp, context_id, chunk, &builder)?;
		for candidate in matches {
			if is_scan_interrupted(context_id) {
				return Err(Error::Interrupted);
			}

			let (commit, _, is_coinbase, height, mmr_index) = candidate.output;
			let Some((amount, key_id, switch, built_height)) =
				candidate.owned_output(secp, keychain)?
			else {
				continue;
			};

			// OutputResult and the persisted wallet output format do not retain the
			// switch commitment type, while restoration and spending deliberately
			// reconstruct every wallet UTXO as Regular. Letting an owned None output
			// proceed would therefore discard cryptographic metadata and later derive a
			// different commitment. Scanning is best-effort, so skip only this unsupported
			// output instead of aborting recovery of the remaining regular outputs.
			if switch != SwitchCommitmentType::Regular {
				warn!(
					"Skipping owned output {:?} with unsupported switch commitment type {:?}",
					commit, switch
				);
				continue;
			}

			let lock_height = if *is_coinbase {
				height
				.checked_add(global::coinbase_maturity(context_id))
				.ok_or_else(|| {
					Error::DataOverflow(format!(
						"scan::identify_utxo_outputs, coinbase output lock height overflow, height={} coinbase_maturity={}",
						height,
						global::coinbase_maturity(context_id)
					))
				})?
			} else {
				*height
			};

			// Privacy tradeoff: the output and replay diagnostics below can reveal
			// wallet ownership, amounts, derivation identifiers, and timing metadata to
			// anyone with access to the logs. These details are intentionally retained
			// because they are needed to diagnose restore and replay-mitigation failures;
			// retaining or sharing wallet logs accepts this privacy exposure.
			debug!(
				"Output found: {:?}, amount: {:?}, key_id: {:?}, mmr_index: {},",
				commit, amount, key_id, mmr_index
			);

			// Replay-mitigation trust model: the build height is authenticated by the
			// wallet-owned rangeproof, while the inclusion height comes from the
			// configured node. The wallet deliberately treats that node as its chain
			// source of truth; users are expected to connect to their own trusted
			// private node. Under that model a large height gap is sufficient to
			// authorize the automatic defensive self-spend. Using an untrusted node
			// can therefore cause unnecessary self-spends and fee expenditure.
			let on_the_chain_height = *height;
			let mut spent_candidate = false;
			if built_height != 0 {
				let built_height_64 = u64::from(built_height);
				let inclusion_gap = built_height_64.abs_diff(on_the_chain_height);
				let suspicious_replay = inclusion_gap > replay_height_gap();
				let stale_at_tip = end_height
					.map(|tip_height| tip_height.saturating_sub(built_height_64) > WEEK_HEIGHT)
					.unwrap_or(false);
				debug!(
					"Output build height {}, inclusion height {}, difference {}",
					built_height_64, on_the_chain_height, inclusion_gap
				);
				if suspicious_replay {
					warn!(
					"Possible replayed output detected: commitment {:?}, build height {}, inclusion height {}, difference {}",
					commit, built_height_64, on_the_chain_height, inclusion_gap
				);
				}
				if (suspicious_replay || stale_at_tip)
					&& should_self_spend
					&& amount > self_spend_amount
				{
					self_spend_outputs.push(OutputResult {
						commit: *commit,
						key_id: key_id.clone(),
						n_child: keys::output_child_index(&key_id)?,
						value: amount,
						height: *height,
						lock_height: lock_height,
						is_coinbase: *is_coinbase,
						mmr_index: *mmr_index,
					});
					spent_candidate = true;
				}
			}

			if !spent_candidate {
				wallet_outputs.push(OutputResult {
					commit: *commit,
					key_id: key_id.clone(),
					n_child: keys::output_child_index(&key_id)?,
					value: amount,
					height: *height,
					lock_height: lock_height,
					is_coinbase: *is_coinbase,
					mmr_index: *mmr_index,
				});
			}
		}
	}
	Ok((wallet_outputs, self_spend_outputs))
}

fn identify_rewind_hash_outputs_serial(
	secp: &mut Secp256k1,
	context_id: u32,
	rewind_hash: &[u8; 32],
	outputs: &[NodeOutput],
) -> Result<Vec<ViewWalletOutputResult>, Error> {
	let mut found = Vec::new();
	for chunk in outputs.chunks(64) {
		let matches = output_proof::rewind_view_batch(secp, context_id, chunk, rewind_hash)?;
		for candidate in matches {
			if is_scan_interrupted(context_id) {
				return Err(Error::Interrupted);
			}
			let value = candidate.value;
			let (commit, _, is_coinbase, height, mmr_index) = candidate.output;
			let lock_height = if *is_coinbase {
				height
					.checked_add(global::coinbase_maturity(context_id))
					.ok_or_else(|| {
						Error::DataOverflow(format!(
							"scan::identify_rewind_hash_outputs, coinbase output lock height overflow, height={} coinbase_maturity={}",
							height,
							global::coinbase_maturity(context_id)
						))
					})?
			} else {
				*height
			};
			found.push(ViewWalletOutputResult {
				commit: mwc_util::ToHex::to_hex(commit),
				value,
				height: *height,
				mmr_index: *mmr_index,
				is_coinbase: *is_coinbase,
				lock_height,
			});
		}
	}
	Ok(found)
}

fn collect_chain_outputs_rewind_hash<'a, C>(
	secp: &mut Secp256k1,
	context_id: u32,
	client: &C,
	session: &NodeReadSession,
	rewind_hash: Zeroizing<String>,
	start_index: u64,
	end_index: Option<u64>,
	status_callback: Option<&StatusCallback<'_>>,
) -> Result<ViewWallet, Error>
where
	C: NodeClient + 'a,
{
	// This collector is only used after resolving a height range against a
	// fixed scan anchor. A supplied end is therefore an exact terminal bound,
	// not merely a caller-provided cap.
	let end_expectation = match end_index {
		Some(end) => PmmrEndExpectation::Exact(end),
		None => PmmrEndExpectation::Unbounded,
	};
	// Decode the viewing credential once and borrow its zeroizing buffer in
	// the scoped workers rather than copying it into each worker.
	let rewind_hash_bytes = mwc_util::decode_secret_key_hex::<32>(rewind_hash.as_str())
		.map_err(|e| Error::RewindHash(format!("Unable to decode rewind hash: {}", e)))?;
	let mut vw = ViewWallet {
		rewind_hash,
		output_result: vec![],
		total_balance: 0,
		last_pmmr_index: 0,
	};
	vw.last_pmmr_index = process_output_pages(
		secp,
		context_id,
		client,
		session.connection,
		start_index,
		end_expectation,
		true,
		status_callback,
		|secp, chunk| {
			identify_rewind_hash_outputs_serial(secp, context_id, &rewind_hash_bytes, chunk)
		},
		|found| {
			for output in found {
				vw.total_balance = vw.total_balance.checked_add(output.value).ok_or_else(|| {
					Error::DataOverflow(format!(
						"scan::collect_chain_outputs_rewind_hash, view-wallet balance overflow, total_balance={} output_value={}",
						vw.total_balance, output.value
					))
				})?;
				vw.output_result.push(output);
			}
			Ok(())
		},
	)?;
	Ok(vw)
}

/// Scanning chain for the outputs. Shared with mwc713
pub fn collect_chain_outputs<'a, C, K>(
	secp: &mut Secp256k1,
	context_id: u32,
	keychain: &K,
	client: C,
	start_index: u64,
	end_index: Option<u64>,
	show_progress: bool,
	replay_config: Option<ReplayMitigationConfig>,
) -> Result<(Vec<OutputResult>, Vec<OutputResult>), Error>
where
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	let expected_connection = client.get_node_connection_id()?;
	collect_chain_outputs_bound(
		secp,
		context_id,
		keychain,
		client,
		expected_connection,
		start_index,
		match end_index {
			Some(end) => PmmrEndExpectation::AtMost(end),
			None => PmmrEndExpectation::Unbounded,
		},
		show_progress,
		replay_config,
		None,
	)
}

fn collect_chain_outputs_bound<'a, C, K>(
	secp: &mut Secp256k1,
	context_id: u32,
	keychain: &K,
	client: C,
	expected_connection: NodeConnectionId,
	start_index: u64,
	end_expectation: PmmrEndExpectation,
	show_progress: bool,
	replay_config: Option<ReplayMitigationConfig>,
	status_callback: Option<&StatusCallback<'_>>,
) -> Result<(Vec<OutputResult>, Vec<OutputResult>), Error>
where
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	let (should_self_spend, self_spend_amount) = replay_config
		.map(|config| {
			(
				config.replay_mitigation_flag,
				config.replay_mitigation_min_amount,
			)
		})
		.unwrap_or((false, 0));
	let mut owned = Vec::new();
	let mut replay = Vec::new();
	process_output_pages(
		secp,
		context_id,
		&client,
		expected_connection,
		start_index,
		end_expectation,
		show_progress,
		status_callback,
		|secp, chunk| {
			identify_utxo_outputs_serial(
				secp,
				context_id,
				keychain,
				chunk,
				None,
				should_self_spend,
				self_spend_amount,
			)
		},
		|(mut found, mut candidates)| {
			owned.append(&mut found);
			replay.append(&mut candidates);
			Ok(())
		},
	)?;
	Ok((owned, replay))
}

// Fetch and validate one page ahead while the caller processes the previous
// page. The caller collects chunks in order and discards all results on error.
fn process_output_pages<C, T>(
	secp: &mut Secp256k1,
	context_id: u32,
	client: &C,
	expected_connection: NodeConnectionId,
	start_index: u64,
	end_expectation: PmmrEndExpectation,
	show_progress: bool,
	status_callback: Option<&StatusCallback<'_>>,
	process_chunk: impl Fn(&mut Secp256k1, &[NodeOutput]) -> Result<T, Error> + Sync,
	mut collect_chunk: impl FnMut(T) -> Result<(), Error>,
) -> Result<u64, Error>
where
	C: NodeClient,
	T: Send,
{
	let max_workers = scan_worker_count();
	if show_progress {
		info!("Checking output proofs with up to {} workers", max_workers);
	}

	let batch_size = 1000;
	let start_index_stat = start_index;

	let chain_type = global::get_chain_type(context_id);
	let scan_started = std::time::Instant::now();
	std::thread::scope(|scope| {
		// A rendezvous channel lets the reader prepare exactly one page ahead.
		// It cannot fetch another page until the processor accepts this one.
		let (page_tx, page_rx) = std::sync::mpsc::sync_channel(0);
		let reader = std::thread::Builder::new()
			.name("wallet-scan-reader".to_owned())
			.spawn_scoped(scope, move || -> Result<(), Error> {
				global::set_local_chain_type(chain_type);
				let mut start_index = start_index;
				let mut page_validator = PmmrPageValidator::default();
				loop {
					if is_scan_interrupted(context_id) {
						return Err(Error::Interrupted);
					}
					let fetch_started = std::time::Instant::now();
					let (highest_index, last_retrieved_index, outputs) =
						client.get_outputs_by_pmmr_index(
							start_index,
							end_expectation.requested_end(),
							batch_size,
						)?;
					let fetch_elapsed = fetch_started.elapsed();
					let actual_connection = client.get_node_connection_id()?;
					if actual_connection != expected_connection {
						return Err(Error::Node(format!(
							"Output scan changed node while retrieving output pages; expected {:?}, current {:?}. Partial results were discarded",
							expected_connection, actual_connection
						)));
					}
					page_validator.validate(
						"scan::process_output_pages",
						start_index,
						end_expectation,
						batch_size,
						highest_index,
						last_retrieved_index,
						&outputs,
					)?;
					if is_scan_interrupted(context_id) {
						return Err(Error::Interrupted);
					}
					if page_tx
						.send((highest_index, last_retrieved_index, outputs, fetch_elapsed))
						.is_err()
					{
						// Processing failed or was interrupted. Its receiver was dropped,
						// so stop without making any further requests.
						return Ok(());
					}
					if highest_index <= last_retrieved_index {
						return Ok(());
					}
					// highest_index > last_retrieved_index proves this cannot overflow.
					#[allow(
						clippy::arithmetic_side_effects,
						reason = "highest_index is greater than last_retrieved_index in this branch"
					)]
					{
						start_index = last_retrieved_index + 1;
					}
				}
			})?;

		// Consume the receiver inside this closure so every error drops it before
		// joining the reader. Otherwise a blocked send could prevent shutdown.
		type PageStats = (u64, u64, usize, std::time::Duration, std::time::Duration);
		let process_pages = move |process: &mut ProcessPage<'_, T>| -> Result<PageStats, Error> {
			let mut last_pmmr_index = 0;
			let mut page_count = 0u64;
			let mut output_count_total = 0usize;
			let mut fetch_total = std::time::Duration::ZERO;
			let mut processing_total = std::time::Duration::ZERO;
			for (highest_index, last_retrieved_index, outputs, fetch_elapsed) in page_rx {
				if is_scan_interrupted(context_id) {
					return Err(Error::Interrupted);
				}
				let range = highest_index.checked_sub(start_index_stat).ok_or_else(|| {
					Error::DataOverflow(format!(
						"scan::process_output_pages, output scan range underflow, highest_index={} start_index={}",
						highest_index, start_index_stat
					))
				})?;
				let progress = last_retrieved_index
					.checked_sub(start_index_stat)
					.ok_or_else(|| {
						Error::DataOverflow(format!(
							"scan::process_output_pages, output scan progress underflow, last_retrieved_index={} start_index={}",
							last_retrieved_index, start_index_stat
						))
					})?;
				let perc_complete = if range == 0 {
					0
				} else {
					let scaled_progress = progress.checked_mul(100).ok_or_else(|| {
						Error::DataOverflow(format!(
							"scan::process_output_pages, output scan progress multiplication overflow, progress={} scale=100",
							progress
						))
					})?;
					// range is nonzero in this branch.
					#[allow(
						clippy::arithmetic_side_effects,
						reason = "the zero range case is handled by the preceding branch"
					)]
					let bounded_percentage = (scaled_progress / range).min(99);
					u8::try_from(bounded_percentage).map_err(|e| {
						Error::DataOverflow(format!(
							"scan::process_output_pages, bounded output scan progress does not fit u8, percentage={} error={}",
							bounded_percentage, e
						))
					})?
				};

				let msg = format!(
					"Checking {} outputs, up to index {}. (Highest index: {})",
					outputs.len(),
					last_retrieved_index,
					highest_index,
				);
				if show_progress {
					info!("{} ({}% complete)", msg, perc_complete);
				}
				send_status(
					status_callback,
					StatusMessage::Scanning(show_progress, msg, perc_complete),
				);
				let output_count = outputs.len();
				let processing_started = std::time::Instant::now();
				for chunk in process(outputs)? {
					collect_chunk(chunk)?;
				}
				last_pmmr_index = last_retrieved_index;

				let processing_elapsed = processing_started.elapsed();
				page_count = page_count.saturating_add(1);
				output_count_total = output_count_total.saturating_add(output_count);
				fetch_total = fetch_total.saturating_add(fetch_elapsed);
				processing_total = processing_total.saturating_add(processing_elapsed);
				debug!(
					"Output scan page through index {}: fetch/decode {:.1} ms, proof processing {:.1} ms",
					last_retrieved_index,
					fetch_elapsed.as_secs_f64() * 1000.0,
					processing_elapsed.as_secs_f64() * 1000.0,
				);
			}
			Ok((
				last_pmmr_index,
				page_count,
				output_count_total,
				fetch_total,
				processing_total,
			))
		};
		let processed =
			with_output_workers(secp, context_id, max_workers, process_chunk, process_pages);
		let read_result = reader.join().unwrap_or_else(|_| {
			Err(Error::GenericError(
				"Output scan reader panicked".to_owned(),
			))
		});
		let (last_pmmr_index, page_count, output_count, fetch_total, processing_total) = processed?;
		read_result?;
		if show_progress {
			info!(
				"Output scan timing: {} pages, {} outputs; wall {:.2} s, fetch/decode {:.2} s, proof processing {:.2} s (stages overlap)",
				page_count,
				output_count,
				scan_started.elapsed().as_secs_f64(),
				fetch_total.as_secs_f64(),
				processing_total.as_secs_f64(),
			);
		}
		Ok(last_pmmr_index)
	})
}

/// Respore missing outputs. Shared with mwc713
fn restore_missing_output<'a, T: ?Sized, C, K>(
	wallet: &mut T,
	secp: &Secp256k1,
	keychain_mask: Option<&SecretKey>,
	output: OutputResult,
	output_creators: &OutputCreatorMap,
	transactions: &HashMap<TxUuidPlus, WalletTxInfo>,
	found_parents: &mut HashMap<Identifier, u32>,
	session: &NodeReadSession,
) -> Result<(), Error>
where
	T: WalletBackend<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	let node_client = wallet.w2n_client().clone();
	// Proof rewind already checked this commitment against the amount and key.
	let commit = output.commit;
	let parent_key_id = keys::output_parent_key_id(&output.key_id)?;
	let output_n_child = output.n_child;
	let commit_hex = mwc_util::ToHex::to_hex(&commit);

	// Transaction history is a recovery hint, not an integrity boundary: copied
	// or partially restored wallet data can contain dangling or duplicate log
	// records. Reuse a log id only when one trustworthy account-local creator
	// remains. Otherwise the recovery branch below creates a clean transaction
	// instead of aborting the scan or guessing which damaged record was intended.
	let (creator_log_id, candidate_count, valid_candidate_count) = select_output_creator_log_id(
		output_creators,
		transactions,
		&parent_key_id,
		commit.as_ref(),
	);
	if candidate_count > 0 && creator_log_id.is_none() {
		warn!(
			"Restored output {} in account {} has {} recorded creator candidates, but {} trustworthy candidates; creating a recovery transaction",
			commit_hex, parent_key_id, candidate_count, valid_candidate_count
		);
	}
	let active_spender_log_id =
		select_active_output_spender_log_id(transactions, &parent_key_id, commit.as_ref())?;
	let mut batch = wallet.batch(secp, keychain_mask)?;

	let creation_log_id = {
		if let Some(log_id) = creator_log_id {
			log_id
		} else {
			// Preserve questionable historical records for diagnostics, but create a
			// new, unambiguous account-local creation-history entry. If an active
			// transaction already spends this output, that spender remains the output's
			// current association below. The chain-proven output supplies the
			// confirmation data for the recovery entry.
			let log_id = batch.next_tx_log_id(&parent_key_id)?;
			let entry_type = match output.is_coinbase {
				true => TxLogEntryType::ConfirmedCoinbase,
				false => TxLogEntryType::TxReceived,
			};
			let mut t = TxLogEntry::new(parent_key_id.clone(), entry_type, log_id);
			t.confirmed = true;
			t.output_height = output.height;
			t.amount_credited = output.value;
			t.num_outputs = 1;
			t.output_commits = vec![output.commit.commitment()];
			// The output was proven to be on chain by the scan, so this header
			// exists; a read failure is a node/transport problem and must not
			// leave a confirmed record without its confirmation data.
			let hdr_info = node_client.get_header_info(t.output_height).map_err(|e| {
				Error::Node(format!(
					"Wallet output restoration failed to read header at height {}: {}",
					t.output_height, e
				))
			})?;
			session.ensure_connection(&node_client, "Wallet output restoration")?;
			t.update_confirmation_ts(hdr_info.confirmed_time)?;
			batch.save_tx_log_entry(t, &parent_key_id)?;
			log_id
		}
	};
	if let Some(spender_log_id) = active_spender_log_id {
		info!(
			"Restored output {} in account {} remains locked by active transaction {}",
			commit_hex, parent_key_id, spender_log_id
		);
	}
	let (status, output_log_id) = match active_spender_log_id {
		Some(spender_log_id) => (OutputStatus::Locked, spender_log_id),
		None => (OutputStatus::Unspent, creation_log_id),
	};

	// WalletOutputBatch::save reserves this child key in the same transaction
	// as the recovered output and any new recovery log entry. A later scan error
	// therefore cannot leave a spendable output paired with a reusable key.
	batch.save(OutputData {
		root_key_id: parent_key_id.clone(),
		key_id: output.key_id,
		n_child: output_n_child,
		mmr_index: Some(output.mmr_index),
		commit: Some(commit.commitment()),
		value: output.value,
		status,
		height: output.height,
		lock_height: output.lock_height,
		is_coinbase: output.is_coinbase,
		tx_log_entry: Some(output_log_id),
	})?;

	session.verify_anchor(&node_client, "Wallet output restoration")?;
	batch.commit()?;

	// Keep the in-memory label restoration set aligned with committed outputs.
	let max_child_index = *found_parents.get(&parent_key_id).unwrap_or(&0);
	if output_n_child >= max_child_index {
		found_parents.insert(parent_key_id, output_n_child);
	}
	Ok(())
}

fn record_found_parent(
	found_parents: &mut HashMap<Identifier, u32>,
	output: &OutputResult,
) -> Result<Identifier, Error> {
	let parent_key_id = keys::output_parent_key_id(&output.key_id)?;
	let max_child_index = *found_parents.get(&parent_key_id).unwrap_or(&0);
	if output.n_child >= max_child_index {
		found_parents.insert(parent_key_id.clone(), output.n_child);
	}
	Ok(parent_key_id)
}

/// Restore replay candidates which are absent from the wallet database,
/// reactivate candidates which were previously spent, and create ordinary
/// self-sends in bounded per-account batches. An active transaction which already
/// spends a candidate is sufficient protection and is left untouched.
///
/// A seed-restored wallet has the private key material needed to rewind and
/// spend the output, but normal transaction construction selects inputs from
/// persisted `OutputData`. The old implementation removed replay candidates
/// from the restore list and attempted the self-spend first, which failed with
/// insufficient funds. A history-detected replay has the same ordering
/// requirement: its existing wallet record is still `Spent` and points at the
/// original PMMR position. Persisting the current spendable record before
/// invoking the ordinary transaction path handles both cases.
fn restore_and_self_spend_replay_candidates<'a, T: ?Sized, C, K>(
	wallet: &mut T,
	secp: &mut Secp256k1,
	keychain_mask: Option<&SecretKey>,
	replay_candidates: Vec<OutputResult>,
	tip_height: u64,
	known_outputs: &HashMap<Commitment, WalletOutputInfo>,
	transactions: &HashMap<TxUuidPlus, WalletTxInfo>,
	found_parents: &mut HashMap<Identifier, u32>,
	session: &NodeReadSession,
) -> Result<(), Error>
where
	T: WalletBackend<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	let account_labels: HashMap<Identifier, String> = wallet
		.acct_path_iter()?
		.map(|mapping| (mapping.path, mapping.label))
		.collect();

	if replay_candidates.is_empty() {
		return Ok(());
	}

	// The defensive self-spend's receiver output carries the wallet's last
	// confirmed height as its anti-replay tag. On a fresh seed restoration that
	// height is still 0, which would leave the new output untagged and invisible
	// to future replay detection.
	// The scan has already reconciled and persisted all wallet data up to
	// the tip at this point, so it is safe and accurate to advance the
	// wallet-wide height now; the scan also saves it again at the end.
	// Every newly created output then always carries a meaningful tag.
	{
		let node_client = wallet.w2n_client().clone();
		let mut batch = wallet.batch(secp, keychain_mask)?;
		batch.save_last_confirmed_height(tip_height)?;
		session.verify_anchor(&node_client, "Wallet replay mitigation")?;
		batch.commit()?;
	}

	let output_creators = build_output_creator_map(transactions);
	let mut candidates_by_account: HashMap<String, Vec<OutputResult>> = HashMap::new();

	for replay_output in replay_candidates {
		let commit = replay_output.commit;
		// Resolve and record the candidate's key-path metadata before grouping it.
		let parent_key_id = record_found_parent(found_parents, &replay_output)?;
		let account_label = account_labels.get(&parent_key_id).cloned();

		let active_spender_log_id = select_active_output_spender_log_id(
			transactions,
			&parent_key_id,
			replay_output.commit.as_ref(),
		)?;
		let already_protected = active_spender_log_id.is_some();

		if let Some(known_output) = known_outputs.get(commit.as_ref()) {
			// History detection deliberately removes the replay from the normal
			// reconciliation set, because its still-confirmed spending
			// transaction must not be reverted. Consequently the old output
			// record is still Spent here. Move that record to the replay's
			// current PMMR position. An ordinary active transaction keeps its normal
			// lock; otherwise make the output available to the exact-output selector.
			let mut spendable_output = known_output.output.clone();
			let old_key_id = spendable_output.key_id.clone();
			let old_mmr_index = spendable_output.mmr_index;
			replay_output.params_push_to(&mut spendable_output);
			reconcile_wallet_output_parent(
				&mut spendable_output,
				&parent_key_id,
				replay_output.commit.as_ref(),
				&output_creators,
				transactions,
			);
			spendable_output.status = match active_spender_log_id {
				Some(spender_log_id) => {
					spendable_output.tx_log_entry = Some(spender_log_id);
					OutputStatus::Locked
				}
				None => OutputStatus::Unspent,
			};

			let node_client = wallet.w2n_client().clone();
			let mut batch = wallet.batch(secp, keychain_mask)?;
			if old_key_id != spendable_output.key_id || old_mmr_index != spendable_output.mmr_index
			{
				batch.delete(&old_key_id, &old_mmr_index)?;
			}
			batch.save(spendable_output)?;
			session.verify_anchor(&node_client, "Wallet replay mitigation")?;
			batch.commit()?;
		} else {
			// restore_missing_output commits both OutputData and the matching
			// recovery transaction record. The grouped self-send can then select the
			// commitment through the regular wallet transaction path.
			restore_missing_output(
				wallet,
				secp,
				keychain_mask,
				replay_output.clone(),
				&output_creators,
				transactions,
				found_parents,
				session,
			)?;
		}

		if already_protected {
			info!(
				"Replay attack candidate {:?} is already locked by an active wallet transaction",
				replay_output.commit
			);
			continue;
		}

		let account_label = match account_label {
			Some(account_label) => account_label,
			None => {
				// Account mappings may be absent after a partial backup. Transaction
				// construction cannot select the correct account without its label.
				warn!(
					"Replay attack candidate {:?} belongs to account {} without a usable label; a later scan will retry",
					replay_output.commit, parent_key_id
				);
				continue;
			}
		};

		candidates_by_account
			.entry(account_label)
			.or_default()
			.push(replay_output);
	}

	for (account_label, candidates) in candidates_by_account {
		for candidates in candidates.chunks(REPLAY_SELF_SPEND_BATCH_SIZE) {
			let amount = candidates.iter().try_fold(0u64, |total, candidate| {
				total.checked_add(candidate.value).ok_or_else(|| {
					Error::DataOverflow(format!(
						"scan::restore_and_self_spend_replay_candidates, replay batch value sum overflow, total={} candidate_value={}",
						total, candidate.value
					))
				})
			});
			let amount = match amount {
				Ok(amount) => amount,
				Err(error) => {
					warn!(
						"Unable to total replay attack candidate batch for account {}: {}",
						account_label, error
					);
					return Err(error);
				}
			};
			let commits: HashSet<String> = candidates
				.iter()
				.map(|candidate| mwc_util::ToHex::to_hex(&candidate.commit))
				.collect();

			info!(
				"Self-spending {} replay attack output(s) in account {} after wallet restoration/reconciliation",
				candidates.len(), account_label
			);
			if let Err(error) = self_spend_selected_outputs(
				wallet,
				secp,
				keychain_mask,
				amount,
				commits,
				Some(account_label.clone()),
			) {
				warn!(
					"Unable to self-spend replay attack candidate batch for account {}: {}. Normal wallet state was retained; a later scan will retry candidates not reserved by an active transaction",
					account_label, error
				);
				continue;
			}
			session.verify_anchor(wallet.w2n_client(), "Wallet replay mitigation")?;
		}
	}

	Ok(())
}

#[derive(Debug)]
struct WalletOutputInfo {
	updated: bool,          // true if data was updated, we need push it into DB
	at_chain: Option<bool>, // None until this commitment has been checked against the chain
	// Keep every original DB key so repaired indexes and duplicate copies can be cleaned up.
	stored_outputs: Vec<OutputData>,
	output: OutputData,
	commit: Commitment,
	tx_input_uuid: HashSet<TxUuidPlus>, // transactions where this commit is input
	tx_output_uuid: HashSet<TxUuidPlus>, // transactions where this commit is output
}

impl WalletOutputInfo {
	fn new(output: OutputData, commit: Commitment) -> Self {
		Self {
			updated: false,
			at_chain: None,
			stored_outputs: vec![output.clone()],
			output,
			commit,
			tx_input_uuid: HashSet::new(),
			tx_output_uuid: HashSet::new(),
		}
	}

	pub fn add_tx_input_uuid(&mut self, uuid: &TxUuidPlus) {
		self.tx_input_uuid.insert(uuid.clone());
	}

	pub fn add_tx_output_uuid(&mut self, uuid: &TxUuidPlus) {
		self.tx_output_uuid.insert(uuid.clone());
	}

	// Output that is not active and not mapped to any transaction.
	pub fn is_orphan_output(&self) -> bool {
		self.tx_input_uuid.len() == 0
			&& self.tx_output_uuid.len() == 0
			&& !self.output.is_spendable()
	}
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TxUuidPlus {
	uuid_str: String,
	id: u32,
	parent_key_id: String,
}

impl TxUuidPlus {
	fn new(uuid_str: String, id: u32, parent_key_id: String) -> TxUuidPlus {
		TxUuidPlus {
			uuid_str,
			id,
			parent_key_id,
		}
	}
}

/// One active transaction log entry and the evidence collected during this scan.
#[derive(Debug)]
struct WalletTxInfo {
	updated: bool,       // true if data was updated, we need push it into DB
	tx_uuid: TxUuidPlus, // transaction uuid++. Format:  "{}/{}/{}", uuid_str, tx.id, tx.parent_key_id.to_hex()
	tx_log: TxLogEntry,
	// A stored transaction may cover both sides of a self-send. Its verified
	// points are distinct from the account-local identifiers in tx_log.
	stored_inputs: Vec<ValidatedCommitment>,
	stored_outputs: Vec<ValidatedCommitment>,
	stored_kernel: Option<ValidatedCommitment>,
	// Chain evidence shared by legacy and cancelled-receipt recovery in this scan.
	observed_receive_height: Option<u64>,
	kernel_validation: Option<bool>, // Kernel validation flag. None - mean not validated because of height
}

impl WalletTxInfo {
	fn new(tx_uuid: TxUuidPlus, tx_log: TxLogEntry) -> Self {
		Self {
			updated: false,
			tx_uuid,
			stored_inputs: Vec::new(),
			stored_outputs: Vec::new(),
			stored_kernel: None,
			observed_receive_height: None,
			tx_log,
			kernel_validation: None,
		}
	}

	// Borrow the encoding only for comparisons. Repeated identifiers are
	// harmless for membership checks and set insertion.
	fn input_ids(&self) -> impl Iterator<Item = &Commitment> {
		self.tx_log
			.input_commits
			.iter()
			.chain(self.stored_inputs.iter().map(AsRef::as_ref))
	}

	fn output_ids(&self) -> impl Iterator<Item = &Commitment> {
		// A self-send file also contains change. A receipt with recorded
		// outputs can only be credited for those specific commitments.
		let stored = if self.tx_log.tx_type.is_send() || self.tx_log.output_commits.is_empty() {
			self.stored_outputs.as_slice()
		} else {
			&[]
		};
		self.tx_log
			.output_commits
			.iter()
			.chain(stored.iter().map(AsRef::as_ref))
	}

	fn confirms_spend(&self, input: &Commitment) -> bool {
		// A reorg or a mined cancelled send can change the status before the
		// scan saves it. An index hit must still match the referenced log.
		self.kernel_validation
			.unwrap_or_else(|| self.tx_log.is_confirmed_spend())
			&& self.tx_log.input_commits.contains(input)
	}

	fn find_receive_height(&self, outputs: &HashMap<Commitment, WalletOutputInfo>) -> Option<u64> {
		let needs_height = matches!(
			self.tx_log.tx_type,
			TxLogEntryType::TxReverted | TxLogEntryType::TxReceivedCancelled
		) || (self.tx_log.tx_type == TxLogEntryType::TxReceived
			&& !self.tx_log.confirmed
			&& self.tx_log.kernel_excess.is_none());
		if !needs_height {
			return None;
		}
		self.output_ids()
			.filter_map(|commit| {
				let out = outputs.get(commit)?;
				(out.at_chain == Some(true) && out.output.root_key_id == self.tx_log.parent_key_id)
					.then_some(out.output.height)
			})
			.max()
	}

	fn confirm_at_height(
		&mut self,
		client: &impl NodeClient,
		height: u64,
		session: &NodeReadSession,
		operation: &str,
	) -> Result<(), Error> {
		let header = client.get_header_info(height).map_err(|e| {
			Error::Node(format!(
				"{} failed to read header at height {}: {}",
				operation, height, e
			))
		})?;
		session.ensure_connection(client, operation)?;
		self.tx_log.update_confirmation_ts(header.confirmed_time)?;
		self.tx_log.output_height = height;
		self.tx_log.confirmed = true;
		self.updated = true;
		Ok(())
	}

	/// Keep verified transaction data for this scan, separate from the logged commitments.
	pub fn add_transaction(&mut self, tx: Transaction) {
		// A send and a receive can share a file. Check the receipt's recorded
		// outputs before accepting any data from the stored transaction.
		if matches!(
			self.tx_log.tx_type,
			TxLogEntryType::TxReceived
				| TxLogEntryType::TxReceivedCancelled
				| TxLogEntryType::TxReverted
		) && !self.tx_log.output_commits.is_empty()
			&& !self.tx_log.outputs_in_transaction(&tx)
		{
			// An older wallet may have copied the file's kernel into this
			// receive. Only remove that exact kernel. A different kernel may
			// independently identify a real payment.
			if tx
				.kernels()
				.iter()
				.filter_map(|k| k.excess.as_ref())
				.any(|excess| Some(excess.as_ref()) == self.tx_log.kernel_excess.as_ref())
			{
				warn!(
					"Ignoring stored transaction missing receive outputs for {}",
					self.tx_uuid.uuid_str
				);
				// Withdraw the unsupported confirmation and file reference.
				// The sender's entry and transaction file remain intact. Mark
				// this entry for saving even if the scan finds no other changes.
				self.tx_log.kernel_excess = None;
				self.tx_log.confirmed = false;
				self.tx_log.confirmation_ts = None;
				self.tx_log.stored_tx = None;
				self.updated = true;
			}
			return;
		}

		self.stored_inputs = tx.inputs_committed().copied().collect();
		self.stored_outputs = tx.outputs_committed().copied().collect();
		self.stored_kernel = tx.body.kernels.first().and_then(|k| k.excess);

		// A self-transfer may have a provisional kernel from before both
		// parties signed. Fill a missing kernel or refresh a pending one.
		if self.tx_log.kernel_excess.is_none()
			|| (!self.tx_log.confirmed && !self.tx_log.is_cancelled_reverted())
		{
			if let Some(excess) = self.stored_kernel {
				self.tx_log.kernel_excess = Some(excess.commitment());
				self.updated = true;
			}
		}
	}
}

// Output transaction ids are account-local, so a commitment alone is not a
// sufficient lookup key. Keep all matches so damaged/duplicated history is
// reported explicitly instead of being resolved by HashMap iteration order.
type OutputCreatorKey = (Identifier, Commitment); // (parent key id, commitment)
type OutputCreatorMap = HashMap<OutputCreatorKey, Vec<TxUuidPlus>>;

fn output_creator_key(parent_key_id: &Identifier, commit: &Commitment) -> OutputCreatorKey {
	(parent_key_id.clone(), *commit)
}

fn build_output_creator_map(transactions: &HashMap<TxUuidPlus, WalletTxInfo>) -> OutputCreatorMap {
	let mut creators: OutputCreatorMap = HashMap::new();
	for tx in transactions.values() {
		for commit in &tx.tx_log.output_commits {
			let owners = creators
				.entry(output_creator_key(&tx.tx_log.parent_key_id, commit))
				.or_default();
			if owners.last() != Some(&tx.tx_uuid) {
				owners.push(tx.tx_uuid.clone());
			}
		}
	}
	creators
}

/// Select an existing account-local creator only when the surviving wallet
/// metadata identifies exactly one trustworthy record. Backups and damaged
/// wallet databases can contain missing, duplicated, or internally inconsistent
/// transaction records; callers repair those cases with a new recovery entry.
fn select_output_creator_log_id(
	output_creators: &OutputCreatorMap,
	transactions: &HashMap<TxUuidPlus, WalletTxInfo>,
	parent_key_id: &Identifier,
	commit: &Commitment,
) -> (Option<u32>, usize, usize) {
	let candidates = match output_creators.get(&output_creator_key(parent_key_id, commit)) {
		Some(candidates) => candidates,
		None => return (None, 0, 0),
	};
	// Missing map targets and inconsistent fields are expected forms of damaged
	// backup data. Ignore them rather than turning restoration into a hard error.
	let valid_log_ids: Vec<u32> = candidates
		.iter()
		.filter_map(|uuid| transactions.get(uuid))
		.filter(|creator| {
			creator.tx_log.parent_key_id == *parent_key_id
				&& creator.tx_log.output_commits.contains(commit)
		})
		.map(|creator| creator.tx_log.id)
		.collect();
	// With multiple valid claims there is no reliable way to infer which
	// account-local numeric id the output originally referenced. A fresh recovery
	// entry is safer than an arbitrary but deterministic choice.
	let log_id = if valid_log_ids.len() == 1 {
		valid_log_ids.first().copied()
	} else {
		None
	};
	(log_id, candidates.len(), valid_log_ids.len())
}

/// Select the account-local pending transaction which currently reserves an
/// output as an input. Creator lookup and spender lookup are deliberately
/// separate: transaction output commitments preserve creation history, while a
/// pending sender's input commitments determine whether the output is spendable.
/// Multiple active claims are unsafe to resolve by iteration order, so fail
/// closed before the restored output is committed.
fn select_active_output_spender_log_id(
	transactions: &HashMap<TxUuidPlus, WalletTxInfo>,
	parent_key_id: &Identifier,
	commit: &Commitment,
) -> Result<Option<u32>, Error> {
	active_spender_log_id(
		transactions
			.values()
			.filter(|tx| tx.input_ids().any(|input| input == commit)),
		parent_key_id,
		|| commit.to_hex(),
	)
}

fn active_spender_log_id<'a>(
	spenders: impl Iterator<Item = &'a WalletTxInfo>,
	parent_key_id: &Identifier,
	commit_hex: impl FnOnce() -> String,
) -> Result<Option<u32>, Error> {
	let active_spenders: Vec<&WalletTxInfo> = spenders
		.filter(|tx| {
			// Prefer the kernel result from this scan when available. In particular,
			// Some(false) turns a previously confirmed send back into a pending send
			// after a reorg, matching validate_transactions later in this pass.
			let effectively_confirmed = tx.kernel_validation.unwrap_or(tx.tx_log.confirmed);
			tx.tx_log.parent_key_id == *parent_key_id
				&& tx.tx_log.tx_type == TxLogEntryType::TxSent
				&& !tx.tx_log.is_cancelled_reverted()
				&& !effectively_confirmed
		})
		.collect();

	match active_spenders.as_slice() {
		[] => Ok(None),
		[spender] => Ok(Some(spender.tx_log.id)),
		spenders => Err(Error::GenericError(format!(
			"Restored output {} in account {} is reserved by {} active transactions",
			commit_hex(),
			parent_key_id,
			spenders.len()
		))),
	}
}

/// Choose the association when rebuilding or deduplicating coinbase history.
/// A pending spender owns the lock. The creator remains discoverable through
/// its recorded output commitment.
fn repaired_coinbase_output_log_id(
	transactions: &HashMap<TxUuidPlus, WalletTxInfo>,
	output: &WalletOutputInfo,
	coinbase_log_id: u32,
) -> Result<u32, Error> {
	// The input links were built from the complete transaction commitments.
	let spenders = output
		.tx_input_uuid
		.iter()
		.filter_map(|uuid| transactions.get(uuid));
	Ok(
		active_spender_log_id(spenders, &output.output.root_key_id, || {
			output.commit.to_hex()
		})?
		.unwrap_or(coinbase_log_id),
	)
}

/// Keep the account-scoped fields of an output consistent with its recovered
/// key. Transaction log ids are local to an account, so an id retained from a
/// different parent must not follow the output into the recovered account.
fn reconcile_wallet_output_parent(
	output: &mut OutputData,
	recovered_parent: &Identifier,
	commit: &Commitment,
	output_creators: &OutputCreatorMap,
	transactions: &HashMap<TxUuidPlus, WalletTxInfo>,
) -> bool {
	if output.root_key_id == *recovered_parent {
		return false;
	}

	let previous_parent = output.root_key_id.clone();
	let previous_log_id = output.tx_log_entry;
	let (creator_log_id, candidate_count, valid_candidate_count) =
		select_output_creator_log_id(output_creators, transactions, recovered_parent, commit);

	// A creator from the old account is never valid in the recovered account.
	// If history cannot identify one unambiguous account-local replacement, clear
	// the link instead of attaching the output to an unrelated transaction with
	// the same numeric id.
	output.root_key_id = recovered_parent.clone();
	output.tx_log_entry = creator_log_id;
	warn!(
		"Correcting output {} account from {} to {}; transaction log id {:?} -> {:?} ({} candidates, {} trustworthy)",
		commit.to_hex(),
		previous_parent,
		recovered_parent,
		previous_log_id,
		creator_log_id,
		candidate_count,
		valid_candidate_count
	);
	true
}

/// Remove outputs from the normal scan result when wallet transaction history
/// proves that the same commitment was already consumed by a transaction which
/// remains on the current chain.
///
/// This is the history-based half of replay-attack mitigation. It is independent
/// of the rangeproof build-height tolerance, so it detects a replay immediately
/// (including legacy outputs without a height tag). A transaction whose kernel
/// disappeared is deliberately not considered proof: its input may have
/// legitimately returned to the UTXO set after a reorg.
fn take_transaction_history_replay_candidates(
	chain_outs: &mut Vec<OutputResult>,
	confirmed_spends: &HashSet<Commitment>,
	replay_config: &ReplayMitigationConfig,
) -> Vec<OutputResult> {
	if !replay_config.replay_mitigation_flag {
		return Vec::new();
	}

	let mut replay_candidates = Vec::new();
	chain_outs.retain(|chain_output| {
		if chain_output.value <= replay_config.replay_mitigation_min_amount {
			return true;
		}

		if confirmed_spends.contains(chain_output.commit.as_ref()) {
			warn!(
				"Replay attack output detected from wallet transaction history: commitment {:?} is unspent again after its spending transaction was confirmed",
				chain_output.commit
			);
			replay_candidates.push(chain_output.clone());
			false
		} else {
			true
		}
	});

	replay_candidates
}

/// Ensure legacy or restored output records participate in commitment-keyed
/// scan reconciliation. Returning whether the cache was repaired lets the
/// caller persist the derived commitment even when no chain fields changed.
fn ensure_output_cached_commit<K: Keychain>(
	secp: &Secp256k1,
	keychain: &K,
	output: &mut OutputData,
) -> Result<(Commitment, bool), Error> {
	if let Some(commit) = output.commit {
		return Ok((commit, false));
	}
	let commit = output.commitment_id(secp, keychain)?.commitment();
	output.commit = Some(commit);
	Ok((commit, true))
}

// Getting: - transactions from wallet,
//          - outputs from wallet
//			- outputs from the chain
// Then build the transaction map that mapped to Outputs and
//     Outputs map that mapped to the transactions
//
// Consistency note: locking this workflow to one node URL would not freeze the
// node's state. A single node can advance, reorganize, or change its live UTXO
// set between requests, just as two trusted nodes can expose different current
// states. Consistency therefore comes from the caller-provided NodeReadSession,
// response validation, and final anchor verification; URL locking must not be
// used as a replacement for those checks.
fn get_wallet_and_chain_data<'a, T: ?Sized, C, K>(
	wallet: &mut T,
	secp: &mut Secp256k1,
	keychain_mask: Option<&SecretKey>,
	start_height: u64,
	end_height: u64,
	show_progress: bool,
	status_callback: Option<&StatusCallback<'_>>,
	do_full_outputs_refresh: bool, // true expected at the first and in case of reorgs
	session: &NodeReadSession,
) -> Result<
	(
		HashMap<Commitment, WalletOutputInfo>, // Outputs. Key: Commit
		Vec<OutputResult>,                     // Chain outputs
		HashMap<TxUuidPlus, WalletTxInfo>,     // Slate based Transaction. Key: tx uuid
		Vec<OutputResult>,                     // Outputs selected for replay-mitigation self-spend
	),
	Error,
>
where
	T: WalletBackend<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	if start_height > end_height {
		return Err(Error::GenericError(
			"Wallet scan start height exceeds end height".to_owned(),
		));
	}
	let mut self_spend_candidate_list: Vec<OutputResult>;

	// Resulting wallet's outputs with extended info
	// Key: commit
	let mut outputs: HashMap<Commitment, WalletOutputInfo> = HashMap::new();
	let mut spendable_outputs: usize = 0;

	let context_id = wallet.get_context_id();
	let replay_config = get_replay_config(context_id);
	let mut candidates: HashSet<Commitment> = HashSet::new();
	let mut active_txs: HashMap<(&Identifier, u32), &WalletTxInfo> = HashMap::new();

	// Wallet's transactions with extended info
	// Key: transaction uuid
	let mut transactions: HashMap<TxUuidPlus, WalletTxInfo> = HashMap::new();
	let mut chain_outs: Vec<OutputResult>;

	// The backend keys output records by key id and MMR index, not by
	// commitment, so distinct records can carry the same cached commitment
	// (e.g. after a fork switch or a replay restore). A plain map insert would
	// silently evict the earlier record from the scan; collect the full
	// duplicate sets instead and reconcile them explicitly below, once the
	// chain data is available.
	let mut duplicate_wallet_outputs: HashMap<Commitment, Vec<OutputData>> = HashMap::new();
	{
		// First, reading data from the wallet
		{
			let keychain = wallet.keychain(secp, keychain_mask)?;
			for mut w_out in wallet.iter()? {
				let (commit, repaired_commit) =
					ensure_output_cached_commit(secp, &keychain, &mut w_out)?;
				let mut output_info = WalletOutputInfo::new(w_out.clone(), commit);
				output_info.updated = repaired_commit;
				if let Some(displaced) = outputs.insert(commit, output_info) {
					let duplicates = duplicate_wallet_outputs.entry(commit).or_default();
					if duplicates.is_empty() {
						duplicates.push(displaced.output);
					}
					duplicates.push(w_out.clone());
				}

				if w_out.is_spendable() {
					// This counter cannot exceed the number of outputs yielded by the
					// backing collection, whose length fits usize.
					#[allow(
						clippy::arithmetic_side_effects,
						reason = "the counter is bounded by the backing collection length"
					)]
					{
						spendable_outputs += 1;
					}
				}
			}
		}

		if is_scan_interrupted(context_id) {
			return Err(Error::Interrupted);
		}

		let mut not_confirmed_txs: usize = 0;

		let mut non_uuid_tx_counter: u32 = 0;
		let temp_uuid_data = [0, 0, 0, 0, 0, 0, 0, 0]; // uuid expected 8 bytes

		// Collecting Transactions from the wallet. UUID need to be known, otherwise
		// transaction is non complete and can be ignored.
		for tx in wallet.tx_log_iter()? {
			if !tx.confirmed {
				// This counter cannot exceed the number of transaction log entries,
				// whose backing collection length fits usize.
				#[allow(
					clippy::arithmetic_side_effects,
					reason = "the counter is bounded by the backing collection length"
				)]
				{
					not_confirmed_txs += 1;
				}
			}

			// For transactions without uuid generating temp uuid just for mapping
			let tx_uuid_str = match tx.tx_slate_id {
				Some(tx_slate_id) => tx_slate_id.to_string(),
				None => {
					non_uuid_tx_counter = non_uuid_tx_counter.checked_add(1).ok_or_else(|| {
						Error::DataOverflow(format!(
							"scan::get_wallet_and_chain_data, non-UUID transaction counter overflow, non_uuid_tx_counter={} increment=1",
							non_uuid_tx_counter
						))
					})?;
					Uuid::from_fields(non_uuid_tx_counter, 0, 0, &temp_uuid_data).to_string()
				}
			};

			// uuid must include tx uuid, id for transaction to handle self send with same account,
			//    parent_key_id  to handle senf send to different accounts
			let uuid_plus = TxUuidPlus::new(
				tx_uuid_str.clone(),
				tx.id,
				mwc_util::to_hex(&tx.parent_key_id.to_bytes()),
			);

			let mut wtx = WalletTxInfo::new(uuid_plus, tx);

			// A synthetic UUID is only a scan key. It cannot identify a stored file.
			if wtx.tx_log.tx_slate_id.is_some() {
				match wallet.get_stored_tx_by_uuid(&tx_uuid_str) {
					Ok(transaction) => wtx.add_transaction(transaction),
					Err(Error::TransactionNotFound(_)) => {}
					Err(e) => return Err(e),
				}
			}

			transactions.insert(wtx.tx_uuid.clone(), wtx);
		}

		if is_scan_interrupted(context_id) {
			return Err(Error::Interrupted);
		}

		// Propagate tx to output mapping to outputs
		for tx in transactions.values() {
			// updated output vs Transactions mapping
			for com in tx.input_ids() {
				if let Some(out) = outputs.get_mut(com) {
					out.add_tx_input_uuid(&tx.tx_uuid);
				}
			}
			for com in tx.output_ids() {
				if let Some(out) = outputs.get_mut(com) {
					out.add_tx_output_uuid(&tx.tx_uuid);
				}
			}
		}

		// Wallet - node sync up strategy. We can request blocks from the node and analyze them. 1 week of blocks can be requested in theory.
		// Or we can validate tx kernels, outputs e.t.c

		// Both divisors are nonzero constants.
		#[allow(
			clippy::arithmetic_side_effects,
			reason = "the divisors are compile-time nonzero constants"
		)]
		let unconfirmed_depth = not_confirmed_txs / 2;
		let output_depth = spendable_outputs / OUTPUT_TO_BLOCK;
		let height_deep_limit = SYNC_BLOCKS_DEEPNESS
			.checked_add(unconfirmed_depth)
			.and_then(|limit| limit.checked_add(output_depth))
			.ok_or_else(|| {
				Error::DataOverflow(format!(
					"scan::get_wallet_and_chain_data, wallet scan depth overflow, base_depth={} unconfirmed_depth={} output_depth={}",
					SYNC_BLOCKS_DEEPNESS, unconfirmed_depth, output_depth
				))
			})?;
		let height_deep_limit = u64::try_from(height_deep_limit).map_err(|e| {
			Error::DataOverflow(format!(
				"scan::get_wallet_and_chain_data, wallet scan depth does not fit u64, height_deep_limit={} error={}",
				height_deep_limit, e
			))
		})?;

		if is_scan_interrupted(context_id) {
			return Err(Error::Interrupted);
		}

		// We need to choose a strategy. If there are few blocks, it is really make sense request those blocks
		// start_height <= end_height was validated at function entry.
		#[allow(
			clippy::arithmetic_side_effects,
			reason = "start_height is checked not to exceed end_height at function entry"
		)]
		let scan_height_span = end_height - start_height;
		if !do_full_outputs_refresh && (scan_height_span <= height_deep_limit) {
			debug!("get_wallet_and_chain_data using block base strategy");

			// Validate kernels from transaction. Kernel are a source of truth
			// Because of account transfer we might have 2 transactions with same kernel from the both sides.
			let mut txkernel_to_txuuid: HashMap<Commitment, Vec<TxUuidPlus>> = HashMap::new();

			for (tx_uuid, tx) in &mut transactions {
				if let Some(excess) = &tx.tx_log.kernel_excess {
					// check if we need to reset tx confirmation first.
					if tx.tx_log.confirmed {
						if let Some(lookup_min_heihgt) = tx.tx_log.kernel_lookup_min_height {
							if lookup_min_heihgt >= start_height {
								tx.tx_log.confirmed = false;
								tx.updated = true;
							}
						}

						if tx.tx_log.output_height >= start_height {
							tx.tx_log.confirmed = false;
							tx.updated = true;
						}
					}

					if !tx.tx_log.confirmed {
						tx.kernel_validation = Some(false);
						txkernel_to_txuuid
							.entry(*excess)
							.or_default()
							.push(tx_uuid.clone());
					}
				}
			}

			let client = wallet.w2n_client().clone();
			let keychain = wallet.keychain(secp, keychain_mask)?;

			let mut blocks: Vec<mwc_api::BlockPrintable> = Vec::new();

			let mut cur_height = start_height;
			while cur_height <= end_height {
				// next block to request the data
				// SYNC_BLOCKS_THREADS is the fixed value 4, so 4 * 4 - 1 is exactly 15.
				#[allow(
					clippy::arithmetic_side_effects,
					reason = "SYNC_BLOCKS_THREADS is the compile-time constant 4"
				)]
				let request_span = SYNC_BLOCKS_THREADS * SYNC_BLOCKS_THREADS - 1;
				let request_span = u64::try_from(request_span).map_err(|e| {
					Error::DataOverflow(format!(
						"scan::get_wallet_and_chain_data, block scan request span does not fit u64, request_span={} error={}",
						request_span, e
					))
				})?;
				// cur_height <= end_height is the loop condition. Limiting the increment
				// to the remaining range proves both operations stay within end_height.
				#[allow(
					clippy::arithmetic_side_effects,
					reason = "the increment is bounded by end_height - cur_height"
				)]
				let next_h = cur_height + cmp::min(request_span, end_height - cur_height);

				if is_scan_interrupted(context_id) {
					return Err(Error::Interrupted);
				}

				// printing the progress
				if show_progress || status_callback.is_some() {
					// next_h is between cur_height and cur_height + request_span (15),
					// so this inclusive block count is in 1..=16.
					#[allow(
						clippy::arithmetic_side_effects,
						reason = "next_h is bounded to cur_height..=cur_height + 15"
					)]
					let block_count = next_h - cur_height + 1;
					let msg = format!(
						"Checking {} blocks, Height: {} - {}",
						block_count, cur_height, next_h,
					);
					// 10 - 90 %
					// let perc_complete = ((next_h + cur_height) / 2 - start_height) * 80
					//	/ (end_height - start_height + 1)
					//	+ 10;

					// next_h >= cur_height, and adding half their at-most-15-block
					// difference cannot exceed next_h.
					#[allow(
						clippy::arithmetic_side_effects,
						reason = "the ordered heights differ by at most the 15-block request span"
					)]
					let midpoint = cur_height + (next_h - cur_height) / 2;
					let scan_range = scan_height_span.checked_add(1).ok_or_else(|| {
						Error::DataOverflow(format!(
							"scan::get_wallet_and_chain_data, inclusive block scan range overflow, start_height={} end_height={}",
							start_height, end_height
						))
					})?;
					// midpoint is within the validated scan range, so this subtraction is safe.
					#[allow(
						clippy::arithmetic_side_effects,
						reason = "midpoint is bounded by start_height and end_height"
					)]
					let completed_span = midpoint - start_height;
					let scaled_progress = completed_span.checked_mul(80).ok_or_else(|| {
						Error::DataOverflow(format!(
							"scan::get_wallet_and_chain_data, block scan progress multiplication overflow, completed_span={} scale=80",
							completed_span
						))
					})?;
					// scan_range is an inclusive range and therefore nonzero. The quotient is
					// at most 80, so adding the ten-percent offset cannot overflow.
					#[allow(
						clippy::arithmetic_side_effects,
						reason = "scan_range is nonzero and the bounded quotient is at most 80"
					)]
					let perc_complete = scaled_progress / scan_range + 10;
					let perc_complete = u8::try_from(perc_complete).map_err(|e| {
						Error::DataOverflow(format!(
							"scan::get_wallet_and_chain_data, block scan progress does not fit u8, percentage={} error={}",
							perc_complete, e
						))
					})?;
					info!("{} ({}% complete)", msg, perc_complete);
					send_status(
						status_callback,
						StatusMessage::Scanning(show_progress, msg, perc_complete),
					);
				}

				let requested_blocks =
					client.get_blocks_by_height(cur_height, next_h, SYNC_BLOCKS_THREADS)?;
				session.ensure_connection(&client, "Wallet block scan")?;
				blocks.extend(requested_blocks);
				if next_h == end_height {
					break;
				}
				// next_h < end_height here, so next_h is below u64::MAX.
				#[allow(
					clippy::arithmetic_side_effects,
					reason = "next_h is strictly below end_height and therefore below u64::MAX"
				)]
				{
					cur_height = next_h + 1;
				}
			}
			// Checking blocks...
			// Let's check if all heights are there. Sorry, have issues, little paranoid, assuming node can be broken
			blocks.sort_by_key(|block| block.header.height);
			let block_heights: Vec<u64> = blocks.iter().map(|b| b.header.height).collect();
			let expected_blocks = scan_height_span.checked_add(1).ok_or_else(|| {
				Error::DataOverflow(format!(
					"scan::get_wallet_and_chain_data, expected block count overflow, start_height={} end_height={}",
					start_height, end_height
				))
			})?;
			let actual_blocks = u64::try_from(block_heights.len()).map_err(|e| {
				Error::DataOverflow(format!(
					"scan::get_wallet_and_chain_data, returned block count does not fit u64, block_count={} error={}",
					block_heights.len(), e
				))
			})?;
			if actual_blocks != expected_blocks {
				return Err(Error::Node("Unable to get all blocks data".to_string()))?;
			}
			if block_heights.first().copied() != Some(start_height)
				|| block_heights.last().copied() != Some(end_height)
			{
				return Err(Error::Node(
					"Get not expected blocks from the node".to_string(),
				))?;
			}
			if block_heights.len() > 1 {
				for i in 1..block_heights.len() {
					// The loop starts at one, so the preceding index cannot underflow.
					#[allow(
						clippy::arithmetic_side_effects,
						reason = "the loop range starts at index one"
					)]
					let previous_index = i - 1;
					let previous = block_heights.get(previous_index).copied().ok_or_else(|| {
						Error::GenericError(format!(
							"scan::get_wallet_and_chain_data, missing previous sorted block height, previous_index={} block_count={}",
							previous_index,
							block_heights.len()
						))
					})?;
					let current = block_heights.get(i).copied();
					let expected_height = previous
						.checked_add(1)
						.ok_or_else(|| {
							Error::DataOverflow(format!(
								"scan::get_wallet_and_chain_data, consecutive block height overflow, previous_height={} increment=1",
								previous
							))
						})?;
					if Some(expected_height) != current {
						return Err(Error::Node(
							"Get duplicated blocks from the node".to_string(),
						))?;
					}
				}
			}
			for adjacent in blocks.windows(2) {
				let previous = &adjacent[0].header;
				let current = &adjacent[1].header;
				if current.previous != previous.hash {
					return Err(Error::Node(format!(
						"Wallet block scan returned a disconnected chain between heights {} and {}",
						previous.height, current.height
					)));
				}
			}
			if end_height == session.anchor.height
				&& blocks.last().map(|block| block.header.hash.as_str())
					!= Some(session.anchor.hash.as_str())
			{
				return Err(Error::Node(format!(
					"Wallet block scan tip does not match anchor at height {}",
					session.anchor.height
				)));
			}

			// commit, range_proof, is_coinbase, block_height, mmr_index,
			let mut node_outputs: Vec<NodeOutput> = Vec::new();
			// iputs - it is outputs that are gone
			let mut inputs: HashSet<ValidatedCommitment> = HashSet::new();

			for b in blocks {
				let height = b.header.height;

				for input in b.inputs {
					inputs.insert(input.parse()?);
				}

				// Update transaction confirmation state, if kernel is found
				for tx_kernel in b.kernels {
					let excess: ValidatedCommitment = tx_kernel.excess.parse()?;
					if let Some(tx_uuid_vec) = txkernel_to_txuuid.get(excess.as_ref()) {
						for tx_uuid in tx_uuid_vec {
							let tx = transactions.get_mut(tx_uuid).ok_or(Error::GenericError(
								format!(
									"get_wallet_and_chain_data internal error, not found expected transaction {:?}",
									tx_uuid
								),
							))?;
							tx.kernel_validation = Some(true);
							tx.tx_log.output_height = height; // Height must come from kernel and will match heights of outputs
							tx.updated = true;
						}
					}
				}

				for out in b.outputs {
					if !out.spent {
						node_outputs.push((
							out.commit,
							out.range_proof()?,
							match out.output_type {
								mwc_api::OutputType::Coinbase => true,
								mwc_api::OutputType::Transaction => false,
							},
							height,
							out.mmr_index,
						));
					}
				}
			}
			// Parse all node_outputs from the blocks and check ours the new ones...
			let output_pair = identify_utxo_outputs(
				secp,
				wallet.get_context_id(),
				&keychain,
				node_outputs,
				Some(end_height),
				replay_config.replay_mitigation_flag,
				replay_config.replay_mitigation_min_amount,
			)?;

			chain_outs = output_pair.0;
			self_spend_candidate_list = output_pair.1;

			// Reporting user what outputs we found
			if show_progress || status_callback.is_some() {
				let mut msg = format!(
					"For height: {} - {} Identified {} wallet_outputs as belonging to this wallet [",
					start_height,
					end_height,
					chain_outs.len(),
				);
				let mut cnt: u8 = 8;
				for ch_out in &chain_outs {
					msg.push_str(&mwc_util::ToHex::to_hex(&ch_out.commit));
					msg.push_str(",");
					// cnt starts at eight, and the loop breaks immediately when it reaches zero.
					#[allow(
						clippy::arithmetic_side_effects,
						reason = "the loop breaks on zero before another subtraction"
					)]
					{
						cnt -= 1;
					}
					if cnt == 0 {
						break;
					}
				}
				if !chain_outs.is_empty() {
					msg.pop();
				}
				if cnt == 0 {
					msg.push_str("...");
				}
				msg.push_str("]");

				info!("{}", msg);
				send_status(
					status_callback,
					StatusMessage::Scanning(show_progress, msg, 99),
				);
			}

			// Apply inputs - outputs that are spent (they are inputs now)
			for out in outputs
				.values_mut()
				.filter(|out| inputs.contains(&out.commit))
			{
				// Commit is input now, so it is spent
				out.output.status = OutputStatus::Spent;
				out.updated = true;
			}
		} else {
			debug!("get_wallet_and_chain_data using check whatever needed strategy");
			// Full data update.
			let client = wallet.w2n_client().clone();
			let keychain = wallet.keychain(secp, keychain_mask)?;

			// Retrieve the actual PMMR index range we're looking for
			let pmmr_range = client.height_range_to_pmmr_indices(start_height, Some(end_height))?;
			session.ensure_connection(&client, "Wallet scan PMMR range")?;

			// Getting outputs that are published on the chain.
			let chain_outs_pair = collect_chain_outputs_bound(
				secp,
				wallet.get_context_id(),
				&keychain,
				client,
				session.connection,
				pmmr_range.0,
				PmmrEndExpectation::Exact(pmmr_range.1),
				show_progress,
				Some(replay_config.clone()),
				status_callback,
			)?;
			chain_outs = chain_outs_pair.0;
			self_spend_candidate_list = chain_outs_pair.1;

			// Reporting user what outputs we found
			if show_progress || status_callback.is_some() {
				let mut msg = format!(
					"For height: {} - {} PMMRs: {} - {} Identified {} wallet_outputs as belonging to this wallet [",
					start_height,
					end_height,
					pmmr_range.0,
					pmmr_range.1,
					chain_outs.len(),
				);
				for ch_out in &chain_outs {
					msg.push_str(&mwc_util::ToHex::to_hex(&ch_out.commit));
					msg.push_str(",");
				}
				if !chain_outs.is_empty() {
					msg.pop();
				}
				msg.push_str("]");

				info!("{}", msg);
				send_status(
					status_callback,
					StatusMessage::Scanning(show_progress, msg, 99),
				);
			}

			if is_scan_interrupted(context_id) {
				return Err(Error::Interrupted);
			}

			// A locally cancelled transaction can still be mined, and a reverted
			// transaction can be mined again. Height zero means the inclusion
			// height is unknown, so it cannot rule out a kernel lookup either.
			let client = wallet.w2n_client().clone();
			for tx in transactions.values_mut() {
				if !tx.tx_log.confirmed
					|| tx.tx_log.output_height == 0
					|| tx.tx_log.output_height >= start_height
					|| start_height < 2
				{
					// Skipping old coinbase transaction that are not confirmed
					// A tip below 500 intentionally clamps this historical cutoff to genesis.
					if tx.tx_log.tx_type == TxLogEntryType::ConfirmedCoinbase
						&& tx.tx_log.output_height < end_height.saturating_sub(500)
					{
						continue;
					}

					if let Some(excess) = tx.tx_log.kernel_excess {
						let kernel = match tx.stored_kernel {
							Some(kernel) if kernel.as_ref() == &excess => kernel,
							_ => ValidatedCommitment::new(secp, excess)?,
						};
						// Note!!!! Test framework doesn't support None for params. So assuming that value must be provided
						let start_height = cmp::max(start_height, 1); // API to tests don't support 0 or smaller
						let res = client.get_kernel(
							&kernel,
							Some(cmp::min(
								start_height, // 1 is min supported value by API
								cmp::max(
									1,
									tx.tx_log.kernel_lookup_min_height.unwrap_or(start_height),
								),
							)),
							Some(end_height),
						)?;
						session.ensure_connection(&client, "Wallet scan kernel validation")?;

						match res {
							Some((txkernel, height, _mmr_index)) => {
								if txkernel.excess != Some(kernel) {
									return Err(Error::Node(format!(
										"scan::validate_transactions, node returned a different kernel, requested_kernel={:?} returned_kernel={:?}",
										kernel, txkernel.excess
									)));
								}
								tx.kernel_validation = Some(true);
								tx.tx_log.output_height = height; // Height must come from kernel and will match heights of outputs
								tx.updated = true;
							}
							None => tx.kernel_validation = Some(false),
						}
					}
				}
			}

			// Validate all 'active output' - Unspend and Locked if they still on the chain
			// Spent and Unconfirmed news should come from the updates
			let wallet_outputs_to_check: Vec<pedersen::Commitment> = outputs
				.values()
				.filter(|out| out.output.is_spendable())
				.map(|out| out.commit)
				.collect();

			// Large output-detail queries take time. Chunk size is 200 ids.

			let mut commits: HashMap<ValidatedCommitment, NodeOutputDetails> = HashMap::new();

			if wallet_outputs_to_check.len() > 100 {
				let msg = format!(
					"You have {} active outputs, it is a large number, validation will take time. Please wait...",
					wallet_outputs_to_check.len()
				);
				warn!("{}", msg);
				send_status(status_callback, StatusMessage::Warning(msg));

				// processing them by groups becuase we want to shouw the progress
				let slices = wallet_outputs_to_check.chunks(100);
				let chunk_count = slices.len();

				if is_scan_interrupted(context_id) {
					return Err(Error::Interrupted);
				}

				for (chunk_num, chunk) in slices.enumerate() {
					if show_progress || status_callback.is_some() {
						let scaled_chunk = chunk_num.checked_mul(100).ok_or_else(|| {
							Error::DataOverflow(format!(
								"scan::get_wallet_and_chain_data, output validation progress multiplication overflow, chunk_num={} scale=100",
								chunk_num
							))
						})?;
						// slices is nonempty because this branch requires more than 100 outputs.
						#[allow(
							clippy::arithmetic_side_effects,
							reason = "the output list is nonempty before it is divided into slices"
						)]
						let progress = scaled_chunk / chunk_count;
						let progress = u8::try_from(progress).map_err(|e| {
							Error::DataOverflow(format!(
								"scan::get_wallet_and_chain_data, output validation progress does not fit u8, progress={} error={}",
								progress, e
							))
						})?;
						info!("Validating outputs ({}% complete)", progress);
						send_status(
							status_callback,
							StatusMessage::Scanning(
								show_progress,
								"Validating outputs".to_owned(),
								progress,
							),
						);
					}

					commits.extend(client.get_outputs_from_node(chunk)?);
					session.ensure_connection(&client, "Wallet scan output validation")?;
				}

				if show_progress || status_callback.is_some() {
					info!("Finished outputs validation");
					send_status(
						status_callback,
						StatusMessage::ScanningComplete(
							show_progress,
							"Finish outputs validation".to_owned(),
						),
					);
				}
			} else {
				commits = client.get_outputs_from_node(&wallet_outputs_to_check)?;
				session.ensure_connection(&client, "Wallet scan output validation")?;
			}

			// Updating commits data with that
			// Preserve the chain position as well as height, including null-index repairs.

			for out in outputs.values_mut().filter(|out| out.output.is_spendable()) {
				if let Some(details) = commits.get(&out.commit) {
					// A positive lookup by commitment must not be overridden later by
					// omission from the independently paginated PMMR listing. Negative
					// state transitions are only safe when every consulted view agrees
					// that the output is absent.
					out.at_chain = Some(true);
					if out.output.height != details.height
						|| out.output.mmr_index != Some(details.mmr_index)
					{
						out.output.height = details.height;
						out.output.mmr_index = Some(details.mmr_index);
						out.updated = true;
					}
				} else {
					out.at_chain = Some(false);
					// Commit is gone. Probably it is spent
					// Initial state 'Unspent' is possible if user playing with cancellations. So just ignore it
					// Next workflow will take case about the transaction state as well as Spent/Unconfirmed uncertainty
					out.output.status = match &out.output.status {
						OutputStatus::Locked => OutputStatus::Spent,
						OutputStatus::Unspent => OutputStatus::Reverted,
						a => a.clone(),
					};
					out.updated = true;
				}
			}
		}

		if replay_config.replay_mitigation_flag {
			candidates.extend(
				chain_outs
					.iter()
					.filter(|out| out.value > replay_config.replay_mitigation_min_amount)
					.map(|out| out.commit.commitment()),
			);
		}

		// A transaction that lost its kernel after a reorg may have live inputs
		// again. Only look up inputs belonging to this wallet.
		let mut commits: HashSet<&Commitment> = HashSet::new();
		for tx in transactions.values() {
			// Resolve spend index hits against the already loaded transactions.
			if !candidates.is_empty() && tx.tx_log.tx_type.is_send() {
				active_txs.insert((&tx.tx_log.parent_key_id, tx.tx_log.id), tx);
			}
			if tx.tx_log.confirmed && tx.kernel_validation == Some(false) {
				commits.extend(tx.input_ids());
			}
		}
		let wallet_outputs_to_check: Vec<pedersen::Commitment> = commits
			.into_iter()
			.filter(|commit| outputs.contains_key(*commit))
			.copied()
			.collect();
		if !wallet_outputs_to_check.is_empty() {
			let client = wallet.w2n_client().clone();

			// Node will return back only Commits that are exist now.
			let active_commits = client.get_outputs_from_node(&wallet_outputs_to_check)?;
			session.ensure_connection(&client, "Wallet scan locked-output validation")?;

			for (commit, details) in active_commits {
				let output = outputs.get_mut(commit.as_ref()).ok_or(Error::GenericError(
					"Node return unknown commit value".to_string(),
				))?;
				output.at_chain = Some(true);
				if output.output.status != OutputStatus::Locked
					|| output.output.height != details.height
					|| output.output.mmr_index != Some(details.mmr_index)
				{
					output.output.height = details.height;
					output.output.mmr_index = Some(details.mmr_index);
					output.output.status = OutputStatus::Locked;
					output.updated = true;
				}
			}
		}
	}

	// Use the first scanned match for duplicate reconciliation and null-index checks.
	let mut scanned_outputs = HashMap::new();
	for out in chain_outs.iter().chain(&self_spend_candidate_list) {
		scanned_outputs.entry(out.commit).or_insert(out);
	}

	// All duplicate-commitment records collected while loading the wallet are
	// reconciled explicitly now that the chain data is available.
	if !duplicate_wallet_outputs.is_empty() {
		reconcile_duplicate_wallet_outputs(
			wallet,
			secp,
			keychain_mask,
			&mut outputs,
			duplicate_wallet_outputs,
			&scanned_outputs,
			session,
		)?;
	}

	// A partial scan may not visit a null-index output's height. Look up these
	// commitments explicitly before repairing or deleting their wallet records.
	// Future mining candidates and ordinary unconfirmed receipts remain pending.
	let to_check: Vec<pedersen::Commitment> = outputs
		.values()
		.filter(|out| !scanned_outputs.contains_key(&out.commit) && out.at_chain.is_none())
		.filter(|out| {
			out.output.mmr_index.is_none()
				&& (out.output.is_spendable()
					|| (out.output.is_coinbase && out.output.height <= end_height))
		})
		.map(|out| out.commit)
		.collect();
	let client = wallet.w2n_client().clone();
	for chunk in to_check.chunks(100) {
		let live = client.get_outputs_from_node(chunk)?;
		session.ensure_connection(&client, "Wallet null-index output validation")?;
		for commit in chunk {
			if let Some(out) = outputs.get_mut(commit) {
				let details = live.get(commit);
				out.at_chain = Some(details.is_some());
				if let Some(details) = details {
					out.output.height = details.height;
					out.output.mmr_index = Some(details.mmr_index);
					out.output.status = match out.output.status {
						OutputStatus::Spent => OutputStatus::Locked,
						OutputStatus::Unconfirmed | OutputStatus::Reverted => OutputStatus::Unspent,
						ref status => status.clone(),
					};
					out.updated = true;
				}
			}
		}
	}

	session.verify_anchor(wallet.w2n_client(), "Wallet scan")?;
	// History can establish a replay immediately, independently of the height
	// tolerance. Verify only indexed spends for eligible unspent outputs.
	if !candidates.is_empty() {
		let confirmed = wallet.confirmed_spends(&candidates, &|parent, id, input| {
			active_txs
				.get(&(parent, id))
				.map(|tx| tx.confirms_spend(input))
		})?;
		self_spend_candidate_list.extend(take_transaction_history_replay_candidates(
			&mut chain_outs,
			&confirmed,
			&replay_config,
		));
	}

	// Do not self-spend while this function still owns a snapshot of the old
	// wallet state. The caller first reconciles and persists that snapshot, then
	// restores and groups missing replay candidates before creating ordinary
	// batched self-sends. This prevents stale scan data from overwriting their new
	// locks.
	Ok((outputs, chain_outs, transactions, self_spend_candidate_list))
}

/// Prepare fail-closed status repairs for one duplicate-commitment set.
///
/// The canonical record may remain spendable only when the node confirms that
/// the commitment is live. A negative lookup repairs it along with every other
/// spendable copy and returns the repaired version for the in-memory scan map.
fn prepare_duplicate_output_repairs(
	commit: &str,
	records: &[OutputData],
	canonical_index: usize,
	live_output_exists: bool,
) -> Result<(OutputData, bool, Vec<OutputData>), Error> {
	let mut canonical = records.get(canonical_index).cloned().ok_or_else(|| {
		Error::GenericError(format!(
			"scan::reconcile_duplicate_wallet_outputs, canonical record {} is missing for commitment {}",
			canonical_index, commit
		))
	})?;
	let mut canonical_repaired = false;
	let mut repairs = Vec::new();

	for (index, record) in records.iter().enumerate() {
		// Only a positive node lookup proves that the canonical copy can remain
		// spendable. With a negative lookup, every spendable copy is stale.
		if !record.is_spendable() || (live_output_exists && index == canonical_index) {
			continue;
		}

		let mut repaired_record = record.clone();
		repaired_record.status = match &record.status {
			OutputStatus::Locked => OutputStatus::Spent,
			OutputStatus::Unspent => OutputStatus::Reverted,
			// is_spendable() restricts this branch to Unspent or Locked.
			other => other.clone(),
		};
		warn!(
			"scan::reconcile_duplicate_wallet_outputs, repairing stale duplicate record for commitment {} with key id {} from {:?} to {:?}",
			commit, record.key_id, record.status, repaired_record.status
		);

		if index == canonical_index {
			canonical = repaired_record.clone();
			canonical_repaired = true;
		}
		repairs.push(repaired_record);
	}

	Ok((canonical, canonical_repaired, repairs))
}

/// Reconcile wallet records that share the same cached commitment.
///
/// The scan map is keyed by commitment while the backend stores output records
/// by key id and MMR index, so loading the wallet into the map would otherwise
/// silently drop every duplicate but one from validation, repair and
/// persistence. The record at the live chain position (or, when the commitment
/// is not live in the scanned data, the record referenced by a transaction,
/// otherwise the first one seen) is canonical and keeps its place in the map. A
/// positive node lookup preserves that canonical record and repairs every other
/// spendable copy. A negative lookup repairs every spendable copy, including
/// the canonical record; otherwise replacing the already-validated map entry
/// with an older canonical record could resurrect an absent output as
/// spendable. Repairs use Unspent -> Reverted and Locked -> Spent, mirroring the
/// scan's gone-from-chain transition. Non-spendable duplicates are inert
/// history and are left untouched. Final storage removes redundant null-index copies.
fn reconcile_duplicate_wallet_outputs<'a, T: ?Sized, C, K>(
	wallet: &mut T,
	secp: &Secp256k1,
	keychain_mask: Option<&SecretKey>,
	outputs: &mut HashMap<Commitment, WalletOutputInfo>,
	duplicate_wallet_outputs: HashMap<Commitment, Vec<OutputData>>,
	scanned_outputs: &HashMap<ValidatedCommitment, &OutputResult>,
	session: &NodeReadSession,
) -> Result<(), Error>
where
	T: WalletBackend<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	let node_client = wallet.w2n_client().clone();
	let mut repairs: Vec<OutputData> = Vec::new();

	for (commit, records) in duplicate_wallet_outputs {
		// At most one of the records can be the live chain output for this
		// commitment. The scanned chain data identifies it directly; if the
		// commitment is not part of the scanned data, ask the node whether it
		// is live at all before deciding.
		let live_position = match scanned_outputs.get(&commit) {
			Some(output) => Some((output.height, output.mmr_index)),
			None => {
				let live = node_client.get_outputs_from_node(&[commit])?;
				session
					.ensure_connection(&node_client, "Wallet duplicate output reconciliation")?;
				live.values()
					.next()
					.map(|details| (details.height, details.mmr_index))
			}
		};

		let canonical_index = match live_position {
			Some((_, mmr_index)) => records
				.iter()
				.position(|record| record.mmr_index == Some(mmr_index))
				.unwrap_or_else(|| {
					records
						.iter()
						.position(|record| record.tx_log_entry.is_some())
						.unwrap_or(0)
				}),
			None => records
				.iter()
				.position(|record| record.tx_log_entry.is_some())
				.unwrap_or(0),
		};

		let (canonical, canonical_repaired, record_repairs) = prepare_duplicate_output_repairs(
			&commit.to_hex(),
			&records,
			canonical_index,
			live_position.is_some(),
		)?;
		repairs.extend(record_repairs);

		// Every duplicate shares the same commitment and transaction links.
		// Replace only the cached output, keeping those links intact.
		let info = outputs.get_mut(&commit).ok_or_else(|| {
			Error::GenericError(format!("Missing reconciled output {}", commit.to_hex()))
		})?;
		if canonical_repaired
			|| info.output.key_id != canonical.key_id
			|| info.output.mmr_index != canonical.mmr_index
		{
			info.output = canonical;
			info.updated = true;
		}
		info.stored_outputs = records;
		info.at_chain = Some(live_position.is_some());
		if let Some((height, index)) = live_position {
			info.output.height = height;
			info.output.mmr_index = Some(index);
			info.output.status = match info.output.status {
				OutputStatus::Spent => OutputStatus::Locked,
				OutputStatus::Unconfirmed | OutputStatus::Reverted => OutputStatus::Unspent,
				ref status => status.clone(),
			};
			info.updated = true;
		}
	}

	if !repairs.is_empty() {
		let mut batch = wallet.batch(secp, keychain_mask)?;
		for repaired_record in repairs {
			batch.save(repaired_record)?;
		}
		session.verify_anchor(&node_client, "Wallet duplicate output reconciliation")?;
		batch.commit()?;
	}
	Ok(())
}

/// Scan outputs with a given rewind hash view wallet.
/// Retrieve all outputs information that belongs to it.
pub fn scan_rewind_hash<'a, L, C, K>(
	wallet_inst: Arc<Mutex<Box<dyn WalletInst<'a, L, C, K>>>>,
	secp: &mut Secp256k1,
	rewind_hash: Zeroizing<String>,
	start_height: u64,
	end_height: u64,
) -> Result<ViewWallet, Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	let client = {
		wallet_lock!(wallet_inst, w);
		w.w2n_client().clone()
	};
	client.reset_cache();
	let header = client.get_header_info(end_height)?;
	let anchor = ChainTip {
		height: end_height,
		hash: header.hash,
	};
	scan_rewind_hash_with_anchor(wallet_inst, secp, rewind_hash, start_height, anchor, None)
}

pub(crate) fn scan_rewind_hash_with_anchor<'a, L, C, K>(
	wallet_inst: Arc<Mutex<Box<dyn WalletInst<'a, L, C, K>>>>,
	secp: &mut Secp256k1,
	rewind_hash: Zeroizing<String>,
	start_height: u64,
	anchor: ChainTip,
	status_callback: Option<&StatusCallback<'_>>,
) -> Result<ViewWallet, Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	info!("Starting UTXO scan");
	send_status(
		status_callback,
		StatusMessage::Scanning(true, "Starting UTXO scan".to_owned(), 0),
	);

	let (client, context_id) = {
		wallet_lock!(wallet_inst, w);
		let client = w.w2n_client().clone();
		(client, w.get_context_id())
	};
	let session = NodeReadSession::bind(&client, anchor.clone(), "View-wallet scan")?;

	// Retrieve the actual PMMR index range we're looking for
	let pmmr_range = client.height_range_to_pmmr_indices(start_height, Some(anchor.height))?;
	session.ensure_connection(&client, "View-wallet scan PMMR range")?;

	let chain_outs = collect_chain_outputs_rewind_hash(
		secp,
		context_id,
		&client,
		&session,
		rewind_hash,
		pmmr_range.0,
		Some(pmmr_range.1),
		status_callback,
	)?;
	// The live tip is allowed to advance while the scan runs. Re-read the header
	// at the original anchor height instead: an ordinary chain extension preserves
	// that hash, while a reorg affecting the scanned range changes it.
	// Note this proves header integrity only: the pages above read the node's
	// live unspent set, so an accepted extension can still have changed which
	// outputs this pass saw (a post-anchor spend removes the old output while
	// its replacement sits above the anchored PMMR bound). That single-pass
	// inaccuracy is accepted by design; see the comment on
	// owner::scan_rewind_hash_with_anchor.
	session.verify_anchor(&client, "View-wallet scan")?;

	let msg = format!(
		"Matched {} outputs with this rewind hash; matches are not proof of spend ownership",
		chain_outs.output_result.len(),
	);
	info!("{}", msg);
	send_status(status_callback, StatusMessage::Scanning(true, msg, 99));
	info!("Scanning complete");
	send_status(
		status_callback,
		StatusMessage::ScanningComplete(true, "Rewind-hash scan complete".to_owned()),
	);
	Ok(chain_outs)
}

pub(crate) fn scan_with_session<'a, T: ?Sized, C, K>(
	wallet: &mut T,
	secp: &mut Secp256k1,
	keychain_mask: Option<&SecretKey>,
	del_unconfirmed: bool,
	start_height: u64,
	tip_height: u64,
	show_progress: bool,
	do_full_outputs_refresh: bool,
	session: &NodeReadSession,
	status_callback: Option<&StatusCallback<'_>>,
) -> Result<Option<u64>, Error>
where
	T: WalletBackend<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	if session.anchor.height != tip_height {
		return Err(Error::Node(format!(
			"Wallet scan anchor height {} does not match requested tip height {}",
			session.anchor.height, tip_height
		)));
	}

	// First, get a definitive list of outputs we own from the chain.
	if show_progress {
		info!("Starting UTXO scan");
	}
	send_status(
		status_callback,
		StatusMessage::Scanning(show_progress, "Starting UTXO scan".to_owned(), 0),
	);

	// Collect the data form the chain and from the wallet
	let context_id = wallet.get_context_id();
	let (mut outputs, chain_outs, mut transactions, replay_candidates) = get_wallet_and_chain_data(
		wallet,
		secp,
		keychain_mask.clone(),
		start_height,
		tip_height,
		show_progress,
		status_callback,
		do_full_outputs_refresh,
		session,
	)?;
	let replay_candidate_commits: HashSet<&Commitment> = replay_candidates
		.iter()
		.map(|candidate| candidate.commit.as_ref())
		.collect();
	// A posted self-spend is not resolved until the replayed commitment is
	// removed from the chain UTXO set. Keep every unresolved candidate inside
	// subsequent incremental scan ranges by asking the owner workflow to retain
	// its cursor immediately before the earliest candidate block. This also
	// makes an explicit cancellation or a construction failure retryable on the
	// next ordinary wallet refresh without persistent transaction metadata. A
	// transaction saved before a failed post remains active for manual repost or
	// cancellation and therefore continues to hold this cursor.
	let replay_rescan_height = replay_candidates
		.iter()
		.map(|candidate| candidate.height.saturating_sub(1))
		.min();

	// Printing values for debug...
	/*	{
		println!("Chain range: Heights: {} to {}", start_height, tip_height );
		// Dump chain outputs...
		for ch_out in &chain_outs {
			println!("Chain output: {:?}", ch_out );
		}

		println!("outputs len is {}", outputs.len());
		for o in &outputs {
			println!("{}  =>  {:?}", o.0, o.1 );
		}

		println!("transactions len is {}", transactions.len());
		for t in &transactions {
			println!("{}  =>  {:?}", t.0, t.1 );
		}
	}*/

	// Keep the node's entire rewind window active.
	// A younger chain has no blocks below the archive horizon.
	let archive_height =
		tip_height.saturating_sub(u64::from(global::cut_through_horizon(context_id)));

	// Validated outputs states against the chain
	let mut found_parents: HashMap<Identifier, u32> = HashMap::new();
	validate_outputs(
		wallet,
		secp,
		keychain_mask.clone(),
		start_height,
		&chain_outs,
		&mut outputs,
		&transactions,
		&mut found_parents,
		session,
	)?;

	// Processing slate based transactions. Just need to update 'confirmed flag' and height
	// We don't want to cancel the transactions. Let's user do that.
	// We can uncancel transactions if it is confirmed
	validate_transactions(
		wallet.w2n_client(),
		&mut transactions,
		&outputs,
		&replay_candidate_commits,
		session,
	)?;

	// Checking for output to transaction mapping. We don't want to see active outputs without trsansaction or with cancelled transactions
	// we might unCancel transaction if output was found but all mapped transactions are cancelled (user just a cheater)
	let duplicated_coinbase_txs = validate_outputs_ownership(
		context_id,
		wallet.w2n_client(),
		&mut outputs,
		&mut transactions,
		session,
	)?;

	// A normal active sender which consumes a currently detected replay output
	// already protects that output. Preserve the whole logical self-send during
	// scan cleanup without adding persistent metadata.
	let active_receiver_uuids: HashSet<&str> = transactions
		.values()
		.filter(|tx| {
			!tx.tx_log.confirmed
				&& !tx.tx_log.is_cancelled_reverted()
				&& tx.tx_log.tx_type == TxLogEntryType::TxReceived
		})
		.map(|tx| tx.tx_uuid.uuid_str.as_str())
		.collect();
	let protected_replay_tx_uuids: HashSet<String> = transactions
		.values()
		.filter(|tx| {
			!tx.tx_log.confirmed
				&& !tx.tx_log.is_cancelled_reverted()
				&& tx.tx_log.tx_type == TxLogEntryType::TxSent
				&& active_receiver_uuids.contains(tx.tx_uuid.uuid_str.as_str())
				&& tx
					.input_ids()
					.any(|commit| replay_candidate_commits.contains(commit))
		})
		.map(|tx| tx.tx_uuid.uuid_str.clone())
		.collect();

	// Delete any unconfirmed outputs (requested by user), unlock any locked outputs and delete (cancel) associated transactions
	if del_unconfirmed {
		delete_unconfirmed(&mut outputs, &mut transactions, &protected_replay_tx_uuids)?;
	}

	// Let's check the consistency. Report is we found any discrepency, so users can do the check or restore.
	{
		validate_consistancy(&mut outputs, &transactions);
	}

	// Here we are done with all state changes of Outputs and transactions. Now we need to save them at the DB
	// Note, unknown new outputs are not here because we handle them in the beginning by 'restore'.

	// Apply last data updates and saving the data into DB.
	{
		store_transactions_outputs(
			wallet,
			secp,
			keychain_mask.clone(),
			&chain_outs,
			&mut outputs,
			tip_height,
			&transactions,
			&duplicated_coinbase_txs,
			archive_height,
			session,
		)?;
	}

	// Replay construction must use the candidate output's account, not whichever
	// account happens to be active. Record all candidate paths up front and make
	// sure seed-restored paths have labels before account-directed transaction
	// construction begins.
	for replay_output in &replay_candidates {
		record_found_parent(&mut found_parents, replay_output)?;
	}
	{
		session.verify_anchor(wallet.w2n_client(), "Wallet label restoration")?;
		restore_labels(wallet, secp, keychain_mask.clone(), &found_parents)?;
	}

	// Reconcile and persist the ordinary scan snapshot before creating replay
	// mitigation transactions. Missing candidates are restored, then each
	// account's candidates are selected and locked by bounded self-send batches.
	restore_and_self_spend_replay_candidates(
		wallet,
		secp,
		keychain_mask,
		replay_candidates,
		tip_height,
		&outputs,
		&transactions,
		&mut found_parents,
		session,
	)?;

	// Update the wallet-global height at which this scan finished reconciling data.
	{
		let node_client = wallet.w2n_client().clone();
		let mut batch = wallet.batch(secp, keychain_mask)?;
		batch.save_last_confirmed_height(tip_height)?;
		session.verify_anchor(&node_client, "Wallet scan completion")?;
		batch.commit()?;
	}

	// Pending transactions always stay in the active scan. Use the reconciled
	// entries after commit so scan writes cannot overwrite a cancellation.
	let mut expired: Vec<&TxLogEntry> = transactions
		.values()
		.map(|tx| &tx.tx_log)
		.filter(|entry| entry.is_ttl_expired(tip_height))
		.collect();
	// Preserve creation order within each group, with legacy entries last.
	expired.sort_by_key(|entry| (entry.tx_slate_id.is_none(), entry.creation_ts));
	let mut seen_slate_ids: HashSet<Uuid> = HashSet::new();
	for entry in expired {
		// Cancel both sides of a self-send in one batch, even across accounts.
		let (parent, id) = match entry.tx_slate_id {
			Some(uuid) if !seen_slate_ids.insert(uuid) => continue,
			Some(_) => (None, None),
			None => (Some(&entry.parent_key_id), Some(entry.id)),
		};
		if let Err(e) = tx::cancel_selected_tx(
			wallet,
			secp,
			keychain_mask,
			parent,
			id,
			entry.tx_slate_id,
			Some(tip_height),
		) {
			// The scan has committed. Report the failure and retry on a later scan.
			let target = match entry.tx_slate_id {
				Some(uuid) => uuid.to_string(),
				None => format!("{}/{}", entry.parent_key_id, entry.id),
			};
			let msg =
				format!("Unable to cancel TTL expired transaction {target} because of error: {e}");
			warn!("{}", msg);
			send_status(status_callback, StatusMessage::Warning(msg));
		}
	}

	/*	{
		// Dump chain outputs...
		for ch_out in &chain_outs {
			println!("End Chain output: {:?}", ch_out );
		}

		println!("End outputs len is {}", outputs.len());
		for o in &outputs {
			println!("{}  =>  {:?}", o.0, o.1 );
		}

		println!("End transactions len is {}", transactions.len());
		for t in &transactions {
			println!("{}  =>  {:?}", t.0, t.1 );
		}

		println!("------------------ scan END -----------------------------" );
	}*/

	if show_progress {
		info!("Scanning complete");
	}
	send_status(
		status_callback,
		StatusMessage::ScanningComplete(show_progress, "Scanning Complete".to_owned()),
	);

	Ok(replay_rescan_height)
}

// Validated outputs states against the chain
fn validate_outputs<'a, T: ?Sized, C, K>(
	wallet: &mut T,
	secp: &Secp256k1,
	keychain_mask: Option<&SecretKey>,
	start_height: u64,
	chain_outs: &Vec<OutputResult>,
	outputs: &mut HashMap<Commitment, WalletOutputInfo>,
	transaction: &HashMap<TxUuidPlus, WalletTxInfo>,
	found_parents: &mut HashMap<Identifier, u32>,
	session: &NodeReadSession,
) -> Result<(), Error>
where
	T: WalletBackend<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	// This is a final mutation-boundary check. PMMR collectors validate the
	// untrusted page metadata earlier, while this also protects block-based scans
	// and future callers from restoring one commitment or PMMR position twice.
	let mut seen_chain_commitments = HashSet::new();
	let mut seen_chain_positions = HashSet::new();
	for chain_out in chain_outs {
		if !seen_chain_commitments.insert(&chain_out.commit) {
			return Err(Error::Node(format!(
				"Wallet scan returned output {} more than once",
				mwc_util::ToHex::to_hex(&chain_out.commit)
			)));
		}
		if !seen_chain_positions.insert(chain_out.mmr_index) {
			return Err(Error::Node(format!(
				"Wallet scan returned PMMR index {} more than once",
				chain_out.mmr_index
			)));
		}
	}

	let output_creators = build_output_creator_map(transaction);

	// Update wallet outputs with found at the chain outputs
	// Check how sync they are
	for ch_out in chain_outs {
		let commit = ch_out.commit;

		match outputs.get_mut(commit.as_ref()) {
			Some(w_out) => {
				// w_out - is wallet outputs that match chain output ch_out.
				// It is mean that w_out does exist at the chain (confirmed) and doing well
				w_out.at_chain = Some(true);

				// Sync up the data. ch_out is source of truth
				if !ch_out.params_equal_to(&w_out.output) {
					// Some parameters can be updated. ch_out is source if truth
					ch_out.params_push_to(&mut w_out.output);
					w_out.updated = true;
				}

				// The rangeproof-authenticated key is also the source of truth for
				// account ownership. Keep root_key_id, the account-local transaction
				// link and the next-child counter in sync with it even when the other
				// cached output parameters already match.
				let recovered_parent = record_found_parent(found_parents, ch_out)?;
				if reconcile_wallet_output_parent(
					&mut w_out.output,
					&recovered_parent,
					ch_out.commit.as_ref(),
					&output_creators,
					transaction,
				) {
					w_out.updated = true;
				}

				// Validating status of the output.
				match w_out.output.status {
					OutputStatus::Spent => {
						// Spent output not supposed to exist at the chain. Seems like send transaction is not at the chain yet.
						// Reverting state to Locked
						match &w_out.output.commit {
							Some(commit) => {
								warn!(
									"Changing status for output {} from Spent to Locked",
									commit.to_hex()
								)
							}
							None => warn!(
								"Changing status for coin base output at height {} from Spent to Locked",
								w_out.output.height
							),
						}
						w_out.updated = true;
						w_out.output.status = OutputStatus::Locked;
					}
					OutputStatus::Unconfirmed | OutputStatus::Reverted => {
						// Very expected event. Output is at the chain and we get a confirmation.
						match &w_out.output.commit {
							Some(commit) => info!(
								"Changing status for output {} from Unconfirmed/Reverted to Unspent",
								commit.to_hex()
							),
							None => info!(
								"Changing status for coin base output at height {} from Unconfirmed/Reverted to Unspent",
								w_out.output.height
							),
						}
						w_out.updated = true;
						w_out.output.status = OutputStatus::Unspent; // confirmed...
					}
					OutputStatus::Unspent => (), // Expected, Unspend is confirmed.
					OutputStatus::Locked => (),  // Expected, Locked is confirmed. Send still in progress
				};
			}
			None => {
				// Spotted unknown output. Probably another copy of wallet send it or it is a backup data?
				// In any case it is pretty nice output that we can spend.
				// Just create a new transaction for this output.
				warn!(
					"Confirmed output for {} with ID {} ({:?}, index {}) exists in UTXO set but not in wallet. Restoring.",
					ch_out.value, ch_out.key_id, ch_out.commit, ch_out.mmr_index
				);
				restore_missing_output(
					wallet,
					secp,
					keychain_mask,
					ch_out.clone(),
					&output_creators,
					transaction,
					found_parents,
					session,
				)?;
			}
		}
	}

	// Process not found at the chain but expected outputs.
	// It is a normal case when send transaction was finalized
	for w_out in outputs.values_mut() {
		if w_out.at_chain != Some(true)
			&& (w_out.output.height >= start_height || w_out.at_chain == Some(false))
		{
			w_out.at_chain = Some(false);
			match w_out.output.status {
				OutputStatus::Spent => (), // Spent not expected to be found at the chain
				OutputStatus::Unconfirmed | OutputStatus::Reverted => (), // Unconfirmed/Reverted are not expected as well
				OutputStatus::Unspent => {
					// Unspent not found - likely it is reorg and that is why the last transaction can't be confirmed now.
					warn!(
						"Changing status for output {} from Unspent to Unconfirmed",
						w_out.commit.to_hex()
					);
					w_out.updated = true;
					w_out.output.status = OutputStatus::Reverted;
				}
				OutputStatus::Locked => {
					// Locked is not on the chain is expected, It is mean that our send transaction was confirmed.
					info!(
						"Changing status for output {} from Locked to Spent",
						w_out.commit.to_hex()
					);
					w_out.updated = true;
					w_out.output.status = OutputStatus::Spent;
				}
			};
		}
	}

	Ok(())
}

// Processing slate based transactions. Just need to update 'confirmed flag' and height
// We don't want to cancel the transactions. Let's user do that.
// We can uncancel transactions if it is confirmed
fn validate_transactions(
	client: &impl NodeClient,
	transactions: &mut HashMap<TxUuidPlus, WalletTxInfo>,
	outputs: &HashMap<Commitment, WalletOutputInfo>,
	replay_candidate_commits: &HashSet<&Commitment>,
	session: &NodeReadSession,
) -> Result<(), Error> {
	for tx_info in transactions.values_mut() {
		// Checking the kernel - the source of truth for transactions
		if let Some(kernel_validation) = tx_info.kernel_validation {
			if kernel_validation {
				// transaction is valid
				let mut change_update_sent = false;
				if tx_info.tx_log.is_cancelled_reverted() {
					tx_info.tx_log.uncancel_unrevert();
					tx_info.updated = true;

					warn!(
						"Changing transaction {} from Canceled to active and confirmed",
						tx_info.tx_uuid.uuid_str
					);
					change_update_sent = true;
				}

				if !tx_info.tx_log.confirmed {
					tx_info.confirm_at_height(
						client,
						tx_info.tx_log.output_height,
						session,
						"Wallet transaction validation",
					)?;

					if !change_update_sent {
						info!(
							"Changing transaction {} state to confirmed",
							tx_info.tx_uuid.uuid_str
						);
					}
				}
			} else {
				if !tx_info.tx_log.is_cancelled_reverted() {
					if tx_info.tx_log.confirmed {
						tx_info.tx_log.confirmed = false;
						tx_info.updated = true;
						tx_info.tx_log.tx_type = match &tx_info.tx_log.tx_type {
							TxLogEntryType::TxReceived => {
								tx_info.tx_log.reverted_after = match tx_info
									.tx_log
									.confirmation_ts
									.as_ref()
								{
									Some(confirmed_at) => {
										let now = chrono::Utc::now();
										let seconds = now
												.timestamp()
												.checked_sub(confirmed_at.timestamp())
												.ok_or_else(|| {
													Error::DataOverflow(format!(
												"scan::validate_transactions, reverted duration subtraction overflow, now_timestamp={} confirmation_timestamp={}",
												now.timestamp(),
												confirmed_at.timestamp()
													))
												})?;
										// A valid block timestamp may be ahead of the wallet's
										// clock. Clamp this informational duration so it cannot
										// prevent the transaction from being marked reverted.
										let seconds = seconds.max(0);
										let seconds = u64::try_from(seconds).map_err(|e| {
											Error::DataOverflow(format!(
												"scan::validate_transactions, reverted duration does not fit u64, seconds={} error={}",
												seconds, e
											))
										})?;
										Some(std::time::Duration::from_secs(seconds))
									}
									None => None,
								};
								TxLogEntryType::TxReverted
							}
							t => t.clone(),
						};
						warn!(
							"Changing transaction {} state to reverted (unconfirmed)",
							tx_info.tx_uuid.uuid_str
						);
					}
				}
			}
		}

		tx_info.observed_receive_height = tx_info.find_receive_height(outputs);
		update_non_kernel_transaction(client, tx_info, outputs, replay_candidate_commits, session)?;

		// Update confirmation flag fr the cancelled.
		if tx_info.tx_log.is_cancelled_reverted() {
			if tx_info.tx_log.confirmed {
				tx_info.tx_log.confirmed = false;
				tx_info.updated = true;
			}
		}
	}

	Ok(())
}

fn transaction_uuid_state_counts(
	tx_uuids: &HashSet<TxUuidPlus>,
	transactions: &HashMap<TxUuidPlus, WalletTxInfo>,
) -> (usize, usize) {
	// A slate UUID identifies one logical transaction, but self-sends can create
	// several account-local log entries for it. The logical transaction remains
	// active while any member is active. Missing map targets are also treated as
	// active: incomplete bookkeeping must not unlock a reserved wallet output.
	let mut active_uuids: HashSet<&str> = HashSet::new();
	let mut cancelled_uuids: HashSet<&str> = HashSet::new();
	for tx_uuid in tx_uuids {
		if transactions
			.get(tx_uuid)
			.map(|tx| tx.tx_log.is_cancelled_reverted())
			.unwrap_or(false)
		{
			cancelled_uuids.insert(tx_uuid.uuid_str.as_str());
		} else {
			active_uuids.insert(tx_uuid.uuid_str.as_str());
		}
	}

	let fully_cancelled = cancelled_uuids.difference(&active_uuids).count();
	(active_uuids.len(), fully_cancelled)
}

fn canonical_coinbase_transaction(
	output: &OutputData,
	candidates: &[TxUuidPlus],
) -> Option<TxUuidPlus> {
	let parent_key_id = mwc_util::to_hex(&output.root_key_id.to_bytes());
	if let Some(tx_log_entry) = output.tx_log_entry {
		if let Some(candidate) = candidates.iter().find(|candidate| {
			candidate.id == tx_log_entry && candidate.parent_key_id == parent_key_id
		}) {
			return Some(candidate.clone());
		}
	}

	// Every valid ConfirmedCoinbase candidate belongs to output.root_key_id;
	// coinbase transactions cannot be shared across accounts like self-sends.
	// A different parent_key_id here is malformed legacy metadata (older code
	// could store the output child key as the transaction parent), not evidence
	// that one transaction belongs to multiple accounts. Do not filter those
	// records out: this branch intentionally collapses broken legacy duplicates.
	// Keep the choice stable rather than depending on HashSet iteration order.
	candidates
		.iter()
		.min_by(|left, right| {
			left.parent_key_id
				.cmp(&right.parent_key_id)
				.then_with(|| left.id.cmp(&right.id))
				.then_with(|| left.uuid_str.cmp(&right.uuid_str))
		})
		.cloned()
}

// Checking for output to transaction mapping. We don't want to see active outputs without trsansaction or with cancelled transactions
// we might unCancel transaction if output was found but all mapped transactions are cancelled (user just a cheater)
fn validate_outputs_ownership(
	context_id: u32,
	client: &impl NodeClient,
	outputs: &mut HashMap<Commitment, WalletOutputInfo>,
	transactions: &mut HashMap<TxUuidPlus, WalletTxInfo>,
	session: &NodeReadSession,
) -> Result<Vec<TxLogEntry>, Error> {
	let mut duplicated_coinbase_tx_ids: HashSet<TxUuidPlus> = HashSet::new();
	for w_out in outputs.values_mut() {
		// For every output checking to how many transaction it belong as Input and Output

		// Because of Account to account transactions (any type self transactions) we can have pairs.
		// Those pairs should be processed as a single transaction, overwise it will be guarantee
		// false collision reporting
		let (in_active, in_cancelled) =
			transaction_uuid_state_counts(&w_out.tx_input_uuid, transactions);
		let (out_active, out_cancelled) =
			transaction_uuid_state_counts(&w_out.tx_output_uuid, transactions);

		// Choose which creator to keep separately from who owns the lock.
		let mut coinbase_creator_id = None;
		if out_active > 1 {
			// If it is mining transaction with a single output, we can fix that.

			let mut collided_coinbase_txs: Vec<TxUuidPlus> = Vec::new();
			for tx_uuid in &w_out.tx_output_uuid {
				if let Some(tx) = transactions.get(tx_uuid) {
					if tx.tx_log.tx_type == TxLogEntryType::ConfirmedCoinbase {
						collided_coinbase_txs.push(tx_uuid.clone());
					}
				}
			}

			if collided_coinbase_txs.len() > 1 {
				let canonical =
					canonical_coinbase_transaction(&w_out.output, &collided_coinbase_txs)
						.ok_or_else(|| {
							Error::GenericError(
								"Unable to select a canonical duplicate coinbase transaction"
									.to_owned(),
							)
						})?;
				coinbase_creator_id = Some(canonical.id);
				for tx_uuid in collided_coinbase_txs {
					if tx_uuid != canonical {
						duplicated_coinbase_tx_ids.insert(tx_uuid);
					}
				}
			} else {
				report_transaction_collision(
					context_id,
					&w_out.commit,
					&w_out.tx_output_uuid,
					&transactions,
					false,
				);
			}
		} else if w_out.output.is_coinbase && in_active > 0 && w_out.output.is_spendable() {
			// An older scan may have removed the duplicate but saved its surviving
			// creator as the lock owner. Only repair a known account-local creator.
			coinbase_creator_id = w_out.tx_output_uuid.iter().find_map(|uuid| {
				let tx = &transactions.get(uuid)?.tx_log;
				(tx.tx_type == TxLogEntryType::ConfirmedCoinbase
					&& tx.parent_key_id == w_out.output.root_key_id
					&& Some(tx.id) == w_out.output.tx_log_entry)
					.then_some(tx.id)
			});
		}

		if in_active > 1 {
			report_transaction_collision(
				context_id,
				&w_out.commit,
				&w_out.tx_input_uuid,
				&transactions,
				true,
			);
		}

		match w_out.output.status {
			OutputStatus::Locked => {
				if in_active == 0 {
					// it is not Locked, it must be active output
					w_out.output.status = if w_out.output.mmr_index.is_some() {
						OutputStatus::Unspent
					} else {
						OutputStatus::Unconfirmed
					};
					match &w_out.output.commit {
						Some(commit) => warn!(
							"Changing status for output {} from Locked to {:?}",
							commit.to_hex(),
							w_out.output.status
						),
						None => warn!(
							"Changing status for output at height {} from Locked to {:?}",
							w_out.output.height, w_out.output.status
						),
					}

					w_out.updated = true;
				}
				if out_active == 0 && out_cancelled > 0 {
					recover_first_cancelled(client, &w_out.tx_output_uuid, transactions, session)?;
				}
			}
			OutputStatus::Spent => {
				// output have to have some valid transation. User cancel all of them?
				if out_active == 0 && out_cancelled > 0 {
					recover_first_cancelled(client, &w_out.tx_output_uuid, transactions, session)?;
				}
				if in_active == 0 && in_cancelled > 0 {
					recover_first_cancelled(client, &w_out.tx_input_uuid, transactions, session)?;
				}
			}
			OutputStatus::Unconfirmed | OutputStatus::Reverted => {
				// Unconfirmed can be anything. We can delete that output
			}
			OutputStatus::Unspent => {
				// output have to have some valid transaction that created it. User cancel all of them?
				if in_active > 0 {
					// it is not Locked, it must be active output
					match &w_out.output.commit {
						Some(commit) => warn!(
							"Changing status for output {} from Unspent to Locked",
							commit.to_hex()
						),
						None => warn!(
							"Changing status for output at height {} from Unspent to Locked",
							w_out.output.height
						),
					}
					w_out.output.status = OutputStatus::Locked;
					w_out.updated = true;
				}
				if out_active == 0 && out_cancelled > 0 {
					recover_first_cancelled(client, &w_out.tx_output_uuid, transactions, session)?;
				}
			}
		}

		if let Some(creator_id) = coinbase_creator_id {
			let log_id = if w_out.output.status == OutputStatus::Locked {
				repaired_coinbase_output_log_id(transactions, w_out, creator_id)?
			} else {
				creator_id
			};
			if w_out.output.tx_log_entry != Some(log_id) {
				w_out.output.tx_log_entry = Some(log_id);
				w_out.updated = true;
			}
		}
	}

	// Keep the in-memory view consistent with the deletion set so the final
	// persistence pass cannot re-save a transaction that it just deleted.
	for w_out in outputs.values_mut() {
		w_out
			.tx_input_uuid
			.retain(|tx_uuid| !duplicated_coinbase_tx_ids.contains(tx_uuid));
		w_out
			.tx_output_uuid
			.retain(|tx_uuid| !duplicated_coinbase_tx_ids.contains(tx_uuid));
	}

	let mut duplicated_coinbase_txs = Vec::with_capacity(duplicated_coinbase_tx_ids.len());
	for tx_uuid in duplicated_coinbase_tx_ids {
		let tx_info = transactions.remove(&tx_uuid).ok_or_else(|| {
			Error::GenericError(format!(
				"Duplicate coinbase transaction disappeared before cleanup, id={} parent={}",
				tx_uuid.id, tx_uuid.parent_key_id
			))
		})?;
		duplicated_coinbase_txs.push(tx_info.tx_log);
	}
	duplicated_coinbase_txs.sort_by(|left, right| {
		left.parent_key_id
			.to_bytes()
			.cmp(&right.parent_key_id.to_bytes())
			.then_with(|| left.id.cmp(&right.id))
	});

	Ok(duplicated_coinbase_txs)
}

// Delete any unconfirmed outputs (requested by user), unlock any locked outputs and delete (cancel) associated transactions
fn delete_unconfirmed(
	outputs: &mut HashMap<Commitment, WalletOutputInfo>,
	transactions: &mut HashMap<TxUuidPlus, WalletTxInfo>,
	protected_tx_uuids: &HashSet<String>,
) -> Result<(), Error> {
	let mut transaction2cancel: HashSet<TxUuidPlus> = HashSet::new();
	// A scan may be asked to clean unrelated unconfirmed transactions. Do not
	// interpret that bulk cleanup as the user's explicit cancellation of a
	// normal transaction which is currently spending a detected replay output.
	// No marker is needed: the ordinary active sender and its input commitments
	// completely describe the reservation.
	for w_out in outputs.values_mut() {
		match w_out.output.status {
			OutputStatus::Locked => {
				if w_out
					.tx_input_uuid
					.iter()
					.any(|tx| protected_tx_uuids.contains(&tx.uuid_str))
				{
					continue;
				}
				w_out.output.status = if w_out.output.mmr_index.is_some() {
					OutputStatus::Unspent
				} else {
					OutputStatus::Unconfirmed
				};
				match &w_out.output.commit {
					Some(commit) => warn!(
						"Changing status for output {} from Locked to {:?}",
						commit.to_hex(),
						w_out.output.status
					),
					None => warn!(
						"Changing status for coin base output at height {} from Locked to {:?}",
						w_out.output.height, w_out.output.status
					),
				}

				w_out.updated = true;
				for uuid in &w_out.tx_input_uuid {
					transaction2cancel.insert(uuid.clone());
				}
			}
			OutputStatus::Unconfirmed | OutputStatus::Reverted => {
				for uuid in &w_out.tx_output_uuid {
					transaction2cancel.insert(uuid.clone());
				}
			}
			OutputStatus::Unspent | OutputStatus::Spent => (),
		}
	}

	// Cancelling non confirmed transactions without outputs (possible for SP that was never finalized)
	for (uuid, tx) in transactions.iter() {
		if protected_tx_uuids.contains(&uuid.uuid_str) {
			continue;
		}
		if tx.tx_log.tx_type == TxLogEntryType::TxReverted
			|| (!tx.updated && !tx.tx_log.confirmed && !tx.tx_log.is_cancelled())
		{
			transaction2cancel.insert(uuid.clone());
		}
	}

	for tx_uuid in &transaction2cancel {
		if protected_tx_uuids.contains(&tx_uuid.uuid_str) {
			continue;
		}
		if let Some(tx) = transactions.get_mut(tx_uuid) {
			// Output state can lag confirmed history after restoring a backup.
			// Preserve confirmed transactions even when an output selected them.
			if !tx.tx_log.confirmed && !tx.tx_log.is_cancelled() {
				// let's cancell transaction
				match tx.tx_log.tx_type {
					TxLogEntryType::TxReverted => {
						tx.tx_log.tx_type = TxLogEntryType::TxReceivedCancelled;
					}
					TxLogEntryType::TxSent => {
						tx.tx_log.tx_type = TxLogEntryType::TxSentCancelled;
					}
					TxLogEntryType::TxReceived => {
						// Note, no reverted because it is a full scan with delete flag. Reverted is not a deleted
						tx.tx_log.tx_type = TxLogEntryType::TxReceivedCancelled;
					}
					TxLogEntryType::ConfirmedCoinbase => {
						// coinbased not confirmed are filtered out. That is why there no needs to change the status
						tx.tx_log.confirmed = false;
					}
					_ => {
						return Err(Error::GenericError(format!(
							"scan::delete_unconfirmed, transaction selected for cancellation has invalid type, tx_uuid={} tx_type={:?}",
							tx_uuid.uuid_str, tx.tx_log.tx_type
						)));
					}
				}
				tx.updated = true;
				warn!("Cancelling transaction {}", tx_uuid.uuid_str);
			}
		}
	}
	Ok(())
}

#[derive(Default)]
struct OutputConsistencyEvidence {
	has_confirmed_reference: bool,
	has_unconfirmed_output_reference: bool,
}

fn collect_output_consistency_evidence<'a>(
	transactions: impl IntoIterator<Item = &'a WalletTxInfo>,
) -> HashMap<&'a Commitment, OutputConsistencyEvidence> {
	let mut evidence_by_commit: HashMap<&Commitment, OutputConsistencyEvidence> = HashMap::new();

	for tx_info in transactions {
		if tx_info.tx_log.is_cancelled_reverted() {
			continue;
		}

		if tx_info.tx_log.confirmed {
			for commit in tx_info.input_ids().chain(tx_info.output_ids()) {
				evidence_by_commit
					.entry(commit)
					.or_default()
					.has_confirmed_reference = true;
			}
		} else {
			for commit in tx_info.output_ids() {
				evidence_by_commit
					.entry(commit)
					.or_default()
					.has_unconfirmed_output_reference = true;
			}
		}
	}

	evidence_by_commit
}

// Reconcile each output after validating the transaction and its kernel.
fn validate_consistancy(
	outputs: &mut HashMap<Commitment, WalletOutputInfo>,
	transactions: &HashMap<TxUuidPlus, WalletTxInfo>,
) {
	// A commitment can occur in multiple logs. Reconcile it once so a confirmed
	// reference takes precedence regardless of iteration order.
	for (commit, evidence) in collect_output_consistency_evidence(transactions.values()) {
		if let Some(out) = outputs.get_mut(commit) {
			if evidence.has_confirmed_reference
				&& (out.output.status == OutputStatus::Unconfirmed
					|| out.output.status == OutputStatus::Reverted)
			{
				out.output.status = OutputStatus::Spent;
				out.updated = true;
			} else if !evidence.has_confirmed_reference
				&& evidence.has_unconfirmed_output_reference
				&& out.output.status == OutputStatus::Spent
			{
				// A repaired receive may be the only reason this output looked
				// spent. With no confirmed reference left, Reverted displays
				// zero confirmations and keeps the output out of coin selection.
				out.output.status = OutputStatus::Reverted;
				out.updated = true;
			}
		}
	}
}

fn can_archive_unchanged_transaction(
	tx: &WalletTxInfo,
	outputs: &HashMap<Commitment, WalletOutputInfo>,
	tx_time_to_archive: &chrono::DateTime<Utc>,
	archive_height: u64,
) -> bool {
	// Before locking, a pending send can have a signing context but no
	// commitments. It must remain available for finalization or cancellation.
	if tx.tx_log.is_pending() {
		return false;
	}

	let below_archive_horizon = if tx.tx_log.output_height == 0 {
		&tx.tx_log.creation_ts < tx_time_to_archive
	} else {
		tx.tx_log.output_height < archive_height
	};

	if !below_archive_horizon || tx.output_ids().any(|commit| outputs.contains_key(commit)) {
		return false;
	}

	// A cancelled/reverted transaction no longer reserves its former inputs.
	// Every other input relationship must disappear from the live namespace
	// before the transaction can move out of the mutable scan set.
	tx.tx_log.is_cancelled_reverted() || tx.input_ids().all(|commit| !outputs.contains_key(commit))
}

// Bound copy-on-write pressure so Store::batch_write can grow LMDB between
// commits. Each item must be one atomic, repeatable repair; closures must only
// stage database changes, not mutate the in-memory scan or publish transactions.
// Return whether an item staged writes so unchanged chunks need no commit.
fn apply_scan_updates<'a, T: ?Sized, C, K, I, F>(
	wallet: &mut T,
	secp: &Secp256k1,
	keychain_mask: Option<&SecretKey>,
	session: &NodeReadSession,
	updates: I,
	mut apply: F,
) -> Result<(), Error>
where
	T: WalletBackend<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
	I: IntoIterator,
	F: FnMut(&mut dyn WalletOutputBatch<K>, &I::Item) -> Result<bool, Error>,
{
	let client = wallet.w2n_client().clone();
	let context_id = wallet.get_context_id();
	let mut updates = updates.into_iter();
	loop {
		let chunk: Vec<I::Item> = updates.by_ref().take(64).collect();
		if chunk.is_empty() {
			break;
		}
		let mut start = 0;
		let mut batch_size = chunk.len();
		while start < chunk.len() {
			if is_scan_interrupted(context_id) {
				return Err(Error::Interrupted);
			}
			let end = start + batch_size.min(chunk.len() - start);
			let result = (|| {
				let mut batch = wallet.batch(secp, keychain_mask)?;
				let mut changed = false;
				for update in &chunk[start..end] {
					changed |= apply(&mut *batch, update)?;
				}
				if changed {
					session.verify_anchor(&client, "Wallet scan storage batch")?;
					batch.commit()?;
				}
				Ok(())
			})();
			match result {
				Err(Error::DatabaseMapFull) if end - start > 1 => {
					// The failed transaction and its archive copies were discarded.
					// Retry only that uncommitted range; a smaller successful commit
					// lets the store observe growth and resize the next batch.
					batch_size = (end - start).div_ceil(2);
					warn!(
						"Scan storage batch reached LMDB map limit; retrying with {} records",
						batch_size
					);
				}
				result => {
					result?;
					start = end;
				}
			}
		}
	}
	Ok(())
}

// Apply last data updates and saving the data into DB.
fn store_transactions_outputs<'a, T: ?Sized, C, K>(
	wallet: &mut T,
	secp: &Secp256k1,
	keychain_mask: Option<&SecretKey>,
	chain_outs: &[OutputResult],
	outputs: &mut HashMap<Commitment, WalletOutputInfo>,
	tip_height: u64, // tip
	transactions: &HashMap<TxUuidPlus, WalletTxInfo>,
	duplicated_coinbase_txs: &[TxLogEntry],
	archive_height: u64,
	session: &NodeReadSession,
) -> Result<(), Error>
where
	T: WalletBackend<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	let node_client = wallet.w2n_client().clone();
	let archive_reference_time = Utc::now();
	let tx_time_to_archive = archive_reference_time
		.checked_sub_signed(TX_ARCHIVE_AGE)
		.ok_or_else(|| {
			Error::DataOverflow(format!(
				"scan::store_transactions_outputs, transaction archive time overflow, reference_time={} archive_age_seconds={}",
				archive_reference_time, TX_ARCHIVE_AGE.num_seconds()
			))
		})?;

	// Slate based Transacitons
	apply_scan_updates(
		wallet,
		secp,
		keychain_mask,
		session,
		transactions.values(),
		|batch, tx| {
			if tx.updated {
				batch.save_tx_log_entry(tx.tx_log.clone(), &tx.tx_log.parent_key_id)?;
			} else if can_archive_unchanged_transaction(
				tx,
				outputs,
				&tx_time_to_archive,
				archive_height,
			) {
				batch.archive_transaction(&tx.tx_log)?;
			} else {
				return Ok(false);
			}
			Ok(true)
		},
	)?;

	// Restored outputs have already been saved. A stale record at the same
	// physical key must never overwrite or delete that proof-derived replacement.
	let mut chain_slots: HashMap<(Identifier, Option<u64>), Commitment> = outputs
		.values()
		.filter(|out| out.at_chain == Some(true))
		.map(|out| {
			(
				(out.output.key_id.clone(), out.output.mmr_index),
				out.commit,
			)
		})
		.collect();
	chain_slots.extend(chain_outs.iter().map(|out| {
		(
			(out.key_id.clone(), Some(out.mmr_index)),
			out.commit.commitment(),
		)
	}));
	// Choose deletions before saving updates: changing an absent coinbase's
	// status during this scan must not postpone its removal until the next scan.
	let mut remove = HashSet::new();
	let mut expired = HashSet::new();
	for (commit, out) in outputs.iter() {
		let key = (out.output.key_id.clone(), out.output.mmr_index);
		if chain_slots
			.get(&key)
			.is_some_and(|chain_commit| chain_commit != commit)
		{
			remove.insert(*commit);
			continue;
		}
		let confirmed_spend = out
			.tx_input_uuid
			.iter()
			.any(|uuid| transactions.get(uuid).is_some_and(|tx| tx.tx_log.confirmed));
		let expired_coinbase = out.output.is_coinbase
			&& out.at_chain == Some(false)
			&& out.output.height <= tip_height
			&& !confirmed_spend
			&& (out.output.mmr_index.is_none()
				|| matches!(
					out.output.status,
					OutputStatus::Unconfirmed | OutputStatus::Reverted
				));
		if expired_coinbase {
			debug!(
				"Deleting expired coinbase {} at height {}",
				commit.to_hex(),
				out.output.height
			);
			expired.insert(*commit);
			remove.insert(*commit);
		}
	}
	// Save Slate Outputs to DB
	apply_scan_updates(
		wallet,
		secp,
		keychain_mask,
		session,
		outputs.values(),
		|batch, output| {
			let mut changed = false;
			let out = *output;
			let current_key = (&out.output.key_id, out.output.mmr_index);
			for stored in &out.stored_outputs {
				let key = (stored.key_id.clone(), stored.mmr_index);
				if chain_slots
					.get(&key)
					.is_some_and(|commit| commit != &out.commit)
					|| (&stored.key_id, stored.mmr_index) == current_key
				{
					continue;
				}
				if stored.mmr_index.is_none() {
					// The same commitment now has an indexed record. Drop its old key.
					batch.delete(&stored.key_id, &stored.mmr_index)?;
				} else {
					// Other indexed positions are history, not additional spendable coins.
					let mut history = stored.clone();
					history.status = match history.status {
						OutputStatus::Unspent => OutputStatus::Reverted,
						OutputStatus::Locked => OutputStatus::Spent,
						other => other,
					};
					if out.at_chain == Some(true) && out.output.mmr_index.is_some() {
						// A confirmed current position supersedes this copy. Keep its
						// history outside the active table so it cannot inflate balances.
						batch.archive_output(&history)?;
					} else {
						batch.save(history)?;
					}
				}
				changed = true;
			}
			if expired.contains(&output.commit) {
				batch.delete(&output.output.key_id, &output.output.mmr_index)?;
				return Ok(true);
			}
			if remove.contains(&output.commit) {
				return Ok(changed);
			}
			if output.updated {
				batch.save(output.output.clone())?;
				changed = true;
			} else if output.is_orphan_output() && !output.output.is_coinbase {
				// Unconfirmed without any transactions must be deleted as well
				warn!(
					"Deleting unconfirmed Output not mapped to any transaction. Commit: {}",
					output.commit.to_hex()
				);
				batch.delete(&output.output.key_id, &output.output.mmr_index)?;
				changed = true;
			} else if !output.updated
				&& !output.output.is_spendable()
				&& output.output.height < archive_height
			{
				// Archiving very old spent output can go into archive
				// we can move only not updated outputs...
				match output.output.status {
					OutputStatus::Spent => {
						// Height needs to come from the transactions. That is the only source of truth
						let mut need_wait = false;
						for tx_id in &output.tx_input_uuid {
							if let Some(tx) = transactions.get(tx_id) {
								if tx.tx_log.output_height != 0
									&& tx.tx_log.output_height >= archive_height
								{
									need_wait = true;
									break;
								}
							}
						}
						if !need_wait {
							batch.archive_output(&output.output)?;
							changed = true;
						}
					}
					OutputStatus::Reverted | OutputStatus::Unconfirmed => {
						// check if transactions are not confirmed and not concelled, then we can archive such output
						let mut need_wait = false;
						for tx_id in &output.tx_output_uuid {
							if let Some(tx) = transactions.get(tx_id) {
								if tx.tx_log.tx_type == TxLogEntryType::TxReceived
									|| tx.tx_log.tx_type == TxLogEntryType::TxSent
								{
									need_wait = true;
									break;
								}
							}
						}
						if !need_wait {
							batch.archive_output(&output.output)?;
							changed = true;
						}
					}
					_ => {}
				}
			}
			Ok(changed)
		},
	)?;
	for commit in remove {
		outputs.remove(&commit);
	}

	// It is very normal that Wallet has outputs without Transactions.
	// It is a coinbase transactions. Let's create coinbase transactions if they don't exist yet
	// See what updater::apply_api_outputs does
	for w_out in outputs.values_mut() {
		// coinbase non spendable MUST be ignored for mining case. For every coinbase call new commit is created.
		if w_out.output.is_coinbase
			&& w_out.output.is_spendable()
			&& w_out.tx_output_uuid.is_empty()
		{
			if is_scan_interrupted(wallet.get_context_id()) {
				return Err(Error::Interrupted);
			}
			let mut batch = wallet.batch(secp, keychain_mask)?;
			let parent_key_id = &w_out.output.root_key_id; // it is Account Key ID.

			let log_id = batch.next_tx_log_id(parent_key_id)?;
			let output_log_id = repaired_coinbase_output_log_id(transactions, w_out, log_id)?;
			let mut t = TxLogEntry::new(
				parent_key_id.clone(),
				TxLogEntryType::ConfirmedCoinbase,
				log_id,
			);
			t.confirmed = true;
			// output_height must be assigned before the header lookup:
			// TxLogEntry::new initializes it to zero, so looking the header up
			// first would stamp the transaction with the genesis block time.
			t.output_height = w_out.output.height;
			t.amount_credited = w_out.output.value;
			t.amount_debited = 0;
			t.num_outputs = 1;
			let hdr_info = node_client.get_header_info(t.output_height).map_err(|e| {
				Error::Node(format!(
					"Wallet output storage failed to read header at height {}: {}",
					t.output_height, e
				))
			})?;
			session.ensure_connection(&node_client, "Wallet output storage")?;
			t.update_confirmation_ts(hdr_info.confirmed_time)?;
			// calculate kernel excess for coinbase
			secp.validate_commitment(&w_out.commit)?;
			let over_commit = secp.commit_value(w_out.output.value)?;
			t.output_commits = vec![w_out.commit];
			let excess = secp.commit_sum(vec![w_out.commit], vec![over_commit])?;
			t.kernel_excess = Some(excess);
			t.kernel_lookup_min_height = Some(w_out.output.height);
			w_out.output.tx_log_entry = Some(output_log_id);

			batch.save_tx_log_entry(t, parent_key_id)?;
			batch.save(w_out.output.clone())?;
			session.verify_anchor(&node_client, "Wallet coinbase repair")?;
			batch.commit()?;
		}
	}

	// Relink outputs before deleting duplicate transaction records. A failure
	// between batches may leave redundant history, never a dangling output ID.
	apply_scan_updates(
		wallet,
		secp,
		keychain_mask,
		session,
		duplicated_coinbase_txs,
		|batch, transaction| {
			batch.delete_tx_log_entry(transaction.id, &transaction.parent_key_id)?;
			Ok(true)
		},
	)?;
	session.verify_anchor(&node_client, "Wallet output storage")?;

	Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NonKernelTransactionEvidence {
	Confirmed,
	Unconfirmed,
	Unknown,
}

fn non_kernel_transaction_evidence(
	tx_info: &WalletTxInfo,
	outputs: &HashMap<Commitment, WalletOutputInfo>,
	replay_candidate_commits: &HashSet<&Commitment>,
) -> NonKernelTransactionEvidence {
	// A mapped input which is currently in the UTXO set proves that this
	// transaction is not its current spender. Known replay candidates are the
	// exception: their earlier spending transaction deliberately remains the
	// history proof used to create protection when no active spend exists.
	let has_live_non_replay_input = tx_info.input_ids().any(|commit| {
		!replay_candidate_commits.contains(commit)
			&& outputs
				.get(commit)
				.is_some_and(|output| output.at_chain == Some(true))
	});
	if has_live_non_replay_input {
		return NonKernelTransactionEvidence::Unconfirmed;
	}

	// Only current-chain presence is positive confirmation evidence. In
	// particular, a stale Spent or Locked status must not newly confirm a legacy
	// transaction whose kernel is unavailable.
	let has_live_output = tx_info.output_ids().any(|commit| {
		outputs
			.get(commit)
			.is_some_and(|output| output.at_chain == Some(true))
	});
	if has_live_output {
		return NonKernelTransactionEvidence::Confirmed;
	}

	let has_unconfirmed_output = tx_info.output_ids().any(|commit| {
		outputs.get(commit).is_some_and(|output| {
			matches!(
				output.output.status,
				OutputStatus::Unconfirmed | OutputStatus::Reverted
			)
		})
	});
	if has_unconfirmed_output {
		NonKernelTransactionEvidence::Unconfirmed
	} else {
		NonKernelTransactionEvidence::Unknown
	}
}

fn update_non_kernel_transaction(
	client: &impl NodeClient,
	tx_info: &mut WalletTxInfo,
	outputs: &HashMap<Commitment, WalletOutputInfo>,
	replay_candidate_commits: &HashSet<&Commitment>,
	session: &NodeReadSession,
) -> Result<(), Error> {
	// A live receipt supplies its own confirmation height even with incomplete local history.
	if tx_info.tx_log.kernel_excess.is_none() {
		match non_kernel_transaction_evidence(tx_info, outputs, replay_candidate_commits) {
			NonKernelTransactionEvidence::Confirmed => {
				if tx_info.tx_log.is_cancelled_reverted() {
					tx_info.tx_log.uncancel_unrevert();
					tx_info.updated = true;
				}
				if !tx_info.tx_log.confirmed {
					let height = tx_info
						.observed_receive_height
						.unwrap_or(tx_info.tx_log.output_height);
					tx_info.confirm_at_height(
						client,
						height,
						session,
						"Wallet legacy transaction validation",
					)?;
				}
			}
			NonKernelTransactionEvidence::Unconfirmed => {
				if tx_info.tx_log.confirmed {
					tx_info.tx_log.confirmed = false;
					tx_info.updated = true;
				}
			}
			NonKernelTransactionEvidence::Unknown => {}
		}
	}
	Ok(())
}

// restore labels, account paths and child derivation indices
fn next_restore_account_label(
	existing_labels: &mut HashSet<String>,
	account_index: &mut usize,
) -> Result<String, Error> {
	loop {
		let label = format!("account_{}", account_index);
		*account_index = account_index.checked_add(1).ok_or_else(|| {
			Error::DataOverflow(format!(
				"scan::next_restore_account_label, restored account index overflow, account_index={} increment=1",
				account_index
			))
		})?;
		if existing_labels.insert(label.clone()) {
			return Ok(label);
		}
	}
}

fn restore_labels<'a, T: ?Sized, C, K>(
	wallet: &mut T,
	secp: &Secp256k1,
	keychain_mask: Option<&SecretKey>,
	found_parents: &HashMap<Identifier, u32>,
) -> Result<(), Error>
where
	T: WalletBackend<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	let accounts: Vec<AcctPathMapping> = wallet.acct_path_iter()?.collect();
	let account_paths: HashSet<Identifier> = accounts
		.iter()
		.map(|mapping| mapping.path.clone())
		.collect();
	let mut account_labels: HashSet<String> = accounts
		.iter()
		.map(|mapping| mapping.label.clone())
		.collect();
	let mut acct_index = accounts.len();
	for (path, max_child_index) in found_parents.iter() {
		// Only restore paths that don't exist
		if !account_paths.contains(path) {
			let label = next_restore_account_label(&mut account_labels, &mut acct_index)?;
			warn!("Setting account {} at path {}", label, path);
			keys::set_acct_path(wallet, secp, keychain_mask, &label, path)?;
		}
		let current_child_index = wallet.current_child_index(&path)?;
		if *max_child_index >= current_child_index {
			let mut batch = wallet.batch(secp, keychain_mask)?;
			let next_child_index = max_child_index.checked_add(1).ok_or_else(|| {
				Error::DataOverflow(format!(
					"scan::restore_labels, restored child index overflow, max_child_index={} increment=1",
					max_child_index
				))
			})?;
			debug!("Next child for account {} is {}", path, next_child_index);
			batch.save_child_index(path, next_child_index)?;
			batch.commit()?;
		}
	}

	Ok(())
}

// Report to user about transactions that point to the same output.
fn report_transaction_collision(
	context_id: u32,
	commit: &Commitment,
	tx_uuid: &HashSet<TxUuidPlus>,
	transactions: &HashMap<TxUuidPlus, WalletTxInfo>,
	inputs: bool,
) {
	// We don't want to report collision for old transactions. Migration could be a reason. Those messages
	// are aknowledged and users didn't recreate the wallet to get rid of them.
	// 4-5 month from now transaction should be valid. Expected that all users are migrated the wallet by that time
	let height_limit = if global::is_mainnet(context_id) {
		450_000
	} else {
		500_000
	};

	let countable_txs = tx_uuid
		.iter()
		.map(|tx_uuid| transactions.get(tx_uuid))
		.filter(|wtx| {
			wtx.map(|tx| tx.tx_log.output_height > height_limit)
				.unwrap_or(false)
		})
		.count();

	if countable_txs == 0 {
		// No report for legacy transactions.
		return;
	}

	let mut cancelled_tx = String::new();
	tx_uuid
		.iter()
		.filter_map(|tx_uuid| transactions.get(tx_uuid))
		.filter(|wtx| !wtx.tx_log.is_cancelled_reverted())
		.for_each(|wtx| {
			if !cancelled_tx.is_empty() {
				cancelled_tx.push_str(", ");
			}
			cancelled_tx.push_str(&format!("{}", wtx.tx_uuid.uuid_str));
		});

	let inputs = if inputs { "inputs" } else { "outputs" };

	// Do not emit this through the scan status callback. A persistent collision is
	// rediscovered on every scan update, so it would repeatedly show a noisy,
	// non-actionable warning to the user. A regular log warning is sufficient.
	warn!(
		"We detected transaction collision on {} {} for transactions with Id {}",
		inputs,
		commit.to_hex(),
		cancelled_tx
	);
}

// By some reasons output exist but all related transactions are cancelled. Let's activate one of them
// Note! There is no analisys what transaction to activate. As a result that can trigger the transaction collision.
// We don't want to implement complicated algorithm to handle that. User suppose to be sane and not cancell transactions without reason.
fn recover_first_cancelled(
	client: &impl NodeClient,
	tx_uuid: &HashSet<TxUuidPlus>,
	transactions: &mut HashMap<TxUuidPlus, WalletTxInfo>,
	session: &NodeReadSession,
) -> Result<(), Error> {
	// let's revert first non cancelled
	for uuid in tx_uuid {
		if let Some(wtx) = transactions.get_mut(uuid) {
			if wtx.tx_log.is_cancelled_reverted() {
				let prev_tx_state = wtx.tx_log.tx_type.clone();
				wtx.tx_log.tx_type = match wtx.tx_log.tx_type {
					TxLogEntryType::TxReceivedCancelled | TxLogEntryType::TxReverted => {
						wtx.tx_log.reverted_after = None;
						TxLogEntryType::TxReceived
					}
					TxLogEntryType::TxSentCancelled => TxLogEntryType::TxSent,
					_ => {
						return Err(Error::GenericError(
							"Expected a cancelled transaction while recovering wallet state"
								.to_string(),
						));
					}
				};
				let height = wtx
					.observed_receive_height
					.unwrap_or(wtx.tx_log.output_height);
				wtx.confirm_at_height(
					client,
					height,
					session,
					"Wallet cancelled transaction recovery",
				)?;
				warn!(
					"Changing transaction {} state from {:?} to {:?}",
					wtx.tx_uuid.uuid_str, prev_tx_state, wtx.tx_log.tx_type
				);

				break;
			}
		}
	}
	Ok(())
}

/// Create a normal self-send from an exact set of wallet outputs. The full
/// input amount includes the fee, so the transaction has one receiver output
/// and no change. Persist it before posting so a node error leaves a visible,
/// locked transaction that can be reposted or cancelled through normal APIs.
pub(crate) fn self_spend_selected_outputs<'a, T: ?Sized, C, K>(
	wallet: &mut T,
	secp: &mut Secp256k1,
	keychain_mask: Option<&SecretKey>,
	amount: u64,
	output_vec: HashSet<String>,
	address: Option<String>,
) -> Result<(), Error>
where
	T: WalletBackend<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	if output_vec.is_empty() {
		return Err(Error::GenericError(
			"scan::self_spend_selected_outputs, at least one output is required".to_owned(),
		));
	}

	let context_id = wallet.get_context_id();
	let args = InitTxArgs {
		src_acct_name: address.clone(),
		amount,
		amount_includes_fee: Some(true),
		minimum_confirmations: 0,
		max_outputs: 500,
		num_change_outputs: 1,
		selection_strategy_is_use_all: true,
		outputs: Some(output_vec),
		ttl_blocks: None,
		..Default::default()
	};

	let mut tx_session_send = TxSession::new();
	let mut tx_session_receive = TxSession::new();
	let mut slate;
	{
		//send
		slate = owner::init_send_tx(
			wallet,
			secp,
			keychain_mask,
			&mut Some(&mut tx_session_send),
			&args,
			#[cfg(feature = "test-support")]
			false,
			1,
		)?;
		//receiver
		let mut dest_account_name: Option<String> = None;
		if let Some(address) = &address {
			dest_account_name = Some(address.clone());
		}
		slate = foreign::receive_tx(
			wallet,
			secp,
			keychain_mask,
			&mut tx_session_receive,
			&slate,
			address.clone(),
			None,
			None,
			&dest_account_name,
			None,
			#[cfg(feature = "test-support")]
			false,
			false,
		)?
		.0;
		owner::tx_lock_outputs(
			wallet,
			secp,
			keychain_mask,
			&mut Some(&mut tx_session_send),
			&slate,
			address,
			0,
			#[cfg(feature = "test-support")]
			false,
		)?;
		slate = owner::finalize_tx(
			wallet,
			secp,
			keychain_mask,
			&mut Some(&mut tx_session_send),
			&slate,
			false,
			#[cfg(feature = "test-support")]
			false,
			false,
			None,
			None,
		)?
		.0;
	}
	let client = {
		// Test keychain mask, to keep API consistent
		let _ = wallet.keychain(secp, keychain_mask)?;
		wallet.w2n_client().clone()
	};

	if tx_session_send.get_context_participant().is_some()
		|| tx_session_receive.get_context_participant().is_some()
	{
		return Err(Error::GenericError(
			"scan::self_spend_selected_outputs, transaction session participant was already initialized"
				.to_string(),
		));
	}

	let transaction = slate.tx_or_err()?.clone();

	// The transaction is finalized and both private contexts were cleared. Save
	// the normal transaction and its locks before its first node submission.
	let mut batch = wallet.batch(secp, keychain_mask)?;
	tx_session_send.save_tx_data_into_batch(&mut *batch, secp, &slate.id)?;
	tx_session_receive.save_tx_data_into_batch(&mut *batch, secp, &slate.id)?;
	batch.commit()?;
	owner::post_tx(context_id, &client, &transaction, false)?;

	Ok(())
}

#[cfg(test)]
mod scan_consistency_tests {
	use super::*;
	use crate::NodeHeaderLink;
	use mwc_wallet_util::mwc_core::global::ChainTypes;
	use mwc_wallet_util::mwc_crates::secp::ContextFlag;
	use mwc_wallet_util::mwc_keychain::{ExtKeychain, ViewKey};
	use mwc_wallet_util::mwc_node_workflow::context::{allocate_new_context, release_context};

	#[test]
	fn interrupt_scan_accepts_allocated_and_rejects_released_context() {
		let context_id = allocate_new_context(
			ChainTypes::AutomatedTesting,
			Some(global::DEFAULT_ACCEPT_FEE_BASE),
			Some(true),
		)
		.expect("a test context should be allocated");

		let interrupt_result = interrupt_scan(context_id);
		let was_interrupted = is_scan_interrupted(context_id);
		release_interrupt_scan(context_id);
		let release_result = release_context(context_id);
		let released_interrupt_result = interrupt_scan(context_id);
		let released_was_interrupted = is_scan_interrupted(context_id);

		assert!(
			interrupt_result.is_ok(),
			"an allocated context should be interruptible: {:?}",
			interrupt_result
		);
		assert!(was_interrupted);
		assert!(
			release_result.is_ok(),
			"the test context should be released: {:?}",
			release_result
		);
		assert!(released_interrupt_result.is_err());
		assert!(!released_was_interrupted);
	}

	#[test]
	fn interrupt_scan_rejects_out_of_range_context() {
		let context_id = u32::MAX;
		release_interrupt_scan(context_id);

		assert!(interrupt_scan(context_id).is_err());
		assert!(!is_scan_interrupted(context_id));
	}

	#[test]
	fn scan_reuses_workers_across_pages_and_preserves_order() -> Result<(), Error> {
		let mut secp = Secp256k1::with_caps(ContextFlag::Commit)?;
		let context_id = allocate_new_context(ChainTypes::Floonet, None, None)
			.map_err(|e| Error::GenericError(e.to_string()))?;
		let caller = std::thread::current().id();
		let template = node_output(1, 0);
		let page = |size: usize| {
			let mut outputs = vec![template; size];
			for (index, output) in outputs.iter_mut().enumerate() {
				output.4 = index as u64;
			}
			outputs
		};
		let result = with_output_workers(
			&mut secp,
			context_id,
			3,
			|_, chunk| {
				assert_eq!(global::get_chain_type(context_id), ChainTypes::Floonet);
				Ok((std::thread::current().id(), chunk[0].4, chunk.len()))
			},
			|process| {
				let first = process(page(128))?;
				let a = first[0].0;
				let b = first[1].0;
				assert_ne!(a, b);
				assert_ne!(caller, a);
				assert_eq!(first, vec![(a, 0, 64), (b, 64, 64)]);
				assert_eq!(process(page(1))?, vec![(caller, 0, 1)]);
				let larger = process(page(193))?;
				let c = larger[2].0;
				assert_ne!(a, c);
				assert_ne!(b, c);
				assert_eq!(larger, vec![(a, 0, 65), (b, 65, 65), (c, 130, 63)]);
				assert_eq!(process(page(128))?, first);
				Ok(())
			},
		);
		release_context(context_id).map_err(|e| Error::GenericError(e.to_string()))?;
		result
	}

	#[test]
	fn scan_returns_the_original_worker_error_on_a_later_page() -> Result<(), Error> {
		let mut secp = Secp256k1::with_caps(ContextFlag::Commit)?;
		let context_id = allocate_new_context(ChainTypes::Floonet, None, None)
			.map_err(|e| Error::GenericError(e.to_string()))?;
		let mut page = vec![node_output(1, 0); 128];
		let result = with_output_workers(
			&mut secp,
			context_id,
			2,
			|_, chunk| {
				if chunk[0].4 == 1 {
					return Err(Error::Interrupted);
				}
				Ok(chunk.len())
			},
			|process| {
				assert_eq!(process(page.clone())?, vec![64, 64]);
				page[64].4 = 1;
				process(page)
			},
		);
		release_context(context_id).map_err(|e| Error::GenericError(e.to_string()))?;
		assert!(matches!(result, Err(Error::Interrupted)));
		Ok(())
	}

	#[test]
	fn parallel_output_scans_match_serial_and_reject_corrupt_matches() -> Result<(), Error> {
		let context_id = allocate_new_context(ChainTypes::Floonet, None, None)
			.map_err(|e| Error::GenericError(e.to_string()))?;
		let result = (|| {
			let mut secp = Secp256k1::with_caps(ContextFlag::Commit)?;
			let keychain = ExtKeychain::from_seed(&secp, &[41; 32], true)?;
			let other = ExtKeychain::from_seed(&secp, &[42; 32], true)?;
			let builder = proof::ProofBuilder::new(&secp, &keychain)?;
			let other_builder = proof::ProofBuilder::new(&secp, &other)?;
			let mut templates = Vec::new();
			for (i, owner, proof_builder, switch) in [
				(
					1,
					&keychain,
					&builder as &dyn proof::ProofBuild,
					SwitchCommitmentType::Regular,
				),
				(
					2,
					&other,
					&other_builder as &dyn proof::ProofBuild,
					SwitchCommitmentType::Regular,
				),
				(
					3,
					&keychain,
					&builder as &dyn proof::ProofBuild,
					SwitchCommitmentType::Regular,
				),
				(
					4,
					&keychain,
					&builder as &dyn proof::ProofBuild,
					SwitchCommitmentType::None,
				),
			] {
				let id = ExtKeychain::derive_key_id(3, 0, 0, i, 0)?;
				let amount = u64::from(i) * 10;
				let commit = owner.commit(&secp, amount, &id, switch)?;
				let blind = owner.derive_key(&secp, amount, &id, switch)?;
				let rewind_nonce = proof_builder.rewind_nonce(&secp, &commit)?;
				let private_nonce = proof_builder.private_nonce(&secp, &commit, &id)?;
				let message = proof_builder.proof_message(&secp, &id, switch)?;
				let rangeproof = secp.bullet_proof(
					amount,
					blind,
					rewind_nonce,
					private_nonce,
					None,
					Some(message),
				)?;
				templates.push((commit.try_into()?, rangeproof, false, 1, 0));
			}
			let replay_id = ExtKeychain::derive_key_id(3, 0, 0, 5, 0)?;
			let (replay_commit, replay_proof) =
				proof::height_tagged_rangeproof(&mut secp, &keychain, &builder, 50, &replay_id, 1)?;
			templates.push((
				replay_commit.try_into()?,
				replay_proof,
				false,
				REPLAY_HEIGHT_GAP + 2,
				0,
			));
			let mut outputs: Vec<NodeOutput> = (0..320)
				.map(|i| {
					let mut output = templates[i % templates.len()];
					output.4 = i as u64 + 1;
					output
				})
				.collect();
			let serial = identify_utxo_outputs_serial(
				&mut secp, context_id, &keychain, &outputs, None, true, 0,
			)?;
			let parallel = identify_utxo_outputs(
				&mut secp,
				context_id,
				&keychain,
				outputs.clone(),
				None,
				true,
				0,
			)?;
			let summarize = |results: &[OutputResult]| {
				results
					.iter()
					.map(|out| {
						(
							out.commit,
							out.key_id.clone(),
							out.n_child,
							out.mmr_index,
							out.value,
							out.height,
							out.lock_height,
							out.is_coinbase,
						)
					})
					.collect::<Vec<_>>()
			};
			assert_eq!(serial.0.len(), 128);
			assert_eq!(serial.1.len(), 64);
			assert_eq!(summarize(&serial.0), summarize(&parallel.0));
			assert_eq!(summarize(&serial.1), summarize(&parallel.1));

			let rewind_hash = ViewKey::rewind_hash(&secp, keychain.public_root_key(&secp)?)?;
			let rewind_hash = Zeroizing::new(
				rewind_hash
					.as_slice()
					.try_into()
					.expect("rewind hash must contain 32 bytes"),
			);
			let mut view_outputs = outputs.clone();
			view_outputs[0].2 = true;
			let scan_view = |secp: &mut Secp256k1, chunk: &[NodeOutput]| {
				identify_rewind_hash_outputs_serial(secp, context_id, &rewind_hash, chunk)
			};
			let serial_view = scan_view(&mut secp, &view_outputs)?;
			let parallel_view: Vec<ViewWalletOutputResult> =
				process_output_chunks(&mut secp, context_id, view_outputs, scan_view)?
					.into_iter()
					.flatten()
					.collect();
			let summarize_view = |results: &[ViewWalletOutputResult]| {
				results
					.iter()
					.map(|out| {
						(
							out.commit.clone(),
							out.mmr_index,
							out.value,
							out.height,
							out.lock_height,
							out.is_coinbase,
						)
					})
					.collect::<Vec<_>>()
			};
			// View scans include both switch types and height-tagged matches.
			assert_eq!(serial_view.len(), 256);
			assert_eq!(parallel_view.iter().map(|out| out.value).sum::<u64>(), 8320);
			assert_eq!(
				parallel_view[0].lock_height,
				1 + global::coinbase_maturity(context_id)
			);
			assert_eq!(summarize_view(&serial_view), summarize_view(&parallel_view));

			// A nonmatching proof is skipped without verification in both scans.
			outputs[201].1.proof[31] ^= 1;
			let skipped = identify_utxo_outputs(
				&mut secp,
				context_id,
				&keychain,
				outputs.clone(),
				None,
				true,
				0,
			)?;
			assert_eq!(summarize(&skipped.0), summarize(&serial.0));
			assert_eq!(summarize(&skipped.1), summarize(&serial.1));
			let mut skipped_view = outputs.clone();
			skipped_view[0].2 = true;
			assert_eq!(
				summarize_view(&scan_view(&mut secp, &skipped_view)?),
				summarize_view(&serial_view)
			);

			// Truncated proofs must fail even when the viewing key does not match.
			let mut truncated = templates[1];
			let last_byte = secp::constants::SINGLE_BULLET_PROOF_SIZE - 1;
			truncated.1 = pedersen::RangeProof::from_bytes(&truncated.1.proof[..last_byte])?;
			assert!(matches!(
				scan_view(&mut secp, &[truncated]),
				Err(Error::Secp(_))
			));
			assert!(matches!(
				identify_utxo_outputs_serial(
					&mut secp,
					context_id,
					&keychain,
					&[truncated],
					None,
					false,
					0
				),
				Err(Error::Secp(_))
			));

			// A matching proof that rewinds but fails verification in a later
			// worker must abort the scan without returning partial results.
			outputs[200].1.proof[last_byte] ^= 1;
			assert!(matches!(
				process_output_chunks(&mut secp, context_id, outputs.clone(), scan_view),
				Err(Error::Secp(_))
			));
			assert!(matches!(
				identify_utxo_outputs(
					&mut secp,
					context_id,
					&keychain,
					outputs.clone(),
					None,
					false,
					0
				),
				Err(Error::Secp(_))
			));
			interrupt_scan(context_id)?;
			assert!(matches!(
				process_output_chunks(&mut secp, context_id, outputs.clone(), scan_view),
				Err(Error::Interrupted)
			));
			assert!(matches!(
				identify_utxo_outputs(&mut secp, context_id, &keychain, outputs, None, false, 0),
				Err(Error::Interrupted)
			));
			release_interrupt_scan(context_id);
			Ok(())
		})();
		release_interrupt_scan(context_id);
		release_context(context_id).map_err(|e| Error::GenericError(e.to_string()))?;
		result
	}

	#[test]
	fn identify_utxo_outputs_skips_unsupported_switch_and_continues() -> Result<(), Error> {
		let context_id = allocate_new_context(
			ChainTypes::AutomatedTesting,
			Some(global::DEFAULT_ACCEPT_FEE_BASE),
			Some(true),
		)
		.expect("a test context should be allocated");

		// Build two valid, wallet-owned outputs. The first deliberately uses the
		// unsupported None switch type; the second proves that best-effort scanning
		// continues and still recovers a subsequent standard Regular output.
		let scan_result: Result<
			(Vec<OutputResult>, Vec<OutputResult>, pedersen::Commitment),
			Error,
		> = (|| {
			let mut secp = Secp256k1::with_caps(ContextFlag::Commit)?;
			let keychain = ExtKeychain::from_seed(&secp, &[42_u8; 32], true)?;
			let builder = proof::ProofBuilder::new(&secp, &keychain)?;
			let height = 30_000;

			let unsupported_id = ExtKeychain::derive_key_id(3, 1, 2, 3, 0)?;
			let unsupported_amount = 17;
			let unsupported_switch = SwitchCommitmentType::None;
			let unsupported_commit = keychain.commit(
				&secp,
				unsupported_amount,
				&unsupported_id,
				unsupported_switch,
			)?;
			let unsupported_proof = proof::create(
				&mut secp,
				&keychain,
				&builder,
				unsupported_amount,
				&unsupported_id,
				unsupported_switch,
				unsupported_commit,
			)?;

			let regular_id = ExtKeychain::derive_key_id(3, 4, 5, 6, 0)?;
			let regular_amount = 19;
			let regular_switch = SwitchCommitmentType::Regular;
			let regular_commit =
				keychain.commit(&secp, regular_amount, &regular_id, regular_switch)?;
			let regular_proof = proof::create(
				&mut secp,
				&keychain,
				&builder,
				regular_amount,
				&regular_id,
				regular_switch,
				regular_commit,
			)?;

			let (wallet_outputs, self_spend_outputs) = identify_utxo_outputs(
				&mut secp,
				context_id,
				&keychain,
				vec![
					(
						unsupported_commit.try_into()?,
						unsupported_proof,
						false,
						height,
						1,
					),
					(regular_commit.try_into()?, regular_proof, false, height, 2),
				],
				Some(height),
				false,
				0,
			)?;
			Ok((wallet_outputs, self_spend_outputs, regular_commit))
		})();

		let release_result = release_context(context_id);
		assert!(
			release_result.is_ok(),
			"the test context should be released: {:?}",
			release_result
		);

		let (wallet_outputs, self_spend_outputs, regular_commit) = scan_result?;
		assert_eq!(wallet_outputs.len(), 1);
		assert_eq!(wallet_outputs[0].commit.commitment(), regular_commit);
		assert!(self_spend_outputs.is_empty());
		Ok(())
	}

	#[test]
	fn s2c_coinbase_scan_recovers_ordinary_account_key_without_digest() -> Result<(), Error> {
		use mwc_wallet_util::mwc_core::{consensus, core::hash::Hash, libtx::reward};
		let context = allocate_new_context(ChainTypes::Mainnet, None, None)
			.map_err(|e| Error::GenericError(e.to_string()))?;
		let result = (|| {
			let mut secp = Secp256k1::with_caps(ContextFlag::Commit)?;
			let keychain = ExtKeychain::from_seed(&secp, &[88u8; 32], false)?;
			let restored = ExtKeychain::from_seed(&secp, &[88u8; 32], false)?;
			let builder = proof::ProofBuilder::new(&secp, &keychain)?;
			let height = 3_632_000;
			let key = ExtKeychain::derive_key_id(3, 1, 0, 7, 0)?;
			let (output, _, _) = reward::output_s2c(
				context,
				&keychain,
				&builder,
				&key,
				13,
				height,
				&mut secp,
				Hash::from_vec(&[9u8; 32]),
			)?;
			let (found, self_spends) = identify_utxo_outputs(
				&mut secp,
				context,
				&restored,
				vec![(output.identifier.commit, output.proof, true, height, 1)],
				None,
				false,
				0,
			)?;
			assert_eq!(found.len(), 1);
			assert_eq!(found[0].key_id, key);
			assert_eq!(
				found[0].value,
				consensus::reward(context, 13, height)
					.map_err(|e| Error::GenericError(e.to_string()))?
			);
			assert!(self_spends.is_empty());
			let mut parents = HashMap::new();
			let parent = record_found_parent(&mut parents, &found[0])?;
			assert_eq!(parent, ExtKeychain::derive_key_id(2, 1, 0, 0, 0)?);
			assert_eq!(parents[&parent], 7);
			Ok(())
		})();
		release_context(context).map_err(|e| Error::GenericError(e.to_string()))?;
		result
	}

	#[test]
	fn restored_account_label_skips_an_existing_count_based_name() -> Result<(), Error> {
		let mut labels = HashSet::from(["default".to_owned(), "account_2".to_owned()]);
		let mut account_index = labels.len();

		let restored = next_restore_account_label(&mut labels, &mut account_index)?;

		assert_eq!(restored, "account_3");
		assert!(labels.contains("account_2"));
		assert!(labels.contains("account_3"));
		assert_eq!(account_index, 4);
		Ok(())
	}

	fn node_output(tag: u8, mmr_index: u64) -> NodeOutput {
		(
			test_commitment(tag).try_into().unwrap(),
			pedersen::RangeProof::zero(),
			false,
			1,
			mmr_index,
		)
	}

	#[test]
	fn pmmr_page_validator_accepts_unique_sparse_pages() {
		let mut validator = PmmrPageValidator::default();
		validator
			.validate(
				"test scan",
				1,
				PmmrEndExpectation::Exact(20),
				1_000,
				20,
				10,
				&[node_output(1, 2), node_output(2, 9)],
			)
			.expect("a structurally valid sparse page should be accepted");
		validator
			.validate(
				"test scan",
				11,
				PmmrEndExpectation::Exact(20),
				1_000,
				20,
				20,
				&[node_output(3, 12), node_output(4, 18)],
			)
			.expect("a valid continuation page should be accepted");
	}

	#[test]
	fn pmmr_page_validator_rejects_commitment_replay_across_pages() {
		let mut validator = PmmrPageValidator::default();
		validator
			.validate(
				"test scan",
				1,
				PmmrEndExpectation::Exact(20),
				1_000,
				20,
				10,
				&[node_output(7, 2)],
			)
			.expect("the first copy should be accepted");

		let error = validator
			.validate(
				"test scan",
				11,
				PmmrEndExpectation::Exact(20),
				1_000,
				20,
				20,
				&[node_output(7, 12)],
			)
			.expect_err("the same commitment at a new index must be rejected");
		assert!(
			error.to_string().contains("output") && error.to_string().contains("more than once")
		);
	}

	#[test]
	fn pmmr_page_validator_rejects_index_replay_and_out_of_page_output() {
		let mut validator = PmmrPageValidator::default();
		let duplicate_index = validator
			.validate(
				"test scan",
				1,
				PmmrEndExpectation::Exact(10),
				1_000,
				10,
				10,
				&[node_output(1, 2), node_output(2, 2)],
			)
			.expect_err("one PMMR position cannot contain two outputs");
		assert!(duplicate_index
			.to_string()
			.contains("PMMR index 2 more than once"));

		let mut validator = PmmrPageValidator::default();
		let outside_page = validator
			.validate(
				"test scan",
				1,
				PmmrEndExpectation::Exact(10),
				1_000,
				10,
				5,
				&[node_output(3, 6)],
			)
			.expect_err("an output beyond the returned page must be rejected");
		assert!(outside_page
			.to_string()
			.contains("outside current page 1-5"));
	}

	#[test]
	fn pmmr_page_validator_requires_the_exact_anchored_end() {
		let mut validator = PmmrPageValidator::default();
		let error = validator
			.validate(
				"anchored scan",
				1,
				PmmrEndExpectation::Exact(20),
				1_000,
				10,
				10,
				&[node_output(1, 2)],
			)
			.expect_err("an anchored scan must not accept a forged lower terminal bound");
		assert!(error.to_string().contains("expected exact anchored end 20"));

		let mut capped_validator = PmmrPageValidator::default();
		capped_validator
			.validate(
				"capped scan",
				1,
				PmmrEndExpectation::AtMost(20),
				1_000,
				10,
				10,
				&[node_output(1, 2)],
			)
			.expect("a generic caller-provided cap may exceed the live PMMR end");
	}

	fn coinbase_output(tx_log_entry: Option<u32>) -> OutputData {
		OutputData {
			root_key_id: Identifier::zero(),
			key_id: Identifier::zero(),
			n_child: 0,
			commit: None,
			mmr_index: Some(1),
			value: 1,
			status: OutputStatus::Unspent,
			height: 1,
			lock_height: 1,
			is_coinbase: true,
			tx_log_entry,
		}
	}

	#[test]
	fn duplicate_repairs_only_preserve_canonical_after_positive_lookup() {
		let mut canonical = coinbase_output(Some(1));
		canonical.mmr_index = Some(10);
		let mut other_copy = coinbase_output(None);
		other_copy.mmr_index = Some(20);
		other_copy.status = OutputStatus::Locked;
		let records = vec![canonical, other_copy];

		let (absent_canonical, absent_canonical_repaired, absent_repairs) =
			prepare_duplicate_output_repairs("test-commitment", &records, 0, false)
				.expect("a valid duplicate set should be repairable");
		assert!(absent_canonical_repaired);
		assert_eq!(absent_canonical.status, OutputStatus::Reverted);
		assert_eq!(absent_repairs.len(), 2);
		assert_eq!(absent_repairs[0].status, OutputStatus::Reverted);
		assert_eq!(absent_repairs[1].status, OutputStatus::Spent);
		assert!(absent_repairs.iter().all(|record| !record.is_spendable()));

		let (live_canonical, live_canonical_repaired, live_repairs) =
			prepare_duplicate_output_repairs("test-commitment", &records, 0, true)
				.expect("a valid duplicate set should be repairable");
		assert!(!live_canonical_repaired);
		assert_eq!(live_canonical.status, OutputStatus::Unspent);
		assert_eq!(live_repairs.len(), 1);
		assert_eq!(live_repairs[0].mmr_index, Some(20));
		assert_eq!(live_repairs[0].status, OutputStatus::Spent);
	}

	#[test]
	fn uncached_output_commit_is_derived_for_scan() {
		let secp =
			Secp256k1::with_caps(ContextFlag::Commit).expect("test secp context should initialize");
		let keychain = ExtKeychain::from_seed(&secp, &[1_u8; 32], true)
			.expect("test keychain should initialize");
		let key_id =
			ExtKeychain::derive_key_id(3, 0, 0, 7, 0).expect("test output path should derive");
		let mut output = coinbase_output(None);
		output.key_id = key_id.clone();
		output.value = 42;

		let expected = keychain
			.commit(&secp, output.value, &key_id, SwitchCommitmentType::Regular)
			.expect("test commitment should derive");
		let (commit, repaired) = ensure_output_cached_commit(&secp, &keychain, &mut output)
			.expect("scan should derive a missing commitment");
		assert!(repaired);
		assert_eq!(commit, expected);
		assert_eq!(output.commit, Some(expected));
		assert_eq!(
			ensure_output_cached_commit(&secp, &keychain, &mut output).unwrap(),
			(expected, false)
		);
	}

	#[test]
	fn scan_matches_stored_identifiers_without_curve_validation() {
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let keychain = ExtKeychain::from_seed(&secp, &[1_u8; 32], true).unwrap();
		let mut output = coinbase_output(None);
		let invalid = Commitment([0xff; 33]);
		output.commit = Some(invalid);
		assert_eq!(
			ensure_output_cached_commit(&secp, &keychain, &mut output).unwrap(),
			(invalid, false)
		);
		assert!(ValidatedCommitment::new(&secp, invalid).is_err());
		// An explicit derivation still returns the keychain's verified point.
		let derived: ValidatedCommitment = output.commitment_id(&secp, &keychain).unwrap();
		assert_ne!(derived.commitment(), invalid);
	}

	#[test]
	fn duplicate_coinbase_cleanup_keeps_referenced_transaction() {
		let parent = mwc_util::to_hex(&Identifier::zero().to_bytes());
		let candidates = vec![
			TxUuidPlus::new("second".to_owned(), 2, parent.clone()),
			TxUuidPlus::new("first".to_owned(), 1, parent),
		];
		let canonical = canonical_coinbase_transaction(&coinbase_output(Some(2)), &candidates)
			.expect("a canonical transaction should be selected");
		assert_eq!(canonical.id, 2);

		let canonical = canonical_coinbase_transaction(&coinbase_output(None), &candidates)
			.expect("the deterministic fallback should select a transaction");
		assert_eq!(canonical.id, 1);
	}

	fn test_commitment(tag: u8) -> Commitment {
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		secp.commit_value(u64::from(tag) + 1).unwrap()
	}

	#[test]
	fn scan_uses_stored_inputs_without_changing_indexed_spend_history() {
		let mut bytes = [0xff; 33];
		bytes[0] = 8;
		let invalid = Commitment(bytes);
		assert!(ValidatedCommitment::try_from(invalid).is_err());
		let mut tx_log = TxLogEntry::new(Identifier::zero(), TxLogEntryType::TxSent, 7);
		let uuid = TxUuidPlus::new("test".into(), 7, "parent".into());
		tx_log.output_commits.push(invalid);
		tx_log.num_inputs = 1;
		tx_log.input_commits.push(invalid);
		let mut info = WalletTxInfo::new(uuid, tx_log);
		let stored = test_commitment(23);
		let tx = Transaction::empty()
			.with_commit_input(0, stored.try_into().unwrap())
			.unwrap();
		info.add_transaction(tx);
		let ids: HashSet<Commitment> = info.input_ids().copied().collect();
		assert_eq!(ids, HashSet::from([invalid, stored]));
		assert!(info.output_ids().any(|id| id == &invalid));
		assert_eq!(info.tx_log.input_commits, vec![invalid]);
		info.kernel_validation = Some(true);
		assert!(info.confirms_spend(&invalid));
		assert!(!info.confirms_spend(&stored));
		info.tx_log.input_commits.clear();
		assert!(!info.confirms_spend(&stored));
		info.kernel_validation = Some(false);
		let transactions = HashMap::from([(info.tx_uuid.clone(), info)]);
		assert_eq!(
			select_active_output_spender_log_id(&transactions, &Identifier::zero(), &stored)
				.unwrap(),
			Some(7)
		);
	}

	fn test_wallet_tx(
		parent: &Identifier,
		id: u32,
		uuid: &str,
		tx_type: TxLogEntryType,
		owned_outputs: Vec<Commitment>,
	) -> (TxUuidPlus, WalletTxInfo) {
		let mut tx_log = TxLogEntry::new(parent.clone(), tx_type, id);
		tx_log.output_commits = owned_outputs;
		let tx_uuid = TxUuidPlus::new(uuid.to_owned(), id, mwc_util::to_hex(&parent.to_bytes()));
		let tx_info = WalletTxInfo::new(tx_uuid.clone(), tx_log);
		(tx_uuid, tx_info)
	}

	#[test]
	fn stored_transaction_only_confirms_its_own_receive_outputs() {
		use mwc_wallet_util::mwc_core::core::transaction::{Output, OutputFeatures, TxKernel};

		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let commit_value =
			|value| ValidatedCommitment::new(&secp, secp.commit_value(value).unwrap()).unwrap();

		// The stored transaction contains output 2. Output 3 belongs only
		// to the unrelated receive record with the same UUID.
		let mut tx = Transaction::empty();
		let mut kernel = TxKernel::empty().unwrap();
		kernel.excess = Some(commit_value(1));
		tx.body.kernels.push(kernel);
		tx.body.outputs.push(Output::new(
			OutputFeatures::Plain,
			commit_value(2),
			pedersen::RangeProof::zero(),
		));
		let receive = |tag| {
			test_wallet_tx(
				&Identifier::zero(),
				1,
				"shared-uuid",
				TxLogEntryType::TxReceived,
				vec![commit_value(tag).commitment()],
			)
			.1
		};

		// A fresh receive must not inherit the unrelated kernel or outputs.
		let mut unrelated = receive(3);
		unrelated.add_transaction(tx.clone());
		assert!(unrelated.tx_log.kernel_excess.is_none());
		assert_eq!(
			unrelated.tx_log.output_commits,
			vec![commit_value(3).commitment()]
		);
		assert!(unrelated.stored_inputs.is_empty());
		assert!(unrelated.stored_outputs.is_empty());
		assert!(unrelated.stored_kernel.is_none());

		// Preserve an independent receiver kernel even when the file is unrelated.
		let mut independent = receive(3);
		independent.tx_log.kernel_excess = Some(commit_value(4).commitment());
		independent.add_transaction(tx.clone());
		assert_eq!(
			independent.tx_log.kernel_excess,
			Some(commit_value(4).commitment())
		);
		assert!(!independent.updated);

		// Repair an active record that already inherited the wrong kernel.
		unrelated.tx_log.kernel_excess = kernel.excess.map(|c| c.commitment());
		unrelated.tx_log.confirmed = true;
		unrelated.tx_log.confirmation_ts = Some(Utc::now());
		unrelated.tx_log.stored_tx = Some("shared-uuid.mwctx".to_owned());
		unrelated.add_transaction(tx.clone());
		assert!(unrelated.updated);
		assert!(!unrelated.tx_log.confirmed);
		assert!(unrelated.tx_log.kernel_excess.is_none());
		assert!(unrelated.tx_log.confirmation_ts.is_none());
		assert!(unrelated.tx_log.stored_tx.is_none());

		// Run the normal consistency pass on a previously misclassified
		// output. Its old Spent status must no longer produce confirmations.
		let commit = commit_value(3).commitment();
		let mut output = test_wallet_output_info(&commit, OutputStatus::Spent, false);
		output.output.mmr_index = None;
		assert!(output.output.num_confirmations(10) > 0);
		let mut outputs = HashMap::from([(commit, output)]);
		let transactions = HashMap::from([(unrelated.tx_uuid.clone(), unrelated)]);
		validate_consistancy(&mut outputs, &transactions);
		let repaired = &outputs[&commit].output;
		assert_eq!(repaired.status, OutputStatus::Reverted);
		assert_eq!(repaired.num_confirmations(10), 0);
		assert!(!repaired.eligible_to_spend(10, 0));

		// A legacy receipt can recover a height without changing the logged outputs.
		let mut legacy = receive(2);
		legacy.tx_log.output_commits.clear();
		legacy.tx_log.tx_type = TxLogEntryType::TxReverted;
		legacy.add_transaction(tx.clone());
		let received = commit_value(2).commitment();
		let mut live = test_wallet_output_info(&received, OutputStatus::Unspent, true);
		live.output.root_key_id = legacy.tx_log.parent_key_id.clone();
		live.output.height = 42;
		let outputs = HashMap::from([(received, live)]);
		assert_eq!(legacy.find_receive_height(&outputs), Some(42));
		assert!(legacy.tx_log.output_commits.is_empty());

		// A genuine self-transfer still recovers its kernel from the file.
		let mut matching = receive(2);
		matching.add_transaction(tx);
		assert_eq!(matching.stored_outputs, vec![commit_value(2)]);
		assert_eq!(matching.stored_kernel, kernel.excess);
		assert_eq!(
			matching.tx_log.output_commits,
			vec![commit_value(2).commitment()]
		);
		assert_eq!(
			matching.tx_log.kernel_excess,
			kernel.excess.map(|c| c.commitment())
		);
	}

	#[test]
	fn partially_cancelled_self_send_uuid_remains_active() {
		let sender_parent =
			ExtKeychain::derive_key_id(2, 0, 0, 0, 0).expect("sender account path should derive");
		let receiver_parent =
			ExtKeychain::derive_key_id(2, 1, 0, 0, 0).expect("receiver account path should derive");
		let (sender_uuid, sender) = test_wallet_tx(
			&sender_parent,
			7,
			"partial-self-send",
			TxLogEntryType::TxSent,
			Vec::new(),
		);
		let (receiver_uuid, receiver) = test_wallet_tx(
			&receiver_parent,
			8,
			"partial-self-send",
			TxLogEntryType::TxReceivedCancelled,
			Vec::new(),
		);
		let tx_uuids = HashSet::from([sender_uuid.clone(), receiver_uuid.clone()]);
		let mut transactions =
			HashMap::from([(sender_uuid.clone(), sender), (receiver_uuid, receiver)]);

		assert_eq!(
			transaction_uuid_state_counts(&tx_uuids, &transactions),
			(1, 0)
		);

		transactions
			.get_mut(&sender_uuid)
			.expect("sender transaction should exist")
			.tx_log
			.tx_type = TxLogEntryType::TxSentCancelled;
		assert_eq!(
			transaction_uuid_state_counts(&tx_uuids, &transactions),
			(0, 1)
		);
	}

	#[test]
	fn cancelling_scan_does_not_confirm_null_index_outputs() {
		// Unlocking a pending input must not manufacture a chain confirmation.
		// Indexed inputs become Unspent; both ordinary and coinbase null-index
		// inputs return to Unconfirmed until a node lookup supplies their position.
		for is_coinbase in [false, true] {
			for index in [None, Some(1)] {
				let commit = test_commitment(20);
				let mut info = test_wallet_output_info(&commit, OutputStatus::Locked, false);
				info.output.is_coinbase = is_coinbase;
				info.output.mmr_index = index;
				let mut outputs = HashMap::from([(commit, info)]);
				delete_unconfirmed(&mut outputs, &mut HashMap::new(), &HashSet::new()).unwrap();
				assert_eq!(
					outputs[&commit].output.status,
					if index.is_some() {
						OutputStatus::Unspent
					} else {
						OutputStatus::Unconfirmed
					}
				);
			}
		}
	}

	#[test]
	fn cancelling_scan_preserves_confirmed_creators_of_absent_outputs() -> Result<(), Error> {
		// A restored backup can still list an output that was spent later. Its
		// creator remains confirmed even while the absent output awaits the
		// consistency pass that will mark it Spent.
		let commit = test_commitment(42);
		for status in [OutputStatus::Unconfirmed, OutputStatus::Reverted] {
			for tx_type in [
				TxLogEntryType::TxReceived,
				TxLogEntryType::TxSent,
				TxLogEntryType::ConfirmedCoinbase,
			] {
				let (tx_uuid, mut transaction) = test_wallet_tx(
					&Identifier::zero(),
					1,
					"confirmed-creator",
					tx_type.clone(),
					vec![commit],
				);
				transaction.tx_log.confirmed = true;
				transaction.kernel_validation = Some(true);
				let mut output = test_wallet_output_info(&commit, status.clone(), false);
				output.output.is_coinbase = tx_type == TxLogEntryType::ConfirmedCoinbase;
				output.add_tx_output_uuid(&tx_uuid);
				let mut outputs = HashMap::from([(commit, output)]);
				let mut transactions = HashMap::from([(tx_uuid.clone(), transaction)]);

				delete_unconfirmed(&mut outputs, &mut transactions, &HashSet::new())?;
				validate_consistancy(&mut outputs, &transactions);

				let transaction = &transactions[&tx_uuid];
				assert_eq!(transaction.tx_log.tx_type, tx_type);
				assert!(transaction.tx_log.confirmed);
				assert!(!transaction.updated);
				assert_eq!(outputs[&commit].output.status, OutputStatus::Spent);
				assert!(outputs[&commit].updated);
			}
		}
		Ok(())
	}

	fn test_wallet_output_info(
		commit: &Commitment,
		status: OutputStatus,
		at_chain: bool,
	) -> WalletOutputInfo {
		let mut output = coinbase_output(None);
		output.commit = Some(*commit);
		output.status = status;
		output.is_coinbase = false;
		let mut output_info = WalletOutputInfo::new(output, *commit);
		output_info.at_chain = Some(at_chain);
		output_info
	}

	#[test]
	fn pending_sends_and_receives_stay_active_regardless_of_age_or_height() {
		let cutoff = Utc::now() - TX_ARCHIVE_AGE;
		let outputs = HashMap::new();
		for tx_type in [TxLogEntryType::TxSent, TxLogEntryType::TxReceived] {
			let (_, mut tx) =
				test_wallet_tx(&Identifier::zero(), 1, "pending", tx_type, Vec::new());
			tx.tx_log.creation_ts = cutoff - Duration::days(30);
			for height in [0, 1] {
				tx.tx_log.output_height = height;
				assert!(!can_archive_unchanged_transaction(
					&tx, &outputs, &cutoff, 100
				));
			}
			tx.tx_log.confirmed = true;
			assert!(can_archive_unchanged_transaction(
				&tx, &outputs, &cutoff, 100
			));
		}
	}

	#[test]
	fn archive_requires_a_height_or_timestamp_strictly_before_the_cutoff() {
		let cutoff = Utc::now() - TX_ARCHIVE_AGE;
		let (_, mut tx) = test_wallet_tx(
			&Identifier::zero(),
			1,
			"cancelled",
			TxLogEntryType::TxSentCancelled,
			Vec::new(),
		);
		let outputs = HashMap::new();
		let can_archive =
			|tx: &WalletTxInfo| can_archive_unchanged_transaction(tx, &outputs, &cutoff, 100);
		tx.tx_log.creation_ts = cutoff;
		assert!(!can_archive(&tx));
		tx.tx_log.creation_ts -= Duration::seconds(1);
		assert!(can_archive(&tx));

		// A known height takes precedence even when the timestamp is old.
		tx.tx_log.output_height = 100;
		assert!(!can_archive(&tx));
		tx.tx_log.output_height = 99;
		assert!(can_archive(&tx));
	}

	#[test]
	fn old_pending_no_change_transaction_keeps_locked_input_live() {
		let input_commit = test_commitment(60);
		let (_, mut transaction) = test_wallet_tx(
			&Identifier::zero(),
			1,
			"pending-no-change",
			TxLogEntryType::TxSent,
			Vec::new(),
		);
		let tx_time_to_archive = Utc::now() - TX_ARCHIVE_AGE;
		transaction.tx_log.creation_ts = tx_time_to_archive - Duration::days(1);
		transaction.tx_log.input_commits.push(input_commit);

		assert!(transaction.output_ids().next().is_none());
		assert!(!can_archive_unchanged_transaction(
			&transaction,
			&HashMap::new(),
			&tx_time_to_archive,
			100,
		));

		let live_outputs = HashMap::from([(
			input_commit,
			test_wallet_output_info(&input_commit, OutputStatus::Locked, true),
		)]);
		assert!(!can_archive_unchanged_transaction(
			&transaction,
			&live_outputs,
			&tx_time_to_archive,
			100,
		));

		transaction.tx_log.tx_type = TxLogEntryType::TxSentCancelled;
		assert!(can_archive_unchanged_transaction(
			&transaction,
			&live_outputs,
			&tx_time_to_archive,
			100,
		));
	}

	#[test]
	fn consistency_prefers_confirmed_evidence_for_shared_outputs() {
		let parent = Identifier::zero();
		let (confirmed_uuid, mut confirmed_tx) = test_wallet_tx(
			&parent,
			1,
			"shared-transaction",
			TxLogEntryType::TxReceived,
			Vec::new(),
		);
		confirmed_tx.tx_log.confirmed = true;
		let (unconfirmed_uuid, mut unconfirmed_tx) = test_wallet_tx(
			&parent,
			2,
			"shared-transaction",
			TxLogEntryType::TxSent,
			Vec::new(),
		);

		let reverted_commit = test_commitment(61);
		let spent_commit = test_commitment(62);
		for commit in [reverted_commit, spent_commit] {
			confirmed_tx.tx_log.output_commits.push(commit);
			unconfirmed_tx.tx_log.output_commits.push(commit);
		}

		// Evidence aggregation must produce the same precedence regardless of the
		// order in which the conflicting account-local records are observed.
		for ordered_transactions in [
			[&confirmed_tx, &unconfirmed_tx],
			[&unconfirmed_tx, &confirmed_tx],
		] {
			let evidence = collect_output_consistency_evidence(ordered_transactions);
			for commit in [reverted_commit, spent_commit] {
				let output_evidence = evidence
					.get(&commit)
					.expect("the shared output should have consistency evidence");
				assert!(output_evidence.has_confirmed_reference);
				assert!(output_evidence.has_unconfirmed_output_reference);
			}
		}

		let transactions = HashMap::from([
			(confirmed_uuid, confirmed_tx),
			(unconfirmed_uuid, unconfirmed_tx),
		]);
		let mut outputs = HashMap::from([
			(
				reverted_commit,
				test_wallet_output_info(&reverted_commit, OutputStatus::Reverted, false),
			),
			(
				spent_commit,
				test_wallet_output_info(&spent_commit, OutputStatus::Spent, false),
			),
		]);

		validate_consistancy(&mut outputs, &transactions);

		let reverted_output = outputs
			.get(&reverted_commit)
			.expect("the reverted shared output should remain present");
		assert_eq!(reverted_output.output.status, OutputStatus::Spent);
		assert!(reverted_output.updated);

		let spent_output = outputs
			.get(&spent_commit)
			.expect("the spent shared output should remain present");
		assert_eq!(spent_output.output.status, OutputStatus::Spent);
		assert!(!spent_output.updated);
	}

	#[test]
	fn consistency_reverts_spent_output_with_only_unconfirmed_evidence() {
		let commit = test_commitment(63);
		let (tx_uuid, mut tx_info) = test_wallet_tx(
			&Identifier::zero(),
			1,
			"unconfirmed-transaction",
			TxLogEntryType::TxReceived,
			Vec::new(),
		);
		tx_info.tx_log.output_commits.push(commit);
		let transactions = HashMap::from([(tx_uuid, tx_info)]);
		let mut outputs = HashMap::from([(
			commit,
			test_wallet_output_info(&commit, OutputStatus::Spent, false),
		)]);

		validate_consistancy(&mut outputs, &transactions);

		let output = outputs
			.get(&commit)
			.expect("the unconfirmed output should remain present");
		assert_eq!(output.output.status, OutputStatus::Reverted);
		assert!(output.updated);
	}

	fn test_non_kernel_sent_transaction() -> (WalletTxInfo, Commitment, Commitment) {
		let (_, mut tx_info) = test_wallet_tx(
			&Identifier::zero(),
			1,
			"legacy-sent",
			TxLogEntryType::TxSent,
			Vec::new(),
		);
		let input = test_commitment(64);
		let change = test_commitment(65);
		tx_info.tx_log.input_commits.push(input);
		tx_info.tx_log.output_commits.push(change);
		(tx_info, input, change)
	}

	#[test]
	fn live_non_replay_input_unconfirms_a_non_kernel_transaction() {
		let (tx_info, input, change) = test_non_kernel_sent_transaction();
		let outputs = HashMap::from([
			(
				input,
				test_wallet_output_info(&input, OutputStatus::Locked, true),
			),
			(
				change,
				test_wallet_output_info(&change, OutputStatus::Spent, false),
			),
		]);

		assert_eq!(
			non_kernel_transaction_evidence(&tx_info, &outputs, &HashSet::new()),
			NonKernelTransactionEvidence::Unconfirmed
		);
	}

	#[test]
	fn replay_candidate_input_preserves_non_kernel_transaction_history() {
		let (tx_info, input, change) = test_non_kernel_sent_transaction();
		let outputs = HashMap::from([
			(
				input,
				test_wallet_output_info(&input, OutputStatus::Locked, true),
			),
			(
				change,
				test_wallet_output_info(&change, OutputStatus::Spent, false),
			),
		]);
		let replay_candidates = HashSet::from([&input]);

		assert_eq!(
			non_kernel_transaction_evidence(&tx_info, &outputs, &replay_candidates),
			NonKernelTransactionEvidence::Unknown
		);
	}

	#[test]
	fn stale_spent_output_does_not_confirm_a_non_kernel_transaction() {
		let (tx_info, input, change) = test_non_kernel_sent_transaction();
		let outputs = HashMap::from([
			(
				input,
				test_wallet_output_info(&input, OutputStatus::Locked, false),
			),
			(
				change,
				test_wallet_output_info(&change, OutputStatus::Spent, false),
			),
		]);

		assert_eq!(
			non_kernel_transaction_evidence(&tx_info, &outputs, &HashSet::new()),
			NonKernelTransactionEvidence::Unknown
		);
	}

	#[test]
	fn live_output_confirms_a_non_kernel_transaction() {
		let (tx_info, input, change) = test_non_kernel_sent_transaction();
		let outputs = HashMap::from([
			(
				input,
				test_wallet_output_info(&input, OutputStatus::Spent, false),
			),
			(
				change,
				test_wallet_output_info(&change, OutputStatus::Unspent, true),
			),
		]);

		assert_eq!(
			non_kernel_transaction_evidence(&tx_info, &outputs, &HashSet::new()),
			NonKernelTransactionEvidence::Confirmed
		);
	}

	#[test]
	fn recovered_receipt_uses_observed_output_height_and_header_time() -> Result<(), Error> {
		let client = ScanConsistencyNodeClient::new("receipt-tip", false);
		client.set_tip_height(110);
		let session = NodeReadSession::start(&client, "Receipt recovery test")?;
		let commit = test_commitment(21);
		let wrong_kernel = Some(test_commitment(22));
		for (tx_type, kernel, validation, was_confirmed) in [
			(TxLogEntryType::TxReverted, wrong_kernel, None, false),
			(TxLogEntryType::TxReceivedCancelled, None, None, false),
			(TxLogEntryType::TxReceived, wrong_kernel, Some(false), true),
		] {
			let (uuid, mut tx) =
				test_wallet_tx(&Identifier::zero(), 1, "receipt", tx_type, vec![commit]);
			tx.tx_log.kernel_excess = kernel;
			tx.kernel_validation = validation;
			tx.tx_log.confirmed = was_confirmed;
			tx.tx_log.output_height = 100;
			tx.tx_log
				.update_confirmation_ts(client.get_header_info(100)?.confirmed_time)?;
			let mut out = test_wallet_output_info(&commit, OutputStatus::Unspent, true);
			out.output.height = 110;
			out.add_tx_output_uuid(&uuid);
			let mut outputs = HashMap::from([(commit, out)]);
			let mut transactions = HashMap::from([(uuid.clone(), tx)]);
			validate_transactions(
				&client,
				&mut transactions,
				&outputs,
				&HashSet::new(),
				&session,
			)?;
			validate_outputs_ownership(0, &client, &mut outputs, &mut transactions, &session)?;

			let receipt = &transactions[&uuid].tx_log;
			assert!(receipt.confirmed);
			assert_eq!(receipt.tx_type, TxLogEntryType::TxReceived);
			assert_eq!(receipt.output_height, 110);
			assert_eq!(receipt.confirmation_ts.unwrap().timestamp(), 110);
			assert_eq!(outputs[&commit].output.status, OutputStatus::Unspent);
			assert!(outputs[&commit].output.eligible_to_spend(110, 1));
			assert!(!outputs[&commit].output.eligible_to_spend(110, 2));
		}
		Ok(())
	}

	#[test]
	fn output_creator_map_uses_account_local_log_ownership() {
		use mwc_wallet_util::mwc_core::core::transaction::{Output, OutputFeatures};

		let parent =
			ExtKeychain::derive_key_id(2, 0, 0, 0, 0).expect("test account path should derive");
		let target = test_commitment(21);
		let change = test_commitment(22);

		let (sender_uuid, mut sender) = test_wallet_tx(
			&parent,
			7,
			"self-send",
			TxLogEntryType::TxSent,
			vec![change],
		);
		let (receiver_uuid, mut receiver) = test_wallet_tx(
			&parent,
			8,
			"self-send",
			TxLogEntryType::TxReceived,
			vec![target],
		);

		let mut shared = Transaction::empty();
		for commit in [target, change] {
			shared.body.outputs.push(Output::new(
				OutputFeatures::Plain,
				commit.try_into().unwrap(),
				pedersen::RangeProof::zero(),
			));
		}
		sender.add_transaction(shared.clone());
		receiver.add_transaction(shared);

		// Only the change is live. It cannot establish the receipt's height
		// or confirmation, even when both entries belong to the same account.
		let mut live = test_wallet_output_info(&change, OutputStatus::Unspent, true);
		live.output.root_key_id = parent.clone();
		let outputs = HashMap::from([(change, live)]);
		assert_eq!(receiver.find_receive_height(&outputs), None);
		assert_eq!(
			non_kernel_transaction_evidence(&receiver, &outputs, &HashSet::new()),
			NonKernelTransactionEvidence::Unknown
		);
		assert_eq!(
			non_kernel_transaction_evidence(&sender, &outputs, &HashSet::new()),
			NonKernelTransactionEvidence::Confirmed
		);
		receiver.tx_log.confirmed = true;
		receiver.tx_log.output_height = 1;
		assert!(can_archive_unchanged_transaction(
			&receiver,
			&outputs,
			&Utc::now(),
			100,
		));

		let transactions =
			HashMap::from([(sender_uuid, sender), (receiver_uuid.clone(), receiver)]);
		let creators = build_output_creator_map(&transactions);
		assert_eq!(
			creators.get(&output_creator_key(&parent, &target)),
			Some(&vec![receiver_uuid]),
			"the receiver log, not HashMap insertion order, owns the restored output"
		);
	}

	#[test]
	fn active_spender_is_selected_separately_from_creator() -> Result<(), Error> {
		let parent = ExtKeychain::derive_key_id(2, 0, 0, 0, 0)?;
		let target = test_commitment(27);
		let (creator_uuid, creator) = test_wallet_tx(
			&parent,
			7,
			"creator",
			TxLogEntryType::TxReceived,
			vec![target],
		);
		let (spender_uuid, mut spender) = test_wallet_tx(
			&parent,
			8,
			"pending-spender",
			TxLogEntryType::TxSent,
			Vec::new(),
		);
		spender.tx_log.input_commits.push(target);
		let transactions = HashMap::from([(creator_uuid, creator), (spender_uuid, spender)]);
		let creators = build_output_creator_map(&transactions);

		let (creator_log_id, _, _) =
			select_output_creator_log_id(&creators, &transactions, &parent, &target);
		let active_spender_log_id =
			select_active_output_spender_log_id(&transactions, &parent, &target)?;
		assert_eq!(creator_log_id, Some(7));
		assert_eq!(active_spender_log_id, Some(8));
		Ok(())
	}

	#[test]
	fn repaired_coinbase_keeps_pending_spender_association() -> Result<(), Error> {
		let parent = ExtKeychain::derive_key_id(2, 0, 0, 0, 0)?;
		let target = test_commitment(30);
		let (spender_uuid, mut spender) = test_wallet_tx(
			&parent,
			8,
			"pending-coinbase-spender",
			TxLogEntryType::TxSent,
			Vec::new(),
		);
		spender.tx_log.input_commits.push(target);

		let mut output = coinbase_output(Some(8));
		output.root_key_id = parent.clone();
		output.commit = Some(target);
		output.status = OutputStatus::Locked;
		let mut output = WalletOutputInfo::new(output, target);
		output.add_tx_input_uuid(&spender_uuid);
		let transactions = HashMap::from([(spender_uuid, spender)]);

		assert!(output.output.is_spendable());
		assert!(output.tx_output_uuid.is_empty());
		assert_eq!(
			repaired_coinbase_output_log_id(&transactions, &output, 42,)?,
			8,
			"repairing creation history must not replace the pending lock owner"
		);
		assert_eq!(
			repaired_coinbase_output_log_id(&HashMap::new(), &output, 42,)?,
			42,
			"without a pending spender the recovered creator owns the association"
		);
		Ok(())
	}

	#[test]
	fn active_spender_selection_uses_current_kernel_state() -> Result<(), Error> {
		let parent = ExtKeychain::derive_key_id(2, 0, 0, 0, 0)?;
		let target = test_commitment(28);
		let (spender_uuid, mut spender) = test_wallet_tx(
			&parent,
			12,
			"reorged-spender",
			TxLogEntryType::TxSent,
			Vec::new(),
		);
		spender.tx_log.confirmed = true;
		spender.kernel_validation = Some(false);
		spender.tx_log.input_commits.push(target);
		let mut transactions = HashMap::from([(spender_uuid.clone(), spender)]);

		assert_eq!(
			select_active_output_spender_log_id(&transactions, &parent, &target)?,
			Some(12),
			"a current negative kernel lookup makes a formerly confirmed send pending"
		);
		transactions
			.get_mut(&spender_uuid)
			.expect("spender should remain in the test transaction map")
			.kernel_validation = Some(true);
		assert_eq!(
			select_active_output_spender_log_id(&transactions, &parent, &target)?,
			None,
			"a send whose kernel is currently confirmed must not reserve a live output"
		);
		Ok(())
	}

	#[test]
	fn active_spender_selection_rejects_ambiguous_reservations() -> Result<(), Error> {
		let parent = ExtKeychain::derive_key_id(2, 0, 0, 0, 0)?;
		let target = test_commitment(29);
		let (first_uuid, mut first) = test_wallet_tx(
			&parent,
			13,
			"first-spender",
			TxLogEntryType::TxSent,
			Vec::new(),
		);
		let (second_uuid, mut second) = test_wallet_tx(
			&parent,
			14,
			"second-spender",
			TxLogEntryType::TxSent,
			Vec::new(),
		);
		first.tx_log.input_commits.push(target);
		second.tx_log.input_commits.push(target);
		let transactions = HashMap::from([(first_uuid, first), (second_uuid, second)]);

		let error = select_active_output_spender_log_id(&transactions, &parent, &target)
			.expect_err("multiple active spenders must fail closed");
		assert!(
			error
				.to_string()
				.contains("reserved by 2 active transactions")
		);
		Ok(())
	}

	#[test]
	fn recovered_output_identity_updates_account_log_and_child_counter() -> Result<(), Error> {
		let stale_parent = ExtKeychain::derive_key_id(2, 0, 0, 0, 0)?;
		let recovered_parent = ExtKeychain::derive_key_id(2, 1, 0, 0, 0)?;
		let recovered_key = ExtKeychain::derive_key_id(3, 1, 0, 12, 0)?;
		let target = test_commitment(26);
		let (creator_uuid, creator) = test_wallet_tx(
			&recovered_parent,
			9,
			"recovered-creator",
			TxLogEntryType::TxReceived,
			vec![target],
		);
		let transactions = HashMap::from([(creator_uuid, creator)]);
		let creators = build_output_creator_map(&transactions);

		let chain_output = OutputResult {
			commit: target.try_into().unwrap(),
			key_id: recovered_key.clone(),
			n_child: 12,
			mmr_index: 26,
			value: 42,
			height: 100,
			lock_height: 100,
			is_coinbase: false,
		};
		let mut found_parents = HashMap::new();
		let authenticated_parent = record_found_parent(&mut found_parents, &chain_output)?;
		assert_eq!(authenticated_parent, recovered_parent);

		let mut output = coinbase_output(Some(3));
		output.root_key_id = stale_parent;
		output.key_id = recovered_key;
		output.commit = Some(target);
		output.is_coinbase = false;

		assert!(reconcile_wallet_output_parent(
			&mut output,
			&authenticated_parent,
			&target,
			&creators,
			&transactions,
		));
		assert_eq!(output.root_key_id, recovered_parent);
		assert_eq!(output.tx_log_entry, Some(9));
		assert_eq!(found_parents.get(&recovered_parent), Some(&12));
		Ok(())
	}

	#[test]
	fn recovered_output_identity_clears_a_foreign_transaction_link() -> Result<(), Error> {
		let stale_parent = ExtKeychain::derive_key_id(2, 0, 0, 0, 0)?;
		let recovered_parent = ExtKeychain::derive_key_id(2, 1, 0, 0, 0)?;
		let mut output = coinbase_output(Some(7));
		output.root_key_id = stale_parent;

		assert!(reconcile_wallet_output_parent(
			&mut output,
			&recovered_parent,
			&test_commitment(66),
			&HashMap::new(),
			&HashMap::new(),
		));
		assert_eq!(output.root_key_id, recovered_parent);
		assert_eq!(output.tx_log_entry, None);
		Ok(())
	}

	#[test]
	fn output_creator_map_preserves_ambiguous_matches() {
		let parent =
			ExtKeychain::derive_key_id(2, 0, 0, 0, 0).expect("test account path should derive");
		let target = test_commitment(23);
		let (first_uuid, first) = test_wallet_tx(
			&parent,
			1,
			"first",
			TxLogEntryType::TxReceived,
			vec![target],
		);
		let (second_uuid, second) = test_wallet_tx(
			&parent,
			2,
			"second",
			TxLogEntryType::TxReceived,
			vec![target],
		);
		let transactions = HashMap::from([(first_uuid, first), (second_uuid, second)]);
		let creators = build_output_creator_map(&transactions);
		assert_eq!(
			creators
				.get(&output_creator_key(&parent, &target))
				.expect("both direct creators should be retained")
				.len(),
			2,
			"ambiguous history must not be silently resolved by last insertion"
		);
		assert_eq!(
			select_output_creator_log_id(&creators, &transactions, &parent, &target),
			(None, 2, 2),
			"multiple trustworthy creators must use a fresh recovery transaction"
		);
	}

	#[test]
	fn output_creator_selection_tolerates_broken_transaction_records() {
		let parent =
			ExtKeychain::derive_key_id(2, 0, 0, 0, 0).expect("test account path should derive");
		let target = test_commitment(25);
		let (valid_uuid, valid) = test_wallet_tx(
			&parent,
			7,
			"valid",
			TxLogEntryType::TxReceived,
			vec![target],
		);
		let missing_uuid = TxUuidPlus::new(
			"missing".to_owned(),
			8,
			mwc_util::to_hex(&parent.to_bytes()),
		);
		let transactions = HashMap::from([(valid_uuid.clone(), valid)]);
		let creators = HashMap::from([(
			output_creator_key(&parent, &target),
			vec![missing_uuid, valid_uuid],
		)]);

		assert_eq!(
			select_output_creator_log_id(&creators, &transactions, &parent, &target),
			(Some(7), 2, 1),
			"a missing transaction record must not hide the one trustworthy creator"
		);

		let other_parent =
			ExtKeychain::derive_key_id(2, 1, 0, 0, 0).expect("test account path should derive");
		let (foreign_uuid, foreign) = test_wallet_tx(
			&other_parent,
			9,
			"foreign",
			TxLogEntryType::TxReceived,
			vec![target],
		);
		let foreign_transactions = HashMap::from([(foreign_uuid.clone(), foreign)]);
		let inconsistent_creators =
			HashMap::from([(output_creator_key(&parent, &target), vec![foreign_uuid])]);
		assert_eq!(
			select_output_creator_log_id(
				&inconsistent_creators,
				&foreign_transactions,
				&parent,
				&target,
			),
			(None, 1, 0),
			"a creator from another account must fall back to recovery"
		);
	}

	#[test]
	fn confirmed_archived_log_inputs_are_replay_evidence() {
		let commitment = test_commitment(24);
		let mut tx_log = TxLogEntry::new(Identifier::zero(), TxLogEntryType::TxSent, 1);
		tx_log.confirmed = true;
		tx_log.input_commits = vec![commitment];
		assert!(tx_log.is_confirmed_spend());
		let confirmed_spends: HashSet<Commitment> = tx_log.input_commits.iter().copied().collect();

		let replayed = OutputResult {
			commit: commitment.try_into().unwrap(),
			key_id: Identifier::zero(),
			n_child: 0,
			mmr_index: 1,
			value: 10,
			height: 1,
			lock_height: 1,
			is_coinbase: false,
		};
		let unrelated = test_commitment(25);
		let mut chain_outputs = vec![
			OutputResult {
				commit: unrelated.try_into().unwrap(),
				mmr_index: 2,
				..replayed.clone()
			},
			replayed,
		];
		let candidates = take_transaction_history_replay_candidates(
			&mut chain_outputs,
			&confirmed_spends,
			&ReplayMitigationConfig {
				replay_mitigation_flag: true,
				replay_mitigation_min_amount: 0,
				..Default::default()
			},
		);
		assert_eq!(chain_outputs.len(), 1);
		assert_eq!(chain_outputs[0].commit.as_ref(), &unrelated);
		assert_eq!(candidates.len(), 1);
		assert_eq!(candidates[0].commit.as_ref(), &commitment);

		tx_log.tx_type = TxLogEntryType::TxSentCancelled;
		assert!(!tx_log.is_confirmed_spend());
		let mut tx = WalletTxInfo::new(TxUuidPlus::new(String::new(), 1, String::new()), tx_log);
		tx.kernel_validation = Some(true);
		assert!(tx.confirms_spend(&commitment));
		assert!(!tx.confirms_spend(&unrelated));
		tx.tx_log.tx_type = TxLogEntryType::TxSent;
		tx.kernel_validation = Some(false);
		assert!(!tx.confirms_spend(&commitment));
	}

	type OutputPageHandler =
		dyn Fn(u64, Option<u64>, u64) -> Result<(u64, u64, Vec<NodeOutput>), Error> + Send + Sync;

	#[derive(Clone)]
	struct ScanConsistencyNodeClient {
		connection: Arc<Mutex<NodeConnectionId>>,
		connection_error: Arc<Mutex<Option<String>>>,
		tip_height: Arc<Mutex<u64>>,
		header_hash: Arc<Mutex<String>>,
		body_branch: Arc<Mutex<String>>,
		header_links: Arc<Mutex<HashMap<String, NodeHeaderLink>>>,
		refill_after_reset: Option<ChainTip>,
		cached_tip: Arc<Mutex<Option<ChainTip>>>,
		change_on_output_page: bool,
		output_page_handler: Option<Arc<OutputPageHandler>>,
		change_on_next_header: Arc<Mutex<bool>>,
	}

	impl ScanConsistencyNodeClient {
		fn new(header_hash: &str, change_on_output_page: bool) -> Self {
			let client = Self {
				connection: Arc::new(Mutex::new(NodeConnectionId {
					node_index: 0,
					generation: 0,
				})),
				connection_error: Arc::new(Mutex::new(None)),
				tip_height: Arc::new(Mutex::new(10)),
				header_hash: Arc::new(Mutex::new(header_hash.to_owned())),
				body_branch: Arc::new(Mutex::new(header_hash.to_owned())),
				header_links: Arc::new(Mutex::new(HashMap::new())),
				refill_after_reset: None,
				cached_tip: Arc::new(Mutex::new(None)),
				change_on_output_page,
				output_page_handler: None,
				change_on_next_header: Arc::new(Mutex::new(false)),
			};
			client.set_body_tip(10, header_hash);
			client
		}

		fn hash_at_height(branch: &str, height: u64) -> String {
			match height {
				0 => "genesis".to_owned(),
				10 => branch.to_owned(),
				_ => format!("{}:{}", branch, height),
			}
		}

		fn set_body_tip(&self, tip_height: u64, branch: &str) {
			// Preserve immutable headers from both forks while selecting the body
			// tip independently of the header chain.
			let mut links = self.header_links.lock();
			for height in 1..=tip_height {
				let hash = Self::hash_at_height(branch, height);
				links.insert(
					hash.clone(),
					NodeHeaderLink {
						height,
						hash,
						previous: Self::hash_at_height(branch, height - 1),
					},
				);
			}
			*self.body_branch.lock() = branch.to_owned();
			*self.tip_height.lock() = tip_height;
		}

		fn set_tip_height(&self, tip_height: u64) {
			let branch = self.body_branch.lock().clone();
			self.set_body_tip(tip_height, &branch);
		}

		fn set_header_hash(&self, header_hash: &str) {
			*self.header_hash.lock() = header_hash.to_owned();
			let height = *self.tip_height.lock();
			self.set_body_tip(height, header_hash);
		}

		fn fail_over_on_next_header(&self) {
			*self.change_on_next_header.lock() = true;
		}

		fn maybe_fail_over(&self) {
			let mut change_on_next_header = self.change_on_next_header.lock();
			if *change_on_next_header {
				*self.connection.lock() = NodeConnectionId {
					node_index: 1,
					generation: 1,
				};
				*change_on_next_header = false;
			}
		}
	}

	impl NodeClient for ScanConsistencyNodeClient {
		fn set_node_index(&mut self, node_index: u8) {
			*self.connection.lock() = NodeConnectionId {
				node_index,
				generation: 1,
			};
		}

		fn get_node_connection_id(&self) -> Result<NodeConnectionId, Error> {
			if let Some(error) = self.connection_error.lock().as_ref() {
				return Err(Error::Node(error.clone()));
			}
			Ok(*self.connection.lock())
		}

		fn reset_cache(&self) {
			// Model a delayed response repopulating the cache immediately after
			// it is cleared, without depending on thread scheduling in the test.
			*self.cached_tip.lock() = self.refill_after_reset.clone();
		}

		fn test_mempool_accept(
			&self,
			_request: &crate::transaction_preflight::MempoolAcceptRequest,
		) -> Result<crate::transaction_preflight::MempoolAcceptResponse, Error> {
			Err(Error::Node(
				"Node does not support testmempoolaccept".into(),
			))
		}

		fn post_tx(
			&self,
			_tx: &Transaction,
			_fluff: bool,
			_receipt: crate::transaction_preflight::PreflightReceipt,
		) -> Result<(), Error> {
			Err(Error::Node(
				"Node transport does not support preflighted publication".into(),
			))
		}

		fn get_version_info(&mut self) -> Result<NodeVersionInfo, Error> {
			Err(Error::Node(
				"Version lookup is not supported by the scan fixture".into(),
			))
		}

		fn get_chain_tip(&self) -> Result<(u64, String, u64), Error> {
			if let Some(tip) = self.cached_tip.lock().as_ref() {
				return Ok((tip.height, tip.hash.clone(), 100));
			}
			self.get_chain_tip_fresh()
		}

		fn get_chain_tip_fresh(&self) -> Result<(u64, String, u64), Error> {
			let height = *self.tip_height.lock();
			Ok((
				height,
				Self::hash_at_height(&self.body_branch.lock(), height),
				100,
			))
		}

		fn get_header_info(&self, height: u64) -> Result<HeaderInfo, Error> {
			if let Some(tip) = self.cached_tip.lock().as_ref() {
				if tip.height == height {
					return Ok(HeaderInfo {
						height,
						hash: tip.hash.clone(),
						confirmed_time: String::new(),
						version: 1,
						nonce: 0,
						total_difficulty: 100,
					});
				}
			}
			self.get_header_info_fresh(height)
		}

		fn get_header_info_fresh(&self, height: u64) -> Result<HeaderInfo, Error> {
			self.maybe_fail_over();
			Ok(HeaderInfo {
				height,
				hash: Self::hash_at_height(&self.header_hash.lock(), height),
				confirmed_time: chrono::DateTime::from_timestamp(i64::try_from(height).unwrap(), 0)
					.unwrap()
					.to_rfc3339(),
				version: 1,
				nonce: 0,
				total_difficulty: 100,
			})
		}

		fn get_header_by_hash(&self, hash: &str) -> Result<NodeHeaderLink, Error> {
			self.maybe_fail_over();
			self.header_links
				.lock()
				.get(hash)
				.cloned()
				.ok_or_else(|| Error::Node(format!("Missing ancestry header {}", hash)))
		}

		fn get_connected_peer_info(
			&self,
		) -> Result<Vec<mwc_wallet_util::mwc_p2p::types::PeerInfoDisplayLegacy>, Error> {
			Ok(Vec::new())
		}

		fn get_kernel(
			&self,
			_excess: &ValidatedCommitment,
			_min_height: Option<u64>,
			_max_height: Option<u64>,
		) -> Result<Option<(mwc_wallet_util::mwc_core::core::TxKernel, u64, u64)>, Error> {
			Ok(None)
		}

		fn get_outputs_from_node(
			&self,
			_wallet_outputs: &[pedersen::Commitment],
		) -> Result<HashMap<ValidatedCommitment, NodeOutputDetails>, Error> {
			Ok(HashMap::new())
		}

		fn get_outputs_by_pmmr_index(
			&self,
			start_index: u64,
			end_index: Option<u64>,
			max_outputs: u64,
		) -> Result<
			(
				u64,
				u64,
				Vec<(ValidatedCommitment, pedersen::RangeProof, bool, u64, u64)>,
			),
			Error,
		> {
			if self.change_on_output_page {
				*self.connection.lock() = NodeConnectionId {
					node_index: 1,
					generation: 1,
				};
			}
			if let Some(handler) = &self.output_page_handler {
				return handler(start_index, end_index, max_outputs);
			}
			Ok((0, 0, Vec::new()))
		}

		fn height_range_to_pmmr_indices(
			&self,
			_start_height: u64,
			_end_height: Option<u64>,
		) -> Result<(u64, u64), Error> {
			Ok((0, 0))
		}

		fn get_blocks_by_height(
			&self,
			_start_height: u64,
			_end_height: u64,
			_threads_number: usize,
		) -> Result<Vec<mwc_api::BlockPrintable>, Error> {
			Ok(Vec::new())
		}
	}

	#[test]
	fn node_read_session_propagates_connection_lookup_failures() {
		let client = ScanConsistencyNodeClient::new("tip-a", false);
		let session = NodeReadSession::start(&client, "Session test").unwrap();
		*client.connection_error.lock() = Some("node identity unavailable".into());
		for result in [
			NodeReadSession::start(&client, "Session test").map(|_| ()),
			NodeReadSession::bind(&client, session.anchor.clone(), "Session test").map(|_| ()),
			session.ensure_connection(&client, "Session test"),
			client.get_node_index().map(|_| ()),
		] {
			assert!(
				matches!(result, Err(Error::Node(message)) if message == "node identity unavailable")
			);
		}
	}

	#[test]
	fn node_read_session_rejects_body_reorg_while_header_chain_keeps_anchor() {
		for height in [10, 11, 12] {
			let client = ScanConsistencyNodeClient::new("tip-a", false);
			let session = NodeReadSession::start(&client, "Session test").unwrap();
			client.set_body_tip(height, "tip-b");
			// Header-first sync can leave the header chain on A while the body
			// has switched to B. The old height-only check would accept this.
			assert_eq!(client.get_header_info_fresh(10).unwrap().hash, "tip-a");
			let error = session.verify_anchor(&client, "Session test").unwrap_err();
			assert!(
				error
					.to_string()
					.contains("body chain changed at height 10")
			);
			#[cfg(feature = "swaps")]
			assert!(session.fresh_tip(&client, "Session test").is_err());
			assert!(NodeReadSession::bind(&client, session.anchor, "Session test").is_err());
		}
	}

	#[test]
	fn node_read_session_accepts_body_extension_on_a_different_header_fork() {
		let client = ScanConsistencyNodeClient::new("tip-a", false);
		let session = NodeReadSession::start(&client, "Session test").unwrap();
		client.set_tip_height(12);
		*client.header_hash.lock() = "tip-b".to_owned();
		assert_eq!(client.get_header_info_fresh(10).unwrap().hash, "tip-b");

		session.verify_anchor(&client, "Session test").unwrap();
		#[cfg(feature = "swaps")]
		assert_eq!(
			session.fresh_tip(&client, "Session test").unwrap(),
			ChainTip {
				height: 12,
				hash: "tip-a:12".to_owned(),
			}
		);
		assert_eq!(
			NodeReadSession::start(&client, "Session test")
				.unwrap()
				.anchor
				.hash,
			"tip-a:12"
		);
	}

	#[test]
	fn node_read_session_rejects_inconsistent_ancestry_headers() {
		for wrong_hash in [true, false] {
			let client = ScanConsistencyNodeClient::new("tip-a", false);
			let session = NodeReadSession::start(&client, "Session test").unwrap();
			client.set_tip_height(12);
			// Corrupt the intermediate response, so validating only the tip's
			// header would miss it. Parent links must also match height and hash.
			{
				let mut links = client.header_links.lock();
				let header = links.get_mut("tip-a:11").unwrap();
				if wrong_hash {
					header.hash = "wrong-hash".to_owned();
				} else {
					header.height = 10;
				}
			}
			let error = session.verify_anchor(&client, "Session test").unwrap_err();
			assert!(error.to_string().contains("inconsistent ancestry header"));
			#[cfg(feature = "swaps")]
			assert!(session.fresh_tip(&client, "Session test").is_err());
		}
	}

	#[test]
	fn node_read_session_propagates_missing_ancestry_errors() {
		let client = ScanConsistencyNodeClient::new("tip-a", false);
		let session = NodeReadSession::start(&client, "Session test").unwrap();
		client.set_tip_height(12);
		client.header_links.lock().remove("tip-a:11");

		let error = session.verify_anchor(&client, "Session test").unwrap_err();
		assert!(
			error
				.to_string()
				.contains("Missing ancestry header tip-a:11")
		);
		#[cfg(feature = "swaps")]
		assert!(session.fresh_tip(&client, "Session test").is_err());
	}

	#[test]
	fn node_read_session_rejects_failover_during_ancestry_lookup() {
		let client = ScanConsistencyNodeClient::new("tip-a", false);
		let session = NodeReadSession::start(&client, "Session test").unwrap();
		client.set_tip_height(11);
		client.fail_over_on_next_header();

		let error = session.verify_anchor(&client, "Session test").unwrap_err();
		assert!(
			error
				.to_string()
				.contains("changed node while reading chain state")
		);
		#[cfg(feature = "swaps")]
		{
			*client.connection.lock() = session.connection;
			client.fail_over_on_next_header();
			let error = session.fresh_tip(&client, "Session test").unwrap_err();
			assert!(
				error
					.to_string()
					.contains("changed node while reading chain state")
			);
		}
	}

	#[test]
	fn node_read_session_handles_genesis_and_unchanged_tips_without_header_reads() {
		let client = ScanConsistencyNodeClient::new("tip-a", false);
		for height in [0, 10] {
			client.set_tip_height(height);
			client.header_links.lock().clear();
			let session = NodeReadSession::start(&client, "Session test").unwrap();
			session.verify_anchor(&client, "Session test").unwrap();
			#[cfg(feature = "swaps")]
			assert_eq!(
				session.fresh_tip(&client, "Session test").unwrap(),
				session.anchor
			);
		}
	}

	#[test]
	fn node_read_session_uses_fresh_reads_after_cache_refill() {
		let mut client = ScanConsistencyNodeClient::new("tip-a", false);
		let session = NodeReadSession::start(&client, "Session test").unwrap();
		client.refill_after_reset = Some(session.anchor.clone());
		client.set_tip_height(11);

		session.verify_anchor(&client, "Session test").unwrap();
		#[cfg(feature = "swaps")]
		assert_eq!(session.fresh_tip(&client, "Session test").unwrap().height, 11);

		client.set_header_hash("tip-b");
		let new_session = NodeReadSession::start(&client, "Session test").unwrap();
		assert_eq!(new_session.anchor.height, 11);
		assert_eq!(new_session.anchor.hash, "tip-b:11");
		NodeReadSession::bind(
			&client,
			ChainTip {
				height: 10,
				hash: "tip-b".to_owned(),
			},
			"Session test",
		)
		.expect("a stale cached header must not reject the current chain anchor");
	}

	#[test]
	fn node_read_session_rejects_reorg_and_rollback_despite_cache_refill() {
		let mut client = ScanConsistencyNodeClient::new("tip-a", false);
		let session = NodeReadSession::start(&client, "Session test").unwrap();
		client.refill_after_reset = Some(session.anchor.clone());

		for (height, hash, expected_error) in [
			(9, "tip-a", "node tip moved behind"),
			(11, "tip-b", "chain changed at height"),
		] {
			client.set_tip_height(height);
			client.set_header_hash(hash);
			let error = session.verify_anchor(&client, "Session test").unwrap_err();
			assert!(error.to_string().contains(expected_error));
			#[cfg(feature = "swaps")]
			{
				let error = session.fresh_tip(&client, "Session test").unwrap_err();
				assert!(error.to_string().contains(expected_error));
			}
		}
	}

	#[test]
	fn scan_anchor_can_be_established_after_initial_header_failover() {
		let client = ScanConsistencyNodeClient::new("tip-a", false);
		client.fail_over_on_next_header();

		let session = NodeReadSession::bind(
			&client,
			ChainTip {
				height: 10,
				hash: "tip-a".to_owned(),
			},
			"View-wallet scan",
		)
		.expect("initial failover to a node with the same anchor should be accepted");

		assert_eq!(session.connection.node_index, 1);
		assert_eq!(session.connection.generation, 1);
	}

	#[test]
	fn rewind_hash_scan_rejects_a_wrong_length_credential() {
		let client = ScanConsistencyNodeClient::new("tip-a", false);
		let session = NodeReadSession::bind(
			&client,
			ChainTip {
				height: 10,
				hash: "tip-a".to_owned(),
			},
			"View-wallet scan",
		)
		.expect("initial anchor should match");
		let mut secp =
			Secp256k1::with_caps(ContextFlag::Commit).expect("test secp context should initialize");

		let error = collect_chain_outputs_rewind_hash(
			&mut secp,
			0,
			&client,
			&session,
			Zeroizing::new("00".repeat(31)),
			0,
			Some(0),
			None,
		)
		.err()
		.expect("a rewind hash must contain exactly 32 bytes");

		assert!(matches!(error, Error::RewindHash(_)));
	}

	#[test]
	fn rewind_hash_scan_rejects_a_node_change_before_processing_the_page() {
		global::set_local_chain_type(ChainTypes::AutomatedTesting);
		let client = ScanConsistencyNodeClient::new("tip-a", true);
		let session = NodeReadSession::bind(
			&client,
			ChainTip {
				height: 10,
				hash: "tip-a".to_owned(),
			},
			"View-wallet scan",
		)
		.expect("initial anchor should match");
		let mut secp =
			Secp256k1::with_caps(ContextFlag::Commit).expect("test secp context should initialize");

		let error = collect_chain_outputs_rewind_hash(
			&mut secp,
			0,
			&client,
			&session,
			Zeroizing::new("00".repeat(32)),
			0,
			Some(0),
			None,
		)
		.err()
		.expect("a page returned after failover must be rejected");

		assert!(error
			.to_string()
			.contains("changed node while retrieving output pages"));
	}

	#[test]
	fn output_scan_prefetch_overlaps_processing_and_propagates_failures() -> Result<(), Error> {
		use std::cell::Cell;
		use std::sync::mpsc;
		use std::time::Duration;

		#[derive(Clone, Copy, Debug)]
		enum Case {
			Success,
			CorruptProof,
			NodeError,
			ConnectionError,
			NodeChange,
			DuplicateOutput,
			Interrupted,
		}

		let context_id = allocate_new_context(ChainTypes::Floonet, None, None)
			.map_err(|e| Error::GenericError(e.to_string()))?;
		let result = (|| {
			let mut secp = Secp256k1::with_caps(ContextFlag::Commit)?;
			let keychain = ExtKeychain::from_seed(&secp, &[43; 32], true)?;
			let builder = proof::ProofBuilder::new(&secp, &keychain)?;
			let mut outputs = Vec::new();
			for (child, amount, index) in [(1, 10, 5), (2, 20, 49)] {
				let id = ExtKeychain::derive_key_id(3, 0, 0, child, 0)?;
				let switch = SwitchCommitmentType::Regular;
				let commit = keychain.commit(&secp, amount, &id, switch)?;
				let rangeproof =
					proof::create(&mut secp, &keychain, &builder, amount, &id, switch, commit)?;
				outputs.push((commit.try_into()?, rangeproof, false, 1, index));
			}
			let caller_thread = std::thread::current().id();
			let rewind_hash =
				Zeroizing::new(ViewKey::rewind_hash(&secp, keychain.public_root_key(&secp)?)?.to_hex());
			for (case, view_only) in [
				Case::Success,
				Case::CorruptProof,
				Case::NodeError,
				Case::ConnectionError,
				Case::NodeChange,
				Case::DuplicateOutput,
				Case::Interrupted,
			]
			.into_iter()
			.flat_map(|case| [(case, false), (case, true)])
			{
				let mut first = outputs[0];
				let mut second = outputs[1];
				if matches!(case, Case::CorruptProof) {
					first.1.proof[secp::constants::SINGLE_BULLET_PROOF_SIZE - 1] ^= 1;
					second.4 = 9;
				}
				if matches!(case, Case::DuplicateOutput) {
					second = outputs[0];
					second.4 = 49;
				}

				let requests = Arc::new(Mutex::new(Vec::new()));
				let recorded_requests = requests.clone();
				let (processing_tx, processing_rx) = mpsc::channel();
				let processing_rx = Mutex::new(processing_rx);
				let (fetch_tx, fetch_rx) = mpsc::channel();
				let mut client = ScanConsistencyNodeClient::new("tip-a", false);
				let connection = client.connection.clone();
				let connection_error = client.connection_error.clone();
				let expected_connection = client.get_node_connection_id()?;
				client.output_page_handler = Some(Arc::new(move |start, end, max| {
					assert_ne!(std::thread::current().id(), caller_thread);
					assert_eq!(global::get_chain_type(context_id), ChainTypes::Floonet);
					recorded_requests.lock().push((start, end, max));
					match start {
						1 => Ok((50, 7, vec![first])),
						8 => {
							// The second fetch and first page's processing must overlap.
							// Either serial ordering times out instead of hanging the test.
							processing_rx
								.lock()
								.recv_timeout(Duration::from_secs(5))
								.expect("first page processing should start during the next fetch");
							fetch_tx
								.send(())
								.expect("processor should still be running");
							match case {
								Case::NodeError => {
									return Err(Error::Node("prefetch failed".into()));
								}
								Case::ConnectionError => {
									*connection_error.lock() =
										Some("node identity unavailable".into());
								}
								Case::NodeChange => {
									*connection.lock() = NodeConnectionId {
										node_index: 1,
										generation: 1,
									};
								}
								Case::Interrupted => interrupt_scan(context_id)?,
								_ => {}
							}
							// Leave another page available in the proof-error case. The
							// reader must stop when its handoff is rejected, without fetching it.
							let last = if matches!(case, Case::CorruptProof) {
								17
							} else {
								50
							};
							Ok((50, last, vec![second]))
						}
						_ => panic!("unexpected output page request: {} ({:?})", start, case),
					}
				}));
				let processing_started = Cell::new(false);
				let status = |message| {
					assert_eq!(std::thread::current().id(), caller_thread);
					if let StatusMessage::Scanning(..) = message {
						if !processing_started.replace(true) {
							processing_tx
								.send(())
								.expect("reader should still be running");
							fetch_rx.recv_timeout(Duration::from_secs(5)).expect(
								"next fetch should start before first page processing finishes",
							);
						}
					}
				};
				let scanned = if view_only {
					let session = NodeReadSession::bind(
						&client,
						ChainTip {
							height: 10,
							hash: "tip-a".to_owned(),
						},
						"View-wallet scan",
					)?;
					collect_chain_outputs_rewind_hash(
						&mut secp,
						context_id,
						&client,
						&session,
						rewind_hash.clone(),
						1,
						Some(50),
						Some(&status),
					)
					.map(|view| {
						assert_eq!(view.total_balance, 30);
						assert_eq!(view.last_pmmr_index, 50);
						assert_eq!(view.rewind_hash, rewind_hash);
						view.output_result
							.iter()
							.map(|out| (out.mmr_index, out.value))
							.collect::<Vec<(u64, u64)>>()
					})
				} else {
					collect_chain_outputs_bound(
						&mut secp,
						context_id,
						&keychain,
						client,
						expected_connection,
						1,
						PmmrEndExpectation::Exact(50),
						false,
						None,
						Some(&status),
					)
					.map(|(owned, replay)| {
						assert!(replay.is_empty());
						owned
							.iter()
							.map(|out| (out.mmr_index, out.value))
							.collect::<Vec<(u64, u64)>>()
					})
				};
				release_interrupt_scan(context_id);
				assert!(processing_started.get());
				assert_eq!(
					*requests.lock(),
					vec![(1, Some(50), 1000), (8, Some(50), 1000)],
					"pagination must follow the returned cursor: {:?}",
					case,
				);
				match case {
					Case::Success => {
						assert_eq!(scanned?, vec![(5, 10), (49, 20)]);
					}
					Case::CorruptProof => assert!(matches!(scanned, Err(Error::Secp(_)))),
					Case::NodeError => {
						assert!(matches!(scanned, Err(Error::Node(msg)) if msg == "prefetch failed"))
					}
					Case::ConnectionError => {
						assert!(
							matches!(scanned, Err(Error::Node(msg)) if msg == "node identity unavailable")
						)
					}
					Case::NodeChange => assert!(
						scanned
							.expect_err("changed node must fail")
							.to_string()
							.contains("changed node while retrieving output pages")
					),
					Case::DuplicateOutput => assert!(
						scanned
							.expect_err("duplicate must fail")
							.to_string()
							.contains("more than once")
					),
					Case::Interrupted => assert!(matches!(scanned, Err(Error::Interrupted))),
				}
			}
			Ok(())
		})();
		release_interrupt_scan(context_id);
		release_context(context_id).map_err(|e| Error::GenericError(e.to_string()))?;
		result
	}

	#[test]
	fn ordinary_wallet_scan_rejects_a_node_change_before_processing_the_page() {
		global::set_local_chain_type(ChainTypes::AutomatedTesting);
		let client = ScanConsistencyNodeClient::new("tip-a", true);
		let mut secp =
			Secp256k1::with_caps(ContextFlag::Commit).expect("test secp context should initialize");
		let keychain = ExtKeychain::from_seed(&secp, &[1_u8; 32], true)
			.expect("test keychain should initialize");

		let error = collect_chain_outputs(&mut secp, 0, &keychain, client, 0, Some(0), false, None)
			.expect_err("an ordinary scan page returned after failover must be rejected");

		assert!(error
			.to_string()
			.contains("changed node while retrieving output pages"));
	}

	#[test]
	fn rewind_hash_scan_allows_the_tip_to_advance_past_the_anchor() {
		let client = ScanConsistencyNodeClient::new("tip-a", false);
		let anchor = ChainTip {
			height: 10,
			hash: "tip-a".to_owned(),
		};
		let session = NodeReadSession::bind(&client, anchor.clone(), "View-wallet scan")
			.expect("initial anchor should match");
		client.set_tip_height(11);

		session
			.verify_anchor(&client, "View-wallet scan")
			.expect("a chain extension that preserves the anchor must be accepted");
	}

	#[test]
	fn rewind_hash_scan_rejects_an_anchor_hash_change_after_scanning() {
		let client = ScanConsistencyNodeClient::new("tip-a", false);
		let anchor = ChainTip {
			height: 10,
			hash: "tip-a".to_owned(),
		};
		let session = NodeReadSession::bind(&client, anchor.clone(), "View-wallet scan")
			.expect("initial anchor should match");
		client.set_header_hash("tip-b");

		let error = session
			.verify_anchor(&client, "View-wallet scan")
			.expect_err("a changed anchor hash must invalidate the result");

		assert!(error.to_string().contains("chain changed at height 10"));
	}

	#[test]
	fn rewind_hash_scan_rejects_an_anchor_from_a_different_node_fork() {
		let client = ScanConsistencyNodeClient::new("tip-b", false);
		let anchor = ChainTip {
			height: 10,
			hash: "tip-a".to_owned(),
		};

		let error = NodeReadSession::bind(&client, anchor, "View-wallet scan")
			.expect_err("a different node fork must not satisfy the scan anchor");

		assert!(error
			.to_string()
			.contains("chain anchor changed at height 10"));
	}
}
