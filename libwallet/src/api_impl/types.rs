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

//! Types specific to the wallet api, mostly argument serialization

use crate::proof::proofaddress::ProvableAddress;
use crate::slate_versions::SlateVersion;
use crate::types::OutputData;
use mwc_wallet_util::mwc_core::core::Output;
use mwc_wallet_util::mwc_core::libtx::secp_ser;
use mwc_wallet_util::mwc_crates::secp::pedersen;
use mwc_wallet_util::mwc_crates::serde::{self, Deserialize, Serialize};
use mwc_wallet_util::mwc_crates::zeroize::Zeroizing;
use mwc_wallet_util::mwc_keychain::{BlindingFactor, Identifier};
use std::collections::HashSet;
use std::fmt;

use mwc_wallet_util::mwc_crates::chrono::prelude::*;

/// Send TX API Args
// TODO: This is here to ensure the legacy V1 API remains intact
// remove this when v1 api is removed
#[derive(Clone, Serialize, Deserialize)]
#[serde(crate = "serde")]
pub struct SendTXArgs {
	/// amount to send
	pub amount: u64,
	/// minimum confirmations
	pub minimum_confirmations: u64,
	/// payment method
	pub method: String,
	/// destination url
	pub dest: String,
	/// Max number of outputs
	pub max_outputs: usize,
	/// Number of change outputs to generate
	pub num_change_outputs: usize,
	/// whether to use all outputs (combine)
	pub selection_strategy_is_use_all: bool,
	/// Optional message, that will be signed
	pub message: Option<String>,
	/// Optional slate version to target when sending
	pub target_slate_version: Option<u16>,
}

/// Type for storing amounts (in nanomwcs).
/// Serializes as a string but can deserialize from a string or u64.
#[derive(Serialize, Deserialize)]
#[serde(crate = "serde")]
pub struct Amount(#[serde(with = "secp_ser::string_or_u64")] pub u64);

/// V2 Init / Send TX API Args
#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(crate = "serde")]
pub struct InitTxArgs {
	/// Spend all eligible inputs from the requested account, including the fee.
	#[serde(default)]
	pub use_max_amount: bool,
	/// Commitments forbidden by the initiating application, regardless of maturity.
	#[serde(default)]
	pub excluded_outputs: HashSet<String>,
	/// Exact fee approved from an estimate. None lets selection calculate the fee.
	/// Uses the same fixed-fee selection policy as late-lock finalization.
	#[serde(default)]
	pub fixed_fee: Option<u64>,
	/// The human readable account name from which to draw outputs
	/// for the transaction, overriding whatever the active account is as set via the
	/// [`set_active_account`](../mwc_wallet_api/owner/struct.Owner.html#method.set_active_account) method.
	/// If omitted, use the active account. An unknown name is rejected.
	#[serde(default)]
	pub src_acct_name: Option<String>,
	#[serde(with = "secp_ser::string_or_u64")]
	/// The amount to send, in nano MWC. (`1 MWC = 1_000_000_000 nMWC`)
	pub amount: u64,
	/// Does the amount include the fee, or will fees be spent in addition to the amount?
	pub amount_includes_fee: Option<bool>,
	#[serde(with = "secp_ser::string_or_u64")]
	/// The minimum number of confirmations an output
	/// should have in order to be included in the transaction.
	#[serde(default = "InitTxArgs::default_minimum_confirmations")]
	pub minimum_confirmations: u64,
	/// By default, the wallet selects as many inputs as possible in a
	/// transaction, to reduce the Output set and the fees. The wallet will attempt to spend
	/// include up to `max_outputs` in a transaction, however if this is not enough to cover
	/// the whole amount, the wallet will include more outputs. This parameter should be considered
	/// a soft limit.
	#[serde(default = "InitTxArgs::default_max_outputs")]
	pub max_outputs: usize,
	/// The target number of change outputs to create in the transaction.
	/// The actual number created will be `num_change_outputs` + whatever remainder is needed.
	#[serde(default = "InitTxArgs::default_num_change_outputs")]
	pub num_change_outputs: usize,
	/// If `true`, attempt to use up as many outputs as
	/// possible to create the transaction, up the 'soft limit' of `max_outputs`. This helps
	/// to reduce the size of the UTXO set and the amount of data stored in the wallet, and
	/// minimizes fees. This will generally result in many inputs and a large change output(s),
	/// usually much larger than the amount being sent. If `false`, the transaction will include
	/// as many outputs as are needed to meet the amount, (and no more) starting with the smallest
	/// value outputs.
	#[serde(default = "InitTxArgs::default_selection_strategy_is_use_all")]
	pub selection_strategy_is_use_all: bool,
	/// An optional participant message to include alongside the sender's public
	/// ParticipantData within the slate. This message will include a signature created with the
	/// sender's private excess value, and will be publically verifiable. Note this message is for
	/// the convenience of the participants during the exchange; it is not included in the final
	/// transaction sent to the chain. The message will be truncated to 256 characters.
	#[serde(default)]
	pub message: Option<String>,
	/// Optionally set the output target slate version (acceptable
	/// down to the minimum slate version compatible with the current. If `None` the slate
	/// is generated with the least (V2,V3).
	/// Value 4 will trigger a compact_slate workflow that is required for slatepack
	#[serde(default)]
	pub target_slate_version: Option<u16>,
	/// Number of blocks from current after which TX should be ignored
	#[serde(with = "secp_ser::opt_string_or_u64")]
	#[serde(default)]
	pub ttl_blocks: Option<u64>,
	/// If set, require a payment proof for the particular recipient.
	/// Invoice processing rejects this option because invoice payment proofs are unsupported.
	#[serde(serialize_with = "ProvableAddress::serialize_option_as_string")]
	#[serde(default)]
	pub payment_proof_recipient_address: Option<ProvableAddress>,
	/// address of another party to store in tx history.
	#[serde(default)]
	pub address: Option<String>,
	/// If true, just return an estimate of the resulting slate, containing fees and amounts
	/// locked without actually locking outputs or creating the transaction. Note if this is set to
	/// 'true', the amount field in the slate will contain the total amount locked, not the provided
	/// transaction amount. Invoice processing rejects `Some(true)`; use `init_send_tx`
	/// with the invoice amount for estimates.
	#[serde(default)]
	pub estimate_only: Option<bool>,
	/// If true, exclude change outputs from minimum_confirmation settings. Instead --min_conf_change_outputs
	/// will be used for the minimum_confirmation value for all change_outputs. All non change outputs will continue
	/// to use the --min_conf parameter.
	#[serde(default)]
	pub exclude_change_outputs: Option<bool>,
	/// The minimum number of confirmations an output that is a change output
	/// should have in order to be included in the transaction.
	/// This parameter is only used if exclude_change_outputs is true.
	#[serde(default = "InitTxArgs::default_change_output_minimum_confirmations")]
	pub minimum_confirmations_change_outputs: u64,
	/// Sender arguments. If present, the underlying function will also attempt to send the
	/// transaction to a destination and optionally finalize the result
	#[serde(default)]
	pub send_args: Option<InitTxSendArgs>,
	/// Selected outputs. If none, will use all outputs
	pub outputs: Option<HashSet<String>>, // outputs to include into the transaction
	/// Slatepack recipient. If defined will send as a slatepack. Otherwise as not encrypted. Will be ignored for MQS
	/// ProvableAddress has to be tor (ed25519_dalek::PublicKey) address
	#[serde(serialize_with = "ProvableAddress::serialize_option_as_string")]
	pub slatepack_recipient: Option<ProvableAddress>,
	/// if flagged, create the transaction as late-locked, i.e. don't select actual
	/// inputs until just before finalization. This feature make sense for files and slatepacks,
	/// because we don't want outputs to be reserved for a long time.
	#[serde(default)]
	pub late_lock: Option<bool>,
	/// Minimal fee. Can be used to bump fee higher then usual value.
	pub min_fee: Option<u64>,
}

/// The transaction-construction preferences that must survive between a
/// late-lock send and its eventual finalization.
///
/// This is intentionally a projection of [`InitTxArgs`], rather than a copy of
/// the complete API request. Transport-only data such as `send_args` can
/// contain receiver credentials and must never become part of a durable private
/// transaction context.
#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(crate = "serde")]
pub struct LateLockArgs {
	/// Keep exclusions across restart and delayed input selection.
	#[serde(default)]
	pub excluded_outputs: HashSet<String>,
	/// Minimum confirmations required for selected inputs.
	#[serde(with = "secp_ser::string_or_u64")]
	#[serde(default = "InitTxArgs::default_minimum_confirmations")]
	pub minimum_confirmations: u64,
	/// Soft limit for the number of selected outputs.
	#[serde(default = "InitTxArgs::default_max_outputs")]
	pub max_outputs: usize,
	/// Target number of change outputs.
	#[serde(default = "InitTxArgs::default_num_change_outputs")]
	pub num_change_outputs: usize,
	/// Whether selection should consume as many eligible outputs as possible.
	#[serde(default = "InitTxArgs::default_selection_strategy_is_use_all")]
	pub selection_strategy_is_use_all: bool,
	/// Participant message retained for transaction construction.
	#[serde(default)]
	pub message: Option<String>,
	/// Number of blocks after which the transaction expires.
	#[serde(with = "secp_ser::opt_string_or_u64")]
	#[serde(default)]
	pub ttl_blocks: Option<u64>,
	/// Counterparty address recorded in the transaction log.
	#[serde(default)]
	pub address: Option<String>,
	/// Whether change outputs use their own confirmation threshold.
	#[serde(default)]
	pub exclude_change_outputs: Option<bool>,
	/// Confirmation threshold for change outputs.
	#[serde(default = "InitTxArgs::default_change_output_minimum_confirmations")]
	pub minimum_confirmations_change_outputs: u64,
	/// Explicit output identifiers to select, when supplied.
	#[serde(default)]
	pub outputs: Option<HashSet<String>>,
	/// Optional fee floor selected by the caller.
	#[serde(default)]
	pub min_fee: Option<u64>,
}

impl From<&InitTxArgs> for LateLockArgs {
	fn from(args: &InitTxArgs) -> Self {
		Self {
			excluded_outputs: args.excluded_outputs.clone(),
			minimum_confirmations: args.minimum_confirmations,
			max_outputs: args.max_outputs,
			num_change_outputs: args.num_change_outputs,
			selection_strategy_is_use_all: args.selection_strategy_is_use_all,
			message: args.message.clone(),
			ttl_blocks: args.ttl_blocks,
			address: args.address.clone(),
			exclude_change_outputs: args.exclude_change_outputs,
			minimum_confirmations_change_outputs: args.minimum_confirmations_change_outputs,
			outputs: args.outputs.clone(),
			min_fee: args.min_fee,
		}
	}
}

/// Send TX API Args, for convenience functionality that inits the transaction and sends
/// in one go
#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(crate = "serde")]
pub struct InitTxSendArgs {
	/// The transaction method. Can currently be 'http' .
	pub method: String,
	/// The destination, contents will depend on the particular method
	pub dest: String,
	/// receiver wallet apisecret. Applicable to http/https address only.
	/// Zeroized on drop.
	#[serde(default)]
	pub apisecret: Option<Zeroizing<String>>,
	/// Whether to finalize the result immediately if the send was successful
	#[serde(default = "InitTxSendArgs::default_finalize")]
	pub finalize: bool,
	/// Whether to post the transasction if the send and finalize were successful
	#[serde(default = "InitTxSendArgs::default_post_tx")]
	pub post_tx: bool,
	/// Whether to bypass Dandelion and broadcast the transaction in the fluff phase.
	/// If false, submit the transaction through the Dandelion stem phase.
	#[serde(default = "InitTxSendArgs::default_fluff")]
	pub fluff: bool,
}

impl Default for InitTxArgs {
	fn default() -> InitTxArgs {
		InitTxArgs {
			use_max_amount: false,
			excluded_outputs: HashSet::new(),
			fixed_fee: None,
			src_acct_name: None,
			amount: 0,
			amount_includes_fee: None,
			minimum_confirmations: 10,
			max_outputs: 500,
			num_change_outputs: 1,
			selection_strategy_is_use_all: true,
			message: None,
			target_slate_version: None,
			ttl_blocks: None,
			estimate_only: Some(false),
			payment_proof_recipient_address: None,
			address: None,
			exclude_change_outputs: Some(false),
			minimum_confirmations_change_outputs: 1,
			send_args: None,
			late_lock: Some(false),
			outputs: None,
			slatepack_recipient: None,
			min_fee: None,
		}
	}
}

impl InitTxArgs {
	/// A recipient explicitly requests SP, except over MQS, which exchanges
	/// JSON. Version 4 alone selects compact construction and can still be used
	/// as V3 JSON; defer its size check until an SP encoder is actually selected.
	pub(crate) fn slatepack_requested(&self) -> bool {
		self.send_args.as_ref().map(|args| args.method.as_str()) != Some("mwcmqs")
			&& self.slatepack_recipient.is_some()
	}

	fn default_change_output_minimum_confirmations() -> u64 {
		1
	}
	fn default_minimum_confirmations() -> u64 {
		10
	}
	fn default_max_outputs() -> usize {
		500
	}
	fn default_num_change_outputs() -> usize {
		1
	}
	fn default_selection_strategy_is_use_all() -> bool {
		false
	}
}

impl InitTxSendArgs {
	fn default_finalize() -> bool {
		true
	}
	fn default_post_tx() -> bool {
		true
	}
	fn default_fluff() -> bool {
		// Preserve the legacy API behavior for requests that omit `fluff`. Although
		// `true` bypasses the Dandelion stem phase, changing this default would alter
		// transaction propagation for existing clients.
		true
	}
}

/// V2 Issue Invoice Tx Args
#[derive(Clone, Serialize, Deserialize)]
#[serde(crate = "serde")]
pub struct IssueInvoiceTxArgs {
	/// The human readable account name to which the received funds should be added
	/// overriding whatever the active account is as set via the
	/// [`set_active_account`](../mwc_wallet_api/owner/struct.Owner.html#method.set_active_account) method.
	#[serde(default)]
	pub dest_acct_name: Option<String>,
	/// The invoice amount in nanomwcs. (`1 G = 1_000_000_000nG`)
	#[serde(with = "secp_ser::string_or_u64")]
	pub amount: u64,
	/// Optional message, that will be signed
	#[serde(default)]
	pub message: Option<String>,
	/// Optionally set the output target slate version (acceptable
	/// down to the minimum slate version compatible with the current. If `None` the slate
	/// is generated with the latest version.
	#[serde(default)]
	pub target_slate_version: Option<u16>,
	/// recipient address
	#[serde(default)]
	pub address: Option<String>,
	/// Slatepack recipient. If defined will send as a slatepack. Otherwise as not encrypted. Will be ignored for MQS
	/// ProvableAddress has to be tor (ed25519_dalek::PublicKey) address
	#[serde(default)]
	pub slatepack_recipient: Option<ProvableAddress>,
}

impl Default for IssueInvoiceTxArgs {
	fn default() -> IssueInvoiceTxArgs {
		IssueInvoiceTxArgs {
			dest_acct_name: None,
			amount: 0,
			message: None,
			target_slate_version: None,
			address: None,
			slatepack_recipient: None,
		}
	}
}

/// Replay-attack mitigation configuration.
///
/// # Node trust model
///
/// Height-based detection compares the build height authenticated inside an
/// owned output's rangeproof with the inclusion height reported by the
/// configured node. The inclusion height is not authenticated by the
/// rangeproof. By design, the wallet treats its node as the authoritative chain
/// source and may automatically sign and broadcast a fee-bearing defensive
/// self-spend based on that comparison. Users should therefore connect the
/// wallet to their own trusted private node; an untrusted node is outside this
/// mitigation's threat model and can provoke unnecessary self-spends.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(crate = "serde")]
pub struct ReplayMitigationConfig {
	/// Enable automatic defensive self-spends for detected replay candidates.
	pub replay_mitigation_flag: bool,
	/// Minimum output amount eligible for an automatic defensive self-spend.
	pub replay_mitigation_min_amount: u64,
}

impl Default for ReplayMitigationConfig {
	fn default() -> ReplayMitigationConfig {
		ReplayMitigationConfig {
			// Enabled by default under the trusted-private-node model documented
			// above. Only outputs above 1 MWC are consolidated, so dust replays
			// cannot force fee-burning transactions.
			replay_mitigation_flag: true,
			replay_mitigation_min_amount: 1_000_000_000,
		}
	}
}

/// Sort tx retrieval order
#[derive(Clone, Serialize, Deserialize)]
#[serde(crate = "serde")]
pub enum RetrieveTxQuerySortOrder {
	/// Ascending
	Asc,
	/// Descending
	Desc,
}

/// Valid sort fields for a transaction list retrieval query
#[derive(Clone, Serialize, Deserialize)]
#[serde(crate = "serde")]
pub enum RetrieveTxQuerySortField {
	/// Transaction Id
	Id,
	/// Creation Timestamp
	CreationTimestamp,
	/// Confirmation Timestamp
	ConfirmationTimestamp,
	/// TotalAmount (AmountCredited-AmountDebited)
	TotalAmount,
	/// Amount Credited
	AmountCredited,
	/// Amount Debited
	AmountDebited,
}

/// Retrieve Transaction List Pagination Arguments
#[derive(Clone, Serialize, Deserialize)]
#[serde(crate = "serde")]
pub struct RetrieveTxQueryArgs {
	/// Retrieve transactions with an id higher than or equal to the given
	/// If None, consider items from the first transaction and later
	pub min_id: Option<u32>,
	/// Retrieve tranactions with an id less than or equal to the given
	/// If None, consider items from the last transaction and earlier
	pub max_id: Option<u32>,
	/// The maximum number of transactions to return
	/// if both `before_id_inc` and `after_id_inc` are supplied, this will apply
	/// to the before and earlier set
	pub limit: Option<u32>,
	/// whether to exclude cancelled transactions in the returned set
	pub exclude_cancelled: Option<bool>,
	/// whether to only consider outstanding transactions
	pub include_outstanding_only: Option<bool>,
	/// whether to only consider confirmed-only transactions
	pub include_confirmed_only: Option<bool>,
	/// whether to only consider sent transactions
	pub include_sent_only: Option<bool>,
	/// whether to only consider received transactions
	pub include_received_only: Option<bool>,
	/// whether to only consider coinbase transactions
	pub include_coinbase_only: Option<bool>,
	/// whether to only consider reverted transactions
	pub include_reverted_only: Option<bool>,
	/// lower bound on the total amount (amount_credited - amount_debited), inclusive
	#[serde(with = "secp_ser::opt_string_or_u64")]
	#[serde(default)]
	pub min_amount: Option<u64>,
	/// higher bound on the total amount (amount_credited - amount_debited), inclusive
	#[serde(with = "secp_ser::opt_string_or_u64")]
	#[serde(default)]
	pub max_amount: Option<u64>,
	/// lower bound on the creation timestamp, inclusive
	pub min_creation_timestamp: Option<DateTime<Utc>>,
	/// higher bound on on the creation timestamp, inclusive
	pub max_creation_timestamp: Option<DateTime<Utc>>,
	/// lower bound on the confirmation timestamp, inclusive
	pub min_confirmed_timestamp: Option<DateTime<Utc>>,
	/// higher bound on the confirmation timestamp, inclusive
	pub max_confirmed_timestamp: Option<DateTime<Utc>>,
	/// Field within the tranasction list on which to sort
	/// defaults to ID if not present
	pub sort_field: Option<RetrieveTxQuerySortField>,
	/// Sort order, defaults to ASC if not present (earliest is first)
	pub sort_order: Option<RetrieveTxQuerySortOrder>,
}

impl Default for RetrieveTxQueryArgs {
	fn default() -> Self {
		Self {
			min_id: None,
			max_id: None,
			limit: None,
			exclude_cancelled: Some(false),
			include_outstanding_only: Some(false),
			include_confirmed_only: Some(false),
			include_sent_only: Some(false),
			include_received_only: Some(false),
			include_coinbase_only: Some(false),
			include_reverted_only: Some(false),
			min_amount: None,
			max_amount: None,
			min_creation_timestamp: None,
			max_creation_timestamp: None,
			min_confirmed_timestamp: None,
			max_confirmed_timestamp: None,
			sort_field: Some(RetrieveTxQuerySortField::Id),
			sort_order: Some(RetrieveTxQuerySortOrder::Asc),
		}
	}
}

/// Coinbase request containing the candidate reward parameters and binding digest.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(crate = "serde", deny_unknown_fields)]
pub struct BlockFees {
	/// fees
	#[serde(with = "secp_ser::string_or_u64")]
	pub fees: u64,
	/// height
	#[serde(with = "secp_ser::string_or_u64")]
	pub height: u64,
	/// Optional coinbase key reuse request. The wallet may replace an ineligible
	/// requested key with the next available key in its response.
	pub key_id: Option<Identifier>,
	/// Consensus digest of the candidate's complete input binding context,
	/// encoded as a hexadecimal hash like other node/wallet RPC hash fields.
	pub binding_digest: String,
}

impl BlockFees {
	/// return key id
	pub fn key_id(&self) -> Option<Identifier> {
		self.key_id.clone()
	}
}

/// Map Outputdata to commits
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(crate = "serde")]
pub struct OutputCommitMapping {
	/// Output Data
	pub output: OutputData,
	/// The commit
	#[serde(
		serialize_with = "secp_ser::as_hex",
		deserialize_with = "secp_ser::commitment_from_hex"
	)]
	pub commit: pedersen::Commitment,
}

/// Node height result
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(crate = "serde")]
pub struct NodeHeightResult {
	/// Last known height
	#[serde(with = "secp_ser::string_or_u64")]
	pub height: u64,
	/// Hash
	pub header_hash: String,
	/// Whether this height was updated from the node
	pub updated_from_node: bool,
}

/// Version request result
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(crate = "serde")]
pub struct VersionInfo {
	/// API version
	pub foreign_api_version: u16,
	/// Slate version
	pub supported_slate_versions: Vec<SlateVersion>,
}

/// Ownership proof for addresses & root public keys
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(crate = "serde")]
pub struct PubKeySignature {
	/// Public key
	pub public_key: String,
	/// Signature
	pub signature: String,
}

/// Ownership proof for addresses & root public keys
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(crate = "serde")]
pub struct OwnershipProof {
	/// Name of the network
	pub network: String,
	/// Message to sign
	pub message: String,

	/// Proof for the root public key. Validation can derive a rewind-only viewing
	/// credential from it, but that credential does not prove spend ownership of
	/// outputs returned by a rewind scan.
	pub wallet_root: Option<PubKeySignature>,
	/// Proof for the tor address
	pub tor_address: Option<PubKeySignature>,
	/// Proof for MQS address
	pub mqs_address: Option<PubKeySignature>,
}

/// Ownership validation results
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(crate = "serde")]
pub struct OwnershipProofValidation {
	/// Network name
	pub network: String,
	/// Message that was signed
	pub message: String,

	/// Rewind hash derived from the authenticated wallet-root public key. Scan
	/// matches made with it are view-only and are not proof of spend ownership.
	pub viewing_key: Option<String>,
	/// Tor address
	pub tor_address: Option<String>,
	/// MQS address
	pub mqs_address: Option<String>,
}

impl OwnershipProofValidation {
	/// Build empty instance
	pub fn empty(message: String) -> Self {
		OwnershipProofValidation {
			network: String::new(),
			message,
			viewing_key: None,
			tor_address: None,
			mqs_address: None,
		}
	}
}

/// Canonical integer fee units stored in new swap records.
///
/// The tagged representation makes the unit part of the persisted value and
/// prevents a rate from being accidentally interpreted as a flat fee or gwei.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(crate = "serde", rename_all = "snake_case")]
pub enum SecondaryFeeUnits {
	/// Satoshis/litoshis/duffs per 1,000 virtual bytes. This is the exact
	/// integer representation of the user-facing per-vbyte rate with up to
	/// three decimal places: 1.4 atomic units/vB is stored as 1,400 here.
	RatePerKvb(u64),
	/// Flat fee in the currency's smallest atomic unit.
	FlatAtomic(u64),
	/// Ethereum-family gas budget in whole gwei.
	EthereumGwei(u64),
}

fn display_scaled(f: &mut fmt::Formatter<'_>, value: u64, decimal_places: u32) -> fmt::Result {
	if decimal_places == 0 {
		return write!(f, "{}", value);
	}
	let scale = 10_u64.pow(decimal_places);
	let characteristic = value / scale;
	let mantissa = value % scale;
	if mantissa == 0 {
		return write!(f, "{}", characteristic);
	}
	let mut mantissa = format!("{:0width$}", mantissa, width = decimal_places as usize);
	while mantissa.ends_with('0') {
		mantissa.pop();
	}
	write!(f, "{}.{}", characteristic, mantissa)
}

impl fmt::Display for SecondaryFeeUnits {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::RatePerKvb(value) => display_scaled(f, *value, 3),
			Self::FlatAtomic(value) => display_scaled(f, *value, 8),
			Self::EthereumGwei(value) => write!(f, "{}", value),
		}
	}
}

/// Init swap operation
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(crate = "serde")]
pub struct SwapStartArgs {
	/// MWC to send
	pub mwc_amount: u64,
	/// Outputs to trade
	pub outputs: Option<Vec<String>>, // Outputs to select for this swap. Must be unlocked but can belong to other trades.
	/// Secondary currency
	pub secondary_currency: String,
	/// Secondary to recieve
	pub secondary_amount: String,
	/// Secondary currency redeem address
	pub secondary_redeem_address: String,
	/// Transaction fee as an exact decimal string in the currency-specific
	/// human-readable unit. JSON callers must quote this value. It is converted
	/// to checked integer units before a swap is created.
	pub secondary_fee: Option<String>,
	/// Locking order (True, seller does locking first)
	pub seller_lock_first: bool,
	/// Minimum confirmation number for the inputs to spend
	pub minimum_confirmations: Option<u64>,
	/// Required confirmations for MWC Locking
	pub mwc_confirmations: u64,
	/// Required confirmations for BTC Locking
	pub secondary_confirmations: u64,
	/// Time interval for message exchange session.
	pub message_exchange_time_sec: u64,
	/// Time interval needed to redeem or execute a refund transaction.
	pub redeem_time_sec: u64,
	/// Method how we are sending message to the buyer
	pub buyer_communication_method: String,
	/// Buyer destination address
	pub buyer_communication_address: String,
	/// ElectrumX URI1
	pub electrum_node_uri1: Option<String>,
	/// ElectrumX failover URI2
	pub electrum_node_uri2: Option<String>,
	/// Ethereum Swap Contract Address
	pub eth_swap_contract_address: Option<String>,
	/// ERC20 Swap Contract Address
	pub erc20_swap_contract_address: Option<String>,
	/// Ethereum Infura Project Id
	pub eth_infura_project_id: Option<String>,
	/// Ethereum transfer to users' private wallet directly
	pub eth_redirect_to_private_wallet: Option<bool>,
	/// Dry run flag. Use true if you want to validate config
	pub dry_run: bool,
	/// Tag for this offer. Needed for swap marketplace related offers management
	pub tag: Option<String>,
}

/// Serialize a blinding factor without leaving its temporary hex form in memory.
fn serialize_blinding_factor<S>(blind: &BlindingFactor, serializer: S) -> Result<S::Ok, S::Error>
where
	S: serde::Serializer,
{
	use mwc_wallet_util::mwc_util::ToHex;

	// The JSON response intentionally contains the blind, but its temporary hex
	// allocation must not remain in process memory after serialization.
	let blind_hex = Zeroizing::new(blind.as_ref().to_hex());
	serializer.serialize_str(&blind_hex)
}

/// Build output result
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(crate = "serde")]
pub struct BuiltOutput {
	/// Blinding Factor
	#[serde(
		serialize_with = "serialize_blinding_factor",
		deserialize_with = "secp_ser::blind_from_hex"
	)]
	pub blind: BlindingFactor,
	/// Key Identifier
	pub key_id: Identifier,
	/// Output
	pub output: Output,
}

#[cfg(test)]
mod built_output_tests {
	use super::*;
	use mwc_wallet_util::mwc_crates::serde_json;

	#[test]
	fn blinding_factor_serializer_preserves_hex_wire_format() {
		let blind = BlindingFactor::from_slice(&[0xabu8; 32]).unwrap();
		let mut serialized = Vec::new();
		let mut serializer = serde_json::Serializer::new(&mut serialized);

		serialize_blinding_factor(&blind, &mut serializer).unwrap();

		assert_eq!(serialized, format!("\"{}\"", "ab".repeat(32)).into_bytes());
	}
}

#[cfg(test)]
mod secondary_fee_tests {
	use super::*;
	use mwc_wallet_util::mwc_crates::serde_json;

	#[test]
	fn secondary_fee_json_input_must_be_a_string() {
		assert_eq!(serde_json::from_str::<String>(r#""1.400""#).unwrap(), "1.400");
		assert!(serde_json::from_str::<String>("1.4").is_err());
	}

	#[test]
	fn persisted_fee_units_include_their_unit() {
		let fee = SecondaryFeeUnits::RatePerKvb(1_400);
		assert_eq!(
			serde_json::to_string(&fee).unwrap(),
			r#"{"rate_per_kvb":1400}"#
		);
		assert_eq!(fee.to_string(), "1.4");
		assert_eq!(SecondaryFeeUnits::FlatAtomic(10_000).to_string(), "0.0001");
	}
}
