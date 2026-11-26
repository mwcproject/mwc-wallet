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

use crate::cli::command_loop;
use mwc_wallet_config::MWC_WALLET_DIR;
use mwc_wallet_util::mwc_api::TLSConfig;
use mwc_wallet_util::mwc_core;
use mwc_wallet_util::mwc_crates::ed25519_dalek;
use mwc_wallet_util::mwc_crates::rpassword;
use mwc_wallet_util::mwc_crates::secp::constants::PEDERSEN_COMMITMENT_SIZE;
use mwc_wallet_util::mwc_crates::secp::key::SecretKey;
use mwc_wallet_util::mwc_crates::secp::{ContextFlag, Secp256k1};
use mwc_wallet_util::mwc_crates::zeroize::Zeroizing;
use mwc_wallet_util::mwc_keychain;
use mwc_wallet_util::mwc_util::cli::ArgMatchesExt;
use mwc_wallet_util::mwc_util::file::get_owner_only_first_line_zeroizing;
use mwc_wallet_util::mwc_util::init_global_runtime;
use mwc_wallet_util::mwc_util::ZeroingString;
use mwc_wallet_util::Mutex;

use crate::cmd::wallet::MIN_COMPAT_NODE_VERSION;
use mwc_wallet_api::Owner;
use mwc_wallet_config::{MQSConfig, WalletConfig};
use mwc_wallet_controller::controller::stop_foreign_api_running;
use mwc_wallet_controller::{command, Error};
use mwc_wallet_impls::tor::config::is_tor_address;
use mwc_wallet_impls::{DefaultLCProvider, DefaultWalletImpl};
use mwc_wallet_impls::{PathToSlateGetter, SlateGetter};
use mwc_wallet_libwallet::proof::proofaddress;
use mwc_wallet_libwallet::proof::proofaddress::ProvableAddress;
use mwc_wallet_libwallet::slatepack::validate_slatepack_receive_direction;
#[cfg(feature = "swaps")]
use mwc_wallet_libwallet::swap::types::Currency;
use mwc_wallet_libwallet::types::{
	U64_DATA_IDX_ADDRESS_INDEX, U64_DATA_IDX_LAST_WORKING_NODE_INDEX,
};
use mwc_wallet_libwallet::{
	wallet_lock, IssueInvoiceTxArgs, NodeClient, SwapStartArgs, WalletInst, WalletLCProvider,
};
use mwc_wallet_libwallet::{Slate, SlatePurpose};
use mwc_wallet_util::mwc_core::core::amount_to_hr_string;
/// Argument parsing and error handling for wallet commands
use mwc_wallet_util::mwc_crates::clap::ArgMatches;
use mwc_wallet_util::mwc_crates::linefeed::terminal::Signal;
use mwc_wallet_util::mwc_crates::linefeed::{Interface, ReadResult};
use mwc_wallet_util::mwc_crates::semver::Version;
#[cfg(feature = "swaps")]
use mwc_wallet_util::mwc_crates::uuid::Uuid;
use mwc_wallet_util::mwc_p2p::TorConfig;
use mwc_wallet_util::mwc_util::OnionV3Address;
use std::collections::HashSet;
use std::convert::TryFrom;
use std::fmt::Display;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

// define what to do on argument error
macro_rules! arg_parse {
	( $r:expr ) => {
		match $r {
			Ok(res) => res,
			Err(e) => {
				return Err(Error::ArgumentError(format!("{}", e)));
			}
		}
	};
}
/// Simple error definition, just so we can return errors from all commands
/// and let the caller figure out what to do
#[derive(Debug, thiserror::Error)]

pub enum ParseError {
	#[error("Wallet argument data overflow error: {0}")]
	DataOverflow(String),
	#[error("Invalid Arguments: {0}")]
	ArgumentError(String),
	#[error("Parsing IO error: {0}")]
	IOError(String),
	#[error("Wallet configuration already exists: {0}")]
	WalletExists(String),
	#[error("User Cancelled")]
	CancelledError,
	#[error("Wallet error: {0}")]
	LibWallet(#[from] mwc_wallet_libwallet::Error),
}

impl From<std::io::Error> for ParseError {
	fn from(e: std::io::Error) -> ParseError {
		ParseError::IOError(format!("{}", e))
	}
}

fn prompt_password_stdout(prompt: &str) -> Result<ZeroingString, ParseError> {
	Ok(ZeroingString::from(rpassword::prompt_password(prompt)?))
}

pub fn prompt_password(password: &Option<ZeroingString>) -> Result<ZeroingString, ParseError> {
	match password {
		None => prompt_password_stdout("Password: "),
		Some(p) => Ok(p.clone()),
	}
}

fn prompt_password_confirm() -> Result<ZeroingString, ParseError> {
	let mut first = ZeroingString::from("first");
	let mut second = ZeroingString::from("second");
	while first != second {
		first = prompt_password_stdout("Password: ")?;
		second = prompt_password_stdout("Confirm Password: ")?;
	}
	Ok(first)
}

fn prompt_recovery_phrase<L, C, K>(
	wallet: Arc<Mutex<Box<dyn WalletInst<'static, L, C, K>>>>,
) -> Result<ZeroingString, ParseError>
where
	DefaultWalletImpl<'static, C>: WalletInst<'static, L, C, K>,
	L: WalletLCProvider<'static, C, K>,
	C: NodeClient + 'static,
	K: mwc_keychain::Keychain + 'static,
{
	let interface = Arc::new(Interface::new("recover")?);
	let mut phrase = ZeroingString::from("");
	interface.set_report_signal(Signal::Interrupt, true);
	interface.set_prompt("phrase> ")?;
	loop {
		println!("Please enter your recovery phrase:");
		let res = interface.read_line()?;
		match res {
			ReadResult::Eof => break,
			ReadResult::Signal(sig) => {
				if sig == Signal::Interrupt {
					interface.cancel_read_line()?;
					return Err(ParseError::CancelledError);
				}
			}
			ReadResult::Input(line) => {
				let mut w_lock = wallet.lock();
				let p = w_lock.lc_provider()?;
				if p.validate_mnemonic(ZeroingString::from(line.clone()))
					.is_ok()
				{
					phrase = ZeroingString::from(line);
					break;
				} else {
					println!();
					println!("Recovery word phrase is invalid.");
					println!();
					interface.set_buffer(&line)?;
				}
			}
		}
	}
	Ok(phrase)
}

fn prompt_pay_invoice(slate: &Slate, method: &str, dest: &str) -> Result<bool, ParseError> {
	let interface = Arc::new(Interface::new("pay")?);
	let amount = amount_to_hr_string(slate.amount, false);
	interface.set_report_signal(Signal::Interrupt, true);
	interface.set_prompt(
		"To proceed, type the exact amount of the invoice as displayed above (or Q/q to quit) > ",
	)?;
	println!();
	println!(
		"This command will pay the amount specified in the invoice using your wallet's funds."
	);
	println!("After you confirm, the following will occur: ");
	println!();
	println!(
		"* {} of your wallet funds will be added to the transaction to pay this invoice.",
		amount
	);
	if method == "http" {
		println!("* The invoice response will be printed to the console.");
		println!("* The resulting transaction will IMMEDIATELY be sent to the wallet listening at: '{}'.", dest);
	} else if dest.is_empty() {
		println!("* The invoice response will be printed to the console, which you can manually send back to the invoice creator.");
	} else {
		println!("* The invoice response will be printed to the console and saved to the file '{}', which you can manually send back to the invoice creator.", dest);
	}
	println!();
	println!("The invoice slate's participant info is:");
	for m in slate.participant_messages().messages {
		println!("{}", m);
	}
	println!("Please review the above information carefully before proceeding");
	println!();
	loop {
		let res = interface.read_line()?;
		match res {
			ReadResult::Eof => return Ok(false),
			ReadResult::Signal(sig) => {
				if sig == Signal::Interrupt {
					interface.cancel_read_line()?;
					return Err(ParseError::CancelledError);
				}
			}
			ReadResult::Input(line) => match line.trim() {
					"Q" | "q" => return Err(ParseError::CancelledError),
					result => {
						if result == amount {
							return Ok(true);
						} else {
							println!("Please enter exact amount of the invoice as shown above or Q to quit");
							println!();
						}
					}
			},
		}
	}
}

// instantiate wallet (needed by most functions)

pub fn inst_wallet<L, C, K>(
	context_id: u32,
	config: &WalletConfig,
	node_client: C,
) -> Result<Arc<Mutex<Box<dyn WalletInst<'static, L, C, K>>>>, ParseError>
where
	DefaultWalletImpl<'static, C>: WalletInst<'static, L, C, K>,
	L: WalletLCProvider<'static, C, K>,
	C: NodeClient + 'static,
	K: mwc_keychain::Keychain + 'static,
{
	let mut wallet = Box::new(DefaultWalletImpl::<'static, C>::new(
		context_id,
		node_client.clone(),
	)) as Box<dyn WalletInst<'static, L, C, K>>;
	let lc = wallet.lc_provider()?;
	lc.set_top_level_directory(&config.data_file_dir)?;
	Ok(Arc::new(Mutex::new(wallet)))
}

// parses a required value, or throws error with message otherwise
fn parse_required<'a>(args: &'a ArgMatches, name: &str) -> Result<&'a str, ParseError> {
	let arg = args.value_of(name);
	match arg {
		Some(ar) => Ok(ar),
		None => {
			let msg = format!("Value for argument '{}' is required in this context", name,);
			Err(ParseError::ArgumentError(msg))
		}
	}
}

// parses an optional value, throws error if value isn't provided
fn parse_optional(args: &ArgMatches, name: &str) -> Result<Option<String>, ParseError> {
	if !args.is_present(name) {
		return Ok(None);
	}
	let arg = args.value_of(name);
	match arg {
		Some(ar) => Ok(Some(ar.into())),
		None => {
			let msg = format!("Value for argument '{}' is required in this context", name,);
			Err(ParseError::ArgumentError(msg))
		}
	}
}

// parses a number, or throws error with message otherwise
fn parse_number<T>(arg: &str, name: &str) -> Result<T, ParseError>
where
	T: FromStr,
	T::Err: Display,
{
	let val = arg.parse::<T>();
	match val {
		Ok(v) => Ok(v),
		Err(e) => {
			let msg = format!("Could not parse {} as a number. e={}", name, e);
			Err(ParseError::ArgumentError(msg))
		}
	}
}

// As above, but optional. A supplied value must still parse successfully.
fn parse_number_or_none<T>(arg: Option<&str>, name: &str) -> Result<Option<T>, ParseError>
where
	T: FromStr,
	T::Err: Display,
{
	match arg {
		Some(value) => parse_number(value, name).map(Some),
		None => Ok(None),
	}
}

fn read_optional_secret_line(
	path: Option<String>,
) -> Result<Option<Zeroizing<String>>, ParseError> {
	get_owner_only_first_line_zeroizing(path).map_err(ParseError::from)
}

pub fn parse_global_args(
	config: &WalletConfig,
	args: &ArgMatches,
) -> Result<command::GlobalArgs, ParseError> {
	let account = args.value_of("account").map(|s| s.to_string());
	let api_secret = read_optional_secret_line(config.api_secret_path.clone())?;
	let node_api_secret = read_optional_secret_line(config.node_api_secret_path.clone())?;
	let password = match args.value_of("pass") {
		None => None,
		Some(p) => Some(ZeroingString::from(p)),
	};

	let tls_conf = match config.tls_certificate_file.clone() {
		None => None,
		Some(file) => {
			let key = match config.tls_certificate_key.clone() {
				Some(k) => k,
				None => {
					let msg = format!("Private key for certificate is not set");
					return Err(ParseError::ArgumentError(msg));
				}
			};
			Some(TLSConfig::new(file, key))
		}
	};

	Ok(command::GlobalArgs {
		account: account,
		api_secret: api_secret,
		node_api_secret: node_api_secret,
		password: password,
		tls_conf: tls_conf,
	})
}

pub fn parse_init_args<L, C, K>(
	wallet: Arc<Mutex<Box<dyn WalletInst<'static, L, C, K>>>>,
	config: &WalletConfig,
	g_args: &command::GlobalArgs,
	args: &ArgMatches,
	#[cfg(feature = "test-support")] test_mode: bool,
) -> Result<command::InitArgs, ParseError>
where
	DefaultWalletImpl<'static, C>: WalletInst<'static, L, C, K>,
	L: WalletLCProvider<'static, C, K>,
	C: NodeClient + 'static,
	K: mwc_keychain::Keychain + 'static,
{
	// Checking is wallet data
	let mut wallet_data_path = PathBuf::from(&config.data_file_dir);
	wallet_data_path.push(
		config
			.wallet_data_dir
			.clone()
			.unwrap_or(MWC_WALLET_DIR.to_string()),
	);
	#[cfg(feature = "test-support")]
	let reject_existing_wallet = !test_mode;
	#[cfg(not(feature = "test-support"))]
	let reject_existing_wallet = true;
	if wallet_data_path.exists() && reject_existing_wallet {
		return Err(ParseError::WalletExists(
			wallet_data_path.to_str().unwrap_or("unknown").to_string(),
		));
	}

	let list_length = match args.is_present("short_wordlist") {
		false => 32,
		true => 16,
	};
	let recovery_phrase = match args.is_present("recover") {
		true => Some(prompt_recovery_phrase(wallet)?),
		false => None,
	};

	if recovery_phrase.is_some() {
		println!("Please provide a new password for the recovered wallet");
	} else {
		println!("Please enter a password for your new wallet");
	}

	let password = match g_args.password.clone() {
		Some(p) => p,
		None => prompt_password_confirm()?,
	};

	Ok(command::InitArgs {
		list_length: list_length,
		password: password,
		config: config.clone(),
		recovery_phrase: recovery_phrase,
		restore: false,
	})
}

pub fn parse_recover_args(
	g_args: &command::GlobalArgs,
) -> Result<command::RecoverArgs, ParseError>
where
{
	let passphrase = prompt_password(&g_args.password)?;
	Ok(command::RecoverArgs {
		passphrase: passphrase,
	})
}

pub fn parse_listen_args(
	config: &mut WalletConfig,
	tor_config: &mut TorConfig,
	args: &ArgMatches,
) -> Result<command::ListenArgs, ParseError> {
	if let Some(port) = args.value_of("port") {
		config.api_listen_port = Some(port.parse().map_err(|_| {
			ParseError::ArgumentError(format!("port, unable to parse value {}", port))
		})?);
	}

	let method = parse_required(args, "method")?;
	if args.is_present("no_tor") {
		tor_config.tor_enabled = Some(false);
	}
	let enable_secondary_socket_listener = args.is_present("listen_on_socket_with_tor");
	if method == "http" && (!tor_config.is_tor_enabled() || enable_secondary_socket_listener) {
		let missing = match (&config.api_listen_interface, config.api_listen_port) {
			(None, None) => Some("wallet.api_listen_interface and wallet.api_listen_port"),
			(None, _) => Some("wallet.api_listen_interface"),
			(_, None) => Some("wallet.api_listen_port"),
			_ => None,
		};
		if let Some(missing) = missing {
			return Err(ParseError::ArgumentError(format!(
				"Missing {} for the HTTP socket listener. Set the required settings in the [wallet] section of mwc-wallet.toml.",
				missing,
			)));
		}
	}
	Ok(command::ListenArgs {
		method: method.to_owned(),
		enable_secondary_socket_listener,
	})
}

pub fn parse_owner_api_args(
	config: &mut WalletConfig,
	args: &ArgMatches,
) -> Result<(), ParseError> {
	if let Some(port) = args.value_of("port") {
		config.owner_api_listen_port = Some(port.parse().map_err(|_| {
			ParseError::ArgumentError(format!("port, unable to parse value {}", port))
		})?);
	}
	if args.is_present("run_foreign") {
		config.owner_api_include_foreign = Some(true);
	}
	Ok(())
}

pub fn parse_scan_rewind_hash_args(
	args: &ArgMatches,
) -> Result<command::ViewWalletScanArgs, ParseError> {
	let rewind_hash = parse_required(args, "rewind_hash")?;
	let start_height: Option<u64> = parse_number_or_none(args.value_of("start_height"), "start_height")?;
	let backwards_from_tip: Option<u64> = parse_number_or_none( args.value_of("backwards_from_tip"), "backwards_from_tip")?;
	if backwards_from_tip.is_some() && start_height.is_some() {
		let msg = format!("backwards_from tip and start_height cannot both be present");
		return Err(ParseError::ArgumentError(msg));
	}
	Ok(command::ViewWalletScanArgs {
		rewind_hash: Zeroizing::new(String::from(rewind_hash)),
		start_height,
		backwards_from_tip,
	})
}

pub fn parse_account_args(account_args: &ArgMatches) -> Result<command::AccountArgs, ParseError> {
	let create = match account_args.value_of("create") {
		None => None,
		Some(s) => Some(s.to_owned()),
	};
	Ok(command::AccountArgs { create: create })
}

fn parse_excluded_outputs(value: Option<&str>) -> Result<HashSet<String>, ParseError> {
	let Some(value) = value else {
		return Ok(HashSet::new());
	};
	value
		.split(',')
		.map(|commit| {
			let commit = commit.trim();
			if commit.len() != PEDERSEN_COMMITMENT_SIZE * 2
				|| !commit.bytes().all(|b| b.is_ascii_hexdigit())
			{
				return Err(ParseError::ArgumentError(format!(
					"--excluded_outputs requires comma-separated {}-character hex commitments",
					PEDERSEN_COMMITMENT_SIZE * 2,
				)));
			}
			// Selection compares these strings with lowercase cached commitments.
			Ok(commit.to_ascii_lowercase())
		})
		.collect()
}

pub fn parse_send_args(
	secp: &Secp256k1,
	context_id: u32,
	args: &ArgMatches,
) -> Result<command::SendArgs, ParseError> {
	let method = parse_required(args, "method")?;
	let estimate_selection_strategies = args.is_present("estimate_selection_strategies");
	let proof = args.is_present("proof");

	if estimate_selection_strategies {
		// Estimates use coin-selection options but do not build or deliver a slate.
		// Check occurrences so defaults, including --method and --selection, are allowed.
		for (arg, flag) in [
			("method", "--method"),
			("dest", "--dest"),
			("selection_strategy", "--selection"),
			("apisecret", "--apisecret"),
			("proof", "--proof"),
			("proof_address", "--proof_address"),
			("fluff", "--fluff"),
			("message", "--message"),
			("ttl_blocks", "--ttl_blocks"),
			("late_lock", "--late-lock"),
			("slatepack_recipient", "--slatepack_recipient"),
			("slate_version", "--slate_version"),
			("slatepack_qr", "--slatepack_qr"),
			("fixed_fee", "--fixed_fee"),
		] {
			if args.value_source(arg)
				== Some(mwc_wallet_util::mwc_crates::clap::parser::ValueSource::CommandLine)
			{
				return Err(ParseError::ArgumentError(format!(
					"{} cannot be used with --estimate-selection; estimates do not send a transaction and always compare both selection strategies",
					flag,
				)));
			}
		}
	}

	if args.is_present("proof_address") && !proof {
		return Err(ParseError::ArgumentError(
			"--proof_address requires --proof".to_owned(),
		));
	}
	if method == "slatepack" && proof && !args.is_present("slatepack_recipient") {
		return Err(ParseError::ArgumentError(
			"--proof with --method slatepack requires --slatepack_recipient".to_owned(),
		));
	}
	for (arg, flag, supported, methods) in [
		("apisecret", "--apisecret", method == "http", "http"),
		(
			"fluff",
			"--fluff",
			matches!(method, "http" | "mwcmqs" | "self"),
			"http, mwcmqs or self; for file/slatepack sends, use --fluff when finalizing",
		),
		(
			"slatepack_recipient",
			"--slatepack_recipient",
			matches!(method, "http" | "file" | "slatepack"),
			"http, file or slatepack",
		),
		(
			"slatepack_qr",
			"--slatepack_qr",
			method == "slatepack",
			"slatepack",
		),
	] {
		if args.is_present(arg) && !supported {
			return Err(ParseError::ArgumentError(format!(
				"{} is only supported with --method {}",
				flag, methods,
			)));
		}
	}

	// amount
	let amount = parse_required(args, "amount")?;
	let (amount, spend_max) = if amount.eq_ignore_ascii_case("max") {
		(Ok(0), true)
	} else {
		(mwc_core::core::amount_from_hr_string(amount), false)
	};
	let amount = match amount {
		Ok(a) => a,
		Err(e) => {
			let msg = format!(
				"Could not parse amount as a number with optional decimal point. e={}",
				e
			);
			return Err(ParseError::ArgumentError(msg));
		}
	};
	let amount_includes_fee = args.is_present("amount_includes_fee") || spend_max;

	// message
	let message = args.value_of("message").map(|s| String::from(s));

	// minimum_confirmations
	let min_c = parse_required(args, "minimum_confirmations")?;
	let min_c: u64 = parse_number(min_c, "minimum_confirmations")?;

	// selection_strategy
	let selection_strategy = parse_required(args, "selection_strategy")?;

	let late_lock = args.is_present("late_lock");

	let address = {
		if method == "file" && proof {
			Some("file_proof".to_owned())
		} else if method == "file" {
			Some("file".to_owned())
		} else {
			None.to_owned()
		}
	};

	// dest
	let dest = {
		if method == "self" {
			match args.value_of("dest") {
				Some(d) => d,
				None => "default",
			}
		} else {
			if !estimate_selection_strategies && method != "slatepack" {
				parse_required(args, "dest")?
			} else {
				match args.value_of("dest") {
					Some(d) => d,
					None => "",
				}
			}
		}
	};

	if matches!(method, "file" | "slatepack")
		&& (dest.starts_with("http://")
			|| dest.starts_with("https://")
			|| is_tor_address(dest).is_ok()
			|| ProvableAddress::from_str(secp, context_id, dest).is_ok())
	{
		return Err(ParseError::ArgumentError(format!(
			"--dest must be an output file path with --method {}; use --slatepack_recipient for Slatepack encryption, --proof_address for a payment-proof address, or --method http/mwcmqs to send to a listener",
			method,
		)));
	}

	let apisecret = args
		.value_of("apisecret")
		.map(|s| Zeroizing::new(String::from(s)));

	if !estimate_selection_strategies
		&& method == "http"
		&& !dest.starts_with("http://")
		&& !dest.starts_with("https://")
		&& is_tor_address(&dest).is_err()
	{
		let msg = format!(
			"HTTP Destination should start with http://: or https://: {}",
			dest,
		);
		return Err(ParseError::ArgumentError(msg));
	}

	// change_outputs
	let change_outputs = parse_required(args, "change_outputs")?;
	let change_outputs: usize = parse_number(change_outputs, "change_outputs")?;

	// fluff
	let fluff = args.is_present("fluff");

	// ttl_blocks
	let ttl_blocks: Option<u64> = parse_number_or_none(args.value_of("ttl_blocks"), "ttl_blocks")?;

	// max_outputs
	let max_outputs = 500;

	// target slate version to create/send
	let target_slate_version = {
		match args.is_present("slate_version") {
			true => {
				let v = parse_required(args, "slate_version")?;
				Some(parse_number::<u16>(v, "slate_version")?)
			}
			false => {
				if method == "slatepack" {
					Some(4 as u16)
				} else {
					None
				}
			}
		}
	};

	if let Some(version) = target_slate_version {
		if !(2..=4).contains(&version) {
			return Err(ParseError::ArgumentError(
				"--slate_version must be 2, 3 or 4".to_owned(),
			));
		}
		if version < 4 && (method == "slatepack" || args.is_present("slatepack_recipient")) {
			return Err(ParseError::ArgumentError(
				"--method slatepack and --slatepack_recipient require --slate_version 4".to_owned(),
			));
		}
		if version == 2 && (proof || ttl_blocks.is_some()) {
			return Err(ParseError::ArgumentError(
				"--proof and --ttl_blocks require --slate_version 3 or 4".to_owned(),
			));
		}
		if method == "self" && version == 4 {
			return Err(ParseError::ArgumentError(
				"--method self does not support --slate_version 4".to_owned(),
			));
		}
	}
	if method == "file" && args.is_present("slatepack_recipient") && target_slate_version != Some(4)
	{
		return Err(ParseError::ArgumentError(
			"--method file with --slatepack_recipient requires --slate_version 4; alternatively use --method slatepack".to_owned(),
		));
	}
	if late_lock
		&& (method == "self"
			|| target_slate_version.is_some_and(|version| version < 4)
			|| (matches!(method, "file" | "mwcmqs") && target_slate_version != Some(4)))
	{
		return Err(ParseError::ArgumentError(
			"--late-lock requires a compact slate (--slate_version 4) and cannot be used with --method self".to_owned(),
		));
	}

	let minimum_confirmations_change_outputs_is_present = args
		.value_source("minimum_confirmations_change_outputs")
		== Some(mwc_wallet_util::mwc_crates::clap::parser::ValueSource::CommandLine);
	let minimum_confirmations_change_outputs =
		parse_required(args, "minimum_confirmations_change_outputs")?;
	let minimum_confirmations_change_outputs: u64 = parse_number(
		minimum_confirmations_change_outputs,
		"minimum_confirmations_change_outputs",
	)?;
	let exclude_change_outputs = args.is_present("exclude_change_outputs");

	let outputs = match args.value_of("outputs") {
		Some(outputs) => Some(
			outputs
				.split(",")
				.map(|s| s.to_string())
				.collect::<HashSet<String>>(),
		),
		None => None,
	};
	let excluded_outputs = parse_excluded_outputs(args.value_of("excluded_outputs"))?;

	let slatepack_recipient: Option<ProvableAddress> = match args.value_of("slatepack_recipient") {
		Some(s) => {
			let addr = ProvableAddress::from_str(secp, context_id, s).map_err(|e| {
				ParseError::ArgumentError(format!("Unable to parse slatepack_recipient, {}", e))
			})?;

			if addr.tor_public_key().is_err() {
				return Err(ParseError::ArgumentError(
					"Expecting tor PK address as a slatepack recipient value".to_string(),
				));
			}
			Some(addr)
		}
		None => None,
	};

	let payment_proof_address = if proof {
		// An explicit proof address takes precedence. File destinations are paths,
		// never recipient identities; encrypted Slatepacks can use their recipient.
		if let Some(addr) = args.value_of("proof_address") {
			Some(
				ProvableAddress::from_str(
					secp,
					context_id,
					&proofaddress::address_to_pubkey(addr.to_owned()),
				)
				.map_err(|e| {
					ParseError::ArgumentError(format!("Invalid --proof_address: {}", e))
				})?,
			)
		} else if let Some(recipient) = &slatepack_recipient {
			Some(recipient.clone())
		} else if matches!(method, "http" | "mwcmqs") {
			Some(
				ProvableAddress::from_str(
					secp,
					context_id,
					&proofaddress::address_to_pubkey(dest.to_owned()),
				)
				.map_err(|_| {
					ParseError::ArgumentError(
						"--proof requires --proof_address when the destination is not a Tor or MQS address".to_owned(),
					)
				})?,
			)
		} else {
			return Err(ParseError::ArgumentError(
				"--proof requires --proof_address for this send method".to_owned(),
			));
		}
	} else {
		None
	};

	let min_fee = match args.value_of("min_fee") {
		Some(min_fee) => match mwc_core::core::amount_from_hr_string(min_fee) {
			Ok(min_fee) => Some(min_fee),
			Err(e) => {
				return Err(ParseError::ArgumentError(format!(
					"Could not parse minimal fee as a number, {}",
					e
				)));
			}
		},
		None => None,
	};
	let fixed_fee = args
		.value_of("fixed_fee")
		.map(|fee| {
			mwc_core::core::amount_from_hr_string(fee).map_err(|e| {
				ParseError::ArgumentError(format!("Invalid --fixed_fee amount in MWC: {}", e))
			})
		})
		.transpose()?;
	if let (Some(min), Some(fixed)) = (min_fee, fixed_fee) {
		if fixed < min {
			return Err(ParseError::ArgumentError(
				"--fixed_fee must be at least --min_fee".to_owned(),
			));
		}
	}

	let slatepack_qr = args.is_present("slatepack_qr");

	if minimum_confirmations_change_outputs_is_present && !exclude_change_outputs {
		Err(ParseError::ArgumentError("minimum_confirmations_change_outputs may only be specified if exclude_change_outputs is set".to_string()))
	} else {
		Ok(command::SendArgs {
			// --account already selects the active account for this CLI operation.
			src_acct_name: None,
			excluded_outputs,
			fixed_fee,
			amount: amount,
			amount_includes_fee: amount_includes_fee,
			use_max_amount: spend_max,
			message: message,
			minimum_confirmations: min_c,
			selection_strategy: selection_strategy.to_owned(),
			estimate_selection_strategies,
			method: method.to_owned(),
			dest: dest.to_owned(),
			apisecret: apisecret,
			change_outputs: change_outputs,
			fluff: fluff,
			max_outputs: max_outputs,
			payment_proof_address,
			ttl_blocks,
			target_slate_version: target_slate_version,
			exclude_change_outputs: exclude_change_outputs,
			minimum_confirmations_change_outputs: minimum_confirmations_change_outputs,
			address: address,
			outputs,
			slatepack_recipient,
			late_lock,
			min_fee,
			slatepack_qr: slatepack_qr,
		})
	}
}

pub fn parse_faucet_request_args(args: &ArgMatches) -> Result<u64, ParseError> {
	let amount = parse_optional(args, "amount")?.unwrap_or("3.0".into());
	let amount = mwc_core::core::amount_from_hr_string(&amount);
	let amount = match amount {
		Ok(a) => {
			if a > 5000000000 {
				return Err(ParseError::ArgumentError(
					"Faucet single request amount is limited by 5 MWC".into(),
				));
			}
			a
		}
		Err(e) => {
			let msg = format!(
				"Could not parse amount as a number with optional decimal point. e={}",
				e
			);
			return Err(ParseError::ArgumentError(msg));
		}
	};

	Ok(amount)
}

pub fn parse_receive_unpack_args(args: &ArgMatches) -> Result<command::ReceiveArgs, ParseError> {
	// input file
	let input_file = match args.value_of("file") {
		Some(file) => {
			// validate input
			if !Path::new(&file).is_file() {
				let msg = format!("File {} not found.", &file);
				return Err(ParseError::ArgumentError(msg));
			}
			Some(String::from(file))
		}
		None => None,
	};

	let slatepack_qr = args.is_present("slatepack_qr");

	Ok(command::ReceiveArgs {
		input_file,
		input_slatepack_message: args.value_of("content").map(|s| s.to_string()),
		message: args.value_of("message").map(|s| s.to_string()),
		outfile: args.value_of("outfile").map(|s| s.to_string()),
		slatepack_qr: slatepack_qr,
	})
}

pub fn parse_finalize_args(
	secp: &Secp256k1,
	context_id: u32,
	args: &ArgMatches,
) -> Result<command::FinalizeArgs, ParseError> {
	if args.is_present("file") == args.is_present("content") {
		return Err(ParseError::ArgumentError(
			"Specify exactly one of --file or --content".to_owned(),
		));
	}
	if args.is_present("fluff") && args.is_present("nopost") {
		return Err(ParseError::ArgumentError(
			"--fluff cannot be used with --nopost; the transaction will not be posted".to_owned(),
		));
	}
	if args
		.value_of("content")
		.is_some_and(|content| content.trim().is_empty())
	{
		return Err(ParseError::ArgumentError(
			"--content must not be empty".to_owned(),
		));
	}
	if let Some(dest) = args.value_of("dest") {
		if dest.is_empty()
			|| dest.starts_with("http://")
			|| dest.starts_with("https://")
			|| is_tor_address(dest).is_ok()
			|| ProvableAddress::from_str(secp, context_id, dest).is_ok()
		{
			return Err(ParseError::ArgumentError(
				"--dest must be an output file path for the finalized slate".to_owned(),
			));
		}
	}

	// input file
	let input_file = match args.value_of("file") {
		Some(file) => {
			// validate input
			if !Path::new(&file).is_file() {
				let msg = format!("File {} not found.", &file);
				return Err(ParseError::ArgumentError(msg));
			}
			Some(String::from(file))
		}
		None => None,
	};

	Ok(command::FinalizeArgs {
		input_file,
		input_slatepack_message: args.value_of("content").map(|s| s.to_string()),
		fluff: args.is_present("fluff"),
		nopost: args.is_present("nopost"),
		dest: args.value_of("dest").map(|s| s.to_string()),
		excluded_outputs: parse_excluded_outputs(args.value_of("excluded_outputs"))?,
	})
}

pub fn parse_issue_invoice_args(
	secp: &Secp256k1,
	context_id: u32,
	args: &ArgMatches,
) -> Result<command::IssueInvoiceArgs, ParseError> {
	let dest = parse_optional(args, "dest")?;
	if args.is_present("slatepack_qr") && dest.is_some() && !args.is_present("slatepack_recipient")
	{
		return Err(ParseError::ArgumentError(
			"--slatepack_qr requires Slatepack output; omit --dest or specify --slatepack_recipient".to_owned(),
		));
	}
	if let Some(dest) = &dest {
		if dest.is_empty()
			|| dest.starts_with("http://")
			|| dest.starts_with("https://")
			|| is_tor_address(dest).is_ok()
			|| ProvableAddress::from_str(secp, context_id, dest).is_ok()
		{
			return Err(ParseError::ArgumentError(
				"--dest must be an output file path for the invoice; use --slatepack_recipient for its encryption address".to_owned(),
			));
		}
	}

	let amount = parse_required(args, "amount")?;
	let amount = mwc_core::core::amount_from_hr_string(amount);
	let amount = match amount {
		Ok(a) => a,
		Err(e) => {
			let msg = format!(
				"Could not parse amount as a number with optional decimal point. e={}",
				e
			);
			return Err(ParseError::ArgumentError(msg));
		}
	};
	// message
	let message = args.value_of("message").map(|m| String::from(m));
	// target slate version to create
	let target_slate_version = {
		match args.is_present("slate_version") {
			true => {
				let v = parse_required(args, "slate_version")?;
				Some(parse_number::<u16>(v, "slate_version")?)
			}
			false => None,
		}
	};

	let slatepack_recipient: Option<ProvableAddress> = match args.value_of("slatepack_recipient") {
		Some(s) => {
			let addr = ProvableAddress::from_str(secp, context_id, s).map_err(|e| {
				ParseError::ArgumentError(format!("Unable to parse slatepack_recipient, {}", e))
			})?;

			if addr.tor_public_key().is_err() {
				return Err(ParseError::ArgumentError(
					"Expecting tor PK address as a slatepack recipient value".to_string(),
				));
			}
			Some(addr)
		}
		None => None,
	};

	let slatepack_qr = args.is_present("slatepack_qr");

	Ok(command::IssueInvoiceArgs {
		dest: dest.clone(),
		issue_args: IssueInvoiceTxArgs {
			dest_acct_name: None,
			address: dest,
			amount,
			message,
			target_slate_version,
			slatepack_recipient,
		},
		slatepack_qr: slatepack_qr,
	})
}

pub fn parse_process_invoice_args(
	context_id: u32,
	args: &ArgMatches,
	prompt: bool,
	slatepack_secret: &ed25519_dalek::SigningKey,
	secp: &Secp256k1,
) -> Result<command::ProcessInvoiceArgs, ParseError> {
	let estimate_selection_strategies = args.is_present("estimate_selection_strategies");
	if estimate_selection_strategies {
		// Defaults are allowed; explicitly supplied options must affect the estimate.
		for (arg, flag) in [
			("method", "--method"),
			("dest", "--dest"),
			("selection_strategy", "--selection"),
			("message", "--message"),
			("slatepack_qr", "--slatepack_qr"),
		] {
			if args.value_source(arg)
				== Some(mwc_wallet_util::mwc_crates::clap::parser::ValueSource::CommandLine)
			{
				return Err(ParseError::ArgumentError(format!(
					"{} cannot be used with --estimate-selection; estimates do not pay an invoice and always compare both selection strategies",
					flag,
				)));
			}
		}
	}
	if args.is_present("file") == args.is_present("content") {
		return Err(ParseError::ArgumentError(
			"Specify exactly one of --file or --content".to_owned(),
		));
	}
	if args
		.value_of("content")
		.is_some_and(|content| content.trim().is_empty())
	{
		return Err(ParseError::ArgumentError(
			"--content must not be empty".to_owned(),
		));
	}
	let method = parse_required(args, "method")?;
	let slatepack_qr = args.is_present("slatepack_qr");

	// message
	let message = args.value_of("message").map(|m| String::from(m));

	// minimum_confirmations
	let min_c = parse_required(args, "minimum_confirmations")?;
	let min_c: u64 = parse_number(min_c, "minimum_confirmations")?;

	// selection_strategy
	let selection_strategy = parse_required(args, "selection_strategy")?;

	// dest
	let mut dest = if estimate_selection_strategies {
		None
	} else {
		parse_optional(args, "dest")?
	};

	// max_outputs
	let max_outputs = 500;

	// invoice input
	let tx_file = parse_optional(args, "file")?;
	let input_slatepack_message = args.value_of("content").map(|s| s.to_string());

	let slate = match &tx_file {
		Some(file_name) => PathToSlateGetter::build_form_path(context_id, file_name.into())
			.get_tx(Some(&slatepack_secret), &secp)
			.map_err(|e| {
				ParseError::IOError(format!(
					"Unable to read slate data from file {}, {}",
					file_name, e
				))
			})?,
		None => match &input_slatepack_message {
			Some(message) => PathToSlateGetter::build_form_str(context_id, message.clone())
				.get_tx(Some(&slatepack_secret), &secp)
				.map_err(|e| {
					ParseError::IOError(format!(
						"Unable to read slate data from the content, {}",
						e
					))
				})?,
			None => {
				return Err(ParseError::ArgumentError(
					"Please specify 'file' or 'content' argument".to_string(),
				));
			}
		},
	};

	let (slate, sender, recipient, content, _) = slate
		.to_slate()
		.map_err(|e| ParseError::ArgumentError(format!("Unable to read the slate, {}", e)))?;

	if slate.compact_slate && content != SlatePurpose::InvoiceInitial {
		return Err(ParseError::ArgumentError(
			"Slate has a wrong type, it is not initial invoice slate".to_string(),
		));
	}
	if slatepack_qr && !slate.compact_slate {
		return Err(ParseError::ArgumentError(
			"--slatepack_qr requires a Slatepack invoice".to_owned(),
		));
	}

	if !estimate_selection_strategies {
		if method == "http" && dest.is_none() {
			if let Some(sender) = &sender {
				dest = Some(format!(
					"http://{}.onion",
					OnionV3Address::from_bytes(*sender.as_bytes())
						.map_err(|e| ParseError::ArgumentError(format!(
							"Invalid sender address, {}",
							e
						)))?
						.to_ov3_str()
				));
			}
		}

		if let Some(dest) = &dest {
			if method == "file"
				&& (dest.is_empty()
					|| dest.starts_with("http://")
					|| dest.starts_with("https://")
					|| is_tor_address(dest).is_ok()
					|| ProvableAddress::from_str(secp, context_id, dest).is_ok())
			{
				return Err(ParseError::ArgumentError(
					"--dest must be an output file path with --method file; use --method http to send the invoice response to a listener".to_string(),
				));
			}
			if method == "http"
				&& !dest.starts_with("http://")
				&& !dest.starts_with("https://")
				&& is_tor_address(dest).is_err()
			{
				return Err(ParseError::ArgumentError(format!(
					"HTTP Destination must be an http:// or https:// URL or a Tor address: {}",
					dest
				)));
			}
		} else if method == "http" {
			return Err(ParseError::ArgumentError(
				"Please specify --dest <http://address> for the invoice response".to_owned(),
			));
		}

		// Reject invoices addressed to another wallet before asking to pay.
		validate_slatepack_receive_direction(
			sender.as_ref(),
			recipient.as_ref(),
			&ed25519_dalek::VerifyingKey::from(slatepack_secret),
		)?;
		if prompt && !prompt_pay_invoice(&slate, method, dest.as_deref().unwrap_or_default())? {
			return Err(ParseError::CancelledError);
		}
	}

	Ok(command::ProcessInvoiceArgs {
		message: message,
		minimum_confirmations: min_c,
		selection_strategy: selection_strategy.to_owned(),
		estimate_selection_strategies,
		method: method.to_owned(),
		dest: dest.unwrap_or(String::new()),
		max_outputs: max_outputs,
		input_slatepack_message,
		input_file: tx_file,
		slatepack_qr: slatepack_qr,
	})
}

pub fn parse_info_args(args: &ArgMatches) -> Result<command::InfoArgs, ParseError> {
	// minimum_confirmations
	let mc = parse_required(args, "minimum_confirmations")?;
	let mc: u64 = parse_number(mc, "minimum_confirmations")?;
	Ok(command::InfoArgs {
		minimum_confirmations: mc,
	})
}

pub fn parse_check_args(args: &ArgMatches) -> Result<command::CheckArgs, ParseError> {
	let delete_unconfirmed = args.is_present("delete_unconfirmed");
	let start_height: Option<u64> = parse_number_or_none(args.value_of("start_height"), "start_height")?;

	let backwards_from_tip: Option<u64> = parse_number_or_none( args.value_of("backwards_from_tip"), "backwards_from_tip")?;
	if backwards_from_tip.is_some() && start_height.is_some() {
		let msg = format!("backwards_from tip and start_height cannot both be present");
		return Err(ParseError::ArgumentError(msg));
	}
	Ok(command::CheckArgs {
		start_height,
		backwards_from_tip,
		delete_unconfirmed,
	})
}

pub fn parse_outputs_args(args: &ArgMatches) -> Result<command::OutputsArgs, ParseError> {
	Ok(command::OutputsArgs {
		show_spent: args.is_present("show_spent"),
	})
}

pub fn parse_txs_args(args: &ArgMatches) -> Result<command::TxsArgs, ParseError> {
	let tx_id = match args.value_of("id") {
		None => None,
		Some(tx) => Some(parse_number::<u32>(tx, "id")?),
	};
	let tx_slate_id = match args.value_of("txid") {
		None => None,
		Some(tx) => match tx.parse() {
			Ok(t) => Some(t),
			Err(e) => {
				let msg = format!("Could not parse txid parameter. e={}", e);
				return Err(ParseError::ArgumentError(msg));
			}
		},
	};
	if tx_id.is_some() && tx_slate_id.is_some() {
		let msg = format!("At most one of 'id' (-i) or 'txid' (-t) may be provided.");
		return Err(ParseError::ArgumentError(msg));
	}
	let count = match args.value_of("count") {
		None => None,
		Some(c) => Some(parse_number::<u32>(c, "count")?),
	};

	let show_last_four_days = args.is_present("show_last_four_days");

	Ok(command::TxsArgs {
		id: tx_id,
		tx_slate_id: tx_slate_id,
		count: count,
		show_last_four_days: Some(show_last_four_days),
	})
}

pub fn parse_post_args(args: &ArgMatches) -> Result<command::PostArgs, ParseError> {
	let tx_file = parse_required(args, "input")?;
	let fluff = args.is_present("fluff");

	Ok(command::PostArgs {
		input: tx_file.to_owned(),
		fluff: fluff,
	})
}

pub fn parse_submit_args(args: &ArgMatches) -> Result<command::SubmitArgs, ParseError> {
	// input
	let tx_file = parse_required(args, "input")?;

	// validate input
	if !Path::new(&tx_file).is_file() {
		return Err(ParseError::ArgumentError(format!(
			"File {} not found.",
			&tx_file
		)));
	}

	// check fluff flag
	let fluff = args.is_present("fluff");

	Ok(command::SubmitArgs {
		input: tx_file.to_owned(),
		fluff: fluff,
	})
}

pub fn parse_repost_args(args: &ArgMatches) -> Result<command::RepostArgs, ParseError> {
	let tx_id: u32 = parse_number(parse_required(args, "id")?, "id")?;

	let fluff = args.is_present("fluff");
	let dump_file = match args.value_of("dumpfile") {
		None => None,
		Some(d) => Some(d.to_owned()),
	};

	Ok(command::RepostArgs {
		id: tx_id,
		dump_file: dump_file,
		fluff: fluff,
	})
}

pub fn parse_cancel_args(args: &ArgMatches) -> Result<command::CancelArgs, ParseError> {
	let mut tx_id_string = "";
	let tx_id = match args.value_of("id") {
		None => None,
		Some(tx) => Some(parse_number::<u32>(tx, "id")?),
	};
	let tx_slate_id = match args.value_of("txid") {
		None => None,
		Some(tx) => match tx.parse() {
			Ok(t) => {
				tx_id_string = tx;
				Some(t)
			}
			Err(e) => {
				let msg = format!("Could not parse txid parameter. e={}", e);
				return Err(ParseError::ArgumentError(msg));
			}
		},
	};
	if (tx_id.is_none() && tx_slate_id.is_none()) || (tx_id.is_some() && tx_slate_id.is_some()) {
		let msg = format!("'id' (-i) or 'txid' (-t) argument is required.");
		return Err(ParseError::ArgumentError(msg));
	}
	Ok(command::CancelArgs {
		tx_id: tx_id,
		tx_slate_id: tx_slate_id,
		tx_id_string: tx_id_string.to_owned(),
	})
}

pub fn parse_export_proof_args(args: &ArgMatches) -> Result<command::ProofExportArgs, ParseError> {
	let output_file = parse_required(args, "output")?;
	let tx_id = match args.value_of("id") {
		None => None,
		Some(tx) => Some(parse_number::<u32>(tx, "id")?),
	};
	let tx_slate_id = match args.value_of("txid") {
		None => None,
		Some(tx) => match tx.parse() {
			Ok(t) => Some(t),
			Err(e) => {
				let msg = format!("Could not parse txid parameter. e={}", e);
				return Err(ParseError::ArgumentError(msg));
			}
		},
	};
	if tx_id.is_some() && tx_slate_id.is_some() {
		let msg = format!("At most one of 'id' (-i) or 'txid' (-t) may be provided.");
		return Err(ParseError::ArgumentError(msg));
	}
	if tx_id.is_none() && tx_slate_id.is_none() {
		let msg = format!("Either 'id' (-i) or 'txid' (-t) must be provided.");
		return Err(ParseError::ArgumentError(msg));
	}
	Ok(command::ProofExportArgs {
		output_file: output_file.to_owned(),
		id: tx_id,
		tx_slate_id: tx_slate_id,
	})
}

pub fn parse_verify_proof_args(args: &ArgMatches) -> Result<command::ProofVerifyArgs, ParseError> {
	let input_file = parse_required(args, "input")?;
	Ok(command::ProofVerifyArgs {
		input_file: input_file.to_owned(),
	})
}

pub fn parse_swap_start_args(args: &ArgMatches) -> Result<SwapStartArgs, ParseError> {
	let mwc_amount = parse_required(args, "mwc_amount")?;
	let mwc_amount = mwc_core::core::amount_from_hr_string(mwc_amount);
	let mwc_amount = match mwc_amount {
		Ok(a) => a,
		Err(e) => {
			let msg = format!(
				"Could not parse MWC amount as a number with optional decimal point. e={}",
				e
			);
			return Err(ParseError::ArgumentError(msg));
		}
	};

	let min_c = parse_required(args, "minimum_confirmations")?;
	let min_c: u64 = parse_number(min_c, "minimum_confirmations")?;

	let secondary_currency = parse_required(args, "secondary_currency")?;
	let secondary_currency = secondary_currency.to_lowercase();
	match secondary_currency.as_str() {
		"btc" | "bch" | "ltc" | "zcash" | "dash" | "doge" | "ether" | "usdt" | "busd" | "bnb"
		| "usdc" | "link" | "trx" | "dai" | "tusd" | "usdp" | "wbtc" | "tst" => (),
		_ => {
			return Err(ParseError::ArgumentError(format!(
				"{} is not on the supported currency list.",
				secondary_currency
			)));
		}
	}

	let btc_amount = parse_required(args, "secondary_amount")?;
	let btc_address = parse_required(args, "secondary_address")?;
	let secondary_redeem_address = btc_address.to_string();

	let who_lock_first = parse_required(args, "who_lock_first")?.to_lowercase();
	if !(who_lock_first == "buyer" || who_lock_first == "seller") {
		return Err(ParseError::ArgumentError(format!(
			"Expected who_lock_first values are 'buyer' or 'seller'. Get {}",
			who_lock_first
		)));
	}

	let mwc_lock = parse_required(args, "mwc_confirmations")?;
	let mwc_lock: u64 = parse_number(mwc_lock, "mwc_confirmations")?;

	let btc_lock = parse_required(args, "secondary_confirmations")?;
	let btc_lock: u64 = parse_number(btc_lock, "secondary_confirmations")?;

	let message_exchange_time = parse_required(args, "message_exchange_time")?;
	let message_exchange_time: u64 = parse_number(message_exchange_time, "message_exchange_time")?;

	let redeem_time = parse_required(args, "redeem_time")?;
	let redeem_time: u64 = parse_number(redeem_time, "redeem_time")?;
	let message_exchange_time_sec = message_exchange_time.checked_mul(60).ok_or_else(|| {
		ParseError::DataOverflow(format!(
			"wallet_args::parse_swap_start_args, message exchange interval overflow, message_exchange_time_minutes={} seconds_per_minute=60",
			message_exchange_time
		))
	})?;
	let redeem_time_sec = redeem_time.checked_mul(60).ok_or_else(|| {
		ParseError::DataOverflow(format!(
			"wallet_args::parse_swap_start_args, redeem interval overflow, redeem_time_minutes={} seconds_per_minute=60",
			redeem_time
		))
	})?;

	let method = parse_required(args, "method")?;
	let destination = parse_required(args, "dest")?;

	let electrum_node_uri1 = args
		.value_of("electrum_uri1")
		.map(|s| String::from(s))
		.filter(|s| !s.is_empty());
	let electrum_node_uri2 = args
		.value_of("electrum_uri2")
		.map(|s| String::from(s))
		.filter(|s| !s.is_empty());

	let eth_swap_contract_address = args
		.value_of("eth_swap_contract_address")
		.map(|s| String::from(s))
		.filter(|s| !s.is_empty());
	let erc20_swap_contract_address = args
		.value_of("erc20_swap_contract_address")
		.map(|s| String::from(s))
		.filter(|s| !s.is_empty());
	let eth_infura_project_id = args
		.value_of("eth_infura_project_id")
		.map(|s| String::from(s))
		.filter(|s| !s.is_empty());
	let eth_redirect_to_private_wallet = Some(args.is_present("eth_redirect_to_private_wallet"));

	let secondary_fee = args.value_of("secondary_fee").map(str::to_owned);

	let dry_run = args.is_present("dry_run");

	Ok(SwapStartArgs {
		mwc_amount,
		outputs: args
			.value_of("outputs")
			.map(|s| s.split(",").map(|s| s.to_string()).collect::<Vec<String>>()),
		secondary_currency: secondary_currency.to_string(),
		secondary_amount: btc_amount.to_string(),
		secondary_redeem_address,
		secondary_fee,
		seller_lock_first: who_lock_first == "seller",
		minimum_confirmations: Some(min_c),
		mwc_confirmations: mwc_lock,
		secondary_confirmations: btc_lock,
		message_exchange_time_sec,
		redeem_time_sec,
		buyer_communication_method: method.to_string(),
		buyer_communication_address: destination.to_string(),
		electrum_node_uri1,
		electrum_node_uri2,
		eth_swap_contract_address,
		erc20_swap_contract_address,
		eth_infura_project_id,
		eth_redirect_to_private_wallet,
		dry_run,
		tag: args.value_of("tag").map(|s| s.to_string()),
	})
}

#[cfg(feature = "swaps")]
pub fn parse_swap_args(args: &ArgMatches) -> Result<command::SwapArgs, ParseError> {
	let swap_id = args.value_of("swap_id").map(|s| String::from(s));
	let adjust = args
		.value_of("adjust")
		.map(|s| s.split(",").map(|s| String::from(s)).collect())
		.unwrap_or(vec![]);
	let method = args.value_of("method").map(|s| String::from(s));
	let mut destination = args.value_of("dest").map(|s| String::from(s));
	let apisecret = args
		.value_of("apisecret")
		.map(|s| Zeroizing::new(String::from(s)));
	let secondary_fee = args.value_of("secondary_fee").map(str::to_owned);
	let message_file_name = args.value_of("message_file_name").map(|s| String::from(s));
	let buyer_refund_address = args
		.value_of("buyer_refund_address")
		.map(|s| String::from(s));
	let secondary_address = args.value_of("secondary_address").map(|s| String::from(s));
	let start_listener = args.is_present("start_listener");

	let subcommand = if args.is_present("list") {
		if args.is_present("check") {
			command::SwapSubcommand::ListAndCheck
		} else {
			command::SwapSubcommand::List
		}
	} else if args.is_present("remove") {
		command::SwapSubcommand::Delete
	} else if args.is_present("check") {
		command::SwapSubcommand::Check
	} else if args.is_present("process") {
		command::SwapSubcommand::Process
	} else if args.is_present("dump") {
		command::SwapSubcommand::Dump
	} else if args.is_present("trade_export") {
		destination = args.value_of("trade_export").map(|s| String::from(s));
		command::SwapSubcommand::TradeExport
	} else if args.is_present("trade_import") {
		destination = args.value_of("trade_import").map(|s| String::from(s));
		command::SwapSubcommand::TradeImport
	} else if !adjust.is_empty() {
		command::SwapSubcommand::Adjust
	} else if args.is_present("autoswap") {
		command::SwapSubcommand::Autoswap
	} else {
		return Err(ParseError::ArgumentError(format!(
			"Please define some action to do"
		)));
	};

	let electrum_node_uri1 = args.value_of("electrum_uri1").map(|s| String::from(s));
	let electrum_node_uri2 = args.value_of("electrum_uri2").map(|s| String::from(s));
	let eth_swap_contract_address = args
		.value_of("eth_swap_contract_address")
		.map(|s| String::from(s));
	let erc20_swap_contract_address = args
		.value_of("erc20_swap_contract_address")
		.map(|s| String::from(s));
	let eth_infura_project_id = args
		.value_of("eth_infura_project_id")
		.map(|s| String::from(s));
	let eth_redirect_to_private_wallet = Some(args.is_present("eth_redirect_to_private_wallet"));
	let discard_pending_marketplace_cancel =
		args.is_present("discard_pending_marketplace_cancel");
	if discard_pending_marketplace_cancel && subcommand != command::SwapSubcommand::Delete {
		return Err(ParseError::ArgumentError(
			"--discard_pending_marketplace_cancel can only be used with --remove".to_string(),
		));
	}

	Ok(command::SwapArgs {
		subcommand,
		swap_id,
		adjust,
		method,
		destination,
		apisecret,
		secondary_fee,
		message_file_name,
		buyer_refund_address,
		start_listener,
		secondary_address,
		json_format: false,
		electrum_node_uri1,
		electrum_node_uri2,
		eth_swap_contract_address,
		erc20_swap_contract_address,
		eth_infura_project_id,
		eth_redirect_to_private_wallet,
		wait_for_backup1: false, // waiting is a primary usage for qt wallet. We are not documented that properly to make available for all users.
		tag: args.value_of("tag").map(|s| String::from(s)),
		discard_pending_marketplace_cancel,
	})
}

#[cfg(feature = "swaps")]
pub fn parse_integrity_args(args: &ArgMatches) -> Result<command::IntegrityArgs, ParseError> {
	let mut fee = vec![];
	let subcommand = if args.is_present("check") {
		command::IntegritySubcommand::Check
	} else if args.is_present("fee") {
		let fee_str = parse_required(args, "fee")?.split(",");
		for fs in fee_str {
			let fee_amount = mwc_core::core::amount_from_hr_string(fs).map_err(|e| {
				ParseError::ArgumentError(format!("Unable to parse create fee amount, {}", e))
			})?;
			fee.push(fee_amount);
		}
		command::IntegritySubcommand::Create
	} else if args.is_present("withdraw") {
		command::IntegritySubcommand::Withdraw
	} else {
		return Err(ParseError::ArgumentError(
			"Expected check, create or withdraw parameter".to_string(),
		));
	};

	let reserve = match args.value_of("reserve") {
		Some(str) => Some(mwc_core::core::amount_from_hr_string(str).map_err(|e| {
			ParseError::ArgumentError(format!("Unable to parse reserve MWC value, {}", e))
		})?),
		None => None,
	};
	let account = args.value_of("account").map(|s| String::from(s));

	Ok(command::IntegrityArgs {
		subcommand,
		account,
		reserve,
		fee,
		json: args.is_present("json"),
	})
}

#[cfg(feature = "swaps")]
pub fn parse_messaging_args(args: &ArgMatches) -> Result<command::MessagingArgs, ParseError> {
	let fee = match args.value_of("fee") {
		Some(s) => Some(mwc_core::core::amount_from_hr_string(s).map_err(|e| {
			ParseError::ArgumentError(format!("Unable to parse create fee amount, {}", e))
		})?),
		None => None,
	};

	let fee_uuid = match args.value_of("fee_uuid") {
		Some(s) => Some(Uuid::parse_str(s).map_err(|e| {
			ParseError::ArgumentError(format!("Unable to parse fee_uuid value, {}", e))
		})?),
		None => None,
	};

	let publish_interval = match args.value_of("publish_interval") {
		Some(s) => Some(s.parse::<u32>().map_err(|e| {
			ParseError::ArgumentError(format!("Unable to parse interval value, {}", e))
		})?),
		None => None,
	};

	Ok(command::MessagingArgs {
		show_status: args.is_present("status"),
		add_topic: args.value_of("add_topic").map(|s| String::from(s)),
		fee,
		fee_uuid,
		remove_topic: args.value_of("remove_topic").map(|s| String::from(s)),
		publish_message: args.value_of("publish_message").map(|s| String::from(s)),
		publish_topic: args.value_of("publish_topic").map(|s| String::from(s)),
		publish_interval,
		withdraw_message_id: args.value_of("message_uuid").map(|s| String::from(s)),
		receive_messages: args.value_of("delete_messages").map(|s| s == "yes"),
		check_integrity_expiration: args.is_present("check_integrity"),
		check_integrity_retain: args.is_present("check_integrity_retain"),
		json: args.is_present("json"),
	})
}

#[cfg(feature = "swaps")]
pub fn parse_send_marketplace_message(
	args: &ArgMatches,
) -> Result<command::SendMarketplaceMessageArgs, ParseError> {
	Ok(command::SendMarketplaceMessageArgs {
		command: parse_required(args, "command")?.to_string(),
		offer_id: parse_required(args, "offer_id")?.to_string(),
		tor_address: parse_required(args, "tor_address")?.to_string(),
		swap_id: args
			.value_of("swap_id")
			.map(Uuid::parse_str)
			.transpose()
			.map_err(|e| {
				ParseError::ArgumentError(format!("Unable to parse swap_id value, {}", e))
			})?,
		nonce: None,
		signing_address_index: None,
	})
}

#[cfg(feature = "swaps")]
pub fn parse_eth_args(args: &ArgMatches) -> Result<command::EthArgs, ParseError> {
	let subcommand = if args.is_present("info") {
		command::EthSubcommand::Info
	} else if args.is_present("send") {
		command::EthSubcommand::Send
	} else {
		return Err(ParseError::ArgumentError(format!(
			"Please define some action to do"
		)));
	};

	let currency = match args.value_of("currency") {
		None => "ether",
		Some(token) => token,
	};
	let currency = Currency::try_from(currency)
		.map_err(|_| ParseError::ArgumentError(format!("Please specify correct token")))?;

	let dest = args.value_of("dest").map(|s| String::from(s));
	let amount = args.value_of("amount").map(|s| String::from(s));

	Ok(command::EthArgs {
		subcommand,
		currency,
		dest,
		amount,
	})
}

pub fn parse_retrieve_ownership_proof(
	args: &ArgMatches,
) -> Result<command::GenerateOwnershipProofArgs, ParseError> {
	Ok(command::GenerateOwnershipProofArgs {
		message: parse_required(args, "message")?.to_string(),
		include_public_root_key: args.is_present("include_public_root_key"),
		include_tor_address: args.is_present("include_tor_address"),
		include_mqs_address: args.is_present("include_mqs_address"),
	})
}

pub fn wallet_command<C, F>(
	context_id: u32,
	wallet_args: &ArgMatches,
	mut wallet_config: WalletConfig,
	tor_config: Option<TorConfig>,
	mqs_config: Option<MQSConfig>,
	mut node_client: C,
	#[cfg(feature = "test-support")] test_mode: bool,
	wallet_inst_cb: F,
) -> Result<String, Error>
where
	C: NodeClient + 'static + Clone,
	F: FnOnce(
		Arc<
			Mutex<
				Box<
					dyn WalletInst<
						'static,
						DefaultLCProvider<'static, C, mwc_keychain::ExtKeychain>,
						C,
						mwc_keychain::ExtKeychain,
					>,
				>,
			>,
		>,
	),
{
	let tor_config = tor_config.unwrap_or_default();
	let secp = Secp256k1::with_caps(ContextFlag::Commit)?;
	init_global_runtime()
		.map_err(|e| Error::GenericError(format!("Unable to initialize async runtime, {}", e)))?;

	if wallet_args.is_present("external") {
		wallet_config.api_listen_interface = Some("0.0.0.0".to_string());
	}

	if let Some(dir) = wallet_args.value_of("top_level_dir") {
		wallet_config.data_file_dir = dir.to_string().clone();
	}

	let mut global_wallet_args = arg_parse!(parse_global_args(&wallet_config, &wallet_args));

	// legacy hack to avoid the need for changes in existing mwc-wallet.toml files
	// remove `wallet_data` from end of path as
	// new lifecycle provider assumes mwc_wallet.toml is in root of data directory
	let mut top_level_wallet_dir = PathBuf::from(wallet_config.clone().data_file_dir);
	if top_level_wallet_dir.ends_with(MWC_WALLET_DIR) {
		top_level_wallet_dir.pop();
		wallet_config.data_file_dir = top_level_wallet_dir
			.to_str()
			.ok_or(Error::GenericError(
				"Unable to build data_file_dir, Invalid top_level_wallet_dir value".into(),
			))?
			.into();
	}

	let mqs_config = match mqs_config {
		Some(mqs) => mqs,
		None => {
			let mqs = MQSConfig::default();
			mqs
		}
	};

	// Check node compatibility once at startup and propagate lookup failures.
	// Deployment must guarantee that all configured nodes run the same version,
	// so later commands and API calls do not need another compatibility check,
	// including after failover.
	let v = node_client.get_version_info()?;
	let node_version = Version::parse(&v.node_version).map_err(|e| {
		Error::GenericError(format!(
			"Unable to parse node version {}, {}",
			v.node_version, e
		))
	})?;
	let min_version = Version::parse(MIN_COMPAT_NODE_VERSION).map_err(|e| {
		Error::GenericError(format!(
			"Unable to parse minimum compatible node version {}, {}",
			MIN_COMPAT_NODE_VERSION, e
		))
	})?;
	if node_version < min_version {
		println!(
			"The MWC Node in use (version {}) is outdated and incompatible with this wallet version.",
			v.node_version
		);
		println!(
			"Please update the node to version {} or later and try again.",
			MIN_COMPAT_NODE_VERSION
		);
		return Err(Error::GenericError(format!(
			"The MWC Node in use (version {}) is outdated and incompatible with this wallet version. Please update the node to version {} or later and try again.",
			v.node_version, MIN_COMPAT_NODE_VERSION
		)));
	}

	// Instantiate wallet (doesn't open the wallet)
	let wallet = inst_wallet::<
		DefaultLCProvider<C, mwc_keychain::ExtKeychain>,
		C,
		mwc_keychain::ExtKeychain,
	>(context_id, &wallet_config, node_client.clone())
	.unwrap_or_else(|e| {
		println!("{}", e);
		std::process::exit(1);
	});

	// provide wallet instance back to the caller (handy for testing with
	// local wallet proxy, etc)
	wallet_inst_cb(wallet.clone());

	// don't open wallet for certain lifecycle commands
	let mut open_wallet = true;
	match wallet_args.subcommand() {
		Some(("init", _)) => open_wallet = false,
		Some(("recover", _)) => open_wallet = false,
		Some(("cli", _)) => open_wallet = false,
		Some(("owner_api", _)) => {
			// If wallet exists and password is present then open it. Otherwise, that's fine too.
			let mut wallet_lock = wallet.lock();
			let lc = wallet_lock.lc_provider()?;
			open_wallet = (wallet_args.is_present("pass")
				&& lc.wallet_exists(None, wallet_config.wallet_data_dir.as_deref())?)
				|| wallet_config.owner_api_include_foreign.unwrap_or(false)
				|| wallet_config
					.owner_api_include_mqs_listener
					.unwrap_or(false);
		}
		_ => {}
	}

	let keychain_mask = match open_wallet {
		true => {
			let mut wallet_lock = wallet.lock();
			let lc = wallet_lock.lc_provider()?;
			let mask = lc.open_wallet(
				&secp,
				None,
				prompt_password(&global_wallet_args.password)
					.map_err(|e| Error::IO(format!("Prompt password error, {}", e)))?,
				false,
				#[cfg(feature = "test-support")]
				false,
				wallet_config.wallet_data_dir.as_deref(),
			)?;

			let wallet_inst = lc.wallet_inst()?;

			#[cfg(feature = "swaps")]
			mwc_wallet_libwallet::swap::trades::init_swap_trade_backend(
				context_id,
				wallet_inst.get_data_file_dir(),
				&wallet_config.swap_electrumx_addr,
				&wallet_config.eth_swap_contract_address,
				&wallet_config.erc20_swap_contract_address,
				&wallet_config.eth_infura_project_id,
			)?;

			//read or save the node index(the good node)
			{
				let mut batch = wallet_inst.batch(&secp, mask.as_ref())?;
				let stored_index = batch.load_u64(U64_DATA_IDX_LAST_WORKING_NODE_INDEX, 0)?;
				let index = u8::try_from(stored_index).map_err(|e| {
					Error::DataOverflow(format!(
						"wallet_args::wallet_command, stored node index does not fit u8, stored_index={} error={}",
						stored_index, e
					))
				})?;
				if index > 0 {
					// The branch proves index is at least one.
					#[allow(
						clippy::arithmetic_side_effects,
						reason = "index > 0 proves subtracting one cannot underflow"
					)]
					node_client.set_node_index(index - 1); // index stored in db starts from 1
				}
				batch.commit()?;
			}

			if let Some(account) = wallet_args.value_of("account") {
				wallet_inst.set_parent_key_id_by_name(account)?;
			}
			mask
		}
		false => None,
	};

	let res = match wallet_args.subcommand() {
		Some(("cli", _)) => command_loop(
			context_id,
			wallet,
			keychain_mask,
			&wallet_config,
			&tor_config,
			&mqs_config,
			&mut global_wallet_args,
			#[cfg(feature = "test-support")]
			test_mode,
		),
		_ => {
			let mut owner_api = Owner::new(context_id, wallet, Some(tor_config.clone()))?;
			parse_and_execute(
				&mut owner_api,
				keychain_mask,
				&wallet_config,
				&tor_config,
				&mqs_config,
				&global_wallet_args,
				&wallet_args,
				#[cfg(feature = "test-support")]
				test_mode,
				false,
			)
		}
	};

	if let Err(e) = res {
		Err(e)
	} else {
		Ok(wallet_args.subcommand_name().unwrap_or("").to_owned())
	}
}

pub fn parse_and_execute<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Option<SecretKey>,
	wallet_config: &WalletConfig,
	tor_config: &TorConfig,
	mqs_config: &MQSConfig,
	global_wallet_args: &command::GlobalArgs,
	wallet_args: &ArgMatches,
	#[cfg(feature = "test-support")] test_mode: bool,
	cli_mode: bool,
) -> Result<(), Error>
where
	DefaultWalletImpl<'static, C>: WalletInst<'static, L, C, K>,
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: mwc_keychain::Keychain + 'static,
{
	let secp = Secp256k1::with_caps(ContextFlag::Commit)?;
	let km = (&keychain_mask).as_ref();

	#[cfg(feature = "test-support")]
	if test_mode {
		owner_api.doctest_mode = true;
		owner_api.doctest_retain_tld = true;
	}

	match wallet_args.subcommand() {
		Some(("init", args)) => {
			let a = arg_parse!(parse_init_args(
				owner_api.wallet_inst.clone(),
				wallet_config,
				global_wallet_args,
				&args,
				#[cfg(feature = "test-support")]
				test_mode,
			));
			command::init(
				owner_api,
				&global_wallet_args,
				a,
				wallet_config.wallet_data_dir.as_deref(),
			)
		}
		Some(("recover", _)) => {
			let a = arg_parse!(parse_recover_args(&global_wallet_args,));
			command::recover(owner_api, a, wallet_config.wallet_data_dir.as_deref())
		}
		Some(("listen", args)) => {
			let mut c = wallet_config.clone();
			if wallet_args.is_present("external") {
				c.api_listen_interface = Some("0.0.0.0".to_string());
			}
			let mut t = tor_config.clone();
			let m = mqs_config.clone();
			let a = arg_parse!(parse_listen_args(&mut c, &mut t, &args)); //TODO: be able to pass in mqs domain and port.
			command::listen(
				owner_api,
				Arc::new(Mutex::new(keychain_mask)),
				&c,
				&t,
				&m,
				&a,
				cli_mode,
			)
		}
		Some(("stop_listen", _)) => {
			let context_id = {
				wallet_lock!(owner_api.wallet_inst, w);
				w.get_context_id()
			};
			stop_foreign_api_running(context_id);
			Ok(())
		}
		Some(("get_address_index", _)) => {
			wallet_lock!(owner_api.wallet_inst, w);
			let address_index: u32 = {
				let mut batch = w.batch(&secp, None)?;
				let index = batch.load_u64(U64_DATA_IDX_ADDRESS_INDEX, 0u64)?;
				u32::try_from(index).map_err(|e| {
					Error::DataOverflow(format!(
						"wallet_args::wallet_command, stored wallet address index does not fit u32, index={} error={}",
						index, e
					))
				})?
			};
			println!(
				"Slatepack, MQS, tor addresses derivative index: {}",
				address_index
			);
			Ok(())
		}
		Some(("set_address_index", args)) => {
			let address_index = arg_parse!(parse_required(args, "index"));
			let address_index = arg_parse!(parse_number::<u64>(address_index, "index"));

			if address_index > 65535 {
				return Err(Error::ArgumentError(
					"index value range is 0 - 65535".into(),
				));
			}

			wallet_lock!(owner_api.wallet_inst, w);
			let mut batch = w.batch(&secp, None)?;
			batch.save_u64(U64_DATA_IDX_ADDRESS_INDEX, address_index)?;
			batch.commit()?;
			Ok(())
		}
		Some(("owner_api", args)) => {
			let mut c = wallet_config.clone();
			let mut g = global_wallet_args.clone();
			g.tls_conf = None;
			arg_parse!(parse_owner_api_args(&mut c, &args));
			command::owner_api(owner_api, keychain_mask, &c, &tor_config, &mqs_config, &g)
		}
		Some(("web", _)) => command::owner_api(
			owner_api,
			keychain_mask,
			wallet_config,
			tor_config,
			mqs_config,
			global_wallet_args,
		),
		Some(("rewind_hash", _)) => command::rewind_hash(owner_api, km, false),
		Some(("scan_rewind_hash", args)) => {
			let a = arg_parse!(parse_scan_rewind_hash_args(&args));
			command::scan_rewind_hash(
				owner_api,
				a,
				wallet_config.dark_background_color_scheme.unwrap_or(true),
				false,
			)
		}
		Some(("account", args)) => {
			let a = arg_parse!(parse_account_args(&args));
			command::account(owner_api, km, a)
		}
		Some(("send", args)) => {
			let context_id = {
				wallet_lock!(owner_api.wallet_inst, w);
				w.get_context_id()
			};
			let a = arg_parse!(parse_send_args(&secp, context_id, &args));
			let _ = command::send(
				owner_api,
				km,
				Some(tor_config.clone()),
				Some(mqs_config.clone()),
				a,
				wallet_config.dark_background_color_scheme.unwrap_or(true),
			)?;
			Ok(())
		}
		Some(("unpack", args)) => {
			let a = arg_parse!(parse_receive_unpack_args(&args));
			command::unpack(owner_api, km, a)
		}
		Some(("receive", args)) => {
			let a = arg_parse!(parse_receive_unpack_args(&args));
			command::receive(owner_api, km, &global_wallet_args, a)
		}
		Some(("finalize", args)) => {
			let context_id = {
				wallet_lock!(owner_api.wallet_inst, w);
				w.get_context_id()
			};
			let a = arg_parse!(parse_finalize_args(&secp, context_id, &args));
			command::finalize(owner_api, km, a, false)
		}
		Some(("finalize_invoice", args)) => {
			let context_id = {
				wallet_lock!(owner_api.wallet_inst, w);
				w.get_context_id()
			};
			let a = arg_parse!(parse_finalize_args(&secp, context_id, &args));
			command::finalize(owner_api, km, a, true)
		}
		Some(("invoice", args)) => {
			let context_id = {
				wallet_lock!(owner_api.wallet_inst, w);
				w.get_context_id()
			};
			let a = arg_parse!(parse_issue_invoice_args(&secp, context_id, &args));
			command::issue_invoice_tx(owner_api, km, a)
		}
		Some(("pay", args)) => {
			let (slatepack_secret, secp, context_id) = {
				wallet_lock!(owner_api.wallet_inst, w);
				let keychain = w.keychain(&secp, km)?;
				let context_id = w.get_context_id();
				let address_index: u32 = {
					let mut batch = w.batch(&secp, None)?;
					let index = batch.load_u64(U64_DATA_IDX_ADDRESS_INDEX, 0u64)?;
					u32::try_from(index).map_err(|e| {
						Error::DataOverflow(format!(
							"wallet_args::wallet_command, payment address index does not fit u32, index={} error={}",
							index, e
						))
					})?
				};
				let slatepack_secret = proofaddress::payment_proof_address_dalek_secret(
					&secp,
					context_id,
					&keychain,
					address_index,
				)?;
				(slatepack_secret, secp, context_id)
			};

			let a = arg_parse!(parse_process_invoice_args(
				context_id,
				&args,
				#[cfg(feature = "test-support")]
				!test_mode,
				#[cfg(not(feature = "test-support"))]
				true,
				&slatepack_secret,
				&secp,
			));
			command::process_invoice(
				owner_api,
				km,
				Some(tor_config.clone()),
				a,
				wallet_config.dark_background_color_scheme.unwrap_or(true),
			)
		}
		Some(("info", args)) => {
			let a = arg_parse!(parse_info_args(&args));
			command::info(
				owner_api,
				km,
				&global_wallet_args,
				a,
				wallet_config.dark_background_color_scheme.unwrap_or(true),
			)
		}
		Some(("outputs", args)) => {
			let a = arg_parse!(parse_outputs_args(&args));
			command::outputs(
				owner_api,
				km,
				&global_wallet_args,
				a,
				wallet_config.dark_background_color_scheme.unwrap_or(true),
			)
		}
		Some(("txs", args)) => {
			let a = arg_parse!(parse_txs_args(&args));
			command::txs(
				owner_api,
				km,
				&global_wallet_args,
				a,
				wallet_config.dark_background_color_scheme.unwrap_or(true),
			)
		}
		Some(("post", args)) => {
			let a = arg_parse!(parse_post_args(&args));
			command::post(owner_api, km, a)
		}
		// Submit is a synonim for 'post'. Since MWC introduce it earlier, let's keep it
		Some(("submit", args)) => {
			let a = arg_parse!(parse_submit_args(&args));
			command::submit(owner_api, km, a)
		}
		Some(("repost", args)) => {
			let a = arg_parse!(parse_repost_args(&args));
			command::repost(owner_api, km, a)
		}
		Some(("cancel", args)) => {
			let a = arg_parse!(parse_cancel_args(&args));
			command::cancel(owner_api, km, a)
		}
		Some(("export_proof", args)) => {
			let a = arg_parse!(parse_export_proof_args(&args));
			command::proof_export(owner_api, km, a)
		}
		Some(("verify_proof", args)) => {
			let a = arg_parse!(parse_verify_proof_args(&args));
			command::proof_verify(owner_api, km, a)
		}
		Some(("address", _)) => command::address(owner_api, &global_wallet_args, km),
		Some(("scan", args)) => {
			let a = arg_parse!(parse_check_args(&args));
			command::scan(owner_api, km, a)
		}
		Some(("dump-wallet-data", args)) => command::dump_wallet_data(
			owner_api,
			km,
			arg_parse!(parse_required(args, "file")).to_owned(),
		),
		Some(("open", _)) => {
			// for CLI mode only, should be handled externally
			Ok(())
		}
		Some(("close", _)) => {
			// for CLI mode only, should be handled externally
			Ok(())
		}
		#[cfg(feature = "swaps")]
		Some(("swap_start", args)) => {
			let a = arg_parse!(parse_swap_start_args(&args));
			let _ = command::swap_start(owner_api, km, &a)?;
			Ok(())
		}
		#[cfg(feature = "swaps")]
		Some(("swap_create_from_offer", args)) => {
			let mwc_amount = arg_parse!(parse_required(args, "file"));
			command::swap_create_from_offer(owner_api, km, mwc_amount.to_string())
		}
		#[cfg(feature = "swaps")]
		Some(("swap", args)) => {
			let a = arg_parse!(parse_swap_args(&args));
			command::swap(
				owner_api.wallet_inst.clone(),
				km,
				wallet_config.api_listen_addr(),
				mqs_config.clone(),
				tor_config.clone(),
				a,
			)
		}
		#[cfg(feature = "swaps")]
		Some(("send_marketplace_message", args)) => {
			let a = arg_parse!(parse_send_marketplace_message(&args));
			command::send_marketplace_message(owner_api.wallet_inst.clone(), km, tor_config, a)
				.map(|_| ())
		}
		Some(("check_tor_connection", _)) => {
			command::check_tor_connection(owner_api.wallet_inst.clone(), km, tor_config)
		}
		#[cfg(feature = "swaps")]
		Some(("eth", args)) => {
			let a = arg_parse!(parse_eth_args(&args));
			command::eth(owner_api.wallet_inst.clone(), km, a)
		}
		Some(("generate_ownership_proof", args)) => {
			let a = arg_parse!(parse_retrieve_ownership_proof(&args));
			command::generate_ownership_proof(owner_api, km, a)
		}
		Some(("validate_ownership_proof", args)) => {
			let proof = arg_parse!(parse_required(args, "proof"));
			command::validate_ownership_proof(owner_api, km, proof)
		}
		Some(("faucet_request", args)) => {
			let amount = arg_parse!(parse_faucet_request_args(&args));
			command::fauset_request(owner_api, km, amount, Some(mqs_config.clone()))
		}
		_ => {
			return Err(Error::ArgumentError(format!(
				"Unknown wallet command '{}', use 'mwc help wallet' for details",
				wallet_args.subcommand_name().unwrap_or("")
			)));
		}
	}
}
