// Copyright 2026 The MWC Developers
// Licensed under the Apache License, Version 2.0.

use mwc_wallet::cmd::wallet_args::{ParseError, parse_finalize_args, parse_send_args};
use mwc_wallet_controller::command::SendArgs;
use mwc_wallet_util::mwc_crates::clap::{Command, error::ErrorKind, parser::ValueSource};
use mwc_wallet_util::mwc_crates::secp::{ContextFlag, Secp256k1};
use mwc_wallet_util::mwc_crates::{shlex, yaml_rust2::YamlLoader};
use mwc_wallet_util::mwc_util::cli::{ArgMatchesExt, command_from_yaml};
use std::collections::HashSet;

fn wallet_command() -> Command {
	let yaml = YamlLoader::load_from_str(include_str!("../src/bin/mwc-wallet.yml")).unwrap();
	command_from_yaml(&yaml[0])
}

fn parse_send_options(options: &[&str]) -> Result<SendArgs, ParseError> {
	let matches = wallet_command()
		.try_get_matches_from(
			["mwc-wallet", "send", "1"]
				.into_iter()
				.chain(options.iter().copied()),
		)
		.unwrap();
	let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	parse_send_args(&secp, 0, matches.subcommand_matches("send").unwrap())
}

#[test]
fn embedded_commands_are_valid() {
	wallet_command().debug_assert();
}

#[test]
fn defaults_and_explicit_options_remain_distinct() {
	let matches = wallet_command()
		.try_get_matches_from(["mwc-wallet", "--pass", "", "send", "1"])
		.unwrap();
	assert_eq!(matches.value_of("pass"), Some(""));
	let send = matches.subcommand_matches("send").unwrap();
	assert_eq!(send.value_of("minimum_confirmations"), Some("10"));
	assert_eq!(send.value_of("method"), Some("http"));
	assert_eq!(send.value_source("method"), Some(ValueSource::DefaultValue));
	assert!(!send.is_present("proof"));
	assert!(!send.is_present("not_in_this_command"));
	assert_eq!(send.value_of("not_in_this_command"), None);

	let matches = wallet_command()
		.try_get_matches_from(["mwc-wallet", "send", "1", "--method", "http"])
		.unwrap();
	let send = matches.subcommand_matches("send").unwrap();
	assert_eq!(send.value_source("method"), Some(ValueSource::CommandLine));
}

#[test]
fn console_reuses_parser_without_retaining_previous_flags() {
	let mut command = wallet_command();
	let first = command
		.try_get_matches_from_mut(["mwc-wallet", "scan", "--delete_unconfirmed"])
		.unwrap();
	assert!(
		first
			.subcommand_matches("scan")
			.unwrap()
			.is_present("delete_unconfirmed")
	);
	assert!(
		command
			.try_get_matches_from_mut(["mwc-wallet", "send"])
			.is_err()
	);
	let next = command
		.try_get_matches_from_mut(["mwc-wallet", "scan"])
		.unwrap();
	assert!(
		!next
			.subcommand_matches("scan")
			.unwrap()
			.is_present("delete_unconfirmed")
	);
}

#[test]
fn height_short_option_and_help_both_work() {
	let matches = wallet_command()
		.try_get_matches_from(["mwc-wallet", "scan", "-h", "120"])
		.unwrap();
	assert_eq!(
		matches
			.subcommand_matches("scan")
			.unwrap()
			.value_of("start_height"),
		Some("120")
	);
	assert_eq!(
		wallet_command()
			.try_get_matches_from(["mwc-wallet", "scan", "--help"])
			.unwrap_err()
			.kind(),
		ErrorKind::DisplayHelp
	);
}

#[test]
fn console_preserves_quoted_content_and_paths() {
	// Apply the console's existing backslash handling before shlex splitting.
	let input = r#"mwc-wallet send 1 --method file --dest 'C:\wallet files\tx.slate' --message 'hello, "MWC"'"#;
	let args = shlex::split(&input.replace(r"\", r"\\")).unwrap();
	let matches = wallet_command().try_get_matches_from(args).unwrap();
	let send = matches.subcommand_matches("send").unwrap();
	assert_eq!(send.value_of("message"), Some("hello, \"MWC\""));
	assert_eq!(send.value_of("dest"), Some(r"C:\\wallet files\\tx.slate"));
}

#[test]
fn send_constraints_keep_defaults_and_parse_exact_amounts() {
	let defaults = parse_send_options(&["--method", "slatepack"]).unwrap();
	assert!(defaults.src_acct_name.is_none());
	assert!(defaults.excluded_outputs.is_empty());
	assert!(defaults.fixed_fee.is_none());

	let commit = format!("08{}", "ab".repeat(32));
	let excluded = format!(" {}, {} ", commit.to_uppercase(), commit);
	let args = parse_send_options(&[
		"--method",
		"slatepack",
		"--excluded_outputs",
		&excluded,
		"--fixed_fee",
		"0.000008001",
	])
	.unwrap();
	assert_eq!(args.excluded_outputs, HashSet::from([commit]));
	assert_eq!(args.fixed_fee, Some(8_001));
	assert_eq!(args.amount, 1_000_000_000);
}

#[test]
fn estimates_use_constraints_but_do_not_accept_a_fixed_fee() {
	let commit = format!("08{}", "ab".repeat(32));
	let args = parse_send_options(&[
		"--estimate-selection",
		"--excluded_outputs",
		&commit,
	])
	.unwrap();
	assert!(args.estimate_selection_strategies);
	assert_eq!(args.excluded_outputs, HashSet::from([commit]));
	assert!(args.fixed_fee.is_none());
	assert!(parse_send_options(&["--estimate-selection", "--fixed_fee", "0.01"]).is_err());
}

#[test]
fn send_constraints_reject_malformed_or_lossy_values() {
	for fee in ["-1", "NaN", "1e3", "0.0000000001", "18446744073.709551616"] {
		let option = format!("--fixed_fee={}", fee);
		assert!(
			parse_send_options(&["--method", "slatepack", &option]).is_err(),
			"{}",
			fee
		);
	}
	for commits in [
		"aa".to_owned(),
		"zz".repeat(33),
		format!("{},", "08".repeat(33)),
	] {
		assert!(
			parse_send_options(&["--method", "slatepack", "--excluded_outputs", &commits]).is_err()
		);
	}
	assert!(
		parse_send_options(&[
			"--method",
			"slatepack",
			"--min_fee",
			"0.02",
			"--fixed_fee",
			"0.01",
		])
		.is_err()
	);
}

#[test]
fn finalize_accepts_additional_exclusions_only_for_send_transactions() {
	let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let commit = format!("08{}", "ab".repeat(32));
	let matches = wallet_command()
		.try_get_matches_from([
			"mwc-wallet",
			"finalize",
			"--content",
			"response-slate",
			"--nopost",
			"--excluded_outputs",
			&commit.to_uppercase(),
		])
		.unwrap();
	let args =
		parse_finalize_args(&secp, 0, matches.subcommand_matches("finalize").unwrap()).unwrap();
	assert_eq!(args.excluded_outputs, HashSet::from([commit.clone()]));
	for command in ["finalize", "finalize_invoice"] {
		let matches = wallet_command()
			.try_get_matches_from([
				"mwc-wallet",
				command,
				"--content",
				"response-slate",
				"--nopost",
			])
			.unwrap();
		assert!(
			parse_finalize_args(&secp, 0, matches.subcommand_matches(command).unwrap())
				.unwrap()
				.excluded_outputs
				.is_empty()
		);
	}
	assert!(
		wallet_command()
			.try_get_matches_from([
				"mwc-wallet",
				"finalize_invoice",
				"--content",
				"response-slate",
				"--excluded_outputs",
				&commit,
			])
			.is_err()
	);
	let matches = wallet_command()
		.try_get_matches_from([
			"mwc-wallet",
			"finalize",
			"--content",
			"response-slate",
			"--excluded_outputs",
			"not-hex",
		])
		.unwrap();
	assert!(
		parse_finalize_args(&secp, 0, matches.subcommand_matches("finalize").unwrap()).is_err()
	);
}
