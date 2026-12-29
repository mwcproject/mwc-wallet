//! Sends preserve their source account, output restrictions, and approved fee.
#![cfg(feature = "test-support")]

use mwc_wallet_api::Owner;
use mwc_wallet_controller::command::{self, SendArgs};
use mwc_wallet_impls::test_framework::{self, LocalWalletClient};
use mwc_wallet_libwallet::types::TxSession;
use mwc_wallet_libwallet::{Error, InitTxArgs, wallet_lock};
use mwc_wallet_util::Mutex;
use mwc_wallet_util::mwc_core::core::Transaction;
use mwc_wallet_util::mwc_crates::serde_json;
use std::collections::HashSet;
use std::ops::DerefMut;
use std::sync::Arc;

#[macro_use]
mod common;
use common::{clean_output_dir, create_wallet_proxy, setup};

// Workflow: fund the default account, permit only its oldest output, and switch
// the active account to an empty account. Estimate a send from the funded account,
// then construct ordinary and send-all slates with both immediate and late locking.
// A compact-slate estimate must also apply to full slates used by online/self sends.
// Repeat with more permitted inputs, invalid account settings, and no usable outputs;
// finally send through the command API to check that it forwards the constraints.
// Expected: selection and transaction records use the requested source account,
// and send-all includes only permitted funds. A required fee above fixed_fee fails
// without staging transaction state. A required fee at or below fixed_fee succeeds
// and still pays exactly fixed_fee, even when a fresh estimate would be cheaper.
// Invalid accounts or an empty permitted set also fail without staging state.
fn send_constraints_impl(test_dir: &str) -> Result<(), mwc_wallet_controller::Error> {
	let tx_pool: Arc<Mutex<Vec<Transaction>>> = Arc::new(Mutex::new(Vec::new()));
	let mut proxy = create_wallet_proxy(test_dir.into(), tx_pool.clone());
	let chain = proxy.chain.clone();
	create_wallet_and_add!(
		client, wallet, mask, test_dir, "wallet", None, &mut proxy, false
	);
	let proxy_handle = proxy.start();
	test_framework::award_blocks_to_wallet(
		&chain,
		wallet.clone(),
		mask.as_ref(),
		10,
		false,
		tx_pool.lock().deref_mut(),
	)?;
	let mut api = Owner::new(0, wallet.clone(), None)?;
	let source = api
		.accounts(mask.as_ref())?
		.into_iter()
		.find(|a| a.label == "default")
		.unwrap()
		.path;
	let (_, _, outputs) = api.retrieve_outputs(mask.as_ref(), false, true, None)?;
	let coin = outputs.iter().min_by_key(|o| o.output.height).unwrap();
	let coin_hex = mwc_wallet_util::mwc_util::to_hex(coin.commit.as_bytes());
	let excluded: HashSet<String> = outputs
		.iter()
		.filter(|o| o.output.key_id != coin.output.key_id)
		.map(|o| mwc_wallet_util::mwc_util::to_hex(o.commit.as_bytes()))
		.collect();
	let other = api.create_account_path(mask.as_ref(), "other")?;
	api.set_active_account(mask.as_ref(), "other")?;

	// The active account has no funds. Estimation and construction must still
	// use the requested account, including the restricted send-all amount.
	let mut args: SendArgs = serde_json::from_value(serde_json::json!({
		"src_acct_name": "default", "amount": 1_000_000_000u64,
		"amount_includes_fee": false, "use_max_amount": false,
		"minimum_confirmations": 2, "selection_strategy": "smallest",
		"estimate_selection_strategies": false, "method": "slatepack", "dest": "",
		"change_outputs": 1, "fluff": false, "max_outputs": 500,
		"exclude_change_outputs": false, "minimum_confirmations_change_outputs": 1,
		"excluded_outputs": excluded, "late_lock": false, "slatepack_qr": false
	}))
	.unwrap();
	let mut init = InitTxArgs {
		src_acct_name: Some("default".to_owned()),
		amount: args.amount,
		minimum_confirmations: 2,
		max_outputs: 500,
		num_change_outputs: 1,
		selection_strategy_is_use_all: false,
		target_slate_version: Some(4),
		excluded_outputs: excluded.clone(),
		..Default::default()
	};
	init.estimate_only = Some(true);
	let fee = api.init_send_tx(mask.as_ref(), None, &init, 1)?.fee;
	assert_eq!(
		fee,
		mwc_wallet_util::mwc_core::libtx::tx_fee(0, 1, 2, 1)?,
		"quote must include the recipient and the change output"
	);

	// An uppercase exclusion must override an explicit lowercase selection.
	let mut restricted = InitTxArgs {
		outputs: Some(HashSet::from([coin_hex.clone()])),
		excluded_outputs: HashSet::from([coin_hex.to_ascii_uppercase()]),
		..init.clone()
	};
	assert!(matches!(
		api.init_send_tx(mask.as_ref(), None, &restricted, 1),
		Err(Error::NotEnoughFunds { available: 0, .. })
	));

	// The same uppercase commitment is valid on its own as an allowed input.
	restricted.outputs = Some(HashSet::from([coin_hex.to_ascii_uppercase()]));
	restricted.excluded_outputs.clear();
	assert_eq!(
		api.init_send_tx(mask.as_ref(), None, &restricted, 1)?
			.amount,
		coin.output.value
	);
	restricted.excluded_outputs.insert("invalid".to_owned());
	assert!(matches!(
		api.init_send_tx(mask.as_ref(), None, &restricted, 1),
		Err(Error::HexError(_))
	));

	init.estimate_only = Some(false);
	for (slate_version, late_lock) in [(None, false), (Some(4), false), (Some(4), true)] {
		init.target_slate_version = slate_version;
		init.late_lock = Some(late_lock);
		init.use_max_amount = false;
		init.fixed_fee = Some(fee - 1);
		let mut rejected = TxSession::new();
		let error = api
			.init_send_tx(mask.as_ref(), Some(&mut rejected), &init, 1)
			.unwrap_err();
		assert!(error.to_string().contains("fixed fee"));
		assert!(
			rejected.is_empty(),
			"fee rejection must not stage transaction state"
		);
		init.fixed_fee = Some(fee);
		let mut session = TxSession::new();
		let slate = api.init_send_tx(mask.as_ref(), Some(&mut session), &init, 1)?;
		assert_eq!(
			slate.fee, fee,
			"construction must preserve the source and selected inputs"
		);
		assert_eq!(
			session
				.get_context_participant()
				.as_ref()
				.unwrap()
				.0
				.parent_key_id,
			source
		);
		drop(session);

		init.use_max_amount = true;
		let mut session = TxSession::new();
		let slate = api.init_send_tx(mask.as_ref(), Some(&mut session), &init, 1)?;
		// Sending all needs no change output and has a lower minimum fee,
		// but construction must retain the fee explicitly approved by the sender.
		assert_eq!(slate.fee, fee, "a fixed fee must not be reduced");
		assert_eq!(
			slate.amount + slate.fee,
			coin.output.value,
			"send-all must only include the permitted input, not the whole account"
		);
		assert_eq!(
			session
				.get_context_participant()
				.as_ref()
				.unwrap()
				.0
				.parent_key_id,
			source
		);
		drop(session);

		init.outputs = Some(HashSet::new());
		let mut session = TxSession::new();
		assert!(
			api.init_send_tx(mask.as_ref(), Some(&mut session), &init, 1)
				.is_err()
		);
		assert!(session.is_empty());
		init.outputs = None;
		init.excluded_outputs.insert(coin_hex.clone());
		assert!(
			api.init_send_tx(mask.as_ref(), Some(&mut session), &init, 1)
				.is_err()
		);
		assert!(
			session.is_empty(),
			"excluding every output must not mean unrestricted"
		);
		init.excluded_outputs = excluded.clone();
	}

	// More available inputs can lower the recalculated fee. A send using the
	// earlier quote must still use that exact fee in either locking mode.
	let mut expanded = init.clone();
	expanded.excluded_outputs.clear();
	expanded.fixed_fee = None;
	expanded.estimate_only = Some(true);
	assert!(api.init_send_tx(mask.as_ref(), None, &expanded, 1)?.fee < fee);
	expanded.fixed_fee = Some(fee);
	expanded.estimate_only = Some(false);
	for late_lock in [false, true] {
		expanded.late_lock = Some(late_lock);
		let mut session = TxSession::new();
		let slate = api.init_send_tx(mask.as_ref(), Some(&mut session), &expanded, 1)?;
		assert_eq!(slate.fee, fee, "input changes must preserve the approved fee");
	}

	for name in ["nonexistent", ""] {
		let mut invalid = init.clone();
		invalid.src_acct_name = Some(name.to_owned());
		let mut session = TxSession::new();
		assert!(
			api.init_send_tx(mask.as_ref(), Some(&mut session), &invalid, 1)
				.is_err()
		);
		assert!(session.is_empty());
	}

	// Omitting the name keeps the existing active-account fallback. Both locking
	// modes must still apply the output restrictions and approved fee.
	api.set_active_account(mask.as_ref(), "default")?;
	let mut fallback = init.clone();
	fallback.src_acct_name = None;
	for late_lock in [false, true] {
		fallback.late_lock = Some(late_lock);
		let mut session = TxSession::new();
		let slate = api.init_send_tx(mask.as_ref(), Some(&mut session), &fallback, 1)?;
		assert_eq!(slate.fee, fee);
		assert_eq!(slate.amount + slate.fee, coin.output.value);
		assert_eq!(
			session
				.get_context_participant()
				.as_ref()
				.unwrap()
				.0
				.parent_key_id,
			source
		);
	}
	api.set_active_account(mask.as_ref(), "other")?;

	// Exercise the command boundary with an approved fee above today's minimum.
	let approved_fee = fee * 2;
	args.fixed_fee = Some(approved_fee);
	let uuid = command::send(&mut api, mask.as_ref(), None, None, args, false)?.unwrap();
	{
		wallet_lock!(wallet, w);
		assert_eq!(w.parent_key_id(), other);
		let sent = w
			.tx_log_iter()?
			.find(|t| t.tx_slate_id == Some(uuid))
			.unwrap();
		assert_eq!(sent.fee, Some(approved_fee));
		assert_eq!(
			sent.parent_key_id, source,
			"successful send is recorded under its requested account"
		);
	}
	proxy_handle.stop()?;
	Ok(())
}

#[test]
fn offline_send_preserves_constraints() {
	let test_dir = "test_output/send_constraints";
	setup(test_dir);
	send_constraints_impl(test_dir).unwrap();
	clean_output_dir(test_dir);
}

// Workflow: create a late-lock slate with saved exclusions and an approved fixed
// fee, obtain the receiver's response, then add outputs and switch active accounts.
// Try finalization with exclusions that leave no permitted inputs, then retry with
// a newly arrived output permitted by both the saved and current exclusions.
// Expected: failed attempts preserve the signing context and leave inputs unlocked.
// The successful retry uses the new output from the original source account and
// preserves the agreed amount and fee, even though the minimum fee is lower.
// Finally, repeat with an immediate-lock send: later exclusions must not replace
// its already locked inputs or prevent finalization.
fn refreshed_late_lock_impl(test_dir: &str) -> Result<(), mwc_wallet_controller::Error> {
	use mwc_wallet_libwallet::{OutputStatus, owner};
	use mwc_wallet_util::mwc_crates::secp::{ContextFlag, Secp256k1};

	let tx_pool: Arc<Mutex<Vec<Transaction>>> = Arc::new(Mutex::new(Vec::new()));
	let mut proxy = create_wallet_proxy(test_dir.into(), tx_pool.clone());
	let chain = proxy.chain.clone();
	create_wallet_and_add!(
		client, wallet, mask, test_dir, "sender", None, &mut proxy, false
	);
	create_wallet_and_add!(
		receiver_client,
		receiver,
		receiver_mask,
		test_dir,
		"receiver",
		None,
		&mut proxy,
		false
	);
	let proxy_handle = proxy.start();
	test_framework::award_blocks_to_wallet(
		&chain,
		wallet.clone(),
		mask.as_ref(),
		10,
		false,
		tx_pool.lock().deref_mut(),
	)?;
	let api = Owner::new(0, wallet.clone(), None)?;
	let source = api
		.accounts(mask.as_ref())?
		.into_iter()
		.find(|a| a.label == "default")
		.unwrap()
		.path;
	let (_, _, outputs) = api.retrieve_outputs(mask.as_ref(), false, true, None)?;
	let original = outputs.iter().min_by_key(|o| o.output.height).unwrap();
	let initial_excluded: HashSet<String> = outputs
		.iter()
		.filter(|o| o.output.key_id != original.output.key_id)
		.map(|o| mwc_wallet_util::mwc_util::to_hex(o.commit.as_bytes()))
		.collect();
	let args = InitTxArgs {
		src_acct_name: Some("default".to_owned()),
		amount: 1_000_000_000,
		minimum_confirmations: 2,
		max_outputs: 500,
		num_change_outputs: 1,
		selection_strategy_is_use_all: false,
		target_slate_version: Some(4),
		excluded_outputs: initial_excluded.clone(),
		late_lock: Some(true),
		// A previous quote can exceed the current minimum. Keep that approved
		// fee when constructing the slate and when finalizing from saved context.
		fixed_fee: Some(mwc_wallet_util::mwc_core::libtx::tx_fee(0, 1, 3, 1)?),
		..Default::default()
	};
	let initial = api.init_send_tx(mask.as_ref(), None, &args, 1)?;
	assert_eq!(Some(initial.fee), args.fixed_fee);
	let response = client.send_tx_slate_direct("receiver", &initial)?;

	// Outputs arriving after SendInitial remain usable, while exclusions saved
	// at initiation and new manual/swap locks must both be respected.
	test_framework::award_blocks_to_wallet(
		&chain,
		wallet.clone(),
		mask.as_ref(),
		4,
		false,
		tx_pool.lock().deref_mut(),
	)?;
	let (_, _, outputs) = api.retrieve_outputs(mask.as_ref(), false, true, None)?;
	let replacement = outputs.iter().find(|o| o.output.height == 11).unwrap();
	let all_outputs: HashSet<String> = outputs
		.iter()
		.map(|o| mwc_wallet_util::mwc_util::to_hex(o.commit.as_bytes()))
		.collect();
	let mut fresh = all_outputs.clone();
	fresh.remove(&mwc_wallet_util::mwc_util::to_hex(
		replacement.commit.as_bytes(),
	));
	// Omit the old exclusions from this request to exercise their persistence.
	fresh.retain(|commit| !initial_excluded.contains(commit));
	let other = api.create_account_path(mask.as_ref(), "other")?;
	api.set_active_account(mask.as_ref(), "other")?;
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit)?;
	{
		wallet_lock!(wallet, w);
		let only_previously_excluded: HashSet<String> =
			all_outputs.difference(&initial_excluded).cloned().collect();
		for exclusions in [&all_outputs, &only_previously_excluded] {
			assert!(
				owner::finalize_tx(
					&mut **w,
					&mut secp,
					mask.as_ref(),
					&mut None,
					&response,
					true,
					false,
					true,
					None,
					Some(exclusions),
				)
				.is_err()
			);
			let context = w.get_private_context(&secp, mask.as_ref(), initial.id.as_bytes(), 0)?;
			assert_eq!(
				context.late_lock_args.as_ref().unwrap().excluded_outputs,
				initial_excluded
			);
			assert!(context.aggsig_challenge.is_none());
			assert!(w.iter()?.all(|o| o.status != OutputStatus::Locked));
		}
		let (finalized, context) = owner::finalize_tx(
			&mut **w,
			&mut secp,
			mask.as_ref(),
			&mut None,
			&response,
			true,
			false,
			true,
			None,
			Some(&fresh),
		)?;
		assert_eq!(finalized.amount, initial.amount);
		assert_eq!(finalized.fee, initial.fee);
		assert_eq!(context.parent_key_id, source);
		assert_eq!(w.parent_key_id(), other);
		assert_eq!(context.input_ids.len(), 1);
		assert_eq!(context.input_ids[0].0, replacement.output.key_id);
		assert_eq!(
			w.iter()?
				.find(|o| o.key_id == original.output.key_id)
				.unwrap()
				.status,
			OutputStatus::Unspent
		);
	}

	// Ordinary sends have already locked their inputs: new exclusions must not
	// replace those inputs or prevent finalization of the agreed transaction.
	let mut immediate = args.clone();
	immediate.late_lock = Some(false);
	let initial = api.init_send_tx(mask.as_ref(), None, &immediate, 1)?;
	api.tx_lock_outputs(mask.as_ref(), None, &initial, None, 0)?;
	let response = client.send_tx_slate_direct("receiver", &initial)?;
	{
		wallet_lock!(wallet, w);
		let (finalized, context) = owner::finalize_tx(
			&mut **w,
			&mut secp,
			mask.as_ref(),
			&mut None,
			&response,
			true,
			false,
			true,
			None,
			Some(&all_outputs),
		)?;
		assert_eq!(finalized.amount, initial.amount);
		assert_eq!(context.input_ids[0].0, original.output.key_id);
	}
	proxy_handle.stop()?;
	Ok(())
}

#[test]
fn late_lock_preserves_and_refreshes_exclusions() {
	let test_dir = "test_output/refreshed_late_lock";
	setup(test_dir);
	refreshed_late_lock_impl(test_dir).unwrap();
	clean_output_dir(test_dir);
}

// Workflow: estimate send-all with a 10-confirmation requirement while an excluded
// output has only 9 confirmations. Mine one more block, estimate again, and create
// slates in both locking modes using the newly quoted fee.
// Expected: the excluded output stays unavailable after reaching 10 confirmations.
// Both estimates count only the permitted output, and each constructed slate's
// recipient amount plus fee equals that output's value.
fn maturing_exclusion_impl(test_dir: &str) -> Result<(), mwc_wallet_controller::Error> {
	let tx_pool: Arc<Mutex<Vec<Transaction>>> = Arc::new(Mutex::new(Vec::new()));
	let mut proxy = create_wallet_proxy(test_dir.into(), tx_pool.clone());
	let chain = proxy.chain.clone();
	create_wallet_and_add!(
		client, wallet, mask, test_dir, "sender", None, &mut proxy, false
	);
	create_wallet_and_add!(
		receiver_client,
		receiver,
		receiver_mask,
		test_dir,
		"receiver",
		None,
		&mut proxy,
		false
	);
	let proxy_handle = proxy.start();
	test_framework::award_blocks_to_wallet(
		&chain,
		wallet.clone(),
		mask.as_ref(),
		10,
		false,
		tx_pool.lock().deref_mut(),
	)?;
	let api = Owner::new(0, wallet.clone(), None)?;
	let (_, _, outputs) = api.retrieve_outputs(mask.as_ref(), false, true, None)?;
	let unlocked = outputs.iter().find(|o| o.output.height == 1).unwrap();
	let locked = outputs.iter().find(|o| o.output.height == 2).unwrap();
	let mut args = InitTxArgs {
		src_acct_name: Some("default".to_owned()),
		use_max_amount: true,
		minimum_confirmations: 10,
		selection_strategy_is_use_all: false,
		target_slate_version: Some(4),
		excluded_outputs: HashSet::from([mwc_wallet_util::mwc_util::to_hex(
			locked.commit.as_bytes(),
		)]),
		estimate_only: Some(true),
		..Default::default()
	};
	assert_eq!(
		api.init_send_tx(mask.as_ref(), None, &args, 1)?.amount,
		unlocked.output.value
	);
	// The locked input crosses from 9 to 10 confirmations after the UI snapshot.
	test_framework::award_blocks_to_wallet(
		&chain,
		receiver.clone(),
		receiver_mask.as_ref(),
		1,
		false,
		tx_pool.lock().deref_mut(),
	)?;
	let quote = api.init_send_tx(mask.as_ref(), None, &args, 1)?;
	assert_eq!(quote.amount, unlocked.output.value);
	args.estimate_only = Some(false);
	args.fixed_fee = Some(quote.fee);
	for late_lock in [false, true] {
		args.late_lock = Some(late_lock);
		let mut session = TxSession::new();
		let slate = api.init_send_tx(mask.as_ref(), Some(&mut session), &args, 1)?;
		assert_eq!(
			slate.amount + slate.fee,
			unlocked.output.value,
			"send-all must still exclude the input that just matured"
		);
	}
	proxy_handle.stop()?;
	Ok(())
}

#[test]
fn newly_mature_output_stays_excluded() {
	let test_dir = "test_output/maturing_exclusion";
	setup(test_dir);
	maturing_exclusion_impl(test_dir).unwrap();
	clean_output_dir(test_dir);
}
