// Copyright 2019 The Grin Developers
// Copyright 2024 The Mwc Developers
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

//! tests for transactions building within mwc_wallet_util::mwc_core::libtx

#![cfg(feature = "test-support")]

use mwc_wallet_util::mwc_crates::log::debug;

use mwc_wallet_impls::test_framework::{self, LocalWalletClient};
use mwc_wallet_libwallet::{
	Error as LibwalletError, InitTxArgs, OutputStatus, Slate, StoredTxLocator,
};
use mwc_wallet_util::mwc_core;
use mwc_wallet_util::mwc_core::core::{Inputs, OutputFeatures, transaction};
use mwc_wallet_util::mwc_core::global;
use std::convert::TryInto;
use std::ops::DerefMut;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

mod common;
use common::{clean_output_dir, create_wallet_proxy, setup};
use mwc_wallet_util::Mutex;
use mwc_wallet_util::mwc_core::core::Transaction;

/// Exercises the Transaction API fully with a test NodeClient operating
/// directly on a chain instance
/// Callable with any type of wallet
fn basic_transaction_api(test_dir: &str) -> Result<(), mwc_wallet_controller::Error> {
	global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
	// Create a new proxy to simulate server and wallet responses
	let tx_pool: Arc<Mutex<Vec<Transaction>>> = Arc::new(Mutex::new(Vec::new()));
	let mut wallet_proxy = create_wallet_proxy(test_dir.into(), tx_pool.clone());
	let chain = wallet_proxy.chain.clone();

	create_wallet_and_add!(
		client1,
		wallet1,
		mask1_i,
		test_dir,
		"wallet1",
		None,
		&mut wallet_proxy,
		true
	);
	let mask1 = (&mask1_i).as_ref();
	println!("Mask1: {:?}", mask1);
	create_wallet_and_add!(
		client2,
		wallet2,
		mask2_i,
		test_dir,
		"wallet2",
		None,
		&mut wallet_proxy,
		false
	);
	let mask2 = (&mask2_i).as_ref();
	println!("Mask2: {:?}", mask2);

	// Set the wallet proxy listener running
	let proxy_handle = wallet_proxy.start();

	// few values to keep things shorter
	let reward = mwc_core::consensus::MWC_FIRST_GROUP_REWARD;
	let cm = global::coinbase_maturity(0);
	// mine a few blocks
	let _ = test_framework::award_blocks_to_wallet(
		&chain,
		wallet1.clone(),
		mask1,
		10,
		false,
		tx_pool.lock().deref_mut(),
	);

	// Check wallet 1 contents are as expected
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|api, m| {
			let (wallet1_refreshed, wallet1_info) = api.retrieve_summary_info(m, true, 1)?;
			debug!(
				"Wallet 1 Info Pre-Transaction, after {} blocks: {:?}",
				wallet1_info.last_confirmed_height, wallet1_info
			);
			assert!(wallet1_refreshed);
			assert_eq!(
				wallet1_info.amount_currently_spendable,
				(wallet1_info.last_confirmed_height - cm) * reward
			);
			assert_eq!(wallet1_info.amount_immature, cm * reward);
			Ok(())
		},
	)?;

	// assert wallet contents
	// and a single use api for a send command
	let amount = mwc_core::consensus::MWC_FIRST_GROUP_REWARD;
	let mut slate = Slate::blank(1, false)?;
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|sender_api, m| {
			// note this will increment the block count as part of the transaction "Posting"
			let args = InitTxArgs {
				src_acct_name: None,
				amount: amount,
				minimum_confirmations: 2,
				max_outputs: 500,
				num_change_outputs: 1,
				selection_strategy_is_use_all: true,
				..Default::default()
			};
			let slate_i = sender_api.init_send_tx(m, None, &args, 1)?;

			// Check we are creating a tx with the expected lock_height of 0.
			// We will check this produces a Plain kernel later.
			assert_eq!(0, slate.get_kernel_features());

			// Check we are creating a tx with the expected lock_height of 0.
			// We will check this produces a Plain kernel later.
			assert_eq!(0, slate_i.get_lock_height());

			slate = client1.send_tx_slate_direct("wallet2", &slate_i)?;
			sender_api.tx_lock_outputs(m, None, &slate, None, 0)?;
			let (_, _, txs) =
				sender_api.retrieve_txs(m, false, None, Some(slate.id), None, None)?;
			let first_amount_credited = txs
				.first()
				.ok_or_else(|| {
					mwc_wallet_libwallet::Error::GenericError(
						"locked transaction is missing from the transaction log".to_owned(),
					)
				})?
				.amount_credited;

			// Locking the same transaction again is idempotent: its change must not
			// be added to the transaction log's credited amount a second time.
			sender_api.tx_lock_outputs(m, None, &slate, None, 0)?;
			let (_, _, txs) =
				sender_api.retrieve_txs(m, false, None, Some(slate.id), None, None)?;
			assert_eq!(
				txs.first()
					.ok_or_else(|| {
						mwc_wallet_libwallet::Error::GenericError(
							"relocked transaction is missing from the transaction log".to_owned(),
						)
					})?
					.amount_credited,
				first_amount_credited
			);

			// A peer must not be able to retain one of our input commitments while
			// changing its consensus feature in a V2/V3 JSON slate.
			let (tampered_commit, original_feature) = {
				let inputs = match &mut slate.tx_or_err_mut()?.body.inputs {
					Inputs::FeaturesAndCommit(inputs) => inputs,
					Inputs::CommitOnly(_) => panic!("expected a feature-bearing noncompact slate"),
				};
				let input = inputs
					.first_mut()
					.expect("sender slate must contain an input");
				let original_feature = input.features;
				input.features = if original_feature.is_coinbase() {
					OutputFeatures::Plain
				} else {
					OutputFeatures::Coinbase
				};
				(input.commit, original_feature)
			};
			slate.tx_or_err_mut()?.body.sort(0)?;
			assert!(matches!(
				sender_api.finalize_tx(m, None, &slate, true, None, None),
				Err(LibwalletError::SlateValidation(message))
					if message.contains("sender input feature mismatch")
			));

			let inputs = match &mut slate.tx_or_err_mut()?.body.inputs {
				Inputs::FeaturesAndCommit(inputs) => inputs,
				Inputs::CommitOnly(_) => panic!("expected a feature-bearing noncompact slate"),
			};
			inputs
				.iter_mut()
				.find(|input| input.commit == tampered_commit)
				.expect("tampered sender input must still be present")
				.features = original_feature;
			slate.tx_or_err_mut()?.body.sort(0)?;
			slate = sender_api.finalize_tx(m, None, &slate, true, None, None)?;

			// Check we have a single kernel and that it is a Plain kernel (no lock_height).
			// fees for 7 inputs, 2 outputs, 1 kernel (weight 52)  (2 * 4 + 1 - 7)*1m = 2m = 2000000
			assert_eq!(slate.tx_or_err()?.kernels().len(), 1);
			assert_eq!(
				slate
					.tx_or_err()?
					.kernels()
					.first()
					.map(|k| k.features)
					.unwrap(),
				transaction::KernelFeatures::Plain {
					fee: (2000000 / 100 as u64).try_into().unwrap()
				}
			);

			Ok(())
		},
	)?;

	// Check transaction log for wallet 1
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|api, m| {
			let (_, wallet1_info) = api.retrieve_summary_info(m, true, 1)?;
			let (refreshed, _, txs) = api.retrieve_txs(m, true, None, None, None, None)?;
			assert!(refreshed);
			let fee = mwc_core::libtx::tx_fee(
				0,
				wallet1_info.last_confirmed_height as usize - cm as usize,
				2,
				1,
			)?;
			// we should have a transaction entry for this slate
			let tx = txs.iter().find(|t| t.tx_slate_id == Some(slate.id));
			assert!(tx.is_some());
			let tx = tx.unwrap();
			assert!(!tx.confirmed);
			assert!(tx.confirmation_ts.is_none());
			assert_eq!(tx.amount_debited - tx.amount_credited, fee + amount);
			println!("tx: {:?}", tx);
			assert_eq!(Some(fee), tx.fee);
			Ok(())
		},
	)?;

	// Check transaction log for wallet 2
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet2.clone()),
		mask2,
		None,
		|api, m| {
			let (refreshed, _, txs) = api.retrieve_txs(m, true, None, None, None, None)?;
			assert!(refreshed);
			// we should have a transaction entry for this slate
			let tx = txs.iter().find(|t| t.tx_slate_id == Some(slate.id));
			assert!(tx.is_some());
			let tx = tx.unwrap();
			assert!(!tx.confirmed);
			assert!(tx.confirmation_ts.is_none());
			assert_eq!(amount, tx.amount_credited);
			assert_eq!(0, tx.amount_debited);
			assert_eq!(None, tx.fee);
			Ok(())
		},
	)?;

	// post transaction
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|api, m| {
			api.post_tx(m, slate.tx_or_err()?, false)?;
			Ok(())
		},
	)?;

	// apply posted tx
	let _ = test_framework::award_blocks_to_wallet(
		&chain,
		wallet1.clone(),
		mask1,
		1,
		false,
		tx_pool.lock().deref_mut(),
	);

	// Check wallet 1 contents are as expected
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|api, m| {
			let (wallet1_refreshed, wallet1_info) = api.retrieve_summary_info(m, true, 1)?;
			debug!(
				"Wallet 1 Info Post Transaction, after {} blocks: {:?}",
				wallet1_info.last_confirmed_height, wallet1_info
			);
			let fee = mwc_core::libtx::tx_fee(
				0,
				wallet1_info.last_confirmed_height as usize - 1 - cm as usize,
				2,
				1,
			)?;
			assert!(wallet1_refreshed);
			// wallet 1 received fees, so amount should be the same
			assert_eq!(
				wallet1_info.total,
				amount * wallet1_info.last_confirmed_height - amount
			);
			assert_eq!(
				wallet1_info.amount_currently_spendable,
				(wallet1_info.last_confirmed_height - cm) * reward - amount - fee
			);
			assert_eq!(wallet1_info.amount_immature, cm * reward + fee);

			// check tx log entry is confirmed
			let (refreshed, _, txs) = api.retrieve_txs(m, true, None, None, None, None)?;
			assert!(refreshed);
			let tx = txs.iter().find(|t| t.tx_slate_id == Some(slate.id));
			assert!(tx.is_some());
			let tx = tx.unwrap();
			assert!(tx.confirmed);
			assert!(tx.confirmation_ts.is_some());

			Ok(())
		},
	)?;

	// mine a few more blocks
	let _ = test_framework::award_blocks_to_wallet(
		&chain,
		wallet1.clone(),
		mask1,
		3,
		false,
		tx_pool.lock().deref_mut(),
	);

	// refresh wallets and retrieve info/tests for each wallet after maturity
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|api, m| {
			let (wallet1_refreshed, wallet1_info) = api.retrieve_summary_info(m, true, 1)?;
			debug!("Wallet 1 Info: {:?}", wallet1_info);
			assert!(wallet1_refreshed);
			assert_eq!(
				wallet1_info.total,
				amount * wallet1_info.last_confirmed_height - amount
			);
			assert_eq!(
				wallet1_info.amount_currently_spendable,
				(wallet1_info.last_confirmed_height - cm - 1) * reward
			);
			Ok(())
		},
	)?;

	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet2.clone()),
		mask2,
		None,
		|api, m| {
			let (wallet2_refreshed, wallet2_info) = api.retrieve_summary_info(m, true, 1)?;
			assert!(wallet2_refreshed);
			assert_eq!(wallet2_info.amount_currently_spendable, amount);

			// check tx log entry is confirmed
			let (refreshed, _, txs) = api.retrieve_txs(m, true, None, None, None, None)?;
			assert!(refreshed);
			let tx = txs.iter().find(|t| t.tx_slate_id == Some(slate.id));
			assert!(tx.is_some());
			let tx = tx.unwrap();
			assert!(tx.confirmed);
			assert!(tx.confirmation_ts.is_some());
			Ok(())
		},
	)?;

	// Estimate fee and locked amount for a transaction
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|sender_api, m| {
			let init_args = InitTxArgs {
				src_acct_name: None,
				amount: amount * 2,
				minimum_confirmations: 2,
				max_outputs: 500,
				num_change_outputs: 1,
				selection_strategy_is_use_all: true,
				estimate_only: Some(true),
				..Default::default()
			};
			let est = sender_api.init_send_tx(m, None, &init_args, 1)?;
			assert_eq!(est.amount, 10 * mwc_core::consensus::MWC_FIRST_GROUP_REWARD);
			// fees for 5 inputs, 2 outputs, 1 kernel   2*4 + 1 - 5 = 4m
			assert_eq!(est.fee, 4_000_000 / 100);

			let init_args = InitTxArgs {
				src_acct_name: None,
				amount: amount * 2,
				minimum_confirmations: 2,
				max_outputs: 500,
				num_change_outputs: 1,
				selection_strategy_is_use_all: false, //select smallest number
				estimate_only: Some(true),
				..Default::default()
			};
			let est = sender_api.init_send_tx(m, None, &init_args, 1)?;
			assert_eq!(est.amount, mwc_core::consensus::MWC_FIRST_GROUP_REWARD * 3);
			// fees for 3 inputs, 2 outputs, 1 kernel    2*4+1-3 = 6m
			assert_eq!(est.fee, 6_000_000 / 100);

			Ok(())
		},
	)?;

	// Send another transaction, but don't post to chain immediately and use
	// the stored transaction instead
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|sender_api, m| {
			// note this will increment the block count as part of the transaction "Posting"
			let args = InitTxArgs {
				src_acct_name: None,
				amount: amount * 2,
				minimum_confirmations: 2,
				max_outputs: 500,
				num_change_outputs: 1,
				selection_strategy_is_use_all: true,
				..Default::default()
			};
			let slate_i = sender_api.init_send_tx(m, None, &args, 1)?;
			slate = client1.send_tx_slate_direct("wallet2", &slate_i)?;
			sender_api.tx_lock_outputs(m, None, &slate, None, 0)?;
			slate = sender_api.finalize_tx(m, None, &slate, true, None, None)?;
			Ok(())
		},
	)?;

	// apply posted tx
	let _ = test_framework::award_blocks_to_wallet(
		&chain,
		wallet1.clone(),
		mask1,
		1,
		false,
		tx_pool.lock().deref_mut(),
	);

	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|sender_api, m| {
			let (refreshed, _wallet1_info) = sender_api.retrieve_summary_info(m, true, 1)?;
			assert!(refreshed);
			let (_, _, txs) = sender_api.retrieve_txs(m, true, None, None, None, None)?;
			// find the transaction
			let tx = txs
				.iter()
				.find(|t| t.tx_slate_id == Some(slate.id))
				.unwrap();
			let locator = StoredTxLocator::from(tx);
			let stored_tx = sender_api.get_stored_tx(m, &locator)?;
			sender_api.post_tx(m, &stored_tx.unwrap(), false)?;
			Ok(())
		},
	)?;

	// apply posted tx
	let _ = test_framework::award_blocks_to_wallet(
		&chain,
		wallet1.clone(),
		mask1,
		1,
		false,
		tx_pool.lock().deref_mut(),
	);

	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|sender_api, m| {
			let (_, wallet1_info) = sender_api.retrieve_summary_info(m, true, 1)?;
			// should be mined now
			assert_eq!(
				wallet1_info.total,
				amount * wallet1_info.last_confirmed_height - amount * 3
			);
			Ok(())
		},
	)?;

	// mine a few more blocks
	let _ = test_framework::award_blocks_to_wallet(
		&chain,
		wallet1.clone(),
		mask1,
		4,
		false,
		tx_pool.lock().deref_mut(),
	);

	// check wallet2 has stored transaction
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet2.clone()),
		mask2,
		None,
		|api, m| {
			let (wallet2_refreshed, wallet2_info) = api.retrieve_summary_info(m, true, 1)?;
			assert!(wallet2_refreshed);
			assert_eq!(wallet2_info.amount_currently_spendable, amount * 3);

			// check tx log entry is confirmed
			let (refreshed, _, txs) = api.retrieve_txs(m, true, None, None, None, None)?;
			assert!(refreshed);
			let tx = txs.iter().find(|t| t.tx_slate_id == Some(slate.id));
			assert!(tx.is_some());
			let tx = tx.unwrap();
			assert!(tx.confirmed);
			assert!(tx.confirmation_ts.is_some());
			Ok(())
		},
	)?;

	// try to send a transaction with amount inclusive of fees, but amount too
	// small to cover fees. Should fail.
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|sender_api, m| {
			// note this will increment the block count as part of the transaction "Posting"
			let args = InitTxArgs {
				src_acct_name: None,
				amount: 1,
				amount_includes_fee: Some(true),
				minimum_confirmations: 2,
				max_outputs: 500,
				num_change_outputs: 1,
				selection_strategy_is_use_all: true,
				..Default::default()
			};
			let res = sender_api.init_send_tx(m, None, &args, 1);
			assert!(res.is_err());
			Ok(())
		},
	)?;

	// try to build a transaction with amount inclusive of fees. Confirm that tx
	// amount + fee is equal to the originally specified amount
	let amount = 6_000_000_000;
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|sender_api, m| {
			// note this will increment the block count as part of the transaction "Posting"
			let args = InitTxArgs {
				src_acct_name: None,
				amount: amount,
				amount_includes_fee: Some(true),
				minimum_confirmations: 2,
				max_outputs: 500,
				num_change_outputs: 1,
				selection_strategy_is_use_all: true,
				..Default::default()
			};
			let slate_i = sender_api.init_send_tx(m, None, &args, 1)?;
			let total_spend: u64 = slate_i.amount + slate_i.fee;
			assert_eq!(amount, total_spend);
			Ok(())
		},
	)?;

	// let logging finish
	proxy_handle.stop()?;
	drop(chain);
	thread::sleep(Duration::from_millis(200));
	Ok(())
}

/// Test rolling back transactions and outputs when a transaction is never
/// posted to a chain
fn tx_rollback(test_dir: &str) -> Result<(), mwc_wallet_controller::Error> {
	global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
	// Create a new proxy to simulate server and wallet responses
	let tx_pool: Arc<Mutex<Vec<Transaction>>> = Arc::new(Mutex::new(Vec::new()));
	let mut wallet_proxy = create_wallet_proxy(test_dir.into(), tx_pool.clone());
	let chain = wallet_proxy.chain.clone();

	create_wallet_and_add!(
		client1,
		wallet1,
		mask1_i,
		test_dir,
		"wallet1",
		None,
		&mut wallet_proxy,
		false
	);
	let mask1 = (&mask1_i).as_ref();
	create_wallet_and_add!(
		client2,
		wallet2,
		mask2_i,
		test_dir,
		"wallet2",
		None,
		&mut wallet_proxy,
		false
	);
	let mask2 = (&mask2_i).as_ref();

	// Set the wallet proxy listener running
	let proxy_handle = wallet_proxy.start();

	// few values to keep things shorter
	let reward = mwc_core::consensus::MWC_FIRST_GROUP_REWARD;
	let cm = global::coinbase_maturity(0); // assume all testing precedes soft fork height
										// mine a few blocks
	let _ = test_framework::award_blocks_to_wallet(
		&chain,
		wallet1.clone(),
		mask1,
		5,
		false,
		tx_pool.lock().deref_mut(),
	);

	let amount = mwc_core::consensus::MWC_FIRST_GROUP_REWARD / 2;
	let mut slate = Slate::blank(1, false)?;
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|sender_api, m| {
			// note this will increment the block count as part of the transaction "Posting"
			let args = InitTxArgs {
				src_acct_name: None,
				amount: amount,
				minimum_confirmations: 2,
				max_outputs: 500,
				num_change_outputs: 1,
				selection_strategy_is_use_all: true,
				..Default::default()
			};

			let slate_i = sender_api.init_send_tx(m, None, &args, 1)?;
			slate = client1.send_tx_slate_direct("wallet2", &slate_i)?;
			sender_api.tx_lock_outputs(m, None, &slate, None, 0)?;
			slate = sender_api.finalize_tx(m, None, &slate, true, None, None)?;
			Ok(())
		},
	)?;

	// Check transaction log for wallet 1
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|api, m| {
			let (refreshed, wallet1_info) = api.retrieve_summary_info(m, true, 1)?;
			println!(
				"last confirmed height: {}",
				wallet1_info.last_confirmed_height
			);
			assert!(refreshed);
			let (_, _, txs) = api.retrieve_txs(m, true, None, None, None, None)?;
			// we should have a transaction entry for this slate
			let tx = txs.iter().find(|t| t.tx_slate_id == Some(slate.id));
			assert!(tx.is_some());
			let mut locked_count = 0;
			let mut unconfirmed_count = 0;
			// get the tx entry, check outputs are as expected
			let (_, _, output_mappings) =
				api.retrieve_outputs(m, true, false, Some(tx.unwrap().id))?;
			for m in output_mappings.clone() {
				if m.output.status == OutputStatus::Locked {
					locked_count = locked_count + 1;
				}
				if m.output.status == OutputStatus::Unconfirmed {
					unconfirmed_count = unconfirmed_count + 1;
				}
			}
			assert_eq!(output_mappings.len(), 3);
			assert_eq!(locked_count, 2);
			assert_eq!(unconfirmed_count, 1);

			let missing_tx_id = u32::MAX;
			let error = api
				.retrieve_outputs(m, true, false, Some(missing_tx_id))
				.err()
				.expect("an unknown transaction id must not widen to all outputs");
			assert!(matches!(
				error,
				mwc_wallet_libwallet::Error::TransactionDoesntExist(id)
					if id == missing_tx_id.to_string()
			));

			Ok(())
		},
	)?;

	// Check transaction log for wallet 2
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet2.clone()),
		mask2,
		None,
		|api, m| {
			let (refreshed, _, txs) = api.retrieve_txs(m, true, None, None, None, None)?;
			assert!(refreshed);
			let mut unconfirmed_count = 0;
			let tx = txs.iter().find(|t| t.tx_slate_id == Some(slate.id));
			assert!(tx.is_some());
			// get the tx entry, check outputs are as expected
			let (_, _, outputs) = api.retrieve_outputs(m, true, false, Some(tx.unwrap().id))?;
			for m in outputs.clone() {
				if m.output.status == OutputStatus::Unconfirmed {
					unconfirmed_count = unconfirmed_count + 1;
				}
			}
			assert_eq!(outputs.len(), 1);
			assert_eq!(unconfirmed_count, 1);
			let (refreshed, wallet2_info) = api.retrieve_summary_info(m, true, 1)?;
			assert!(refreshed);
			assert_eq!(wallet2_info.amount_currently_spendable, 0,);
			assert_eq!(wallet2_info.amount_awaiting_finalization, amount);
			Ok(())
		},
	)?;

	// wallet 1 is bold and doesn't ever post the transaction
	// mine a few more blocks
	let _ = test_framework::award_blocks_to_wallet(
		&chain,
		wallet1.clone(),
		mask1,
		5,
		false,
		tx_pool.lock().deref_mut(),
	);

	// Wallet 1 decides to roll back instead
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|api, m| {
			// can't roll back coinbase
			let res = api.cancel_tx(m, Some(1), None);
			assert!(res.is_err());
			let (_, _, txs) = api.retrieve_txs(m, true, None, None, None, None)?;
			let tx = txs
				.iter()
				.find(|t| t.tx_slate_id == Some(slate.id))
				.unwrap();
			api.cancel_tx(m, Some(tx.id), None)?;
			let (refreshed, wallet1_info) = api.retrieve_summary_info(m, true, 1)?;
			assert!(refreshed);
			println!(
				"last confirmed height: {}",
				wallet1_info.last_confirmed_height
			);
			// check all eligible inputs should be now be spendable
			println!("cm: {}", cm);
			assert_eq!(
				wallet1_info.amount_currently_spendable,
				(wallet1_info.last_confirmed_height - cm) * reward
			);
			// Cancellation is idempotent once the requested state is reached.
			api.cancel_tx(m, Some(tx.id), None)?;

			Ok(())
		},
	)?;

	// Wallet 2 rolls back
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet2.clone()),
		mask2,
		None,
		|api, m| {
			let (_, _, txs) = api.retrieve_txs(m, true, None, None, None, None)?;
			let tx = txs
				.iter()
				.find(|t| t.tx_slate_id == Some(slate.id))
				.unwrap();
			api.cancel_tx(m, Some(tx.id), None)?;
			let (refreshed, wallet2_info) = api.retrieve_summary_info(m, true, 1)?;
			assert!(refreshed);
			// check all eligible inputs should be now be spendable
			assert_eq!(wallet2_info.amount_currently_spendable, 0,);
			assert_eq!(wallet2_info.total, 0,);
			// Cancellation is idempotent once the requested state is reached.
			api.cancel_tx(m, Some(tx.id), None)?;

			Ok(())
		},
	)?;

	// let logging finish
	proxy_handle.stop()?;
	drop(chain);
	thread::sleep(Duration::from_millis(200));
	Ok(())
}

#[test]
fn db_wallet_basic_transaction_api() {
	let test_dir = "test_output/basic_transaction_api";
	setup(test_dir);
	if let Err(e) = basic_transaction_api(test_dir) {
		panic!("Libwallet Error: {}", e);
	}
	clean_output_dir(test_dir);
}

#[test]
fn db_wallet_tx_rollback() {
	let test_dir = "test_output/tx_rollback";
	setup(test_dir);
	if let Err(e) = tx_rollback(test_dir) {
		panic!("Libwallet Error: {}", e);
	}
	clean_output_dir(test_dir);
}

#[test]
fn offline_scan_confirms_cancelled_send_without_change() -> Result<(), mwc_wallet_controller::Error>
{
	use mwc_wallet_controller::controller::owner_single_use;
	use mwc_wallet_libwallet::TxLogEntryType;

	let test_dir = "test_output/offline_cancelled_send";
	setup(test_dir);
	let tx_pool = Arc::new(Mutex::new(Vec::new()));
	let mut proxy = create_wallet_proxy(test_dir.into(), tx_pool.clone());
	let chain = proxy.chain.clone();
	create_wallet_and_add!(
		client,
		sender,
		sender_mask,
		test_dir,
		"sender",
		None,
		&mut proxy,
		false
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
	let mask = sender_mask.as_ref();
	test_framework::award_blocks_to_wallet(
		&chain,
		sender.clone(),
		mask,
		10,
		false,
		&mut tx_pool.lock(),
	)?;

	let id = owner_single_use(Some(sender.clone()), mask, None, |api, m| {
		// Spend exactly one reward so no change output can reveal the confirmation.
		let args = InitTxArgs {
			amount: mwc_core::consensus::MWC_FIRST_GROUP_REWARD,
			amount_includes_fee: Some(true),
			minimum_confirmations: 2,
			selection_strategy_is_use_all: false,
			..Default::default()
		};
		let slate = api.init_send_tx(m, None, &args, 1)?;
		let slate = client.send_tx_slate_direct("receiver", &slate)?;
		api.tx_lock_outputs(m, None, &slate, None, 0)?;
		let slate = api.finalize_tx(m, None, &slate, true, None, None)?;
		assert_eq!(slate.tx_or_err()?.outputs().len(), 1);
		api.post_tx(m, slate.tx_or_err()?, false)?;
		api.cancel_tx(m, None, Some(slate.id))?;
		let (_, _, txs) = api.retrieve_txs(m, false, None, Some(slate.id), None, None)?;
		assert_eq!(txs[0].tx_type, TxLogEntryType::TxSentCancelled);
		assert_eq!(txs[0].output_height, 0);
		Ok(slate.id)
	})?;

	// Mine the queued payment at height 11 and leave the sender offline long
	// enough for its first refresh to use the PMMR scan.
	test_framework::award_blocks_to_wallet(
		&chain,
		receiver,
		receiver_mask.as_ref(),
		15,
		false,
		&mut tx_pool.lock(),
	)?;
	owner_single_use(Some(sender), mask, None, |api, m| {
		let (refreshed, _, txs) = api.retrieve_txs(m, true, None, Some(id), None, None)?;
		assert!(refreshed);
		assert_eq!(txs.len(), 1);
		assert_eq!(txs[0].tx_type, TxLogEntryType::TxSent);
		assert!(txs[0].confirmed);
		assert_eq!(txs[0].output_height, 11);
		assert_eq!(
			txs[0].confirmation_ts,
			Some(chain.get_header_by_height(11).unwrap().timestamp)
		);
		Ok(())
	})?;
	proxy_handle.stop()?;
	drop(chain);
	clean_output_dir(test_dir);
	Ok(())
}
