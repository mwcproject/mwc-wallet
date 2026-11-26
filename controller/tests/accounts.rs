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

//! tests differing accounts in the same wallet

#![cfg(feature = "test-support")]

use std::ops::DerefMut;
use std::sync::Arc;

use mwc_wallet_impls::test_framework::{self, LocalWalletClient};
use mwc_wallet_libwallet::types::TxSession;
use mwc_wallet_libwallet::InitTxArgs;
use mwc_wallet_util::mwc_core::global;
use mwc_wallet_util::mwc_keychain::{ExtKeychain, Keychain};
use std::thread;
use std::time::Duration;

#[macro_use]
mod common;
use common::{clean_output_dir, create_wallet_proxy, setup};
use mwc_wallet_util::mwc_core::core::Transaction;
use mwc_wallet_util::Mutex;

/// Various tests on accounts within the same wallet
fn accounts_test_impl(test_dir: &str) -> Result<(), mwc_wallet_controller::Error> {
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
	let reward = mwc_wallet_util::mwc_core::consensus::MWC_FIRST_GROUP_REWARD;
	let cm = global::coinbase_maturity(0); // assume all testing precedes soft fork height

	// test default accounts exist
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|api, m| {
			let accounts = api.accounts(m)?;
			assert_eq!(accounts[0].label, "default");
			assert_eq!(
				accounts[0].path,
				ExtKeychain::derive_key_id(2, 0, 0, 0, 0).unwrap()
			);
			Ok(())
		},
	)?;

	// add some accounts
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|api, m| {
			let new_path = api.create_account_path(m, "account1").unwrap();
			assert_eq!(new_path, ExtKeychain::derive_key_id(2, 1, 0, 0, 0).unwrap());
			let new_path = api.create_account_path(m, "account2").unwrap();
			assert_eq!(new_path, ExtKeychain::derive_key_id(2, 2, 0, 0, 0).unwrap());
			let new_path = api.create_account_path(m, "account3").unwrap();
			assert_eq!(new_path, ExtKeychain::derive_key_id(2, 3, 0, 0, 0).unwrap());
			// trying to add same label again should fail
			let res = api.create_account_path(m, "account1");
			assert!(res.is_err());
			Ok(())
		},
	)?;

	// add account to wallet 2
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet2.clone()),
		mask2,
		None,
		|api, m| {
			let new_path = api.create_account_path(m, "listener_account").unwrap();
			assert_eq!(new_path, ExtKeychain::derive_key_id(2, 1, 0, 0, 0).unwrap());
			Ok(())
		},
	)?;

	// Default wallet 2 to listen on that account
	{
		wallet_inst!(wallet2, w);
		w.set_parent_key_id_by_name("listener_account")?;
	}

	// Mine into two different accounts in the same wallet
	{
		wallet_inst!(wallet1, w);
		w.set_parent_key_id_by_name("account1")?;
		assert_eq!(
			w.parent_key_id(),
			ExtKeychain::derive_key_id(2, 1, 0, 0, 0).unwrap()
		);
	}
	let _ = test_framework::award_blocks_to_wallet(
		&chain,
		wallet1.clone(),
		mask1,
		7,
		false,
		tx_pool.lock().deref_mut(),
	);

	{
		wallet_inst!(wallet1, w);
		w.set_parent_key_id_by_name("account2")?;
		assert_eq!(
			w.parent_key_id(),
			ExtKeychain::derive_key_id(2, 2, 0, 0, 0).unwrap()
		);
	}
	let _ = test_framework::award_blocks_to_wallet(
		&chain,
		wallet1.clone(),
		mask1,
		5,
		false,
		tx_pool.lock().deref_mut(),
	);

	// Should have 5 in account1 (5 spendable), 5 in account (2 spendable)
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|api, m| {
			let (_, wallet1_info) = api.retrieve_summary_info(m, false, 1)?;
			assert_eq!(wallet1_info.last_confirmed_height, 0); // mwc false case must be first. scan will update all accounts
			let (wallet1_refreshed, wallet1_info) = api.retrieve_summary_info(m, true, 1)?;
			assert!(wallet1_refreshed);
			assert_eq!(wallet1_info.last_confirmed_height, 12);
			assert_eq!(wallet1_info.total, 5 * reward);
			assert_eq!(wallet1_info.amount_currently_spendable, (5 - cm) * reward);
			// check tx log as well
			let (_, _, txs) = api.retrieve_txs(m, true, None, None, None, None)?;
			assert_eq!(txs.len(), 5);
			Ok(())
		},
	)?;

	// The active account is still account2. An explicit account1 source must
	// derive change under account1 rather than under the active account.
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|api, m| {
			let args = InitTxArgs {
				src_acct_name: Some("account1".to_owned()),
				amount: reward,
				minimum_confirmations: 2,
				max_outputs: 500,
				num_change_outputs: 1,
				selection_strategy_is_use_all: true,
				..Default::default()
			};
			let mut session = TxSession::new();
			api.init_send_tx(m, Some(&mut session), &args, 1)?;

			let context = &session
				.get_context_participant()
				.as_ref()
				.expect("sender context must be staged in the transaction session")
				.0;
			let change_outputs = context.get_outputs();
			assert!(!change_outputs.is_empty());
			let account1 = ExtKeychain::derive_key_id(2, 1, 0, 0, 0).unwrap();
			for (change_key_id, _, _) in change_outputs {
				assert_eq!(change_key_id.parent_path().unwrap(), account1);
			}
			Ok(())
		},
	)?;

	// now check second account
	{
		// let mut w_lock = wallet1.lock();
		// let lc = w_lock.lc_provider()?;
		// let w = lc.wallet_inst()?;
		wallet_inst!(wallet1, w);
		w.set_parent_key_id_by_name("account1")?;
	}

	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|api, m| {
			// check last confirmed height on this account is different from above (should be 0)
			let (_, wallet1_info) = api.retrieve_summary_info(m, false, 1)?;
			assert_eq!(wallet1_info.last_confirmed_height, 12); // for mwc no failure case. we are already updated for all accounts. Refresh comes from prev update
			let (wallet1_refreshed, wallet1_info) = api.retrieve_summary_info(m, true, 1)?;
			assert!(wallet1_refreshed);
			assert_eq!(wallet1_info.last_confirmed_height, 12);
			assert_eq!(wallet1_info.total, 7 * reward);
			assert_eq!(wallet1_info.amount_currently_spendable, 7 * reward);
			// check tx log as well
			let (_, _, txs) = api.retrieve_txs(m, true, None, None, None, None)?;
			assert_eq!(txs.len(), 7);
			Ok(())
		},
	)?;

	// should be nothing in default account
	{
		wallet_inst!(wallet1, w);
		w.set_parent_key_id_by_name("default")?;
	}
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|api, m| {
			let (_, wallet1_info) = api.retrieve_summary_info(m, false, 1)?;
			assert_eq!(wallet1_info.last_confirmed_height, 12); // for mwc no failure case. we are already updated for all accounts. Refresh comes from prev update
			let (wallet1_refreshed, wallet1_info) = api.retrieve_summary_info(m, true, 1)?;
			assert!(wallet1_refreshed);
			assert_eq!(wallet1_info.last_confirmed_height, 12);
			assert_eq!(wallet1_info.total, 0,);
			assert_eq!(wallet1_info.amount_currently_spendable, 0,);
			// check tx log as well
			let (_, _, txs) = api.retrieve_txs(m, true, None, None, None, None)?;
			assert_eq!(txs.len(), 0);
			Ok(())
		},
	)?;

	// Send a tx to another wallet
	{
		wallet_inst!(wallet1, w);
		w.set_parent_key_id_by_name("account1")?;
	}
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|api, m| {
			let args = InitTxArgs {
				src_acct_name: None,
				amount: reward,
				minimum_confirmations: 2,
				max_outputs: 500,
				num_change_outputs: 1,
				selection_strategy_is_use_all: true,
				..Default::default()
			};
			let mut slate = api.init_send_tx(m, None, &args, 1)?;
			slate = client1.send_tx_slate_direct("wallet2", &slate)?;
			api.tx_lock_outputs(m, None, &slate, None, 0)?;
			slate = api.finalize_tx(m, None, &slate, true, None, None)?;
			api.post_tx(m, slate.tx_or_err()?, false)?;
			Ok(())
		},
	)?;

	// apply post txs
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
		|api, m| {
			let (_, wallet1_info) = api.retrieve_summary_info(m, false, 1)?;
			assert_eq!(wallet1_info.last_confirmed_height, 12);
			let (wallet1_refreshed, wallet1_info) = api.retrieve_summary_info(m, true, 1)?;
			assert!(wallet1_refreshed);
			assert_eq!(wallet1_info.last_confirmed_height, 13);
			let (_, _, txs) = api.retrieve_txs(m, true, None, None, None, None)?;
			assert_eq!(txs.len(), 9);
			Ok(())
		},
	)?;

	// other account should be untouched
	{
		wallet_inst!(wallet1, w);
		w.set_parent_key_id_by_name("account2")?;
	}
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|api, m| {
			let (_, wallet1_info) = api.retrieve_summary_info(m, false, 1)?;
			assert_eq!(wallet1_info.last_confirmed_height, 13); // mwc already updated that
			let (_, wallet1_info) = api.retrieve_summary_info(m, true, 1)?;
			assert_eq!(wallet1_info.last_confirmed_height, 13);
			let (_, _, txs) = api.retrieve_txs(m, true, None, None, None, None)?;
			println!("{:?}", txs);
			assert_eq!(txs.len(), 5);
			Ok(())
		},
	)?;

	// wallet 2 should only have this tx on the listener account
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet2.clone()),
		mask2,
		None,
		|api, m| {
			let (wallet2_refreshed, wallet2_info) = api.retrieve_summary_info(m, true, 1)?;
			assert!(wallet2_refreshed);
			assert_eq!(wallet2_info.last_confirmed_height, 13);
			let (_, _, txs) = api.retrieve_txs(m, true, None, None, None, None)?;
			assert_eq!(txs.len(), 1);
			Ok(())
		},
	)?;
	// Default account on wallet 2 should be untouched
	{
		wallet_inst!(wallet2, w);
		w.set_parent_key_id_by_name("default")?;
	}
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet2.clone()),
		mask2,
		None,
		|api, m| {
			let (_, wallet2_info) = api.retrieve_summary_info(m, false, 1)?;
			assert_eq!(wallet2_info.last_confirmed_height, 13); // mwc already update all accounts
			let (wallet2_refreshed, wallet2_info) = api.retrieve_summary_info(m, true, 1)?;
			assert!(wallet2_refreshed);
			assert_eq!(wallet2_info.last_confirmed_height, 13);
			assert_eq!(wallet2_info.total, 0,);
			assert_eq!(wallet2_info.amount_currently_spendable, 0,);
			// check tx log as well
			let (_, _, txs) = api.retrieve_txs(m, true, None, None, None, None)?;
			assert_eq!(txs.len(), 0);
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
fn accounts() {
	let test_dir = "test_output/accounts";
	setup(test_dir);
	if let Err(e) = accounts_test_impl(test_dir) {
		panic!("Libwallet Error: {}", e);
	}
	clean_output_dir(test_dir);
}
