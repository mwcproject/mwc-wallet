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

//! tests ttl_cutoff blocks

#![cfg(feature = "test-support")]

extern crate mwc_wallet_util;

use mwc_wallet_impls::test_framework::{self, LocalWalletClient};
use mwc_wallet_libwallet::{InitTxArgs, Slate, TxLogEntry, TxLogEntryType};
use mwc_wallet_util::mwc_core::global;
use std::ops::DerefMut;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[macro_use]
mod common;
use common::{clean_output_dir, create_wallet_proxy, setup};
use mwc_wallet_util::Mutex;
use mwc_wallet_util::mwc_core::core::Transaction;

/// Test cutoff block times
fn ttl_cutoff_test_impl(test_dir: &str) -> Result<(), mwc_wallet_controller::Error> {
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

	// Do some mining
	let bh = 10u64;
	let _ = test_framework::award_blocks_to_wallet(
		&chain,
		wallet1.clone(),
		mask1,
		bh as usize,
		false,
		tx_pool.lock().deref_mut(),
	);

	let amount = 2_000_000_000; // mwc had 60_000_000_000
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
				ttl_blocks: Some(2),
				..Default::default()
			};
			let slate_i = sender_api.init_send_tx(m, None, &args, 1)?;

			slate = client1.send_tx_slate_direct("wallet2", &slate_i)?;
			sender_api.tx_lock_outputs(m, None, &slate, None, 0)?;

			let (_, _, txs) = sender_api.retrieve_txs(m, true, None, Some(slate.id), None, None)?;
			let tx = txs[0].clone();

			assert_eq!(tx.ttl_cutoff_height, Some(12));
			assert_eq!(tx.tx_type, TxLogEntryType::TxSent);
			Ok(())
		},
	)?;

	// Now mine past the block, and check again. Transaction should be gone.
	let _ = test_framework::award_blocks_to_wallet(
		&chain,
		wallet1.clone(),
		mask1,
		2,
		false,
		tx_pool.lock().deref_mut(),
	);

	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|sender_api, m| {
			// This is the first wallet refresh at the cutoff height. The refresh
			// performs TTL cancellation before the explicit cancellation path runs;
			// the owner call must report that durable transition as success.
			sender_api.cancel_tx(m, None, Some(slate.id))?;
			let (_, _, txs) =
				sender_api.retrieve_txs(m, false, None, Some(slate.id), None, None)?;
			let tx = txs[0].clone();

			assert_eq!(tx.ttl_cutoff_height, Some(12));
			assert!(tx.tx_type == TxLogEntryType::TxSentCancelled);
			// Cancellation is an idempotent postcondition, so retrying after the
			// transaction is already cancelled also succeeds.
			sender_api.cancel_tx(m, None, Some(slate.id))?;
			Ok(())
		},
	)?;

	// Should also be gone in wallet 2, and output gone
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet2.clone()),
		mask2,
		None,
		|sender_api, m| {
			// Legacy entries can share a numeric ID across accounts. Only the
			// one at its cutoff should be cancelled by this refresh at height 12.
			let due = sender_api.create_account_path(m, "due")?;
			let future = sender_api.create_account_path(m, "future")?;
			let id = {
				wallet_inst_test!(wallet2, w);
				let mut batch = w.batch_no_mask()?;
				let id = batch.next_tx_log_id(&due)?;
				assert_eq!(id, batch.next_tx_log_id(&future)?);
				for (parent, cutoff) in [(&due, 12), (&future, 13)] {
					let mut entry = TxLogEntry::new(parent.clone(), TxLogEntryType::TxSent, id);
					entry.ttl_cutoff_height = Some(cutoff);
					batch.save_tx_log_entry(entry, parent)?;
				}
				batch.commit()?;
				id
			};
			let (_, _, txs) = sender_api.retrieve_txs(m, true, None, Some(slate.id), None, None)?;
			let tx = txs[0].clone();
			let outputs = sender_api.retrieve_outputs(m, false, true, None)?.2;
			assert_eq!(outputs.len(), 0);

			assert_eq!(tx.ttl_cutoff_height, Some(12));
			assert!(tx.tx_type == TxLogEntryType::TxReceivedCancelled);
			wallet_inst_test!(wallet2, w);
			assert!(w.tx_log_by_id(&due, id)?.unwrap().is_cancelled());
			assert!(w.tx_log_by_id(&future, id)?.unwrap().is_pending());
			Ok(())
		},
	)?;

	// try again, except try and send off the transaction for completion beyond the expiry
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
				ttl_blocks: Some(2),
				..Default::default()
			};
			let slate_i = sender_api.init_send_tx(m, None, &args, 1)?;
			sender_api.tx_lock_outputs(m, None, &slate_i, None, 0)?;
			slate = slate_i;

			let (_, _, txs) = sender_api.retrieve_txs(m, true, None, Some(slate.id), None, None)?;
			let tx = txs[0].clone();

			assert_eq!(tx.ttl_cutoff_height, Some(14));
			Ok(())
		},
	)?;

	// Mine past the ttl block and try to send
	let _ = test_framework::award_blocks_to_wallet(
		&chain,
		wallet1.clone(),
		mask1,
		2,
		false,
		tx_pool.lock().deref_mut(),
	);

	// Wallet 2 will need to have updated past the TTL
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet2.clone()),
		mask2,
		None,
		|sender_api, m| {
			let (_, _, _) = sender_api.retrieve_txs(m, true, None, Some(slate.id), None, None)?;
			Ok(())
		},
	)?;

	// And when wallet 1 sends, should be rejected
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|_sender_api, _m| {
			let res = client1.send_tx_slate_direct("wallet2", &slate);
			println!("Send after TTL result is: {:?}", res);
			assert!(res.is_err());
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
fn ttl_cutoff() {
	let test_dir = "test_output/ttl_cutoff";
	setup(test_dir);
	if let Err(e) = ttl_cutoff_test_impl(test_dir) {
		panic!("Libwallet Error: {}", e);
	}
	clean_output_dir(test_dir);
}
