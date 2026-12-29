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

//! Test wallet command line works as expected

#![cfg(feature = "test-support")]

extern crate mwc_wallet;

use mwc_wallet_impls::test_framework::{self, LocalWalletClient, WalletProxy};
use mwc_wallet_util::mwc_crates::yaml_rust2::YamlLoader;
use mwc_wallet_util::mwc_util::cli::command_from_yaml;
use std::ops::DerefMut;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use mwc_wallet_impls::DefaultLCProvider;
use mwc_wallet_util::mwc_keychain::ExtKeychain;

mod common;
use common::{clean_output_dir, execute_command, initial_setup_wallet, instantiate_wallet, setup};
use mwc_wallet_controller::controller;
use mwc_wallet_libwallet::proof::proofaddress::ProvableAddress;
use mwc_wallet_libwallet::wallet_lock;
use mwc_wallet_util::Mutex;
use mwc_wallet_util::mwc_core::consensus::calc_mwc_block_reward;
use mwc_wallet_util::mwc_core::core::Transaction;

/// command line tests
fn command_line_test_impl(test_dir: &str) -> Result<(), mwc_wallet_controller::Error> {
	setup(test_dir);
	// Create a new proxy to simulate server and wallet responses
	let tx_pool: Arc<Mutex<Vec<Transaction>>> = Arc::new(Mutex::new(Vec::new()));
	let mut wallet_proxy: WalletProxy<
		DefaultLCProvider<LocalWalletClient, ExtKeychain>,
		LocalWalletClient,
		ExtKeychain,
	> = WalletProxy::new(test_dir.into(), tx_pool.clone());
	let chain = wallet_proxy.chain.clone();

	// load app yaml. If it don't exist, just say so and exit
	let yml = YamlLoader::load_from_str(include_str!("../src/bin/mwc-wallet.yml")).unwrap();
	let app = command_from_yaml(&yml[0]);

	// wallet init
	let arg_vec = vec!["mwc-wallet", "-p", "password1", "init", "-h"];
	// should create new wallet file
	let client1 = LocalWalletClient::new("wallet1", wallet_proxy.tx.clone());
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec.clone())?;

	// trying to init twice - should fail
	assert!(execute_command(&app, test_dir, "wallet1", &client1, arg_vec.clone()).is_err());
	let client1 = LocalWalletClient::new("wallet1", wallet_proxy.tx.clone());

	// add wallet to proxy
	//let wallet1 = test_framework::create_wallet(&format!("{}/wallet1", test_dir), client1.clone());
	let config1 = initial_setup_wallet(test_dir, "wallet1");
	let wallet_config1 = config1.clone().members.wallet;
	let (wallet1, mask1_i) = instantiate_wallet(
		wallet_config1.clone(),
		client1.clone(),
		"password1",
		"default",
	)?;
	wallet_proxy.add_wallet(
		"wallet1",
		client1.get_send_instance(),
		wallet1.clone(),
		mask1_i.clone(),
	);

	// Create wallet 2
	let arg_vec = vec!["mwc-wallet", "-p", "password2", "init", "-h"];
	let client2 = LocalWalletClient::new("wallet2", wallet_proxy.tx.clone());
	execute_command(&app, test_dir, "wallet2", &client2, arg_vec.clone())?;

	let config2 = initial_setup_wallet(test_dir, "wallet2");
	let wallet_config2 = config2.clone().members.wallet;
	let (wallet2, mask2_i) = instantiate_wallet(
		wallet_config2.clone(),
		client2.clone(),
		"password2",
		"default",
	)?;
	wallet_proxy.add_wallet(
		"wallet2",
		client2.get_send_instance(),
		wallet2.clone(),
		mask2_i.clone(),
	);

	// Set the wallet proxy listener running
	let proxy_handle = wallet_proxy.start();

	// Create some accounts in wallet 1
	let arg_vec = vec!["mwc-wallet", "-p", "password1", "account", "-c", "mining"];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;

	let arg_vec = vec![
		"mwc-wallet",
		"-p",
		"password1",
		"account",
		"-c",
		"account_1",
	];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;

	// Create some accounts in wallet 2
	let arg_vec = vec![
		"mwc-wallet",
		"-p",
		"password2",
		"account",
		"-c",
		"account_1",
	];
	execute_command(&app, test_dir, "wallet2", &client2, arg_vec.clone())?;
	// already exists
	assert!(execute_command(&app, test_dir, "wallet2", &client2, arg_vec).is_err());

	let arg_vec = vec![
		"mwc-wallet",
		"-p",
		"password2",
		"account",
		"-c",
		"account_2",
	];
	execute_command(&app, test_dir, "wallet2", &client2, arg_vec)?;

	// let's see those accounts
	let arg_vec = vec!["mwc-wallet", "-p", "password1", "account"];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;

	// let's see those accounts
	let arg_vec = vec!["mwc-wallet", "-p", "password2", "account"];
	execute_command(&app, test_dir, "wallet2", &client2, arg_vec)?;

	// Mine a bit into wallet 1 so we have something to send
	// (TODO: Be able to stop listeners so we can test this better)
	let wallet_config1 = config1.clone().members.wallet;
	let (wallet1, mask1_i) =
		instantiate_wallet(wallet_config1, client1.clone(), "password1", "default")?;
	let mask1 = (&mask1_i).as_ref();
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|api, m| {
			api.set_active_account(m, "mining")?;
			Ok(())
		},
	)?;

	let mut bh = 10u64;
	let _ = test_framework::award_blocks_to_wallet(
		&chain,
		wallet1.clone(),
		mask1,
		bh as usize,
		false,
		tx_pool.lock().deref_mut(),
	);

	let very_long_message = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef\
	                         ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef\
	                         ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef\
	                         ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef\
	                         ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef\
	                         ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef\
	                         ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef\
	                         ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef\
	                         This part should all be truncated";

	// Update info and check
	let arg_vec = vec!["mwc-wallet", "-p", "password1", "-a", "mining", "info"];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;

	// Exercise the CLI constraints through a complete late-lock exchange. Use
	// --account to select the funded account, exclude all but its oldest output,
	// and preserve the explicitly approved fee.
	let (excluded_outputs, all_outputs) = controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|api, m| {
			let (_, _, outputs) = api.retrieve_outputs(m, false, true, None)?;
			let oldest = outputs.iter().min_by_key(|o| o.output.height).unwrap();
			let excluded = outputs
				.iter()
				.filter(|o| o.output.key_id != oldest.output.key_id)
				.map(|o| mwc_wallet_util::mwc_util::to_hex(o.commit.as_bytes()))
				.collect::<Vec<String>>()
				.join(",");
			let all = outputs
				.iter()
				.map(|o| mwc_wallet_util::mwc_util::to_hex(o.commit.as_bytes()))
				.collect::<Vec<String>>()
				.join(",");
			Ok((excluded, all))
		},
	)?;
	let fixed_fee = mwc_wallet_util::mwc_core::core::amount_to_hr_string(
		mwc_wallet_util::mwc_core::libtx::tx_fee(0, 1, 2, 1)?,
		false,
	);
	let out_file_name = format!("{}/out_tx", test_dir);

	let arg_vec = vec![
		"mwc-wallet",
		"-p",
		"password1",
		"-a",
		"mining",
		"send",
		"-m",
		"slatepack",
		"-d",
		out_file_name.as_str(),
		"-g",
		very_long_message,
		"--excluded_outputs",
		&excluded_outputs,
		"--fixed_fee",
		&fixed_fee,
		"--late-lock",
		"0.3", // mwc: "10"
	];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;
	let arg_vec = vec!["mwc-wallet", "-a", "mining", "-p", "password1", "txs"];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;

	let arg_vec = vec![
		"mwc-wallet",
		"-p",
		"password2",
		"-a",
		"account_1",
		"receive",
		"-f",
		&out_file_name,
		"-g",
		"Thanks, Yeast!",
	];
	execute_command(&app, test_dir, "wallet2", &client2, arg_vec.clone())?;

	let out_file_name = format!("{}.response", out_file_name);
	let first_response = std::fs::read(&out_file_name).unwrap();
	// Plain file requests have no authenticated session to which a cached
	// response could safely be replayed.
	let duplicate_error =
		execute_command(&app, test_dir, "wallet2", &client2, arg_vec).unwrap_err();
	assert!(
		duplicate_error
			.to_string()
			.contains("has already been received"),
		"unexpected duplicate receive error: {}",
		duplicate_error
	);
	assert_eq!(std::fs::read(&out_file_name).unwrap(), first_response);
	// Excluding the remaining input must reject finalization without posting.
	// Retrying with that input permitted must complete the original transaction.
	assert!(
		execute_command(
			&app,
			test_dir,
			"wallet1",
			&client1,
			vec![
				"mwc-wallet", "-a", "mining", "-p", "password1", "finalize",
				"-f", &out_file_name, "--nopost", "--excluded_outputs", &all_outputs,
			],
		).is_err()
	);
	assert!(tx_pool.lock().is_empty());
	let arg_vec = vec![
		"mwc-wallet",
		"-a",
		"mining",
		"-p",
		"password1",
		"finalize",
		"-f",
		&out_file_name,
		"--excluded_outputs",
		&excluded_outputs,
	];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;
	// apply posted tx
	let _ = test_framework::award_blocks_to_wallet(
		&chain,
		wallet1.clone(),
		mask1,
		1,
		false,
		tx_pool.lock().deref_mut(),
	);
	bh += 1;

	let wallet_config1 = config1.clone().members.wallet;
	let (wallet1, mask1_i) = instantiate_wallet(
		wallet_config1.clone(),
		client1.clone(),
		"password1",
		"default",
	)?;
	let mask1 = (&mask1_i).as_ref();

	// Check our transaction log, should have 10 entries
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|api, m| {
			api.set_active_account(m, "mining")?;
			let (refreshed, _, txs) = api.retrieve_txs(m, true, None, None, None, None)?;
			assert!(refreshed);
			assert_eq!(txs.len(), (bh + 1) as usize); // Txs are from coinbase + 1 send transaction
			for t in txs {
				assert!(t.kernel_excess.is_some());
			}
			Ok(())
		},
	)?;

	let _ = test_framework::award_blocks_to_wallet(
		&chain,
		wallet1.clone(),
		mask1,
		10,
		false,
		tx_pool.lock().deref_mut(),
	);
	bh += 10;

	// update info for each
	let arg_vec = vec!["mwc-wallet", "-p", "password1", "-a", "mining", "info"];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;

	let arg_vec = vec!["mwc-wallet", "-p", "password2", "-a", "account_1", "info"];
	execute_command(&app, test_dir, "wallet2", &client1, arg_vec)?;

	// check results in wallet 2
	let wallet_config2 = config2.clone().members.wallet;
	let (wallet2, mask2_i) = instantiate_wallet(
		wallet_config2.clone(),
		client2.clone(),
		"password2",
		"default",
	)?;
	let mask2 = (&mask2_i).as_ref();

	// Extracting slatepack/tor addresses
	let mut tor_addr1 = String::new();
	controller::owner_single_use(Some(wallet1.clone()), mask1, None, |api, m| {
		// Just address at derivation index 0 for now
		let tor_pub_key = api.get_wallet_public_address(m)?;
		tor_addr1 = ProvableAddress::from_tor_pub_key(&tor_pub_key)?.to_string();
		Ok(())
	})?;

	let mut tor_addr2 = String::new();
	controller::owner_single_use(Some(wallet2.clone()), mask2, None, |api, m| {
		// Just address at derivation index 0 for now
		let tor_pub_key = api.get_wallet_public_address(m)?;
		tor_addr2 = ProvableAddress::from_tor_pub_key(&tor_pub_key)?.to_string();
		Ok(())
	})?;

	controller::owner_single_use(Some(wallet2.clone()), mask2, None, |api, m| {
		api.set_active_account(m, "account_1")?;
		let (_, wallet1_info) = api.retrieve_summary_info(m, true, 1)?;
		assert_eq!(wallet1_info.last_confirmed_height, bh);
		assert_eq!(wallet1_info.amount_currently_spendable, 300_000_000); // mwc: 10_000_000_000,  mwc 0.3 to nano
		Ok(())
	})?;

	// Send to wallet 2 with --amount_includes_fee
	let mut old_balance = 0;
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|api, m| {
			api.set_active_account(m, "mining")?;
			let (_, wallet1_info) = api.retrieve_summary_info(m, true, 1)?;
			old_balance = wallet1_info.amount_currently_spendable;
			Ok(())
		},
	)?;

	let file_name = format!("{}/tmp_tx.part_tx", test_dir);
	let arg_vec = vec![
		"mwc-wallet",
		"-p",
		"password1",
		"-a",
		"mining",
		"send",
		"-m",
		"slatepack",
		"-d",
		&file_name,
		"--amount_includes_fee",
		"0.25", // mwc: "10"
	];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;
	// let's check if backup is there
	let arg_vec = vec![
		"mwc-wallet",
		"-p",
		"password2",
		"-a",
		"account_1",
		"receive",
		"-f",
		&file_name,
	];
	execute_command(&app, test_dir, "wallet2", &client2, arg_vec.clone())?;
	let file_name = format!("{}.response", file_name);
	let arg_vec = vec![
		"mwc-wallet",
		"-a",
		"mining",
		"-p",
		"password1",
		"finalize",
		"-f",
		&file_name,
	];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;
	// apply posted tx

	// Mine some blocks to confirm the transaction
	let _ = test_framework::award_blocks_to_wallet(
		&chain,
		wallet1.clone(),
		mask1,
		10,
		false,
		tx_pool.lock().deref_mut(),
	);
	bh += 10;

	// Now let's check a balance at wallet2
	controller::owner_single_use(Some(wallet2.clone()), mask2, None, |api, m| {
		api.set_active_account(m, "account_1")?;
		let (_, wallet1_info) = api.retrieve_summary_info(m, true, 1)?;
		assert_eq!(
			wallet1_info.amount_currently_spendable,
			300_000_000 + 250_000_000 - 8_000_000 / 100
		); // mwc: 10_000_000_000,  mwc 0.3 to nano
		Ok(())
	})?;

	// Check the new balance of wallet 1 reduced by EXACTLY the tx amount (instead of amount + fee)
	// This confirms that the TX amount was correctly computed to allow for the fee
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|api, m| {
			api.set_active_account(m, "mining")?;
			let (_, wallet1_info) = api.retrieve_summary_info(m, true, 1)?;
			// make sure the new balance is exactly equal to the old balance - the tx amount + the amount mined since then
			// Problem that ffes are still collected back, that is why we have 8_000_000 difference here
			let amt_mined = 10 * calc_mwc_block_reward(0, 1);
			assert_eq!(
				wallet1_info.amount_currently_spendable + (250_000_000 - 8_000_000 / 100),
				old_balance + amt_mined
			);
			Ok(())
		},
	)?;

	// Send encrypted from wallet 1 to wallet 2
	// output wallet 2's address for test creation purposes,
	let arg_vec = vec![
		"mwc-wallet",
		"-p",
		"password2",
		"-a",
		"account_1",
		"address",
	];
	execute_command(&app, test_dir, "wallet2", &client2, arg_vec)?;

	// Send encrypted to wallet 2
	let arg_vec = vec![
		"mwc-wallet",
		"-p",
		"password1",
		"-a",
		"mining",
		"send",
		"-m",
		"slatepack",
		"--slatepack_recipient",
		"fgmrkh7py6grrcv7ks72y5nv5ytbrvhmjaeg3pj7rv3uyqjgqqbpu6yd",
		"-d",
		out_file_name.as_str(),
		"1.1",
	];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;

	let file_name = format!(
		"{}/wallet1/slatepack/0436430c-2b02-624c-2032-570501212b02.send_init.slatepack",
		test_dir
	);
	let arg_vec = vec![
		"mwc-wallet",
		"-p",
		"password2",
		"-a",
		"account_1",
		"receive",
		"-f",
		&file_name,
	];
	if let Err(err) = execute_command(&app, test_dir, "wallet2", &client2, arg_vec) {
		let err_msg: String = err.to_string();
		assert!(
			err_msg.contains("Unable to deserialize slatepack")
				&& err_msg.contains(
					"Slatepack is neither addressed to nor sent by the supplied wallet key"
				),
			"unexpected error while rejecting a Slatepack for another recipient: {}",
			err_msg,
		);
	} else {
		panic!("Expected to fail because of another recipient")
	}

	// Now let's send to correct slatepack address
	// Send encrypted to wallet 2
	let arg_vec = vec![
		"mwc-wallet",
		"-p",
		"password1",
		"-a",
		"mining",
		"send",
		"-m",
		"slatepack",
		"--slatepack_recipient",
		tor_addr2.as_str(),
		"-d",
		out_file_name.as_str(),
		"1.1",
	];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;

	let file_name = format!(
		"{}/wallet1/slatepack/0436430c-2b02-624c-2032-570501212b03.send_init.slatepack",
		test_dir
	);
	let arg_vec = vec![
		"mwc-wallet",
		"-p",
		"password2",
		"-a",
		"account_1",
		"receive",
		"-f",
		&file_name,
	];
	execute_command(&app, test_dir, "wallet2", &client2, arg_vec)?;

	let file_name = format!(
		"{}/wallet2/slatepack/0436430c-2b02-624c-2032-570501212b03.send_response.slatepack",
		test_dir
	);

	let arg_vec = vec![
		"mwc-wallet",
		"-a",
		"mining",
		"-p",
		"password1",
		"finalize",
		"-f",
		&file_name,
	];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;
	bh += 1;
	let _ = test_framework::award_blocks_to_wallet(
		&chain,
		wallet1.clone(),
		mask1,
		1,
		false,
		tx_pool.lock().deref_mut(),
	);

	// Check our transaction log, should have bh entries
	let wallet_config1 = config1.clone().members.wallet;
	let (wallet1, mask1_i) = instantiate_wallet(
		wallet_config1.clone(),
		client1.clone(),
		"password1",
		"default",
	)?;
	let mask1 = (&mask1_i).as_ref();

	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|api, m| {
			api.set_active_account(m, "mining")?;
			let (refreshed, _, txs) = api.retrieve_txs(m, true, None, None, None, None)?;
			assert!(refreshed);
			assert_eq!(txs.len(), bh as usize + 1 + 3);
			Ok(())
		},
	)?;

	// Send to self
	let arg_vec = vec![
		"mwc-wallet",
		"-p",
		"password1",
		"-a",
		"mining",
		"send",
		"-m",
		"self",
		"-o",
		"3",
		"-s",
		"smallest",
		"0.5", // mwc: "10"
	];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;

	// MWC send to self include recieve and finalize. So no more steps are required

	bh += 1;
	let _ = test_framework::award_blocks_to_wallet(
		&chain,
		wallet1.clone(),
		mask1,
		1,
		false,
		tx_pool.lock().deref_mut(),
	);

	// Check our transaction log, should have bh entries + 1 for self-seld
	let wallet_config1 = config1.clone().members.wallet;
	let (wallet1, mask1_i) = instantiate_wallet(
		wallet_config1.clone(),
		client1.clone(),
		"password1",
		"default",
	)?;
	let mask1 = (&mask1_i).as_ref();

	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|api, m| {
			api.set_active_account(m, "mining")?;
			let (refreshed, _, txs) = api.retrieve_txs(m, true, None, None, None, None)?;
			assert!(refreshed);
			assert_eq!(txs.len(), bh as usize + 1 + 4); // +4 coinbase transactions adjustments
			Ok(())
		},
	)?;

	// Another file exchange, don't send, but unlock with repair command
	let arg_vec = vec![
		"mwc-wallet",
		"-p",
		"password1",
		"-a",
		"mining",
		"send",
		"-m",
		"slatepack",
		"-d",
		out_file_name.as_str(),
		"1.2", // mwc 10
	];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;

	let arg_vec = vec!["mwc-wallet", "-p", "password1", "scan", "-d"];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;

	// Another file exchange, cancel this time
	let arg_vec = vec![
		"mwc-wallet",
		"-p",
		"password1",
		"-a",
		"mining",
		"send",
		"-m",
		"slatepack",
		"-d",
		out_file_name.as_str(),
		"1.5", // mwc was 10
	];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;

	let arg_vec = vec!["mwc-wallet", "-a", "mining", "-p", "password1", "txs"];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;

	let arg_vec = vec![
		"mwc-wallet",
		"-p",
		"password1",
		"-a",
		"mining",
		"cancel",
		"--txid",
		"0436430c-2b02-624c-2032-570501212b06",
	];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;

	// issue an invoice tx, wallet 2
	let arg_vec = vec![
		"mwc-wallet",
		"-p",
		"password2",
		"-a",
		"account_1",
		"invoice",
		"--slatepack_recipient",
		"fgmrkh7py6grrcv7ks72y5nv5ytbrvhmjaeg3pj7rv3uyqjgqqbpu6yd",
		"-d",
		out_file_name.as_str(),
		"0.45", // 65 at mwc test
	];
	execute_command(&app, test_dir, "wallet2", &client2, arg_vec)?;

	let file_name = format!(
		"{}/wallet2/slatepack/0436430c-2b02-624c-2032-570501212b07.invoice_init.slatepack",
		test_dir
	);

	// now pay the invoice tx, wallet 1
	let arg_vec = vec![
		"mwc-wallet",
		"-a",
		"mining",
		"-p",
		"password1",
		"pay",
		"--file",
		&file_name,
		"--dest",
		out_file_name.as_str(),
	];
	if let Err(err) = execute_command(&app, test_dir, "wallet1", &client1, arg_vec) {
		let err_msg: String = err.to_string();
		assert!(
			err_msg.contains("Unable to deserialize slatepack")
				&& err_msg.contains(
					"Slatepack is neither addressed to nor sent by the supplied wallet key"
				),
			"unexpected error while rejecting an invoice Slatepack for another recipient: {}",
			err_msg,
		);
	} else {
		panic!("Expected to fail because of another recipient")
	}

	// Retry with the correct Slatepack address and no explicit output file.
	let arg_vec = vec![
		"mwc-wallet",
		"-p",
		"password2",
		"-a",
		"account_1",
		"invoice",
		"--slatepack_recipient",
		tor_addr1.as_str(),
		"0.45", // 65 at mwc test
	];
	execute_command(&app, test_dir, "wallet2", &client2, arg_vec)?;

	let file_name = format!(
		"{}/wallet2/slatepack/0436430c-2b02-624c-2032-570501212b08.invoice_init.slatepack",
		test_dir
	);

	// now pay the invoice tx, wallet 1
	let arg_vec = vec![
		"mwc-wallet",
		"-a",
		"mining",
		"-p",
		"password1",
		"pay",
		"--file",
		&file_name,
		"--dest",
		out_file_name.as_str(),
	];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;

	let file_name = format!(
		"{}/wallet1/slatepack/0436430c-2b02-624c-2032-570501212b08.invoice_response.slatepack",
		test_dir
	);

	// and finalize, wallet 2
	let arg_vec = vec![
		"mwc-wallet",
		"-p",
		"password2",
		"-a",
		"account_1",
		"finalize_invoice",
		"-f",
		&file_name,
	];
	execute_command(&app, test_dir, "wallet2", &client2, arg_vec)?;

	// bit more mining
	let _ = test_framework::award_blocks_to_wallet(
		&chain,
		wallet1.clone(),
		mask1,
		5,
		false,
		tx_pool.lock().deref_mut(),
	);
	bh += 5;
	let _ = bh;

	// txs and outputs (mostly spit out for a visual in test logs)
	let arg_vec = vec!["mwc-wallet", "-p", "password1", "-a", "mining", "txs"];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;

	// message output (mostly spit out for a visual in test logs)
	let arg_vec = vec![
		"mwc-wallet",
		"-p",
		"password1",
		"-a",
		"mining",
		"txs",
		"-i",
		"10",
	];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;

	// txs and outputs (mostly spit out for a visual in test logs)
	let arg_vec = vec!["mwc-wallet", "-p", "password1", "-a", "mining", "outputs"];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;

	let arg_vec = vec!["mwc-wallet", "-p", "password2", "-a", "account_1", "txs"];
	execute_command(&app, test_dir, "wallet2", &client2, arg_vec)?;

	let arg_vec = vec![
		"mwc-wallet",
		"-p",
		"password2",
		"-a",
		"account_1",
		"outputs",
	];
	execute_command(&app, test_dir, "wallet2", &client2, arg_vec)?;

	// get tx output via -tx parameter
	let mut tx_id = "".to_string();
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet2.clone()),
		mask2,
		None,
		|api, m| {
			api.set_active_account(m, "account_1")?;
			let (_, _, txs) = api.retrieve_txs(m, true, None, None, None, None)?;
			let some_tx_id = txs[0].tx_slate_id.clone();
			assert!(some_tx_id.is_some());
			tx_id = some_tx_id.unwrap().hyphenated().to_string().clone();
			Ok(())
		},
	)?;
	let arg_vec = vec![
		"mwc-wallet",
		"-p",
		"password2",
		"-a",
		"account_1",
		"txs",
		"-t",
		&tx_id[..],
	];
	execute_command(&app, test_dir, "wallet2", &client2, arg_vec)?;

	// bit of mining
	let _ = test_framework::award_blocks_to_wallet(
		&chain,
		wallet1.clone(),
		mask1,
		10,
		false,
		tx_pool.lock().deref_mut(),
	);

	// Now let's check a balance at wallet2
	controller::owner_single_use(Some(wallet2.clone()), mask2, None, |api, m| {
		api.set_active_account(m, "account_1")?;
		let (_, wallet1_info) = api.retrieve_summary_info(m, true, 1)?;
		assert_eq!(
			wallet1_info.amount_currently_spendable,
			300_000_000 + 250_000_000 - 8_000_000 / 100 + 1_100_000_000 + 450_000_000
		); // mwc: 10_000_000_000,  mwc 0.3 to nano
		Ok(())
	})?;

	// Test wallet sweep
	let arg_vec = vec![
		"mwc-wallet",
		"-p",
		"password1",
		"-a",
		"mining",
		"send",
		"-m",
		"slatepack",
		"-d",
		out_file_name.as_str(),
		"max",
	];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;
	let file_name = format!(
		"{}/wallet1/slatepack/0436430c-2b02-624c-2032-570501212b09.send_init.slatepack",
		test_dir
	);
	let arg_vec = vec![
		"mwc-wallet",
		"-p",
		"password2",
		"-a",
		"account_1",
		"receive",
		"-f",
		&file_name,
	];
	execute_command(&app, test_dir, "wallet2", &client2, arg_vec.clone())?;
	let file_name = format!(
		"{}/wallet2/slatepack/0436430c-2b02-624c-2032-570501212b09.send_response.slatepack",
		test_dir
	);
	let arg_vec = vec![
		"mwc-wallet",
		"-a",
		"mining",
		"-p",
		"password1",
		"finalize",
		"-f",
		&file_name,
	];
	execute_command(&app, test_dir, "wallet1", &client1, arg_vec)?;

	// Mine some blocks to confirm the transaction
	let _ = test_framework::award_blocks_to_wallet(
		&chain,
		wallet1.clone(),
		mask1,
		10,
		false,
		tx_pool.lock().deref_mut(),
	);

	// Check wallet 1 is now empty, except for immature coinbase outputs from recent mining),
	// and recently matured coinbase outputs, which were not mature at time of spending.
	// This confirms that the TX amount was correctly computed to allow for the fee
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet1.clone()),
		mask1,
		None,
		|api, m| {
			api.set_active_account(m, "mining")?;
			let (_, wallet1_info) = api.retrieve_summary_info(m, true, 10)?;
			// Entire 'spendable' wallet balance should have been swept, except the coinbase outputs
			// which matured in the last batch of mining. Check that the new spendable balance is
			// exactly equal to those matured coins.
			let amt_mined = 10 * calc_mwc_block_reward(0, 1) + 1_000_000 / 100; // plus fee that was mined
			assert_eq!(wallet1_info.amount_currently_spendable, amt_mined);
			Ok(())
		},
	)?;

	// Estimate a decoded invoice from either side without creating a payment,
	// consuming child keys, locking outputs, or posting to the node.
	let invoice = std::fs::read_to_string(format!(
		"{}/wallet2/slatepack/0436430c-2b02-624c-2032-570501212b08.invoice_init.slatepack",
		test_dir
	))
	.unwrap();
	for (name, password, account, client, config) in [
		("wallet1", "password1", "mining", &client1, &config1),
		("wallet2", "password2", "account_1", &client2, &config2),
	] {
		let (wallet, mask) = instantiate_wallet(
			config.members.wallet.clone(),
			client.clone(),
			password,
			account,
		)?;
		let api = mwc_wallet_api::Owner::new(0, wallet.clone(), None)?;
		api.retrieve_outputs(mask.as_ref(), false, true, None)?;
		let snapshot = || -> Result<(u32, Vec<mwc_wallet_libwallet::OutputData>, usize, usize), mwc_wallet_libwallet::Error> {
			wallet_lock!(wallet, w);
			Ok((
				w.current_child_index(&w.parent_key_id())?,
				w.iter()?.collect::<Vec<mwc_wallet_libwallet::OutputData>>(),
				w.tx_log_iter()?.count(),
				tx_pool.lock().len(),
			))
		};
		let before = snapshot()?;
		execute_command(
			&app,
			test_dir,
			name,
			client,
			vec![
				"mwc-wallet",
				"-p",
				password,
				"-a",
				account,
				"pay",
				"-e",
				"--content",
				&invoice,
			],
		)?;
		assert_eq!(snapshot()?, before);
	}

	// Exercise console responses with and without encryption and explicit file
	// output. The backups contain exactly the Slatepack displayed to the user.
	for (encrypted, save_file) in [(true, false), (false, false), (true, true), (false, true)] {
		let slatepack_dir = format!("{}/wallet2/slatepack", test_dir);
		let before_files: std::collections::HashSet<std::path::PathBuf> = std::fs::read_dir(&slatepack_dir)
			.unwrap()
			.map(|entry| entry.unwrap().path())
			.collect();
		let mut invoice_args = vec![
			"mwc-wallet",
			"-p",
			"password2",
			"-a",
			"account_1",
			"invoice",
			"0.45",
		];
		if encrypted {
			invoice_args.extend(["--slatepack_recipient", tor_addr1.as_str()]);
		}
		// Fresh invoice keys avoid colliding with an earlier mined kernel.
		// The fixed doctest keys deliberately reuse the same compact excess.
		let mut invoice_config = config2.members.wallet.clone();
		invoice_config.chain_type = None;
		mwc_wallet::cmd::wallet_args::wallet_command(
			0,
			&app.clone().get_matches_from(invoice_args),
			invoice_config,
			config2.members.tor.clone(),
			config2.members.mqs.clone(),
			client2.clone(),
			false,
			|_| {},
		)?;
		let new_files: Vec<std::path::PathBuf> = std::fs::read_dir(&slatepack_dir)
			.unwrap()
			.map(|entry| entry.unwrap().path())
			.filter(|path| !before_files.contains(path))
			.collect();
		assert_eq!(new_files.len(), 1);
		let invoice = std::fs::read_to_string(&new_files[0]).unwrap();
		let header = if encrypted {
			"BEGINSLATEPACK."
		} else {
			"BEGINSLATE_BIN."
		};
		assert!(invoice.starts_with(header));
		let response_file = format!(
			"{}/console_invoice_response_{}_{}.slate",
			test_dir, encrypted, save_file
		);
		let mut pay_args = vec![
			"mwc-wallet",
			"-p",
			"password1",
			"-a",
			"mining",
			"pay",
			"--content",
			&invoice,
			"--message",
			"you are welcome",
		];
		if save_file {
			pay_args.extend(["--dest", response_file.as_str()]);
		}
		// Use all remaining eligible coins in the last case, matching the user's flags.
		if !encrypted && save_file {
			pay_args.extend(["--selection", "all"]);
		}
		execute_command(&app, test_dir, "wallet1", &client1, pay_args)?;
		let response_name = new_files[0]
			.file_name()
			.unwrap()
			.to_str()
			.unwrap()
			.replace(".invoice_init.", ".invoice_response.");
		let response =
			std::fs::read_to_string(format!("{}/wallet1/slatepack/{}", test_dir, response_name))
				.unwrap();
		assert!(response.starts_with(header));
		if save_file {
			assert_eq!(std::fs::read_to_string(&response_file).unwrap(), response);
		} else {
			assert!(!std::path::Path::new(&response_file).exists());
		}
		let pending_transactions = tx_pool.lock().len();
		execute_command(
			&app,
			test_dir,
			"wallet2",
			&client2,
			vec![
				"mwc-wallet",
				"-p",
				"password2",
				"-a",
				"account_1",
				"finalize_invoice",
				"--content",
				&response,
				"--nopost",
			],
		)?;
		assert_eq!(tx_pool.lock().len(), pending_transactions);
	}

	// let logging finish
	thread::sleep(Duration::from_millis(200));
	proxy_handle.stop()?;
	drop(chain);
	clean_output_dir(test_dir);
	Ok(())
}

#[test]
fn dump_wallet_data_requires_file_argument() {
	let yml = YamlLoader::load_from_str(include_str!("../src/bin/mwc-wallet.yml")).unwrap();
	let mut app = command_from_yaml(&yml[0]);

	assert!(app
		.try_get_matches_from_mut(vec!["mwc-wallet", "dump-wallet-data"])
		.is_err());
	assert!(app
		.try_get_matches_from_mut(vec![
			"mwc-wallet",
			"dump-wallet-data",
			"--file",
			"wallet-dump.txt",
		])
		.is_ok()
	);
}

#[test]
fn wallet_command_line() {
	// For windows we can't run it because of the leaks. And we dont want to see bunch of warnings as well
	#[cfg(target_os = "windows")]
	if true {
		return;
	}

	let test_dir = "target/test_output/command_line";
	if let Err(e) = command_line_test_impl(test_dir) {
		panic!("Libwallet Error: {}", e);
	}
}
