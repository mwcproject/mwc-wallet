// Copyright 2026 The Mwc Developers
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

use super::{
	LMDBBackend, TX_ARCHIVE_LOG_ENTRY_PREFIX, TX_LOG_ENTRY_PREFIX,
	tests::{TestWalletDir, test_wallet},
};
use crate::node_clients::HTTPNodeClient;
use mwc_wallet_libwallet::internal::{selection, updater};
use mwc_wallet_libwallet::{
	Error, OutputCommitMapping, OutputData, OutputStatus, TxLogEntry, TxLogEntryType, WalletBackend,
};
use mwc_wallet_util::mwc_crates::secp::{ContextFlag, Secp256k1};
use mwc_wallet_util::mwc_crates::uuid::Uuid;
use mwc_wallet_util::mwc_keychain::{ExtKeychain, Keychain};
use mwc_wallet_util::mwc_store::to_key_u64;

struct Fixture {
	wallet: LMDBBackend<'static, HTTPNodeClient, ExtKeychain>,
	secp: Secp256k1,
	_directory: TestWalletDir,
}

impl Fixture {
	fn new() -> Result<Self, Error> {
		let directory = TestWalletDir::new()?;
		let mut wallet = test_wallet(&directory)?;
		let secp = Secp256k1::with_caps(ContextFlag::Commit)?;
		let keychain = ExtKeychain::from_seed(&secp, &[9u8; 32], false)?;
		wallet.set_keychain(
			&secp,
			Box::new(keychain),
			false,
			#[cfg(feature = "test-support")]
			false,
		)?;
		Ok(Self {
			wallet,
			secp,
			_directory: directory,
		})
	}

	fn output(&self, status: OutputStatus, tx_id: u32) -> Result<OutputData, Error> {
		Ok(OutputData {
			root_key_id: self.wallet.parent_key_id(),
			key_id: ExtKeychain::derive_key_id(3, 0, 0, tx_id, 0)?,
			n_child: tx_id,
			commit: None,
			mmr_index: None,
			value: 50,
			status,
			height: 0,
			lock_height: 0,
			is_coinbase: false,
			tx_log_entry: Some(tx_id),
		})
	}

	fn retrieve(
		&mut self,
		show_spent: bool,
		tx: Option<&TxLogEntry>,
	) -> Result<Vec<OutputCommitMapping>, Error> {
		let parent = self.wallet.parent_key_id();
		updater::retrieve_outputs(
			&mut self.wallet,
			&self.secp,
			None,
			show_spent,
			tx,
			&parent,
			None,
			None,
		)
	}
}

#[test]
fn cancelled_outputs_remain_hidden_after_archival() -> Result<(), Error> {
	for (status, cancelled_type) in [
		(
			OutputStatus::Unconfirmed,
			TxLogEntryType::TxReceivedCancelled,
		),
		(OutputStatus::Reverted, TxLogEntryType::TxSentCancelled),
	] {
		let mut fixture = Fixture::new()?;
		let parent = fixture.wallet.parent_key_id();
		let output = fixture.output(status, 7)?;
		let mut tx = TxLogEntry::new(parent.clone(), TxLogEntryType::TxReceived, 7);
		{
			let mut batch = fixture.wallet.batch(&fixture.secp, None)?;
			batch.save(output.clone())?;
			batch.save_tx_log_entry(tx.clone(), &parent)?;
			batch.commit()?;
		}
		assert_eq!(fixture.retrieve(false, Some(&tx))?.len(), 1);

		tx.tx_type = cancelled_type;
		{
			let mut batch = fixture.wallet.batch(&fixture.secp, None)?;
			batch.save_tx_log_entry(tx.clone(), &parent)?;
			batch.commit()?;
		}
		for show_spent in [false, true] {
			assert!(fixture.retrieve(show_spent, Some(&tx))?.is_empty());
		}

		{
			let mut batch = fixture.wallet.batch(&fixture.secp, None)?;
			batch.archive_output(&output)?;
			batch.commit()?;
		}
		for show_spent in [false, true] {
			assert!(fixture.retrieve(show_spent, Some(&tx))?.is_empty());
		}

		{
			let mut batch = fixture.wallet.batch(&fixture.secp, None)?;
			batch.archive_transaction(&tx)?;
			batch.commit()?;
		}
		for show_spent in [false, true] {
			assert!(
				fixture.retrieve(show_spent, Some(&tx))?.is_empty(),
				"archiving the cancelled log must not expose its {:?} output",
				output.status,
			);
		}
	}
	Ok(())
}

#[test]
fn non_cancelled_archived_outputs_remain_visible() -> Result<(), Error> {
	let mut fixture = Fixture::new()?;
	let parent = fixture.wallet.parent_key_id();
	let output = fixture.output(OutputStatus::Reverted, 7)?;
	let tx = TxLogEntry::new(parent.clone(), TxLogEntryType::TxReverted, 7);
	{
		let mut batch = fixture.wallet.batch(&fixture.secp, None)?;
		batch.save(output.clone())?;
		batch.archive_output(&output)?;
		batch.save_tx_log_entry(tx.clone(), &parent)?;
		batch.archive_transaction(&tx)?;
		batch.commit()?;
	}
	for show_spent in [false, true] {
		assert_eq!(fixture.retrieve(show_spent, Some(&tx))?.len(), 1);
	}
	Ok(())
}

#[test]
fn reopening_an_archived_transaction_preserves_its_account_and_id() -> Result<(), Error> {
	let mut fixture = Fixture::new()?;
	let parent = fixture.wallet.parent_key_id();
	let other_parent = ExtKeychain::derive_key_id(2, 1, 0, 0, 0)?;
	let output = fixture.output(OutputStatus::Unconfirmed, 7)?;
	let other_tx = TxLogEntry::new(other_parent.clone(), TxLogEntryType::TxReceivedCancelled, 7);
	{
		let mut batch = fixture.wallet.batch(&fixture.secp, None)?;
		batch.save(output)?;
		batch.save_tx_log_entry(other_tx.clone(), &other_parent)?;
		batch.archive_transaction(&other_tx)?;
		batch.commit()?;
	}
	assert_eq!(fixture.retrieve(false, None)?.len(), 1);

	// Resolve the live output's cancellation from its own account's archive.
	let mut tx = TxLogEntry::new(parent.clone(), TxLogEntryType::TxReceivedCancelled, 7);
	let uuid = Uuid::new_v4();
	tx.tx_slate_id = Some(uuid);
	{
		let mut batch = fixture.wallet.batch(&fixture.secp, None)?;
		batch.save_tx_log_entry(tx.clone(), &parent)?;
		batch.archive_transaction(&tx)?;
		batch.commit()?;
	}
	assert!(fixture.retrieve(false, None)?.is_empty());
	let balance =
		updater::retrieve_info(&mut fixture.wallet, &fixture.secp, None, &parent, 1, vec![])?;
	assert_eq!(balance.amount_awaiting_finalization, 0);

	// Reopening the receipt puts it back in the scan without leaving an
	// archived copy. The other account's cancellation must remain untouched.
	tx.tx_type = TxLogEntryType::TxReceived;
	let unresolved_output = fixture.output(OutputStatus::Unconfirmed, 8)?;
	{
		let mut batch = fixture.wallet.batch(&fixture.secp, None)?;
		batch.save(unresolved_output)?;
		batch.save_tx_log_entry(tx, &parent)?;
		batch.commit()?;
	}
	assert_eq!(fixture.retrieve(false, None)?.len(), 2);
	assert_eq!(fixture.wallet.tx_log_iter()?.count(), 1);
	let entries = fixture.wallet.tx_log_by_slate_id(&uuid)?;
	assert_eq!(entries.len(), 1);
	assert!(entries[0].is_pending());
	let archived: Vec<TxLogEntry> = fixture.wallet.tx_log_archive_iter()?.collect();
	assert_eq!(archived.len(), 1);
	assert_eq!(archived[0].parent_key_id, other_parent);
	assert!(archived[0].is_cancelled());
	Ok(())
}

#[test]
fn archive_errors_propagate_only_when_cancellation_lookup_needs_the_archive() -> Result<(), Error> {
	let mut fixture = Fixture::new()?;
	let parent = fixture.wallet.parent_key_id();
	let output = fixture.output(OutputStatus::Unconfirmed, 7)?;
	{
		let mut batch = fixture.wallet.batch(&fixture.secp, None)?;
		batch.save(output)?;
		batch.commit()?;
	}
	// Inject a decode failure into the isolated test database.
	{
		let key = to_key_u64(TX_ARCHIVE_LOG_ENTRY_PREFIX, parent.to_bytes().to_vec(), 7)?;
		let batch = fixture.wallet.db.batch_write()?;
		batch.put(&key, b"invalid transaction record")?;
		batch.commit()?;
	}
	assert!(matches!(
		fixture.retrieve(false, None),
		Err(Error::Backend(_))
	));

	// An update must surface the same error, without creating a second record.
	let tx = TxLogEntry::new(parent.clone(), TxLogEntryType::TxReceived, 7);
	{
		let mut batch = fixture.wallet.batch(&fixture.secp, None)?;
		assert!(matches!(
			batch.save_tx_log_entry(tx.clone(), &parent),
			Err(Error::Backend(_))
		));
		assert!(batch.tx_log_iter()?.next().is_none());
	}
	// Simulate a legacy duplicate directly. An active hit needs no archive read.
	{
		let key = to_key_u64(TX_LOG_ENTRY_PREFIX, parent.to_bytes(), 7)?;
		let batch = fixture.wallet.db.batch_write()?;
		batch.put_ser(&key, &tx)?;
		batch.commit()?;
	}
	assert_eq!(fixture.retrieve(false, None)?.len(), 1);
	Ok(())
}

#[test]
fn output_listing_validates_only_returned_commitments() -> Result<(), Error> {
	use mwc_wallet_util::mwc_crates::serde_json;
	use mwc_wallet_util::mwc_util::ToHex;

	let mut fixture = Fixture::new()?;
	let parent = fixture.wallet.parent_key_id();
	let mut valid = fixture.output(OutputStatus::Unspent, 1)?;
	let commit = fixture.secp.commit_value(valid.value)?;
	valid.commit = Some(commit);
	let mut invalid = fixture.output(OutputStatus::Unspent, 2)?;
	let mut bytes = [0xff; 33];
	bytes[0] = 8;
	invalid.commit = Some(mwc_wallet_util::mwc_crates::secp::pedersen::Commitment(
		bytes,
	));
	{
		let mut batch = fixture.wallet.batch(&fixture.secp, None)?;
		batch.save(valid)?;
		batch.save(invalid)?;
		batch.commit()?;
	}
	assert_eq!(fixture.wallet.iter()?.count(), 2);
	let first = updater::retrieve_outputs(
		&mut fixture.wallet,
		&fixture.secp,
		None,
		false,
		None,
		&parent,
		Some(0),
		Some(1),
	)?;
	assert_eq!(first.len(), 1);
	assert_eq!(first[0].output.n_child, 1);
	let second = updater::retrieve_outputs(
		&mut fixture.wallet,
		&fixture.secp,
		None,
		false,
		None,
		&parent,
		Some(1),
		Some(1),
	);
	assert!(matches!(second, Err(Error::Secp(_))));
	assert!(matches!(fixture.retrieve(false, None), Err(Error::Secp(_))));

	let mut json = serde_json::to_value(&first[0]).unwrap();
	assert_eq!(json["commit"], commit.to_hex());
	let decoded: OutputCommitMapping = serde_json::from_value(json.clone()).unwrap();
	assert_eq!(decoded.commit, first[0].commit);
	json["commit"] = serde_json::json!(format!("08{}", "ff".repeat(32)));
	assert!(serde_json::from_value::<OutputCommitMapping>(json).is_err());
	Ok(())
}

#[test]
fn change_selection_follows_the_current_active_log() -> Result<(), Error> {
	let mut fixture = Fixture::new()?;
	let parent = fixture.wallet.parent_key_id();
	let mut output = fixture.output(OutputStatus::Unspent, 7)?;
	let commit = fixture.secp.commit_value(output.value)?;
	output.commit = Some(commit);
	output.height = 8;
	{
		let mut batch = fixture.wallet.batch(&fixture.secp, None)?;
		batch.save(output)?;
		batch.commit()?;
	}
	// The output has three confirmations. Check both directions of the policy.
	let select = |fixture: &mut Fixture, regular: u64, change: u64| {
		selection::select_coins(
			&mut fixture.wallet,
			1,
			10,
			regular,
			10,
			false,
			&parent,
			None,
			true,
			change,
			1,
			None,
		)
	};
	assert!(select(&mut fixture, 4, 2)?.is_empty());
	assert_eq!(select(&mut fixture, 2, 4)?.len(), 1);

	let key = to_key_u64(TX_LOG_ENTRY_PREFIX, parent.to_bytes(), 7)?;
	let mut tx = TxLogEntry::new(parent.clone(), TxLogEntryType::TxSent, 7);
	tx.output_commits.push(commit);
	// Write outside the wallet API so no in-memory update can supply the result.
	for confirmed in [true, false, true] {
		tx.confirmed = confirmed;
		{
			let batch = fixture.wallet.db.batch_write()?;
			batch.put_ser(&key, &tx)?;
			batch.commit()?;
		}
		assert_eq!(select(&mut fixture, 4, 2)?.len(), usize::from(confirmed));
		assert_eq!(select(&mut fixture, 2, 4)?.len(), usize::from(!confirmed));
	}
	{
		let mut batch = fixture.wallet.batch_no_mask()?;
		batch.archive_transaction(&tx)?;
		batch.commit()?;
	}
	assert!(select(&mut fixture, 4, 2)?.is_empty());
	{
		let batch = fixture.wallet.db.batch_write()?;
		batch.put(&key, b"invalid transaction record")?;
		batch.commit()?;
	}
	assert!(matches!(select(&mut fixture, 2, 4), Err(Error::Backend(_))));
	assert!(matches!(select(&mut fixture, 4, 2), Err(Error::Backend(_))));
	// Neither decision below depends on the transaction log.
	assert_eq!(select(&mut fixture, 3, 1)?.len(), 1);
	assert!(select(&mut fixture, 4, 5)?.is_empty());
	Ok(())
}

#[test]
fn selection_distinguishes_immature_funds_from_too_many_inputs() -> Result<(), Error> {
	use mwc_wallet_util::mwc_core::{consensus::MWC_BASE, global, libtx::tx_fee};

	global::set_local_accept_fee_base(global::DEFAULT_ACCEPT_FEE_BASE).unwrap();
	let mut fixture = Fixture::new()?;
	let parent = fixture.wallet.parent_key_id();
	let small = MWC_BASE / 50;
	let fee = tx_fee(0, 499, 1, 1)?;
	let mut output = fixture.output(OutputStatus::Unspent, 1)?;
	output.tx_log_entry = None;
	{
		let mut batch = fixture.wallet.batch_no_mask()?;
		// This output matures one block before the 74 MWC outputs.
		output.value = fee / 2;
		output.height = 90;
		batch.save(output.clone())?;
		for id in 2..=1031 {
			output.key_id = ExtKeychain::derive_key_id(3, 0, 0, id, 0)?;
			output.n_child = id;
			(output.value, output.height) = if id <= 1001 {
				(small, 1)
			} else {
				(74 * MWC_BASE, 91)
			};
			batch.save(output.clone())?;
		}
		batch.commit()?;
	}
	let mut select = |amount: u64, height: u64, all: bool| {
		selection::select_coins_and_fee(
			&mut fixture.wallet,
			amount,
			false,
			&None,
			None,
			height,
			10,
			500,
			1,
			all,
			&parent,
			None,
			1,
			false,
			1,
		)
	};

	// At height 98 only the 20 MWC in small outputs is eligible.
	for all in [false, true] {
		for amount in [1000 * MWC_BASE, 20 * MWC_BASE] {
			assert!(matches!(
				select(amount, 98, all),
				Err(Error::NotEnoughFunds { available, needed, .. })
					if available == 20 * MWC_BASE && needed == amount + fee
			));
		}
		assert!(matches!(
			select(19 * MWC_BASE, 98, all),
			Err(Error::TooLargeSlate(500))
		));
		// The recipient and any change count toward the same 500-item limit.
		assert_eq!(select(499 * small - fee, 98, all)?.0.len(), 499);
		assert_eq!(select(497 * small, 98, all)?.0.len(), 498);
		assert!(matches!(
			select(498 * small, 98, all),
			Err(Error::TooLargeSlate(500))
		));
	}

	// 498 inputs cover the payment alone. The newly mature input covers
	// the shortfall exactly, leaving the last slot for the recipient.
	let (coins, total, amount, paid) = select(498 * small - fee / 2, 99, false)?;
	assert_eq!(coins.len(), 499);
	assert_eq!(total, amount + paid);

	// At the tenth confirmation the default strategy can use the larger outputs.
	let (coins, total, amount, paid) = select(1000 * MWC_BASE, 100, false)?;
	assert_eq!(coins.len(), 14);
	assert!(coins.iter().all(|coin| coin.value == 74 * MWC_BASE));
	assert_eq!(total, 14 * 74 * MWC_BASE);
	assert_eq!(amount, 1000 * MWC_BASE);
	assert_eq!(paid, tx_fee(0, 14, 2, 1)?);
	Ok(())
}

#[test]
fn selection_validates_the_chosen_input_before_returning_it() -> Result<(), Error> {
	let mut fixture = Fixture::new()?;
	let parent = fixture.wallet.parent_key_id();
	let mut invalid = fixture.output(OutputStatus::Unspent, 1)?;
	let mut bytes = [0xff; 33];
	bytes[0] = 8;
	invalid.commit = Some(mwc_wallet_util::mwc_crates::secp::pedersen::Commitment(
		bytes,
	));
	{
		let mut batch = fixture.wallet.batch(&fixture.secp, None)?;
		batch.save(invalid)?;
		batch.commit()?;
	}
	assert!(selection::select_coins(
		&mut fixture.wallet,
		1,
		100,
		1,
		10,
		false,
		&parent,
		None,
		false,
		1,
		1,
		None
	)
	.is_err());
	Ok(())
}
