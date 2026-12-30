// Copyright 2026 The MWC Developers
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
	FLAG_SPEND_INDEX_MIGRATED, FLAGS, LMDBBackend, PRIVATE_TX_CONTEXT_PREFIX, SPEND_INDEX_PREFIX,
	TX_ARCHIVE_LOG_ENTRY_PREFIX, TX_LOG_ENTRY_PREFIX, TX_REF_LEN, TX_UUID_PREFIX,
	initialize_tx_uuid_index, lookup_tx_logs_by_slate_id, spend_index_key,
	tests::{TestWalletDir, test_wallet},
	tx_ref, tx_uuid_index_key,
};
use crate::node_clients::HTTPNodeClient;
use mwc_wallet_libwallet::internal::{tx, updater};
use mwc_wallet_libwallet::types::{FLAG_TX_UUID_INDEX_MIGRATED, TxSession};
use mwc_wallet_libwallet::{Error, Slate, TxLogEntry, TxLogEntryType, WalletBackend};
use mwc_wallet_util::mwc_core::core::{Transaction, ValidatedCommitment};
use mwc_wallet_util::mwc_crates::secp::pedersen::Commitment;
use mwc_wallet_util::mwc_crates::secp::{ContextFlag, Secp256k1};
use mwc_wallet_util::mwc_crates::uuid::Uuid;
use mwc_wallet_util::mwc_keychain::{ExtKeychain, Keychain};
use mwc_wallet_util::mwc_store::{to_key_u64, u64_to_key};
use std::collections::HashSet;

#[test]
fn open_migrates_once_and_rolls_back_an_interrupted_build() -> Result<(), Error> {
	let dir = TestWalletDir::new()?;
	let wallet = test_wallet(&dir)?;
	let parent = wallet.parent_key_id();
	let other = ExtKeychain::derive_key_id(2, 1, 0, 0, 0)?;
	let id = Uuid::new_v4();
	let stale = Uuid::new_v4();
	let mut sent = TxLogEntry::new(parent.clone(), TxLogEntryType::TxSent, 7);
	let mut received = TxLogEntry::new(other.clone(), TxLogEntryType::TxReceived, 7);
	sent.tx_slate_id = Some(id);
	received.tx_slate_id = Some(id);
	let live_key = to_key_u64(TX_LOG_ENTRY_PREFIX, parent.to_bytes(), 7)?;
	let archived_key = to_key_u64(TX_ARCHIVE_LOG_ENTRY_PREFIX, other.to_bytes(), 7)?;
	let flag = u64_to_key(FLAGS, FLAG_TX_UUID_INDEX_MIGRATED)?;
	// Simulate an old wallet, which only wrote primary keys.
	{
		let db = wallet.db.batch_write()?;
		db.delete(&flag)?;
		db.put_ser(&live_key, &sent)?;
		db.put_ser(&archived_key, &received)?;
		let no_uuid = TxLogEntry::new(parent.clone(), TxLogEntryType::ConfirmedCoinbase, 8);
		db.put_ser(
			&to_key_u64(TX_LOG_ENTRY_PREFIX, parent.to_bytes(), 8)?,
			&no_uuid,
		)?;
		db.commit()?;
	}
	// Interrupt the initial migration after both mappings have been built.
	{
		let db = wallet.db.batch_write()?;
		initialize_tx_uuid_index(&db)?;
		assert_eq!(lookup_tx_logs_by_slate_id(&db, &id)?.len(), 2);
		assert!(db.exists(&flag)?);
	}
	{
		let db = wallet.db.batch_read()?;
		assert!(!db.exists(&flag)?);
		assert!(!db.exists(&tx_uuid_index_key(&id, &live_key))?);
		assert!(!db.exists(&tx_uuid_index_key(&id, &archived_key))?);
	}
	drop(wallet);

	let wallet = test_wallet(&dir)?;
	let found = wallet.tx_log_by_slate_id(&id)?;
	assert_eq!(found.len(), 2);
	assert_eq!(found[0].parent_key_id, parent);
	assert_eq!(found[1].parent_key_id, other);
	assert_eq!(found[0].tx_type, TxLogEntryType::TxSent);
	assert_eq!(found[1].tx_type, TxLogEntryType::TxReceived);
	// An unmarked legacy database can contain a partial index.
	{
		let db = wallet.db.batch_write()?;
		db.delete(&flag)?;
		db.delete(&tx_uuid_index_key(&id, &live_key))?;
		db.put(&tx_uuid_index_key(&stale, &live_key), &[])?;
		db.put(&tx_uuid_index_key(&id, &archived_key), b"unexpected value")?;
		db.commit()?;
	}
	drop(wallet);

	for _ in 0..2 {
		let wallet = test_wallet(&dir)?;
		assert_eq!(wallet.tx_log_by_slate_id(&id)?.len(), 2);
		assert!(wallet.tx_log_by_slate_id(&stale)?.is_empty());
		assert_eq!(wallet.tx_log_iter()?.count(), 2);
		assert_eq!(wallet.tx_log_archive_iter()?.count(), 1);
		let db = wallet.db.batch_read()?;
		assert_eq!(db.iter(&[TX_UUID_PREFIX], |_, _| Ok(()))?.count(), 2);
	}
	Ok(())
}

#[test]
fn startup_rejects_damaged_uuid_indexes_without_repairing_them() -> Result<(), Error> {
	for damage in [
		"missing active",
		"missing archived",
		"wrong UUID",
		"wrong namespace",
		"extra entry",
		"nonempty value",
		"malformed key",
		"corrupt log",
		"wrong transaction ID",
		"invalid flag",
	] {
		let dir = TestWalletDir::new()?;
		let mut wallet = test_wallet(&dir)?;
		let parent = wallet.parent_key_id();
		let id = Uuid::new_v4();
		let mut sent = TxLogEntry::new(parent.clone(), TxLogEntryType::TxSent, 1);
		sent.tx_slate_id = Some(id);
		sent.confirmed = true;
		let mut received = TxLogEntry::new(parent.clone(), TxLogEntryType::TxReceived, 2);
		received.tx_slate_id = Some(id);
		received.confirmed = true;
		{
			let mut batch = wallet.batch_no_mask()?;
			batch.save_tx_log_entry(sent.clone(), &parent)?;
			batch.save_tx_log_entry(received.clone(), &parent)?;
			batch.archive_transaction(&received)?;
			batch.commit()?;
		}
		let active = to_key_u64(TX_LOG_ENTRY_PREFIX, parent.to_bytes(), 1)?;
		let archived = to_key_u64(TX_ARCHIVE_LOG_ENTRY_PREFIX, parent.to_bytes(), 2)?;
		let key = tx_uuid_index_key(&id, &active);
		let archive_key = tx_uuid_index_key(&id, &archived);
		{
			let db = wallet.db.batch_write()?;
			match damage {
				"missing active" => db.delete(&key)?,
				"missing archived" => db.delete(&archive_key)?,
				"wrong UUID" => {
					db.delete(&key)?;
					db.put(&tx_uuid_index_key(&Uuid::new_v4(), &active), &[])?;
				}
				"wrong namespace" => {
					db.delete(&archive_key)?;
					let mut wrong = archived.clone();
					wrong[0] = TX_LOG_ENTRY_PREFIX;
					db.put(&tx_uuid_index_key(&id, &wrong), &[])?;
				}
				"extra entry" => db.put(&tx_uuid_index_key(&Uuid::new_v4(), &active), &[])?,
				"nonempty value" => db.put(&archive_key, b"unexpected")?,
				"malformed key" => db.put(&[TX_UUID_PREFIX], &[])?,
				"corrupt log" => db.put(&archived, b"invalid transaction")?,
				"wrong transaction ID" => db.put_ser(&archived, &sent)?,
				"invalid flag" => {
					db.put_ser(&u64_to_key(FLAGS, FLAG_TX_UUID_INDEX_MIGRATED)?, &0u64)?
				}
				_ => unreachable!(),
			}
			db.commit()?;
		}
		drop(wallet);
		// The second open must also fail. The first must leave the evidence intact.
		for _ in 0..2 {
			assert!(
				matches!(test_wallet(&dir), Err(Error::TransactionIndex(_))),
				"{damage}"
			);
		}
	}
	Ok(())
}

#[test]
fn migration_rejects_corrupt_primary_rows_without_partial_results() -> Result<(), Error> {
	let dir = TestWalletDir::new()?;
	let wallet = test_wallet(&dir)?;
	let parent = wallet.parent_key_id();
	let id = Uuid::new_v4();
	let mut tx = TxLogEntry::new(parent.clone(), TxLogEntryType::TxSent, 1);
	tx.tx_slate_id = Some(id);
	let key = to_key_u64(TX_LOG_ENTRY_PREFIX, parent.to_bytes(), 1)?;
	let bad_key = to_key_u64(TX_ARCHIVE_LOG_ENTRY_PREFIX, parent.to_bytes(), 2)?;
	let flag = u64_to_key(FLAGS, FLAG_TX_UUID_INDEX_MIGRATED)?;
	{
		let db = wallet.db.batch_write()?;
		db.delete(&flag)?;
		db.put_ser(&key, &tx)?;
		db.put(&bad_key, b"corrupt")?;
		db.commit()?;
	}
	{
		let db = wallet.db.batch_write()?;
		assert!(initialize_tx_uuid_index(&db).is_err());
	}
	{
		let db = wallet.db.batch_read()?;
		assert!(!db.exists(&flag)?);
		assert!(!db.exists(&tx_uuid_index_key(&id, &key))?);
	}
	drop(wallet);
	assert!(test_wallet(&dir).is_err());
	Ok(())
}

#[test]
fn private_context_alone_reserves_uuid_across_reopen_and_deferred_writes() -> Result<(), Error> {
	let dir = TestWalletDir::new()?;
	let wallet = test_wallet(&dir)?;
	let id = Uuid::new_v4();
	let secp = Secp256k1::with_caps(ContextFlag::Commit)?;
	assert!(!wallet.is_slate_id_used(&id)?);
	// No valid context value is needed to check ownership of a key.
	for participant in [0, 1] {
		let db = wallet.db.batch_write()?;
		let key = to_key_u64(PRIVATE_TX_CONTEXT_PREFIX, id.as_bytes(), participant)?;
		db.put(&key, b"unreadable context")?;
		db.commit()?;
		assert!(wallet.is_slate_id_used(&id)?);
		if participant == 0 {
			let db = wallet.db.batch_write()?;
			db.delete(&key)?;
			db.commit()?;
			assert!(!wallet.is_slate_id_used(&id)?);
		}
	}
	drop(wallet);
	let mut wallet = test_wallet(&dir)?;
	assert!(wallet.is_slate_id_used(&id)?);
	assert!(!wallet.is_slate_id_used(&Uuid::new_v4())?);
	assert!(wallet.tx_log_by_slate_id(&id)?.is_empty());
	let parent = wallet.parent_key_id();
	{
		let mut batch = wallet.batch_no_mask()?;
		assert!(batch.is_slate_id_used(&id)?);
		for kind in [TxLogEntryType::TxSent, TxLogEntryType::TxReceived] {
			let mut entry = TxLogEntry::new(parent.clone(), kind, 0);
			entry.tx_slate_id = Some(id);
			let mut session = TxSession::new();
			session.set_tx_log_entry(entry);
			assert!(matches!(
				session.save_tx_data_into_batch(&mut *batch, &secp, &id),
				Err(Error::TransactionAlreadyReceived(_))
			));
		}
		assert!(batch.tx_log_by_slate_id(&id)?.is_empty());
		batch.delete_private_context(id.as_bytes(), 1)?;
		assert!(!batch.is_slate_id_used(&id)?);
		// Roll back the removal.
	}
	assert!(wallet.is_slate_id_used(&id)?);
	Ok(())
}

#[test]
fn uuid_changes_archival_deletion_and_rollback_follow_the_primary_row() -> Result<(), Error> {
	let dir = TestWalletDir::new()?;
	let mut wallet = test_wallet(&dir)?;
	let parent = wallet.parent_key_id();
	let first = Uuid::new_v4();
	let second = Uuid::new_v4();
	let mut entry = TxLogEntry::new(parent.clone(), TxLogEntryType::TxSent, 42);
	{
		let mut batch = wallet.batch_no_mask()?;
		batch.save_tx_log_entry(entry.clone(), &parent)?;
		entry.tx_slate_id = Some(first);
		batch.save_tx_log_entry(entry.clone(), &parent)?;
		assert!(batch.is_slate_id_used(&first)?);
		assert_eq!(batch.tx_log_by_slate_id(&first)?.len(), 1);
		entry.tx_slate_id = Some(second);
		batch.save_tx_log_entry(entry.clone(), &parent)?;
		assert!(!batch.is_slate_id_used(&first)?);
		assert!(batch.is_slate_id_used(&second)?);
		assert!(batch.tx_log_by_slate_id(&first)?.is_empty());
		assert_eq!(batch.tx_log_by_slate_id(&second)?.len(), 1);
		batch.commit()?;
	}
	assert!(wallet.tx_log_by_slate_id(&first)?.is_empty());
	assert_eq!(wallet.tx_log_by_slate_id(&second)?.len(), 1);
	{
		let mut batch = wallet.batch_no_mask()?;
		entry.tx_slate_id = None;
		batch.save_tx_log_entry(entry.clone(), &parent)?;
		assert!(batch.tx_log_by_slate_id(&second)?.is_empty());
		// Abandon the change.
	}
	assert_eq!(wallet.tx_log_by_slate_id(&second)?.len(), 1);
	{
		let mut batch = wallet.batch_no_mask()?;
		entry.tx_slate_id = Some(first);
		entry.confirmed = true;
		batch.archive_transaction(&entry)?;
		assert!(batch.is_slate_id_used(&first)?);
		assert!(!batch.is_slate_id_used(&second)?);
		assert!(batch.tx_log_by_slate_id(&second)?.is_empty());
		assert_eq!(batch.tx_log_by_slate_id(&first)?.len(), 1);
		batch.commit()?;
	}
	assert!(wallet.tx_log_by_slate_id(&second)?.is_empty());
	assert!(wallet.is_slate_id_used(&first)?);
	assert_eq!(wallet.tx_log_by_slate_id(&first)?.len(), 1);
	{
		let mut batch = wallet.batch_no_mask()?;
		entry.tx_slate_id = Some(second);
		batch.save_tx_log_entry(entry.clone(), &parent)?;
		assert!(!batch.is_slate_id_used(&first)?);
		assert_eq!(batch.tx_log_by_slate_id(&second)?.len(), 1);
		assert_eq!(batch.tx_log_iter()?.count(), 0);
		assert_eq!(batch.tx_log_archive_iter()?.count(), 1);
		// Drop the write and verify both the primary and its index rolled back.
	}
	assert_eq!(
		wallet.tx_log_by_id(&parent, 42)?.unwrap().tx_slate_id,
		Some(first)
	);
	assert!(!wallet.is_slate_id_used(&second)?);
	{
		let mut batch = wallet.batch_no_mask()?;
		batch.delete_tx_log_entry(42, &parent)?;
		assert!(!batch.is_slate_id_used(&first)?);
		assert!(batch.tx_log_by_slate_id(&first)?.is_empty());
		batch.commit()?;
	}
	assert!(wallet.tx_log_by_slate_id(&first)?.is_empty());
	assert!(!wallet.is_slate_id_used(&first)?);
	Ok(())
}

#[test]
fn cancellation_updates_reverted_entries_in_place_by_id_and_uuid() -> Result<(), Error> {
	let dir = TestWalletDir::new()?;
	let mut wallet = test_wallet(&dir)?;
	let secp = Secp256k1::with_caps(ContextFlag::Commit)?;
	wallet.set_keychain(
		&secp,
		Box::new(ExtKeychain::from_seed(&secp, &[42; 32], true)?),
		false,
		#[cfg(feature = "test-support")]
		false,
	)?;
	let parent = wallet.parent_key_id();
	for (id, archived, by_uuid) in [
		(1, false, false),
		(2, true, false),
		(3, false, true),
		(4, true, true),
	] {
		let uuid = Uuid::new_v4();
		let mut reverted = TxLogEntry::new(parent.clone(), TxLogEntryType::TxReverted, id);
		reverted.tx_slate_id = Some(uuid);
		{
			let mut batch = wallet.batch_no_mask()?;
			batch.save_tx_log_entry(reverted.clone(), &parent)?;
			if archived {
				batch.archive_transaction(&reverted)?;
			}
			batch.commit()?;
		}
		if by_uuid {
			tx::cancel_tx(&mut wallet, &secp, None, None, None, Some(uuid))?;
		} else {
			tx::cancel_tx(&mut wallet, &secp, None, Some(&parent), Some(id), None)?;
		}
		// Retrying by UUID must find the already cancelled entry, wherever it lives.
		tx::cancel_tx(&mut wallet, &secp, None, None, None, Some(uuid))?;
		let history = wallet.tx_log_by_slate_id(&uuid)?;
		assert_eq!(history.len(), 1);
		assert_eq!(history[0].id, id);
		assert_eq!(history[0].tx_type, TxLogEntryType::TxReceivedCancelled);
		assert!(wallet.tx_log_by_id(&parent, id)?.unwrap().is_cancelled());
		assert_eq!(wallet.tx_log_iter()?.any(|tx| tx.id == id), !archived);
		assert_eq!(
			wallet.tx_log_archive_iter()?.any(|tx| tx.id == id),
			archived
		);
	}
	Ok(())
}

#[test]
fn confirmed_send_blocks_cancellation_and_finalization_before_and_after_archiving()
-> Result<(), Error> {
	let dir = TestWalletDir::new()?;
	let mut wallet = test_wallet(&dir)?;
	let secp = Secp256k1::with_caps(ContextFlag::Commit)?;
	let parent = wallet.parent_key_id();
	let slate = Slate::blank(2, false)?;
	let id = slate.id;
	let mut sent = TxLogEntry::new(parent.clone(), TxLogEntryType::TxSent, 1);
	sent.tx_slate_id = Some(id);
	sent.confirmed = true;
	let mut received = TxLogEntry::new(parent.clone(), TxLogEntryType::TxReceived, 2);
	received.tx_slate_id = Some(id);
	{
		let mut batch = wallet.batch_no_mask()?;
		batch.save_tx_log_entry(sent.clone(), &parent)?;
		batch.save_tx_log_entry(received, &parent)?;
		batch.commit()?;
	}
	// Simulate inconsistent historical data. Moving a member into the
	// archive must never make a previously rejected cancellation succeed.
	for archived in [false, true] {
		if archived {
			let mut batch = wallet.batch_no_mask()?;
			batch.archive_transaction(&sent)?;
			batch.commit()?;
		}
		let entries = wallet.tx_log_by_slate_id(&id)?;
		assert_eq!(
			entries.iter().map(|tx| tx.id).collect::<Vec<u32>>(),
			vec![1, 2]
		);
		assert!(matches!(
			tx::cancel_tx(&mut wallet, &secp, None, None, None, Some(id)),
			Err(Error::TransactionNotCancellable(_))
		));
		assert!(matches!(
			tx::update_stored_tx(&mut wallet, &secp, None, &mut None, &slate, false),
			Err(Error::SlateValidation(_))
		));
		assert!(wallet.tx_log_by_id(&parent, 1)?.unwrap().confirmed);
		assert_eq!(
			wallet.tx_log_by_id(&parent, 2)?.unwrap().tx_type,
			TxLogEntryType::TxReceived
		);
	}
	Ok(())
}

#[test]
fn prefix_lookup_skips_unrelated_rows_and_rejects_inconsistent_entries() -> Result<(), Error> {
	let dir = TestWalletDir::new()?;
	let mut wallet = test_wallet(&dir)?;
	let parent = wallet.parent_key_id();
	let id = Uuid::new_v4();
	let mut entry = TxLogEntry::new(parent.clone(), TxLogEntryType::TxReceived, 4);
	entry.tx_slate_id = Some(id);
	{
		let mut batch = wallet.batch_no_mask()?;
		batch.save_tx_log_entry(entry.clone(), &parent)?;
		batch.commit()?;
	}
	let key = to_key_u64(TX_LOG_ENTRY_PREFIX, parent.to_bytes(), 4)?;
	let other = Uuid::new_v4();
	let dangling = Uuid::new_v4();
	{
		let db = wallet.db.batch_write()?;
		let bad = to_key_u64(TX_LOG_ENTRY_PREFIX, parent.to_bytes(), 5)?;
		db.put(&bad, b"unrelated corrupt transaction")?;
		db.put(&tx_uuid_index_key(&other, &key), &[])?;
		db.put(
			&tx_uuid_index_key(
				&dangling,
				&to_key_u64(TX_ARCHIVE_LOG_ENTRY_PREFIX, parent.to_bytes(), 4)?,
			),
			&[],
		)?;
		db.commit()?;
	}
	assert!(wallet.tx_log_iter().is_err());
	// Existence checks read only the index. A damaged reference still
	// reserves its UUID and the full lookup reports the inconsistency.
	assert!(wallet.is_slate_id_used(&other)?);
	assert!(wallet.is_slate_id_used(&dangling)?);
	assert_eq!(wallet.tx_log_by_slate_id(&id)?.len(), 1);
	assert!(wallet.tx_log_by_slate_id(&Uuid::new_v4())?.is_empty());
	assert!(wallet.tx_log_by_slate_id(&other).is_err());
	assert!(wallet.tx_log_by_slate_id(&dangling).is_err());
	{
		let db = wallet.db.batch_write()?;
		entry.id = 5;
		db.put_ser(&key, &entry)?;
		db.commit()?;
	}
	assert!(wallet.tx_log_by_slate_id(&id).is_err());
	Ok(())
}

#[test]
fn slate_lookup_reads_only_indexed_rows_and_propagates_target_errors() -> Result<(), Error> {
	let directory = TestWalletDir::new()?;
	let mut wallet = test_wallet(&directory)?;
	let parent = wallet.parent_key_id();
	let id = Uuid::new_v4();
	let key = to_key_u64(TX_LOG_ENTRY_PREFIX, parent.to_bytes(), 7)?;
	let mut sent = TxLogEntry::new(parent.clone(), TxLogEntryType::TxSent, 7);
	sent.tx_slate_id = Some(id);
	let lookup = |wallet: &mut LMDBBackend<'static, HTTPNodeClient, ExtKeychain>, id: Uuid| {
		updater::retrieve_txs(
			wallet,
			None,
			None,
			Some(id),
			None,
			Some(&parent),
			false,
			None,
			None,
			None,
		)
	};
	assert!(lookup(&mut wallet, id)?.is_empty());
	{
		let mut batch = wallet.batch_no_mask()?;
		batch.save_tx_log_entry(sent.clone(), &parent)?;
		batch.commit()?;
	}
	assert_eq!(lookup(&mut wallet, id)?.len(), 1);
	let replacement = Uuid::new_v4();
	sent.tx_slate_id = Some(replacement);
	{
		let mut batch = wallet.batch_no_mask()?;
		batch.save_tx_log_entry(sent, &parent)?;
		batch.commit()?;
	}
	assert!(lookup(&mut wallet, id)?.is_empty());
	assert_eq!(lookup(&mut wallet, replacement)?.len(), 1);
	{
		let batch = wallet.db.batch_write()?;
		let other_key = to_key_u64(TX_LOG_ENTRY_PREFIX, parent.to_bytes(), 8)?;
		batch.put(&other_key, b"invalid transaction record")?;
		batch.commit()?;
	}
	// Neither an index miss nor a hit should decode an unrelated row.
	assert!(lookup(&mut wallet, id)?.is_empty());
	assert_eq!(lookup(&mut wallet, replacement)?.len(), 1);
	assert!(wallet.tx_log_by_id(&parent, 7)?.is_some());
	assert!(wallet.tx_log_by_id(&parent, 8).is_err());
	{
		let batch = wallet.db.batch_write()?;
		batch.put(&key, b"invalid indexed transaction")?;
		batch.commit()?;
	}
	assert!(matches!(
		lookup(&mut wallet, replacement),
		Err(Error::Backend(_))
	));
	Ok(())
}

#[test]
fn slate_lookup_filters_account_and_status_across_both_logs() -> Result<(), Error> {
	let directory = TestWalletDir::new()?;
	let mut wallet = test_wallet(&directory)?;
	let parent = wallet.parent_key_id();
	let other = ExtKeychain::derive_key_id(2, 1, 0, 0, 0)?;
	let id = Uuid::new_v4();
	let mut sent = TxLogEntry::new(parent.clone(), TxLogEntryType::TxSent, 7);
	sent.tx_slate_id = Some(id);
	sent.confirmed = true;
	let mut received = TxLogEntry::new(other.clone(), TxLogEntryType::TxReceived, 7);
	received.tx_slate_id = Some(id);
	let mut archived = TxLogEntry::new(parent.clone(), TxLogEntryType::TxReverted, 8);
	archived.tx_slate_id = Some(id);
	{
		let mut batch = wallet.batch_no_mask()?;
		batch.save_tx_log_entry(sent, &parent)?;
		batch.save_tx_log_entry(received, &other)?;
		batch.save_tx_log_entry(archived.clone(), &parent)?;
		batch.archive_transaction(&archived)?;
		batch.commit()?;
	}
	let lookup = |wallet: &mut LMDBBackend<'static, HTTPNodeClient, ExtKeychain>,
	              outstanding_only: bool| {
		updater::retrieve_txs(
			wallet,
			None,
			None,
			Some(id),
			None,
			Some(&parent),
			outstanding_only,
			None,
			None,
			None,
		)
	};
	assert_eq!(wallet.tx_log_by_slate_id(&id)?.len(), 3);
	let history = lookup(&mut wallet, false)?;
	assert_eq!(history.len(), 2);
	assert!(history.iter().all(|tx| tx.parent_key_id == parent));
	assert!(history.iter().any(|tx| tx.id == 7));
	assert!(history.iter().any(|tx| tx.id == 8));
	let outstanding = lookup(&mut wallet, true)?;
	assert_eq!(outstanding.len(), 1);
	assert_eq!(outstanding[0].id, 8);

	// A display filter must use the record's date even when a direct lookup
	// finds it in the archive. Only the recent reverted entry is outstanding.
	for (tx_id, slate_id) in [(Some(8), None), (None, Some(id))] {
		let recent = updater::retrieve_txs(
			&mut wallet,
			None,
			tx_id,
			slate_id,
			None,
			Some(&parent),
			true,
			None,
			None,
			Some(10_000),
		)?;
		assert_eq!(recent.len(), 1);
		assert_eq!(recent[0].id, 8);
	}

	// Every row for this UUID must resolve before filtering the result.
	{
		let batch = wallet.db.batch_write()?;
		let archived_key = to_key_u64(TX_ARCHIVE_LOG_ENTRY_PREFIX, parent.to_bytes(), 8)?;
		batch.put(&archived_key, b"invalid archive")?;
		batch.commit()?;
	}
	assert!(lookup(&mut wallet, false).is_err());
	assert!(lookup(&mut wallet, true).is_err());
	Ok(())
}

#[test]
fn spend_index_refs_match_active_and_archived_keys() -> Result<(), Error> {
	let parent = ExtKeychain::derive_key_id(2, 1, 0, 0, 0)?;
	for id in [0, 0x0102_0304, u32::MAX] {
		let reference: [u8; TX_REF_LEN] = tx_ref(&parent, id);
		for prefix in [TX_LOG_ENTRY_PREFIX, TX_ARCHIVE_LOG_ENTRY_PREFIX] {
			let primary = to_key_u64(prefix, parent.to_bytes(), u64::from(id))?;
			assert_eq!(reference, &primary[2..]);
		}
	}
	Ok(())
}

#[test]
fn spend_index_tracks_cancelled_and_retried_sends_across_archive_moves() -> Result<(), Error> {
	let dir = TestWalletDir::new()?;
	let mut wallet = test_wallet(&dir)?;
	let parent = wallet.parent_key_id();
	// Well-encoded identifier, deliberately not a valid curve point.
	let mut bytes = [0xff; 33];
	bytes[0] = 8;
	let input = Commitment(bytes);
	let candidates = HashSet::from([input]);
	let mut sent = TxLogEntry::new(parent.clone(), TxLogEntryType::TxSent, 4);
	sent.input_commits.push(input);
	let key = spend_index_key(&input, &tx_ref(&parent, sent.id));
	{
		let mut batch = wallet.batch_no_mask()?;
		batch.save_tx_log_entry(sent.clone(), &parent)?;
	}
	assert!(!wallet.db.batch_read()?.exists(&key)?);
	{
		let mut batch = wallet.batch_no_mask()?;
		batch.save_tx_log_entry(sent.clone(), &parent)?;
		batch.commit()?;
	}
	assert_eq!(
		wallet.db.batch_read()?.get_with(&key, |_, v| Ok(v.len()))?,
		Some(0)
	);
	assert!(
		wallet
			.confirmed_spends(&candidates, &|_, _, _| None)?
			.is_empty()
	);
	sent.tx_type = TxLogEntryType::TxSentCancelled;
	{
		let mut batch = wallet.batch_no_mask()?;
		batch.save_tx_log_entry(sent.clone(), &parent)?;
		batch.commit()?;
	}
	// Kernel discovery can precede the scan's correction of a cancelled log.
	assert_eq!(
		wallet.confirmed_spends(&candidates, &|account, id, commit| {
			assert_eq!((account, id, commit), (&parent, sent.id, &input));
			Some(true)
		})?,
		candidates
	);
	{
		let mut batch = wallet.batch_no_mask()?;
		batch.archive_transaction(&sent)?;
		batch.commit()?;
	}
	assert!(
		wallet
			.confirmed_spends(&candidates, &|_, _, _| None)?
			.is_empty()
	);
	// Saving and archiving the same attempt must leave just one mapping.
	{
		let db = wallet.db.batch_read()?;
		let mut rows = db.iter(&[SPEND_INDEX_PREFIX], |k, _| Ok(k.to_vec()))?;
		assert_eq!(rows.next().transpose()?, Some(key.clone()));
		assert!(rows.next().is_none());
	}
	// The wallet can spend the unlocked output in a new transaction.
	let mut retry = TxLogEntry::new(parent.clone(), TxLogEntryType::TxSent, 5);
	retry.input_commits.push(input);
	retry.confirmed = true;
	{
		let mut batch = wallet.batch_no_mask()?;
		batch.save_tx_log_entry(retry.clone(), &parent)?;
		batch.commit()?;
	}
	// A reorg can remove the retry's kernel before its saved status changes.
	assert!(
		wallet
			.confirmed_spends(&candidates, &|account, id, _| {
				(account == &parent && id == retry.id).then_some(false)
			})?
			.is_empty()
	);
	assert_eq!(
		wallet.confirmed_spends(&candidates, &|_, _, _| None)?,
		candidates
	);
	{
		let mut batch = wallet.batch_no_mask()?;
		batch.archive_transaction(&retry)?;
		batch.commit()?;
	}
	drop(wallet);
	let mut wallet = test_wallet(&dir)?;
	assert!(wallet.db.batch_read()?.exists(&key)?);
	assert_eq!(
		wallet.confirmed_spends(&candidates, &|_, _, _| None)?,
		candidates
	);
	// Reopening the send returns it to the active scan.
	retry.confirmed = false;
	{
		let mut batch = wallet.batch_no_mask()?;
		batch.save_tx_log_entry(retry.clone(), &parent)?;
		batch.commit()?;
	}
	let retry_key = spend_index_key(&input, &tx_ref(&parent, retry.id));
	assert!(wallet.db.batch_read()?.exists(&retry_key)?);
	assert!(
		wallet
			.confirmed_spends(&candidates, &|_, _, _| None)?
			.is_empty()
	);
	Ok(())
}

#[test]
fn spend_index_migrates_only_logged_send_inputs() -> Result<(), Error> {
	let dir = TestWalletDir::new()?;
	let mut wallet = test_wallet(&dir)?;
	let parent = wallet.parent_key_id();
	let secp = Secp256k1::with_caps(ContextFlag::Commit)?;
	let logged = secp.commit_value(30)?;
	let archived_input = secp.commit_value(31)?;
	let file_only = secp.commit_value(42)?;
	let uuid = Uuid::new_v4();
	let mut legacy = TxLogEntry::new(parent.clone(), TxLogEntryType::TxSent, 1);
	legacy.tx_slate_id = Some(uuid);
	legacy.confirmed = true;
	legacy.num_inputs = 1;
	let mut received = TxLogEntry::new(parent.clone(), TxLogEntryType::TxReceived, 2);
	received.tx_slate_id = Some(uuid);
	received.confirmed = true;
	received.input_commits.push(file_only);
	let tx = Transaction::empty()
		.with_commit_input(0, ValidatedCommitment::new(&secp, file_only)?)
		.unwrap();
	{
		let mut batch = wallet.batch_no_mask()?;
		batch.save_tx_log_entry(legacy, &parent)?;
		batch.save_tx_log_entry(received, &parent)?;
		batch.store_tx(&uuid.to_string(), &tx)?;
		batch.commit()?;
	}
	// Seed both logs as they would exist before the spend index was introduced.
	let mut active = TxLogEntry::new(parent.clone(), TxLogEntryType::TxSent, 3);
	active.input_commits.push(logged);
	active.confirmed = true;
	let mut archived = TxLogEntry::new(parent.clone(), TxLogEntryType::TxSent, 4);
	archived.input_commits.push(archived_input);
	archived.confirmed = true;
	{
		let db = wallet.db.batch_write()?;
		db.delete(&u64_to_key(FLAGS, FLAG_SPEND_INDEX_MIGRATED)?)?;
		db.put_ser(
			&to_key_u64(TX_LOG_ENTRY_PREFIX, parent.to_bytes(), 3)?,
			&active,
		)?;
		db.put_ser(
			&to_key_u64(TX_ARCHIVE_LOG_ENTRY_PREFIX, parent.to_bytes(), 4)?,
			&archived,
		)?;
		db.commit()?;
	}
	drop(wallet);
	let wallet = test_wallet(&dir)?;
	let expected = HashSet::from([logged, archived_input]);
	let candidates = HashSet::from([logged, archived_input, file_only]);
	assert_eq!(
		wallet.confirmed_spends(&candidates, &|_, _, _| None)?,
		expected
	);
	let db = wallet.db.batch_read()?;
	for id in [1, 2] {
		assert!(!db.exists(&spend_index_key(&file_only, &tx_ref(&parent, id)))?);
	}
	Ok(())
}

#[test]
fn spend_index_reopen_does_not_decode_log_inputs() -> Result<(), Error> {
	let dir = TestWalletDir::new()?;
	let mut wallet = test_wallet(&dir)?;
	let parent = wallet.parent_key_id();
	let mut tx = TxLogEntry::new(parent.clone(), TxLogEntryType::TxSent, 5);
	tx.tx_slate_id = Some(Uuid::new_v4());
	tx.input_commits.push(Commitment([9; 33]));
	{
		let mut batch = wallet.batch_no_mask()?;
		batch.save_tx_log_entry(tx, &parent)?;
		batch.commit()?;
	}
	// Keep the JSON and identity valid but make the input list undecodable.
	// Only an explicit full transaction read should reach that field.
	let key = to_key_u64(TX_LOG_ENTRY_PREFIX, parent.to_bytes(), 5)?;
	{
		let db = wallet.db.batch_write()?;
		let mut value = db.get_with(&key, |_, data| Ok(data.to_vec()))?.unwrap();
		let field = b"\"input_commits\":[[9,9,";
		let start = value.windows(field.len()).position(|w| w == field).unwrap();
		// Join two digits into 999, outside the range of a commitment byte.
		value[start + field.len() - 3] = b'9';
		db.put(&key, &value)?;
		db.commit()?;
	}
	drop(wallet);
	let wallet = test_wallet(&dir)?;
	assert!(wallet.tx_log_by_id(&parent, 5).is_err());
	Ok(())
}

#[test]
fn spend_index_rejects_damage_on_every_open() -> Result<(), Error> {
	for damage in ["malformed", "nonempty value", "flag", "bad encoding"] {
		let dir = TestWalletDir::new()?;
		let mut wallet = test_wallet(&dir)?;
		let parent = wallet.parent_key_id();
		let input = Commitment([9; 33]);
		let mut tx = TxLogEntry::new(parent.clone(), TxLogEntryType::TxSent, 5);
		tx.input_commits.push(input);
		{
			let mut batch = wallet.batch_no_mask()?;
			batch.save_tx_log_entry(tx, &parent)?;
			batch.commit()?;
		}
		let reference = tx_ref(&parent, 5);
		let key = spend_index_key(&input, &reference);
		{
			let db = wallet.db.batch_write()?;
			match damage {
				"malformed" => db.put(b"s:broken", &[])?,
				"bad encoding" => {
					let invalid = spend_index_key(&Commitment([0; 33]), &reference);
					db.delete(&key)?;
					db.put(&invalid, &[])?;
				}
				"nonempty value" => db.put(&key, b"bad!")?,
				"flag" => db.put_ser(&u64_to_key(FLAGS, FLAG_SPEND_INDEX_MIGRATED)?, &0u64)?,
				_ => unreachable!(),
			}
			db.commit()?;
		}
		drop(wallet);
		for _ in 0..2 {
			assert!(
				matches!(test_wallet(&dir), Err(Error::SpendIndex(_))),
				"{damage}"
			);
		}
	}
	Ok(())
}

#[test]
fn spend_index_uses_only_the_send_log_on_normal_writes() -> Result<(), Error> {
	let dir = TestWalletDir::new()?;
	let mut wallet = test_wallet(&dir)?;
	let parent = wallet.parent_key_id();
	let secp = Secp256k1::with_caps(ContextFlag::Commit)?;
	let uuid = Uuid::new_v4();
	let logged = secp.commit_value(1)?;
	let foreign = ValidatedCommitment::new(&secp, secp.commit_value(2)?)?;
	let tx = Transaction::empty().with_commit_input(0, foreign).unwrap();
	let mut sent = TxLogEntry::new(parent.clone(), TxLogEntryType::TxSent, 1);
	sent.tx_slate_id = Some(uuid);
	let mut received = TxLogEntry::new(parent.clone(), TxLogEntryType::TxReceived, 2);
	received.tx_slate_id = Some(uuid);
	received.input_commits.push(foreign.commitment());

	// Saving a log must not read an existing file. A late lock adds inputs later.
	let file = std::path::Path::new(&wallet.data_file_dir)
		.join(super::TX_SAVE_DIR)
		.join(format!("{}.mwctx", uuid));
	std::fs::write(file, b"bad")?;
	{
		let mut batch = wallet.batch_no_mask()?;
		batch.save_tx_log_entry(sent.clone(), &parent)?;
		batch.save_tx_log_entry(received, &parent)?;
		sent.num_inputs = 1;
		sent.input_commits.push(logged);
		batch.save_tx_log_entry(sent.clone(), &parent)?;
		batch.store_tx(&uuid.to_string(), &tx)?;
		batch.commit()?;
	}
	let db = wallet.db.batch_read()?;
	let mut rows = db.iter(&[SPEND_INDEX_PREFIX], |key, _| Ok(key.to_vec()))?;
	assert_eq!(
		rows.next().transpose()?,
		Some(spend_index_key(&logged, &tx_ref(&parent, sent.id)))
	);
	assert!(rows.next().is_none());
	Ok(())
}

#[test]
fn spend_index_accepts_extra_history_but_does_not_confirm_replaced_inputs() -> Result<(), Error> {
	let dir = TestWalletDir::new()?;
	let mut wallet = test_wallet(&dir)?;
	let parent = wallet.parent_key_id();
	let old = Commitment([8; 33]);
	let new = Commitment([9; 33]);
	let mut entry = TxLogEntry::new(parent.clone(), TxLogEntryType::TxSent, 2);
	{
		let mut batch = wallet.batch_no_mask()?;
		entry.input_commits = vec![old];
		batch.save_tx_log_entry(entry.clone(), &parent)?;
		entry.input_commits = vec![new];
		entry.confirmed = true;
		batch.save_tx_log_entry(entry.clone(), &parent)?;
		batch.archive_transaction(&entry)?;
		batch.commit()?;
	}
	drop(wallet);
	let wallet = test_wallet(&dir)?;
	let current = HashSet::from([new]);
	assert_eq!(wallet.confirmed_spends(&current, &|_, _, _| None)?, current);
	assert!(matches!(
		wallet.confirmed_spends(&HashSet::from([old]), &|_, _, _| None),
		Err(Error::SpendIndex(_))
	));
	Ok(())
}
