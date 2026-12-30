// Copyright 2026 The Mwc Developers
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

//! A wallet cannot pay its own compact invoice, even when Slatepack omits the output.

#![cfg(feature = "test-support")]

use mwc_wallet_impls::test_framework::{self, LocalWalletClient};
use mwc_wallet_libwallet::proof::proofaddress::ProvableAddress;
use mwc_wallet_libwallet::slatepack::SlatePurpose;
use mwc_wallet_libwallet::types::TxSession;
use mwc_wallet_libwallet::{
	Error, InitTxArgs, IssueInvoiceTxArgs, Slate, SlateVersion, Slatepacker, TxLogEntryType,
};
use mwc_wallet_util::mwc_core::core::Transaction;
use mwc_wallet_util::mwc_core::{self, global};
use mwc_wallet_util::mwc_crates::ed25519_dalek;
use mwc_wallet_util::mwc_crates::secp::{ContextFlag, Secp256k1};
use mwc_wallet_util::Mutex;
use std::{ops::DerefMut, sync::Arc};

#[macro_use]
mod common;

fn slatepack_round_trip(
	slate: Slate,
	purpose: SlatePurpose,
	secret: &ed25519_dalek::SigningKey,
	secp: &Secp256k1,
) -> Result<Slate, Error> {
	let public = ed25519_dalek::VerifyingKey::from(secret);
	let packed = Slatepacker::encrypt_to_send(
		0,
		slate,
		SlateVersion::SP,
		purpose,
		public,
		Some(public),
		secret,
		false,
		secp,
	)?;
	Ok(Slatepacker::decrypt_slatepack(0, packed.as_bytes(), secret, secp)?.slate)
}

#[test]
fn rejects_compact_self_invoice() -> Result<(), mwc_wallet_controller::Error> {
	let test_dir = "test_output/rejects_compact_self_invoice";
	common::setup(test_dir);
	global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
	let pool: Arc<Mutex<Vec<Transaction>>> = Arc::new(Mutex::new(Vec::new()));
	let mut proxy = common::create_wallet_proxy(test_dir.into(), pool.clone());
	let chain = proxy.chain.clone();
	create_wallet_and_add!(client, wallet, mask_i, test_dir, "wallet", None, &mut proxy, true);
	let mask = mask_i.as_ref();
	let handle = proxy.start();
	test_framework::award_blocks_to_wallet(
		&chain,
		wallet.clone(),
		mask,
		10,
		false,
		pool.lock().deref_mut(),
	)?;
	let secp = Secp256k1::with_caps(ContextFlag::Commit)?;
	let secret = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
	let public = ed25519_dalek::VerifyingKey::from(&secret);
	mwc_wallet_controller::controller::owner_single_use(
		Some(wallet.clone()),
		mask,
		None,
		|api, m| {
			let invoice = api.issue_invoice_tx(
				m,
				None,
				&IssueInvoiceTxArgs {
					amount: mwc_core::consensus::MWC_FIRST_GROUP_REWARD * 2,
					slatepack_recipient: Some(ProvableAddress::from_tor_pub_key(&public)?),
					message: Some("compact invoice issuer".to_owned()),
					..Default::default()
				},
			)?;
			assert!(invoice.compact_slate);
			let decoded = slatepack_round_trip(
				invoice.clone(),
				SlatePurpose::InvoiceInitial,
				&secret,
				&secp,
			)?;
			assert!(decoded.tx_or_err()?.outputs().is_empty());
			let args = InitTxArgs {
				amount: invoice.amount,
				minimum_confirmations: 2,
				..Default::default()
			};
			for request in [&invoice, &decoded] {
				for with_session in [false, true] {
					let mut payer = TxSession::new();
					assert!(matches!(
						api.process_invoice_tx(m, with_session.then_some(&mut payer), request, &args),
						Err(Error::TransactionAlreadyReceived(id)) if id == invoice.id.to_string()
					));
					assert!(payer.is_empty());
					assert!(payer.get_input_commits().is_empty());
				}
			}

			let (_, _, txs) = api.retrieve_txs(m, false, None, Some(invoice.id), None, None)?;
			assert_eq!(txs.len(), 1);
			assert_eq!(txs[0].tx_type, TxLogEntryType::TxReceived);
			wallet_inst!(wallet, w);
			assert!(matches!(
				w.get_private_context(&secp, m, invoice.id.as_bytes(), 1),
				Err(Error::PrivateContextNotFound(_))
			));
			Ok(())
		},
	)?;
	handle.stop()?;
	common::clean_output_dir(test_dir);
	Ok(())
}
