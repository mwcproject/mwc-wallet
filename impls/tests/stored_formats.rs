// Copyright 2026 The MWC Developers
// Licensed under the Apache License, Version 2.0.

//! Offline compatibility checks for saved transactions.
#![cfg(feature = "test-support")]

use mwc_wallet_impls::{HTTPNodeClient, LMDBBackend};
use mwc_wallet_libwallet::WalletBackend;
use mwc_wallet_util::mwc_core::core::{
	Inputs, KernelFeatures, OutputFeatures, Transaction, TxKernel, Weighting,
};
use mwc_wallet_util::mwc_core::libtx::{build, proof::ProofBuilder};
use mwc_wallet_util::mwc_core::{global, ser};
use mwc_wallet_util::mwc_crates::secp::{AggSigSignature, ContextFlag, Secp256k1};
use mwc_wallet_util::mwc_crates::tempfile;
use mwc_wallet_util::mwc_keychain::{ExtKeychain, Keychain};
use mwc_wallet_util::mwc_util::ToHex;

fn completed_transaction(secp: &mut Secp256k1) -> Transaction {
	let kc = ExtKeychain::from_seed(secp, &[42u8; 32], false).unwrap();
	let builder = ProofBuilder::new(secp, &kc).unwrap();
	let id = |i| ExtKeychain::derive_key_id(3, 0, 0, i, 0).unwrap();
	build::transaction(
		0,
		secp,
		KernelFeatures::Plain {
			fee: 2u32.try_into().unwrap(),
		},
		&[
			build::feature_input(10, OutputFeatures::Plain, id(1)),
			build::feature_input(11, OutputFeatures::Coinbase, id(2)),
			build::height_tagged_output(19, id(3), 1),
		],
		&kc,
		&builder,
	)
	.unwrap()
}

#[test]
fn saved_transactions_preserve_kernel_state_and_protocol_encoding() {
	global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let directory = tempfile::tempdir().unwrap();
	let client = HTTPNodeClient::new(0, vec!["http://127.0.0.1:0".to_owned()], None).unwrap();
	let wallet = LMDBBackend::<HTTPNodeClient, ExtKeychain>::new(
		0,
		directory.path().to_str().unwrap(),
		client,
	)
	.unwrap();

	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let tx = completed_transaction(&mut secp);
	tx.validate(0, Weighting::AsTransaction, &mut secp).unwrap();
	let signed = tx.kernels()[0];
	let pending = TxKernel::with_features(signed.features).unwrap();
	let unsigned = TxKernel {
		excess_sig: AggSigSignature::blank(),
		..signed
	};

	for (stage, kernel, complete) in [
		("pending", pending, false),
		("unsigned", unsigned, false),
		("signed", signed, true),
	] {
		let item = tx.clone().replace_kernel(kernel);
		for version in [1, 2, 3] {
			let protocol = ser::ProtocolVersion(version);
			let bytes = ser::serialize_network_vec(0, &item, protocol, true).unwrap();
			let file = directory.path().join(format!("{stage}-v{version}.mwctx"));
			std::fs::write(&file, bytes.to_hex()).unwrap();
			let decoded = wallet
				.load_stored_tx(file.to_str().unwrap())
				.unwrap_or_else(|err| panic!("{stage} version {version} failed to load: {err}"));
			decoded.validate_read(0).unwrap();
			// Versions 1 and 2 retain the input features. Version 3 stores only commitments.
			assert_eq!(decoded.inputs().len(), 2);
			assert_eq!(
				matches!(decoded.inputs(), Inputs::CommitOnly(_)),
				version == 3
			);
			assert_eq!(decoded.kernels()[0].excess, kernel.excess);
			assert_eq!(decoded.kernels()[0].excess_sig, kernel.excess_sig);
			assert_eq!(decoded.outputs()[0].proof, item.outputs()[0].proof);
			let encoded = ser::serialize_network_vec(0, &decoded, protocol, true).unwrap();
			assert_eq!(encoded, bytes, "{stage} version {version} changed encoding");
			let mut trailing = bytes.clone();
			trailing.push(0);
			std::fs::write(&file, trailing.to_hex()).unwrap();
			assert!(wallet.load_stored_tx(file.to_str().unwrap()).is_err());

			let validation = decoded.validate(0, Weighting::AsTransaction, &mut secp);
			assert_eq!(
				validation.is_ok(),
				complete,
				"{stage} version {version} yielded {validation:?}"
			);
		}
	}
}
