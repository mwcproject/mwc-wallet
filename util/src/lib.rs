// Copyright 2019 The Grin Developers
// Copyright 2024 The Mwc Developers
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

//! Utilities and re-exports

#![deny(non_upper_case_globals)]
#![deny(non_camel_case_types)]
#![deny(non_snake_case)]
#![deny(unused_mut)]
#![warn(missing_docs)]

pub mod file;
/// Helpers for serializing sensitive representations into zeroizing storage.
pub mod sensitive;

pub use mwc_api;
pub use mwc_chain;
pub use mwc_config;
pub use mwc_core;
pub use mwc_crates;
pub use mwc_keychain;
pub use mwc_node_lib;
pub use mwc_node_workflow;
pub use mwc_p2p;
/// Wallet-owned LMDB storage, independent of node storage.
pub mod mwc_store;
pub use mwc_util;

pub use mwc_bch;
pub use mwc_bitcoin;
pub use mwc_wagyu_ethereum;
pub use mwc_wagyu_model;
pub use mwc_web3;
//pub use mwc_zcash_primitives;
pub use bitcoin_hashes;

pub use mwc_crates::parking_lot::{Mutex, RecursiveRwLock};
