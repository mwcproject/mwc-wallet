// Copyright 2025 The MWC Developers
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

use crate::wallet_lock;
use mwc_wallet_libwallet::owner;
use mwc_wallet_impls::read_stored_tx;
use mwc_wallet_util::mwc_crates::dirs;
use std::fs::File;

pub fn post(context_id: u32, input_path: String, fluff: Option<bool>) -> Result<(), String> {
	let wallet = crate::mwc_wallet_calls::get_wallet_instance(context_id)?;

	#[cfg(not(target_os = "android"))]
	let home_dir = dirs::home_dir()
		.map(|p| p.to_str().map(|s| s.to_string()))
		.flatten()
		.unwrap_or("~".to_string());

	#[cfg(target_os = "android")]
	let home_dir = std::env::current_exe() //  dirs::home_dir()
		.map(|p| {
			let mut p = p.clone();
			p.pop();
			p.to_str().map(|s| s.to_string())
		})
		.flatten()
		.unwrap_or("~".to_string());

	let file = File::open(input_path.replace("~", &home_dir))
		.map_err(|e| format!("Unable to open {}, {}", input_path, e))?;
	let tx = read_stored_tx(file, context_id)
		.map_err(|e| format!("Unable to read transaction from {}, {}", input_path, e))?;

	let client = {
		wallet_lock!(wallet, w);
		w.w2n_client().clone()
	};
	owner::post_tx(context_id, &client, &tx, fluff.unwrap_or(false))
		.map_err(|e| format!("Unable to post transaction, {}", e))?;
	Ok(())
}
