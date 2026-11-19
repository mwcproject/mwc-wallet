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

use crate::mwc_wallet_calls::call_mwc_wallet_request;
use safer_ffi::prelude::*;
use std::ffi::{CStr, CString};

static FFI_ERROR_RESPONSE: &CStr =
	c"{\"success\":false,\"error\":\"Response contained an interior NUL byte\"}";

/// Process mwc-wallet related call.
/// Input: json stirng param
/// return: json string as a result. Call free_wallet_lib_string to release the memory
///
/// Wallet node-client messages use this local protocol (update both sides together):
///   {"wallet_node_protocol":1,"request":"<original JSON-RPC request>",
///   "expected_connection":null | {"node_index":0,"generation":"1"}}
/// `request` is a JSON string so the host can forward its contents unchanged,
/// without converting integer parameters. Only that string reaches the node.
/// Reply with normal JSON-RPC 2.0, echoing the request id; successful results
/// have {"result":{"Ok":value}} and errors use the JSON-RPC `error` field.
///
/// Handle `wallet_get_node_connection` locally: return the selected node_index
/// (0..255) and generation (canonical decimal u64 string). Increment generation
/// on every route or node-instance change, including A -> B -> A. Never reuse
/// a generation after exhaustion. Return an error if no node can be selected.
/// For `push_transaction`, require expected_connection to match the selected
/// route, holding the route mutex continuously through the comparison and send.
/// Reject a missing or stale binding before network I/O; Rust must run preflight
/// again. Do not automatically fail over while forwarding a bound submission.
#[ffi_export]
fn process_mwc_wallet_request(input: char_p::Ref<'_>) -> char_p::Box {
	let input = input.to_str();

	let response = call_mwc_wallet_request(input.to_string());
	let response = CString::new(response).unwrap_or_else(|_| FFI_ERROR_RESPONSE.to_owned());
	response.into()
}
