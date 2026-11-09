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

//! High level JSON/HTTP client API

use crate::core::global;
use crate::util::to_base64;
use mwc_wallet_util::mwc_util;
use reqwest::header::{
	HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, CONNECTION, CONTENT_TYPE, USER_AGENT,
};
use reqwest::{ClientBuilder, Method, Proxy, RequestBuilder};
use serde::{Deserialize, Serialize};
use serde_json;
use std::net::SocketAddr;
use std::time::Duration;

/// Largest response body accepted from a node or a payment recipient.
/// The largest legitimate replies, output batches during a scan, are a few
/// MiB.
const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

/// Reads a response body as UTF-8, failing once it exceeds `limit` bytes
/// rather than buffering whatever the server sends.
async fn read_body(mut resp: reqwest::Response, limit: usize) -> Result<String, Error> {
	let too_large = || Error::ResponseError(format!("Response larger than {} bytes", limit));
	if let Some(len) = resp.content_length() {
		if len > limit as u64 {
			return Err(too_large());
		}
	}
	let mut body = Vec::new();
	while let Some(chunk) = resp
		.chunk()
		.await
		.map_err(|e| Error::ResponseError(format!("Cannot get response: {}", e)))?
	{
		if body.len() + chunk.len() > limit {
			return Err(too_large());
		}
		body.extend_from_slice(&chunk);
	}
	String::from_utf8(body).map_err(|_| Error::ResponseError("Response is not UTF-8".into()))
}

#[derive(Clone, Eq, thiserror::Error, PartialEq, Debug)]
pub enum Error {
	#[error("Internal error: {0}")]
	Internal(String),
	#[error("Request error: {0}")]
	RequestError(String),
	#[error("ResponseError error: {0}")]
	ResponseError(String),
}

#[derive(Clone)]
pub struct Client {
	context_id: u32,
	client: reqwest::Client,
}

impl Client {
	/// New client
	pub fn new(context_id: u32) -> Result<Self, Error> {
		Self::build(context_id, None)
	}

	fn build(context_id: u32, socks_proxy_addr: Option<SocketAddr>) -> Result<Self, Error> {
		let mut headers = HeaderMap::new();
		headers.insert(USER_AGENT, HeaderValue::from_static("mwc-client"));
		headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
		headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

		headers.insert(CONNECTION, HeaderValue::from_static("keep-alive"));

		let timeout;
		let connect_timeout;

		if socks_proxy_addr.is_none() {
			#[cfg(not(target_os = "android"))]
			{
				connect_timeout = 15;
				timeout = 40;
			}

			#[cfg(target_os = "android")]
			{
				// For android timeouts need to be longer because we already experiencing some connection issues.
				connect_timeout = 30;
				timeout = 50;
			}
		} else {
			connect_timeout = 60;
			timeout = 180;
		}

		// A JSON-RPC endpoint has no reason to redirect. Following one would
		// let a node or a payment recipient send the wallet's request (its
		// output commitments, a slate) to any origin the device can reach.
		let mut builder = ClientBuilder::new()
			.connect_timeout(Duration::from_secs(connect_timeout))
			.timeout(Duration::from_secs(timeout))
			.use_rustls_tls()
			.redirect(reqwest::redirect::Policy::none())
			.default_headers(headers);

		if let Some(s) = socks_proxy_addr {
			let proxy = Proxy::all(&format!("socks5h://{}:{}", s.ip(), s.port()))
				.map_err(|e| Error::Internal(format!("Unable to create proxy: {}", e)))?;
			builder = builder.proxy(proxy);
		}

		let client = builder
			.build()
			.map_err(|e| Error::Internal(format!("Unable to build client: {}", e)))?;

		Ok(Client { context_id, client })
	}

	/// Helper function to easily issue a HTTP GET request against a given URL that
	/// returns a JSON object. Handles request building, JSON deserialization and
	/// response code checking.
	pub fn get<'a, T>(&self, url: &'a str, api_secret: &Option<String>) -> Result<T, Error>
	where
		for<'de> T: Deserialize<'de>,
	{
		self.handle_request(self.build_request(url, Method::GET, None, api_secret, None)?)
	}

	/// Helper function to easily issue an async HTTP GET request against a given
	/// URL that returns a future. Handles request building, JSON deserialization
	/// and response code checking.
	pub async fn _get_async<'a, T>(
		&self,
		url: &'a str,
		api_secret: &Option<String>,
	) -> Result<T, Error>
	where
		for<'de> T: Deserialize<'de> + Send + 'static,
	{
		self.handle_request_async(self.build_request(url, Method::GET, None, api_secret, None)?)
			.await
	}

	/// Helper function to easily issue a HTTP GET request
	/// on a given URL that returns nothing. Handles request
	/// building and response code checking.
	pub fn _get_no_ret(&self, url: &str, api_secret: &Option<String>) -> Result<(), Error> {
		let req = self.build_request(url, Method::GET, None, api_secret, None)?;
		self.send_request(req)?;
		Ok(())
	}

	/// Helper function to easily issue a HTTP POST request with the provided JSON
	/// object as body on a given URL that returns a JSON object. Handles request
	/// building, JSON serialization and deserialization, and response code
	/// checking.
	pub fn post<IN, OUT>(
		&self,
		url: &str,
		api_secret: &Option<String>,
		input: &IN,
	) -> Result<OUT, Error>
	where
		IN: Serialize,
		for<'de> OUT: Deserialize<'de>,
	{
		let req = self.create_post_request(url, None, api_secret, input)?;
		self.handle_request(req)
	}

	/// Helper function to easily issue an async HTTP POST request with the
	/// provided JSON object as body on a given URL that returns a future. Handles
	/// request building, JSON serialization and deserialization, and response code
	/// checking.
	pub async fn post_async<IN, OUT>(
		&self,
		url: &str,
		api_secret: &Option<String>,
		input: &IN,
	) -> Result<OUT, Error>
	where
		IN: Serialize,
		OUT: Send + 'static,
		for<'de> OUT: Deserialize<'de>,
	{
		self.handle_request_async(self.create_post_request(url, None, api_secret, input)?)
			.await
	}

	/// Helper function to easily issue a HTTP POST request with the provided JSON
	/// object as body on a given URL that returns nothing. Handles request
	/// building, JSON serialization, and response code
	/// checking.
	pub fn _post_no_ret<IN>(
		&self,
		url: &str,
		api_secret: &Option<String>,
		input: &IN,
	) -> Result<(), Error>
	where
		IN: Serialize,
	{
		let req = self.create_post_request(url, None, api_secret, input)?;
		self.send_request(req)?;
		Ok(())
	}

	/// Helper function to easily issue an async HTTP POST request with the
	/// provided JSON object as body on a given URL that returns a future. Handles
	/// request building, JSON serialization and deserialization, and response code
	/// checking.
	pub async fn _post_no_ret_async<IN>(
		&self,
		url: &str,
		api_secret: &Option<String>,
		input: &IN,
	) -> Result<(), Error>
	where
		IN: Serialize,
	{
		self.send_request_async(self.create_post_request(url, None, api_secret, input)?)
			.await?;
		Ok(())
	}

	fn build_request(
		&self,
		url: &str,
		method: Method,
		basic_auth_key: Option<String>, // In Node will be generated. Specify None if talk to the Node. Another wallet wants 'mwc'
		api_secret: &Option<String>,
		body: Option<String>,
	) -> Result<RequestBuilder, Error> {
		let basic_auth_key = basic_auth_key.unwrap_or(if global::is_mainnet(self.context_id) {
			"mwcmain".to_string()
		} else if global::is_floonet(self.context_id) {
			"mwcfloo".to_string()
		} else {
			"mwc".to_string()
		});

		self.build_request_ex(
			url,
			method,
			api_secret,
			Some(basic_auth_key.to_string()),
			body,
		)
	}

	fn build_request_ex(
		&self,
		url: &str,
		method: Method,
		api_secret: &Option<String>,
		basic_auth_key: Option<String>,
		body: Option<String>,
	) -> Result<RequestBuilder, Error> {
		let mut builder = self.client.request(method, url);

		if basic_auth_key.is_some() && api_secret.is_some() {
			let auth_key = format!(
				"{}:{}",
				basic_auth_key.unwrap(),
				api_secret.clone().unwrap()
			);
			let base64_key = to_base64(&auth_key);
			let basic_auth = format!("Basic {}", base64_key);
			builder = builder.header(AUTHORIZATION, basic_auth);
		}

		if let Some(body) = body {
			builder = builder.body(body);
		}
		Ok(builder)
	}

	pub fn create_post_request<IN>(
		&self,
		url: &str,
		basic_auth_key: Option<String>, // Specify None if talk to the Node. Another wallet wants 'mwc'
		api_secret: &Option<String>,
		input: &IN,
	) -> Result<RequestBuilder, Error>
	where
		IN: Serialize,
	{
		let json = serde_json::to_string(input)
			.map_err(|e| Error::Internal(format!("Could not serialize data to JSON, {}", e)))?;
		self.build_request(url, Method::POST, basic_auth_key, api_secret, Some(json))
	}

	pub fn _create_post_request_ex<IN>(
		&self,
		url: &str,
		api_secret: &Option<String>,
		basic_auth_key: Option<String>,
		input: &IN,
	) -> Result<RequestBuilder, Error>
	where
		IN: Serialize,
	{
		let json = serde_json::to_string(input)
			.map_err(|e| Error::Internal(format!("Could not serialize data to JSON, {}", e)))?;
		self.build_request_ex(url, Method::POST, api_secret, basic_auth_key, Some(json))
	}

	fn handle_request<T>(&self, req: RequestBuilder) -> Result<T, Error>
	where
		for<'de> T: Deserialize<'de>,
	{
		let data = self.send_request(req)?;
		if data.is_empty() {
			return Err(Error::ResponseError(format!(
				"Access denied, foreign_api_secret is invalid or not set"
			)));
		}
		serde_json::from_str(&data)
			.map_err(|e| Error::ResponseError(format!("Cannot parse response {}, {}", data, e)))
	}

	async fn handle_request_async<T>(&self, req: RequestBuilder) -> Result<T, Error>
	where
		for<'de> T: Deserialize<'de> + Send + 'static,
	{
		let data = self.send_request_async(req).await?;
		if data.is_empty() {
			return Err(Error::ResponseError(format!(
				"Access denied, foreign_api_secret is invalid or not set"
			)));
		}
		let ser = serde_json::from_str(&data)
			.map_err(|e| Error::ResponseError(format!("Cannot parse response {}, {}", data, e)))?;
		Ok(ser)
	}

	async fn send_request_async(&self, req: RequestBuilder) -> Result<String, Error> {
		let resp = req
			.send()
			.await
			.map_err(|e| Error::RequestError(format!("Cannot make request: {}", e)))?;
		if resp.status().is_redirection() {
			return Err(Error::RequestError(format!(
				"Redirect response not followed, HTTP code: {}",
				resp.status()
			)));
		}
		if resp.status().is_client_error() {
			return Err(Error::RequestError(format!(
				"Get error response, HTTP error code: {}",
				resp.status()
			)));
		}
		read_body(resp, MAX_RESPONSE_BYTES).await
	}

	pub fn send_request(&self, req: RequestBuilder) -> Result<String, Error> {
		// This client is currently used both outside and inside of a tokio runtime
		// context. In the latter case we are not allowed to do a blocking call to
		// our global runtime, which unfortunately means we have to spawn a new thread
		mwc_util::run_global_async_block(self.send_request_async(req))
	}
}

#[cfg(test)]
mod body_limit_tests {
	use super::*;
	use std::io::{BufRead, BufReader, Write};
	use std::net::TcpListener;

	/// Serves one response made of `head` followed by `body_len` spaces.
	fn serve_once(head: String, body_len: usize) -> String {
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			let (mut stream, _) = listener.accept().unwrap();
			let mut reader = BufReader::new(stream.try_clone().unwrap());
			let mut line = String::new();
			while reader.read_line(&mut line).unwrap_or(0) > 0 {
				if line == "\r\n" {
					break;
				}
				line.clear();
			}
			let _ = stream.write_all(head.as_bytes());
			let block = vec![b' '; 4096];
			let mut left = body_len;
			while left > 0 {
				let n = left.min(block.len());
				if stream.write_all(&block[..n]).is_err() {
					return;
				}
				left -= n;
			}
		});
		url
	}

	fn body_of(url: &str, limit: usize) -> Result<String, Error> {
		let url = url.to_owned();
		mwc_util::run_global_async_block(async move {
			let resp = reqwest::Client::builder()
				.no_proxy()
				.build()
				.unwrap()
				.get(&url)
				.send()
				.await
				.unwrap();
			read_body(resp, limit).await
		})
	}

	#[test]
	fn response_size_limit() {
		let limit = 64 * 1024;

		// Declared length over the limit.
		let url = serve_once(
			format!(
				"HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
				limit + 1
			),
			limit + 1,
		);
		assert!(body_of(&url, limit).is_err());

		// No declared length; the body runs past the limit.
		let url = serve_once(
			"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_string(),
			limit * 4,
		);
		assert!(body_of(&url, limit).is_err());

		// Exactly the limit is accepted.
		let url = serve_once(
			format!(
				"HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
				limit
			),
			limit,
		);
		assert_eq!(body_of(&url, limit).unwrap().len(), limit);
	}

	/// A redirect is reported as an error and never followed: the target
	/// must not see a request.
	#[test]
	fn redirects_are_not_followed() {
		crate::core::global::set_local_chain_type(
			crate::core::global::ChainTypes::AutomatedTesting,
		);
		let client = Client::new(0).unwrap();
		let target = TcpListener::bind("127.0.0.1:0").unwrap();
		let target_url = format!("http://{}", target.local_addr().unwrap());
		let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
		let hits2 = hits.clone();
		std::thread::spawn(move || {
			while let Ok((mut stream, _)) = target.accept() {
				hits2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
				let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
			}
		});
		for status in [
			"301 Moved Permanently",
			"302 Found",
			"307 Temporary Redirect",
			"308 Permanent Redirect",
		] {
			let url = serve_once(
				format!(
					"HTTP/1.1 {}\r\nLocation: {}/v2/foreign\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
					status, target_url
				),
				0,
			);
			let res: Result<serde_json::Value, Error> =
				client.post(&url, &None, &serde_json::json!({"a": 1}));
			match res {
				Err(Error::RequestError(msg)) => assert!(msg.contains(status), "{}", msg),
				other => panic!("{}: unexpected result {:?}", status, other.map(|_| ())),
			}
		}
		assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
	}
}
