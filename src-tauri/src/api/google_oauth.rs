use std::sync::{Arc, Mutex};
use std::time::Duration;

use tauri::{AppHandle, Url, WebviewUrl, WebviewWindowBuilder, WindowEvent};
#[cfg(desktop)]
use tauri::Manager;
use tokio::sync::oneshot;

use crate::error::AppError;

const AUTH_ENDPOINT: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const CLIENT_ID: &str = "1036042917246-htcnf9mm3qnis86l47ngp0a9ncqsll7j.apps.googleusercontent.com";
const REDIRECT_URI: &str = "storagerelay://https/web.grindr.com?id=auth";
const RESULT_HOST: &str = "web.grindr.com";
const RESULT_PATH: &str = "/__open_grind_oauth__";
const WINDOW_LABEL: &str = "google-oauth";
// Match Open Grind's iOS/desktop Google sign-in WebView user agent.
const SIGN_IN_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15";

const RELAY: &str = include_str!("google_oauth_relay.js");

fn authorize_url(request_id: u32) -> Result<Url, AppError> {
	let redirect_uri = format!("{REDIRECT_URI}{request_id}");
	Url::parse_with_params(
		AUTH_ENDPOINT,
		[
			("client_id", CLIENT_ID),
			("response_type", "token"),
			("scope", "email profile"),
			("prompt", "select_account"),
			("include_granted_scopes", "true"),
			("enable_granular_consent", "true"),
			("gsiwebsdk", "3"),
			("service", "lso"),
			("o2v", "2"),
			("flowName", "GeneralOAuthFlow"),
			("redirect_uri", redirect_uri.as_str()),
		],
	)
	.map_err(|e| AppError::Auth(format!("Could not create Google sign-in URL: {e}")))
}

fn result_from_url(url: &Url, nonce: &str) -> Option<Result<String, String>> {
	if url.host_str() != Some(RESULT_HOST) || url.path() != RESULT_PATH {
		return None;
	}
	let mut matched_nonce = false;
	let mut result = None;
	for (key, value) in url.query_pairs() {
		match key.as_ref() {
			"nonce" => matched_nonce = value == nonce,
			"token" => result = Some(Ok(value.into_owned())),
			"error" => result = Some(Err(value.into_owned())),
			_ => {}
		}
	}
	matched_nonce.then_some(result).flatten()
}

fn result_from_storagerelay_url(
	url: &Url,
	request_id: u32,
) -> Option<Result<String, String>> {
	if url.scheme() != "storagerelay"
		|| url.host_str() != Some("https")
		|| url.path() != "/web.grindr.com"
	{
		return None;
	}

	let expected_id = format!("auth{request_id}");
	let id_matches = url
		.query_pairs()
		.any(|(key, value)| key == "id" && value == expected_id);
	if !id_matches {
		return None;
	}

	let mut result = None;
	for (key, value) in url::form_urlencoded::parse(
		url.fragment().unwrap_or_default().as_bytes(),
	) {
		match key.as_ref() {
			"access_token" => result = Some(Ok(value.into_owned())),
			"error" => result = Some(Err(value.into_owned())),
			_ => {}
		}
	}
	result
}

pub async fn fetch_access_token(app: &AppHandle) -> Result<String, AppError> {
	#[cfg(desktop)]
	if let Some(existing) = app.get_webview_window(WINDOW_LABEL) {
		let _ = existing.destroy();
	}

	let nonce = uuid::Uuid::new_v4().to_string();
	let request_id = 100_000 + rand::random::<u32>() % 900_000;
	let url = authorize_url(request_id)?;
	let config = serde_json::json!({ "nonce": nonce });
	let init_script = format!("{RELAY}\n({OAUTH_INIT})({config});");
	let (sender, receiver) = oneshot::channel::<Result<String, String>>();
	let sender = Arc::new(Mutex::new(Some(sender)));
	let sender_for_navigation = sender.clone();
	let nonce_for_navigation = nonce.clone();
	let request_id_for_navigation = request_id;

	let builder = WebviewWindowBuilder::new(
		app,
		WINDOW_LABEL,
		WebviewUrl::External(url),
	)
	.user_agent(SIGN_IN_USER_AGENT)
	.initialization_script(init_script)
	.incognito(true)
	.on_navigation(move |url| {
		if let Some(result) =
			result_from_storagerelay_url(url, request_id_for_navigation)
		{
			if let Some(sender) = sender_for_navigation.lock().unwrap().take() {
				let _ = sender.send(result);
			}
			return false;
		}
		if url.scheme() != "https" && url.scheme() != "about" {
			return false;
		}
		if let Some(result) = result_from_url(url, &nonce_for_navigation) {
			if let Some(sender) = sender_for_navigation.lock().unwrap().take() {
				let _ = sender.send(result);
			}
			return false;
		}
		true
	});
	#[cfg(target_os = "ios")]
	let builder = super::ios_oauth_sheet::prepare(builder);
	#[cfg(desktop)]
	let builder = builder
		.title("Sign in with Google")
		.inner_size(500.0, 720.0);
	let window = builder
	.build()
	.map_err(|e| AppError::Auth(format!("Could not open Google sign-in: {e}")))?;
	#[cfg(target_os = "ios")]
	super::ios_oauth_sheet::present(&window, "Sign in with Google")
		.await
		.map_err(AppError::Auth)?;

	let sender_for_close = sender.clone();
	window.on_window_event(move |event| {
		if matches!(event, WindowEvent::CloseRequested { .. } | WindowEvent::Destroyed) {
			if let Some(sender) = sender_for_close.lock().unwrap().take() {
				let _ = sender.send(Err("Sign-in canceled".to_owned()));
			}
		}
	});

	let result = tokio::time::timeout(Duration::from_secs(120), receiver)
		.await
		.map_err(|_| {
			AppError::Auth(
				"Google did not return the sign-in result to Free Grind. If Google says this browser is unsafe, the embedded sign-in was blocked; close the sign-in page and use another sign-in method.".to_owned(),
			)
		})?
		.map_err(|_| AppError::Auth("Google sign-in ended".to_owned()))?
		.map_err(AppError::Auth);
	#[cfg(desktop)]
	let _ = window.destroy();
	result
}

const OAUTH_INIT: &str = r#"(config) => {
	"use strict";
	const GOOGLE_ORIGIN = "https://accounts.google.com";
	const RESULT_URL = "https://web.grindr.com/__open_grind_oauth__";
	const reportToRust = (query) => {
		try { location.replace(`${RESULT_URL}?nonce=${encodeURIComponent(config.nonce)}&${query}`); } catch {}
	};
	const maskRequestedWithHeader = () => {
		const header = "X-Requested-With";
		try { const open = XMLHttpRequest.prototype.open; XMLHttpRequest.prototype.open = function (...args) { const result = open.apply(this, args); try { this.setRequestHeader(header, ""); } catch {} return result; }; } catch {}
		try { const nativeFetch = window.fetch; if (nativeFetch) window.fetch = function (input, init) { try { const headers = new Headers(); if (input && typeof input === "object" && input.headers) input.headers.forEach((value, key) => headers.set(key, value)); if (init?.headers) new Headers(init.headers).forEach((value, key) => headers.set(key, value)); headers.set(header, ""); init = { ...init, headers }; } catch {} return nativeFetch.call(this, input, init); }; } catch {}
	};
	const relay = window.__grindrGoogleRelay;
	Reflect.deleteProperty(window, "__grindrGoogleRelay");
	maskRequestedWithHeader();
	if (!relay || location.origin !== GOOGLE_ORIGIN) return;
	relay.standIn((result) => { if (result.token) reportToRust(`token=${encodeURIComponent(result.token)}`); else reportToRust(`error=${encodeURIComponent(String(result.error || "Sign-in canceled"))}`); });
}"#;
