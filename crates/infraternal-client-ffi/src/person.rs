//! Owns the app sign-in verifier and constructs origin-bound session requests.
//!
//! Apple supplies the system authentication sheet, Keychain, and HTTPS and
//! WebSocket I/O. The cookie is explicit and never enters the system cookie jar.

use std::{collections::HashMap, sync::Arc};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

use super::{ClientError, HttpRequest, HttpResponse};

/// The callback route shared with the server's sign-in page.
const CALLBACK_SCHEME: &str = "org.infraternal.auth";
/// The cookie name prefix used by the authenticated server transport.
const COOKIE_PREFIX: &str = "__Host-infraternal-session-";
/// Largest reply expected from a person authentication request.
const AUTH_REPLY_LIMIT: usize = 16 * 1024;

/// The callback scheme registered with the system authentication sheet.
#[uniffi::export]
pub fn person_callback_scheme() -> String {
    CALLBACK_SCHEME.to_owned()
}

/// One pending app sign-in. The private verifier stays in this object.
#[derive(uniffi::Object)]
pub struct PersonSignIn {
    /// Validated, pinned server origin.
    origin: Url,
    /// Private verifier sent only to the pinned origin at redemption.
    verifier: Zeroizing<String>,
    /// Public challenge serving also as the callback state.
    challenge: String,
    /// Enrolled host or device UUID on this machine, when joined to the mesh (D427).
    host_id: Option<String>,
}

/// The selected person's identity, confirmed by the server on refresh.
#[derive(Deserialize, uniffi::Record)]
pub struct PersonIdentity {
    /// Stable account identity used to scope remembered terminal selections.
    pub user_id: String,
    /// Name shown in the native app.
    pub display_name: String,
}

/// The credential minted by the one-time code exchange.
#[derive(Deserialize)]
struct Credential {
    /// A complete versioned cookie pair.
    cookie: String,
}

/// Versioned Keychain payload. The HTTPS origin travels with the credential.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredPerson<'a> {
    /// Version of this saved record.
    version: u8,
    /// The origin this credential is allowed to reach.
    origin: &'a str,
    /// The server's versioned cookie pair.
    cookie: &'a str,
    /// Enrolled host or device UUID linked to this Console sign-in, if any (D427).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_id: Option<&'a str>,
}

/// A live app session. The cookie is sent only to this server's origin.
#[derive(uniffi::Object)]
pub struct PersonSession {
    /// Canonical HTTPS origin, independent of the mesh enrollment.
    origin: Url,
    /// Accepted by the existing browser HTTP and WebSocket admission.
    cookie: Zeroizing<String>,
    /// Enrolled host or device UUID this session was linked to at sign-in (D427).
    host_id: Option<String>,
}

#[uniffi::export]
#[allow(clippy::needless_pass_by_value)] // UniFFI takes owned values across the binding.
impl PersonSignIn {
    /// Start sign-in for an HTTPS origin using a fresh 256-bit verifier.
    ///
    /// Pass `host_id` when this Mac or iPhone is already enrolled on the mesh so
    /// removing the device also ends this Console sign-in (D427).
    ///
    /// # Errors
    /// Rejects an invalid HTTPS origin or malformed host UUID.
    #[uniffi::constructor]
    pub fn new(origin: String, host_id: Option<String>) -> Result<Arc<Self>, ClientError> {
        let origin =
            infraternal_sign_in::server_url(&origin).map_err(|_| ClientError::InvalidInput)?;
        let host_id = host_id
            .as_deref()
            .filter(|id| !id.is_empty())
            .map(|id| uuid::Uuid::parse_str(id).map(|u| u.to_string()))
            .transpose()
            .map_err(|_| ClientError::InvalidInput)?;
        let verifier = Zeroizing::new(URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>()));
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        Ok(Arc::new(Self {
            origin,
            verifier,
            challenge,
            host_id,
        }))
    }

    /// Open the server's usual sign-in page in the system's authentication sheet.
    pub fn authorization_url(&self) -> String {
        let mut url = self.origin.clone();
        url.set_fragment(Some(&format!("native-sign-in={}", self.challenge)));
        url.into()
    }

    /// Validate the callback route, state and exactly one code before releasing the verifier.
    ///
    /// # Errors
    /// Rejects an invalid callback or a different sign-in state.
    pub fn redeem_request(&self, callback: String) -> Result<HttpRequest, ClientError> {
        let invalid = || ClientError::InvalidInput;
        let callback = Url::parse(&callback).map_err(|_| invalid())?;
        if callback.scheme() != CALLBACK_SCHEME
            || callback.host_str() != Some("sign-in")
            || !callback.username().is_empty()
            || callback.password().is_some()
            || callback.port().is_some()
            || !callback.path().is_empty()
            || callback.fragment().is_some()
        {
            return Err(invalid());
        }
        let mut code = None;
        let mut state = None;
        for (key, value) in callback.query_pairs() {
            match key.as_ref() {
                "code" if code.is_none() && capability(&value) => code = Some(value),
                "state" if state.is_none() && value == self.challenge => state = Some(value),
                _ => return Err(invalid()),
            }
        }
        let code = code.filter(|_| state.is_some()).ok_or_else(invalid)?;
        let mut body = serde_json::json!({"code":code,"verifier":self.verifier.as_str()});
        if let Some(host_id) = &self.host_id {
            body["host_id"] = serde_json::json!(host_id);
        }
        post(&self.origin, "native-redeem", &body, None)
    }

    /// Accept the redeemed credential, pinned to the original sign-in origin.
    ///
    /// Current contract limit (J1722 P2-1): `host_id` is checked for active same-account
    /// ownership on the server and is not yet proved with an enrollment-key signature.
    ///
    /// # Errors
    /// Rejects a refused exchange or an invalid session cookie.
    pub fn finish(&self, response: HttpResponse) -> Result<Arc<PersonSession>, ClientError> {
        let response: Credential = decode_response(&response)?;
        PersonSession::register(self.origin.clone(), response.cookie, self.host_id.clone())
    }
}

#[uniffi::export]
#[allow(clippy::needless_pass_by_value)] // UniFFI takes owned values across the binding.
impl PersonSession {
    /// Restore a Keychain record whose version, origin and cookie all validate.
    ///
    /// # Errors
    /// Rejects malformed or unsupported Keychain records.
    #[uniffi::constructor]
    pub fn restore(record: Vec<u8>) -> Result<Arc<Self>, ClientError> {
        let record = Zeroizing::new(record);
        let stored: StoredPerson<'_> =
            serde_json::from_slice(&record).map_err(|_| ClientError::InvalidInput)?;
        if stored.version != 1 {
            return Err(ClientError::InvalidInput);
        }
        let origin = infraternal_sign_in::server_url(stored.origin)
            .map_err(|_| ClientError::InvalidInput)?;
        let host_id = stored
            .host_id
            .map(|id| uuid::Uuid::parse_str(id).map(|u| u.to_string()))
            .transpose()
            .map_err(|_| ClientError::InvalidInput)?;
        Self::register(origin, stored.cookie.to_owned(), host_id)
    }

    /// Serialized credential for the app-only Keychain item.
    ///
    /// # Errors
    /// Returns an error if the record cannot be serialized.
    pub fn keychain_record(&self) -> Result<Vec<u8>, ClientError> {
        serde_json::to_vec(&StoredPerson {
            version: 1,
            origin: self.origin.as_str(),
            cookie: &self.cookie,
            host_id: self.host_id.as_deref(),
        })
        .map_err(|_| ClientError::InvalidInput)
    }

    /// Enrolled host or device UUID this session was linked to, if any (D427).
    pub fn host_id(&self) -> Option<String> {
        self.host_id.clone()
    }

    /// Canonical origin shown in the account picker.
    pub fn server(&self) -> String {
        self.origin.origin().ascii_serialization()
    }

    /// Confirm the account and slide its session expiry through the normal auth API.
    ///
    /// # Errors
    /// Returns an error if the request body cannot be encoded.
    pub fn refresh_request(&self) -> Result<HttpRequest, ClientError> {
        self.auth_request("session")
    }

    /// Decode the refreshed account identity. A denial remains distinct from a network failure.
    ///
    /// # Errors
    /// Returns an error if the server refuses the session or the reply is invalid.
    #[allow(clippy::unused_self)] // Pairs with this object's origin-bound refresh request in Swift.
    pub fn refresh_result(&self, response: HttpResponse) -> Result<PersonIdentity, ClientError> {
        let identity: PersonIdentity = decode_response(&response)?;
        uuid::Uuid::parse_str(&identity.user_id).map_err(|_| ClientError::InvalidInput)?;
        Ok(identity)
    }

    /// Revoke this app session, including any live terminal connection.
    ///
    /// # Errors
    /// Returns an error if the request body cannot be encoded.
    pub fn sign_out_request(&self) -> Result<HttpRequest, ClientError> {
        self.auth_request("logout")
    }

    /// The authenticated multiplexed WebSocket (`/v1/ws`) for actions, events, the
    /// session list, the look and presence.
    ///
    /// It no longer carries terminal bytes (D422 as amended 2026-12-11, D491, #893):
    /// the server answers an attach with Close 4409 and a new terminal with a
    /// `no_private_path` refusal, which `TerminalClient` reports as
    /// `TerminalEvent::NoPrivatePath`. The apps get their own private path with U8.
    ///
    /// # Errors
    /// Returns an error if the WSS URL cannot be constructed.
    pub fn terminal_request(&self) -> Result<HttpRequest, ClientError> {
        let mut url = self.origin.clone();
        url.set_scheme("wss")
            .map_err(|()| ClientError::InvalidInput)?;
        url.set_path("/v1/ws");
        Ok(HttpRequest {
            url: url.into(),
            method: "GET".to_owned(),
            headers: self.headers(),
            body: Vec::new(),
        })
    }
}

impl PersonSession {
    /// Rejects a remote cookie that cannot be represented safely in one header.
    fn register(
        origin: Url,
        cookie: String,
        host_id: Option<String>,
    ) -> Result<Arc<Self>, ClientError> {
        let cookie = Zeroizing::new(cookie);
        let (name, token) = cookie.split_once('=').ok_or(ClientError::InvalidInput)?;
        let (seq, expires) = name
            .strip_prefix(COOKIE_PREFIX)
            .and_then(|name| name.split_once('-'))
            .ok_or(ClientError::InvalidInput)?;
        if !capability(token) || !positive_decimal(seq) || !positive_decimal(expires) {
            return Err(ClientError::InvalidInput);
        }
        Ok(Arc::new(Self {
            origin,
            cookie,
            host_id,
        }))
    }

    /// Builds the identical authenticated headers for HTTPS and WSS.
    fn headers(&self) -> HashMap<String, String> {
        HashMap::from([
            ("Origin".to_owned(), self.server()),
            ("Cookie".to_owned(), self.cookie.to_string()),
        ])
    }

    /// Builds an authenticated POST on the pinned server.
    fn auth_request(&self, action: &str) -> Result<HttpRequest, ClientError> {
        post(
            &self.origin,
            action,
            &serde_json::json!({}),
            Some(&self.cookie),
        )
    }
}

/// Confirms canonical base64url for a fixed-size capability.
fn capability(input: &str) -> bool {
    input.len() == 43
        && URL_SAFE_NO_PAD
            .decode(input)
            .is_ok_and(|bytes| bytes.len() == 32)
}

/// Checks the canonical decimal fields in a versioned cookie name.
fn positive_decimal(input: &str) -> bool {
    input
        .parse::<i64>()
        .is_ok_and(|n| n > 0 && n.to_string() == input)
}

/// Constructs a fixed JSON endpoint request without sharing any cookie store.
fn post(
    origin: &Url,
    action: &str,
    body: &serde_json::Value,
    cookie: Option<&str>,
) -> Result<HttpRequest, ClientError> {
    let mut url = origin.clone();
    url.set_path(&format!("/auth/{action}"));
    let mut headers = HashMap::from([
        ("Origin".to_owned(), origin.origin().ascii_serialization()),
        ("Content-Type".to_owned(), "application/json".to_owned()),
    ]);
    if let Some(cookie) = cookie {
        headers.insert("Cookie".to_owned(), cookie.to_owned());
    }
    Ok(HttpRequest {
        url: url.into(),
        method: "POST".to_owned(),
        headers,
        body: serde_json::to_vec(body).map_err(|_| ClientError::InvalidInput)?,
    })
}

/// Checks the status and bounds the JSON before decoding an auth reply.
fn decode_response<T: DeserializeOwned>(response: &HttpResponse) -> Result<T, ClientError> {
    if response.status != 200 {
        return Err(ClientError::ServerReply {
            status: response.status,
        });
    }
    if response.body.len() > AUTH_REPLY_LIMIT {
        return Err(ClientError::InvalidInput);
    }
    serde_json::from_slice(&response.body).map_err(|_| ClientError::InvalidInput)
}

/// Tests the callback boundary and a Keychain record round trip.
#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// A callback from another attempt never acquires this verifier or its origin.
    #[test]
    fn callback_is_bound_to_one_attempt() {
        let host = "00000000-0000-0000-0000-000000000002";
        assert!(
            PersonSignIn::new(
                "https://node.example:8443".into(),
                Some("not-a-uuid".into())
            )
            .is_err()
        );
        let sign_in =
            PersonSignIn::new("https://node.example:8443".into(), Some(host.into())).unwrap();
        let other = PersonSignIn::new("https://other.example".into(), None).unwrap();
        let code = URL_SAFE_NO_PAD.encode([7_u8; 32]);
        let callback = format!(
            "{CALLBACK_SCHEME}://sign-in?code={code}&state={}",
            sign_in.challenge
        );
        assert!(other.redeem_request(callback.clone()).is_err());
        assert!(
            sign_in
                .redeem_request(format!("{callback}&code={code}"))
                .is_err()
        );
        let login = sign_in.redeem_request(callback).unwrap();
        assert_eq!(login.url, "https://node.example:8443/auth/native-redeem");
        let parsed: serde_json::Value = serde_json::from_slice(&login.body).unwrap();
        assert_eq!(parsed["host_id"], host);
        assert!(
            !sign_in
                .authorization_url()
                .contains(sign_in.verifier.as_str())
        );
        assert!(!login.headers.contains_key("Cookie"));
    }

    /// A restored session binds both transports to the origin in the record.
    #[test]
    fn restored_session_is_bound_to_its_origin() {
        let origin = Url::parse("https://node.example:8443").unwrap();
        let cookie = format!("{COOKIE_PREFIX}1-2={}", URL_SAFE_NO_PAD.encode([5_u8; 32]));
        assert!(
            PersonSession::register(origin.clone(), format!("{cookie}; injectable=1"), None)
                .is_err()
        );
        let host = "00000000-0000-0000-0000-000000000002".to_owned();
        let session = PersonSession::register(origin, cookie.clone(), Some(host.clone())).unwrap();
        let restored = PersonSession::restore(session.keychain_record().unwrap()).unwrap();
        assert_eq!(restored.host_id().as_deref(), Some(host.as_str()));
        assert_eq!(
            restored.refresh_request().unwrap().headers["Cookie"],
            cookie
        );
        let ws = restored.terminal_request().unwrap();
        assert_eq!(ws.url, "wss://node.example:8443/v1/ws");
        assert_eq!(ws.headers["Origin"], "https://node.example:8443");
        assert_eq!(
            restored.sign_out_request().unwrap().url,
            "https://node.example:8443/auth/logout"
        );
    }
}
