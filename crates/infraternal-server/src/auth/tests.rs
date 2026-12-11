//! Defensive tests with a real ES256 software authenticator and a browser-side PRF/keywrap double.
//! No verifier is mocked: CBOR attestation, client data, flags and signatures enter webauthn-rs.
use super::*;
use crate::{
    embedded::EmbeddedAgent,
    runtime::{ServerConfig, TlsFiles, router_with_agent},
};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use base64::engine::general_purpose::STANDARD_NO_PAD as FINGERPRINT_B64;
use bytes::{Bytes, BytesMut};
use futures_util::{SinkExt, Stream, StreamExt};
use hkdf::Hkdf;
use http_body_util::BodyExt;
use infraternal_protocol::{Frame, decode_muxed_frame, encode_muxed_frame_into};
use openssl::{
    bn::{BigNum, BigNumContext},
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    sign::Signer,
};
use serde_cbor_2::Value as Cbor;
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::PathBuf,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixStream},
};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{Message, client::IntoClientRequest},
};
use tower::ServiceExt;

/// The lock type behind [`SERIAL`] and the watch on its holder.
#[path = "serial_lock.rs"]
mod serial_lock;
/// The owner-run auth measurements (`#[ignore]`d latency and memory probes) take turns here, so one probe's load never
/// lands in another's numbers.
///
/// Ordinary auth tests do not use it. They used to take turns here because they shared the process-wide Argon2
/// budget; that budget now lives in each `Auth` (`crypto::KdfBudget`), so each test owns its own slots and runs in
/// parallel with the rest (#798).
pub(crate) static SERIAL: serial_lock::SerialLock = serial_lock::SerialLock::new();
/// Tests that hold a whole server's worth of real sockets (256 browser sockets, two descriptors each) take turns
/// here. File descriptors are a per-process budget: a test binary usually starts with a soft limit of 1024, so two
/// such fleets at once would leave the other tests running beside them unable to open a socket or a database (#798).
/// Only the descriptor budget is shared; everything else in these tests belongs to their own `Auth` and listener.
pub(crate) static SOCKET_FLEET: serial_lock::SerialLock = serial_lock::SerialLock::new();

/// Model a committed account revocation without disclosing authority data.
pub(crate) fn publish_revocation(auth: &Auth, user: &str) {
    auth.revocations.publish(user, None);
}

/// "Move to a new address" with the real software authenticator (D478, #784).
#[path = "server_move_tests.rs"]
mod server_move_tests;
#[path = "socket_clock.rs"]
pub(crate) mod socket_clock;
use socket_clock::FrozenSocketTime;
#[path = "socket_backend.rs"]
mod socket_backend;
use socket_backend::read_terminal_open;
const NOW: i64 = 1_800_000_000;
const ORIGIN: &str = "https://auth.example.test";
/// Trusted caller address for direct device-approval starts.
const TEST_SOURCE: std::net::IpAddr =
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 1));

struct Software {
    key: PKey<Private>,
    id: Vec<u8>,
    prf_key: PKey<Private>,
    counter: u32,
    aaguid: Uuid,
    // Real listeners use localhost; existing in-process fixtures retain their pinned RP.
    rp_id: &'static str,
}
impl Software {
    fn new() -> Self {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        Self {
            key: PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap(),
            id: rand::random::<[u8; 32]>().to_vec(),
            prf_key: PKey::hmac(&rand::random::<[u8; 32]>()).unwrap(),
            counter: 0,
            aaguid: Uuid::nil(),
            rp_id: "auth.example.test",
        }
    }
    fn client_data(start: &Value, kind: &str, origin: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({"type":kind,"challenge":start["options"]["publicKey"]["challenge"],"origin":origin,"crossOrigin":false})).unwrap()
    }
    fn auth_data(&self, flags: u8) -> Vec<u8> {
        let mut data = Sha256::digest(self.rp_id.as_bytes()).to_vec();
        data.push(flags);
        data.extend_from_slice(&self.counter.to_be_bytes());
        data
    }
    /// Answer a registration start from `origin` like a browser would: user verification as
    /// `uv` says, no attestation, bound to this authenticator's RP ID.
    fn registration(&self, start: &Value, origin: &str, uv: bool) -> Value {
        assert_eq!(
            start["options"]["publicKey"]["authenticatorSelection"]["residentKey"],
            "required"
        );
        assert_eq!(
            start["options"]["publicKey"]["authenticatorSelection"]["userVerification"],
            "required"
        );
        let ec = self.key.ec_key().unwrap();
        let mut x = BigNum::new().unwrap();
        let mut y = BigNum::new().unwrap();
        ec.public_key()
            .affine_coordinates_gfp(
                ec.group(),
                &mut x,
                &mut y,
                &mut BigNumContext::new().unwrap(),
            )
            .unwrap();
        let key = Cbor::Map(BTreeMap::from([
            (Cbor::Integer(1), Cbor::Integer(2)),
            (Cbor::Integer(3), Cbor::Integer(-7)),
            (Cbor::Integer(-1), Cbor::Integer(1)),
            (Cbor::Integer(-2), Cbor::Bytes(x.to_vec_padded(32).unwrap())),
            (Cbor::Integer(-3), Cbor::Bytes(y.to_vec_padded(32).unwrap())),
        ]));
        let mut data = self.auth_data(if uv { 0x45 } else { 0x41 });
        data.extend_from_slice(self.aaguid.as_bytes());
        data.extend_from_slice(&u16::try_from(self.id.len()).unwrap().to_be_bytes());
        data.extend_from_slice(&self.id);
        data.extend_from_slice(&serde_cbor_2::to_vec(&key).unwrap());
        let attestation = Cbor::Map(BTreeMap::from([
            (Cbor::Text("fmt".into()), Cbor::Text("none".into())),
            (Cbor::Text("attStmt".into()), Cbor::Map(BTreeMap::new())),
            (Cbor::Text("authData".into()), Cbor::Bytes(data)),
        ]));
        json!({"id":B64.encode(&self.id),"rawId":B64.encode(&self.id),"type":"public-key","response":{"clientDataJSON":B64.encode(Self::client_data(start,"webauthn.create",origin)),"attestationObject":B64.encode(serde_cbor_2::to_vec(&attestation).unwrap()),"transports":["internal"]},"extensions":{"credProps":{"rk":true}}})
    }
    fn login(&mut self, start: &Value, origin: &str, uv: bool) -> Value {
        assert_eq!(
            start["options"]["publicKey"]["userVerification"],
            "required"
        );
        self.counter += 1;
        let data = self.auth_data(if uv { 5 } else { 1 });
        let client = Self::client_data(start, "webauthn.get", origin);
        let mut message = data.clone();
        message.extend_from_slice(&Sha256::digest(&client));
        let mut signer = Signer::new(MessageDigest::sha256(), &self.key).unwrap();
        signer.update(&message).unwrap();
        json!({"id":B64.encode(&self.id),"rawId":B64.encode(&self.id),"type":"public-key","response":{"clientDataJSON":B64.encode(client),"authenticatorData":B64.encode(data),"signature":B64.encode(signer.sign_to_vec().unwrap()),"userHandle":null},"extensions":{}})
    }
    fn prf(&self, start: &Value) -> Vec<u8> {
        let salt = B64
            .decode(
                start["options"]["publicKey"]["extensions"]["prf"]["eval"]["first"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        // The software client applies WebAuthn's PRF domain prefix before hmac-secret.
        let mut input = b"WebAuthn PRF\0".to_vec();
        input.extend_from_slice(&salt);
        let mut signer = Signer::new(MessageDigest::sha256(), &self.prf_key).unwrap();
        signer.update(&Sha256::digest(&input)).unwrap();
        signer.sign_to_vec().unwrap()
    }
}
/// Approve a pending request the only way the server allows: a passkey
/// ceremony bound to its code and this session (#263, J145 P3-3).
async fn approve_with_passkey(f: &mut Fixture, code: &str, now: i64) -> Result<()> {
    let start = f.auth.device_approve_start(&f.session, code, now).await?;
    let proof = f.software.login(&start, ORIGIN, true);
    let ceremony = str_field(&start, "ceremony").to_owned();
    f.auth
        .device_approve_finish(&f.session, code, &ceremony, proof, now)
        .await
}
fn str_field<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap()
}
fn aad(user: &str, kind: &str) -> Vec<u8> {
    format!("infraternal/keywrap/v1|{user}|{kind}").into_bytes()
}
/// Build the browser key-wrap fixture with the production envelope and HKDF context.
fn browser_wrap(ikm: &[u8], dek: &[u8], user: &str, kind: &str) -> Wrap {
    let salt = rand::random::<[u8; 32]>();
    let nonce = rand::random::<[u8; 12]>();
    let aad = aad(user, kind);
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(Some(&salt), ikm)
        .expand(&aad, &mut key)
        .unwrap();
    let ciphertext = Aes256Gcm::new_from_slice(&key)
        .unwrap()
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: dek,
                aad: &aad,
            },
        )
        .unwrap();
    Wrap {
        salt: B64.encode(salt),
        nonce: B64.encode(nonce),
        ciphertext: B64.encode(ciphertext),
    }
}
/// Decrypt a browser key-wrap fixture while authenticating its original account context.
fn unwrap_browser(
    ikm: &[u8],
    wrap: &Wrap,
    user: &str,
    kind: &str,
) -> std::result::Result<Vec<u8>, aes_gcm::Error> {
    let salt = B64.decode(&wrap.salt).unwrap();
    let nonce = B64.decode(&wrap.nonce).unwrap();
    let ciphertext = B64.decode(&wrap.ciphertext).unwrap();
    let aad = aad(user, kind);
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(Some(&salt), ikm)
        .expand(&aad, &mut key)
        .unwrap();
    Aes256Gcm::new_from_slice(&key).unwrap().decrypt(
        &Nonce::from(<[u8; 12]>::try_from(nonce.as_slice()).unwrap()),
        Payload {
            msg: &ciphertext,
            aad: &aad,
        },
    )
}
fn recovery_ikm(words: &str) -> Vec<u8> {
    bip39::Mnemonic::parse_in(bip39::Language::English, words)
        .unwrap()
        .to_entropy()
}
struct Fixture {
    auth: Auth,
    software: Software,
    user: String,
    session: String,
    words: String,
    dek: [u8; 32],
}
async fn empty() -> (Auth, String) {
    // SQLx may discard a connection if checkout is cancelled during its ping await.
    // This fixture has one in-memory connection: losing it loses the entire database.
    // Omit checkout ping (not auth checks) as SQLx 0.8.6 Pool::acquire documents;
    // there are no before_acquire/after_connect hooks. Production uses a disk database.
    let pool = SqlitePoolOptions::new()
        .test_before_acquire(false)
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    empty_with_pool(pool).await
}

/// Reuse the registered auth fixture with a production-shaped inventory pool.
async fn empty_with_pool(pool: SqlitePool) -> (Auth, String) {
    let auth = Auth::new(pool, "auth.example.test", ORIGIN).await.unwrap();
    let token = auth.issue_setup_token(NOW).await.unwrap().to_string();
    (auth, token)
}
async fn fixture() -> Fixture {
    let (auth, token) = empty().await;
    fixture_with_bootstrap(auth, token).await
}

/// Complete the same real registration flow regardless of the SQLite pool.
async fn fixture_with_bootstrap(auth: Auth, token: String) -> Fixture {
    fixture_with_auth(auth, token).await
}

/// Register the owner on `auth` through the real flow and return the signed-in fixture.
async fn fixture_with_auth(auth: Auth, token: String) -> Fixture {
    // Tests run on the synthetic clock `NOW`, so the key prune is anchored there, as a server
    // that had stored Activity at `NOW` before it started would be.
    *auth.key_prune.anchor.lock().unwrap() = (NOW, Instant::now());
    let start = auth.legacy_setup(&token, "owner", NOW).await.unwrap();
    let user = str_field(&start, "user_id").to_owned();
    let words = str_field(&start, "recovery_words").to_owned();
    let software = Software::new();
    let dek = rand::random::<[u8; 32]>();
    let pw = browser_wrap(&software.prf(&start), &dek, &user, "passkey");
    let rw = browser_wrap(&recovery_ikm(&words), &dek, &user, "recovery");
    let session = auth
        .registration_finish(
            str_field(&start, "ceremony"),
            software.registration(&start, ORIGIN, true),
            pw,
            Some(rw),
            NOW,
        )
        .await
        .unwrap();
    assert!(auth.legacy_setup(&token, "attacker", NOW).await.is_err());
    Fixture {
        auth,
        software,
        user,
        session,
        words,
        dek,
    }
}
/// Revoke a known fixture key through the same review and receipt as a browser session.
async fn revoke_fixture_key(auth: &Auth, session: &str, id: &str, now: i64) {
    let review = auth
        .api_revoke(session, id, true, None, now)
        .await
        .unwrap()
        .unwrap();
    let result = auth
        .api_revoke(session, id, false, review["review_token"].as_str(), now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result["revoked"], true);
}

/// Read a fixture key's public ID while its verifier row still exists.
async fn fixture_key_id(auth: &Auth, verifier: &str) -> String {
    sqlx::query_scalar("SELECT id FROM api_keys WHERE token_hash=?")
        .bind(verifier)
        .fetch_one(&auth.pool)
        .await
        .unwrap()
}

/// Fixture shortcut: give `token`'s session an unspent tap made at `now` for `action` (D336).
/// `action_tap_tests` runs the real ceremony that binds a tap; tests about something else use
/// this, as they set `fresh` directly elsewhere.
async fn bind_tap(auth: &Auth, token: &str, action: Value, now: i64) {
    let action: TapAction = serde_json::from_value(action).unwrap();
    sqlx::query("UPDATE sessions SET tap_action=?,tap_spent=0,fresh=? WHERE token_hash=?")
        .bind(super::action_tap::digest(&action))
        .bind(now)
        .bind(hash(token))
        .execute(&auth.pool)
        .await
        .unwrap();
}

/// Another signed-in session for `user`, tapped at `now` for `action`.
async fn tapped_session(auth: &Auth, user: &str, action: Value, now: i64) -> String {
    let token = random();
    let mut tx = auth.pool.begin().await.unwrap();
    insert_session(&mut tx, &token, user, "browser", now, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    bind_tap(auth, &token, action, now).await;
    token
}

async fn finish_replacement(f: &Fixture, start: &Value, software: &Software, now: i64) -> String {
    let old: Wrap = serde_json::from_value(start["old_recovery_wrap"].clone()).unwrap();
    let dek = unwrap_browser(&recovery_ikm(&f.words), &old, &f.user, "recovery").unwrap();
    assert_eq!(dek, f.dek);
    let pw = browser_wrap(&software.prf(start), &dek, &f.user, "passkey");
    let rw = browser_wrap(
        &recovery_ikm(str_field(start, "recovery_words")),
        &dek,
        &f.user,
        "recovery",
    );
    f.auth
        .registration_finish(
            str_field(start, "ceremony"),
            software.registration(start, ORIGIN, true),
            pw,
            Some(rw),
            now,
        )
        .await
        .unwrap()
}

/// Ceremony PRF wraps and optional second passkey.
#[tokio::test]
async fn ceremony_prf_wraps_and_optional_second_passkey() {
    let mut f = fixture().await;
    let start = f.auth.login_start(&f.user, NOW + 1).await.unwrap();
    let prf = f.software.prf(&start);
    let wraps = f.auth.wraps(&f.session, NOW + 1).await.unwrap();
    let wrap: Wrap = serde_json::from_value(
        wraps
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["kind"] == "passkey")
            .unwrap()["wrap"]
            .clone(),
    )
    .unwrap();
    assert_eq!(
        unwrap_browser(&prf, &wrap, &f.user, "passkey").unwrap(),
        f.dek
    );
    assert!(unwrap_browser(&prf, &wrap, &Uuid::new_v4().to_string(), "passkey").is_err());
    assert!(unwrap_browser(&rand::random::<[u8; 32]>(), &wrap, &f.user, "passkey").is_err());
    let proof = f.software.login(&start, ORIGIN, true);
    let session = f
        .auth
        .login_finish(
            str_field(&start, "ceremony"),
            proof.clone(),
            "phone",
            NOW + 1,
        )
        .await
        .unwrap();
    assert_eq!(
        f.auth.session(&session, NOW + 2).await.unwrap().device,
        "phone"
    );
    assert!(
        f.auth
            .login_finish(str_field(&start, "ceremony"), proof, "phone", NOW + 2)
            .await
            .is_err()
    );
    bind_tap(&f.auth, &session, json!({"kind":"passkey.add"}), NOW + 3).await;
    let add = f.auth.add_start(&session, NOW + 3).await.unwrap();
    assert!(add["recovery_words"].is_null());
    let second = Software::new();
    let pw = browser_wrap(&second.prf(&add), &f.dek, &f.user, "passkey");
    f.auth
        .registration_finish(
            str_field(&add, "ceremony"),
            second.registration(&add, ORIGIN, true),
            pw,
            None,
            NOW + 3,
        )
        .await
        .unwrap();
    assert!(f.auth.add_start(&session, NOW + 4).await.is_err());
    assert_eq!(f.auth.passkeys(&f.user).await.unwrap().len(), 2);
    assert_eq!(
        f.auth
            .wraps(&session, NOW + 4)
            .await
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        3
    );
}

/// Registrations with a wrong origin, no user verification, a wrong challenge or signature, a bad PRF, or an expired ceremony are refused.
#[tokio::test]
async fn rejected_origin_uv_challenge_signature_prf_and_expired_ceremonies() {
    let mut f = fixture().await;
    for (origin, uv) in [("https://evil.example.test", true), (ORIGIN, false)] {
        let start = f.auth.login_start(&f.user, NOW).await.unwrap();
        let proof = f.software.login(&start, origin, uv);
        assert!(
            f.auth
                .login_finish(str_field(&start, "ceremony"), proof, "phone", NOW)
                .await
                .is_err()
        );
    }
    let a = f.auth.login_start(&f.user, NOW).await.unwrap();
    let b = f.auth.login_start(&f.user, NOW).await.unwrap();
    let proof = f.software.login(&a, ORIGIN, true);
    assert!(
        f.auth
            .login_finish(str_field(&b, "ceremony"), proof, "phone", NOW)
            .await
            .is_err()
    );
    let start = f.auth.login_start(&f.user, NOW).await.unwrap();
    let mut proof = f.software.login(&start, ORIGIN, true);
    proof["response"]["signature"] = json!(B64.encode([0; 64]));
    assert!(
        f.auth
            .login_finish(str_field(&start, "ceremony"), proof, "phone", NOW)
            .await
            .is_err()
    );
    let start = f.auth.login_start(&f.user, NOW).await.unwrap();
    let mut proof = f.software.login(&start, ORIGIN, true);
    proof["extensions"]["prf"] = json!({"results":{"first":B64.encode(f.software.prf(&start))}});
    assert!(matches!(
        f.auth
            .login_finish(str_field(&start, "ceremony"), proof, "phone", NOW)
            .await,
        Err(Error::Invalid)
    ));
    let start = f.auth.login_start(&f.user, NOW).await.unwrap();
    let proof = f.software.login(&start, ORIGIN, true);
    assert!(
        f.auth
            .login_finish(
                str_field(&start, "ceremony"),
                proof,
                "phone",
                NOW + CEREMONY
            )
            .await
            .is_err()
    );
    bind_tap(&f.auth, &f.session, json!({"kind":"passkey.add"}), NOW).await;
    let add = f.auth.add_start(&f.session, NOW).await.unwrap();
    let software = Software::new();
    let wrap = browser_wrap(&software.prf(&add), &f.dek, &f.user, "passkey");
    assert!(
        f.auth
            .registration_finish(
                str_field(&add, "ceremony"),
                software.registration(&add, "https://evil.example.test", true),
                wrap,
                None,
                NOW
            )
            .await
            .is_err()
    );
}

/// Reissue during enrollment, then verify exactly one of two concurrent claims commits.
#[tokio::test]
async fn setup_reissue_expiry_and_concurrent_redemption() {
    let (auth, old_token) = empty().await;
    let stale = auth.legacy_setup(&old_token, "owner", NOW).await.unwrap();
    let token = auth.issue_setup_token(NOW).await.unwrap();
    assert!(token.as_str() != old_token, "setup capability must rotate");
    assert!(auth.legacy_setup(&old_token, "owner", NOW).await.is_err());
    assert!(auth.legacy_setup(&token, "owner", NOW + DAY).await.is_err());
    let a = auth.legacy_setup(&token, "owner", NOW).await.unwrap();
    let b = auth.legacy_setup(&token, "owner", NOW).await.unwrap();
    let software = Software::new();
    let dek = rand::random::<[u8; 32]>();
    let finish = |start: &Value| {
        let user = str_field(start, "user_id");
        let pw = browser_wrap(&software.prf(start), &dek, user, "passkey");
        let rw = browser_wrap(
            &recovery_ikm(str_field(start, "recovery_words")),
            &dek,
            user,
            "recovery",
        );
        let ceremony = str_field(start, "ceremony").to_owned();
        let proof = software.registration(start, ORIGIN, true);
        let auth = &auth;
        async move {
            auth.registration_finish(&ceremony, proof, pw, Some(rw), NOW)
                .await
        }
    };
    assert!(matches!(finish(&stale).await, Err(Error::Denied)));
    let (first, second) = tokio::join!(finish(&a), finish(&b));
    assert!(matches!(
        (first, second),
        (Ok(_), Err(Error::Denied)) | (Err(Error::Denied), Ok(_))
    ));
    assert!(matches!(
        auth.issue_setup_token(NOW).await,
        Err(Error::SetupClosed)
    ));
    let owners: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE owner=1")
        .fetch_one(&auth.pool)
        .await
        .unwrap();
    assert_eq!(owners, 1);
}

#[tokio::test]
/// Verify recovery delay, cancellation and replacement revoke all obsolete capabilities.
async fn recovery_delay_cancel_and_replacement_revokes_every_capability() {
    let f = fixture().await;
    let events = f.auth.revocation_events(&f.user);
    let other_revocations = f.auth.revocation_events("other-account");
    let mut recovery_events = f.auth.recovery_events(&f.user);
    let other_recovery = f.auth.recovery_events("other-account");
    assert!(
        f.auth
            .recovery_start(
                &f.user,
                bip39::Mnemonic::generate(bip39::WordCount::Words24)
                    .unwrap()
                    .to_string(),
                NOW
            )
            .await
            .is_err()
    );
    let token = f
        .auth
        .recovery_start(&f.user, f.words.clone(), NOW)
        .await
        .unwrap();
    assert!(f.auth.legacy_ready(&token, NOW + DAY - 1).await.is_err());
    assert!(
        f.auth
            .recovery_start(&f.user, f.words.clone(), NOW + 1)
            .await
            .is_err()
    );
    let start = f.auth.legacy_ready(&token, NOW + DAY).await.unwrap();
    f.auth.recovery_cancel(&f.session, NOW + DAY).await.unwrap();
    assert!(f.auth.legacy_ready(&token, NOW + DAY).await.is_err());
    let second = Software::new();
    let pw = browser_wrap(&second.prf(&start), &f.dek, &f.user, "passkey");
    let rw = browser_wrap(
        &recovery_ikm(str_field(&start, "recovery_words")),
        &f.dek,
        &f.user,
        "recovery",
    );
    assert!(
        f.auth
            .registration_finish(
                str_field(&start, "ceremony"),
                second.registration(&start, ORIGIN, true),
                pw,
                Some(rw),
                NOW + DAY
            )
            .await
            .is_err()
    );
    let token = f
        .auth
        .recovery_start(&f.user, f.words.clone(), NOW + DAY)
        .await
        .unwrap();
    let start = f.auth.legacy_ready(&token, NOW + 2 * DAY).await.unwrap();
    recovery_events.borrow_and_update();
    let session = finish_replacement(&f, &start, &second, NOW + 2 * DAY).await;
    assert!(recovery_events.has_changed().unwrap());
    assert!(!other_revocations.has_changed().unwrap());
    assert!(!other_recovery.has_changed().unwrap());
    assert!(
        events.has_changed().unwrap(),
        "recovery failed to wake live sockets"
    );
    assert!(
        f.auth
            .live_expiry(&f.session, &f.user, NOW + 2 * DAY, ())
            .await
            .is_err()
    );
    assert!(f.auth.session(&f.session, NOW + 2 * DAY).await.is_err());
    assert!(f.auth.legacy_ready(&token, NOW + 2 * DAY).await.is_err());
    assert!(
        f.auth
            .recovery_start(&f.user, f.words, NOW + 2 * DAY)
            .await
            .is_err()
    );
    assert_eq!(f.auth.passkeys(&f.user).await.unwrap().len(), 1);
    assert!(f.auth.session(&session, NOW + 2 * DAY).await.is_ok());
}

/// Recovery HTTP live same account is immediate.
#[tokio::test]
async fn recovery_http_live_same_account_is_immediate() {
    let f = fixture_v2().await;
    let app = router(f.auth.clone());
    let cookie = format!("__Host-infraternal={}", f.session);
    let (status, _, body) = http_post_json_with_cookie(
        &app,
        "recovery-start",
        json!({"user_id":f.user,"verifier":recovery_verifier(&f.words)}),
        &cookie,
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(body["delay_seconds"], 0);
    let (status, _, _) =
        http_post_json(&app, "recovery-ready", json!({"token":body["token"]})).await;
    assert_eq!(status, axum::http::StatusCode::OK);
}

/// Recovery HTTP other expired pending and missing sessions wait.
#[tokio::test]
async fn recovery_http_other_expired_pending_and_missing_sessions_wait() {
    for mode in ["other", "expired", "pending", "missing"] {
        let f = fixture_v2().await;
        if mode == "other" {
            sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES ('other','other',0,'unused','other','Other')")
                .execute(&f.auth.pool).await.unwrap();
            sqlx::query("UPDATE sessions SET user_id='other'")
                .execute(&f.auth.pool)
                .await
                .unwrap();
        } else if mode == "expired" {
            sqlx::query("UPDATE sessions SET expires=0")
                .execute(&f.auth.pool)
                .await
                .unwrap();
        } else if mode == "pending" {
            sqlx::query("UPDATE sessions SET unlocked=0")
                .execute(&f.auth.pool)
                .await
                .unwrap();
        }
        let app = router(f.auth.clone());
        let cookie = format!("__Host-infraternal={}", f.session);
        let (status, _, body) = http_post_json_with_optional_cookie(
            &app,
            "recovery-start",
            json!({"user_id":f.user,"verifier":recovery_verifier(&f.words)}),
            if mode == "missing" {
                None
            } else {
                Some(&cookie)
            },
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(body["delay_seconds"], DAY);
        let (status, _, _) =
            http_post_json(&app, "recovery-ready", json!({"token":body["token"]})).await;
        assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
    }
}

/// Recovery live session revoked during verification cannot waive delay.
#[tokio::test]
async fn recovery_live_session_revoked_during_verification_cannot_waive_delay() {
    let f = fixture().await;
    let pause = Arc::new(RecoveryPause::default());
    *f.auth.recovery_pause.lock().await = Some(pause.clone());
    let auth = f.auth.clone();
    let user = f.user.clone();
    let words = f.words.clone();
    let session = f.session.clone();
    let request = tokio::spawn(async move {
        auth.recovery_start_with_session(&user, words, Some(&session), NOW)
            .await
    });
    pause.verified.notified().await;
    f.auth.logout(&f.session).await.unwrap();
    pause.resume.notify_one();
    let (token, ready) = request.await.unwrap().unwrap();
    assert_eq!(ready, NOW + DAY);
    assert!(f.auth.legacy_ready(&token, NOW).await.is_err());
}

/// Recovery live session cannot accelerate an active delayed request.
#[tokio::test]
async fn recovery_live_session_cannot_accelerate_an_active_delayed_request() {
    let f = fixture().await;
    let token = f
        .auth
        .recovery_start(&f.user, f.words.clone(), NOW)
        .await
        .unwrap();
    assert!(
        f.auth
            .recovery_start_with_session(&f.user, f.words.clone(), Some(&f.session), NOW + 1)
            .await
            .is_err()
    );
    assert!(f.auth.legacy_ready(&token, NOW + DAY - 1).await.is_err());
    assert!(f.auth.legacy_ready(&token, NOW + DAY).await.is_ok());
}

/// Recovery username identity is additive and ambiguous forms fail.
#[tokio::test]
async fn recovery_username_identity_is_additive_and_ambiguous_forms_fail() {
    let f = fixture_v2().await;
    let app = router(f.auth.clone());
    for value in [
        json!({"verifier":recovery_verifier(&f.words)}),
        json!({"user_id":f.user,"username":"owner","verifier":recovery_verifier(&f.words)}),
    ] {
        assert_eq!(
            http_post_json(&app, "recovery-start", value).await.0,
            axum::http::StatusCode::BAD_REQUEST
        );
    }
    let missing = http_post_json(
        &app,
        "recovery-start",
        json!({"username":"missing","verifier":recovery_verifier(&f.words)}),
    )
    .await;
    let wrong = http_post_json(
        &app,
        "recovery-start",
        json!({"username":"owner","verifier":"invalid"}),
    )
    .await;
    assert_eq!(missing.0, axum::http::StatusCode::UNAUTHORIZED);
    assert_eq!(missing.0, wrong.0);
    assert_eq!(missing.2, wrong.2);
    let (_, _, body) = http_post_json(
        &app,
        "recovery-start",
        json!({"username":"owner","verifier":recovery_verifier(&f.words)}),
    )
    .await;
    assert_eq!(body["delay_seconds"], DAY);
    assert!(body["ready_at"].as_i64().is_some());
}

/// Times the recovery delay decision with 50 stored sessions, with and without a live one.
#[tokio::test]
#[ignore = "release-only recovery measurement at 50 live sessions; run without concurrent compilation"]
async fn recovery_session_delay_latency_at_capacity() {
    let _guard = SERIAL.lock_for_measurement().await;
    let f = fixture().await;
    sqlx::query("UPDATE sessions SET expires=?")
        .bind(NOW + 200 * DAY)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    for _ in 1..50 {
        sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh) VALUES (?,?,'scale',?,?)")
            .bind(hash(&random())).bind(&f.user).bind(NOW + 200 * DAY).bind(NOW).execute(&f.auth.pool).await.unwrap();
    }
    for live in [false, true] {
        let mut samples = Vec::new();
        for index in 0..30 {
            let now = NOW + (index + if live { 30 } else { 0 }) * 2 * DAY;
            let begin = std::time::Instant::now();
            let (_, ready) = f
                .auth
                .recovery_start_with_session(
                    &f.user,
                    f.words.clone(),
                    live.then_some(f.session.as_str()),
                    now,
                )
                .await
                .unwrap();
            samples.push(begin.elapsed().as_micros());
            assert_eq!(ready, now + if live { 0 } else { DAY });
        }
        samples.sort_unstable();
        println!(
            "Recovery start (SQLite memory, 50 live session rows, n=30, live={live}): p50 {} us, p99 {} us",
            samples[14], samples[29]
        );
    }
}

/// A sliding session keeps its original tap time and its key gets only approved scopes.
#[tokio::test]
async fn sessions_slide_but_fresh_tap_does_not_and_device_keys_are_scoped() {
    let f = fixture().await;
    assert!(f.auth.session(&random(), NOW).await.is_err());
    f.auth.session(&f.session, NOW + SESSION - 1).await.unwrap();
    assert!(
        f.auth
            .session(&f.session, NOW + 2 * SESSION - 2)
            .await
            .is_ok()
    );
    assert!(
        f.auth
            .session(&f.session, NOW + 3 * SESSION - 2)
            .await
            .is_err()
    );
    // New fixture avoids resurrecting an expired record for the device API assertions.
    let mut f = fixture().await;
    let approval = f
        .auth
        .device_start("cli", vec!["hosts:read".into()], TEST_SOURCE, NOW)
        .await
        .unwrap();
    assert!(
        f.auth
            .device_redeem(str_field(&approval, "poll_token"), NOW)
            .await
            .is_err()
    );
    assert!(
        f.auth
            .device_redeem(str_field(&approval, "user_code"), NOW)
            .await
            .is_err()
    );
    assert_eq!(
        f.auth
            .device_inspect(&f.session, str_field(&approval, "user_code"), NOW)
            .await
            .unwrap()["scopes"],
        json!(["hosts:read"])
    );
    approve_with_passkey(&mut f, str_field(&approval, "user_code"), NOW)
        .await
        .unwrap();
    let key = f
        .auth
        .device_redeem(str_field(&approval, "poll_token"), NOW)
        .await
        .unwrap();
    assert_eq!(
        f.auth.api_authorize(&key, "hosts:read").await.unwrap(),
        f.user
    );
    assert!(
        f.auth
            .api_authorize(&key, "terminal:connect")
            .await
            .is_err()
    );
    assert!(
        f.auth
            .device_redeem(str_field(&approval, "poll_token"), NOW)
            .await
            .is_err()
    );
    bind_tap(&f.auth, &f.session, json!({"kind":"passkey.add"}), NOW).await;
    assert!(
        f.auth
            .add_start(&f.session, NOW + super::action_tap::ACTION_TAP_SECONDS)
            .await
            .is_err()
    );
    let id = fixture_key_id(&f.auth, &hash(&key)).await;
    revoke_fixture_key(&f.auth, &f.session, &id, NOW + 1).await;
    assert!(f.auth.api_authorize(&key, "hosts:read").await.is_err());
    assert!(
        f.auth
            .device_start("cli", vec!["admin".into()], TEST_SOURCE, NOW)
            .await
            .is_err()
    );
    let approval = f
        .auth
        .device_start("cli", vec!["hosts:read".into()], TEST_SOURCE, NOW)
        .await
        .unwrap();
    assert!(
        approve_with_passkey(&mut f, str_field(&approval, "user_code"), NOW + 600)
            .await
            .is_err()
    );
    let stored: String = sqlx::query_scalar("SELECT recovery_hash FROM users WHERE id=?")
        .bind(&f.user)
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    assert!(stored.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
    assert!(!stored.contains(&f.words));
    f.auth.logout(&f.session).await.unwrap();
    assert!(f.auth.session(&f.session, NOW).await.is_err());
}

/// Every scope a client can request is accepted and shown for review exactly; nothing broader is.
#[tokio::test]
async fn device_keys_accept_declared_action_scopes_without_broadening_to_unknown_scopes() {
    let f = fixture().await;
    let scopes = [
        "hosts:read",
        "hosts:write",
        "sessions:read",
        "status:read",
        "terminal:connect",
        "actions:dry-run",
        "keys:read",
        "keys:write",
        "people:read",
        "people:write",
        "settings:read",
        "settings:write",
        "mesh:read",
        "mesh:write",
    ];
    let approval = f
        .auth
        .device_start(
            "cli",
            scopes.iter().map(|scope| (*scope).to_owned()).collect(),
            TEST_SOURCE,
            NOW,
        )
        .await
        .expect("all declared narrow and existing scopes are valid");
    let inspection = f
        .auth
        .device_inspect(&f.session, str_field(&approval, "user_code"), NOW)
        .await
        .expect("the signed-in owner can inspect the exact request");
    assert_eq!(
        inspection["scopes"],
        json!(scopes),
        "the browser must review the exact requested grants"
    );
    for scope in [
        "admin",
        "hosts:*",
        "settings:*",
        "mesh",
        "*",
        "session:write",
    ] {
        assert!(
            f.auth
                .device_start("cli", vec![scope.to_owned()], TEST_SOURCE, NOW)
                .await
                .is_err(),
            "unknown scope {scope:?} must not be issued"
        );
    }
}

/// Sign in device inspection keeps its existing unbounded retry behavior.
#[tokio::test]
async fn sign_in_device_inspection_keeps_its_existing_unbounded_retry_behavior() {
    let mut f = fixture().await;
    let approval = f
        .auth
        .device_start("cli", vec!["hosts:read".into()], TEST_SOURCE, NOW)
        .await
        .unwrap();
    for attempt in 1..=6 {
        assert_eq!(
            f.auth
                .device_inspect(&f.session, str_field(&approval, "user_code"), NOW)
                .await
                .unwrap()["scopes"],
            json!(["hosts:read"]),
            "sign-in inspection attempt {attempt}"
        );
    }
    approve_with_passkey(&mut f, str_field(&approval, "user_code"), NOW)
        .await
        .unwrap();
    assert!(
        f.auth
            .device_redeem(str_field(&approval, "poll_token"), NOW)
            .await
            .is_ok()
    );
}

/// Device join request inspects as a key and mode bound machine join.
#[tokio::test]
async fn device_join_request_inspects_as_a_key_and_mode_bound_machine_join() {
    let f = fixture().await;
    let app = super::http::router(f.auth.clone());
    let host_id = Uuid::new_v4();
    let key_digest = (0_u8..=u8::MAX)
        .map(|byte| [byte; 32])
        .find(|candidate| FINGERPRINT_B64.encode(candidate) != B64.encode(candidate))
        .expect("fixture key digest whose fingerprint needs standard base64");
    let key_fingerprint = format!("SHA256:{}", FINGERPRINT_B64.encode(key_digest));
    let start = json!({
        "kind": "join_machine",
        "device": "laptop",
        "request": {
            "host_id": host_id,
            "hostname": "laptop",
            "mode": "system",
            "execution_uid": 0,
            "key_fingerprint": key_fingerprint,
        },
    });
    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/auth/device-start")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(serde_json::to_vec(&start).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let approval: Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();

    let response = app
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/auth/device-inspect")
                .header("content-type", "application/json")
                .header("origin", ORIGIN)
                .header("cookie", format!("__Host-infraternal={}", f.session))
                .body(axum::body::Body::from(
                    serde_json::to_vec(&json!({"code": approval["user_code"]})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let review: Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(review["kind"], "join_machine");
    assert_eq!(review["hostname"], "laptop");
    assert_eq!(review["mode"], "system");
    assert_eq!(review["key_fingerprint"], key_fingerprint);
    assert!(review.get("host_id").is_none());
    assert!(review.get("request").is_none());
    assert!(review.get("key_fingerprint").is_some());
}

/// A Member cannot inspect or approve the device request after losing approval rights.
#[tokio::test]
async fn device_join_approval_refuses_a_member_session() {
    let f = fixture().await;
    let app = super::http::router(f.auth.clone());
    let start = json!({
        "kind": "join_machine",
        "device": "laptop",
        "request": {
            "host_id": Uuid::new_v4(),
            "hostname": "laptop",
            "mode": "device",
            "key_fingerprint": format!(
                "SHA256:{}",
                FINGERPRINT_B64.encode(Sha256::digest(rand::random::<[u8; 32]>()))
            ),
        },
    });
    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/auth/device-start")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(serde_json::to_vec(&start).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let approval: Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/auth/device-inspect")
                .header("content-type", "application/json")
                .header("origin", ORIGIN)
                .header("cookie", format!("__Host-infraternal={}", f.session))
                .body(axum::body::Body::from(
                    serde_json::to_vec(&json!({"code": approval["user_code"]})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    // The owner looked while they could approve. Without that right the same
    // session can neither look again nor start the approval.
    sqlx::query("UPDATE users SET owner=0 WHERE id=?")
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/auth/device-inspect")
                .header("content-type", "application/json")
                .header("origin", ORIGIN)
                .header("cookie", format!("__Host-infraternal={}", f.session))
                .body(axum::body::Body::from(
                    serde_json::to_vec(&json!({"code": approval["user_code"]})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
    let response = app
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/auth/device-approve-start")
                .header("content-type", "application/json")
                .header("origin", ORIGIN)
                .header("cookie", format!("__Host-infraternal={}", f.session))
                .body(axum::body::Body::from(
                    serde_json::to_vec(&json!({"code": approval["user_code"]})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
}

/// A device join code can be inspected at most five times.
#[tokio::test]
async fn device_join_code_allows_only_five_inspection_attempts() {
    let f = fixture().await;
    let app = super::http::router(f.auth.clone());
    let start = json!({
        "kind": "join_machine",
        "device": "laptop",
        "request": {
            "host_id": Uuid::new_v4(),
            "hostname": "laptop",
            "mode": "system",
            "execution_uid": 0,
            "key_fingerprint": format!(
                "SHA256:{}",
                FINGERPRINT_B64.encode(Sha256::digest(rand::random::<[u8; 32]>()))
            ),
        },
    });
    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/auth/device-start")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(serde_json::to_vec(&start).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let approval: Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    for attempt in 1..=6 {
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/auth/device-inspect")
                    .header("content-type", "application/json")
                    .header("origin", ORIGIN)
                    .header("cookie", format!("__Host-infraternal={}", f.session))
                    .body(axum::body::Body::from(
                        serde_json::to_vec(&json!({"code": approval["user_code"]})).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let expected = if attempt <= 5 {
            axum::http::StatusCode::OK
        } else {
            axum::http::StatusCode::UNAUTHORIZED
        };
        assert_eq!(response.status(), expected, "inspection attempt {attempt}");
    }
}

/// The HTTP adapter's CSRF, cookie flags, body limit and latency hold together.
#[tokio::test]
async fn http_csrf_cookie_flags_body_limit_and_latency_evidence() {
    let mut f = fixture().await;
    let router = router(f.auth.clone());
    let request = |origin: &str, cookie: &str| {
        axum::http::Request::builder()
            .method("POST")
            .uri("/auth/session")
            .header("Origin", origin)
            .header("Cookie", cookie)
            .header("Content-Type", "application/json")
            .body(axum::body::Body::from("{}"))
            .unwrap()
    };
    assert_eq!(
        router
            .clone()
            .oneshot(request(
                "https://evil.example.test",
                &format!("__Host-infraternal={}", f.session)
            ))
            .await
            .unwrap()
            .status(),
        axum::http::StatusCode::UNAUTHORIZED
    );
    // Synthetic timestamps do not match wall time; use a fresh real-time session for HTTP.
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    sqlx::query("UPDATE sessions SET expires=?,fresh=?")
        .bind(now + SESSION)
        .bind(now)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    // The name carries the server login sequence and sliding deadline, so delayed
    // responses write a distinct cookie instead of replacing a newer login.
    let (_, binding, start) = http_post_json(&router, "login-start", json!({})).await;
    let mut proof = f.software.login(&start, ORIGIN, true);
    proof["response"]["userHandle"] =
        json!(B64.encode(Uuid::parse_str(&f.user).unwrap().as_bytes()));
    let (status, headers, login_body) = http_post_json_with_cookie(
        &router,
        "login-finish",
        json!({"ceremony":start["ceremony"],"proof":proof,"device":"flags"}),
        binding["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap(),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK);
    let cookie = headers["set-cookie"].to_str().unwrap();
    assert!(cookie.starts_with("__Host-infraternal-session-"));
    for flag in [
        "Secure",
        "HttpOnly",
        "SameSite=Strict",
        "Path=/",
        "Expires=",
    ] {
        assert!(cookie.contains(flag));
    }
    assert!(!cookie.contains("Domain="));
    let (unlock_status, unlocked_headers, _) = http_post_json_with_cookie(
        &router,
        "unlock-finish",
        json!({"pending_transaction":login_body["pending_transaction"]}),
        cookie.split(';').next().unwrap(),
    )
    .await;
    assert_eq!(unlock_status, axum::http::StatusCode::OK);
    let current_cookie = unlocked_headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let response = router
        .clone()
        .oneshot(request(ORIGIN, current_cookie))
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let refreshed = response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(refreshed.starts_with("__Host-infraternal-session-"));
    assert!(refreshed.contains("Expires="));
    assert_eq!(response.headers()["cache-control"], "no-store");
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 16 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["device"], "flags");

    // A response delayed from the older login may add its cookie back to the jar,
    // but the new login's higher sequence still selects the right device.
    let combined = format!("__Host-infraternal={}; {current_cookie}", f.session);
    let switched = axum::http::Request::builder()
        .method("POST")
        .uri("/auth/session")
        .header("Origin", ORIGIN)
        .header("Cookie", combined)
        .header("Content-Type", "application/json")
        .body(axum::body::Body::from("{}"))
        .unwrap();
    let switched = router.clone().oneshot(switched).await.unwrap();
    assert_eq!(switched.status(), axum::http::StatusCode::OK);
    let switched: Value = serde_json::from_slice(
        &axum::body::to_bytes(switched.into_body(), 16 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(switched["device"], "flags");

    let wraps_request = axum::http::Request::builder()
        .method("POST")
        .uri("/auth/wraps")
        .header("Origin", ORIGIN)
        .header("Cookie", current_cookie)
        .header("Content-Type", "application/json")
        .body(axum::body::Body::from("{}"))
        .unwrap();
    let wraps_response = router.clone().oneshot(wraps_request).await.unwrap();
    assert!(wraps_response.headers().contains_key("set-cookie"));

    let oversized = axum::http::Request::builder()
        .method("POST")
        .uri("/auth/device-start")
        .header("Content-Type", "application/json")
        .body(axum::body::Body::from("x".repeat(33 * 1024)))
        .unwrap();
    assert_eq!(
        router.oneshot(oversized).await.unwrap().status(),
        axum::http::StatusCode::PAYLOAD_TOO_LARGE
    );
    let mut samples = Vec::new();
    for _ in 0..200 {
        let start = Instant::now();
        f.auth.session(&f.session, now).await.unwrap();
        samples.push(start.elapsed().as_micros());
    }
    samples.sort_unstable();
    eprintln!(
        "auth session SQLite memory: n=200 p50={}us p99={}us",
        samples[100], samples[198]
    );
    let start = Instant::now();
    f.auth
        .kdf
        .verify_recovery(
            f.words.clone(),
            sqlx::query_scalar("SELECT recovery_hash FROM users WHERE id=?")
                .bind(&f.user)
                .fetch_one(&f.auth.pool)
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    eprintln!(
        "auth Argon2id verification: {}ms (m=19456KiB,t=2,p=1)",
        start.elapsed().as_millis()
    );
}

/// Concurrent owner and optional passkey enrollment fail closed.
#[tokio::test]
async fn concurrent_owner_and_optional_passkey_enrollment_fail_closed() {
    let (auth, token) = empty().await;
    let (a, b) = tokio::join!(
        auth.legacy_setup(&token, "owner", NOW),
        auth.legacy_setup(&token, "owner", NOW)
    );
    let a = a.unwrap();
    let b = b.unwrap();
    let one = Software::new();
    let two = Software::new();
    let dek = rand::random::<[u8; 32]>();
    let finish = |start: Value, software: Software| {
        let auth = auth.clone();
        async move {
            let user = str_field(&start, "user_id");
            let pw = browser_wrap(&software.prf(&start), &dek, user, "passkey");
            let rw = browser_wrap(
                &recovery_ikm(str_field(&start, "recovery_words")),
                &dek,
                user,
                "recovery",
            );
            auth.registration_finish(
                str_field(&start, "ceremony"),
                software.registration(&start, ORIGIN, true),
                pw,
                Some(rw),
                NOW,
            )
            .await
        }
    };
    let (first, second) = tokio::join!(finish(a, one), finish(b, two));
    assert_ne!(first.is_ok(), second.is_ok());
    let f = fixture().await;
    // Each enrollment has its own tap (D336), so race two tapped sessions.
    let (first_session, second_session) = (
        tapped_session(&f.auth, &f.user, json!({"kind":"passkey.add"}), NOW).await,
        tapped_session(&f.auth, &f.user, json!({"kind":"passkey.add"}), NOW).await,
    );
    let (a, b) = tokio::join!(
        f.auth.add_start(&first_session, NOW),
        f.auth.add_start(&second_session, NOW)
    );
    let a = a.unwrap();
    let b = b.unwrap();
    let one = Software::new();
    let two = Software::new();
    let pw = browser_wrap(&one.prf(&a), &f.dek, &f.user, "passkey");
    let other = browser_wrap(&two.prf(&b), &f.dek, &f.user, "passkey");
    let (first, second) = tokio::join!(
        f.auth.registration_finish(
            str_field(&a, "ceremony"),
            one.registration(&a, ORIGIN, true),
            pw,
            None,
            NOW
        ),
        f.auth.registration_finish(
            str_field(&b, "ceremony"),
            two.registration(&b, ORIGIN, true),
            other,
            None,
            NOW
        )
    );
    assert_ne!(first.is_ok(), second.is_ok());
    assert_eq!(f.auth.passkeys(&f.user).await.unwrap().len(), 2);
}

/// Recovery expiry revocation and cross user isolation.
#[tokio::test]
async fn recovery_expiry_revocation_and_cross_user_isolation() {
    let mut f = fixture().await;
    let approval = f
        .auth
        .device_start("cli", vec!["hosts:read".into()], TEST_SOURCE, NOW)
        .await
        .unwrap();
    // Recovery, not the approval ceremony, is under test here.
    f.auth
        .approve_without_passkey_for_tests(&f.session, str_field(&approval, "user_code"), NOW)
        .await
        .unwrap();
    let api_key = f
        .auth
        .device_redeem(str_field(&approval, "poll_token"), NOW)
        .await
        .unwrap();
    let token = f
        .auth
        .recovery_start(&f.user, f.words.clone(), NOW)
        .await
        .unwrap();
    assert!(f.auth.legacy_ready(&token, NOW + 2 * DAY).await.is_err());
    let token = f
        .auth
        .recovery_start(&f.user, f.words.clone(), NOW + 2 * DAY)
        .await
        .unwrap();
    let start = f.auth.legacy_ready(&token, NOW + 3 * DAY).await.unwrap();
    let replacement = Software::new();
    finish_replacement(&f, &start, &replacement, NOW + 3 * DAY).await;
    assert!(f.auth.api_authorize(&api_key, "hosts:read").await.is_err());
    let login = f.auth.login_start(&f.user, NOW + 3 * DAY).await.unwrap();
    assert!(
        f.auth
            .login_finish(
                str_field(&login, "ceremony"),
                f.software.login(&login, ORIGIN, true),
                "stolen",
                NOW + 3 * DAY
            )
            .await
            .is_err()
    );
    let other = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES (?,'other',0,'unused','other','Other')")
        .bind(&other)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let mut tx = f.auth.pool.begin().await.unwrap();
    let other_token = random();
    insert_session(&mut tx, &other_token, &other, "other device", NOW, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(f.auth.wraps(&other_token, NOW).await.unwrap(), json!([]));
    assert_eq!(f.auth.api_list(&other_token, NOW).await.unwrap(), json!([]));
}

/// Stale passkey counters, recovery cancellation and tampered key wraps are all refused.
#[tokio::test]
async fn stale_counters_recovery_cancellation_and_wrap_tampering() {
    let mut f = fixture().await;
    let a = f.auth.login_start(&f.user, NOW).await.unwrap();
    let b = f.auth.login_start(&f.user, NOW).await.unwrap();
    let old = f.software.login(&a, ORIGIN, true);
    let new = f.software.login(&b, ORIGIN, true);
    f.auth
        .login_finish(str_field(&b, "ceremony"), new, "phone", NOW)
        .await
        .unwrap();
    assert!(
        f.auth
            .login_finish(str_field(&a, "ceremony"), old, "phone", NOW)
            .await
            .is_err()
    );
    let start = f.auth.login_start(&f.user, NOW).await.unwrap();
    let mut proof = f.software.login(&start, ORIGIN, true);
    proof["response"]["userHandle"] = json!(B64.encode(Uuid::new_v4().as_bytes()));
    assert!(
        f.auth
            .login_finish(str_field(&start, "ceremony"), proof, "phone", NOW)
            .await
            .is_err()
    );
    bind_tap(&f.auth, &f.session, json!({"kind":"passkey.add"}), NOW).await;
    let start = f.auth.add_start(&f.session, NOW).await.unwrap();
    let software = Software::new();
    f.auth.logout(&f.session).await.unwrap();
    let wrap = browser_wrap(&software.prf(&start), &f.dek, &f.user, "passkey");
    assert!(
        f.auth
            .registration_finish(
                str_field(&start, "ceremony"),
                software.registration(&start, ORIGIN, true),
                wrap,
                None,
                NOW
            )
            .await
            .is_err()
    );
    let mut wrap = browser_wrap(&rand::random::<[u8; 32]>(), &f.dek, &f.user, "passkey");
    wrap.nonce = B64.encode([0; 11]);
    assert!(wrap.validate().is_err());
    let material = rand::random::<[u8; 32]>();
    let mut wrap = browser_wrap(&material, &f.dek, &f.user, "passkey");
    let mut ciphertext = B64.decode(&wrap.ciphertext).unwrap();
    ciphertext[0] ^= 1;
    wrap.ciphertext = B64.encode(ciphertext);
    assert!(unwrap_browser(&material, &wrap, &f.user, "passkey").is_err());
}
/// A recovery with the old words, paused after its Argon2 check while a rotation commits, is denied.
#[tokio::test]
async fn review_old_words_race_rotation() {
    let f = fixture().await;
    let first = f
        .auth
        .recovery_start(&f.user, f.words.clone(), NOW)
        .await
        .unwrap();
    let pause = Arc::new(RecoveryPause::default());
    *f.auth.recovery_pause.lock().await = Some(pause.clone());
    let auth = f.auth.clone();
    let user = f.user.clone();
    let old_words = f.words.clone();
    let request =
        tokio::spawn(async move { auth.recovery_start(&user, old_words, NOW + DAY).await });
    // Pause after actual Argon2 verification, then commit the complete replacement.
    pause.verified.notified().await;
    let start = f.auth.legacy_ready(&first, NOW + DAY).await.unwrap();
    let replacement = Software::new();
    let words = str_field(&start, "recovery_words").to_owned();
    f.auth
        .registration_finish(
            str_field(&start, "ceremony"),
            replacement.registration(&start, ORIGIN, true),
            browser_wrap(&replacement.prf(&start), &f.dek, &f.user, "passkey"),
            Some(browser_wrap(
                &recovery_ikm(&words),
                &f.dek,
                &f.user,
                "recovery",
            )),
            NOW + DAY,
        )
        .await
        .unwrap();
    pause.resume.notify_one();
    assert!(
        matches!(request.await.unwrap(), Err(Error::Denied)),
        "revoked recovery words created an authorized request after replacement"
    );
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM recovery")
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
    assert!(f.auth.session(&f.session, NOW + DAY).await.is_err());
    assert!(
        f.auth
            .recovery_start(&f.user, words, NOW + DAY)
            .await
            .is_ok()
    );
}

/// Review invalid device polling exhausts browser budget.
#[tokio::test]
async fn review_invalid_device_polling_exhausts_browser_budget() {
    let f = fixture().await;
    let app = router(f.auth.clone());
    for index in 0..120 {
        let request = axum::http::Request::builder()
            .method("POST")
            .uri("/auth/device-redeem")
            .header("Content-Type", "application/json")
            .body(axum::body::Body::from(r#"{"token":"invalid"}"#))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        // No process-wide device bucket exists to exhaust (#263); per-source
        // limits are the runtime middleware's, which this router omits.
        assert_eq!(
            response.status(),
            axum::http::StatusCode::UNAUTHORIZED,
            "poll {index}"
        );
    }
    let request = axum::http::Request::builder()
        .method("POST")
        .uri("/auth/login-start")
        .header("Origin", ORIGIN)
        .header("Content-Type", "application/json")
        .body(axum::body::Body::from(
            serde_json::to_vec(&json!({})).unwrap(),
        ))
        .unwrap();
    assert_eq!(
        app.oneshot(request).await.unwrap().status(),
        axum::http::StatusCode::OK,
        "unauthenticated CLI polling denied a legitimate browser login"
    );
}

/// Drives setup, passkey registration, both wire legs, and a dropped/resumed browser connection.
#[tokio::test]
async fn server_setup_terminal_echo_and_resume_preserve_offsets_once() {
    let data_dir = std::env::temp_dir().join(format!("infraternal-ws-{}", rand::random::<u64>()));
    let (server_agent_socket, agent_socket) = UnixStream::pair().expect("agent socketpair");
    let input_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let stub_count = input_count.clone();
    let stub = tokio::spawn(test_leg_b_agent(agent_socket, stub_count));
    let (app, setup_token) = router_with_agent(
        ServerConfig {
            listen: "127.0.0.1:0".parse().expect("listen address"),
            data_dir: data_dir.clone(),
            public_origin: ORIGIN.to_owned(),
            passkey_domain: None,
            web_root: None,
            tls: Some(TlsFiles {
                certificate: PathBuf::from("unused.crt"),
                private_key: PathBuf::from("unused.key"),
            }),
            behind_proxy: false,
            trusted_proxies: Vec::new(),
        },
        EmbeddedAgent::from_test_socket(server_agent_socket),
    )
    .await
    .expect("server router");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test listener");
    let address = listener.local_addr().expect("listener address");
    let serving_app = app.clone();
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            serving_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let unauthenticated = match connect_async(test_ws_request_without_cookie(address)).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => response.status(),
        Err(error) => panic!("unexpected unauthenticated websocket error: {error}"),
        Ok(_) => panic!("unauthenticated websocket upgraded"),
    };
    assert_eq!(unauthenticated, axum::http::StatusCode::UNAUTHORIZED);
    let (user_id, cookie) = register_over_http(&app, &setup_token).await;
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::new().filename(data_dir.join("infraternal.sqlite")))
        .await
        .expect("test database connection");

    let (mut first, _) = connect_async(test_ws_request(address, &cookie))
        .await
        .expect("first websocket");
    assert_server_hello(&mut first).await;
    client_ws_send(
        &mut first,
        0,
        &Frame::Hello {
            version: 1,
            caps: 0,
            client_info: "software-authenticator-test",
        },
    )
    .await;
    let (connection_id, resume_token) = read_welcome(&mut first).await;
    client_ws_send(
        &mut first,
        0,
        &Frame::Call {
            call_id: 7,
            action_id: "terminal.open",
            input_json: br#"{"cols":80,"rows":24,"px_w":0,"px_h":0}"#,
        },
    )
    .await;
    let open = read_client_frame(&mut first).await;
    let decoded = decode_muxed_frame(&open).expect("terminal.open result frame");
    let session_id = match decoded.frame {
        Frame::Result {
            call_id: 7,
            ok: true,
            json,
        } => decode_test_session_id(str_field(
            &serde_json::from_slice(json).expect("terminal.open result JSON"),
            "session_id",
        )),
        _ => panic!("server did not return terminal.open result"),
    };
    assert_eq!(
        decode_muxed_frame(&open).expect("result frame").stream_id,
        0
    );

    client_ws_send(
        &mut first,
        1,
        &Frame::AttachTerm {
            session_id: &session_id,
            last_out_seq: 0,
            last_in_seq: 0,
        },
    )
    .await;
    let attached = read_client_frame(&mut first).await;
    let decoded = decode_muxed_frame(&attached).expect("attach acknowledgement");
    assert!(
        matches!(decoded.frame, Frame::Ack { in_seq_acked: 0 }),
        "unexpected attach frame variant: {:?}",
        std::mem::discriminant(&decoded.frame)
    );
    client_ws_send(&mut first, 1, &Frame::Credit { bytes: 4 }).await;
    client_ws_send(
        &mut first,
        1,
        &Frame::Input {
            in_seq: 0,
            bytes: b"echo hi\n",
        },
    )
    .await;
    let (first_output, input_acknowledged) = read_partial_terminal(&mut first).await;
    assert_eq!(first_output, b"echo");
    assert!(input_acknowledged);
    drop(first);
    wait_connection_inactive(&pool, &connection_id).await;
    let acked_bytes: Vec<u8> = sqlx::query_scalar(
        "SELECT input_acked_u64 FROM terminal_sessions WHERE user_id=? AND id=?",
    )
    .bind(&user_id)
    .bind(session_id.as_slice())
    .fetch_one(&pool)
    .await
    .expect("persisted terminal input offset");
    assert_eq!(
        u64::from_be_bytes(acked_bytes.try_into().expect("eight-byte offset")),
        8
    );

    let (mut resumed, _) = connect_async(test_ws_request(address, &cookie))
        .await
        .expect("resumed websocket");
    assert_server_hello(&mut resumed).await;
    client_ws_send(
        &mut resumed,
        0,
        &Frame::Hello {
            version: 1,
            caps: 1,
            client_info: "software-authenticator-test",
        },
    )
    .await;
    client_ws_send(
        &mut resumed,
        0,
        &Frame::Resume {
            connection_id: &connection_id,
            resume_token: &resume_token,
        },
    )
    .await;
    let (resumed_id, rotated_token) = read_welcome(&mut resumed).await;
    assert_eq!(resumed_id, connection_id);
    assert_ne!(rotated_token, resume_token);
    client_ws_send(
        &mut resumed,
        1,
        &Frame::AttachTerm {
            session_id: &session_id,
            last_out_seq: 4,
            last_in_seq: 8,
        },
    )
    .await;
    let attached = read_client_frame(&mut resumed).await;
    assert!(matches!(
        decode_muxed_frame(&attached)
            .expect("resumed attach acknowledgement")
            .frame,
        Frame::Ack { in_seq_acked: 8 }
    ));
    client_ws_send(&mut resumed, 1, &Frame::Credit { bytes: 1024 }).await;
    let remaining = read_terminal_output(&mut resumed).await;
    client_ws_send(
        &mut resumed,
        1,
        &Frame::Input {
            in_seq: 0,
            bytes: b"echo hi\n",
        },
    )
    .await;
    // A duplicate below the durable input cursor is discarded without another
    // Ack. A control reply orders its processing before the at-most-once check;
    // any already queued cursor confirmation is still pre-logout traffic.
    client_ws_send(
        &mut resumed,
        0,
        &Frame::Ping {
            nonce: 7,
            sent_us: 0,
        },
    )
    .await;
    loop {
        let wire = read_client_frame(&mut resumed).await;
        let decoded = decode_muxed_frame(&wire).unwrap();
        match (decoded.stream_id, decoded.frame) {
            (
                0,
                Frame::Pong {
                    nonce: 7,
                    sent_us: 0,
                },
            ) => break,
            (1, Frame::Ack { in_seq_acked: 8 }) => {}
            _ => panic!("unexpected replay control response"),
        }
    }
    let mut complete_output = first_output;
    complete_output.extend_from_slice(&remaining);
    assert_eq!(complete_output, b"echo hi\r\nhi\r\n");
    assert_eq!(input_count.load(std::sync::atomic::Ordering::Relaxed), 1);
    client_ws_send(
        &mut resumed,
        1,
        &Frame::Close {
            code: 1000,
            reason: "detach",
        },
    )
    .await;

    let logout = axum::http::Request::builder()
        .method("POST")
        .uri("/auth/logout")
        .header(axum::http::header::ORIGIN, ORIGIN)
        .header(axum::http::header::COOKIE, &cookie)
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from("{}"))
        .expect("logout request");
    let mut logout = logout;
    logout
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(SocketAddr::from((
            [127, 0, 0, 1],
            49152,
        ))));
    assert_eq!(
        app.clone()
            .oneshot(logout)
            .await
            .expect("logout response")
            .status(),
        axum::http::StatusCode::OK
    );
    tokio::time::timeout(
        Duration::from_millis(1500),
        assert_socket_closed(&mut resumed),
    )
    .await
    .expect("logout did not invalidate live terminal socket");

    drop(resumed);
    server.abort();
    let _ = server.await;
    stub.abort();
    let _ = stub.await;
    drop(app);
    pool.close().await;
    std::fs::remove_dir_all(data_dir).expect("remove temporary server data");
}

/// Complete the HTTP registration fixture with a full-strength 24-word recovery phrase.
pub(crate) async fn register_over_http(app: &axum::Router, setup_token: &str) -> (String, String) {
    let (status, start_headers, start) = http_post_json(
        app,
        "setup-start",
        json!({"token":setup_token,"name":"owner"}),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK);
    let user_id = str_field(&start, "user_id").to_owned();
    let words = bip39::Mnemonic::generate(bip39::WordCount::Words24)
        .unwrap()
        .to_string();
    let software = Software::new();
    let dek = rand::random::<[u8; 32]>();
    let passkey_wrap = browser_wrap(&software.prf(&start), &dek, &user_id, "passkey");
    let recovery_wrap = browser_wrap(
        &recovery_material(&words, "wrap"),
        &dek,
        &user_id,
        "recovery",
    );
    let proof = software.registration(&start, ORIGIN, true);
    let binding = start_headers[axum::http::header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let (status, headers, _) = http_post_json_with_cookie(
        app,
        "registration-finish",
        json!({
            "ceremony":start["ceremony"],
            "proof":proof,
            "passkey_wrap":passkey_wrap,
            "recovery_verifier":recovery_verifier(&words),
            "recovery_wrap":recovery_wrap,
        }),
        binding,
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK);
    let cookie = headers
        .get(axum::http::header::SET_COOKIE)
        .expect("registered session cookie")
        .to_str()
        .expect("cookie header")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_owned();
    (user_id, cookie)
}

async fn http_post_json(
    app: &axum::Router,
    action: &str,
    value: Value,
) -> (axum::http::StatusCode, axum::http::HeaderMap, Value) {
    http_post_json_with_optional_cookie(app, action, value, None).await
}

async fn http_post_json_with_cookie(
    app: &axum::Router,
    action: &str,
    value: Value,
    cookie: &str,
) -> (axum::http::StatusCode, axum::http::HeaderMap, Value) {
    http_post_json_with_optional_cookie(app, action, value, Some(cookie)).await
}

async fn http_post_json_with_optional_cookie(
    app: &axum::Router,
    action: &str,
    value: Value,
    cookie: Option<&str>,
) -> (axum::http::StatusCode, axum::http::HeaderMap, Value) {
    http_post_json_with_headers(app, action, value, cookie, axum::http::HeaderMap::new()).await
}

// Optional metadata remains test-only; all probes use the same production HTTP adapter.
async fn http_post_json_with_headers(
    app: &axum::Router,
    action: &str,
    value: Value,
    cookie: Option<&str>,
    headers: axum::http::HeaderMap,
) -> (axum::http::StatusCode, axum::http::HeaderMap, Value) {
    let mut builder = axum::http::Request::builder()
        .method("POST")
        .uri(format!("/auth/{action}"))
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .header(axum::http::header::ORIGIN, ORIGIN);
    for (name, value) in &headers {
        builder = builder.header(name, value);
    }
    if let Some(cookie) = cookie {
        builder = builder.header(axum::http::header::COOKIE, cookie);
    }
    let mut request = builder
        .body(axum::body::Body::from(
            serde_json::to_vec(&value).expect("HTTP JSON"),
        ))
        .expect("auth HTTP request");
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(SocketAddr::from((
            [127, 0, 0, 1],
            49152,
        ))));
    let response = app
        .clone()
        .oneshot(request)
        .await
        .expect("auth HTTP response");
    let status = response.status();
    let headers = response.headers().clone();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("auth HTTP body")
        .to_bytes();
    let value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).expect("auth JSON response")
    };
    (status, headers, value)
}

fn test_ws_request(
    address: SocketAddr,
    cookie: &str,
) -> tokio_tungstenite::tungstenite::http::Request<()> {
    let mut request = format!("ws://{address}/v1/ws")
        .into_client_request()
        .expect("websocket request");
    request.headers_mut().insert(
        axum::http::header::ORIGIN,
        axum::http::HeaderValue::from_static(ORIGIN),
    );
    request.headers_mut().insert(
        axum::http::header::COOKIE,
        axum::http::HeaderValue::from_str(cookie).expect("session cookie"),
    );
    request
}

fn test_ws_request_without_cookie(
    address: SocketAddr,
) -> tokio_tungstenite::tungstenite::http::Request<()> {
    let mut request = format!("ws://{address}/v1/ws")
        .into_client_request()
        .expect("unauthenticated websocket request");
    request.headers_mut().insert(
        axum::http::header::ORIGIN,
        axum::http::HeaderValue::from_static(ORIGIN),
    );
    request
}

async fn assert_server_hello<S>(socket: &mut S)
where
    S: Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
        + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin,
{
    let wire = read_client_frame(socket).await;
    let decoded = decode_muxed_frame(&wire).expect("server Hello frame");
    assert_eq!(decoded.stream_id, 0);
    assert!(matches!(decoded.frame, Frame::Hello { version: 1, .. }));
}

async fn read_welcome<S>(socket: &mut S) -> ([u8; 16], [u8; 32])
where
    S: Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
        + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin,
{
    let wire = read_client_frame(socket).await;
    let decoded = decode_muxed_frame(&wire).expect("Welcome frame");
    assert_eq!(decoded.stream_id, 0);
    match decoded.frame {
        Frame::Welcome {
            connection_id,
            resume_token,
            resume_window_seconds,
            ..
        } => {
            assert_eq!(resume_window_seconds, 120);
            (*connection_id, *resume_token)
        }
        _ => panic!("server did not send Welcome"),
    }
}

async fn client_ws_send<S>(socket: &mut S, stream_id: u32, frame: &Frame<'_>)
where
    S: futures_util::Sink<Message> + Unpin,
    S::Error: std::fmt::Debug,
{
    let mut encoded = Vec::with_capacity(128);
    encode_muxed_frame_into(stream_id, frame, &mut encoded).expect("encode websocket frame");
    socket
        .send(Message::Binary(Bytes::from(encoded)))
        .await
        .expect("send websocket frame");
}

async fn read_client_frame<S>(socket: &mut S) -> Bytes
where
    S: Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
        + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin,
{
    loop {
        match socket
            .next()
            .await
            .expect("websocket message")
            .expect("websocket frame")
        {
            Message::Binary(bytes) => {
                if let Ok(decoded) = decode_muxed_frame(&bytes)
                    && let Frame::Ping { nonce, sent_us } = decoded.frame
                {
                    client_ws_send(socket, decoded.stream_id, &Frame::Pong { nonce, sent_us })
                        .await;
                } else {
                    return bytes;
                }
            }
            Message::Ping(bytes) => socket
                .send(Message::Pong(bytes))
                .await
                .expect("websocket pong"),
            Message::Pong(_) | Message::Frame(_) => {}
            Message::Close(frame) => {
                panic!("server closed websocket unexpectedly: {frame:?}")
            }
            Message::Text(_) => panic!("server sent a text websocket message"),
        }
    }
}

/// Observe authority loss, rather than treating any completed read as a Close.
async fn assert_socket_closed<S>(socket: &mut S)
where
    S: Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    let next = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match socket.next().await {
                // RFC Ping and Pong are transport housekeeping, never
                // authority-bearing output. The server's liveness probe is an
                // RFC Ping due every 25 ms once the last one is answered, so
                // when logout takes longer than that (a loaded host), a probe
                // can arrive before the close (J785, #525).
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                // A protocol heartbeat already in flight cannot prove closure.
                // Continue to actual WebSocket closure; every data/reply frame
                // remains a failure, including an undrained input acknowledgment.
                Some(Ok(Message::Binary(bytes)))
                    if decode_muxed_frame(&bytes).is_ok_and(|decoded| {
                        matches!(decoded.frame, Frame::Ping { .. } | Frame::Pong { .. })
                    }) => {}
                // The server names why it closes (#227) with an application Close
                // frame before the native close; it carries no authority.
                Some(Ok(Message::Binary(ref wire)))
                    if matches!(
                        decode_muxed_frame(wire).map(|d| d.frame),
                        Ok(Frame::Close { .. })
                    ) => {}
                next => break next,
            }
        }
    })
    .await
    .expect("socket must close");
    let diagnostic = match &next {
        Some(Ok(Message::Binary(bytes))) => decode_muxed_frame(bytes).ok().map(|decoded| {
            (
                decoded.stream_id,
                bytes.get(5).copied().unwrap_or_default(),
                match decoded.frame {
                    Frame::Ack { in_seq_acked } => Some(in_seq_acked),
                    _ => None,
                },
                match decoded.frame {
                    Frame::Close { code, .. } => Some(code),
                    _ => None,
                },
            )
        }),
        _ => None,
    };
    assert!(
        matches!(next, None | Some(Ok(Message::Close(_)) | Err(_))),
        "unexpected frame while awaiting WebSocket closure (stream,type,ack,close): {diagnostic:?}"
    );
}

/// J785 (#525): a transport probe (an RFC Ping) that arrives while logout is
/// still closing the socket is not output after logout. Before the fix, the
/// closure check failed on it with "unexpected frame … None" whenever logout
/// took longer than one 25 ms probe tick, which a loaded gate host does.
#[tokio::test]
async fn socket_closure_check_skips_a_transport_probe_before_the_close() {
    let mut socket = futures_util::stream::iter(vec![
        Ok::<_, tokio_tungstenite::tungstenite::Error>(Message::Ping(Bytes::from_static(b"probe"))),
        Ok(Message::Close(None)),
    ]);
    assert_socket_closed(&mut socket).await;
}

async fn read_partial_terminal<S>(socket: &mut S) -> (Vec<u8>, bool)
where
    S: Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
        + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin,
{
    let mut output = Vec::new();
    let mut input_acknowledged = false;
    while output.is_empty() || !input_acknowledged {
        let wire = read_client_frame(socket).await;
        let decoded = decode_muxed_frame(&wire).expect("terminal response frame");
        match decoded.frame {
            Frame::Ack { in_seq_acked: 8 } => input_acknowledged = true,
            Frame::Output { out_seq: 0, bytes } => output.extend_from_slice(bytes),
            _ => {}
        }
    }
    (output, input_acknowledged)
}

async fn read_terminal_output<S>(socket: &mut S) -> Vec<u8>
where
    S: Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
        + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin,
{
    loop {
        let wire = read_client_frame(socket).await;
        let decoded = decode_muxed_frame(&wire).expect("resumed terminal frame");
        if let Frame::Output { out_seq: 4, bytes } = decoded.frame {
            return bytes.to_vec();
        }
    }
}

fn decode_test_session_id(value: &str) -> [u8; 16] {
    assert_eq!(value.len(), 32);
    let mut session = [0_u8; 16];
    for (index, byte) in session.iter_mut().enumerate() {
        let offset = index * 2;
        *byte = u8::from_str_radix(&value[offset..offset + 2], 16).expect("session id hex");
    }
    session
}

async fn wait_connection_inactive(pool: &sqlx::SqlitePool, id: &[u8; 16]) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let active: Option<i64> =
            sqlx::query_scalar("SELECT active FROM websocket_connections WHERE connection_id=?")
                .bind(id.as_slice())
                .fetch_optional(pool)
                .await
                .expect("resume row query");
        if active == Some(0) {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "socket did not enter resume state"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Test-only leg-B implementation: it returns one deterministic session and resumes a fixed PTY transcript.
async fn test_leg_b_agent(
    mut socket: UnixStream,
    input_count: std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    const OUTPUT: &[u8] = b"echo hi\r\nhi\r\n";
    let mut receive = BytesMut::with_capacity(1024);
    let hello = read_leg_b_frame(&mut socket, &mut receive)
        .await
        .expect("server Hello");
    assert!(matches!(
        decode_muxed_frame(&hello).expect("Hello frame").frame,
        Frame::Hello { version: 1, .. }
    ));
    leg_b_send(
        &mut socket,
        0,
        &Frame::Hello {
            version: 1,
            caps: 0,
            client_info: "test-agent-stub",
        },
    )
    .await;

    let session_id = [0x42; 16];
    let session_id_json = "42".repeat(16);
    let mut terminal_stream = None;
    let mut output_cursor = 0_usize;
    let mut input_acked = 0_u64;
    let mut credit = 0_u64;
    let mut command_seen = false;
    loop {
        let Some(wire) = read_leg_b_frame(&mut socket, &mut receive).await else {
            return;
        };
        let Ok(decoded) = decode_muxed_frame(&wire) else {
            return;
        };
        let stream_id = decoded.stream_id;
        match decoded.frame {
            Frame::Call {
                call_id,
                action_id: "terminal.open",
                ..
            } => {
                let json = serde_json::to_vec(&json!({"session_id":session_id_json}))
                    .expect("stub result JSON");
                leg_b_send(
                    &mut socket,
                    0,
                    &Frame::Result {
                        call_id,
                        ok: true,
                        json: &json,
                    },
                )
                .await;
            }
            Frame::AttachTerm {
                session_id: received,
                last_out_seq,
                last_in_seq,
            } => {
                assert_eq!(*received, session_id);
                terminal_stream = Some(stream_id);
                output_cursor = usize::try_from(last_out_seq).expect("output offset");
                input_acked = input_acked.max(last_in_seq);
                credit = 0;
            }
            Frame::Credit { bytes } => {
                credit = credit.saturating_add(u64::from(bytes));
                stub_flush_output(
                    &mut socket,
                    terminal_stream,
                    &mut output_cursor,
                    &mut credit,
                    command_seen,
                    OUTPUT,
                )
                .await;
            }
            Frame::Input { in_seq, bytes } => {
                input_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let end = in_seq + u64::try_from(bytes.len()).expect("input length");
                if end > input_acked {
                    assert!(in_seq <= input_acked);
                    input_acked = end;
                    command_seen = true;
                }
                leg_b_send(
                    &mut socket,
                    stream_id,
                    &Frame::Ack {
                        in_seq_acked: input_acked,
                    },
                )
                .await;
                stub_flush_output(
                    &mut socket,
                    terminal_stream,
                    &mut output_cursor,
                    &mut credit,
                    command_seen,
                    OUTPUT,
                )
                .await;
            }
            Frame::Close { .. } if terminal_stream == Some(stream_id) => {
                terminal_stream = None;
                credit = 0;
            }
            // The echo fixture models a live transport even when host scheduling
            // makes setup/replay take longer than a heartbeat interval.
            Frame::Ping { nonce, sent_us } => {
                leg_b_send(&mut socket, stream_id, &Frame::Pong { nonce, sent_us }).await;
            }
            _ => {}
        }
    }
}

async fn stub_flush_output(
    socket: &mut UnixStream,
    stream: Option<u32>,
    cursor: &mut usize,
    credit: &mut u64,
    command_seen: bool,
    output: &[u8],
) {
    let Some(stream) = stream else {
        return;
    };
    if !command_seen || *credit == 0 || *cursor >= output.len() {
        return;
    }
    let available = usize::try_from(*credit).unwrap_or(usize::MAX);
    let end = cursor.saturating_add(available).min(output.len());
    let start_seq = u64::try_from(*cursor).expect("stub output sequence");
    let bytes = &output[*cursor..end];
    leg_b_send(
        socket,
        stream,
        &Frame::Output {
            out_seq: start_seq,
            bytes,
        },
    )
    .await;
    *credit -= u64::try_from(bytes.len()).expect("stub output length");
    *cursor = end;
}

async fn read_leg_b_frame(socket: &mut UnixStream, receive: &mut BytesMut) -> Option<Bytes> {
    let mut scratch = [0_u8; 4096];
    loop {
        match decode_muxed_frame(receive) {
            Ok(decoded) => return Some(receive.split_to(decoded.wire_len).freeze()),
            Err(infraternal_protocol::DecodeError::Incomplete) => {}
            Err(_) => return None,
        }
        let read = socket.read(&mut scratch).await.ok()?;
        if read == 0 {
            return None;
        }
        receive.extend_from_slice(&scratch[..read]);
    }
}

async fn leg_b_send(socket: &mut UnixStream, stream_id: u32, frame: &Frame<'_>) {
    let mut encoded = Vec::with_capacity(128);
    encode_muxed_frame_into(stream_id, frame, &mut encoded).expect("encode leg-B frame");
    socket.write_all(&encoded).await.expect("write leg-B frame");
}

/// New enrollments share a public input; credential PRF and UUID AAD retain key isolation.
#[tokio::test]
async fn enrollment_prf_input_matches_discoverable_login() {
    let (auth, token) = empty().await;
    let a = auth.legacy_setup(&token, "owner", NOW).await.unwrap();
    let b = auth.legacy_setup(&token, "owner", NOW).await.unwrap();
    assert_ne!(a["user_id"], b["user_id"]);
    assert_eq!(
        a["options"]["publicKey"]["extensions"]["prf"],
        b["options"]["publicKey"]["extensions"]["prf"],
        "new enrollments must use the public discoverable PRF input"
    );
    let login = auth.discoverable_login_start(NOW).await.unwrap();
    assert_eq!(
        login["options"]["publicKey"]["extensions"]["prf"],
        a["options"]["publicKey"]["extensions"]["prf"]
    );
}

/// Resident assertions bind the discovered handle to a live credential and latest counter.
#[tokio::test]
async fn discoverable_login_handle_credential_counter_and_replay() {
    let mut f = fixture().await;
    let start = f.auth.discoverable_login_start(NOW).await.unwrap();
    assert_eq!(start["options"]["publicKey"]["allowCredentials"], json!([]));
    assert_eq!(
        start["options"]["publicKey"]["extensions"]["prf"]["eval"]["first"],
        constant_prf_input()
    );
    let mut proof = f.software.login(&start, ORIGIN, true);
    proof["response"]["userHandle"] =
        json!(B64.encode(Uuid::parse_str(&f.user).unwrap().as_bytes()));
    let token = f
        .auth
        .login_finish(
            str_field(&start, "ceremony"),
            proof.clone(),
            "resident",
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(f.auth.session(&token, NOW).await.unwrap().user_id, f.user);
    assert!(
        f.auth
            .login_finish(str_field(&start, "ceremony"), proof, "resident", NOW)
            .await
            .is_err()
    );
    for handle in [
        Value::Null,
        json!(B64.encode([1_u8; 15])),
        json!(B64.encode(Uuid::new_v4().as_bytes())),
    ] {
        let start = f.auth.discoverable_login_start(NOW).await.unwrap();
        let mut proof = f.software.login(&start, ORIGIN, true);
        proof["response"]["userHandle"] = handle;
        assert!(
            f.auth
                .login_finish(str_field(&start, "ceremony"), proof, "resident", NOW)
                .await
                .is_err()
        );
    }
    let start = f.auth.discoverable_login_start(NOW).await.unwrap();
    let mut stranger = Software::new();
    let mut proof = stranger.login(&start, ORIGIN, true);
    proof["response"]["userHandle"] =
        json!(B64.encode(Uuid::parse_str(&f.user).unwrap().as_bytes()));
    assert!(
        f.auth
            .login_finish(str_field(&start, "ceremony"), proof, "resident", NOW)
            .await
            .is_err()
    );
    // A new challenge with the same nonzero counter must fail against current storage.
    f.software.counter = 0;
    let start = f.auth.discoverable_login_start(NOW).await.unwrap();
    let mut proof = f.software.login(&start, ORIGIN, true);
    proof["response"]["userHandle"] =
        json!(B64.encode(Uuid::parse_str(&f.user).unwrap().as_bytes()));
    assert!(
        f.auth
            .login_finish(str_field(&start, "ceremony"), proof, "resident", NOW)
            .await
            .is_err()
    );
}

/// Legacy ciphertext retains v1 while new credentials expose their exact constant input.
#[tokio::test]
async fn authenticated_prf_metadata_preserves_legacy_envelopes() {
    let f = fixture().await;
    let wraps = f.auth.wraps(&f.session, NOW).await.unwrap();
    let entries = wraps.as_array().unwrap();
    assert_eq!(
        entries
            .iter()
            .find(|entry| entry["kind"] == "passkey")
            .unwrap()["prf_input"],
        constant_prf_input()
    );
    assert!(
        entries
            .iter()
            .find(|entry| entry["kind"] == "recovery")
            .unwrap()["prf_input"]
            .is_null()
    );
    let legacy_start =
        json!({"options":{"publicKey":{"extensions":{"prf":{"eval":{"first":prf_salt(None)}}}}}});
    let old_wrap = browser_wrap(&f.software.prf(&legacy_start), &f.dek, &f.user, "passkey");
    sqlx::query("UPDATE passkeys SET prf_input=NULL WHERE user_id=?")
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE wraps SET blob=? WHERE user_id=? AND kind='passkey'")
        .bind(serde_json::to_string(&old_wrap).unwrap())
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let login = f.auth.login_start(&f.user, NOW).await.unwrap();
    assert_eq!(
        login["options"]["publicKey"]["extensions"]["prf"]["eval"]["first"],
        prf_salt(None)
    );
    let wraps = f.auth.wraps(&f.session, NOW).await.unwrap();
    let entry = wraps
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["kind"] == "passkey")
        .unwrap();
    assert_eq!(entry["prf_input"], prf_salt(None));
    let wrap: Wrap = serde_json::from_value(entry["wrap"].clone()).unwrap();
    assert!(
        unwrap_browser(&f.software.prf(&login), &wrap, &f.user, "passkey").unwrap() == f.dek,
        "legacy envelope must unwrap the original key"
    );
}

/// Public status reveals the first-run state and scope-correct local command.
#[tokio::test]
async fn public_status_and_discoverable_http_login() {
    let (auth, _) = empty().await;
    let app = router(auth.clone());
    let (status, headers, body) = http_post_json(&app, "status", json!({})).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(
        body,
        json!({
            "setup_required":true,
            "setup_token_command":"infraternal server setup-token",
        })
    );
    let system_app = router(
        auth.clone()
            .with_setup_location(true, Some("/srv/owner's data")),
    );
    assert_eq!(
        http_post_json(&system_app, "status", json!({})).await.2,
        json!({
            "setup_required":true,
            // A system service is found from its unit file: no data folder is revealed.
            "setup_token_command":"sudo infraternal server setup-token",
        })
    );
    // A foreground or launchd server names its folder, quoted, from that folder.
    let foreground = router(
        auth.clone()
            .with_setup_location(false, Some("/srv/owner's data")),
    );
    assert_eq!(
        http_post_json(&foreground, "status", json!({})).await.2,
        json!({
            "setup_required":true,
            "setup_token_command":"cd '/srv/owner'\\''s data' && infraternal server setup-token --data .",
        })
    );
    assert_eq!(headers[axum::http::header::CACHE_CONTROL], "no-store");
    assert_eq!(
        http_post_json(&app, "status", json!({"extra":true}))
            .await
            .0,
        axum::http::StatusCode::BAD_REQUEST
    );
    let mut f = fixture().await;
    let app = router(
        f.auth
            .clone()
            .with_setup_location(false, Some("/srv/private")),
    );
    assert_eq!(
        http_post_json(&app, "status", json!({})).await.2,
        json!({
            "setup_required":false,
            "setup_token_command":"infraternal server setup-token",
        })
    );
    let (status, start_headers, start) = http_post_json(&app, "login-start", json!({})).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(start["options"]["publicKey"]["allowCredentials"], json!([]));
    let mut proof = f.software.login(&start, ORIGIN, true);
    proof["response"]["userHandle"] =
        json!(B64.encode(Uuid::parse_str(&f.user).unwrap().as_bytes()));
    let binding = start_headers[axum::http::header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let (status, headers, _) = http_post_json_with_cookie(
        &app,
        "login-finish",
        json!({"ceremony":start["ceremony"],"proof":proof,"device":"resident browser"}),
        binding,
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK);
    let cookie = headers[axum::http::header::SET_COOKIE].to_str().unwrap();
    let (cookie_name, token) = cookie.split(';').next().unwrap().split_once('=').unwrap();
    assert!(cookie_name.starts_with("__Host-infraternal-session-"));
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    assert!(f.auth.session(token, now).await.is_err());
    assert_eq!(
        f.auth.unlock_session(token, now).await.unwrap().user_id,
        f.user
    );
    f.auth
        .unlock_finish(token, &super::sessions::pending_transaction(token), now)
        .await
        .unwrap();
    assert_eq!(f.auth.session(token, now).await.unwrap().user_id, f.user);
}

/// New setup callers identify the passkey separately from the human-facing label.
#[tokio::test]
async fn setup_start_accepts_username_and_display_name() {
    let (auth, setup_token) = empty().await;
    let app = router(auth.clone());
    let (status, _, default_body) = http_post_json(
        &app,
        "setup-start",
        json!({"token":setup_token,"username":"ada_default"}),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(
        default_body["options"]["publicKey"]["user"]["displayName"],
        "ada_default"
    );

    let (status, start_headers, body) = http_post_json(
        &app,
        "setup-start",
        json!({
            "token":setup_token,
            "username":"ada",
            "display_name":"Ada Lovelace"
        }),
    )
    .await;

    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(body["options"]["publicKey"]["user"]["name"], "ada");
    assert_eq!(
        body["options"]["publicKey"]["user"]["displayName"],
        "Ada Lovelace"
    );

    let user_id = str_field(&body, "user_id").to_owned();
    let words = bip39::Mnemonic::generate(bip39::WordCount::Words24)
        .unwrap()
        .to_string();
    let software = Software::new();
    let dek = rand::random::<[u8; 32]>();
    let passkey_wrap = browser_wrap(&software.prf(&body), &dek, &user_id, "passkey");
    let recovery_wrap = browser_wrap(
        &recovery_material(&words, "wrap"),
        &dek,
        &user_id,
        "recovery",
    );
    let binding = start_headers[axum::http::header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let (status, headers, _) = http_post_json_with_cookie(
        &app,
        "registration-finish",
        json!({
            "ceremony":body["ceremony"],
            "proof":software.registration(&body, ORIGIN, true),
            "passkey_wrap":passkey_wrap,
            "recovery_verifier":recovery_verifier(&words),
            "recovery_wrap":recovery_wrap
        }),
        binding,
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK);
    let cookie = headers[axum::http::header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let (status, _, session) =
        http_post_json_with_cookie(&app, "session", json!({}), &cookie).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(session["user_id"], user_id);
    assert_eq!(session["username"], "ada");
    assert_eq!(session["display_name"], "Ada Lovelace");
}

/// A token check reports validity without consuming the capability used by owner enrollment.
#[tokio::test]
async fn setup_check_is_non_consuming_and_closes_after_owner_creation() {
    let (auth, setup_token) = empty().await;
    let app = router(auth);

    let (status, _, _) = http_post_json(&app, "setup-check", json!({"token":"wrong-token"})).await;
    assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);

    let (status, headers, body) =
        http_post_json(&app, "setup-check", json!({"token":setup_token})).await;
    assert_eq!(status, axum::http::StatusCode::NO_CONTENT);
    assert_eq!(headers[axum::http::header::CACHE_CONTROL], "no-store");
    assert!(!headers.contains_key(axum::http::header::SET_COOKIE));
    assert_eq!(body, Value::Null);

    // A real registration proves the check did not consume the one-shot token.
    register_over_http(&app, &setup_token).await;
    let (status, _, _) = http_post_json(&app, "setup-check", json!({"token":setup_token})).await;
    assert_eq!(status, axum::http::StatusCode::NOT_FOUND);
}

/// Enrollment rejects invalid usernames, overlong labels and an account-name collision.
#[tokio::test]
async fn setup_identity_validation_and_uniqueness() {
    let (auth, setup_token) = empty().await;
    for username in ["a", "Ada", "ada.name", "has space", "ümlaut"] {
        assert!(matches!(
            auth.setup_start_with_identity(&setup_token, username, None, NOW)
                .await,
            Err(Error::Invalid)
        ));
    }
    let too_long = "x".repeat(33);
    assert!(matches!(
        auth.setup_start_with_identity(&setup_token, &too_long, None, NOW)
            .await,
        Err(Error::Invalid)
    ));
    let too_many_display_chars = "é".repeat(65);
    assert!(matches!(
        auth.setup_start_with_identity(&setup_token, "ada", Some(&too_many_display_chars), NOW)
            .await,
        Err(Error::Invalid)
    ));

    let other = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES (?, 'taken', 0, 'unused', 'taken', 'Taken')")
        .bind(other)
        .execute(&auth.pool)
        .await
        .unwrap();
    assert!(matches!(
        auth.setup_start_with_identity(&setup_token, "taken", None, NOW)
            .await,
        Err(Error::Conflict)
    ));
}

/// The account identity migration adds persisted, unique usernames and display names.
#[tokio::test]
async fn account_identity_schema_has_unique_usernames_and_display_names() {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let _auth = Auth::new(pool.clone(), "auth.example.test", ORIGIN)
        .await
        .unwrap();

    let columns: Vec<String> = sqlx::query("PRAGMA table_info(users)")
        .fetch_all(&pool)
        .await
        .unwrap()
        .iter()
        .map(|row| row.get("name"))
        .collect();
    assert!(columns.iter().any(|column| column == "username"));
    assert!(columns.iter().any(|column| column == "display_name"));

    let username_index: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pragma_index_list('users') WHERE name='users_username_unique'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(username_index, 1);
}

/// Existing labels stay visible while invalid and duplicate names receive stable identities.
#[tokio::test]
async fn account_identity_migration_backfills_legacy_users() {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::raw_sql(
        "CREATE TABLE users (id TEXT PRIMARY KEY, name TEXT NOT NULL, owner INTEGER NOT NULL, recovery_hash TEXT NOT NULL)",
    )
    .execute(&pool)
    .await
    .unwrap();
    let legacy = [
        ("11111111-1111-4111-8111-111111111111", "Ada".to_owned()),
        ("22222222-2222-4222-8222-222222222222", "ADA".to_owned()),
        (
            "33333333-3333-4333-8333-333333333333",
            "bad name!".to_owned(),
        ),
        ("44444444-4444-4444-8444-444444444444", "x".repeat(70)),
    ];
    for (id, name) in &legacy {
        sqlx::query("INSERT INTO users(id,name,owner,recovery_hash) VALUES (?, ?, 0, 'unused')")
            .bind(id)
            .bind(name)
            .execute(&pool)
            .await
            .unwrap();
    }

    sqlx::raw_sql(include_str!("../../migrations/0006_user_identity.sql"))
        .execute(&pool)
        .await
        .unwrap();
    let rows = sqlx::query("SELECT id,username,display_name FROM users ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
    let usernames: Vec<String> = rows.iter().map(|row| row.get("username")).collect();
    assert_eq!(usernames.len(), 4);
    assert_eq!(
        usernames
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len(),
        4
    );
    assert!(
        usernames
            .iter()
            .all(|username| (2..=32).contains(&username.len())
                && username.bytes().all(|byte| byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'_' | b'-')))
    );
    assert_eq!(rows[0].get::<String, _>("display_name"), "Ada");
    assert_eq!(rows[1].get::<String, _>("display_name"), "ADA");
    assert_eq!(rows[3].get::<String, _>("display_name").chars().count(), 64);
}

/// Release-only scale evidence; no authenticator signing cost is included in server finish latency.
#[tokio::test]
#[ignore = "run --release --ignored --nocapture without concurrent builds"]
async fn discoverable_latency_at_pending_capacity() {
    let _guard = SERIAL.lock_for_measurement().await;
    let mut f = fixture().await;
    let second = Software::new();
    bind_tap(&f.auth, &f.session, json!({"kind":"passkey.add"}), NOW).await;
    let add = f.auth.add_start(&f.session, NOW).await.unwrap();
    f.auth
        .registration_finish(
            str_field(&add, "ceremony"),
            second.registration(&add, ORIGIN, true),
            browser_wrap(&second.prf(&add), &f.dek, &f.user, "passkey"),
            None,
            NOW,
        )
        .await
        .unwrap();
    println!(
        "auth scale: owners=1 passkeys=2 pending_limit=1024 arch={} load={}",
        std::env::consts::ARCH,
        std::fs::read_to_string("/proc/loadavg").unwrap().trim()
    );
    let mut now = NOW;
    for identified in [true, false] {
        for prefill in [0, 824] {
            now += CEREMONY + 1;
            for _ in 0..prefill {
                benchmark_start(&f, identified, now).await;
            }
            let rss_before = resident_kib();
            let mut samples = Vec::with_capacity(200);
            for _ in 0..200 {
                let clock = Instant::now();
                benchmark_start(&f, identified, now).await;
                samples.push(clock.elapsed());
            }
            let (p50, p99) = latency_us(&mut samples);
            println!(
                "challenge mode={} pending={}..{} n=200 p50_us={p50} p99_us={p99} rss_before_kib={rss_before} rss_after_kib={}",
                if identified {
                    "identified"
                } else {
                    "discoverable"
                },
                prefill,
                prefill + 200,
                resident_kib()
            );
            assert_eq!(f.auth.pending.lock().await.logins.len(), prefill + 200);
            if !identified {
                assert!(
                    p99 < 1000,
                    "discoverable challenge exceeded local 1 ms budget"
                );
            }
            if prefill == 824 {
                // Identified and anonymous ceremonies have separate pools (#263, J145 P2-1).
                let full = if identified {
                    f.auth.login_start(&f.user, now).await.is_err()
                } else {
                    f.auth.discoverable_login_start(now).await.is_err()
                };
                assert!(full, "pending capacity must fail closed");
            }
        }
    }
    println!(
        "pending inline bytes/unit={} bytes/1024={} (excludes heap/hash-table allocations)",
        std::mem::size_of::<Login>(),
        1024 * std::mem::size_of::<Login>()
    );
    now += CEREMONY + 1;
    for _ in 0..1023 {
        benchmark_start(&f, false, now).await;
    }
    let mut samples = Vec::with_capacity(200);
    for _ in 0..200 {
        let start = f.auth.discoverable_login_start(now).await.unwrap();
        let binding = f
            .auth
            .bind_ceremony(str_field(&start, "ceremony"), &axum::http::HeaderMap::new())
            .await
            .unwrap();
        let headers = axum::http::HeaderMap::from_iter([(axum::http::header::COOKIE, binding)]);
        let mut proof = f.software.login(&start, ORIGIN, true);
        proof["response"]["userHandle"] =
            json!(B64.encode(Uuid::parse_str(&f.user).unwrap().as_bytes()));
        let clock = Instant::now();
        f.auth
            .require_ceremony_binding(str_field(&start, "ceremony"), &headers)
            .await
            .unwrap();
        let token = f
            .auth
            .pending_login_finish(str_field(&start, "ceremony"), proof, "benchmark", now)
            .await
            .unwrap();
        // Include the completion id issued by HTTP, not just the verifier/SQLite path.
        std::hint::black_box(super::sessions::pending_transaction(&token));
        samples.push(clock.elapsed());
    }
    let (p50, p99) = latency_us(&mut samples);
    println!(
        "signed discoverable finish pending=1024 n=200 p50_us={p50} p99_us={p99} (browser binding + pending unlock transaction/id + SQLite memory + real ES256 verifier)"
    );
    assert!(
        p99 < 10_000,
        "discoverable finish exceeded local 10 ms budget"
    );
}

/// Measure either retained identified admission or the new identity-free path through the same facade.
async fn benchmark_start(f: &Fixture, identified: bool, now: i64) {
    let start = if identified {
        f.auth.login_start(&f.user, now).await.unwrap()
    } else {
        f.auth.discoverable_login_start(now).await.unwrap()
    };
    f.auth
        .bind_ceremony(str_field(&start, "ceremony"), &axum::http::HeaderMap::new())
        .await
        .unwrap();
}

/// Nearest-rank percentiles from monotonic durations, sorted outside the timed section.
fn latency_us(samples: &mut [Duration]) -> (u128, u128) {
    samples.sort_unstable();
    let rank = |percent: usize| samples[(samples.len() * percent).div_ceil(100) - 1].as_micros();
    (rank(50), rank(99))
}

/// Whole-process resident memory, not an isolated allocation measurement.
fn resident_kib() -> usize {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

/// Known UUIDs must not turn the public front door into a credential directory.
#[tokio::test]
async fn audit_no_public_credential_listing() {
    let f = fixture().await;
    let app = router(f.auth.clone());
    let known = http_post_json(&app, "login-start", json!({"user_id":f.user})).await;
    let unknown = http_post_json(
        &app,
        "login-start",
        json!({"user_id":Uuid::new_v4().to_string()}),
    )
    .await;
    assert_eq!(known.0, axum::http::StatusCode::UNAUTHORIZED);
    assert_eq!(known.0, unknown.0);
    assert_eq!(known.2, unknown.2);
    assert_eq!(
        http_post_json(&app, "login-start", json!({})).await.2["options"]["publicKey"]["allowCredentials"],
        json!([])
    );
}

/// Independent audit: revocation of an incomplete unlock cannot be denied by admission.
#[tokio::test]
async fn audit_logout_survives_admission_exhaustion() {
    let f = fixture().await;
    let app = router(f.auth.clone());
    for _ in 0..120 {
        assert_eq!(
            http_post_json(&app, "status", json!({})).await.0,
            axum::http::StatusCode::OK
        );
    }
    let request = axum::http::Request::builder()
        .method("POST")
        .uri("/auth/logout")
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .header(axum::http::header::ORIGIN, ORIGIN)
        .header(
            axum::http::header::COOKIE,
            format!("__Host-infraternal={}", f.session),
        )
        .body(axum::body::Body::from("{}"))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    let still_live = f.auth.session(&f.session, NOW).await.is_ok();
    println!(
        "120 browser actions then authenticated logout → expected 200/revoked → actual {} live_session={still_live}",
        response.status()
    );
    assert!(
        !still_live,
        "admission exhaustion blocks mandatory revocation"
    );
}

/// Abandoned unlocks cannot slide, authorize a device, or revive after their deadline.
#[tokio::test]
async fn pending_unlock_expires_without_terminal_authority() {
    let mut f = fixture().await;
    let start = f.auth.discoverable_login_start(NOW).await.unwrap();
    let mut proof = f.software.login(&start, ORIGIN, true);
    proof["response"]["userHandle"] =
        json!(B64.encode(Uuid::parse_str(&f.user).unwrap().as_bytes()));
    let token = f
        .auth
        .pending_login_finish(str_field(&start, "ceremony"), proof, "pending", NOW)
        .await
        .unwrap();
    assert!(f.auth.session(&token, NOW).await.is_err());
    assert!(f.auth.fresh_session(&token, NOW).await.is_err());
    assert!(f.auth.wraps(&token, NOW + CEREMONY - 1).await.is_ok());
    assert!(
        f.auth
            .unlock_finish(
                &token,
                &super::sessions::pending_transaction(&token),
                NOW + CEREMONY
            )
            .await
            .is_err()
    );
    assert!(f.auth.unlock_session(&token, NOW + CEREMONY).await.is_err());
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE token_hash=?")
        .bind(hash(&token))
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(count, 0, "server did not revoke expired incomplete unlock");
}

/// A real passkey tap must produce a one-use code bound to this app's verifier.
#[tokio::test]
async fn native_passkey_code_cannot_act_as_a_cookie_or_cross_verifiers() {
    use super::native_sign_in::{Authorize, Redeem};
    let mut f = fixture().await;
    let verifier = random();
    let challenge = hash(&verifier);
    let action = TapAction::NativeSignIn {
        challenge: challenge.clone(),
    };
    let start = f
        .auth
        .discoverable_login_start_from(NOW, None, Some(&action))
        .await
        .unwrap();
    let mut proof = f.software.login(&start, ORIGIN, true);
    proof["response"]["userHandle"] =
        json!(B64.encode(Uuid::parse_str(&f.user).unwrap().as_bytes()));
    let browser = f
        .auth
        .pending_login_finish(str_field(&start, "ceremony"), proof, "Native app", NOW)
        .await
        .unwrap();
    let authorize = |challenge: String| Authorize {
        pending_transaction: super::sessions::pending_transaction(&browser),
        challenge,
    };
    assert!(
        f.auth
            .native_authorize(&browser, authorize(hash(&random())), NOW)
            .await
            .is_err()
    );
    let code = f
        .auth
        .native_authorize(&browser, authorize(challenge.clone()), NOW)
        .await
        .unwrap();
    assert!(
        f.auth
            .native_authorize(&browser, authorize(challenge), NOW)
            .await
            .is_err()
    );
    assert!(f.auth.unlock_session(&browser, NOW).await.is_err());
    assert!(f.auth.unlock_session(&code, NOW).await.is_err());
    let redeem = |verifier| Redeem {
        code: code.to_string(),
        verifier,
        host_id: None,
    };
    assert!(f.auth.native_redeem(redeem(random()), NOW).await.is_err());
    assert!(
        f.auth
            .native_redeem(redeem(verifier.clone()), NOW + 61)
            .await
            .is_err()
    );
    let (first, second) = tokio::join!(
        f.auth.native_redeem(redeem(verifier.clone()), NOW),
        f.auth.native_redeem(redeem(verifier), NOW),
    );
    let ((Ok(token), Err(Error::Denied)) | (Err(Error::Denied), Ok(token))) = (first, second)
    else {
        panic!("the grant should be spent exactly once");
    };
    assert_eq!(f.auth.session(&token, NOW).await.unwrap().user_id, f.user);
    assert!(f.auth.fresh_session(&token, NOW).await.is_err());
    assert_native_console_revocation(&f, &token).await;
}

/// The sign-in audit is unique, and another account cannot list or revoke this Console.
async fn assert_native_console_revocation(f: &Fixture, token: &str) {
    // Keep the browser refresh on the same clock as the direct passkey ceremony.
    f.auth.set_test_http_time(NOW);
    let app = router(f.auth.clone());
    let cookie = format!("__Host-infraternal={}", f.session);
    let (status, _, sessions) =
        http_post_json_with_cookie(&app, "native-sessions", json!({}), &cookie).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    let sessions = sessions.as_array().unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["name"], "Native app");
    let id = sessions[0]["id"].as_str().unwrap();
    let audit: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT user_id,resource,detail_json FROM mesh_audit WHERE action='auth.native.sign-in'",
    )
    .fetch_all(&f.auth.pool)
    .await
    .unwrap();
    assert_eq!(audit, [(f.user.clone(), id.to_owned(), "{}".into())]);
    sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES ('other','other',0,'unused','other','Other')")
        .execute(&f.auth.pool).await.unwrap();
    let intruder = random();
    sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked) VALUES (?,'other','Browser',?,0,1)")
        .bind(hash(&intruder)).bind(NOW + 60).execute(&f.auth.pool).await.unwrap();
    let other_cookie = format!("__Host-infraternal={intruder}");
    let (status, _, others) =
        http_post_json_with_cookie(&app, "native-sessions", json!({}), &other_cookie).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(others, json!([]));
    let (status, _, _) =
        http_post_json_with_cookie(&app, "native-revoke", json!({"id":id}), &other_cookie).await;
    assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
    let mut revocations = f.auth.revocation_events(&f.user);
    let (status, _, _) =
        http_post_json_with_cookie(&app, "native-revoke", json!({"id":id}), &cookie).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert!(revocations.has_changed().unwrap());
    assert_eq!(*revocations.borrow_and_update(), Some(hash(token)));
    assert!(f.auth.session(token, NOW).await.is_err());
    assert!(f.auth.session(&f.session, NOW).await.is_ok());
}

/// Security test gaps from J1709: deleted passkey before redeem, browser-session refusal in
/// `native-revoke`, and `native-sessions` `before` cursor plus expired-row exclusion.
#[tokio::test]
async fn native_sign_in_security_invariants() {
    use super::native_sign_in::{Authorize, Redeem};
    let mut f = fixture().await;
    f.auth.set_test_http_time(NOW);
    let app = router(f.auth.clone());
    let cookie = format!("__Host-infraternal={}", f.session);

    // 1. native-revoke must refuse an ordinary browser session (native_console=0).
    let browser_seq: i64 =
        sqlx::query_scalar("SELECT login_sequence FROM sessions WHERE token_hash=?")
            .bind(hash(&f.session))
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    let (status, _, _) = http_post_json_with_cookie(
        &app,
        "native-revoke",
        json!({"id": browser_seq.to_string()}),
        &cookie,
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
    assert!(f.auth.session(&f.session, NOW).await.is_ok());

    // 2. native-sessions honors `before` cursor and excludes expired rows.
    let first_tok = random();
    let second_tok = random();
    let expired_tok = random();
    sqlx::query(
        "INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked,native_console,login_sequence) \
         VALUES (?1,?4,'First',?5,0,1,1,10),(?2,?4,'Second',?5,0,1,1,20),(?3,?4,'Expired',?6,0,1,1,30)",
    )
    .bind(hash(&first_tok))
    .bind(hash(&second_tok))
    .bind(hash(&expired_tok))
    .bind(&f.user)
    .bind(NOW + 300)
    .bind(NOW - 1)
    .execute(&f.auth.pool)
    .await
    .unwrap();
    let (status, _, all) =
        http_post_json_with_cookie(&app, "native-sessions", json!({}), &cookie).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    let all = all.as_array().unwrap();
    assert_eq!(all.len(), 2, "expired Console row must be excluded");
    assert_eq!(all[0]["name"], "Second");
    assert_eq!(all[1]["name"], "First");
    let before_id = all[0]["id"].as_str().unwrap();
    let (status, _, older) = http_post_json_with_cookie(
        &app,
        "native-sessions",
        json!({"before": before_id}),
        &cookie,
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK);
    let older = older.as_array().unwrap();
    assert_eq!(older.len(), 1);
    assert_eq!(older[0]["name"], "First");

    // 3. Deleting the passkey between native_authorize and native_redeem refuses redemption.
    let verifier = random();
    let challenge = hash(&verifier);
    let action = TapAction::NativeSignIn {
        challenge: challenge.clone(),
    };
    let start = f
        .auth
        .discoverable_login_start_from(NOW, None, Some(&action))
        .await
        .unwrap();
    let mut proof = f.software.login(&start, ORIGIN, true);
    proof["response"]["userHandle"] =
        json!(B64.encode(Uuid::parse_str(&f.user).unwrap().as_bytes()));
    let browser = f
        .auth
        .pending_login_finish(str_field(&start, "ceremony"), proof, "Native app", NOW)
        .await
        .unwrap();
    let code = f
        .auth
        .native_authorize(
            &browser,
            Authorize {
                pending_transaction: super::sessions::pending_transaction(&browser),
                challenge,
            },
            NOW,
        )
        .await
        .unwrap();
    sqlx::query("DELETE FROM passkeys WHERE user_id=?")
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert!(
        f.auth
            .native_redeem(
                Redeem {
                    code: code.to_string(),
                    verifier,
                    host_id: None,
                },
                NOW,
            )
            .await
            .is_err(),
        "deleting the passkey before redeem must refuse activation"
    );
}

/// `native-authorize` mints a one-use app code and sets no browser cookie, so it must
/// return early in `refresh_session_cookie` without retiring an observed browser cookie.
#[tokio::test]
async fn native_authorize_preserves_observed_browser_cookie() {
    let mut f = fixture().await;
    f.auth.set_test_http_time(NOW);
    let app = router(f.auth.clone());

    let verifier = random();
    let challenge = hash(&verifier);
    let action = TapAction::NativeSignIn {
        challenge: challenge.clone(),
    };
    let start = f
        .auth
        .discoverable_login_start_from(NOW, None, Some(&action))
        .await
        .unwrap();
    let mut proof = f.software.login(&start, ORIGIN, true);
    proof["response"]["userHandle"] =
        json!(B64.encode(Uuid::parse_str(&f.user).unwrap().as_bytes()));
    let pending = f
        .auth
        .pending_login_finish(str_field(&start, "ceremony"), proof, "Native app", NOW)
        .await
        .unwrap();
    let existing_seq: i64 =
        sqlx::query_scalar("SELECT login_sequence FROM sessions WHERE token_hash=?")
            .bind(hash(&f.session))
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    let pending_seq: i64 =
        sqlx::query_scalar("SELECT login_sequence FROM sessions WHERE token_hash=?")
            .bind(hash(&pending))
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    let cookies = format!(
        "__Host-infraternal-session-{existing_seq}-{}={}; __Host-infraternal-session-{pending_seq}-{}={}",
        NOW + 300,
        f.session,
        NOW + 300,
        pending.as_str(),
    );
    let (status, headers, body) = http_post_json_with_cookie(
        &app,
        "native-authorize",
        json!({
            "pending_transaction": super::sessions::pending_transaction(&pending),
            "challenge": challenge,
        }),
        &cookies,
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert!(body["code"].as_str().is_some_and(|c| c.len() == 43));
    assert_eq!(
        headers
            .get_all(axum::http::header::SET_COOKIE)
            .iter()
            .count(),
        0,
        "native-authorize must not retire observed browser cookies"
    );
    assert!(f.auth.session(&f.session, NOW).await.is_ok());
}
/// Independent audit: browser-bound ceremonies cannot be redeemed in another cookie context.
#[tokio::test]
async fn audit_ceremony_browser_binding() {
    let mut f = fixture().await;
    let app = router(f.auth.clone());
    let (_, start_headers, start) = http_post_json(&app, "login-start", json!({})).await;
    let mut proof = f.software.login(&start, ORIGIN, true);
    proof["response"]["userHandle"] =
        json!(B64.encode(Uuid::parse_str(&f.user).unwrap().as_bytes()));
    // HTTP helper supplies no Cookie at all: an independent browser context.
    let (status, _, _) = http_post_json(
        &app,
        "login-finish",
        json!({"ceremony":start["ceremony"],"proof":proof.clone(),"device":"different browser"}),
    )
    .await;
    println!(
        "start in A / signed finish in cookie-free B → expected 401 → actual {status}; binding cookie issued={}",
        start_headers.contains_key(axum::http::header::SET_COOKIE)
    );
    assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
    let binding = start_headers[axum::http::header::SET_COOKIE]
        .to_str()
        .unwrap();
    for flag in [
        "Secure",
        "HttpOnly",
        "SameSite=Strict",
        "Path=/",
        "Max-Age=300",
    ] {
        assert!(binding.contains(flag));
    }
    let original = http_post_json_with_cookie(
        &app,
        "login-finish",
        json!({"ceremony":start["ceremony"],"proof":proof,"device":"starting browser"}),
        binding.split(';').next().unwrap(),
    )
    .await;
    assert_eq!(
        original.0,
        axum::http::StatusCode::OK,
        "foreign finish drained original ceremony"
    );
}

#[path = "socket_tests.rs"]
mod socket_tests;

#[path = "review3_tests.rs"]
mod review3_tests;

/// Registration AAGUID survives none attestation and binds session provider.
#[tokio::test]
async fn registration_aaguid_survives_none_attestation_and_binds_session_provider() {
    let (auth, token) = empty().await;
    let start = auth.legacy_setup(&token, "owner", NOW).await.unwrap();
    let user = str_field(&start, "user_id");
    let mut software = Software::new();
    software.aaguid = Uuid::parse_str("bada5566-a7aa-401f-bd96-45619a55120d").unwrap();
    let dek = [7; 32];
    let session = auth
        .registration_finish(
            str_field(&start, "ceremony"),
            software.registration(&start, ORIGIN, true),
            browser_wrap(&software.prf(&start), &dek, user, "passkey"),
            Some(browser_wrap(
                &recovery_ikm(str_field(&start, "recovery_words")),
                &dek,
                user,
                "recovery",
            )),
            NOW,
        )
        .await
        .unwrap();
    let aaguid: Option<String> = sqlx::query_scalar("SELECT aaguid FROM passkeys WHERE user_id=?")
        .bind(user)
        .fetch_one(&auth.pool)
        .await
        .unwrap();
    assert_eq!(
        aaguid.as_deref(),
        Some("bada5566-a7aa-401f-bd96-45619a55120d")
    );
    let identity = serde_json::to_value(auth.session(&session, NOW).await.unwrap()).unwrap();
    assert_eq!(identity["passkey_provider"], "1Password");
    bind_tap(&auth, &session, json!({"kind":"passkey.add"}), NOW + 1).await;
    let second_start = auth.add_start(&session, NOW + 1).await.unwrap();
    let mut second = Software::new();
    second.aaguid = Uuid::parse_str("d548826e-79b4-db40-a3d8-11116f7e8349").unwrap();
    let second_session = auth
        .registration_finish(
            str_field(&second_start, "ceremony"),
            second.registration(&second_start, ORIGIN, true),
            browser_wrap(&second.prf(&second_start), &dek, user, "passkey"),
            None,
            NOW + 1,
        )
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(auth.session(&second_session, NOW + 1).await.unwrap()).unwrap()["passkey_provider"],
        "Bitwarden"
    );
    assert_eq!(
        serde_json::to_value(auth.session(&session, NOW + 1).await.unwrap()).unwrap()["passkey_provider"],
        "1Password"
    );
    let login = auth.login_start(user, NOW + 2).await.unwrap();
    let logged_in = auth
        .login_finish(
            str_field(&login, "ceremony"),
            second.login(&login, ORIGIN, true),
            "desktop",
            NOW + 2,
        )
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(auth.session(&logged_in, NOW + 2).await.unwrap()).unwrap()["passkey_provider"],
        "Bitwarden"
    );
    // Old sessions and credentials remain usable without manufacturing a provider.
    sqlx::query("UPDATE sessions SET passkey_id=NULL")
        .execute(&auth.pool)
        .await
        .unwrap();
    assert!(serde_json::to_value(auth.session(&session, NOW + 3).await.unwrap()).unwrap()["passkey_provider"].is_null());
}

/// Redacted unknown and failed registrations do not claim a provider.
#[tokio::test]
async fn redacted_unknown_and_failed_registrations_do_not_claim_a_provider() {
    let f = fixture().await;
    let aaguid: Option<String> = sqlx::query_scalar("SELECT aaguid FROM passkeys WHERE user_id=?")
        .bind(&f.user)
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    assert!(aaguid.is_none());
    assert!(serde_json::to_value(f.auth.session(&f.session, NOW).await.unwrap()).unwrap()["passkey_provider"].is_null());
    sqlx::query("UPDATE passkeys SET aaguid=?")
        .bind(Uuid::new_v4().to_string())
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert!(serde_json::to_value(f.auth.session(&f.session, NOW).await.unwrap()).unwrap()["passkey_provider"].is_null());
    bind_tap(&f.auth, &f.session, json!({"kind":"passkey.add"}), NOW + 1).await;
    let start = f.auth.add_start(&f.session, NOW + 1).await.unwrap();
    let mut software = Software::new();
    software.aaguid = Uuid::parse_str("bada5566-a7aa-401f-bd96-45619a55120d").unwrap();
    let result = f
        .auth
        .registration_finish(
            str_field(&start, "ceremony"),
            software.registration(&start, "https://wrong.example", true),
            browser_wrap(&software.prf(&start), &f.dek, &f.user, "passkey"),
            None,
            NOW + 1,
        )
        .await;
    assert!(result.is_err());
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM passkeys")
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
async fn aaguid_migration_preserves_legacy_credentials_and_sessions() {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    // Build an actual v8 database with its recorded migration checksums, then upgrade.
    let mut old = sqlx::migrate!("./migrations");
    old.migrations
        .to_mut()
        .retain(|migration| migration.version <= 8);
    old.run(&pool).await.unwrap();
    sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES ('legacy','Legacy',1,'fixture','legacy','Legacy')").execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO passkeys(id,user_id,credential,prf_input) VALUES ('key','legacy','{}','fixture-input')").execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh) VALUES ('hash','legacy','desktop',?,?)").bind(NOW + DAY).bind(NOW).execute(&pool).await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    let row = sqlx::query("SELECT credential,prf_input,aaguid FROM passkeys WHERE id='key'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(row.get::<String, _>("credential"), "{}");
    assert_eq!(row.get::<String, _>("prf_input"), "fixture-input");
    assert!(row.get::<Option<String>, _>("aaguid").is_none());
    let row =
        sqlx::query("SELECT device,unlocked,passkey_id FROM sessions WHERE token_hash='hash'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(row.get::<String, _>("device"), "desktop");
    assert_eq!(row.get::<i64, _>("unlocked"), 1);
    assert!(row.get::<Option<String>, _>("passkey_id").is_none());
}

/// Times the session list, with passkey provider names, for 50 signed-in devices.
#[tokio::test]
#[ignore = "local auth session scale measurement; run without concurrent builds"]
async fn provider_session_latency_at_50_devices() {
    let _guard = SERIAL.lock_for_measurement().await;
    let f = fixture().await;
    let key: String = sqlx::query_scalar("SELECT id FROM passkeys WHERE user_id=?")
        .bind(&f.user)
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE passkeys SET aaguid='bada5566-a7aa-401f-bd96-45619a55120d'")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let mut tokens = Vec::new();
    for index in 0..50 {
        let token = random();
        sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,passkey_id) VALUES (?,?,?,?,?,?)")
            .bind(hash(&token)).bind(&f.user).bind(format!("scale-{index}")).bind(NOW + DAY).bind(NOW).bind(&key).execute(&f.auth.pool).await.unwrap();
        tokens.push(token);
    }
    let mut samples = Vec::new();
    for _ in 0..20 {
        for token in &tokens {
            let start = Instant::now();
            let session = f.auth.session(token, NOW).await.unwrap();
            samples.push(start.elapsed().as_nanos());
            assert_eq!(session.user_id, f.user);
        }
    }
    samples.sort_unstable();
    println!(
        "PROVIDER_SESSION_50_DEVICES session_bytes={} samples={} p50_ns={} p99_ns={}",
        std::mem::size_of::<Session>(),
        samples.len(),
        samples[500],
        samples[990]
    );
}

#[test]
fn aaguid_projection_rejects_malformed_cbor_corpus() {
    let mut proof: RegisterPublicKeyCredential = serde_json::from_value(json!({
        "id": B64.encode([0;32]), "rawId": B64.encode([0;32]), "type": "public-key",
        "response": {"clientDataJSON": B64.encode(b"{}"), "attestationObject": "AA", "transports": []}, "extensions": {}
    })).unwrap();
    // The projection is not a verifier: accepted ceremonies are its caller's invariant.
    // Exercise the existing CBOR engine's error path without retaining parser diagnostics.
    let mut seed = 43_u64;
    for length in 0..1024 {
        let bytes: Vec<u8> = (0..length)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed.to_le_bytes()[0]
            })
            .collect();
        proof.response.attestation_object = bytes.into();
        assert!(webauthn::registration_aaguid(&proof).is_err());
    }
    for length in [0, 32, 37, 52, 53] {
        let data = vec![0; length];
        proof.response.attestation_object = serde_cbor_2::to_vec(&Cbor::Map(BTreeMap::from([(
            Cbor::Text("authData".into()),
            Cbor::Bytes(data),
        )])))
        .unwrap()
        .into();
        assert!(webauthn::registration_aaguid(&proof).is_err());
    }
}

#[test]
fn provider_labels_cover_the_cited_registry_without_guessing() {
    for (id, name) in [
        ("bada5566-a7aa-401f-bd96-45619a55120d", "1Password"),
        ("dd4ec289-e01d-41c9-bb89-70fa845d4bf2", "iCloud Keychain"),
        (
            "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4",
            "Google Password Manager",
        ),
        ("d548826e-79b4-db40-a3d8-11116f7e8349", "Bitwarden"),
        ("08987058-cadc-4b81-b6e1-30de50dcbe96", "Windows Hello"),
        ("9ddd1817-af5a-4672-a2b9-3e3dd95000a9", "Windows Hello"),
        ("6028b017-b1d4-4c02-b4b3-afcdafc96bb2", "Windows Hello"),
    ] {
        assert_eq!(sessions::provider_name(Some(id)), Some(name));
    }
    assert_eq!(sessions::provider_name(None), None);
    assert_eq!(
        sessions::provider_name(Some("00000000-0000-0000-0000-000000000000")),
        None
    );
    assert_eq!(sessions::provider_name(Some("unknown")), None);
}
/// Audit recovery session expiring during verification keeps delay.
// Defensive recovery probes; fixture secrets remain in memory and diagnostics contain only outcomes.
#[tokio::test]
async fn audit_recovery_session_expiring_during_verification_keeps_delay() {
    let f = fixture_v2().await;
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    sqlx::query("UPDATE sessions SET expires=?")
        .bind(now + 1)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let pause = Arc::new(RecoveryPause::default());
    *f.auth.recovery_pause.lock().await = Some(pause.clone());
    let app = router(f.auth.clone());
    let cookie = format!("__Host-infraternal={}", f.session);
    let body = json!({"username":"owner","verifier":recovery_verifier(&f.words)});
    let request = tokio::spawn(async move {
        http_post_json_with_cookie(&app, "recovery-start", body, &cookie).await
    });
    pause.verified.notified().await;
    tokio::time::sleep(Duration::from_millis(2200)).await;
    pause.resume.notify_one();
    let (status, _, body) = request.await.unwrap();
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(
        body["delay_seconds"], DAY,
        "session expired before recovery transaction but received immediate recovery"
    );
}

/// Audit recovery after page discard can resume at original deadline.
#[tokio::test]
async fn audit_recovery_after_page_discard_can_resume_at_original_deadline() {
    let f = fixture().await;
    let original = f
        .auth
        .recovery_start(&f.user, f.words.clone(), NOW)
        .await
        .unwrap();
    // Model page discard by dropping the only clear capability. The unchanged words survive offline.
    drop(original);
    let resumed = f
        .auth
        .recovery_resume(&f.user, f.words.clone(), NOW + DAY)
        .await;
    let denied_at_day = resumed.is_err();
    let (_, ready) = f
        .auth
        .recovery_resume(&f.user, f.words.clone(), NOW + 2 * DAY)
        .await
        .unwrap();
    println!(
        "AUDIT discarded page: retry_at_24h_denied={denied_at_day}; retry_at_48h_ready_offset_hours={}",
        (ready - NOW) / 3600
    );
    assert_eq!(ready, NOW + 3 * DAY);
    assert!(
        !denied_at_day,
        "re-entering correct words after 24h cannot recover the pending capability; denied until 48h then another 24h wait"
    );
}

/// Audit recovery pending is visible to signed in device.
#[tokio::test]
async fn audit_recovery_pending_is_visible_to_signed_in_device() {
    let f = fixture().await;
    let _capability = f
        .auth
        .recovery_start(&f.user, f.words.clone(), NOW)
        .await
        .unwrap();
    let app = router(f.auth.clone());
    let cookie = format!("__Host-infraternal={}", f.session);
    let (status, _, body) = http_post_json_with_cookie(&app, "session", json!({}), &cookie).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    let disclosed = body
        .as_object()
        .unwrap()
        .keys()
        .any(|key| key.contains("recovery"));
    assert!(
        disclosed,
        "signed-in session exposes no pending recovery information; no notification/cancel entry exists in browser code"
    );
}

/// Recovery audit commits once with start cancel and complete.
#[tokio::test]
async fn recovery_audit_commits_once_with_start_cancel_and_complete() {
    let f = fixture().await;
    let (token, ready) = f
        .auth
        .recovery_resume(&f.user, f.words.clone(), NOW)
        .await
        .unwrap();
    let (next, again) = f
        .auth
        .recovery_resume(&f.user, f.words.clone(), NOW + 1)
        .await
        .unwrap();
    assert_eq!(ready, again);
    assert!(f.auth.legacy_ready(&token, NOW + 1).await.is_err());
    f.auth.recovery_cancel(&f.session, NOW + 2).await.unwrap();
    f.auth.recovery_cancel(&f.session, NOW + 3).await.unwrap();
    assert!(f.auth.legacy_ready(&next, NOW + 3).await.is_err());
    let (token, _) = f
        .auth
        .recovery_resume(&f.user, f.words.clone(), NOW + 4)
        .await
        .unwrap();
    let start = f.auth.legacy_ready(&token, NOW + DAY + 4).await.unwrap();
    finish_replacement(&f, &start, &Software::new(), NOW + DAY + 4).await;
    let events: Vec<String> = sqlx::query_scalar("SELECT event FROM recovery_audit ORDER BY id")
        .fetch_all(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(events, ["start", "cancel", "start", "complete"]);
}

// Explicit legacy-enrollment fixtures keep old PHC/envelope migration coverage.
// Production ceremonies never generate mnemonic entropy or retain a phrase hash.
impl Auth {
    /// Create the legacy enrollment fixture with a complete 24-word recovery phrase.
    async fn legacy_enrollment(&self, mut start: Value) -> Value {
        let words = bip39::Mnemonic::generate(bip39::WordCount::Words24)
            .unwrap()
            .to_string();
        let stored = self.kdf.recovery_hash_fixture(words.clone()).await.unwrap();
        self.pending
            .lock()
            .await
            .registrations
            .get_mut(str_field(&start, "ceremony"))
            .unwrap()
            .recovery_hash = Some(stored);
        start["recovery_words"] = json!(words);
        start
    }
    async fn legacy_setup(&self, token: &str, name: &str, now: i64) -> Result<Value> {
        Ok(self
            .legacy_enrollment(self.setup_start(token, name, now).await?)
            .await)
    }
    async fn legacy_ready(&self, token: &str, now: i64) -> Result<Value> {
        Ok(self
            .legacy_enrollment(self.recovery_ready(token, now).await?)
            .await)
    }
}
/// Derive the purpose-separated recovery fixture bytes from the phrase entropy.
fn recovery_material(words: &str, kind: &str) -> [u8; 32] {
    let entropy = recovery_ikm(words);
    let mut output = [0; 32];
    Hkdf::<Sha256>::new(None, &entropy)
        .expand(
            format!("infraternal/recovery/{kind}/v2").as_bytes(),
            &mut output,
        )
        .unwrap();
    output
}
fn recovery_verifier(words: &str) -> String {
    B64.encode(recovery_material(words, "auth"))
}
/// The standard fixture, with its recovery verifier upgraded to the v2 browser secret.
async fn fixture_v2() -> Fixture {
    let f = fixture().await;
    sqlx::query("UPDATE users SET recovery_hash=?,recovery_version=2 WHERE id=?")
        .bind(
            f.auth
                .kdf
                .recovery_hash_fixture(recovery_verifier(&f.words))
                .await
                .unwrap(),
        )
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    f
}

/// Times the three recovery verifier paths (delayed start, live start, resume) with 50 stored sessions.
#[tokio::test]
#[ignore = "release-only v2 diagnostic at 50 live session rows; record host load separately"]
async fn recovery_verifier_latency_at_capacity() {
    let _guard = SERIAL.lock_for_measurement().await;
    let f = fixture_v2().await;
    let verifier = recovery_verifier(&f.words);
    sqlx::query("UPDATE sessions SET expires=?")
        .bind(NOW + 200 * DAY)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    for _ in 1..50 {
        sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh) VALUES (?,?,'scale',?,?)")
            .bind(hash(&random())).bind(&f.user).bind(NOW + 200 * DAY).bind(NOW).execute(&f.auth.pool).await.unwrap();
    }
    for mode in ["delayed-start", "live-start", "resume"] {
        let mut samples = Vec::new();
        let resume = mode == "resume";
        if resume {
            sqlx::query("DELETE FROM recovery WHERE user_id=?")
                .bind(&f.user)
                .execute(&f.auth.pool)
                .await
                .unwrap();
            f.auth
                .recovery_start_clock(
                    &f.user,
                    super::recovery::RecoveryCredential::Verifier(verifier.clone()),
                    None,
                    || Ok(NOW),
                    true,
                )
                .await
                .unwrap();
        }
        for _ in 0..30 {
            if !resume {
                // Reset outside the timed request; each start must measure insertion,
                // not the already-pending deadline-preservation path.
                sqlx::query("DELETE FROM recovery WHERE user_id=?")
                    .bind(&f.user)
                    .execute(&f.auth.pool)
                    .await
                    .unwrap();
            }
            let begin = Instant::now();
            let (_, ready, delay) = f
                .auth
                .recovery_start_clock(
                    &f.user,
                    super::recovery::RecoveryCredential::Verifier(verifier.clone()),
                    (mode == "live-start").then_some(f.session.as_str()),
                    || Ok(if resume { NOW + DAY } else { NOW }),
                    true,
                )
                .await
                .unwrap();
            samples.push(begin.elapsed().as_micros());
            assert_eq!(ready, NOW + if mode == "live-start" { 0 } else { DAY });
            assert_eq!(delay, if mode == "delayed-start" { DAY } else { 0 });
        }
        samples.sort_unstable();
        println!(
            "Recovery verifier (SQLite memory, 50 live session rows, n=30, mode={mode}): p50 {} us, p99 {} us",
            samples[14], samples[29]
        );
    }
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    for row in status
        .lines()
        .filter(|row| row.starts_with("VmRSS:") || row.starts_with("VmHWM:"))
    {
        println!("Recovery verifier process at 50 session rows: {row}");
    }
}

/// Recovery unknown identity pays the same database and verifier work.
#[tokio::test]
async fn recovery_unknown_identity_pays_the_same_database_and_verifier_work() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let reads = Arc::new(AtomicUsize::new(0));
    let counter = reads.clone();
    let pool = SqlitePoolOptions::new()
        .test_before_acquire(false)
        .max_connections(1)
        .before_acquire(move |_, _| {
            let counter = counter.clone();
            Box::pin(async move {
                counter.fetch_add(1, Ordering::Relaxed);
                Ok(true)
            })
        })
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let auth = Auth::new(pool, "auth.example.test", ORIGIN).await.unwrap();
    let user = uuid::Uuid::new_v4().to_string();
    let stored = auth.kdf.recovery_hash_fixture(random()).await.unwrap();
    sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name,recovery_version) VALUES (?,'owner',1,?,'owner','Owner',2)")
        .bind(&user).bind(stored).execute(&auth.pool).await.unwrap();
    let wrong_secret = random();
    let mut attempts = Vec::new();
    for identity in [&user, "missing"] {
        reads.store(0, Ordering::Relaxed);
        assert!(matches!(
            auth.recovery_start_clock(
                identity,
                super::recovery::RecoveryCredential::Verifier(wrong_secret.clone()),
                None,
                || Ok(NOW),
                true
            )
            .await,
            Err(Error::Denied)
        ));
        attempts.push(reads.load(Ordering::Relaxed));
    }
    // Real SQLite acquisition hooks count actual reads; Argon2 is not mocked.
    assert_eq!(
        attempts[0], attempts[1],
        "known and unknown recovery identities take different database paths"
    );
}

#[path = "reviewer_tests.rs"]
mod reviewer_tests;

#[path = "rotation_tests.rs"]
mod rotation_tests;

#[path = "recovery_restart_tests.rs"]
mod recovery_restart_tests;

#[cfg(feature = "remote")]
#[path = "ca_membership_tests.rs"]
mod ca_membership_tests;
#[path = "host_facts_review_tests.rs"]
mod host_facts_review_tests;

#[path = "verified_passkey_tests.rs"]
mod verified_passkey_tests;

#[cfg(feature = "remote")]
#[path = "ca_administration_tests.rs"]
mod ca_administration_tests;

#[cfg(feature = "remote")]
#[path = "api_actions_tests.rs"]
mod api_actions_tests;
#[cfg(feature = "remote")]
#[path = "remote_removal_tests.rs"]
mod remote_removal_tests;
#[path = "terminal_refusal_tests.rs"]
mod terminal_refusal_tests;
#[path = "tls_tests.rs"]
mod tls_tests;
/// D393: while a host is being upgraded, only its owner hears so; anyone else gets `unavailable`.
#[cfg(feature = "remote")]
#[path = "upgrade_refusal_tests.rs"]
mod upgrade_refusal_tests;
/// Keep the canonical public-status result documentation aligned with the HTTP boundary.
#[tokio::test]
async fn public_status_result_fields_are_listed_in_the_auth_contract() {
    let (auth, _) = empty().await;
    let app = router(auth);
    let (status, _, body) = http_post_json(&app, "status", json!({})).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    let contract = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contracts/keywrap.md"
    ));
    let result_row = contract
        .lines()
        .find(|line| line.starts_with("| status |"))
        .expect("canonical public status result");
    for field in body.as_object().expect("public status object").keys() {
        assert!(
            result_row.contains(field.as_str()),
            "public status field {field} is absent from the canonical result contract"
        );
    }
}

/// One logout must not make unrelated accounts contend for socket authority reads.
#[tokio::test]
async fn account_logout_does_not_notify_another_account() {
    let f = fixture().await;
    let mut own = f.auth.revocation_events(&f.user);
    let other = f.auth.revocation_events("other-account");
    f.auth.logout(&f.session).await.unwrap();
    assert!(own.has_changed().unwrap());
    assert!(matches!(own.borrow_and_update().as_deref(), Some(hint) if hint == hash(&f.session)));
    f.auth.logout(&f.session).await.unwrap();
    assert!(
        !own.has_changed().unwrap(),
        "a repeated logout emitted a change"
    );
    assert!(
        !other.has_changed().unwrap(),
        "unrelated account was notified"
    );
}

#[path = "logout_commit_tests.rs"]
mod logout_commit;

#[path = "action_tap_tests.rs"]
mod action_tap_tests;
/// Needs the remote-host removal router, which only exists with the `remote` feature.
#[cfg(feature = "remote")]
#[path = "admin_window_tests.rs"]
mod admin_window_tests;
#[path = "api_expiry_tests.rs"]
mod api_expiry;
/// Credential proxy grant requests use the real auth database and session fixture.
#[cfg(feature = "credential-proxy")]
#[path = "credential_proxy_tests.rs"]
mod credential_proxy_tests;
/// The waiting list, match words and approval records (#580).
#[path = "device_approval_tests.rs"]
mod device_approval_tests;
#[path = "key_lifetime_tests.rs"]
mod key_lifetime_tests;
/// Same-account inventory, confirmation and revocation on real SQLite and HTTP.
#[path = "keys_tests.rs"]
mod keys_tests;
/// Community account and invitation regression tests.
#[path = "people_tests.rs"]
mod people_tests;
/// Push notifications: subscriptions, kinds, payload and retries (#770).
#[path = "push_tests.rs"]
mod push_tests;

#[path = "device_pending_tests.rs"]
mod device_pending;

/// QR unlock of a signed-in device over HTTP (#609).
#[cfg(feature = "secrets")]
#[path = "secrets_unlock_tests.rs"]
mod secrets_unlock;

/// The device-start and sign-in redeem replies keep their exact bytes (#580).
#[path = "device_reply_golden_tests.rs"]
mod device_reply_golden;

#[path = "ceremony_pool_tests.rs"]
mod ceremony_pool;

/// `Auth::session` reads first and slides only when due (#559).
#[path = "session_read_tests.rs"]
mod session_read;
/// Measurement only: the session step under concurrent load (#559).
#[path = "session_read_bench_tests.rs"]
mod session_read_bench;

/// A fresh on-disk database shaped like `runtime.rs::open_database` (WAL,
/// `synchronous=NORMAL`), under a new private directory. Returns the pool and
/// the database path; callers remove the path's directory when done.
async fn disk_pool(label: &str) -> (SqlitePool, PathBuf) {
    let dir = std::env::temp_dir().join(format!("infraternal-{label}-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("infraternal.sqlite");
    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .test_before_acquire(false)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true)
                .foreign_keys(true)
                .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
                .synchronous(sqlx::sqlite::SqliteSynchronous::Normal),
        )
        .await
        .unwrap();
    (pool, path)
}

/// D379 slice 2 (#473): with a database on disk, the session statements run
/// on the rusqlite pool and keep every rule the sqlx path had. The slide
/// extends a live session, never one past its expiry; a refused unlock read
/// deletes the token's expired pending login; the socket renewal and the two
/// indexed reads see the pool's writes.
#[tokio::test]
async fn sessions_on_the_pool_keep_the_slide_rules() {
    let (pool, path) = disk_pool("sessions-pool").await;
    let (auth, token) = empty_with_pool(pool.clone()).await;
    assert!(auth.sessions_on_pool(), "an on-disk Auth must use the pool");
    let f = fixture_with_bootstrap(auth, token).await;

    assert!(matches!(
        f.auth.session(&random(), NOW).await,
        Err(Error::Denied)
    ));
    let session = f.auth.session(&f.session, NOW + SESSION - 1).await.unwrap();
    assert_eq!(session.user_id, f.user);
    assert!(
        f.auth
            .session(&f.session, NOW + 2 * SESSION - 2)
            .await
            .is_ok()
    );
    let state = f
        .auth
        .cookie_state(&f.session, NOW + 2 * SESSION - 2)
        .await
        .unwrap()
        .expect("live cookie state");
    assert_eq!(
        state.expires,
        NOW + 3 * SESSION - 2,
        "the slide moved the deadline"
    );
    let live = f
        .auth
        .live_expiry(&f.session, &f.user, NOW + 2 * SESSION - 2, ())
        .await
        .unwrap();
    assert_eq!(live, NOW + 3 * SESSION - 2);
    assert!(
        f.auth
            .session(&f.session, NOW + 3 * SESSION - 2)
            .await
            .is_err()
    );
    assert!(
        f.auth
            .cookie_state(&f.session, NOW + 3 * SESSION - 2)
            .await
            .unwrap()
            .is_none()
    );

    // An expired pending login is deleted by the refused unlock read. The clock steps back
    // here as a restart would: the process-wide floor from the reads above is forgotten.
    f.auth.reset_clock_floors();
    let pending = random();
    let mut tx = pool.begin().await.unwrap();
    insert_session(&mut tx, &pending, &f.user, "pending", NOW, None)
        .await
        .unwrap();
    sqlx::query("UPDATE sessions SET unlocked=0 WHERE token_hash=?")
        .bind(hash(&pending))
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(f.auth.unlock_session(&pending, NOW + 1).await.is_ok());
    assert!(matches!(
        f.auth.unlock_session(&pending, NOW + SESSION).await,
        Err(Error::Denied)
    ));
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE token_hash=?")
        .bind(hash(&pending))
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0, "the expired pending login was not cleaned up");

    // The socket renewal slides from SQLite's own clock, on the pool's writer.
    let socket = random();
    let mut tx = pool.begin().await.unwrap();
    insert_session(&mut tx, &socket, &f.user, "socket", 0, None)
        .await
        .unwrap();
    sqlx::query("UPDATE sessions SET expires=unixepoch()+60 WHERE token_hash=?")
        .bind(hash(&socket))
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    f.auth.renewal(&socket, &f.user, ()).await;
    let (expires, clock): (i64, i64) =
        sqlx::query_as("SELECT expires, unixepoch() FROM sessions WHERE token_hash=?")
            .bind(hash(&socket))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        expires >= clock + SESSION - 5,
        "renewal did not slide: {expires} vs {clock}"
    );
    f.auth.close_database().await;
    if let Some(dir) = path.parent() {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// D379 slice 2 (#473): the session slide keeps the WAL bounded. On sqlx the
/// slide is an `UPDATE … RETURNING` read with `fetch_optional`, which never
/// reaches SQLite's auto-checkpoint, so the log only grows: about two frames
/// per slide, over 10,000 frames after 5,000 slides (J619 measured 98.7 MB
/// after 20k). On the pool every slide commits through `COMMIT`, the WAL hook
/// runs, and the log stays within the pool's default 8,000-page limit even
/// in this closed loop, where a background pass rarely finds the writer idle.
#[tokio::test]
async fn session_slides_keep_the_wal_bounded() {
    let (pool, path) = disk_pool("sessions-wal").await;
    let (auth, token) = empty_with_pool(pool).await;
    let f = fixture_with_bootstrap(auth, token).await;
    for n in 0..5_000 {
        f.auth.session(&f.session, NOW + n).await.unwrap();
    }
    let mut wal = path.clone().into_os_string();
    wal.push("-wal");
    let frames = std::fs::metadata(&wal)
        .map_or(0, |meta| meta.len())
        .saturating_sub(32)
        / (24 + 4096);
    f.auth.close_database().await;
    if let Some(dir) = path.parent() {
        let _ = std::fs::remove_dir_all(dir);
    }
    // The limit plus a little: the backstop runs after the commit that
    // crossed the limit, and the log rewinds on the write after it. It waits
    // for a running background pass instead of losing the race to it (#525),
    // so a starved checkpointer thread no longer lets the log grow.
    assert!(
        frames <= 8_200,
        "the WAL reached {frames} frames after 5,000 session slides"
    );
}

/// Compare retained-WAL settings with J785's 5,000 session slides, alone and with a second indexed writer.
/// Run explicitly on the performance VM; reported times include dispatch and the durable commit acknowledgment.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "Measurement only: run on the pinned performance VM"]
async fn review_sqlx_retention_session_commit_latency() {
    let _guard = SERIAL.lock_for_measurement().await;
    for mixed in [false, true] {
        for limit in [-1_i64, 8_388_608, 8_388_608, -1] {
            let (pool, path) = disk_pool("review-retention").await;
            let mut connections = Vec::new();
            for _ in 0..8 {
                connections.push(pool.acquire().await.unwrap());
            }
            for connection in &mut connections {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "PRAGMA journal_size_limit={limit}"
                )))
                .execute(&mut **connection)
                .await
                .unwrap();
            }
            drop(connections);
            let (auth, token) = empty_with_pool(pool.clone()).await;
            let f = fixture_with_bootstrap(auth, token).await;
            sqlx::raw_sql("CREATE TABLE review_receipt(id INTEGER PRIMARY KEY, revision INTEGER); CREATE INDEX review_receipt_revision ON review_receipt(revision); INSERT INTO review_receipt VALUES(1,0);")
                .execute(&pool).await.unwrap();
            let writer_pool = pool.clone();
            let writer = tokio::spawn(async move {
                let mut times = Vec::new();
                if mixed {
                    for revision in 1..=5_000 {
                        let started = Instant::now();
                        sqlx::query("UPDATE review_receipt SET revision=? WHERE id=1")
                            .bind(revision)
                            .execute(&writer_pool)
                            .await
                            .unwrap();
                        times.push(started.elapsed().as_nanos());
                    }
                }
                times
            });
            let mut times = Vec::new();
            for n in 0..5_000 {
                let started = Instant::now();
                f.auth.session(&f.session, NOW + n).await.unwrap();
                times.push(started.elapsed().as_nanos());
            }
            let mut sqlx_times = writer.await.unwrap();
            times.sort_unstable();
            sqlx_times.sort_unstable();
            let wal = std::fs::metadata(format!("{}-wal", path.display()))
                .unwrap()
                .len();
            println!(
                "RETENTION_LATENCY mixed={mixed} limit={limit} slides=5000 slide_p50_ns={} slide_p99_ns={} sqlx_p50_ns={} sqlx_p99_ns={} wal_bytes={wal}",
                times[2500],
                times[4950],
                sqlx_times.get(2500).copied().unwrap_or(0),
                sqlx_times.get(4950).copied().unwrap_or(0)
            );
            f.auth.close_database().await;
            pool.close().await;
            std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        }
    }
}

/// `path` written relative to the current directory: one `..` per component
/// of the working directory, then `path` without its root. Opening it reaches
/// the same file, but the name no longer says where it is.
fn relative_to_current_dir(path: &std::path::Path) -> PathBuf {
    let cwd = std::env::current_dir().unwrap();
    let mut relative = PathBuf::new();
    for _ in cwd.components().skip(1) {
        relative.push("..");
    }
    relative.push(path.strip_prefix("/").unwrap());
    relative
}

/// J696 P3 (#473): a database file named by a relative path used to keep the
/// session statements on sqlx without a word, so `server --data ./x` ran the
/// unbounded-WAL slide. The pool reopens the path on its own threads, so a
/// relative name would also follow any later change of directory. `Auth::new`
/// now refuses it, and the runtime opens its database by an absolute path
/// instead (`runtime::open_database`).
#[tokio::test]
async fn a_relative_database_path_is_refused_not_downgraded() {
    let (absolute_pool, path) = disk_pool("sessions-relative").await;
    absolute_pool.close().await;
    let relative = relative_to_current_dir(&path);
    assert!(relative.is_relative());
    let pool = SqlitePoolOptions::new()
        .max_connections(2)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(&relative)
                .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal),
        )
        .await
        .unwrap();
    let outcome = Auth::new(pool.clone(), "auth.example.test", ORIGIN).await;
    let refused = match &outcome {
        Err(error) => error.to_string(),
        Ok(auth) => format!(
            "accepted; sessions on the pool: {}",
            auth.sessions_on_pool()
        ),
    };
    if let Ok(auth) = outcome {
        auth.close_database().await;
    }
    pool.close().await;
    if let Some(dir) = path.parent() {
        let _ = std::fs::remove_dir_all(dir);
    }
    assert_eq!(refused, "the database path must be absolute");
}

/// How many rows a session token still has, read through sqlx.
async fn session_rows(pool: &SqlitePool, token: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE token_hash=?")
        .bind(hash(token))
        .fetch_one(pool)
        .await
        .unwrap()
}

/// J696 P3 (#473): during the port, a revoke (sqlx's `DELETE … RETURNING`)
/// and the slide (the pool's `UPDATE … RETURNING`) are two drivers on one
/// file. In either order the session ends revoked: a slide after the revoke
/// is `Denied`, and a slide that committed first doesn't bring the row back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sqlx_revoke_and_a_pool_slide_leave_the_session_revoked_in_either_order() {
    let (pool, path) = disk_pool("sessions-revoke").await;
    let (auth, token) = empty_with_pool(pool.clone()).await;
    assert!(auth.sessions_on_pool(), "an on-disk Auth must use the pool");
    let f = fixture_with_bootstrap(auth, token).await;

    // Revoke, then slide.
    f.auth.logout(&f.session).await.unwrap();
    assert!(matches!(
        f.auth.session(&f.session, NOW + 1).await,
        Err(Error::Denied)
    ));
    assert_eq!(session_rows(&pool, &f.session).await, 0);

    // Slide, then revoke.
    let second = random();
    let mut tx = pool.begin().await.unwrap();
    insert_session(&mut tx, &second, &f.user, "second", NOW, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(f.auth.session(&second, NOW + 1).await.is_ok());
    f.auth.logout(&second).await.unwrap();
    assert!(matches!(
        f.auth.session(&second, NOW + 2).await,
        Err(Error::Denied)
    ));
    assert_eq!(session_rows(&pool, &second).await, 0);

    // Racing: slides on the pool while the revoke runs on sqlx. Whatever
    // interleaving SQLite's write lock picks, the revoke wins at the end.
    let third = random();
    let mut tx = pool.begin().await.unwrap();
    insert_session(&mut tx, &third, &f.user, "third", NOW, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let slides = (0..32).map(|n| {
        let auth = f.auth.clone();
        let third = third.clone();
        tokio::spawn(async move { auth.session(&third, NOW + 1 + n).await.is_ok() })
    });
    let slides: Vec<_> = slides.collect();
    f.auth.logout(&third).await.unwrap();
    for slide in slides {
        let _ = slide.await.unwrap();
    }
    assert!(matches!(
        f.auth.session(&third, NOW + 100).await,
        Err(Error::Denied)
    ));
    assert_eq!(session_rows(&pool, &third).await, 0);

    f.auth.close_database().await;
    if let Some(dir) = path.parent() {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// Both ways activity extends a live sign-in tell the direct-session engine
/// through `on_session_extended` (#580): the HTTP session slide and the socket
/// renewal. The engine sleeps until the earliest session end it tracks, so a
/// missed call would let it keep a stale deadline and cut a sign-in that is
/// still in use. A read that extends nothing, and a renewal of an ended
/// session, must not call it: each call costs the engine a pass.
#[cfg(feature = "remote")]
#[tokio::test]
async fn a_session_slide_and_a_socket_renewal_tell_the_extension_observer() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let f = fixture().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    f.auth.on_session_extended(Arc::new(move || {
        counter.fetch_add(1, Ordering::Relaxed);
    }));

    // One second before its end the session is due for the slide.
    f.auth.session(&f.session, NOW + SESSION - 1).await.unwrap();
    assert_eq!(
        calls.load(Ordering::Relaxed),
        1,
        "the slide was not reported"
    );
    // Read again at once: the deadline is fresh, nothing is extended.
    f.auth.session(&f.session, NOW + SESSION - 1).await.unwrap();
    assert_eq!(
        calls.load(Ordering::Relaxed),
        1,
        "a read without a slide was reported"
    );

    // The socket renewal runs on SQLite's own clock, so its rows use unixepoch().
    let insert = |token: String, offset: i64| {
        let (pool, user) = (f.auth.pool.clone(), f.user.clone());
        async move {
            let mut tx = pool.begin().await.unwrap();
            insert_session(&mut tx, &token, &user, "socket", 0, None)
                .await
                .unwrap();
            sqlx::query("UPDATE sessions SET expires=unixepoch()+? WHERE token_hash=?")
                .bind(offset)
                .bind(hash(&token))
                .execute(&mut *tx)
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
    };
    let ended = random();
    insert(ended.clone(), -1).await;
    f.auth.renewal(&ended, &f.user, ()).await;
    assert_eq!(
        calls.load(Ordering::Relaxed),
        1,
        "an ended session's renewal was reported"
    );
    let live = random();
    insert(live.clone(), 60).await;
    f.auth.renewal(&live, &f.user, ()).await;
    assert_eq!(
        calls.load(Ordering::Relaxed),
        2,
        "the socket renewal was not reported"
    );
}

/// A parent passkey domain pinned by an earlier build (D416 UI1 before kayg's 2026-12-10
/// own-address rule) keeps working, so nobody is locked out: the server at `a.example.test`
/// signs in passkeys for `example.test` after a restart, and still refuses a ceremony whose
/// page was a sibling address under the same domain (`b.example.test`).
#[tokio::test]
async fn a_parent_pin_from_an_earlier_build_keeps_signing_in_and_refuses_siblings() {
    const A: &str = "https://a.example.test";
    let pool = SqlitePoolOptions::new()
        .test_before_acquire(false)
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    // The fixed-RP-ID constructor stands in for the earlier build that offered the parent.
    let auth = Auth::new(pool.clone(), "example.test", A).await.unwrap();
    *auth.key_prune.anchor.lock().unwrap() = (NOW, Instant::now());
    let token = auth.issue_setup_token(NOW).await.unwrap().to_string();
    let start = auth.legacy_setup(&token, "owner", NOW).await.unwrap();
    assert_eq!(start["options"]["publicKey"]["rp"]["id"], "example.test");
    let user = str_field(&start, "user_id").to_owned();
    let words = str_field(&start, "recovery_words").to_owned();
    let mut software = Software::new();
    software.rp_id = "example.test";
    let dek = rand::random::<[u8; 32]>();
    auth.registration_finish(
        str_field(&start, "ceremony"),
        software.registration(&start, A, true),
        browser_wrap(&software.prf(&start), &dek, &user, "passkey"),
        Some(browser_wrap(&recovery_ikm(&words), &dek, &user, "recovery")),
        NOW,
    )
    .await
    .unwrap();
    sqlx::query("UPDATE server_settings SET passkey_rp_id='example.test' WHERE id=1")
        .execute(&pool)
        .await
        .unwrap();

    // Restarted by today's server: the pin keeps `example.test`.
    let auth = Auth::for_server(pool.clone(), A, None).await.unwrap();
    let start = auth.login_start(&user, NOW + 1).await.unwrap();
    assert_eq!(start["options"]["publicKey"]["rpId"], "example.test");
    // Another page under the same domain may use the passkey in the browser, but this
    // server accepts the ceremony only from its own origin.
    let elsewhere = software.login(&start, "https://b.example.test", true);
    assert!(
        auth.login_finish(str_field(&start, "ceremony"), elsewhere, "phone", NOW + 1)
            .await
            .is_err()
    );
    let start = auth.login_start(&user, NOW + 2).await.unwrap();
    let proof = software.login(&start, A, true);
    auth.login_finish(str_field(&start, "ceremony"), proof, "phone", NOW + 2)
        .await
        .unwrap();

    // A credential bound to the host instead of the pinned domain is refused.
    let mut host_bound = Software::new();
    host_bound.id = software.id.clone();
    host_bound.key = software.key.clone();
    host_bound.rp_id = "a.example.test";
    let start = auth.login_start(&user, NOW + 3).await.unwrap();
    let proof = host_bound.login(&start, A, true);
    assert!(
        auth.login_finish(str_field(&start, "ceremony"), proof, "phone", NOW + 3)
            .await
            .is_err()
    );

    // And the pin refuses a flag that would orphan the passkey.
    assert!(matches!(
        Auth::for_server(pool, A, Some("a.example.test")).await,
        Err(Error::PasskeyDomain(PasskeyDomainRefusal::Pinned { .. }))
    ));
}

/// Start the owner's first registration on a fresh server at `origin` with no
/// `--passkey-domain`, returning the auth, the pool and the setup start.
async fn unsettled_setup(origin: &str) -> (Auth, SqlitePool, Value) {
    let pool = SqlitePoolOptions::new()
        .test_before_acquire(false)
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let auth = Auth::for_server(pool.clone(), origin, None).await.unwrap();
    *auth.key_prune.anchor.lock().unwrap() = (NOW, Instant::now());
    let token = auth.issue_setup_token(NOW).await.unwrap().to_string();
    let start = auth.legacy_setup(&token, "owner", NOW).await.unwrap();
    (auth, pool, start)
}

/// Finish the owner's registration from `start` with `software`, wrapping a fresh key.
async fn finish_owner(
    auth: &Auth,
    start: &Value,
    ceremony: &Value,
    software: &Software,
    origin: &str,
) -> Result<String> {
    let user = str_field(start, "user_id").to_owned();
    let words = str_field(start, "recovery_words").to_owned();
    let dek = rand::random::<[u8; 32]>();
    auth.registration_finish(
        str_field(start, "ceremony"),
        software.registration(ceremony, origin, true),
        browser_wrap(&software.prf(ceremony), &dek, &user, "passkey"),
        Some(browser_wrap(&recovery_ikm(&words), &dek, &user, "recovery")),
        NOW,
    )
    .await
}

/// Read the stored passkey domain pin.
async fn stored_pin(pool: &SqlitePool) -> Option<String> {
    sqlx::query_scalar("SELECT passkey_rp_id FROM server_settings WHERE id=1")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// A fresh server registers its first passkey for its own address and nothing else (kayg
/// 2026-12-10), pins it, and signs in with it now and after a restart. Self-hosted and hosted
/// addresses behave the same; neither start carries a second ceremony.
#[tokio::test]
async fn a_fresh_server_registers_for_its_own_address_and_pins_it() {
    for (origin, host) in [
        ("https://ssh.example.test", "ssh.example.test"),
        (
            "https://kayg.my.infraternal.cloud",
            "kayg.my.infraternal.cloud",
        ),
    ] {
        let (auth, pool, start) = unsettled_setup(origin).await;
        assert_eq!(start["options"]["publicKey"]["rp"]["id"], host);
        assert!(start.get("fallback_options").is_none(), "{start}");
        assert_eq!(stored_pin(&pool).await, None);
        let mut software = Software::new();
        software.rp_id = host;
        finish_owner(&auth, &start, &start, &software, origin)
            .await
            .unwrap();
        assert_eq!(stored_pin(&pool).await.as_deref(), Some(host));
        assert_eq!(auth.passkey_domain(), host);

        let user = str_field(&start, "user_id").to_owned();
        for auth in [
            auth,
            Auth::for_server(pool.clone(), origin, None).await.unwrap(),
        ] {
            let login = auth.login_start(&user, NOW + 1).await.unwrap();
            assert_eq!(login["options"]["publicKey"]["rpId"], host);
            let proof = software.login(&login, origin, true);
            auth.login_finish(str_field(&login, "ceremony"), proof, "phone", NOW + 1)
                .await
                .unwrap();
        }
    }
}

/// kayg 2026-12-10: "passkeys are tied to the server's address and its childern". A server at
/// `ssh.kayg.org` gets RP ID `ssh.kayg.org` (not `kayg.org`), and a ceremony whose page is a
/// child (`a.ssh.kayg.org`) verifies, for a new passkey and for a sign-in. The parent, a
/// sibling and a look-alike are refused.
#[tokio::test]
async fn child_origins_are_accepted_and_parents_and_siblings_refused() {
    const SERVER: &str = "https://ssh.kayg.org";
    const CHILD: &str = "https://a.ssh.kayg.org";
    let (auth, pool, start) = unsettled_setup(SERVER).await;
    assert_eq!(start["options"]["publicKey"]["rp"]["id"], "ssh.kayg.org");
    assert_eq!(auth.passkey_domain(), "ssh.kayg.org");
    let mut software = Software::new();
    software.rp_id = "ssh.kayg.org";
    // The owner's passkey is made on a child page.
    finish_owner(&auth, &start, &start, &software, CHILD)
        .await
        .unwrap();
    assert_eq!(stored_pin(&pool).await.as_deref(), Some("ssh.kayg.org"));
    let user = str_field(&start, "user_id").to_owned();
    let mut at = NOW;
    for (origin, accepted) in [
        (SERVER, true),
        (CHILD, true),
        ("https://b.a.ssh.kayg.org", true),
        ("https://kayg.org", false),
        ("https://other.kayg.org", false),
        ("https://badssh.kayg.org", false),
        ("http://a.ssh.kayg.org", false),
        ("https://a.ssh.kayg.org:8443", false),
    ] {
        at += 1;
        let login = auth.login_start(&user, at).await.unwrap();
        let proof = software.login(&login, origin, true);
        let result = auth
            .login_finish(str_field(&login, "ceremony"), proof, "phone", at)
            .await;
        assert_eq!(result.is_ok(), accepted, "{origin}");
    }
}

/// A proof bound to the parent (what "immediate parent" used to offer) or to a sibling hosted
/// account is refused: it pins nothing and creates no account.
#[tokio::test]
async fn a_proof_for_a_parent_or_sibling_domain_is_refused() {
    for (origin, other) in [
        ("https://ssh.example.test", "example.test"),
        ("https://kayg.my.infraternal.cloud", "my.infraternal.cloud"),
        (
            "https://kayg.my.infraternal.cloud",
            "not-kayg.my.infraternal.cloud",
        ),
    ] {
        let (auth, pool, start) = unsettled_setup(origin).await;
        let mut software = Software::new();
        software.rp_id = other;
        assert!(
            finish_owner(&auth, &start, &start, &software, origin)
                .await
                .is_err(),
            "{origin} {other}"
        );
        assert_eq!(stored_pin(&pool).await, None);
        let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(users, 0);
    }
}

/// `--passkey-domain` may restate the server's own host and nothing wider: a hosted server
/// told to use the hosted zone does not start.
#[tokio::test]
async fn the_flag_cannot_widen_the_passkey_domain() {
    const KAYG: &str = "https://kayg.my.infraternal.cloud";
    let fresh = || async {
        SqlitePoolOptions::new()
            .test_before_acquire(false)
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap()
    };
    let auth = Auth::for_server(fresh().await, KAYG, Some("kayg.my.infraternal.cloud"))
        .await
        .unwrap();
    assert_eq!(auth.passkey_domain(), "kayg.my.infraternal.cloud");
    for named in ["my.infraternal.cloud", "infraternal.cloud"] {
        assert!(matches!(
            Auth::for_server(fresh().await, KAYG, Some(named)).await,
            Err(Error::PasskeyDomain(
                PasskeyDomainRefusal::NotOwnAddress { .. }
            ))
        ));
    }
    assert!(matches!(
        Auth::for_server(
            fresh().await,
            "https://ssh.example.test",
            Some("example.test")
        )
        .await,
        Err(Error::PasskeyDomain(
            PasskeyDomainRefusal::NotOwnAddress { .. }
        ))
    ));
}
