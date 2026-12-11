//! Optional tenancy hook: hands the server's key checks and peer signing to an outside HTTP
//! service, so one server can keep several tenants apart. It is off unless `TENANCY_URL` is set.
//! When on, it replaces the single `-k` key and every failure refuses. See docs/tenancy-hook.md.

use crate::common::get_arg;
use hbb_common::{bail, log, rendezvous_proto::punch_hole_response::Failure, ResultType};
use once_cell::sync::OnceCell;
use serde::de::DeserializeOwned;
use serde_derive::{Deserialize, Serialize};
use sodiumoxide::crypto::sign;
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_secs(3);
const ALLOW_TTL: Duration = Duration::from_secs(60);
const REFUSE_TTL: Duration = Duration::from_secs(10);
const SIGN_TTL: Duration = Duration::from_secs(60);
const CACHE_MAX: usize = 100_000;

static HOOK: OnceCell<Hook> = OnceCell::new();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Allow,
    UnknownKey,
    Deny,
}

/// Reads the hook's settings; call once at startup, before any connection is handled.
pub fn init() -> ResultType<()> {
    let url = get_arg("TENANCY_URL");
    if url.is_empty() {
        return Ok(());
    }
    let token = get_arg("TENANCY_TOKEN");
    if token.is_empty() {
        bail!("TENANCY_TOKEN is required when TENANCY_URL is set");
    }
    log::info!("Tenancy hook: {}", url);
    HOOK.set(Hook::new(&url, &token)?).ok();
    Ok(())
}

pub fn enabled() -> bool {
    HOOK.get().is_some()
}

/// Asks whether `key` may be used, and with `id` whether it may reach that peer.
pub async fn authorize(key: &str, id: Option<&str>) -> Access {
    match HOOK.get() {
        Some(hook) => hook.authorize(key, id).await,
        None => Access::Deny,
    }
}

/// The failure to answer a connection request with, or `None` when it may go ahead or the
/// hook is off. A key that may not reach the peer is told the peer doesn't exist.
#[allow(dead_code)]
pub async fn connect_failure(key: &str, id: &str) -> Option<Failure> {
    if !enabled() {
        return None;
    }
    match authorize(key, Some(id)).await {
        Access::Allow => None,
        Access::UnknownKey => Some(Failure::LICENSE_MISMATCH),
        Access::Deny => Some(Failure::ID_NOT_EXIST),
    }
}

/// Signs `message` with the key of the tenant `id` belongs to, in sodium's combined form
/// (signature then message), as clients expect a peer's signed id and key.
#[allow(dead_code)]
pub async fn sign(id: &str, message: &[u8]) -> Option<Vec<u8>> {
    HOOK.get()?.sign(id, message).await
}

#[derive(Serialize)]
struct AuthorizeRequest<'a> {
    key: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<&'a str>,
}

#[derive(Deserialize)]
struct AuthorizeResponse {
    access: String,
}

#[derive(Serialize)]
struct SignRequest<'a> {
    id: &'a str,
    message: &'a str,
}

#[derive(Deserialize)]
struct SignResponse {
    signature: Option<String>,
}

struct Hook {
    client: reqwest::Client,
    url: String,
    token: String,
    access: Cache<Access>,
    signed: Cache<Vec<u8>>,
}

impl Hook {
    fn new(url: &str, token: &str) -> ResultType<Self> {
        Ok(Self {
            client: reqwest::Client::builder().timeout(TIMEOUT).build()?,
            url: url.trim_end_matches('/').to_owned(),
            token: token.to_owned(),
            access: Cache::default(),
            signed: Cache::default(),
        })
    }

    async fn authorize(&self, key: &str, id: Option<&str>) -> Access {
        let cache_key = format!("{}\n{}", key, id.unwrap_or_default());
        if let Some(access) = self.access.get(&cache_key) {
            return access;
        }
        let Some(res) = self
            .post::<AuthorizeResponse>("authorize", &AuthorizeRequest { key, id })
            .await
        else {
            // Not cached, so the next request asks again.
            return Access::Deny;
        };
        let access = match res.access.as_str() {
            "allow" => Access::Allow,
            "unknown_key" => Access::UnknownKey,
            _ => Access::Deny,
        };
        let ttl = if access == Access::Allow {
            ALLOW_TTL
        } else {
            REFUSE_TTL
        };
        self.access.put(cache_key, access, ttl);
        access
    }

    async fn sign(&self, id: &str, message: &[u8]) -> Option<Vec<u8>> {
        let message64 = base64::encode(message);
        let cache_key = format!("{}\n{}", id, message64);
        if let Some(signed) = self.signed.get(&cache_key) {
            return Some(signed);
        }
        let res = self
            .post::<SignResponse>(
                "sign",
                &SignRequest {
                    id,
                    message: &message64,
                },
            )
            .await?;
        let mut signed = base64::decode(res.signature?)
            .ok()
            .filter(|signature| signature.len() == sign::SIGNATUREBYTES)?;
        signed.extend_from_slice(message);
        self.signed.put(cache_key, signed.clone(), SIGN_TTL);
        Some(signed)
    }

    async fn post<T: DeserializeOwned>(&self, path: &str, body: &impl serde::Serialize) -> Option<T> {
        let res = self
            .client
            .post(format!("{}/{}", self.url, path))
            .bearer_auth(&self.token)
            .json(body)
            .send()
            .await;
        let res = match res {
            Ok(res) if res.status().is_success() => res,
            Ok(res) => {
                log::warn!("Tenancy hook {}: HTTP {}", path, res.status());
                return None;
            }
            Err(err) => {
                log::warn!("Tenancy hook {}: {}", path, err);
                return None;
            }
        };
        match res.json::<T>().await {
            Ok(value) => Some(value),
            Err(err) => {
                log::warn!("Tenancy hook {}: {}", path, err);
                None
            }
        }
    }
}

struct Cache<V>(Mutex<HashMap<String, (Instant, V)>>);

impl<V> Default for Cache<V> {
    fn default() -> Self {
        Self(Mutex::new(HashMap::new()))
    }
}

impl<V: Clone> Cache<V> {
    fn get(&self, key: &str) -> Option<V> {
        let map = self.0.lock().ok()?;
        let (expires, value) = map.get(key)?;
        (*expires > Instant::now()).then(|| value.clone())
    }

    fn put(&self, key: String, value: V, ttl: Duration) {
        let Ok(mut map) = self.0.lock() else {
            return;
        };
        let now = Instant::now();
        if map.len() >= CACHE_MAX {
            map.retain(|_, (expires, _)| *expires > now);
            if map.len() >= CACHE_MAX {
                map.clear();
            }
        }
        map.insert(key, (now + ttl, value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        extract::Json,
        http::{HeaderMap, StatusCode},
        routing::post,
        Router,
    };
    use hbb_common::tokio;
    use std::{
        net::SocketAddr,
        sync::atomic::{AtomicUsize, Ordering},
        sync::Arc,
    };

    const TOKEN: &str = "test-token";

    struct Tenant {
        key: String,
        sk: sign::SecretKey,
        peers: Vec<&'static str>,
    }

    fn tenant(peers: Vec<&'static str>) -> Tenant {
        let (pk, sk) = sign::gen_keypair();
        Tenant {
            key: base64::encode(pk),
            sk,
            peers,
        }
    }

    fn authorized(headers: &HeaderMap) -> bool {
        headers.get("authorization").and_then(|v| v.to_str().ok())
            == Some(format!("Bearer {TOKEN}").as_str())
    }

    /// A stand-in for the tenancy service, counting the requests it answers.
    async fn serve(tenants: Vec<Tenant>) -> (String, Arc<AtomicUsize>) {
        let tenants = Arc::new(tenants);
        let calls = Arc::new(AtomicUsize::new(0));
        let (t1, t2, c1, c2) = (tenants.clone(), tenants, calls.clone(), calls.clone());
        let app = Router::new()
            .route(
                "/authorize",
                post(move |headers: HeaderMap, Json(req): Json<serde_json::Value>| {
                    let (tenants, calls) = (t1.clone(), c1.clone());
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        if !authorized(&headers) {
                            return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({})));
                        }
                        let key = req["key"].as_str().unwrap_or_default();
                        let access = match tenants.iter().find(|t| t.key == key) {
                            None => "unknown_key",
                            Some(t) => match req["id"].as_str() {
                                Some(id) if !t.peers.contains(&id) => "deny",
                                _ => "allow",
                            },
                        };
                        (StatusCode::OK, Json(serde_json::json!({ "access": access })))
                    }
                }),
            )
            .route(
                "/sign",
                post(move |headers: HeaderMap, Json(req): Json<serde_json::Value>| {
                    let (tenants, calls) = (t2.clone(), c2.clone());
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        if !authorized(&headers) {
                            return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({})));
                        }
                        let id = req["id"].as_str().unwrap_or_default();
                        let message = base64::decode(req["message"].as_str().unwrap_or_default())
                            .unwrap_or_default();
                        let signature = tenants
                            .iter()
                            .find(|t| t.peers.contains(&id))
                            .map(|t| base64::encode(sign::sign_detached(&message, &t.sk)));
                        (StatusCode::OK, Json(serde_json::json!({ "signature": signature })))
                    }
                }),
            );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        tokio::spawn(axum::Server::from_tcp(listener).unwrap().serve(app.into_make_service()));
        (format!("http://{addr}/"), calls)
    }

    #[tokio::test]
    async fn a_key_reaches_only_its_own_tenants_peers() {
        let (a, b) = (tenant(vec!["111111111"]), tenant(vec!["222222222"]));
        let (key_a, key_b) = (a.key.clone(), b.key.clone());
        let (url, _) = serve(vec![a, b]).await;
        let hook = Hook::new(&url, TOKEN).unwrap();
        assert_eq!(hook.authorize(&key_a, Some("111111111")).await, Access::Allow);
        assert_eq!(hook.authorize(&key_a, Some("222222222")).await, Access::Deny);
        assert_eq!(hook.authorize(&key_b, Some("111111111")).await, Access::Deny);
        assert_eq!(hook.authorize(&key_a, None).await, Access::Allow);
        assert_eq!(hook.authorize("not-a-key", None).await, Access::UnknownKey);
    }

    #[tokio::test]
    async fn answers_are_cached() {
        let a = tenant(vec!["111111111"]);
        let key = a.key.clone();
        let (url, calls) = serve(vec![a]).await;
        let hook = Hook::new(&url, TOKEN).unwrap();
        for _ in 0..3 {
            assert_eq!(hook.authorize(&key, Some("111111111")).await, Access::Allow);
            assert_eq!(hook.authorize(&key, Some("333333333")).await, Access::Deny);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn the_signature_verifies_only_with_the_peers_tenant_key() {
        let (a, b) = (tenant(vec!["111111111"]), tenant(vec!["222222222"]));
        let pk_a = sign::PublicKey::from_slice(&base64::decode(&a.key).unwrap()).unwrap();
        let pk_b = sign::PublicKey::from_slice(&base64::decode(&b.key).unwrap()).unwrap();
        let (url, _) = serve(vec![a, b]).await;
        let hook = Hook::new(&url, TOKEN).unwrap();
        let signed = hook.sign("111111111", b"id and key").await.unwrap();
        assert_eq!(sign::verify(&signed, &pk_a).unwrap(), b"id and key");
        assert!(sign::verify(&signed, &pk_b).is_err());
        assert!(hook.sign("999999999", b"id and key").await.is_none());
    }

    #[tokio::test]
    async fn an_unreachable_service_refuses() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let hook = Hook::new(&url, TOKEN).unwrap();
        assert_eq!(hook.authorize("any", Some("111111111")).await, Access::Deny);
        assert!(hook.sign("111111111", b"id and key").await.is_none());
    }

    #[tokio::test]
    async fn a_wrong_token_refuses() {
        let a = tenant(vec!["111111111"]);
        let key = a.key.clone();
        let (url, _) = serve(vec![a]).await;
        let hook = Hook::new(&url, "wrong").unwrap();
        assert_eq!(hook.authorize(&key, Some("111111111")).await, Access::Deny);
    }
}
