//! Engine prompt-cache namespace (`cache_salt`) for chat and text completions.
//!
//! The engine only reuses a cached prefix between requests that carry the same
//! `cache_salt`. The value the engine sees is chosen inside this process:
//!
//! - [`apply`] is the direct-caller binding. A Cloud API key (`sk-`) always
//!   gets a SHA-256 digest over a fixed domain, the authenticated organization
//!   and workspace, and the client's own value. A config-token caller is left
//!   unchanged by [`apply`] itself.
//! - [`install`] is what the chat and completions routes call. On an unsealed
//!   request it runs [`apply`] and then replaces a string salt with
//!   `hex(HMAC-SHA256(k_enclave, "plain" || salt))`, so a plaintext caller
//!   cannot land in a sealed caller's namespace. On a sealed request (E2EE
//!   headers present) it never forwards the client's raw salt: the salt must
//!   be the v2/v3 field ciphertext of the plaintext salt, and `cache_salt_mac`
//!   must be HMAC-SHA256 over the message ciphertexts as received (see
//!   `docs/cache-salt.md`). A valid MAC yields
//!   `hex(HMAC-SHA256(k_enclave, "sealed" || salt))`. The client public key
//!   is not an input: sealNear mints a new key every request, and the gateway
//!   already sees that key in the headers. Anything else becomes a fresh
//!   random salt, except a plaintext salt with no MAC while
//!   `ALLOW_PLAINTEXT_CACHE_SALT` is on, which uses the `"plain"` domain so a
//!   salt observed in the clear cannot reach the sealed namespace.
//!
//! `k_enclave` comes from dstack `GetKey` at startup (`cache-salt/v1`). With
//! no dstack guest agent the process uses a random key and logs a warning.
//! Salts, MACs, keys and message bytes are never logged.

use std::time::Duration;

use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tracing::warn;

use crate::auth::{AuthPath, RequireAuth};
use crate::encryption::{self, EncryptionContext};
use crate::error::AppError;
use crate::signing::SigningPair;

/// Body field the engine reads.
pub const CACHE_SALT_FIELD: &str = "cache_salt";

/// HMAC over the request's message ciphertexts. Never forwarded.
pub const CACHE_SALT_MAC_FIELD: &str = "cache_salt_mac";

/// dstack `GetKey` path. The guest agent mixes this with the app id, so every
/// replica of this CVM shares one key and a restarted process keeps it.
pub const DSTACK_KEY_PATH: &str = "cache-salt/v1";

/// dstack `GetKey` purpose, mixed into the derived scalar.
pub const DSTACK_KEY_PURPOSE: &str = "cache-salt";

/// v3 request-field label for an encrypted `cache_salt`. v1/v2 use empty AAD.
pub const CACHE_SALT_FIELD_LABEL: &str = "cache_salt";

/// Domain tag for a salt whose MAC authenticated the ciphertexts.
const SEALED_DOMAIN: &[u8] = b"sealed";

/// Domain tag for a salt that arrived in the clear.
const PLAIN_DOMAIN: &[u8] = b"plain";

/// How long startup waits for dstack `GetKey` before falling back.
const DSTACK_KEY_TIMEOUT: Duration = Duration::from_secs(5);

/// Which ciphertext transcript [`install`] authenticates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyKind {
    /// `messages[]` fields, in the order `decrypt_chat_message_fields` walks.
    Chat,
    /// The `prompt` string, or each string in a `prompt` array.
    Completion,
}

/// Process-wide HMAC key for engine cache namespaces.
///
/// Debug output is redacted. The bytes are not logged.
pub struct EnclaveKey {
    bytes: Vec<u8>,
}

impl std::fmt::Debug for EnclaveKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EnclaveKey([redacted])")
    }
}

impl EnclaveKey {
    pub fn from_bytes(bytes: impl AsRef<[u8]>) -> Self {
        Self {
            bytes: bytes.as_ref().to_vec(),
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Fixed key for tests. Not used in production.
    pub fn testing() -> Self {
        Self::from_bytes([0x11; 32])
    }

    fn random() -> Self {
        Self::from_bytes(rand::random::<[u8; 32]>())
    }

    /// Load the key from the dstack socket, or a random per-process key.
    ///
    /// The warning on fallback does not include the error text: a dstack
    /// failure can echo key material.
    pub async fn load(socket_path: &str) -> Self {
        match tokio::time::timeout(DSTACK_KEY_TIMEOUT, fetch_dstack_key(socket_path)).await {
            Ok(Ok(bytes)) if !bytes.is_empty() => {
                tracing::info!("cache salt key derived from dstack");
                Self::from_bytes(bytes)
            }
            Ok(Ok(_)) => {
                warn!(
                    "dstack GetKey cache-salt/v1 returned no key material; using a random per-process key"
                );
                Self::random()
            }
            Ok(Err(_)) => {
                warn!("dstack GetKey cache-salt/v1 failed; using a random per-process key");
                Self::random()
            }
            Err(_) => {
                warn!("dstack GetKey cache-salt/v1 timed out; using a random per-process key");
                Self::random()
            }
        }
    }
}

async fn fetch_dstack_key(socket_path: &str) -> anyhow::Result<Vec<u8>> {
    let client = dstack_sdk::dstack_client::DstackClient::new(Some(socket_path));
    let response = client
        .get_key(
            Some(DSTACK_KEY_PATH.to_string()),
            Some(DSTACK_KEY_PURPOSE.to_string()),
        )
        .await?;
    response
        .decode_key()
        .map_err(|err| anyhow::anyhow!("dstack key decode failed ({err})"))
}

/// Domain separation for the digest. Bump the version to move every direct
/// caller to a fresh namespace.
const DOMAIN: &[u8] = b"nearai.inference-proxy.direct-cache-salt.v1";

/// Tags for the client's own value, so absent, a string and any other JSON
/// value never hash alike.
const CLIENT_ABSENT: u8 = 0;
const CLIENT_STRING: u8 = 1;
const CLIENT_OTHER_JSON: u8 = 2;

fn is_trusted(auth: &RequireAuth) -> bool {
    auth.request_source.auth_path == AuthPath::TrustedConfigToken && auth.cloud_api_key.is_none()
}

/// Refuse a direct caller that has no organization or workspace.
///
/// Trusted config-token callers pass. A direct key without both ids is
/// [`AppError::BillingUnavailable`], as for usage accounting. The routes call
/// this before encryption-header errors so that refusal stays first.
pub fn require_owner(auth: &RequireAuth) -> Result<(), AppError> {
    if is_trusted(auth) {
        return Ok(());
    }
    if non_empty(auth.org_id.as_deref()).is_none()
        || non_empty(auth.workspace_id.as_deref()).is_none()
    {
        return Err(AppError::BillingUnavailable);
    }
    Ok(())
}

/// Set `cache_salt` on a chat/completions body according to who sent it.
///
/// Trusted config-token callers: no-op. Cloud API key callers: the field is
/// overwritten with [`direct_cache_salt`]. A key without an organization or a
/// workspace is refused with [`AppError::BillingUnavailable`], as for usage
/// accounting; the proxy never falls back to a shared namespace.
pub fn apply(request_json: &mut Value, auth: &RequireAuth) -> Result<(), AppError> {
    // Pass through only when both trust signals agree; anything else is
    // treated as a direct caller.
    if is_trusted(auth) {
        return Ok(());
    }
    let (Some(org), Some(workspace)) = (
        non_empty(auth.org_id.as_deref()),
        non_empty(auth.workspace_id.as_deref()),
    ) else {
        return Err(AppError::BillingUnavailable);
    };
    let Some(body) = request_json.as_object_mut() else {
        return Ok(());
    };
    let salt = direct_cache_salt(org, workspace, body.get(CACHE_SALT_FIELD));
    body.insert(CACHE_SALT_FIELD.to_string(), Value::String(salt));
    Ok(())
}

/// Install the engine `cache_salt` for one chat or completions body.
///
/// Sealed (`enc` present): authenticate and derive, or substitute a random
/// salt. Unsealed: [`apply`], then the `"plain"` enclave derivation. The MAC
/// field is removed on both paths. Called before request decryption so the
/// transcript covers ciphertext bytes.
pub fn install(
    body: &mut Value,
    auth: &RequireAuth,
    enc: Option<&EncryptionContext>,
    signing: &SigningPair,
    key: &EnclaveKey,
    allow_plaintext_cache_salt: bool,
    kind: BodyKind,
) -> Result<(), AppError> {
    if let Some(ctx) = enc {
        require_owner(auth)?;
        apply_sealed(body, ctx, signing, key, allow_plaintext_cache_salt, kind);
        Ok(())
    } else {
        apply(body, auth)?;
        wrap_unsealed(body, key);
        Ok(())
    }
}

/// `hex(HMAC-SHA256(k_enclave, "sealed" || salt))`.
pub fn derive_sealed(key: &[u8], salt: &[u8]) -> String {
    derive_with_domain(key, SEALED_DOMAIN, salt)
}

/// `hex(HMAC-SHA256(k_enclave, "plain" || salt))`.
pub fn derive_unsealed(key: &[u8], salt: &[u8]) -> String {
    derive_with_domain(key, PLAIN_DOMAIN, salt)
}

fn derive_with_domain(key: &[u8], domain: &[u8], salt: &[u8]) -> String {
    let mut data = Vec::with_capacity(domain.len() + salt.len());
    data.extend_from_slice(domain);
    data.extend_from_slice(salt);
    hex::encode(hmac_sha256(key, &data))
}

/// Canonical transcript of a chat body's message ciphertexts.
pub fn chat_transcript(body: &Value) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let Some(messages) = body.get("messages").and_then(|m| m.as_array()) else {
        return Some(out);
    };
    for message in messages {
        let Some(message) = message.as_object() else {
            continue;
        };
        for field in ["content", "reasoning_content", "reasoning"] {
            push_field(&mut out, message.get(field))?;
        }
        if let Some(audio) = message.get("audio").and_then(|a| a.as_object()) {
            push_field(&mut out, audio.get("data"))?;
        }
        for field in ["refusal", "name"] {
            push_field(&mut out, message.get(field))?;
        }
        if let Some(calls) = message.get("tool_calls").and_then(|v| v.as_array()) {
            for call in calls {
                let Some(function) = call.get("function").and_then(|f| f.as_object()) else {
                    continue;
                };
                push_field(&mut out, function.get("arguments"))?;
                push_field(&mut out, function.get("name"))?;
            }
        }
        if let Some(function_call) = message.get("function_call").and_then(|f| f.as_object()) {
            push_field(&mut out, function_call.get("arguments"))?;
            push_field(&mut out, function_call.get("name"))?;
        }
    }
    Some(out)
}

/// Canonical transcript of a text-completions `prompt`.
pub fn prompt_transcript(body: &Value) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    match body.get("prompt") {
        Some(Value::String(text)) => push_str(&mut out, text)?,
        Some(Value::Array(items)) => {
            for item in items {
                if let Some(text) = item.as_str() {
                    push_str(&mut out, text)?;
                }
            }
        }
        _ => {}
    }
    Some(out)
}

/// Lowercase hex HMAC-SHA256 of `transcript` keyed by the UTF-8 salt.
pub fn mac_hex(salt: &str, transcript: &[u8]) -> String {
    hex::encode(hmac_sha256(salt.as_bytes(), transcript))
}

fn transcript_for(body: &Value, kind: BodyKind) -> Option<Vec<u8>> {
    match kind {
        BodyKind::Chat => chat_transcript(body),
        BodyKind::Completion => prompt_transcript(body),
    }
}

fn apply_sealed(
    body: &mut Value,
    ctx: &EncryptionContext,
    signing: &SigningPair,
    key: &EnclaveKey,
    allow_plaintext: bool,
    kind: BodyKind,
) {
    let transcript = match transcript_for(body, kind) {
        Some(transcript) => transcript,
        None => {
            if let Some(obj) = body.as_object_mut() {
                obj.remove(CACHE_SALT_FIELD);
                obj.remove(CACHE_SALT_MAC_FIELD);
                obj.insert(CACHE_SALT_FIELD.to_string(), Value::String(random_salt()));
            }
            return;
        }
    };
    let Some(obj) = body.as_object_mut() else {
        return;
    };
    let salt_value = obj.remove(CACHE_SALT_FIELD);
    let mac_value = obj.remove(CACHE_SALT_MAC_FIELD);
    let engine = sealed_engine_salt(
        salt_value.as_ref(),
        mac_value.as_ref(),
        &transcript,
        ctx,
        signing,
        key,
        allow_plaintext,
    );
    obj.insert(CACHE_SALT_FIELD.to_string(), Value::String(engine));
}

fn sealed_engine_salt(
    salt_value: Option<&Value>,
    mac_value: Option<&Value>,
    transcript: &[u8],
    ctx: &EncryptionContext,
    signing: &SigningPair,
    key: &EnclaveKey,
    allow_plaintext: bool,
) -> String {
    let salt_str = salt_value.and_then(|v| v.as_str());
    if mac_value.is_some() {
        let (Some(salt_str), Some(mac)) = (
            salt_str,
            mac_value.and_then(|v| v.as_str()).and_then(decode_mac),
        ) else {
            return random_salt();
        };
        let Ok(plain) =
            encryption::decrypt_string_for_field(salt_str, ctx, signing, CACHE_SALT_FIELD_LABEL)
        else {
            return random_salt();
        };
        let expected = hmac_sha256(plain.as_bytes(), transcript);
        if expected.ct_eq(&mac).into() {
            return derive_sealed(key.as_bytes(), plain.as_bytes());
        }
        return random_salt();
    }

    // No MAC. An encrypted salt is not usable: the gateway could replay it
    // with different messages. A plaintext salt stays in the "plain" domain,
    // so a value the gateway already saw cannot enter the sealed namespace.
    let Some(salt_str) = salt_str.filter(|s| !s.is_empty()) else {
        return random_salt();
    };
    if encryption::decrypt_string_for_field(salt_str, ctx, signing, CACHE_SALT_FIELD_LABEL).is_ok()
    {
        return random_salt();
    }
    if allow_plaintext {
        return derive_unsealed(key.as_bytes(), salt_str.as_bytes());
    }
    random_salt()
}

fn wrap_unsealed(body: &mut Value, key: &EnclaveKey) {
    let Some(obj) = body.as_object_mut() else {
        return;
    };
    obj.remove(CACHE_SALT_MAC_FIELD);
    let Some(salt) = obj
        .get(CACHE_SALT_FIELD)
        .and_then(|v| v.as_str())
        .map(str::to_string)
    else {
        return;
    };
    let derived = derive_unsealed(key.as_bytes(), salt.as_bytes());
    obj.insert(CACHE_SALT_FIELD.to_string(), Value::String(derived));
}

fn push_field(out: &mut Vec<u8>, value: Option<&Value>) -> Option<()> {
    if let Some(text) = value.and_then(|v| v.as_str()) {
        push_str(out, text)?;
    }
    Some(())
}

fn push_str(out: &mut Vec<u8>, text: &str) -> Option<()> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return Some(());
    }
    let len = u32::try_from(bytes.len()).ok()?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Some(())
}

fn decode_mac(hex_mac: &str) -> Option<[u8; 32]> {
    if hex_mac.len() != 64 || !hex_mac.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = hex::decode(hex_mac).ok()?;
    let mut mac = [0u8; 32];
    mac.copy_from_slice(&bytes);
    Some(mac)
}

fn random_salt() -> String {
    hex::encode(rand::random::<[u8; 32]>())
}

/// HMAC-SHA256 (RFC 2104) with a SHA-256 block size of 64 bytes.
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut key_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner);
    let digest = outer.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Hex SHA-256 over the domain, the organization, the workspace and the
/// client's own value. Each variable-length input is length-prefixed so no two
/// different inputs share an encoding. A JSON `null` counts as absent.
pub fn direct_cache_salt(org: &str, workspace: &str, client: Option<&Value>) -> String {
    let mut hasher = Sha256::new();
    write_field(&mut hasher, DOMAIN);
    write_field(&mut hasher, org.as_bytes());
    write_field(&mut hasher, workspace.as_bytes());
    match client {
        None | Some(Value::Null) => hasher.update([CLIENT_ABSENT]),
        Some(Value::String(salt)) => {
            hasher.update([CLIENT_STRING]);
            write_field(&mut hasher, salt.as_bytes());
        }
        Some(other) => {
            hasher.update([CLIENT_OTHER_JSON]);
            write_field(&mut hasher, other.to_string().as_bytes());
        }
    }
    hex::encode(hasher.finalize())
}

fn write_field(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.filter(|value| !value.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{IngressRouteKind, RequestSource, CALLER_API_KEY, CALLER_UNLABELED};
    use serde_json::json;

    fn direct(org: Option<&str>, workspace: Option<&str>) -> RequireAuth {
        RequireAuth {
            cloud_api_key: Some("sk-test-synthetic".to_string()),
            org_id: org.map(str::to_string),
            workspace_id: workspace.map(str::to_string),
            api_key_id: Some("key-1".to_string()),
            request_id: None,
            request_source: RequestSource {
                auth_path: AuthPath::CloudApiKey,
                ingress_route: IngressRouteKind::Missing,
                caller: CALLER_API_KEY,
            },
        }
    }

    fn trusted() -> RequireAuth {
        RequireAuth {
            cloud_api_key: None,
            org_id: None,
            workspace_id: None,
            api_key_id: None,
            request_id: None,
            request_source: RequestSource {
                auth_path: AuthPath::TrustedConfigToken,
                ingress_route: IngressRouteKind::Missing,
                caller: CALLER_UNLABELED,
            },
        }
    }

    fn applied(body: Value, auth: &RequireAuth) -> Value {
        let mut body = body;
        apply(&mut body, auth).unwrap();
        body
    }

    #[test]
    fn direct_caller_always_gets_a_proxy_value() {
        let auth = direct(Some("org-a"), Some("ws-a"));
        let without = applied(json!({"model": "m"}), &auth);
        let salt = without[CACHE_SALT_FIELD].as_str().unwrap();
        assert_eq!(salt.len(), 64);
        assert!(salt.chars().all(|c| c.is_ascii_hexdigit()));

        let with = applied(json!({"model": "m", "cache_salt": "mine"}), &auth);
        assert_ne!(with[CACHE_SALT_FIELD], "mine");
        assert_ne!(with[CACHE_SALT_FIELD], without[CACHE_SALT_FIELD]);
        // Other fields are untouched.
        assert_eq!(with["model"], "m");
    }

    #[test]
    fn same_client_value_lands_in_different_namespaces_per_tenant() {
        let body = json!({"cache_salt": "shared"});
        let a = applied(body.clone(), &direct(Some("org-a"), Some("ws-1")));
        let b = applied(body.clone(), &direct(Some("org-b"), Some("ws-1")));
        let c = applied(body.clone(), &direct(Some("org-a"), Some("ws-2")));
        assert_ne!(a[CACHE_SALT_FIELD], b[CACHE_SALT_FIELD]);
        assert_ne!(a[CACHE_SALT_FIELD], c[CACHE_SALT_FIELD]);
        assert_ne!(b[CACHE_SALT_FIELD], c[CACHE_SALT_FIELD]);
        // Without a client value too.
        let a = applied(json!({}), &direct(Some("org-a"), Some("ws-1")));
        let b = applied(json!({}), &direct(Some("org-b"), Some("ws-1")));
        assert_ne!(a[CACHE_SALT_FIELD], b[CACHE_SALT_FIELD]);
    }

    #[test]
    fn value_is_stable_for_one_tenant_and_one_client_value() {
        let auth = direct(Some("org-a"), Some("ws-a"));
        let first = applied(json!({"cache_salt": "s1"}), &auth);
        let again = applied(json!({"cache_salt": "s1"}), &auth);
        let other = applied(json!({"cache_salt": "s2"}), &auth);
        assert_eq!(first[CACHE_SALT_FIELD], again[CACHE_SALT_FIELD]);
        assert_ne!(first[CACHE_SALT_FIELD], other[CACHE_SALT_FIELD]);
        // Re-applying the derivation to its own output does not return it.
        let twice = applied(first.clone(), &auth);
        assert_ne!(twice[CACHE_SALT_FIELD], first[CACHE_SALT_FIELD]);
    }

    #[test]
    fn inputs_are_unambiguous() {
        // Moving bytes across a boundary changes the digest.
        assert_ne!(
            direct_cache_salt("ab", "c", None),
            direct_cache_salt("a", "bc", None)
        );
        assert_ne!(
            direct_cache_salt("a", "b", Some(&json!("c"))),
            direct_cache_salt("a", "bc", None)
        );
        // Absent and null are the same; an empty string, a number and its
        // string form are each distinct.
        let absent = direct_cache_salt("o", "w", None);
        assert_eq!(absent, direct_cache_salt("o", "w", Some(&Value::Null)));
        let empty = direct_cache_salt("o", "w", Some(&json!("")));
        let number = direct_cache_salt("o", "w", Some(&json!(1)));
        let number_string = direct_cache_salt("o", "w", Some(&json!("1")));
        assert_ne!(absent, empty);
        assert_ne!(number, number_string);
        assert_ne!(number, absent);
    }

    #[test]
    fn non_string_client_values_are_replaced_not_forwarded() {
        let auth = direct(Some("org-a"), Some("ws-a"));
        for client in [
            json!(null),
            json!(7),
            json!(["x"]),
            json!({"k": "v"}),
            json!(true),
        ] {
            let body = applied(json!({"cache_salt": client.clone()}), &auth);
            let salt = body[CACHE_SALT_FIELD].as_str().unwrap();
            assert_eq!(salt.len(), 64, "{client}");
        }
    }

    #[test]
    fn direct_caller_without_an_owner_is_refused() {
        for auth in [
            direct(None, Some("ws")),
            direct(Some("org"), None),
            direct(Some(""), Some("ws")),
            direct(Some("org"), Some("")),
        ] {
            let mut body = json!({"cache_salt": "mine"});
            assert!(matches!(
                apply(&mut body, &auth),
                Err(AppError::BillingUnavailable)
            ));
        }
    }

    #[test]
    fn trusted_caller_body_is_untouched() {
        for body in [
            json!({"model": "m", "cache_salt": "gateway-derived"}),
            json!({"model": "m"}),
            json!({"model": "m", "cache_salt": null}),
        ] {
            assert_eq!(applied(body.clone(), &trusted()), body);
        }
    }

    #[test]
    fn mixed_trust_signals_are_treated_as_direct() {
        // A config-token path that somehow carries an API key is not trusted.
        let mut auth = trusted();
        auth.cloud_api_key = Some("sk-test-synthetic".to_string());
        let mut body = json!({"cache_salt": "mine"});
        assert!(matches!(
            apply(&mut body, &auth),
            Err(AppError::BillingUnavailable)
        ));
        auth.org_id = Some("org-a".to_string());
        auth.workspace_id = Some("ws-a".to_string());
        let body = applied(json!({"cache_salt": "mine"}), &auth);
        assert_eq!(
            body[CACHE_SALT_FIELD],
            direct_cache_salt("org-a", "ws-a", Some(&json!("mine")))
        );
    }

    #[test]
    fn non_object_body_is_left_alone() {
        let mut body = json!([1, 2]);
        apply(&mut body, &direct(Some("o"), Some("w"))).unwrap();
        assert_eq!(body, json!([1, 2]));
    }

    fn server_pair() -> crate::signing::SigningPair {
        let ecdsa_key: [u8; 32] = [
            0xac, 0x09, 0x74, 0xbe, 0xc3, 0x9a, 0x17, 0xe3, 0x6b, 0xa4, 0xa6, 0xb4, 0xd2, 0x38,
            0xff, 0x94, 0x4b, 0xac, 0xb3, 0x5e, 0x5d, 0xc4, 0xaf, 0x0f, 0x33, 0x47, 0xe5, 0x87,
            0x31, 0x79, 0x67, 0x0f,
        ];
        let ed25519_key: [u8; 32] = [
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
            0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
            0x1c, 0xae, 0x7f, 0x60,
        ];
        crate::signing::SigningPair {
            ecdsa: crate::signing::EcdsaContext::from_key_bytes(&ecdsa_key).unwrap(),
            ed25519: crate::signing::Ed25519Context::from_key_bytes(&ed25519_key).unwrap(),
        }
    }

    fn ctx_for(client_pub: Vec<u8>) -> EncryptionContext {
        EncryptionContext {
            algo: encryption::EncryptionAlgo::Ed25519,
            client_pub_key: client_pub,
            version: 2,
            encrypt_all_fields: false,
        }
    }

    fn encrypt_to_server(plain: &str, server: &crate::signing::SigningPair) -> String {
        let to_server = EncryptionContext {
            algo: encryption::EncryptionAlgo::Ed25519,
            client_pub_key: server.ed25519.signing_address_bytes.clone(),
            version: 2,
            encrypt_all_fields: false,
        };
        encryption::encrypt_string(plain, &to_server, server).unwrap()
    }

    fn install_chat(body: Value, ctx: &EncryptionContext, allow: bool) -> Value {
        let server = server_pair();
        let mut body = body;
        install(
            &mut body,
            &trusted(),
            Some(ctx),
            &server,
            &EnclaveKey::testing(),
            allow,
            BodyKind::Chat,
        )
        .unwrap();
        body
    }

    #[test]
    fn hmac_sha256_matches_rfc_4231_case_1() {
        let mac = hmac_sha256(&[0x0b; 20], b"Hi There");
        assert_eq!(
            hex::encode(mac),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn transcript_and_mac_match_the_documented_vectors() {
        let one = json!({"messages":[{"role":"user","content":"aabbccdd"}]});
        let transcript = chat_transcript(&one).unwrap();
        assert_eq!(hex::encode(&transcript), "000000086161626263636464");
        assert_eq!(
            mac_hex("salt-1", &transcript),
            "4ab10f4b28401124d8fd8a139c0fe1ed15375ef47815a94c73c201ffa7dff28c"
        );

        let two = json!({
            "messages": [
                {"role":"user","content":"aa","reasoning_content":"bb"},
                {"role":"assistant","content":"cc","tool_calls":[
                    {"function":{"arguments":"dd","name":"ee"}}
                ]}
            ]
        });
        let transcript = chat_transcript(&two).unwrap();
        assert_eq!(
            hex::encode(&transcript),
            "000000026161000000026262000000026363000000026464000000026565"
        );
        assert_eq!(
            mac_hex("another-salt", &transcript),
            "f806ad55b485a6839bf09813490a411a6f96d0d969d3af16363e263b7be2b699"
        );

        let empty = json!({"messages":[]});
        assert!(chat_transcript(&empty).unwrap().is_empty());
        assert_eq!(
            mac_hex("salt-1", &[]),
            "a51a0f5bb57dea9e3d7b35d409866234dfa63aa4d89c6b694bb19caca75a0ec5"
        );
    }

    #[test]
    fn transcript_skips_empty_and_non_string_fields_and_keeps_tool_order() {
        let body = json!({
            "messages": [{
                "role": "user",
                "content": "",
                "reasoning_content": 1,
                "audio": {"data": "audi"},
                "name": "nm",
                "tool_calls": [{"function":{"name":"only-name"}}]
            }]
        });
        // audio.data then name then tool name. arguments is absent.
        let transcript = chat_transcript(&body).unwrap();
        let mut expected = Vec::new();
        for part in ["audi", "nm", "only-name"] {
            let bytes = part.as_bytes();
            expected.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            expected.extend_from_slice(bytes);
        }
        assert_eq!(transcript, expected);
    }

    #[test]
    fn prompt_transcript_covers_a_string_and_a_string_array() {
        assert_eq!(
            hex::encode(prompt_transcript(&json!({"prompt":"hi"})).unwrap()),
            "000000026869"
        );
        let many = prompt_transcript(&json!({"prompt":["a", "", "bb"]})).unwrap();
        assert_eq!(hex::encode(many), "0000000161000000026262");
    }

    #[test]
    fn derived_salts_match_the_documented_vectors_and_keep_domains_apart() {
        let key = EnclaveKey::testing();
        assert_eq!(
            derive_sealed(key.as_bytes(), b"user-salt"),
            "0125a90444a9b10d9689ded1ef1870c62e9ff682a3ccbf4acd98fd3b3d76b272"
        );
        assert_eq!(
            derive_unsealed(key.as_bytes(), b"user-salt"),
            "e296e62248d1ef9bc6c8576574e05b84fa0d8b83297c57d73a90d9022ea33608"
        );
        assert_ne!(
            derive_sealed(key.as_bytes(), b"user-salt"),
            derive_unsealed(key.as_bytes(), b"user-salt")
        );
    }

    #[test]
    fn valid_mac_derives_a_stable_salt_that_ignores_the_client_key() {
        let server = server_pair();
        let ctx = ctx_for(vec![0x22; 32]);
        let content = "aabbccdd";
        let mut request = json!({"messages":[{"role":"user","content":content}]});
        let transcript = chat_transcript(&request).unwrap();
        request[CACHE_SALT_FIELD] = json!(encrypt_to_server("user-salt", &server));
        request[CACHE_SALT_MAC_FIELD] = json!(mac_hex("user-salt", &transcript));

        let once = install_chat(request.clone(), &ctx, false);
        let twice = install_chat(request, &ctx, false);
        let expected = derive_sealed(EnclaveKey::testing().as_bytes(), b"user-salt");
        assert_eq!(once[CACHE_SALT_FIELD], expected);
        assert_eq!(twice[CACHE_SALT_FIELD], expected);
        assert!(once.get(CACHE_SALT_MAC_FIELD).is_none());
        // Ciphertext is still in place for the decrypt step that follows.
        assert_eq!(once["messages"][0]["content"], content);

        // A fresh reply key, the same salt, and the same ciphertexts share
        // the namespace. sealNear mints a new key on every request.
        let mut other_body = json!({"messages":[{"role":"user","content":content}]});
        other_body[CACHE_SALT_FIELD] = json!(encrypt_to_server("user-salt", &server));
        other_body[CACHE_SALT_MAC_FIELD] = json!(mac_hex("user-salt", &transcript));
        let other_ctx = ctx_for(vec![0x33; 32]);
        let again = install_chat(other_body, &other_ctx, false);
        assert_eq!(again[CACHE_SALT_FIELD], expected);
    }

    #[test]
    fn invalid_or_missing_mac_uses_a_fresh_salt_and_never_forwards_the_raw_value() {
        let server = server_pair();
        let ctx = ctx_for(vec![0x22; 32]);
        let encrypted = encrypt_to_server("user-salt", &server);
        let mut request = json!({"messages":[{"role":"user","content":"aabbccdd"}]});
        let transcript = chat_transcript(&request).unwrap();
        let mut mac = mac_hex("user-salt", &transcript);
        let flipped = if mac.starts_with('0') { '1' } else { '0' };
        mac.replace_range(0..1, &flipped.to_string());
        request[CACHE_SALT_FIELD] = json!(encrypted.clone());
        request[CACHE_SALT_MAC_FIELD] = json!(mac);

        let expected = derive_sealed(EnclaveKey::testing().as_bytes(), b"user-salt");
        let first = install_chat(request.clone(), &ctx, true);
        let second = install_chat(request, &ctx, true);
        for body in [&first, &second] {
            let salt = body[CACHE_SALT_FIELD].as_str().unwrap();
            assert_eq!(salt.len(), 64);
            assert_ne!(salt, expected);
            assert_ne!(salt, encrypted);
            assert!(body.get(CACHE_SALT_MAC_FIELD).is_none());
        }
        assert_ne!(first[CACHE_SALT_FIELD], second[CACHE_SALT_FIELD]);

        // Encrypted salt and no MAC, even with the transition flag on.
        let mut bare = json!({"messages":[{"role":"user","content":"aabbccdd"}]});
        bare[CACHE_SALT_FIELD] = json!(encrypted);
        let dropped = install_chat(bare, &ctx, true);
        assert_ne!(dropped[CACHE_SALT_FIELD], expected);
        assert_ne!(dropped[CACHE_SALT_FIELD].as_str().unwrap(), "user-salt");
    }

    #[test]
    fn plaintext_salt_without_a_mac_follows_the_transition_flag() {
        let ctx = ctx_for(vec![0x22; 32]);
        let body = json!({
            "messages":[{"role":"user","content":"aabbccdd"}],
            "cache_salt": "user-salt"
        });
        let expected = derive_unsealed(EnclaveKey::testing().as_bytes(), b"user-salt");
        let allowed = install_chat(body.clone(), &ctx, true);
        assert_eq!(allowed[CACHE_SALT_FIELD], expected);
        assert_ne!(
            allowed[CACHE_SALT_FIELD],
            derive_sealed(EnclaveKey::testing().as_bytes(), b"user-salt")
        );

        let refused = install_chat(body, &ctx, false);
        let salt = refused[CACHE_SALT_FIELD].as_str().unwrap();
        assert_ne!(salt, expected);
        assert_ne!(salt, "user-salt");
        assert_eq!(salt.len(), 64);
    }

    #[test]
    fn uppercase_mac_hex_is_accepted() {
        let server = server_pair();
        let ctx = ctx_for(vec![0x22; 32]);
        let mut request = json!({"messages":[{"role":"user","content":"aabbccdd"}]});
        let transcript = chat_transcript(&request).unwrap();
        request[CACHE_SALT_FIELD] = json!(encrypt_to_server("user-salt", &server));
        request[CACHE_SALT_MAC_FIELD] =
            json!(mac_hex("user-salt", &transcript).to_ascii_uppercase());
        let body = install_chat(request, &ctx, false);
        assert_eq!(
            body[CACHE_SALT_FIELD],
            derive_sealed(EnclaveKey::testing().as_bytes(), b"user-salt")
        );
    }

    #[test]
    fn unsealed_requests_pass_the_salt_through_the_plain_domain() {
        let server = server_pair();
        let key = EnclaveKey::testing();
        let mut body =
            json!({"messages":[{"role":"user","content":"hi"}],"cache_salt":"user-salt"});
        install(
            &mut body,
            &trusted(),
            None,
            &server,
            &key,
            true,
            BodyKind::Chat,
        )
        .unwrap();
        assert_eq!(
            body[CACHE_SALT_FIELD],
            derive_unsealed(key.as_bytes(), b"user-salt")
        );

        let mut omitted = json!({"messages":[{"role":"user","content":"hi"}]});
        install(
            &mut omitted,
            &trusted(),
            None,
            &server,
            &key,
            true,
            BodyKind::Chat,
        )
        .unwrap();
        assert!(omitted.get(CACHE_SALT_FIELD).is_none());

        let mut direct_body = json!({"cache_salt":"user-salt"});
        let auth = direct(Some("org-a"), Some("ws-a"));
        install(
            &mut direct_body,
            &auth,
            None,
            &server,
            &key,
            true,
            BodyKind::Chat,
        )
        .unwrap();
        let bound = direct_cache_salt("org-a", "ws-a", Some(&json!("user-salt")));
        assert_eq!(
            direct_body[CACHE_SALT_FIELD],
            derive_unsealed(key.as_bytes(), bound.as_bytes())
        );
        assert_ne!(direct_body[CACHE_SALT_FIELD], "user-salt");
    }

    /// A gateway that has seen a salt in the clear cannot reach `sealed||salt`
    /// by attaching a MAC, and a valid encrypted salt is not pulled into the
    /// plain domain by a nearby plaintext-looking string.
    #[test]
    fn downgrade_cannot_enter_the_sealed_namespace() {
        let server = server_pair();
        let key = EnclaveKey::testing();
        let ctx = ctx_for(vec![0x22; 32]);
        let salt = "ab".repeat(32);

        // Plaintext 64-hex salt plus a MAC that would be valid for that
        // string. Decryption fails, so this is not a sealed salt, and the
        // MAC being present keeps it out of the plain domain as well.
        let mut forged = json!({"messages":[{"role":"user","content":"aabbccdd"}]});
        let transcript = chat_transcript(&forged).unwrap();
        forged[CACHE_SALT_FIELD] = json!(salt.clone());
        forged[CACHE_SALT_MAC_FIELD] = json!(mac_hex(&salt, &transcript));
        let forged_out = install_chat(forged, &ctx, true);
        let got = forged_out[CACHE_SALT_FIELD].as_str().unwrap().to_string();
        assert_ne!(got, derive_sealed(key.as_bytes(), salt.as_bytes()));
        assert_ne!(got, derive_unsealed(key.as_bytes(), salt.as_bytes()));
        assert_ne!(got, salt);

        // Encrypted salt, valid MAC, and a plaintext-looking field that is
        // outside the transcript. The engine salt stays in the sealed domain.
        let mut sealed = json!({
            "messages": [{"role": "user", "content": "aabbccdd"}],
            "user": salt,
        });
        let transcript = chat_transcript(&sealed).unwrap();
        sealed[CACHE_SALT_FIELD] = json!(encrypt_to_server("user-salt", &server));
        sealed[CACHE_SALT_MAC_FIELD] = json!(mac_hex("user-salt", &transcript));
        let sealed_out = install_chat(sealed, &ctx, true);
        assert_eq!(
            sealed_out[CACHE_SALT_FIELD],
            derive_sealed(key.as_bytes(), b"user-salt")
        );
        assert_ne!(sealed_out["user"], sealed_out[CACHE_SALT_FIELD]);
    }

    /// A 64-character hex salt is the string callers already send. The
    /// plaintext path takes those characters as the salt, the same string the
    /// proxy accepted before the enclave derivation, and does not hex-decode
    /// them or treat the short hex as a ciphertext.
    #[test]
    fn plaintext_path_accepts_a_64_hex_salt_as_the_string() {
        let server = server_pair();
        let key = EnclaveKey::testing();
        let salt = "ab".repeat(32);
        assert_eq!(salt.len(), 64);
        let as_text = derive_unsealed(key.as_bytes(), salt.as_bytes());
        let decoded = hex::decode(&salt).unwrap();
        assert_ne!(as_text, derive_unsealed(key.as_bytes(), &decoded));
        assert_ne!(as_text, salt);

        let mut body = json!({"messages":[{"role":"user","content":"hi"}]});
        body[CACHE_SALT_FIELD] = json!(salt);
        install(
            &mut body,
            &trusted(),
            None,
            &server,
            &key,
            true,
            BodyKind::Chat,
        )
        .unwrap();
        assert_eq!(body[CACHE_SALT_FIELD], as_text);

        // The same cleartext salt on a sealed request, with the transition
        // flag on and no MAC, stays in the plain domain.
        let ctx = ctx_for(vec![0x22; 32]);
        let sealed = install_chat(
            json!({"messages":[{"role":"user","content":"aabbccdd"}], "cache_salt": salt}),
            &ctx,
            true,
        );
        assert_eq!(sealed[CACHE_SALT_FIELD], as_text);
        assert_ne!(
            sealed[CACHE_SALT_FIELD],
            derive_sealed(key.as_bytes(), salt.as_bytes())
        );
    }
}
