//! Sealed chat completions: `cache_salt` is authenticated against the
//! ciphertexts before they are decrypted, and `cached_tokens` does not leave
//! the proxy in the clear.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use tower::ServiceExt;
use vllm_proxy_rs::cache_salt::{self, EnclaveKey};
use vllm_proxy_rs::encryption::{self, EncryptionAlgo, EncryptionContext};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

mod common;

use common::{build_test_app, test_signing_pair, TestAppOptions};

fn client_pub() -> Vec<u8> {
    vec![0x22; 32]
}

fn encrypt_to_server(plain: &str) -> String {
    let server = test_signing_pair();
    let to_server = EncryptionContext {
        algo: EncryptionAlgo::Ed25519,
        client_pub_key: server.ed25519.signing_address_bytes.clone(),
        version: 2,
        encrypt_all_fields: false,
    };
    encryption::encrypt_string(plain, &to_server, &server).unwrap()
}

fn with_valid_mac(content_plain: &str, salt_plain: &str) -> Value {
    let content = encrypt_to_server(content_plain);
    let mut body = json!({
        "model": "test-model",
        "stream": false,
        "messages": [{"role": "user", "content": content}]
    });
    let transcript = cache_salt::chat_transcript(&body).unwrap();
    body["cache_salt"] = json!(encrypt_to_server(salt_plain));
    body["cache_salt_mac"] = json!(cache_salt::mac_hex(salt_plain, &transcript));
    body
}

async fn post(app: &axum::Router, body: &Value) -> (StatusCode, Value, Vec<u8>) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header("content-type", "application/json")
                .header("authorization", "Bearer test-token")
                .header("x-signing-algo", "ed25519")
                .header("x-client-pub-key", hex::encode(client_pub()))
                .header("x-encryption-version", "2")
                .body(Body::from(serde_json::to_vec(body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = http_body_util::BodyExt::collect(response.into_body())
        .await
        .unwrap()
        .to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json, bytes.to_vec())
}

#[tokio::test]
async fn valid_mac_reaches_the_engine_as_the_derived_salt_and_hides_cached_tokens() {
    let backend = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "chatcmpl-sealed",
            "choices": [{
                "index": 0,
                "finish_reason": "stop",
                "message": {"role": "assistant", "content": "pong"}
            }],
            "usage": {
                "prompt_tokens": 4,
                "completion_tokens": 1,
                "total_tokens": 5,
                "prompt_tokens_details": {"cached_tokens": 3}
            }
        })))
        .mount(&backend)
        .await;

    let app = build_test_app(&backend.uri(), TestAppOptions::default());
    let body = with_valid_mac("hello sealed", "user-salt");
    let (status, json, _) = post(&app, &body).await;
    assert_eq!(status, StatusCode::OK, "{json}");

    let received = backend.received_requests().await.unwrap();
    assert_eq!(received.len(), 1);
    let forwarded: Value = serde_json::from_slice(&received[0].body).unwrap();
    assert_eq!(forwarded["messages"][0]["content"], "hello sealed");
    assert!(forwarded.get("cache_salt_mac").is_none());
    let expected = cache_salt::derive_sealed(
        EnclaveKey::testing().as_bytes(),
        &client_pub(),
        b"user-salt",
    );
    assert_eq!(forwarded["cache_salt"], expected);

    assert_eq!(json["usage"]["prompt_tokens"], 4);
    assert_eq!(json["usage"]["completion_tokens"], 1);
    assert_eq!(json["usage"]["total_tokens"], 5);
    assert!(json["usage"].get("prompt_tokens_details").is_none());
    assert!(!json.to_string().contains("cached_tokens"));
    // The assistant text is encrypted on the way out.
    assert_ne!(json["choices"][0]["message"]["content"], "pong");
}

#[tokio::test]
async fn invalid_mac_still_serves_but_does_not_reuse_a_salt() {
    let backend = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "chatcmpl-bad-mac",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
        })))
        .mount(&backend)
        .await;
    let app = build_test_app(&backend.uri(), TestAppOptions::default());
    let mut body = with_valid_mac("hello sealed", "user-salt");
    body["cache_salt_mac"] = json!("00".repeat(32));
    let (status, _, _) = post(&app, &body).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = post(&app, &body).await;
    assert_eq!(status, StatusCode::OK);

    let received = backend.received_requests().await.unwrap();
    assert_eq!(received.len(), 2);
    let salts: Vec<String> = received
        .iter()
        .map(|request| {
            let json: Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(json["messages"][0]["content"], "hello sealed");
            assert!(json.get("cache_salt_mac").is_none());
            json["cache_salt"].as_str().unwrap().to_string()
        })
        .collect();
    let derived = cache_salt::derive_sealed(
        EnclaveKey::testing().as_bytes(),
        &client_pub(),
        b"user-salt",
    );
    assert_ne!(salts[0], salts[1]);
    assert_ne!(salts[0], derived);
    assert_ne!(salts[1], derived);
    assert!(salts.iter().all(|salt| salt.len() == 64));
}
