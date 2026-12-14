//! Test-only client for the threshold-BLS DPRF `/app-key` endpoint.
//!
//! Signs an EIP-191 request, POSTs it to a KMS node, and decrypts the response with the
//! SAME code as the server — `src/hybrid_kem.rs` for the hybrid answer it asks for by
//! default (an ML-KEM-768 key offered with the request, as tapp-server >= 0.12.0 does), the
//! `ecies` crate for the ECIES answer an older client gets — so it is wire- and
//! algorithm-compatible. Prints the derived 32-byte app key as hex, so callers can compare
//! keys across invocations/nodes, and the envelope the answer came in on stderr.
//!
//! Usage:
//!   cargo run --example dprf_client -- <node_http_url> <app_id> <material_hex> <privkey_hex>
//!
//! It signs the whole request (`request_signature`, 0g-kms app_request::message_v2) and, for a
//! KMS that predates that, the timestamp alone (`signature`), as tapp-server >= 0.12.0 does.
//! With DPRF_CLIENT_OLD_SIGNATURE=1 it signs the timestamp alone, as a tapp-server < 0.12.0.
//! With DPRF_CLIENT_SAVE=<path> it also writes the request it sent to <path>, to replay it.
//! With DPRF_CLIENT_ECIES=1 it offers no ML-KEM key, as a tapp-server < 0.12.0 would.
//! With DPRF_CLIENT_VERSION=2 it asks for a version-2 key (both masters, see the README), and
//! refuses an answer that is not one — a KMS that predates versions answers 1 regardless.
//!
//! Example:
//!   cargo run --example dprf_client -- http://localhost:9101 0g-kms 00112233 \
//!     0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80

#[path = "../src/hybrid_kem.rs"]
#[allow(dead_code)]
mod hybrid_kem;

use anyhow::{anyhow, Result};
use k256::ecdsa::{signature::hazmat::PrehashSigner, RecoveryId, Signature, SigningKey};
use sha3::{Digest, Keccak256};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 {
        return Err(anyhow!(
            "usage: dprf_client <node_http_url> <app_id> <material_hex> <privkey_hex>"
        ));
    }
    let url = format!("{}/app-key", args[1].trim_end_matches('/'));
    let app_id = args[2].clone();
    let material_hex = args[3].trim_start_matches("0x").to_string();
    let priv_hex = args[4].trim_start_matches("0x");

    let priv_bytes: [u8; 32] = hex::decode(priv_hex)?
        .try_into()
        .map_err(|_| anyhow!("privkey must be 32 bytes"))?;
    let sk = SigningKey::from_bytes((&priv_bytes).into())?;

    // Uncompressed secp256k1 public key (65 bytes) for the ECIES response.
    let pubkey = sk.verifying_key().to_encoded_point(false).as_bytes().to_vec();

    // EIP-191 personal_sign over "GetSecretResource:{timestamp}".
    let ts = chrono::Utc::now().timestamp();
    let sig_bytes = eip191(&sk, &format!("GetSecretResource:{}", ts))?;

    let mut body = serde_json::json!({
        "app_id": app_id,
        "timestamp": ts,
        "pubkey": hex::encode(&pubkey),
        "signature": hex::encode(&sig_bytes),
        "material": material_hex,
    });
    let material = hex::decode(&material_hex)?;
    // An ML-KEM key for a hybrid answer, vouched for by the request key over
    // "GetSecretResourceKem:{ts}:{sha256(key) hex}" (0g-kms envelope::consumer_kem_message).
    let kem = (std::env::var("DPRF_CLIENT_ECIES").as_deref() != Ok("1"))
        .then(hybrid_kem::KemKeyPair::generate);
    if let Some(kem) = &kem {
        let digest = hex::encode(hybrid_kem::kem_public_key_digest(kem.public_key()));
        body["kem_pubkey"] = hex::encode(kem.public_key()).into();
        body["kem_signature"] =
            hex::encode(eip191(&sk, &format!("GetSecretResourceKem:{}:{}", ts, digest))?).into();
    }

    let version: u64 = std::env::var("DPRF_CLIENT_VERSION")
        .ok()
        .map(|v| v.parse())
        .transpose()?
        .unwrap_or(1);
    if version != 1 {
        body["version"] = version.into();
    }

    // The whole request, signed: every field the answer depends on, and a nonce so that no two
    // requests sign the same text (0g-kms app_request::message_v2).
    if std::env::var("DPRF_CLIENT_OLD_SIGNATURE").as_deref() != Ok("1") {
        let nonce = hex::encode(rand::random::<[u8; 16]>());
        let kem_sha256 = kem
            .as_ref()
            .map(|k| hex::encode(hybrid_kem::kem_public_key_digest(k.public_key())))
            .unwrap_or_default();
        let message = format!(
            "GetSecretResource:v2:{ts}:{nonce}:{version}:{}:{}:{kem_sha256}:{app_id}",
            hex::encode(&material),
            hex::encode(&pubkey),
        );
        body["nonce"] = nonce.into();
        body["request_signature"] = hex::encode(eip191(&sk, &message)?).into();
    }
    if let Ok(path) = std::env::var("DPRF_CLIENT_SAVE") {
        std::fs::write(path, serde_json::to_vec(&body)?)?;
    }

    let resp = reqwest::blocking::Client::new().post(&url).json(&body).send()?;
    let status = resp.status();
    let text = resp.text()?;
    if !status.is_success() {
        return Err(anyhow!("HTTP {}: {}", status, text));
    }

    let v: serde_json::Value = serde_json::from_str(&text)?;
    // Absent from a KMS that predates versions: its keys are all version 1.
    let answered = v["version"].as_u64().unwrap_or(1);
    if answered != version {
        return Err(anyhow!("asked for a version-{version} key, got version {answered}"));
    }
    let ct_hex = v["encrypted_secret"]
        .as_str()
        .ok_or_else(|| anyhow!("no encrypted_secret in response: {}", text))?;
    let ct = hex::decode(ct_hex.trim_start_matches("0x"))?;
    // The version the answer is sealed as, which is what proves it (0g-kms
    // kmaster::CONTEXT_KMS_APP_KEY_V2): the `version` field above is in the clear.
    let context: &[u8] = if version == 2 {
        b"0g-kms/app-key/v2"
    } else {
        hybrid_kem::CONTEXT_KMS_APP_KEY
    };
    let app_key = match &kem {
        Some(kem) if hybrid_kem::is_hybrid(&ct) => hybrid_kem::open(&priv_bytes, kem, context, &ct)
            .map_err(|e| anyhow!("hybrid decrypt failed: {}", e))?,
        _ => ecies::decrypt(&priv_bytes, &ct).map_err(|e| anyhow!("ECIES decrypt failed: {}", e))?,
    };

    eprintln!("scheme: {}", v["scheme"].as_str().unwrap_or("ecies (no scheme field)"));
    eprintln!("version: {answered}");
    println!("{}", hex::encode(&app_key));
    Ok(())
}

/// EIP-191 personal_sign: 65 bytes r ‖ s ‖ v.
fn eip191(sk: &SigningKey, message: &str) -> Result<Vec<u8>> {
    let prefixed = format!("\x19Ethereum Signed Message:\n{}{}", message.len(), message);
    let hash = Keccak256::digest(prefixed.as_bytes());
    let (sig, recid): (Signature, RecoveryId) = sk.sign_prehash(&hash)?;
    let mut bytes = sig.to_bytes().to_vec();
    bytes.push(recid.to_byte());
    Ok(bytes)
}
