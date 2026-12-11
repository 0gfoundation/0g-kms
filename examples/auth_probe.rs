//! Test-only probe of how a KMS node authenticates inter-node calls (src/auth.rs) and the app
//! request behind a partial (src/app_request.rs): it acts as a node, with that node's key, and
//! sends what an attacker who holds a node key, or sits on the path, could send. Prints
//! "accepted" or "refused: <reason>" per call.
//!
//! Usage:
//!   auth_probe <node_grpc_url> <node_privkey_hex> <scenario> [args...]
//!
//! Scenarios:
//!   gossip-replay <self_url>     the same signed Gossip twice
//!   gossip-altered <self_url>    a Gossip signed for one body, sent with another
//!   gossip-old <self_url>        a Gossip signed over method and timestamp only
//!   partial <app_id> <material_hex> [<request.json>]
//!                                a GetDprfPartial for (app_id, material), with the /app-key
//!                                request saved by dprf_client (DPRF_CLIENT_SAVE) as its app
//!                                request, or none
//!   k-partial <app_id> <material_hex> [<request.json>]   the same as a GetKPartial
//!   k-partial-old <app_id> <material_hex>
//!                                a GetKPartial signed the old way (method and timestamp only),
//!                                with no app request
//!   shard-contribution           a GetShardContribution: this node's share, whole

use anyhow::{anyhow, Result};
use k256::ecdsa::{signature::hazmat::PrehashSigner, RecoveryId, Signature, SigningKey};
use prost::Message;
use sha2::Sha256;
use sha3::{Digest, Keccak256};
use tonic::{metadata::MetadataValue, Request};

mod proto {
    tonic::include_proto!("kms_cluster");
}
use proto::{
    kms_cluster_client::KmsClusterClient, AppRequest, DprfPartialRequest, GossipRequest,
    KPartialRequest, NodeInfo, ShardRequest,
};

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        return Err(anyhow!(
            "usage: auth_probe <node_grpc_url> <node_privkey_hex> <scenario> [args...]"
        ));
    }
    let url = args[1].clone();
    let key: [u8; 32] = hex::decode(args[2].trim_start_matches("0x"))?
        .try_into()
        .map_err(|_| anyhow!("privkey must be 32 bytes"))?;
    let sk = SigningKey::from_bytes((&key).into())?;
    let rest = &args[4..];
    let mut c = KmsClusterClient::connect(url).await?;

    match args[3].as_str() {
        "gossip-replay" => {
            let req = signed(&sk, "Gossip", gossip(&rest[0]), true)?;
            let again = clone_request(&req);
            report(c.gossip(req).await);
            report(c.gossip(again).await);
        }
        "gossip-altered" => {
            let req = signed(&sk, "Gossip", gossip(&rest[0]), false)?;
            let (md, _, _) = req.into_parts();
            let mut altered = Request::new(gossip("http://127.0.0.1:1"));
            *altered.metadata_mut() = md;
            report(c.gossip(altered).await);
        }
        "gossip-old" => {
            let mut req = signed(&sk, "Gossip", gossip(&rest[0]), true)?;
            req.metadata_mut().remove("signature-v2");
            report(c.gossip(req).await);
        }
        "partial" | "k-partial" => {
            let app_id = rest[0].clone();
            let material = hex::decode(rest[1].trim_start_matches("0x"))?;
            let app_request = rest.get(2).map(|p| app_request(p)).transpose()?;
            if args[3] == "partial" {
                let msg = DprfPartialRequest {
                    app_id,
                    material,
                    caller_kem: None,
                    app_request,
                };
                report(
                    c.get_dprf_partial(signed(&sk, "GetDprfPartial", msg, false)?)
                        .await,
                );
            } else {
                let msg = KPartialRequest {
                    app_id,
                    material,
                    caller_kem: None,
                    app_request,
                };
                report(
                    c.get_k_partial(signed(&sk, "GetKPartial", msg, false)?)
                        .await,
                );
            }
        }
        "k-partial-old" => {
            let msg = KPartialRequest {
                app_id: rest[0].clone(),
                material: hex::decode(rest[1].trim_start_matches("0x"))?,
                caller_kem: None,
                app_request: None,
            };
            let mut req = signed(&sk, "GetKPartial", msg, true)?;
            req.metadata_mut().remove("signature-v2");
            report(c.get_k_partial(req).await);
        }
        "shard-contribution" => {
            let msg = ShardRequest::default();
            report(
                c.get_shard_contribution(signed(&sk, "GetShardContribution", msg, false)?)
                    .await,
            );
        }
        s => return Err(anyhow!("unknown scenario {s}")),
    }
    Ok(())
}

fn report<T>(r: std::result::Result<tonic::Response<T>, tonic::Status>) {
    match r {
        Ok(_) => println!("accepted"),
        Err(s) => println!("refused: {}", s.message()),
    }
}

fn gossip(self_url: &str) -> GossipRequest {
    GossipRequest {
        self_info: Some(NodeInfo {
            grpc_url: self_url.to_string(),
            ..Default::default()
        }),
    }
}

/// As a node signs a call (src/auth.rs `signed_call`); `old` adds the old-style signature.
fn signed<T: Message>(sk: &SigningKey, method: &str, msg: T, old: bool) -> Result<Request<T>> {
    let ts = chrono::Utc::now().timestamp();
    let nonce = hex::encode(rand::random::<[u8; 16]>());
    let body = hex::encode(Sha256::digest(msg.encode_to_vec()));
    let v2 = sign(
        sk,
        format!("kms:v2:{method}:{ts}:{nonce}:{body}").as_bytes(),
    )?;
    let mut req = Request::new(msg);
    let md = req.metadata_mut();
    md.insert("timestamp", MetadataValue::try_from(ts.to_string())?);
    md.insert("nonce", MetadataValue::try_from(nonce)?);
    md.insert("signature-v2", MetadataValue::try_from(hex::encode(v2))?);
    if old {
        let s = sign(sk, format!("kms:{method}:{ts}").as_bytes())?;
        md.insert("signature", MetadataValue::try_from(hex::encode(s))?);
    }
    Ok(req)
}

fn clone_request(r: &Request<GossipRequest>) -> Request<GossipRequest> {
    let mut c = Request::new(r.get_ref().clone());
    *c.metadata_mut() = r.metadata().clone();
    c
}

fn sign(sk: &SigningKey, msg: &[u8]) -> Result<Vec<u8>> {
    let (sig, rid): (Signature, RecoveryId) = sk.sign_prehash(&Keccak256::digest(msg))?;
    let mut out = sig.to_bytes().to_vec();
    out.push(rid.to_byte());
    Ok(out)
}

/// The app request a coordinator forwards, from a request dprf_client saved.
fn app_request(path: &str) -> Result<AppRequest> {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path)?)?;
    let hexfield = |k: &str| -> Result<Vec<u8>> {
        Ok(hex::decode(
            v[k].as_str().unwrap_or("").trim_start_matches("0x"),
        )?)
    };
    let full = v["request_signature"]
        .as_str()
        .is_some_and(|s| !s.is_empty());
    let kem = hexfield("kem_pubkey")?;
    Ok(AppRequest {
        scheme: if full { 2 } else { 1 },
        timestamp: v["timestamp"]
            .as_i64()
            .ok_or_else(|| anyhow!("no timestamp"))?,
        nonce: v["nonce"].as_str().unwrap_or("").to_string(),
        version: v["version"].as_u64().unwrap_or(1) as u32,
        pubkey: if full {
            hexfield("pubkey")?
        } else {
            Vec::new()
        },
        kem_sha256: if full && !kem.is_empty() {
            Sha256::digest(&kem).to_vec()
        } else {
            Vec::new()
        },
        signature: hexfield(if full {
            "request_signature"
        } else {
            "signature"
        })?,
    })
}
