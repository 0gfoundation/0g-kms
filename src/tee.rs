/// Fetch the node's secp256k1 signing key.
///
/// Decision tree (mirrors 0g-sandbox pattern):
///   1. config.tapp.mock_tee = true → use MOCK_APP_PRIVATE_KEY / MOCK_APP_ETH_ADDRESS env vars
///   2. Otherwise → gRPC call to tapp-server (GetAppSecretKey), with retry for lazy-load timing
use anyhow::{anyhow, bail, Result};
use tracing::{info, warn};

use crate::config::TappConfig;
use crate::hybrid_kem::KemKeyPair;
use zeroize::Zeroizing;

pub struct NodeKey {
    pub private_key: [u8; 32],
    pub eth_address: [u8; 20],
    /// This node's ML-KEM-768 key pair: the post-quantum half of what peers and the cluster
    /// encrypt to it (see `envelope`). From the app's root secret when tapp-server hands one
    /// out (>= 0.12.0), so it lasts exactly as long as the signer — across container
    /// restarts, not across a tapp-server restart. Random per process otherwise.
    pub kem: KemKeyPair,
    /// AES-256 key for the sealed share at rest (envelope v2), from the same root secret.
    /// `None` without one: the share is then sealed the old way, ECIES to the signer.
    pub seal_key: Option<Zeroizing<[u8; 32]>>,
}

impl NodeKey {
    /// A node key with what derives from `root_secret` (tapp-server's
    /// `GetAppSecretKey.root_secret`), or without, when the server has none to give.
    pub fn new(private_key: [u8; 32], eth_address: [u8; 20], root_secret: Option<&[u8; 32]>) -> Self {
        let (kem, seal_key) = match root_secret {
            Some(root) => {
                let mut seed = Zeroizing::new([0u8; 64]);
                expand(root, b"0g-kms/kem-seed/v1", &mut *seed);
                let mut seal = Zeroizing::new([0u8; 32]);
                expand(root, b"0g-kms/seal-key/v1", &mut *seal);
                (KemKeyPair::from_seed(&seed), Some(seal))
            }
            None => (KemKeyPair::generate(), None),
        };
        Self { private_key, eth_address, kem, seal_key }
    }
}

/// HKDF-SHA256 of the root secret under one label per use: the ML-KEM seed and the sealing
/// key are independent of each other and of the root.
fn expand(root: &[u8; 32], label: &[u8], out: &mut [u8]) {
    hkdf::Hkdf::<sha2::Sha256>::new(None, root)
        .expand(label, out)
        .expect("64 bytes is within HKDF-SHA256's output limit");
}

/// A 32-byte root secret from tapp-server, if it sent one.
fn root_secret(bytes: &[u8]) -> Result<Option<[u8; 32]>> {
    match bytes.len() {
        0 => Ok(None),
        32 => Ok(Some(bytes.try_into().expect("length checked"))),
        n => bail!("GetAppSecretKey returned a root secret of {} bytes, expected 32", n),
    }
}

pub async fn fetch_signing_key(cfg: &TappConfig) -> Result<NodeKey> {
    if cfg.mock_tee {
        fetch_mock()
    } else {
        fetch_grpc(cfg).await
    }
}

fn fetch_mock() -> Result<NodeKey> {
    let raw = std::env::var("MOCK_APP_PRIVATE_KEY")
        .map_err(|_| anyhow!("mock_tee=true but MOCK_APP_PRIVATE_KEY is not set"))?;
    let hex = raw.trim_start_matches("0x");
    if hex.len() != 64 {
        bail!("MOCK_APP_PRIVATE_KEY must be 32-byte hex (got {} chars)", hex.len());
    }
    let private_key: [u8; 32] = hex::decode(hex)?.try_into().unwrap();

    let addr_raw = std::env::var("MOCK_APP_ETH_ADDRESS")
        .map_err(|_| anyhow!("mock_tee=true but MOCK_APP_ETH_ADDRESS is not set"))?;
    let addr_hex = addr_raw.trim_start_matches("0x");
    if addr_hex.len() != 40 {
        bail!("MOCK_APP_ETH_ADDRESS must be 20-byte hex (got {} chars)", addr_hex.len());
    }
    let eth_address: [u8; 20] = hex::decode(addr_hex)?.try_into().unwrap();

    // Optional, as tapp-server < 0.12.0 has none: without it the node runs with a random
    // ML-KEM key and seals its share the old way.
    let root = match std::env::var("MOCK_APP_ROOT_SECRET") {
        Ok(v) => root_secret(&hex::decode(v.trim_start_matches("0x"))?)?,
        Err(_) => None,
    };
    Ok(NodeKey::new(private_key, eth_address, root.as_ref()))
}

async fn fetch_grpc(cfg: &TappConfig) -> Result<NodeKey> {
    mod tapp_service {
        tonic::include_proto!("tapp_service");
    }
    use tapp_service::tapp_service_client::TappServiceClient;
    use tapp_service::GetAppSecretKeyRequest;
    use tonic::transport::{Channel, Endpoint, Uri};

    // Local tapp-server: prefer a Unix domain socket when configured (local IPC,
    // no host.docker.internal), otherwise dial TCP (tapp_ip:tapp_port).
    let channel = if let Some(sock) = &cfg.tapp_socket {
        let path = sock.clone();
        // The URI is an unused placeholder — routing goes through the connector.
        Endpoint::try_from("http://[::]:50051")
            .map_err(|e| anyhow!("internal: bad placeholder endpoint: {}", e))?
            .connect_with_connector(tower::service_fn(move |_: Uri| {
                let path = path.clone();
                async move {
                    Ok::<_, std::io::Error>(tokio::net::UnixStream::connect(&path).await?)
                }
            }))
            .await
            .map_err(|e| anyhow!("cannot connect to tapp-server socket {}: {}", sock, e))?
    } else {
        let url = cfg.tapp_url();
        Channel::from_shared(url.clone())
            .map_err(|e| anyhow!("invalid tapp-server URL {}: {}", url, e))?
            .connect()
            .await
            .map_err(|e| anyhow!("cannot connect to tapp-server at {}: {}", url, e))?
    };

    let mut client = TappServiceClient::new(channel);
    let mut last_err = anyhow!("GetAppSecretKey never attempted");

    for attempt in 1u32..=10 {
        match client
            .get_app_secret_key(GetAppSecretKeyRequest {
                app_id: cfg.app_id.clone(),
                key_type: "ethereum".to_string(),
                x25519: false,
            })
            .await
        {
            Ok(r) => {
                let resp = r.into_inner();
                if !resp.success {
                    bail!("GetAppSecretKey failed: {}", resp.message);
                }
                if resp.private_key.len() != 32 {
                    bail!("GetAppSecretKey returned invalid private key length: {}", resp.private_key.len());
                }
                if resp.eth_address.len() != 20 {
                    bail!("GetAppSecretKey returned invalid eth_address length: {}", resp.eth_address.len());
                }
                let root = root_secret(&resp.root_secret)?;
                if root.is_none() {
                    warn!(
                        "tapp-server sent no root secret (< 0.12.0): this node's ML-KEM key is \
                         random per process and its share is sealed with ECIES, which a \
                         quantum adversary could open"
                    );
                }
                return Ok(NodeKey::new(
                    resp.private_key.try_into().unwrap(),
                    resp.eth_address.try_into().unwrap(),
                    root.as_ref(),
                ));
            }
            Err(e) => {
                let delay = std::time::Duration::from_secs(attempt as u64);
                warn!(attempt, error = %e, "GetAppSecretKey failed, retrying in {}s", delay.as_secs());
                last_err = anyhow!("GetAppSecretKey RPC failed: {}", e);
                tokio::time::sleep(delay).await;
            }
        }
    }

    Err(last_err)
}
