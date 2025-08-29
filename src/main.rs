// qerkle-iroh/src/main.rs - Qerkle node with full Iroh integration
mod server;
mod client;
mod util;

use clap::{Parser, Subcommand};
use iroh::{protocol::Router, Endpoint};
use iroh::Watcher;
use iroh_gossip::{net::Gossip, ALPN as GOSSIP_ALPN};
use tracing_subscriber::{fmt, EnvFilter};

use qerkle_iroh::{ALPN as QERKLE_ALPN, merkle::MerkleTree};
use server::QerkleHandler;

#[derive(Parser, Debug)]
#[command(name="qerkle-iroh", version, about="Qerkle Merkle tree protocol over Iroh with PoW + Hashcash")]
struct Cli {
    /// RUST_LOG style filter, e.g. 'info,qerkle_iroh=debug'
    #[arg(long, env = "QERKLE_LOG")]
    log: Option<String>,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Run a node that serves the Qerkle protocol
    Serve {
        /// Difficulty bits for hashcash anti-spam
        #[arg(long, default_value_t = 18)]
        bits: u8,
        /// Create demo tree with specified number of leaves
        #[arg(long)]
        demo_leaves: Option<usize>,
    },

    /// Request a Merkle root for an epoch
    GetRoot { 
        addr: String, 
        epoch: u64 
    },

    /// Request a proof with optional hashcash
    GetProof {
        addr: String,
        #[arg(long)] root_hex: String,
        #[arg(long)] leaf: u64,
        #[arg(long, default_value_t = 18)] bits: u8,
    },

    /// Legacy PoW commands for backward compatibility
    GetWork { 
        addr: String, 
        epoch: u64 
    },
    
    Submit { 
        addr: String, 
        epoch: u64, 
        #[arg(long)] nonce: u64 
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let filter = cli
        .log
        .unwrap_or_else(|| "info,qerkle_iroh=info".to_string());
    fmt().with_env_filter(EnvFilter::new(filter)).init();

    match cli.cmd {
        Cmd::Serve { bits, demo_leaves } => {
            // Create Iroh endpoint with discovery
            let endpoint = Endpoint::builder().discovery_n0().bind().await?;
            if let Some(node_addr) = endpoint.node_addr().get() {
                println!("Endpoint bound to: {:?}", node_addr);
            } else {
                println!("Endpoint bound but node address unavailable");
            }

            // Build the gossip protocol
            let gossip = Gossip::builder().spawn(endpoint.clone());

            // Build the qerkle protocol handler
            let qerkle_handler = QerkleHandler::new(gossip.clone(), bits);

            // Create demo tree if requested
            if let Some(num_leaves) = demo_leaves {
                let demo_data: Vec<Vec<u8>> = (0..num_leaves)
                    .map(|i| format!("demo_block_{}", i).into_bytes())
                    .collect();
                let demo_data_refs: Vec<&[u8]> = demo_data.iter().map(|v| v.as_slice()).collect();
                let demo_tree = MerkleTree::build_from_data(&demo_data_refs);
                
                println!("Created demo tree with {} leaves", num_leaves);
                println!("Demo tree root: {}", hex(&demo_tree.root));
                
                qerkle_handler.add_tree(1, demo_tree).await;
            }

            // Setup router with gossip and qerkle
            let router = Router::builder(endpoint.clone())
                .accept(GOSSIP_ALPN, gossip)
                .accept(QERKLE_ALPN, qerkle_handler.clone())
                .spawn();

            if let Some(addr) = router.endpoint().node_addr().get() {
                println!("Qerkle node running at: {:?}", addr);
            } else {
                println!("Qerkle node running; node address unavailable");
            }
            println!("Protocols: gossip, qerkle");

            // Wait for ctrl+c and shutdown cleanly
            tokio::signal::ctrl_c().await?;
            router.shutdown().await?;
        }
        
        Cmd::GetRoot { addr, epoch } => {
            client::get_root(addr, epoch).await?;
        }
        
        Cmd::GetProof { addr, root_hex, leaf, bits } => {
            client::get_proof(addr, &root_hex, leaf, bits).await?;
        }
        
        // Legacy PoW commands
        Cmd::GetWork { addr, epoch } => {
            client::get_work(addr, epoch).await?;
        }
        
        Cmd::Submit { addr, epoch, nonce } => {
            client::submit(addr, epoch, nonce).await?;
        }
    }
    Ok(())
}

fn hex(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}