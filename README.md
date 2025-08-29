## Qerkle-Iroh

Merkle-tree proof service over the Iroh stack with optional Hashcash-style anti-spam and legacy PoW helpers.

### Requirements
- Rust 1.81+ (use rustup)
- macOS/Linux/Windows

### Install
```bash
rustup toolchain install stable
rustup default stable
cargo check
```

### Build
```bash
cargo build
```

### Logging
- Use the env var `QERKLE_LOG` (RUST_LOG format) or `--log`.
- Examples:
```bash
QERKLE_LOG=info,qerkle_iroh=debug cargo run -- serve
cargo run -- --log info,qerkle_iroh=trace serve
```

### Commands (CLI)
All commands are run via cargo:
```bash
cargo run -- <command> [args]
```

- serve: run a node
  - Flags:
    - `--bits <u8>`: Hashcash/PoW difficulty (default 18)
    - `--demo-leaves <N>`: build a demo Merkle tree with N leaves
  - Example:
```bash
cargo run -- serve --bits 18 --demo-leaves 8
```
  - The node prints:
    - Endpoint bound address
    - "Qerkle node running at: ..." (copy this address for client commands)
    - If `--demo-leaves` is set, it also prints the demo Merkle root (hex)

- get-root: fetch a Merkle root for an epoch
```bash
cargo run -- get-root <node_addr> <epoch>
# example
cargo run -- get-root <PASTE_NODE_ADDR> 1
```

- get-proof: fetch and verify a Merkle proof
  - Args:
    - `<node_addr>`: the address printed by the server
    - `--root-hex <64-hex>`: Merkle root in hex (copy from server output)
    - `--leaf <u64>`: leaf index
    - `--bits <u8>`: Hashcash difficulty to mint for the request (default 18)
  - Example:
```bash
cargo run -- get-proof <PASTE_NODE_ADDR> --root-hex <ROOT_HEX> --leaf 0 --bits 18
```
  - Output includes the proof and a verification result.

- get-work (legacy): request a PoW challenge/target for an epoch
```bash
cargo run -- get-work <node_addr> <epoch>
```

- submit (legacy): submit a PoW solution
```bash
cargo run -- submit <node_addr> <epoch> --nonce <u64>
```

### Quick Start (Demo)
1) Start the server with a demo tree:
```bash
cargo run -- serve --demo-leaves 8
```
2) Copy two values from the output:
   - The node address: the line "Qerkle node running at: ..."
   - The demo root: the line "Demo tree root: <HEX>"
3) In another terminal, request and verify a proof for leaf 0:
```bash
cargo run -- get-proof <PASTE_NODE_ADDR> --root-hex <ROOT_HEX> --leaf 0
```

### Notes
- The `addr` parameter is the node address printed by the server on startup. Paste it exactly as printed.
- Default features include `gossip`. An optional `argon2_pow` feature is available but not required for core flows.

### Troubleshooting
- Nothing happens / cannot connect:
  - Ensure the server is running and that you are using the exact printed node address.
- Too much or too little logging:
  - Adjust `QERKLE_LOG`, e.g. `QERKLE_LOG=info,qerkle_iroh=debug`.
- Build issues:
  - Ensure rustup toolchain is stable and at least Rust 1.81.

### Development
```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
```


