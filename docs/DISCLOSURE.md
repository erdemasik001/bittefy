# Pre-existing work disclosure

Bittefy is **conceptually** derived from Sorofy, Erdem Aşık's earlier project on Soroban contract verification (an award winner at Stellar InstaWards). Sorofy compares a Soroban contract's on-chain WASM hash with a reproducible build from source. Bittefy applies the same verification idea to an entirely different problem: the provenance of artifacts committed on chain on Bittensor subnets.

Bittefy's code was written from scratch for this hackathon. Only two design principles carry over from Sorofy:

1. The hash to compare is never taken from the caller; it is always read from the chain.
2. Builds run inside a digest-pinned, network-isolated container.

Sorofy targets Rust, Soroban and WASM. Bittefy targets Bittensor commitments and Hugging Face artifacts. **There is no shared code.**

The git history of this repository starts at Phase 0 of this hackathon's build and contains every step since.
