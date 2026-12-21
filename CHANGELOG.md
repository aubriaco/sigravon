## Administrator-managed multi-signer ledger

- Support multiple registered signer IDs/public keys on the same chain.
- Require an administrator-signed binary registry to authorize new keys; reject unregistered holders and signer-ID impersonation.
- Pin the administrator and registry identity; enforce append-only ID/key mappings and monotonic revisions within a running node.
- Add trusted native/C/C# constructors that configure signature checks before loading history or starting peer networking.
- Add persistent P-256 key loading/creation, optional encrypted PEM storage, atomic creation, restrictive Unix permissions, and safe failure without replacing existing keys.
- Replace the ephemeral signed example with administrator initialization, holder initialization, authorization, write and read commands; remove private-key console output.
- Verify chain integrity before finalizing or accepting another block; validate signed historical records using their registered keys.
- Validate stored block/header hashes and metadata sizes, and clean up resources on failed initialization or corrupt file reads.
- Add native multi-signer, authorization, persistence/restart and tamper-detection tests, plus managed integration checks and migration documentation.

## Binary signed payloads

- Add `CSignedData` with a versioned, big-endian binary envelope and readable payload.
- Sign and verify with OpenSSL EVP ECDSA P-256 / SHA-256, keeping private keys out of blocks.
- Add `CBlock::setSignedData`, `getSignedData`, and `verifySignedData`; serialize bytes rather than pointer values.
- Add an optional pinned signer policy covering finalized blocks, local commits, peer acceptance, synchronization, and existing finalized data.
- Add binary block reads to the C ABI and signed-data support to the C# wrapper, with no JSON on the signed path.
- Add a managed signed example, native tests, binary format documentation, and key-generation instructions.
- Require OpenSSL 3.0 or newer.

## C# interop

- Export a C ABI from `libblockchain.so` with opaque chain handles and native error reporting.
- Add a disposable .NET 8 wrapper usable by .NET 8/10 applications.
- Support committing text/binary payloads, reading copied block snapshots, counting blocks, validation, and stopping.
- Add safe native string ownership, SafeHandle cleanup, and per-instance managed call serialization.
- Install the C ABI header and managed source projects alongside existing native install outputs.
- Add native interop regression coverage and a C# example with round-trip/error/disposal checks.

# 2026-11-02

## Fixed

- Validate incoming block hashes, predecessor links, and proof of work before acceptance.
- Preserve received block timestamps, nonces, hashes, and payloads.
- Mine finalized blocks after their data has been appended.
- Validate synchronized chains before replacing local state.
- Preserve the local chain when peers report that synchronization is unnecessary.
- Handle partial TCP reads and writes correctly.
- Detect disconnected sockets to prevent infinite receive loops.
- Enforce a 16 MiB limit on packets and block payloads.
- Join worker threads before destroying shared resources.
- Synchronize access to shared queues, peer lists, and chain state.
- Deep-copy queued packet payloads to prevent invalid memory access.
- Correct predecessor hash assignment when appending blocks.
- Correct 64-bit integer decoding.
- Validate stored chains and handle truncated block data.
- Use thread-safe timestamp formatting and safer signal handling.

## Added

- Regression tests for networking, block validation, packet ownership, and synchronization.
- Two-node integration test covering synchronization, distribution, and shutdown.
- Explicit C++17 build requirement and CTest integration.
- Documentation for peer compatibility and thread-safe API usage.

## Compatibility

- Update all peers together.
- Previously saved blocks with invalid proof of work are now rejected.
