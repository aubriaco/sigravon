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
