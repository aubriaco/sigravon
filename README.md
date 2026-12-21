# Project Blockchain

This project is for SolusekTV youtube videos found at:

Channel:
<https://www.youtube.com/@SolusekTV>

Playlist:
<https://www.youtube.com/playlist?list=PLLqlAuRkTHYwsZR8yNOTZFzacp2EPmOtt>

## Build and regression checks

Requires Linux/POSIX, a C++17 compiler, OpenSSL development headers, and pthreads.

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

Without CMake, run `./tests/run.sh`.

## C# binding

See [dotnet/README.md](dotnet/README.md) for the C ABI, .NET 8/10 wrapper,
installation instructions and runnable C# example.

## Binary signed payloads

See [SIGNED_DATA.md](SIGNED_DATA.md) for `CSignedData`, P-256 keys, signed-only chain policy, and the binary C# API.

## Administrator-managed multiple signers

See [TRUSTED_SIGNERS.md](TRUSTED_SIGNERS.md) for the signed registry, persistent keys, two-holder setup, integrity limits, and the `Blockchain.OpenTrusted` API.
