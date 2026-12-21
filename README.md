# Sigravon

Sigravon is a blockchain C++ library and application for storing readable, digitally signed records in a tamper-evident chain. It supports binary payloads, persistent storage, peer synchronization, and C# integration. Multiple key holders can sign records using ECDSA P-256, with trusted signers authorized through an administrator-signed binary registry. Hash links and signature verification detect changes to stored records; detecting deletion or rollback additionally requires an independently protected checkpoint.

## Build and regression checks

Requires Linux/POSIX, a C++17 compiler, OpenSSL development headers, and pthreads.

### Install Dependencies

Debian 13

```bash
sudo apt install libssl-dev
```

### Build

```bash
cmake -S . -B build -DBUILD_SHARED_LIBS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

Without CMake, run `./tests/run.sh`.

### Install

```bash
sudo cmake --install build
sudo ldconfig
```

## C# binding

See [dotnet/README.md](dotnet/README.md) for the C ABI, .NET 8/10 wrapper,
installation instructions and runnable C# example.

## Binary signed payloads

See [SIGNED_DATA.md](SIGNED_DATA.md) for `CSignedData`, P-256 keys, signed-only chain policy, and the binary C# API.

## Administrator-managed multiple signers

See [TRUSTED_SIGNERS.md](TRUSTED_SIGNERS.md) for the signed registry, persistent keys, two-holder setup, integrity limits, and the `Blockchain.OpenTrusted` API.

## Credits

Created by **Alessandro Ubriaco**.

- [alessandroubriaco.com](https://alessandroubriaco.com/)
- [solusek.com](https://solusek.com/)
