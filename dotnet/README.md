# C# / libblockchain interop

The C ABI is compiled into `libblockchain.so`. The managed wrapper targets .NET 8
and can be referenced from .NET 8 or .NET 10 applications. No NuGet dependencies
or unsafe C# code are required. The underlying native project remains POSIX/Linux.

## Build and install

From the repository root:

```bash
cmake -S . -B build -DBUILD_SHARED_LIBS=ON
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
sudo cmake --install build
sudo ldconfig
```

This installs the C/C++ headers (including `blockchain/blockchain_c.h`), native
library and executable, and the C# source projects under
`${CMAKE_INSTALL_PREFIX}/share/blockchain/dotnet` (normally `/usr/local/share`).
Reconfigure and rebuild the library; older binaries do not contain the new exports.

## Run the C# example

Without installing the native library:

```bash
LD_LIBRARY_PATH="$PWD/build${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    dotnet run --project dotnet/Example/Example.csproj
```

With the library installed and registered by `ldconfig`:

```bash
dotnet run --project dotnet/Example/Example.csproj
```

`DllImport("blockchain")` resolves `libblockchain.so` on Linux. Alternatively,
place that shared library beside your application's managed output. Its OpenSSL,
C++ runtime and other native dependencies must also be available and match the
process architecture. Publishing C# as self-contained does not bundle this native
library automatically.

Reference the managed project:

```bash
dotnet add YourApp.csproj reference /path/to/blockchain/dotnet/Blockchain.Native/Blockchain.Native.csproj
```

```csharp
using Solusek.Blockchain;

using var chain = new Blockchain(
    host: "127.0.0.1", port: 0, difficulty: 0, storage: StorageType.None);
chain.Commit("Hello from C#");

BlockSnapshot block = chain.ReadBlock(0);
Console.WriteLine(block.Hash);
Console.WriteLine(block.GetText());
Console.WriteLine(chain.IsValid);
```

`Commit(byte[])` supports arbitrary binary payloads, including zero bytes.
Snapshots own their managed data; no native block pointer escapes the wrapper.
`BlockCount` includes the final mutable working block. `ReadBlock` uses zero-based
indices, oldest first; `IsFinalized` distinguishes committed blocks. `IsValid`
checks finalized hashes, difficulty and chain links using the core library's
existing validation semantics. The empty working block has not been committed.

All wrapper calls are synchronous and serialized per instance. Mining or shutdown
may block, so call from a background task when needed by a UI. Difficulty counts
leading zero **bytes**, and high values can take impractically long. Start with 0
or 1. Native errors become `InvalidOperationException`; calls after disposal throw
`ObjectDisposedException`. Use `using`/`Dispose` for deterministic worker shutdown.

Each instance starts a native TCP listener; port 0 chooses an ephemeral port.
`Stop` stops networking and prevents further commits; snapshots remain readable
until disposal. This initial binding exposes local chain creation and operations;
peer connection management is not exposed in the managed API.

`StorageType.None` keeps data in memory. `StorageType.Local` uses the existing
process-relative `data/` directory; provision that directory as writable and use
only one local-storage instance for it. The C# wrapper does not change the core
storage format, network protocol, validation rules or consensus behavior.

## C ABI ownership

`bc_create` returns an opaque handle; release it once with `bc_destroy`.
Most functions return 0 for success or -1 on failure. Read `bc_last_error` immediately
on the same thread after failure. Its borrowed string is thread-local and may be
replaced on the next call. Free successful `bc_read_block_json` results using
`bc_free_string`. Native users must finish all calls before destroying a handle;
the managed SafeHandle and per-instance lock enforce this for C#.

## Verification

`tests/c_interop.cpp` exercises ABI ownership, binary round-trips, snapshots,
invalid parameters and stop behavior; CTest runs it as `blockchain_c_interop`.
The example additionally checks managed deserialization, UTF-8 round-tripping,
error translation and disposal. Native ABI checks and existing regression tests
were run for this change. The managed example requires a local .NET SDK to run;
it was not compiled in the preparation environment.

## Binary signed data

See [../SIGNED_DATA.md](../SIGNED_DATA.md) and `SignedExample` for `SignedData.Sign`, `RequireSignedData`, `Commit(SignedData)`, and `ReadSignedData`. This path uses binary data without JSON.

## Administrator-managed registry and persistent holder keys

See [../TRUSTED_SIGNERS.md](../TRUSTED_SIGNERS.md). `SignedExample` now provides `init-admin`, `init-signer`, `authorize`, `write`, and `read` commands. Use `Blockchain.OpenTrusted` to set trust before loading history or accepting peers.
