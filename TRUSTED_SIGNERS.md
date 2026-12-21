# Multiple signers, administrator authorization and persistent keys

One chain can hold records from many key holders. Each record remains binary
`CSignedData` in `CBlock::mData`: a readable payload, signed signer ID, and ECDSA
P-256/SHA-256 signature. Signing keys are saved once and reused across runs.

## Trust model

- Pin an administrator **public key** in protected node/application configuration.
- The administrator maintains a signed binary registry mapping signer IDs to
  public keys. Adding a key requires the administrator's private-key signature.
- A writer receives its own private key, the public registry, and the pinned
  administrator public key. Writers never need the administrator private key.
- Verification looks up the envelope's exact signer ID in the verified registry
  and verifies with that registered public key. No key supplied in a data block
  establishes trust.
- Adding an authorized signer preserves every prior ID/key mapping. Reusing an ID
  for another key or removing a historical signer is rejected. For key rotation,
  authorize a new ID and retain the old public key for historical verification.
- Registry updates keep a stable registry ID and increase a signed revision.
  Running nodes reject lower revisions and conflicting same-revision content.

Authorization is proof of the administrator's signing authority, not a Boolean
flag or a claimed role name. A public key alone cannot authorize another signer.
Registry updates are append-only in this version; revocation/effective-date rules
are not implemented.

## Build

```bash
cmake -S . -B build -DBUILD_SHARED_LIBS=ON
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
sudo cmake --install build
sudo ldconfig
dotnet build dotnet/SignedExample/SignedExample.csproj
```

Without CMake, `./tests/run_all.sh` compiles and runs the native test suites.

The updated wrapper needs the rebuilt library: `bc_create_trusted` and
`bc_require_trusted_signers` are new exports. Before installation, set
`LD_LIBRARY_PATH` to the absolute native build directory.

## Administrator and two-holder example

Run these commands from the same ledger working directory. Local chain data is
stored in `./data/`. The administrator commands and writer commands can also be
run on separate computers by distributing the public files.

```bash
# Administrator: initialize once; a later invocation reuses the saved key/registry.
dotnet run --project dotnet/SignedExample -- init-admin keys/admin-private.pem admin-public.pem trusted-signers.bin

# Each holder: initialize and save its own key pair once.
dotnet run --project dotnet/SignedExample -- init-signer keys/alice-private.pem alice-public.pem
dotnet run --project dotnet/SignedExample -- init-signer keys/bob-private.pem bob-public.pem

# Administrator: approve those public keys. Writer keys cannot do this.
dotnet run --project dotnet/SignedExample -- authorize keys/admin-private.pem admin-public.pem trusted-signers.bin alice alice-public.pem
dotnet run --project dotnet/SignedExample -- authorize keys/admin-private.pem admin-public.pem trusted-signers.bin bob bob-public.pem

# Separate processes, the same persisted chain, different private keys.
dotnet run --project dotnet/SignedExample -- write keys/alice-private.pem alice admin-public.pem trusted-signers.bin "Alice's first record"
dotnet run --project dotnet/SignedExample -- write keys/bob-private.pem bob admin-public.pem trusted-signers.bin "Bob's first record"
dotnet run --project dotnet/SignedExample -- write keys/alice-private.pem alice admin-public.pem trusted-signers.bin "Alice writes again with her saved key"
dotnet run --project dotnet/SignedExample -- read admin-public.pem trusted-signers.bin
```

If running the built DLL from another directory, use absolute paths for the DLL
and public/private configuration files. Use one active process for a local `data/`
directory: separate sequential writer processes are supported; concurrent
independent processes sharing its block files are not coordinated by this demo.
Multiple remote clients should submit to one owning node/service.

Only the administrator receives `admin-private.pem`. Each holder receives only its
own private key. Readers receive public files. Protect the administrator public-key
configuration from replacement; do not accept an administrator key from the same
untrusted input that supplies a registry. Keep keys and chain data backed up.

`KeyStore.LoadOrCreate` creates missing private keys atomically with mode `0600` on
Unix and reuses existing ones. Newly created containing directories use `0700`.
Existing key load/decryption errors fail; they never replace the existing file.
`KeyStore.Load` rejects private files granting group/other Unix access; use
`chmod 600` for an existing private key. Windows deployments need suitable ACLs.

Set `BLOCKCHAIN_ADMIN_PASSWORD` and `BLOCKCHAIN_SIGNER_PASSWORD` through your
protected runtime configuration to use encrypted PKCS#8 PEM private files. Without
a password, the files contain unencrypted PEM protected by filesystem permissions.
Encrypted files require the same password on later runs. The example prints only
public-key hex; private-key hex is no longer logged.

`authorize` uses a local exclusive update lock and atomic registry file replacement.
Distribute the updated registry to nodes/readers after registration. Private keys
stay with their holders. A running node applies it through `RequireTrustedSigners`;
restarting readers load it from disk. The native library does not distribute
registry updates through the peer protocol automatically.

## C# application API

```csharp
using System.Text;
using Solusek.Blockchain;

string adminPublic = File.ReadAllText("admin-public.pem");
var registry = TrustedSignerRegistry.Load("trusted-signers.bin", adminPublic);
using var holder = KeyStore.Load("keys/alice-private.pem", signerPassword);
using var chain = Blockchain.OpenTrusted(registry, adminPublic, storage: StorageType.Local);

var data = SignedData.Sign(Encoding.UTF8.GetBytes("Readable record"), "alice", holder);
chain.Commit(data);
var stored = chain.ReadSignedData(chain.BlockCount - 2);
Console.WriteLine(registry.Verify(stored));
Console.WriteLine(chain.IsValid);
```

`OpenTrusted` configures trust **before loading historical records and starting the
native listener**. Prefer it over constructing an unsigned chain and enabling a
policy afterward. Loading fails if historical hashes, links or registered
signatures do not verify. `BlockCount` includes the final mutable working block;
only finalized records are written to storage.

Administrator code can initialize a registry with `TrustedSignerRegistry.Create`
and use `TrustedSignerRegistry.AuthorizeFile` to add a public key. It must supply
the administrator private key. Both the managed and native layers independently
verify the registry signature. Signature checks are enforced for local append and
finalization, peer blocks, synchronized chains, and historical records. A running
registry policy cannot be downgraded through the older `RequireSignedData` method.
The old single-key API remains available for applications intentionally using it.

## Native C++ API

```cpp
// registryBytes contains the administrator-signed binary registry file.
blockchain::CChain chain("127.0.0.1", 7698, 0, blockchain::storage::EST_LOCAL,
    registryBytes.data(), static_cast<uint32_t>(registryBytes.size()), administratorPublicKeyPem);

// Apply a newer administrator-signed registry without changing existing signer IDs.
chain.requireTrustedSigners(updatedRegistry.data(), static_cast<uint32_t>(updatedRegistry.size()), administratorPublicKeyPem);
```

`CTrustedSigners::fromBinary` and `CTrustedSigners::verify` also allow independent
registry/record verification. C ABI functions are `bc_create_trusted` and
`bc_require_trusted_signers`. The existing `bc_commit` and binary read functions
continue to handle signed envelopes.

## Registry binary format

A registry is an existing `CSignedData` envelope whose signed key ID is the fixed
domain `blockchain-trust-registry-v1`. Its signature must verify with the separately
configured administrator key. Its payload contains the following fields, all
unsigned integers in big-endian order, with no object pointers or JSON:

| Field | Bytes |
| --- | ---: |
| Magic `BCTR` | 4 |
| Version `1` | 2 |
| Reserved `0` | 2 |
| Stable randomly generated registry ID | 32 |
| Revision (starts at 1) | 8 |
| Entry count (0–1024) | 4 |
| For each entry: signer-ID length | 4 |
| For each entry: public-key PEM length | 4 |
| Signer ID, UTF-8 | 1–1024 |
| Public key, P-256 SubjectPublicKeyInfo PEM | 1–16384 |

Duplicate IDs, invalid keys, malformed lengths and trailing bytes are rejected.
Public keys are normalized before comparing existing ID/key bindings. Private
keys are never written into the registry or block envelopes.

## Integrity guarantees and limits

Changing stored payload bytes causes hash/signature verification to fail. A
changed signer ID or a signature from an unregistered or mismatched holder also
fails. Recalculating a hash does not supply the original holder's signature.
The native tests cover both memory changes and modified persisted block files.
Malformed storage metadata and block files now fail bounded checks before use;
failed reads clean up their buffers, handles and partially constructed chain.

This provides tamper detection, not prevention of file writes. Protect the
administrator trust anchor and private keys. A compromised holder can sign new
data as that holder; a compromised administrator can authorize more holders.
An existing valid envelope can be replayed: signatures authenticate its contents,
not uniqueness, original block position or record ordering.

To detect deleting history, restoring an older valid snapshot, or replacing the
entire history with another valid signed history, retain an authenticated latest
block hash/count outside the writable chain, such as an independently protected
checkpoint and backup. Registry revision checks are remembered by a running
instance; rollback resistance across restarts likewise requires protecting or
externally recording the latest registry revision. This change does not implement
distributed consensus, fork choice, an external checkpoint service, or immutable
hardware storage.

## Existing chain migration

Register every historical signer ID with its **original public key** before opening
an existing chain in registry mode. Unknown historical keys cause startup to fail;
no history is deleted or rewritten automatically. If the old demonstration created
a key only in memory and it was lost, a newly generated key cannot validate those
records. Restore the original public/private key backup (or the saved key hex).
Keep the original data archived if those keys are unavailable; start a separate
working directory for a fresh ledger rather than erasing the original data.

## Tests

- Native `blockchain_trusted_signers`: two holders, administrator authorization,
  impersonation rejection, registry revision and ID checks, policy downgrade
  rejection, binary C ABI, persistence/restart, synchronization checks and payload
  tamper detection.
- Existing regression, C interop and signed-data tests remain included.
- Managed integration checks: `dotnet run --project dotnet/Tests` tests persistent
  encrypted keys, key reuse, failed-load preservation, administrator authorization,
  two signers, rejection, and reopening the same local ledger.

The native tests were compiled and run during preparation. The preparation
environment has no .NET SDK; the managed projects/tests must be compiled and run
locally.
