# Binary signed data

For multiple holders on one chain, use the administrator-managed registry and persistent-key workflow in [TRUSTED_SIGNERS.md](TRUSTED_SIGNERS.md). The single-key examples below remain supported.


`blockchain::CSignedData` owns a portable binary envelope. `CBlock::setSignedData`
accepts its pointer and copies the serialized bytes into the block-owned `mData`
buffer. Neither the C++ class layout nor any pointer value is written to disk.
Existing storage, hashing, and networking already carry `mData` as raw bytes.

The payload stays readable. ECDSA P-256 with SHA-256 authenticates it; it is not
encrypted. Only the private key holder can create a valid signature for the pinned
public key. The private key is never included in the envelope. Do not share that
private key if one exclusive holder is required.

## Binary layout, version 1

All integers are unsigned, big-endian, with no compiler padding.

| Field | Bytes | Value |
| --- | ---: | --- |
| Magic | 4 | ASCII `BCSD` |
| Version | 2 | `1` |
| Algorithm | 2 | `1` = ECDSA P-256 / SHA-256 |
| Key ID length | 4 | 1–1024 bytes |
| Payload length | 4 | Number of readable payload bytes |
| Key ID | Variable | UTF-8 identifier, signed with the payload |
| Payload | Variable | Original bytes, including embedded zeros |
| Signature length | 4 | Byte count of following signature |
| Signature | Variable | OpenSSL/.NET-compatible ASN.1 DER ECDSA signature, at most 72 bytes |

The signature covers every byte from magic through the end of payload, including
version, algorithm, lengths and key ID. The trailing signature length is structural;
the parser requires it to match the exact remaining bytes and rejects extra bytes.
The complete envelope must fit the existing 16 MiB block limit. The signing methods
reserve space for the maximum signature size before accepting a payload.

The key ID is a signed label, not a trust source. Supply a trusted public key from
configuration. No embedded key is accepted as authority. Signatures authenticate
the envelope contents independently of block position; they do not establish
freshness or prevent replay of an otherwise valid envelope.

## C++ usage

OpenSSL 3.0+ is required. Key strings contain PEM text, not filenames. Read PEM
files in application code. Password-protected private keys are supported through
the optional fifth argument to `CSignedData::sign`; loading never prompts on stdin.

```cpp
#include <blockchain/CChain.h>
#include <blockchain/CSignedData.h>
#include <stdexcept>

// privateKeyPem and trustedPublicKeyPem are loaded by the application.
std::string message = "Readable data";
auto signedData = blockchain::CSignedData::sign(
    reinterpret_cast<const uint8_t*>(message.data()),
    static_cast<uint32_t>(message.size()), "publisher-001", privateKeyPem);

blockchain::CChain chain("127.0.0.1", 7698, 0, blockchain::storage::EST_NONE);
chain.requireSignedData(trustedPublicKeyPem);
{
    std::lock_guard<std::recursive_mutex> lock(chain.Mutex);
    chain.getCurrentBlock()->setSignedData(&signedData);
    chain.nextBlock();

    auto stored = chain.getGenesisBlock()->getSignedData();
    if (!stored.verify(trustedPublicKeyPem)) throw std::runtime_error("Invalid signature");
    std::string readable(reinterpret_cast<const char*>(stored.getPayload()), stored.getPayloadSize());
}
```

`CSignedData::getData()` and `getPayload()` return const pointers owned by that
object, valid for its lifetime while it is not moved or assigned. `getSignedData()`
returns an owning parsed copy. Reading bytes and verifying authenticity are separate
operations: parsing alone does not mean a signature is trusted.

Enable `requireSignedData` on **each node and every startup**, before exposing the
node to peers or committing data. This pins one public key for that instance and
validates already-finalized blocks. It cannot be disabled or changed after pinning.
Raw/invalid/wrong-key data is then rejected before append, finalization, incoming
block acceptance, or synchronized-chain replacement. `isValid()` also verifies
finalized signatures when the policy is enabled. The last mutable working block
may be empty; it must have a valid envelope before finalization.

When the policy is enabled, append one complete signed envelope per block. The
original raw-data APIs are retained for compatibility when the policy is not set.
`setSignedData` replaces the working block's data; mutate only the working block
while holding its chain mutex. The core listener is started by the existing chain
constructor, so set the policy before allowing untrusted peer access. The sample
CLI continues its existing raw-data demonstration; use the new API in your app
for a signed-only chain. The signing policy/public key is external configuration,
not stored in chain files.

## Key generation

Create the holder's encrypted private key and its shareable public key:

```bash
umask 077
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
    -aes-256-cbc -out holder-private.pem
openssl pkey -in holder-private.pem -pubout -out holder-public.pem
```

Keep the private key and password in protected storage. Distribute only the public
key. The public key must be PEM SubjectPublicKeyInfo (`BEGIN PUBLIC KEY`).

## C# usage — binary throughout

```csharp
using System.Security.Cryptography;
using System.Text;
using Solusek.Blockchain;

using var owner = ECDsa.Create();
owner.ImportFromEncryptedPem(File.ReadAllText("holder-private.pem"), password);
using var trusted = ECDsa.Create();
string publicKeyPem = File.ReadAllText("holder-public.pem");
trusted.ImportFromPem(publicKeyPem);

using var chain = new Blockchain();
chain.RequireSignedData(publicKeyPem);
var data = SignedData.Sign(Encoding.UTF8.GetBytes("Readable data"), "publisher-001", owner);
chain.Commit(data);
var stored = chain.ReadSignedData(0);
Console.WriteLine(stored.GetText());
Console.WriteLine(stored.Verify(trusted));
```

`SignedData` in C# uses .NET's standard P-256 ECDSA with SHA-256 and DER signatures;
it matches `CSignedData`'s binary layout. Both keep private keys out of serialized
bytes. `Commit(SignedData)` and `ReadSignedData` use the binary C ABI; they do not
use the legacy JSON block snapshot API. That older snapshot method is preserved
for compatibility.

Run the managed tool without arguments to see its persistent-key/administrator commands after building the native library:

```bash
LD_LIBRARY_PATH="$PWD/build${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    dotnet run --project dotnet/SignedExample/SignedExample.csproj --
```

New C exports: `bc_require_signed_data`, `bc_read_block_data`, `bc_free_data`.
Rebuild and reinstall `libblockchain.so` before using the updated wrapper.

## Tests

`blockchain_signed_data` exercises binary/empty payloads, key matching, modified
payload rejection, bounded parsing, CBlock ownership, signed-only commits, peer
block acceptance, synchronized chains, persistence/reload, and the binary C ABI.
CTest builds it alongside the existing regression/interop tests. Native tests were
run during preparation; the .NET SDK is not installed in that environment, so the
managed example must be built and run locally.
