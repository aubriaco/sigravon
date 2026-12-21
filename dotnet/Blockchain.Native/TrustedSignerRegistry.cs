using System.Buffers.Binary;
using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Text;

namespace Solusek.Blockchain;

/// <summary>An immutable, binary, administrator-signed ID/public-key registry.</summary>
public sealed class TrustedSignerRegistry
{
    private const string Domain = "blockchain-trust-registry-v1";
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private readonly byte[] registryId;
    private readonly byte[] binary;
    private readonly string administratorPublicKeyPem;
    private readonly SortedDictionary<string, string> keys;
    public ulong Revision { get; }
    public string RegistryId => Convert.ToHexString(registryId);
    public IReadOnlyDictionary<string, string> Signers => new ReadOnlyDictionary<string, string>(keys);

    private TrustedSignerRegistry(byte[] id, ulong revision, SortedDictionary<string, string> keys,
        string admin, byte[] binary)
    {
        registryId = id; Revision = revision; this.keys = keys;
        administratorPublicKeyPem = admin; this.binary = binary;
    }

    public byte[] ToBinary() => (byte[])binary.Clone();

    public static TrustedSignerRegistry Create(ECDsa administratorPrivateKey)
    {
        ArgumentNullException.ThrowIfNull(administratorPrivateKey);
        var id = RandomNumberGenerator.GetBytes(32);
        return Build(id, 1, new(StringComparer.Ordinal), administratorPrivateKey);
    }

    public static TrustedSignerRegistry FromBinary(byte[] data, string trustedAdministratorPublicKeyPem)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(trustedAdministratorPublicKeyPem);
        using var admin = ECDsa.Create(); admin.ImportFromPem(trustedAdministratorPublicKeyPem);
        var envelope = SignedData.FromBinary(data);
        if (envelope.KeyId != Domain || !envelope.Verify(admin))
            throw new CryptographicException("Registry is not signed by the trusted administrator.");
        var reader = new Reader(envelope.GetPayload());
        if (!reader.Take(8).SequenceEqual("BCTR\0\x01\0\0"u8))
            throw new FormatException("Unknown registry format.");
        byte[] id = reader.Take(32).ToArray();
        ulong revision = reader.UInt64(); uint count = reader.UInt32();
        if (revision == 0 || count > 1024) throw new FormatException("Invalid registry revision/count.");
        var keys = new SortedDictionary<string, string>(StringComparer.Ordinal);
        for (uint i = 0; i < count; ++i)
        {
            uint idSize = reader.UInt32(), pemSize = reader.UInt32();
            if (idSize is < 1 or > 1024 || pemSize is < 1 or > 16384)
                throw new FormatException("Invalid registry entry length.");
            string keyId = Utf8.GetString(reader.Take((int)idSize));
            string pem = Utf8.GetString(reader.Take((int)pemSize));
            if (keyId == Domain || !keys.TryAdd(keyId, NormalizePublicKey(pem)))
                throw new FormatException("Reserved or duplicate signer ID.");
        }
        if (!reader.Done) throw new FormatException("Trailing registry bytes.");
        return new(id, revision, keys, admin.ExportSubjectPublicKeyInfoPem(), envelope.ToBinary());
    }

    public static TrustedSignerRegistry Load(string path, string trustedAdministratorPublicKeyPem) =>
        FromBinary(File.ReadAllBytes(path), trustedAdministratorPublicKeyPem);

    public TrustedSignerRegistry Authorize(string signerId, string publicKeyPem, ECDsa administratorPrivateKey)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(signerId);
        ArgumentNullException.ThrowIfNull(administratorPrivateKey);
        if (NormalizePublicKey(administratorPrivateKey.ExportSubjectPublicKeyInfoPem()) != administratorPublicKeyPem)
            throw new CryptographicException("Only the pinned administrator can authorize signers.");
        int idLength = Utf8.GetByteCount(signerId);
        if (idLength > 1024 || signerId == Domain) throw new ArgumentException("Invalid or reserved signer ID.", nameof(signerId));
        string pem = NormalizePublicKey(publicKeyPem);
        if (keys.TryGetValue(signerId, out var existing))
        {
            if (existing != pem) throw new InvalidOperationException("Existing signer IDs cannot be assigned to another key. Use a new ID for a new key.");
            return this;
        }
        if (keys.Count >= 1024) throw new InvalidOperationException("Registry exceeds 1024 signers.");
        var next = new SortedDictionary<string, string>(keys, StringComparer.Ordinal) { [signerId] = pem };
        return Build(registryId, checked(Revision + 1), next, administratorPrivateKey);
    }

    public bool Verify(SignedData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (!keys.TryGetValue(data.KeyId, out var pem)) return false;
        using var key = ECDsa.Create(); key.ImportFromPem(pem);
        return data.Verify(key);
    }

    /// <summary>Atomically replace the signed registry. Use AuthorizeFile for concurrent admin updates.</summary>
    public void Save(string path) => KeyStore.WriteAtomic(path, binary, overwrite: true);

    public static TrustedSignerRegistry AuthorizeFile(string path, string trustedAdministratorPublicKeyPem,
        ECDsa administratorPrivateKey, string signerId, string publicKeyPem)
    {
        string full = Path.GetFullPath(path);
        KeyStore.EnsureDirectory(Path.GetDirectoryName(full)!);
        // FileShare.None coordinates administrator tools; errors fail instead of overwriting blindly.
        using var updateLock = new FileStream(full + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        var current = Load(full, trustedAdministratorPublicKeyPem);
        var next = current.Authorize(signerId, publicKeyPem, administratorPrivateKey);
        next.Save(full);
        return next;
    }

    private static TrustedSignerRegistry Build(byte[] id, ulong revision, SortedDictionary<string, string> keys, ECDsa admin)
    {
        using var stream = new MemoryStream();
        stream.Write("BCTR\0\x01\0\0"u8); stream.Write(id);
        Write64(stream, revision); Write32(stream, (uint)keys.Count);
        foreach (var item in keys)
        {
            byte[] keyId = Utf8.GetBytes(item.Key), pem = Utf8.GetBytes(item.Value);
            Write32(stream, (uint)keyId.Length); Write32(stream, (uint)pem.Length);
            stream.Write(keyId); stream.Write(pem);
        }
        var signed = SignedData.Sign(stream.ToArray(), Domain, admin);
        return new((byte[])id.Clone(), revision, keys, NormalizePublicKey(admin.ExportSubjectPublicKeyInfoPem()), signed.ToBinary());
    }

    private static string NormalizePublicKey(string pem)
    {
        using var key = ECDsa.Create(); key.ImportFromPem(pem);
        if (key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7")
            throw new ArgumentException("An ECDSA P-256 public key is required.");
        return key.ExportSubjectPublicKeyInfoPem();
    }
    private static void Write32(Stream stream, uint value)
    {
        Span<byte> bytes = stackalloc byte[4]; BinaryPrimitives.WriteUInt32BigEndian(bytes, value); stream.Write(bytes);
    }
    private static void Write64(Stream stream, ulong value)
    {
        Span<byte> bytes = stackalloc byte[8]; BinaryPrimitives.WriteUInt64BigEndian(bytes, value); stream.Write(bytes);
    }
    private sealed class Reader(byte[] bytes)
    {
        private int offset;
        public bool Done => offset == bytes.Length;
        public ReadOnlySpan<byte> Take(int count)
        {
            if (count < 0 || count > bytes.Length - offset) throw new FormatException("Truncated registry.");
            var result = bytes.AsSpan(offset, count); offset += count; return result;
        }
        public uint UInt32() => BinaryPrimitives.ReadUInt32BigEndian(Take(4));
        public ulong UInt64() => BinaryPrimitives.ReadUInt64BigEndian(Take(8));
    }
}
