/*---------------------------------------------------------------------------------------------
 *  Copyright (c) by Solusek Systems. All rights reserved.
 *--------------------------------------------------------------------------------------------*/

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Solusek.Blockchain;

/// <summary>Portable binary envelope. Payload stays readable; only the private key signs it.</summary>
public sealed class SignedData
{
    public const int MaxSize = 16 * 1024 * 1024;
    private const int HeaderSize = 16;
    private const int MaxSignatureSize = 72;
    private readonly byte[] bytes;
    private SignedData(byte[] bytes) => this.bytes = bytes;
    public string KeyId => Encoding.UTF8.GetString(bytes.AsSpan(HeaderSize, KeyIdSize));
    private int KeyIdSize => checked((int)BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(8, 4)));
    private int PayloadSize => checked((int)BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(12, 4)));
    public byte[] GetPayload() => bytes.AsSpan(HeaderSize + KeyIdSize, PayloadSize).ToArray();
    public string GetText() => Encoding.UTF8.GetString(GetPayload());
    public byte[] ToBinary() => (byte[])bytes.Clone();

    public static SignedData Sign(byte[] payload, string keyId, ECDsa privateKey)
    {
        ArgumentNullException.ThrowIfNull(payload);
        ArgumentNullException.ThrowIfNull(keyId);
        ArgumentNullException.ThrowIfNull(privateKey);
        RequireP256(privateKey);
        var id = Encoding.UTF8.GetBytes(keyId);
        if (id.Length is < 1 or > 1024) throw new ArgumentException("Key ID must contain 1 to 1024 UTF-8 bytes.", nameof(keyId));
        long total = HeaderSize + (long)id.Length + payload.Length + 4 + MaxSignatureSize;
        if (total > MaxSize) throw new ArgumentException("Signed payload exceeds block size limit.", nameof(payload));
        byte[] signed = new byte[HeaderSize + id.Length + payload.Length];
        "BCSD"u8.CopyTo(signed);
        BinaryPrimitives.WriteUInt16BigEndian(signed.AsSpan(4, 2), 1);
        BinaryPrimitives.WriteUInt16BigEndian(signed.AsSpan(6, 2), 1);
        BinaryPrimitives.WriteUInt32BigEndian(signed.AsSpan(8, 4), (uint)id.Length);
        BinaryPrimitives.WriteUInt32BigEndian(signed.AsSpan(12, 4), (uint)payload.Length);
        id.CopyTo(signed, HeaderSize);
        payload.CopyTo(signed, HeaderSize + id.Length);
        byte[] signature = privateKey.SignData(signed, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        byte[] result = new byte[signed.Length + 4 + signature.Length];
        signed.CopyTo(result, 0);
        BinaryPrimitives.WriteUInt32BigEndian(result.AsSpan(signed.Length, 4), (uint)signature.Length);
        signature.CopyTo(result, signed.Length + 4);
        return new SignedData(result);
    }

    public static SignedData FromBinary(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (data.Length > MaxSize) throw new FormatException("Signed data exceeds block size limit.");
        // Own a copy before parsing to prevent external mutation during use.
        byte[] copy = (byte[])data.Clone();
        if (copy.Length < HeaderSize + 4 || copy.Length > MaxSize ||
            !copy.AsSpan(0, 4).SequenceEqual("BCSD"u8) ||
            BinaryPrimitives.ReadUInt16BigEndian(copy.AsSpan(4, 2)) != 1 ||
            BinaryPrimitives.ReadUInt16BigEndian(copy.AsSpan(6, 2)) != 1)
            throw new FormatException("Unknown signed-data format, version, algorithm or size.");
        uint idSize = BinaryPrimitives.ReadUInt32BigEndian(copy.AsSpan(8, 4));
        uint payloadSize = BinaryPrimitives.ReadUInt32BigEndian(copy.AsSpan(12, 4));
        long prefixSize = HeaderSize + (long)idSize + payloadSize;
        if (idSize is < 1 or > 1024 || prefixSize + 4 > copy.Length)
            throw new FormatException("Invalid signed-data lengths.");
        int prefix = (int)prefixSize;
        uint signatureSize = BinaryPrimitives.ReadUInt32BigEndian(copy.AsSpan(prefix, 4));
        if (signatureSize is < 1 or > MaxSignatureSize || prefixSize + 4 + signatureSize != copy.Length)
            throw new FormatException("Invalid signature length or trailing bytes.");
        return new SignedData(copy);
    }

    public bool Verify(ECDsa trustedPublicKey)
    {
        ArgumentNullException.ThrowIfNull(trustedPublicKey);
        RequireP256(trustedPublicKey);
        int prefix = HeaderSize + KeyIdSize + PayloadSize;
        try
        {
            return trustedPublicKey.VerifyData(bytes.AsSpan(0, prefix), bytes.AsSpan(prefix + 4),
                HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        }
        catch (CryptographicException) { return false; }
    }

    private static void RequireP256(ECDsa key)
    {
        if (key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7")
            throw new ArgumentException("An ECDSA P-256 key is required.", nameof(key));
    }
}
