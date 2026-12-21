/*---------------------------------------------------------------------------------------------
 *  Copyright (c) by Solusek Systems. All rights reserved.
 *--------------------------------------------------------------------------------------------*/

using System.Security.Cryptography;
using System.Text;
using Solusek.Blockchain;

// A new in-memory demonstration key. Applications load the holder's existing key
// from protected storage; never store private keys in CBlock.mData.
using var owner = ECDsa.Create(ECCurve.NamedCurves.nistP256);
Console.WriteLine($"Private key (PKCS#8 DER hex): {Convert.ToHexString(owner.ExportPkcs8PrivateKey())}");
Console.WriteLine($"Public key (SPKI DER hex): {Convert.ToHexString(owner.ExportSubjectPublicKeyInfo())}");
using var trustedPublicKey = ECDsa.Create();
trustedPublicKey.ImportFromPem(owner.ExportSubjectPublicKeyInfoPem());
using var chain = new Blockchain("127.0.0.1", 0, 0, StorageType.Local);
chain.RequireSignedData(owner.ExportSubjectPublicKeyInfoPem());
var signed = SignedData.Sign(Encoding.UTF8.GetBytes("Readable data — signed by its holder"), "publisher-001", owner);
chain.Commit(signed);
var stored = chain.ReadSignedData(0); // binary read, no JSON.
if (!stored.Verify(trustedPublicKey) || stored.GetText() != "Readable data — signed by its holder" || !chain.IsValid)
    throw new Exception("Signed binary round-trip failed.");
Console.WriteLine(stored.KeyId);
Console.WriteLine(stored.GetText());
Console.WriteLine($"Valid signature: {stored.Verify(trustedPublicKey)}");
using var anotherHolder = ECDsa.Create(ECCurve.NamedCurves.nistP256);
if (stored.Verify(anotherHolder)) throw new Exception("Wrong key must not verify.");
try { chain.Commit("Unsigned data"); throw new Exception("Unsigned commit should fail."); }
catch (InvalidOperationException) { Console.WriteLine("Unsigned commit rejected."); }
// Check that rejection left the current block available for a valid commit.
chain.Commit(signed);
if (chain.BlockCount != 3 || !chain.IsValid) throw new Exception("Commit after rejection failed.");
