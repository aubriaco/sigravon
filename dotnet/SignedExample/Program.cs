/*---------------------------------------------------------------------------------------------
 *  Copyright (c) by Solusek Systems. All rights reserved.
 *--------------------------------------------------------------------------------------------*/
using System.Security.Cryptography;
using System.Text;
using Solusek.Blockchain;

// Administrator and signer commands may run on different computers.
// Only distribute admin-public.pem, signer public keys, and trusted-signers.bin.
string? AdminPassword() => Environment.GetEnvironmentVariable("BLOCKCHAIN_ADMIN_PASSWORD");
string? SignerPassword() => Environment.GetEnvironmentVariable("BLOCKCHAIN_SIGNER_PASSWORD");
void PublishPublicKey(string path, ECDsa key)
{
    if (File.Exists(path))
    {
        using var existing = ECDsa.Create(); existing.ImportFromPem(File.ReadAllText(path));
        if (!existing.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(key.ExportSubjectPublicKeyInfo()))
            throw new InvalidOperationException("Existing public-key file differs; refusing to replace the trust anchor.");
    }
    else
    {
        string? directory = Path.GetDirectoryName(Path.GetFullPath(path));
        Directory.CreateDirectory(directory!);
        using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        byte[] pem = Encoding.UTF8.GetBytes(key.ExportSubjectPublicKeyInfoPem()); file.Write(pem); file.Flush(true);
    }
    Console.WriteLine($"Public key (SPKI DER hex): {Convert.ToHexString(key.ExportSubjectPublicKeyInfo())}");
}
void CheckMissingPrivate(string privatePath, string publicPath)
{
    if (!File.Exists(privatePath) && File.Exists(publicPath))
        throw new InvalidOperationException("Private key is missing but its public key exists. Restore the original key; initialization will not replace it.");
}

if (args.Length == 0)
{
    Console.WriteLine("Commands:\n" +
        "  init-admin ADMIN_PRIVATE ADMIN_PUBLIC REGISTRY\n" +
        "  init-signer SIGNER_PRIVATE SIGNER_PUBLIC\n" +
        "  authorize ADMIN_PRIVATE ADMIN_PUBLIC REGISTRY SIGNER_ID SIGNER_PUBLIC\n" +
        "  write SIGNER_PRIVATE SIGNER_ID ADMIN_PUBLIC REGISTRY TEXT\n" +
        "  read ADMIN_PUBLIC REGISTRY\n" +
        "Private keys are saved and reused. Local chain files are in ./data/. Never print or distribute private keys.");
    return;
}
switch (args[0])
{
    case "init-admin" when args.Length == 4:
        {
            if (File.Exists(args[3]) && !File.Exists(args[1]))
                throw new InvalidOperationException("Registry already exists. Restore its administrator private key rather than generate a replacement.");
            CheckMissingPrivate(args[1], args[2]);
            using var admin = KeyStore.LoadOrCreate(args[1], AdminPassword());
            PublishPublicKey(args[2], admin);
            var registry = File.Exists(args[3])
                ? TrustedSignerRegistry.Load(args[3], File.ReadAllText(args[2]))
                : TrustedSignerRegistry.Create(admin);
            if (!File.Exists(args[3])) registry.Save(args[3]);
            Console.WriteLine($"Registry {registry.RegistryId}, revision {registry.Revision}, signers {registry.Signers.Count}");
            break;
        }
    case "init-signer" when args.Length == 3:
        {
            CheckMissingPrivate(args[1], args[2]);
            using var signer = KeyStore.LoadOrCreate(args[1], SignerPassword());
            PublishPublicKey(args[2], signer);
            Console.WriteLine("Signer key saved/reused. Ask the administrator to authorize its public key.");
            break;
        }
    case "authorize" when args.Length == 6:
        {
            using var admin = KeyStore.Load(args[1], AdminPassword());
            var registry = TrustedSignerRegistry.AuthorizeFile(args[3], File.ReadAllText(args[2]), admin,
                args[4], File.ReadAllText(args[5]));
            Console.WriteLine($"Authorized {args[4]}; registry revision {registry.Revision}, signers {registry.Signers.Count}");
            break;
        }
    case "write" when args.Length == 6:
        {
            using var signer = KeyStore.Load(args[1], SignerPassword());
            string adminPublic = File.ReadAllText(args[3]);
            var registry = TrustedSignerRegistry.Load(args[4], adminPublic);
            var data = SignedData.Sign(Encoding.UTF8.GetBytes(args[5]), args[2], signer);
            // Precheck avoids opening the chain for an unregistered/mismatched holder.
            if (!registry.Verify(data)) throw new CryptographicException("Signer ID/key is not authorized by this administrator.");
            using var chain = Blockchain.OpenTrusted(registry, adminPublic, storage: StorageType.Local);
            chain.Commit(data);
            var stored = chain.ReadSignedData(chain.BlockCount - 2);
            if (!chain.IsValid || !registry.Verify(stored)) throw new Exception("Stored signature verification failed.");
            Console.WriteLine($"{stored.KeyId}: {stored.GetText()}");
            Console.WriteLine($"Finalized records: {chain.BlockCount - 1}; valid: {chain.IsValid}");
            break;
        }
    case "read" when args.Length == 3:
        {
            string adminPublic = File.ReadAllText(args[1]);
            var registry = TrustedSignerRegistry.Load(args[2], adminPublic);
            using var chain = Blockchain.OpenTrusted(registry, adminPublic, storage: StorageType.Local);
            if (!chain.IsValid) throw new Exception("Chain integrity check failed.");
            for (ulong i = 0; i + 1 < chain.BlockCount; ++i)
            {
                var data = chain.ReadSignedData(i);
                Console.WriteLine($"{i}: {data.KeyId}: {data.GetText()}");
            }
            Console.WriteLine("Chain and registered signatures verified.");
            break;
        }
    default: throw new ArgumentException("Unknown command or wrong argument count. Run without arguments for help.");
}
