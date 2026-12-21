/*---------------------------------------------------------------------------------------------
 *  Copyright (c) by Solusek Systems. All rights reserved.
 *--------------------------------------------------------------------------------------------*/

using System.Security.Cryptography;
using System.Text;
using Solusek.Blockchain;

void Check(bool ok, string message) { if (!ok) throw new Exception(message); }
void Reject(Action action)
{
    bool rejected = false; try { action(); } catch (Exception) { rejected = true; }
    Check(rejected, "Expected operation to be rejected.");
}
string originalDirectory = Environment.CurrentDirectory;
string directory = Path.Combine(Path.GetTempPath(), "blockchain-managed-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(directory);
try
{
    Environment.CurrentDirectory = directory;
    const string password = "test-only-encrypted-key-password";
    using var admin = KeyStore.LoadOrCreate("admin/private.pem", password);
    using var reloaded = KeyStore.LoadOrCreate("admin/private.pem", password);
    Check(admin.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(reloaded.ExportSubjectPublicKeyInfo()), "Administrator key changed on reload.");
    byte[] originalFile = File.ReadAllBytes("admin/private.pem");
    Reject(() => { using var ignored = KeyStore.LoadOrCreate("admin/private.pem", "wrong password"); });
    Check(originalFile.AsSpan().SequenceEqual(File.ReadAllBytes("admin/private.pem")), "Failed key load replaced original key.");
    if (!OperatingSystem.IsWindows())
        Check((File.GetUnixFileMode("admin/private.pem") & (UnixFileMode.GroupRead | UnixFileMode.OtherRead)) == 0, "Private key is too readable.");
    using var alice = KeyStore.LoadOrCreate("alice/private.pem");
    using var bob = KeyStore.LoadOrCreate("bob/private.pem");
    using var outsider = KeyStore.LoadOrCreate("outsider/private.pem");
    string adminPublic = admin.ExportSubjectPublicKeyInfoPem();
    var registry = TrustedSignerRegistry.Create(admin);
    registry.Save("registry.bin");
    registry = TrustedSignerRegistry.AuthorizeFile("registry.bin", adminPublic, admin, "alice", alice.ExportSubjectPublicKeyInfoPem());
    registry = TrustedSignerRegistry.AuthorizeFile("registry.bin", adminPublic, admin, "bob", bob.ExportSubjectPublicKeyInfoPem());
    Reject(() => registry.Authorize("intruder", outsider.ExportSubjectPublicKeyInfoPem(), outsider));
    Reject(() => registry.Authorize("alice", outsider.ExportSubjectPublicKeyInfoPem(), admin));
    using var publicOnlyAdmin = ECDsa.Create(); publicOnlyAdmin.ImportFromPem(adminPublic);
    Reject(() => registry.Authorize("intruder", outsider.ExportSubjectPublicKeyInfoPem(), publicOnlyAdmin));
    var a = SignedData.Sign(Encoding.UTF8.GetBytes("Alice's record"), "alice", alice);
    var b = SignedData.Sign(Encoding.UTF8.GetBytes("Bob's record"), "bob", bob);
    using (var chain = Blockchain.OpenTrusted(registry, adminPublic, storage: StorageType.Local))
    {
        chain.Commit(a); chain.Commit(b);
        Reject(() => chain.Commit(SignedData.Sign(Encoding.UTF8.GetBytes("Not Alice"), "alice", outsider)));
        Reject(() => chain.Commit("Unsigned"));
        Check(chain.IsValid && chain.BlockCount == 3, "Unexpected first-run ledger state.");
    }
    using var aliceAgain = KeyStore.Load("alice/private.pem");
    var registryAgain = TrustedSignerRegistry.Load("registry.bin", adminPublic);
    using (var reopened = Blockchain.OpenTrusted(registryAgain, adminPublic, storage: StorageType.Local))
    {
        Check(reopened.BlockCount == 3 && reopened.IsValid, "History failed on reopen.");
        Check(registryAgain.Verify(reopened.ReadSignedData(0)) && registryAgain.Verify(reopened.ReadSignedData(1)), "Historical signers did not verify.");
        reopened.Commit(SignedData.Sign(Encoding.UTF8.GetBytes("Alice's second run"), "alice", aliceAgain));
        Check(reopened.BlockCount == 4 && reopened.IsValid, "Reused key failed to append.");
    }
    Console.WriteLine("Managed key persistence, administrator authorization, two-signer commits and restart checks passed.");
}
finally
{
    Environment.CurrentDirectory = originalDirectory;
    Directory.Delete(directory, recursive: true);
}
