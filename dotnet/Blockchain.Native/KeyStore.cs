using System.Security.Cryptography;
using System.Text;

namespace Solusek.Blockchain;

/// <summary>Persist P-256 keys once; never replace an existing key on load errors.</summary>
public static class KeyStore
{
    public static ECDsa Load(string path, string? password = null)
    {
        if (!OperatingSystem.IsWindows())
        {
            var mode = File.GetUnixFileMode(path);
            var otherAccess = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
                UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
            if ((mode & otherAccess) != 0)
                throw new UnauthorizedAccessException("Private key permissions must exclude group/other access. Run chmod 600 on the private key file.");
        }
        string pem = File.ReadAllText(path);
        var key = ECDsa.Create();
        try
        {
            if (pem.Contains("-----BEGIN ENCRYPTED PRIVATE KEY-----", StringComparison.Ordinal))
            {
                if (string.IsNullOrEmpty(password)) throw new CryptographicException("A password is required for this private key.");
                key.ImportFromEncryptedPem(pem, password);
            }
            else key.ImportFromPem(pem);
            if (key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7")
                throw new CryptographicException("An ECDSA P-256 key is required.");
            // Reject a public-only file when a holder's persisted private key was requested.
            byte[] privateKey = key.ExportPkcs8PrivateKey();
            CryptographicOperations.ZeroMemory(privateKey);
            return key;
        }
        catch { key.Dispose(); throw; }
    }

    public static ECDsa LoadOrCreate(string path, string? password = null)
    {
        if (File.Exists(path)) return Load(path, password);
        using var generated = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string pem = string.IsNullOrEmpty(password) ? generated.ExportPkcs8PrivateKeyPem()
            : generated.ExportEncryptedPkcs8PrivateKeyPem(password,
                new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 210000));
        byte[] bytes = Encoding.UTF8.GetBytes(pem);
        try
        {
            try { WriteAtomic(path, bytes, overwrite: false); }
            catch (IOException) when (File.Exists(path)) { /* Another initializer saved the key first. */ }
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
        return Load(path, password);
    }

    internal static void EnsureDirectory(string path)
    {
        if (OperatingSystem.IsWindows()) Directory.CreateDirectory(path);
        else Directory.CreateDirectory(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    // Same-directory temporary + rename. No existing key is overwritten by initialization.
    internal static void WriteAtomic(string path, byte[] bytes, bool overwrite)
    {
        string full = Path.GetFullPath(path);
        string directory = Path.GetDirectoryName(full)!;
        EnsureDirectory(directory);
        string temporary = Path.Combine(directory, "." + Path.GetFileName(full) + "." + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using (var file = new FileStream(temporary, options)) { file.Write(bytes); file.Flush(flushToDisk: true); }
            File.Move(temporary, full, overwrite);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }
}
