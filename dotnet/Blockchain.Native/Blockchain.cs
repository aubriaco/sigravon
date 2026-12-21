/*---------------------------------------------------------------------------------------------
 *  Copyright (c) by Solusek Systems. All rights reserved.
 *--------------------------------------------------------------------------------------------*/

using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Solusek.Blockchain;

public enum StorageType { None = 0, Local = 1 }

public sealed record BlockSnapshot(
    ulong Index, long CreatedUnixSeconds, uint Nonce, bool IsFinalized,
    string Hash, string PreviousHash, string DataHex)
{
    public byte[] GetData() => Convert.FromHexString(DataHex);
    public string GetText() => Encoding.UTF8.GetString(GetData());
}

/// <summary>Owns a native chain and its listener. Dispose to stop workers and release it.</summary>
public sealed class Blockchain : IDisposable
{
    private readonly ChainHandle handle;
    private readonly object sync = new();
    private bool disposed;
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    public Blockchain(string host = "127.0.0.1", ushort port = 0,
        int difficulty = 0, StorageType storage = StorageType.None)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(host);
        Check(Native.Create(host, port, difficulty, (int)storage, out var pointer));
        handle = new ChainHandle(pointer);
    }

    private Blockchain(ChainHandle nativeHandle) => handle = nativeHandle;

    /// <summary>Establish trust before loading historical records or starting native peer networking.</summary>
    public static Blockchain OpenTrusted(TrustedSignerRegistry registry, string trustedAdministratorPublicKeyPem,
        string host = "127.0.0.1", ushort port = 0, int difficulty = 0, StorageType storage = StorageType.None)
    {
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentException.ThrowIfNullOrWhiteSpace(trustedAdministratorPublicKeyPem);
        ArgumentException.ThrowIfNullOrWhiteSpace(host);
        byte[] bytes = registry.ToBinary();
        Check(Native.CreateTrusted(host, port, difficulty, (int)storage, bytes, checked((uint)bytes.Length),
            trustedAdministratorPublicKeyPem, out var pointer));
        return new Blockchain(new ChainHandle(pointer));
    }

    public ulong BlockCount
    {
        get { lock (sync) { ThrowIfDisposed(); Check(Native.BlockCount(handle, out var value)); return value; } }
    }

    public bool IsValid
    {
        get { lock (sync) { ThrowIfDisposed(); Check(Native.IsValid(handle, out var value)); return value != 0; } }
    }

    /// <summary>Append bytes and finalize the current block in one locked operation.</summary>
    public void Commit(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        lock (sync) { ThrowIfDisposed(); Check(Native.Commit(handle, data, checked((uint)data.Length))); }
    }

    public void Commit(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        Commit(Encoding.UTF8.GetBytes(text));
    }

    public void RequireSignedData(string trustedPublicKeyPem)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(trustedPublicKeyPem);
        lock (sync) { ThrowIfDisposed(); Check(Native.RequireSignedData(handle, trustedPublicKeyPem)); }
    }

    /// <summary>Verify an administrator-signed binary registry and enforce its signer ID/key mappings.</summary>
    public void RequireTrustedSigners(byte[] signedRegistry, string trustedAdministratorPublicKeyPem)
    {
        ArgumentNullException.ThrowIfNull(signedRegistry);
        ArgumentException.ThrowIfNullOrWhiteSpace(trustedAdministratorPublicKeyPem);
        lock (sync)
        {
            ThrowIfDisposed();
            Check(Native.RequireTrustedSigners(handle, signedRegistry, checked((uint)signedRegistry.Length), trustedAdministratorPublicKeyPem));
        }
    }

    public void RequireTrustedSigners(TrustedSignerRegistry registry, string trustedAdministratorPublicKeyPem)
    {
        ArgumentNullException.ThrowIfNull(registry);
        RequireTrustedSigners(registry.ToBinary(), trustedAdministratorPublicKeyPem);
    }

    public void Commit(SignedData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        Commit(data.ToBinary());
    }

    public byte[] ReadBlockData(ulong index)
    {
        lock (sync)
        {
            ThrowIfDisposed();
            Check(Native.ReadBlockData(handle, index, out var pointer, out var size));
            try
            {
                byte[] result = new byte[checked((int)size)];
                if (result.Length > 0) Marshal.Copy(pointer, result, 0, result.Length);
                return result;
            }
            finally { Native.FreeData(pointer); }
        }
    }

    public SignedData ReadSignedData(ulong index) => SignedData.FromBinary(ReadBlockData(index));

    public BlockSnapshot ReadBlock(ulong index)
    {
        lock (sync)
        {
            ThrowIfDisposed();
            Check(Native.ReadBlock(handle, index, out var pointer));
            try
            {
                var json = Marshal.PtrToStringUTF8(pointer) ?? throw new InvalidOperationException("Native snapshot is null.");
                return JsonSerializer.Deserialize<BlockSnapshot>(json, JsonOptions)
                    ?? throw new InvalidOperationException("Native snapshot could not be decoded.");
            }
            finally { Native.FreeString(pointer); }
        }
    }

    public void Stop() { lock (sync) { ThrowIfDisposed(); Check(Native.Stop(handle)); } }

    public void Dispose()
    {
        lock (sync)
        {
            if (disposed) return;
            handle.Dispose(); disposed = true;
        }
    }

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(disposed, this);
    private static void Check(int status)
    {
        if (status != 0)
            throw new InvalidOperationException(Marshal.PtrToStringUTF8(Native.LastError()) ?? "Native blockchain call failed.");
    }

    private sealed class ChainHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        internal ChainHandle(IntPtr pointer) : base(true) => SetHandle(pointer);
        protected override bool ReleaseHandle() => Native.Destroy(handle) == 0;
    }

    private static class Native
    {
        [DllImport(Library, EntryPoint = "bc_require_signed_data", CallingConvention = CallingConvention.Cdecl)]
        internal static extern int RequireSignedData(ChainHandle chain, [MarshalAs(UnmanagedType.LPUTF8Str)] string publicKeyPem);
        [DllImport(Library, EntryPoint = "bc_read_block_data", CallingConvention = CallingConvention.Cdecl)]
        internal static extern int ReadBlockData(ChainHandle chain, ulong index, out IntPtr result, out uint size);
        [DllImport(Library, EntryPoint = "bc_free_data", CallingConvention = CallingConvention.Cdecl)]
        internal static extern void FreeData(IntPtr data);
        [DllImport(Library, EntryPoint = "bc_require_trusted_signers", CallingConvention = CallingConvention.Cdecl)]
        internal static extern int RequireTrustedSigners(ChainHandle chain, [In] byte[] registry, uint size,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string administratorPublicKeyPem);
        [DllImport(Library, EntryPoint = "bc_create_trusted", CallingConvention = CallingConvention.Cdecl)]
        internal static extern int CreateTrusted([MarshalAs(UnmanagedType.LPUTF8Str)] string host, ushort port,
            int difficulty, int storage, [In] byte[] registry, uint size,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string administratorPublicKeyPem, out IntPtr result);
        private const string Library = "blockchain"; // Resolves libblockchain.so on Linux.
        [DllImport(Library, EntryPoint = "bc_create", CallingConvention = CallingConvention.Cdecl)]
        internal static extern int Create([MarshalAs(UnmanagedType.LPUTF8Str)] string host, ushort port, int difficulty, int storage, out IntPtr result);
        [DllImport(Library, EntryPoint = "bc_destroy", CallingConvention = CallingConvention.Cdecl)]
        internal static extern int Destroy(IntPtr chain);
        [DllImport(Library, EntryPoint = "bc_stop", CallingConvention = CallingConvention.Cdecl)]
        internal static extern int Stop(ChainHandle chain);
        [DllImport(Library, EntryPoint = "bc_commit", CallingConvention = CallingConvention.Cdecl)]
        internal static extern int Commit(ChainHandle chain, [In] byte[] data, uint size);
        [DllImport(Library, EntryPoint = "bc_block_count", CallingConvention = CallingConvention.Cdecl)]
        internal static extern int BlockCount(ChainHandle chain, out ulong result);
        [DllImport(Library, EntryPoint = "bc_is_valid", CallingConvention = CallingConvention.Cdecl)]
        internal static extern int IsValid(ChainHandle chain, out int result);
        [DllImport(Library, EntryPoint = "bc_read_block_json", CallingConvention = CallingConvention.Cdecl)]
        internal static extern int ReadBlock(ChainHandle chain, ulong index, out IntPtr result);
        [DllImport(Library, EntryPoint = "bc_free_string", CallingConvention = CallingConvention.Cdecl)]
        internal static extern void FreeString(IntPtr value);
        [DllImport(Library, EntryPoint = "bc_last_error", CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr LastError();
    }
}
