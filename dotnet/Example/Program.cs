/*---------------------------------------------------------------------------------------------
 *  Copyright (c) by Solusek Systems. All rights reserved.
 *--------------------------------------------------------------------------------------------*/

using Solusek.Blockchain;

using var chain = new Blockchain("127.0.0.1", 0, 0, StorageType.Local);
chain.Commit("Hello from C# — Solusek");
var block = chain.ReadBlock(0);
if (!chain.IsValid || chain.BlockCount != 2 || !block.IsFinalized || block.GetText() != "Hello from C# — Solusek")
    throw new Exception("Interop round-trip failed.");
Console.WriteLine($"Blocks: {chain.BlockCount}, valid: {chain.IsValid}");
Console.WriteLine($"Hash: {block.Hash}");
Console.WriteLine($"Data: {block.GetText()}");
try { chain.ReadBlock(ulong.MaxValue); throw new Exception("Expected index error."); }
catch (InvalidOperationException) { Console.WriteLine("Native error propagation passed."); }
chain.Stop();
try { chain.Commit("stopped"); throw new Exception("Expected stopped error."); }
catch (InvalidOperationException) { Console.WriteLine("Stopped-chain guard passed."); }
chain.Dispose();
try { _ = chain.BlockCount; throw new Exception("Expected disposed error."); }
catch (ObjectDisposedException) { Console.WriteLine("Disposal guard passed."); }
