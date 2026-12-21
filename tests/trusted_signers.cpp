/*---------------------------------------------------------------------------------------------
 *  Copyright (c) by Solusek Systems. All rights reserved.
 *--------------------------------------------------------------------------------------------*/

#ifdef NDEBUG
#undef NDEBUG
#endif
#include "../src/blockchain/CChain.h"
#include "../src/blockchain/CTrustedSigners.h"
#include "../src/blockchain/blockchain_c.h"
#include "../src/blockchain/storage/CStorageLocal.h"
#include <openssl/pem.h>
#include <openssl/evp.h>
#include <algorithm>
#include <cassert>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <fstream>
#include <memory>
#include <vector>
#include <unistd.h>

using namespace blockchain;
struct Keys
{
    std::string Private, Public;
};
Keys keys()
{
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1"), EVP_PKEY_free);
    assert(key);
    std::unique_ptr<BIO, decltype(&BIO_free)> a(BIO_new(BIO_s_mem()), BIO_free), b(BIO_new(BIO_s_mem()), BIO_free);
    assert(PEM_write_bio_PrivateKey(a.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr) == 1);
    assert(PEM_write_bio_PUBKEY(b.get(), key.get()) == 1);
    char *p, *q;
    auto an = BIO_get_mem_data(a.get(), &p), bn = BIO_get_mem_data(b.get(), &q);
    return {std::string(p, an), std::string(q, bn)};
}
void u32(std::vector<uint8_t> &out, uint32_t n)
{
    out.push_back(n >> 24);
    out.push_back(n >> 16);
    out.push_back(n >> 8);
    out.push_back(n);
}
CSignedData manifest(const Keys &admin, uint64_t revision, const std::vector<std::pair<std::string, std::string>> &entries, uint8_t identity = 7)
{
    std::vector<uint8_t> bytes = {'B', 'C', 'T', 'R', 0, 1, 0, 0};
    bytes.insert(bytes.end(), 32, identity);
    u32(bytes, revision >> 32);
    u32(bytes, revision);
    u32(bytes, entries.size());
    for (const auto &entry : entries)
    {
        u32(bytes, entry.first.size());
        u32(bytes, entry.second.size());
        bytes.insert(bytes.end(), entry.first.begin(), entry.first.end());
        bytes.insert(bytes.end(), entry.second.begin(), entry.second.end());
    }
    return CSignedData::sign(bytes.data(), bytes.size(), "blockchain-trust-registry-v1", admin.Private);
}
template <class F>
void rejects(F f)
{
    bool rejected = false;
    try
    {
        f();
    }
    catch (const std::exception &)
    {
        rejected = true;
    }
    assert(rejected);
}
CSignedData message(const Keys &key, const std::string &id, const std::string &text)
{
    return CSignedData::sign(reinterpret_cast<const uint8_t *>(text.data()), text.size(), id, key.Private);
}
void pin(CChain &chain, const CSignedData &registry, const Keys &admin)
{
    chain.requireTrustedSigners(registry.getData(), registry.getSize(), admin.Public);
}
void commit(CChain &chain, const CSignedData &data)
{
    std::lock_guard<std::recursive_mutex> guard(chain.Mutex);
    chain.appendToCurrentBlock(const_cast<uint8_t *>(data.getData()), data.getSize());
    chain.nextBlock();
}
int main()
{
    auto admin = keys(), alice = keys(), bob = keys(), mallory = keys();
    auto initial = manifest(admin, 1, {}), one = manifest(admin, 2, {{"alice", alice.Public}});
    auto both = manifest(admin, 3, {{"alice", alice.Public}, {"bob", bob.Public}});
    auto r1 = CTrustedSigners::fromBinary(one.getData(), one.getSize(), admin.Public);
    auto r2 = CTrustedSigners::fromBinary(both.getData(), both.getSize(), admin.Public);
    assert(r2.getRevision() == 3 && r2.getSignerCount() == 2);
    r1.validateSuccessor(r2);
    auto a = message(alice, "alice", "Alice's unchanged record"), b = message(bob, "bob", "Bob's unchanged record");
    auto spoof = message(mallory, "alice", "Not Alice"), unknown = message(mallory, "mallory", "Unknown holder");
    assert(r2.verify(a) && r2.verify(b) && !r2.verify(spoof) && !r2.verify(unknown));
    auto fakeRegistry = manifest(mallory, 4, {{"alice", alice.Public}, {"bob", bob.Public}, {"mallory", mallory.Public}});
    rejects([&]
            { CTrustedSigners::fromBinary(fakeRegistry.getData(), fakeRegistry.getSize(), admin.Public); });
    rejects([&]
            { CTrustedSigners::fromBinary(both.getData(), both.getSize(), mallory.Public); });
    for (uint32_t n = 0; n < both.getSize(); ++n)
        rejects([&]
                { CTrustedSigners::fromBinary(both.getData(), n, admin.Public); });
    auto dup = manifest(admin, 4, {{"alice", alice.Public}, {"alice", bob.Public}});
    rejects([&]
            { CTrustedSigners::fromBinary(dup.getData(), dup.getSize(), admin.Public); });
    auto malformed = manifest(admin, 4, {{"alice", "invalid PEM"}});
    rejects([&]
            { CTrustedSigners::fromBinary(malformed.getData(), malformed.getSize(), admin.Public); });
    {
        CChain chain("127.0.0.1", 0, 0, storage::EST_NONE);
        pin(chain, initial, admin);
        rejects([&]
                { commit(chain, a); });
        pin(chain, one, admin);
        commit(chain, a);
        rejects([&]
                { commit(chain, b); });
        assert(chain.getBlockCount() == 2 && chain.getCurrentBlock()->getDataSize() == 0);
        pin(chain, both, admin);
        commit(chain, b);
        assert(chain.getBlockCount() == 3 && chain.isValid());
        pin(chain, both, admin); // Idempotent same revision.
        auto resign = manifest(admin, 3, {{"alice", alice.Public}, {"bob", bob.Public}});
        pin(chain, resign, admin);
        rejects([&]
                { pin(chain, one, admin); });
        auto rebind = manifest(admin, 4, {{"alice", mallory.Public}, {"bob", bob.Public}});
        rejects([&]
                { pin(chain, rebind, admin); });
        auto remove = manifest(admin, 4, {{"alice", alice.Public}});
        rejects([&]
                { pin(chain, remove, admin); });
        auto fork = manifest(admin, 3, {{"alice", alice.Public}, {"bob", bob.Public}, {"mallory", mallory.Public}});
        rejects([&]
                { pin(chain, fork, admin); });
        auto newId = manifest(admin, 4, {{"alice", alice.Public}, {"bob", bob.Public}}, 9);
        rejects([&]
                { pin(chain, newId, admin); });
        auto newAdmin = manifest(mallory, 4, {{"alice", alice.Public}, {"bob", bob.Public}});
        rejects([&]
                { pin(chain, newAdmin, mallory); });
        rejects([&]
                { chain.requireSignedData(mallory.Public); });
        rejects([&]
                { commit(chain, spoof); });
        rejects([&]
                { commit(chain, unknown); });
        assert(chain.isValid());
        // A copied signed record whose payload bytes change must fail both signature and ledger validation.
        auto first = chain.getGenesisBlock();
        auto oldHash = std::vector<uint8_t>(first->getHash(), first->getHash() + 32);
        auto original = std::vector<uint8_t>(first->getData(), first->getData() + first->getDataSize());
        first->getData()[16 + a.getKeyId().size()] ^= 1;
        assert(!chain.isValid());
        // Even recalculating that block's hash cannot authenticate modified payload bytes.
        first->calculateHash();
        assert(!chain.isValid());
        auto parsed = CSignedData::fromBinary(first->getData(), first->getDataSize());
        assert(!r2.verify(parsed));
        memcpy(first->getData(), original.data(), original.size());
        first->calculateHash();
        assert(!memcmp(first->getHash(), oldHash.data(), 32) && chain.isValid());
        auto incoming = std::make_unique<CBlock>(chain.getCurrentBlock()->getPrevBlock());
        incoming->setSignedData(&unknown);
        incoming->mine(0);
        net::CPacket packet;
        auto fill = [&]
        {packet.setData(incoming->getData(),incoming->getDataSize());
            memcpy(packet.mHash,incoming->getHash(),32);memcpy(packet.mPrevHash,incoming->getPrevHash(),32);
            packet.mNonce=incoming->getNonce();packet.mCreatedTS=incoming->getCreatedTS(); };
        fill();
        assert(!chain.acceptBlock(&packet));
        incoming->setSignedData(&b);
        incoming->mine(0);
        fill();
        assert(chain.acceptBlock(&packet) && chain.isValid());
    }
    {
        // Failed registry initialization must not silently enable an incompatible policy.
        CChain chain("127.0.0.1", 0, 0, storage::EST_NONE);
        commit(chain, a);
        commit(chain, b);
        rejects([&]
                { pin(chain, one, admin); });
        pin(chain, both, admin);
        assert(chain.isValid());
        auto badFirst = new CBlock(nullptr);
        badFirst->setSignedData(&unknown);
        badFirst->mine(0);
        auto tip = new CBlock(badFirst);
        tip->mine(0);
        std::vector<CBlock *> replacement = {badFirst, tip};
        rejects([&]
                { chain.replaceChain(replacement); });
        assert(chain.getBlockCount() == 3 && chain.isValid());
        for (auto block : replacement)
            delete block;
    }
    {
        bc_chain *chain = nullptr;
        assert(bc_create("127.0.0.1", 0, 0, 0, &chain) == 0);
        assert(bc_require_trusted_signers(chain, both.getData(), both.getSize(), admin.Public.c_str()) == 0);
        assert(bc_commit(chain, a.getData(), a.getSize()) == 0 && bc_commit(chain, b.getData(), b.getSize()) == 0);
        assert(bc_commit(chain, spoof.getData(), spoof.getSize()) == -1);
        assert(bc_require_trusted_signers(chain, fakeRegistry.getData(), fakeRegistry.getSize(), admin.Public.c_str()) == -1);
        int32_t valid = 0;
        assert(bc_is_valid(chain, &valid) == 0 && valid == 1);
        assert(bc_destroy(chain) == 0);
    }
    {
        char path[] = "/tmp/blockchain-multisigner-XXXXXX";
        assert(mkdtemp(path));
        storage::CStorageLocal::setDefaultBasePath(path);
        {
            CChain chain("127.0.0.1", 0, 0, storage::EST_LOCAL);
            pin(chain, both, admin);
            commit(chain, a);
            commit(chain, b);
        }
        rejects([&]
                { CChain chain("127.0.0.1", 0, 0, storage::EST_LOCAL, one.getData(), one.getSize(), admin.Public); });
        {
            CChain chain("127.0.0.1", 0, 0, storage::EST_LOCAL, both.getData(), both.getSize(), admin.Public);
            assert(chain.getBlockCount() == 3 && chain.isValid());
            commit(chain, a);
        }
        // Corrupt metadata must fail bounded parsing; restore it for the block test below.
        auto metadata = std::filesystem::path(path) / "metadata";
        auto metadataSize = std::filesystem::file_size(metadata);
        {
            std::ofstream file(metadata, std::ios::binary | std::ios::app);
            file.put('x');
        }
        rejects([&]
                { CChain chain("127.0.0.1", 0, 0, storage::EST_LOCAL, both.getData(), both.getSize(), admin.Public); });
        std::filesystem::resize_file(metadata, metadataSize);
        // Tamper with a persisted payload; startup must reject its changed block hash.
        std::filesystem::path filename;
        for (auto &entry : std::filesystem::directory_iterator(path))
            if (entry.path().filename().string().size() == 64)
            {
                filename = entry.path();
                break;
            }
        assert(!filename.empty());
        {
            std::fstream file(filename, std::ios::in | std::ios::out | std::ios::binary);
            file.seekg(-1, std::ios::end);
            char c;
            file.read(&c, 1);
            c ^= 1;
            file.seekp(-1, std::ios::end);
            file.write(&c, 1);
        }
        rejects([&]
                { CChain chain("127.0.0.1", 0, 0, storage::EST_LOCAL); });
        storage::CStorageLocal::setDefaultBasePath("data/");
        std::filesystem::remove_all(path);
    }
    {
        bc_chain *chain = nullptr;
        assert(bc_create_trusted("127.0.0.1", 0, 0, 0, both.getData(), both.getSize(), admin.Public.c_str(), &chain) == 0);
        assert(bc_commit(chain, a.getData(), a.getSize()) == 0 && bc_commit(chain, b.getData(), b.getSize()) == 0);
        assert(bc_destroy(chain) == 0);
        chain = nullptr;
        assert(bc_create_trusted("127.0.0.1", 0, 0, 0, fakeRegistry.getData(), fakeRegistry.getSize(), admin.Public.c_str(), &chain) == -1 && !chain);
    }
    std::cout << "Administrator registry, multiple signers, persistence and tamper-detection checks passed.\n";
}
