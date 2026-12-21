/*---------------------------------------------------------------------------------------------
 *  Copyright (c) by Solusek Systems. All rights reserved.
 *--------------------------------------------------------------------------------------------*/

#ifdef NDEBUG
#undef NDEBUG
#endif
#include "../src/blockchain/CChain.h"
#include "../src/blockchain/CSignedData.h"
#include "../src/blockchain/blockchain_c.h"
#include "../src/blockchain/storage/CStorageLocal.h"
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <cassert>
#include <memory>
#include <cstring>
#include <iostream>
#include <fstream>
#include <filesystem>
#include <unistd.h>

using namespace blockchain;
struct Keys
{
    std::string Private, Public;
};
Keys keys(const char *curve = "prime256v1")
{
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", curve), EVP_PKEY_free);
    assert(key);
    std::unique_ptr<BIO, decltype(&BIO_free)> priv(BIO_new(BIO_s_mem()), BIO_free);
    std::unique_ptr<BIO, decltype(&BIO_free)> pub(BIO_new(BIO_s_mem()), BIO_free);
    assert(PEM_write_bio_PrivateKey(priv.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr) == 1);
    assert(PEM_write_bio_PUBKEY(pub.get(), key.get()) == 1);
    char *a, *b;
    long an = BIO_get_mem_data(priv.get(), &a), bn = BIO_get_mem_data(pub.get(), &b);
    return {std::string(a, an), std::string(b, bn)};
}
template <class F>
void rejects(F action)
{
    bool rejected = false;
    try
    {
        action();
    }
    catch (const std::exception &)
    {
        rejected = true;
    }
    assert(rejected);
}
void commit(CChain &chain, const CSignedData &data)
{
    std::lock_guard<std::recursive_mutex> lock(chain.Mutex);
    chain.appendToCurrentBlock(const_cast<uint8_t *>(data.getData()), data.getSize());
    chain.nextBlock();
}
int main(int argc, char **argv)
{
    auto owner = keys(), other = keys(), wrongCurve = keys("secp384r1");
    const uint8_t payload[] = {'R', 'e', 'a', 'd', 'a', 'b', 'l', 'e', 0, 127, 128, 255};
    auto data = CSignedData::sign(payload, sizeof(payload), "publisher-001", owner.Private);
    assert(data.verify(owner.Public) && !data.verify(other.Public));
    assert(data.getKeyId() == "publisher-001" && data.getPayloadSize() == sizeof(payload));
    assert(std::memcmp(data.getPayload(), payload, sizeof(payload)) == 0);
    assert(std::memcmp(data.getData(), "BCSD\0\1\0\1", 8) == 0);
    auto parsed = CSignedData::fromBinary(data.getData(), data.getSize());
    assert(parsed.verify(owner.Public));
    auto empty = CSignedData::sign(nullptr, 0, "empty", owner.Private);
    assert(empty.verify(owner.Public) && empty.getPayloadSize() == 0);
    rejects([&]
            { CSignedData::sign(payload, sizeof(payload), "bad", wrongCurve.Private); });
    rejects([&]
            { data.verify(wrongCurve.Public); });
    rejects([&]
            { data.verify("not a PEM key"); });
    rejects([&]
            { CSignedData::sign(nullptr, 1, "bad", owner.Private); });
    rejects([&]
            { CSignedData::sign(payload, sizeof(payload), "", owner.Private); });
    rejects([&]
            { CSignedData::sign(payload, CSignedData::MaxSize, "large", owner.Private); });
    for (uint32_t i = 0; i < data.getSize(); ++i)
        rejects([&]
                { CSignedData::fromBinary(data.getData(), i); });
    std::vector<uint8_t> modified(data.getData(), data.getData() + data.getSize());
    modified[16 + data.getKeyId().size()] ^= 1;
    assert(!CSignedData::fromBinary(modified.data(), modified.size()).verify(owner.Public));
    modified.assign(data.getData(), data.getData() + data.getSize());
    modified[16] ^= 1;
    assert(!CSignedData::fromBinary(modified.data(), modified.size()).verify(owner.Public));
    modified.assign(data.getData(), data.getData() + data.getSize());
    modified.back() ^= 1;
    assert(!CSignedData::fromBinary(modified.data(), modified.size()).verify(owner.Public));
    modified.assign(data.getData(), data.getData() + data.getSize());
    modified.push_back(0);
    rejects([&]
            { CSignedData::fromBinary(modified.data(), modified.size()); });
    modified.assign(data.getData(), data.getData() + data.getSize());
    modified[7] = 2;
    rejects([&]
            { CSignedData::fromBinary(modified.data(), modified.size()); });
    modified.assign(data.getData(), data.getData() + data.getSize());
    modified[12] = 255;
    rejects([&]
            { CSignedData::fromBinary(modified.data(), modified.size()); });
    CBlock block(nullptr);
    block.setSignedData(&data);
    assert(block.getData() != data.getData());
    assert(block.getDataSize() == data.getSize() && block.verifySignedData(owner.Public));
    assert(block.getSignedData().getKeyId() == "publisher-001");
    rejects([&]
            { block.setSignedData(nullptr); });
    block.mine(0);
    assert(block.isValid());

    {
        CChain chain("127.0.0.1", 0, 0, storage::EST_NONE);
        chain.requireSignedData(owner.Public);
        chain.requireSignedData(owner.Public);
        rejects([&]
                { chain.requireSignedData(other.Public); });
        auto bad = CSignedData::sign(payload, sizeof(payload), "publisher-001", other.Private);
        rejects([&]
                { commit(chain, bad); });
        assert(chain.getBlockCount() == 1 && chain.getCurrentBlock()->getDataSize() == 0);
        commit(chain, data);
        assert(chain.isValid() && chain.getBlockCount() == 2);
        auto previous = chain.getCurrentBlock()->getPrevBlock();
        CBlock incoming(previous);
        incoming.setSignedData(&bad);
        incoming.mine(0);
        net::CPacket packet;
        auto fill = [&]
        {
            packet.setData(incoming.getData(), incoming.getDataSize());
            memcpy(packet.mHash, incoming.getHash(), 32);
            memcpy(packet.mPrevHash, incoming.getPrevHash(), 32);
            packet.mNonce = incoming.getNonce();
            packet.mCreatedTS = incoming.getCreatedTS();
        };
        fill();
        assert(!chain.acceptBlock(&packet) && chain.getBlockCount() == 2);
        incoming.setSignedData(&data);
        incoming.mine(0);
        fill();
        assert(chain.acceptBlock(&packet) && chain.isValid() && chain.getBlockCount() == 3);
        chain.getGenesisBlock()->getData()[16] ^= 1;
        assert(!chain.isValid());
        chain.getGenesisBlock()->getData()[16] ^= 1;
    }
    {
        CChain chain("127.0.0.1", 0, 0, storage::EST_NONE);
        chain.requireSignedData(owner.Public);
        std::vector<CBlock *> replacement;
        auto first = new CBlock(nullptr);
        first->setSignedData(&data);
        first->mine(0);
        auto tip = new CBlock(first);
        tip->mine(0);
        replacement = {first, tip};
        chain.replaceChain(replacement);
        assert(chain.isValid());
        auto badData = CSignedData::sign(payload, sizeof(payload), "other", other.Private);
        first = new CBlock(nullptr);
        first->setSignedData(&badData);
        first->mine(0);
        tip = new CBlock(first);
        tip->mine(0);
        replacement = {first, tip};
        rejects([&]
                { chain.replaceChain(replacement); });
        assert(chain.getBlockCount() == 2 && chain.isValid());
        for (auto b : replacement)
            delete b;
    }
    {
        bc_chain *chain = nullptr;
        assert(bc_create("127.0.0.1", 0, 0, 0, &chain) == 0);
        assert(bc_require_signed_data(chain, owner.Public.c_str()) == 0);
        assert(bc_commit(chain, payload, sizeof(payload)) == -1);
        assert(bc_commit(chain, data.getData(), data.getSize()) == 0);
        uint8_t *binary = nullptr;
        uint32_t size = 0;
        assert(bc_read_block_data(chain, 0, &binary, &size) == 0);
        assert(size == data.getSize() && !memcmp(binary, data.getData(), size));
        assert(CSignedData::fromBinary(binary, size).verify(owner.Public));
        bc_free_data(binary);
        assert(bc_read_block_data(chain, UINT64_MAX, &binary, &size) == -1 && !binary && !size);
        assert(bc_destroy(chain) == 0);
    }
    {
        char path[] = "/tmp/blockchain-signed-XXXXXX";
        assert(mkdtemp(path));
        storage::CStorageLocal::setDefaultBasePath(path);
        {
            CChain chain("127.0.0.1", 0, 0, storage::EST_LOCAL);
            chain.requireSignedData(owner.Public);
            commit(chain, data);
        }
        {
            CChain chain("127.0.0.1", 0, 0, storage::EST_LOCAL);
            chain.requireSignedData(owner.Public);
            assert(chain.getGenesisBlock()->verifySignedData(owner.Public) && chain.isValid());
        }
        storage::CStorageLocal::setDefaultBasePath("data/");
        std::filesystem::remove_all(path);
    }
    // Optional nonsecret fixtures for checking standard openssl dgst interoperability.
    if (argc == 2)
    {
        std::string dir = argv[1];
        std::ofstream(dir + "/public.pem") << owner.Public;
        size_t prefix = 16 + data.getKeyId().size() + data.getPayloadSize();
        std::ofstream preimage(dir + "/preimage.bin", std::ios::binary);
        preimage.write(reinterpret_cast<const char *>(data.getData()), prefix);
        std::ofstream signature(dir + "/signature.der", std::ios::binary);
        signature.write(reinterpret_cast<const char *>(data.getData() + prefix + 4), data.getSize() - prefix - 4);
    }
    std::cout << "Binary signed-data checks passed.\n";
}
