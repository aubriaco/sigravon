/*
 * Copyright 2023-2024 Alessandro Ubriaco. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").
 * You may not use this file except in the compliance with the License.
 * You may obtain a copy of the license in the file LICENSE.txt
 * in the source distribution.
 */
#include "CChain.h"
#include "net/CPacket.h"
#include "storage/storage.h"
#include <stdexcept>
#include <unistd.h>
#include <memory>

namespace blockchain
{
    CChain::CChain(const std::string &hostname, uint32_t hostPort, int difficulty, storage::E_STORAGE_TYPE storageType)
        : CChain(hostname, hostPort, difficulty, storageType, nullptr, 0, std::string()) {}

    CChain::CChain(const std::string& hostname, uint32_t hostPort, int difficulty, storage::E_STORAGE_TYPE storageType,
                   const uint8_t* registry, uint32_t registrySize, const std::string& administratorPublicKeyPem) : mLog("Chain")
    {
        if (registry) {
            mTrustedRegistryAdministrator = CSignedData::normalizePublicKey(administratorPublicKeyPem);
            mTrustedSigners = std::make_unique<CTrustedSigners>(
                CTrustedSigners::fromBinary(registry, registrySize, mTrustedRegistryAdministrator));
        }
        mStorage = nullptr;
        mServer = nullptr;
        mCurrentBlock = nullptr;
        try {
        mReady = false;
        CLog::open(false);
        mRunning = true;
        mStopped = false;
        mHostName = hostname;
        mDifficulty = difficulty;
        mNetPort = hostPort;
        mStorage = storage::createStorage(storageType); // initialize storage
        mServer = new net::CServer(this, mNetPort);
        auto block = std::make_unique<CBlock>(nullptr);
        block->mine(mDifficulty);
        mChain.push_back(block.get());
        mCurrentBlock = block.release();
        load();
        mServer->start();
        mReady = true;
        } catch (...) {
            delete mServer;
            if (mStorage) mStorage->dispose();
            for (auto block : mChain) delete block;
            mChain.clear();
            throw;
        }
    }

    CChain::CChain(const std::string &hostname, uint32_t hostPort, bool newChain, const std::string &connectToNode, int difficulty, storage::E_STORAGE_TYPE storageType, uint32_t connectPort) : CChain(hostname, hostPort, difficulty, storageType)
    {
        if (!newChain)
        {
            if (connectToNode.empty())
                throw std::runtime_error("When not creating a new chain, you must specify 'connectToNode'.");
            net::CClient *client = connectNewClient(connectToNode, connectPort);
            while (!client->isReady())
            {
                if (client->isStopped())
                    throw std::runtime_error("Initial synchronization failed.");
                usleep(1000);
            }
            mReady = true;
            mLog.writeLine("Chain ready!");
        }
    }

    CChain::~CChain()
    {
        stop();
        for (auto client : mClients)
            delete client;
        mClients.clear();
        delete mServer;
        mStorage->dispose();
        for (std::vector<CBlock *>::iterator it = mChain.begin(); it != mChain.end(); ++it)
        {
            delete (*it);
        }
        mChain.clear();
        CLog::close();
        mRunning = false;
        mLog.writeLine("Cleanup completed.");
    }

    void CChain::appendToCurrentBlock(uint8_t *data, uint32_t size)
    {
        std::lock_guard<std::recursive_mutex> guard(Mutex);
        if (mTrustedSigners || !mTrustedSigningPublicKey.empty())
        {
            if (mCurrentBlock->getDataSize())
                throw std::runtime_error("Signed data must be supplied as one complete envelope per block.");
            auto signedData = CSignedData::fromBinary(data, size);
            if (!(mTrustedSigners ? mTrustedSigners->verify(signedData) : signedData.verify(mTrustedSigningPublicKey)))
                throw std::runtime_error("Data signature does not match the trusted signer.");
        }
        mCurrentBlock->appendData(data, size);
    }

    void CChain::nextBlock(bool save, bool distribute)
    {
        std::lock_guard<std::recursive_mutex> guard(Mutex);
        if (!isValid()) throw std::runtime_error("Existing chain integrity check failed.");
        if (!hasValidSignature(mCurrentBlock))
            throw std::runtime_error("Current block requires a valid trusted signature.");
        mCurrentBlock->calculateHash();
        mCurrentBlock->mine(mDifficulty);
        if (save)
            mStorage->save(mCurrentBlock, mChain.size());
        CBlock *block = new CBlock(mCurrentBlock);
        mChain.push_back(block);
        block->mine(mDifficulty);

        if (distribute)
            distributeBlock(mCurrentBlock);
        mCurrentBlock = block;

        if (!isValid())
            throw std::runtime_error("Chain has been broken!");
    }

    void CChain::distributeBlock(CBlock *block)
    {
        std::lock_guard<std::recursive_mutex> guard(Mutex);
        for (std::vector<net::CClient *>::iterator it = mClients.begin(); it != mClients.end(); ++it)
        {
            (*it)->sendBlock(block);
        }
    }

    CBlock *CChain::getCurrentBlock()
    {
        std::lock_guard<std::recursive_mutex> guard(Mutex);
        return mCurrentBlock;
    }

    CBlock *CChain::getGenesisBlock()
    {
        std::lock_guard<std::recursive_mutex> guard(Mutex);
        if (mChain.empty())
            return 0;
        return mChain[0];
    }

    void CChain::load()
    {
        std::lock_guard<std::recursive_mutex> guard(Mutex);
        mStorage->loadChain(&mChain);
        mCurrentBlock = mChain.back();
        if (!validateBlocks(mChain) || !mCurrentBlock->isValid() || !mCurrentBlock->isDifficulty(mDifficulty) ||
            (mTrustedSigners && (mChain.size() > 1 || mCurrentBlock->getDataSize()) && !hasValidSignature(mCurrentBlock)))
            throw std::runtime_error("Invalid stored chain.");
        // A persisted tip is finalized, including a one-block chain.
        if (mCurrentBlock->getDataSize() || mChain.size() > 1)
        {
            mCurrentBlock = new CBlock(mCurrentBlock);
            mCurrentBlock->mine(mDifficulty);
            mChain.push_back(mCurrentBlock);
        }
    }

    std::vector<CBlock *> *CChain::getChainPtr()
    {
        return &mChain;
    }

    size_t CChain::getBlockCount()
    {
        std::lock_guard<std::recursive_mutex> guard(Mutex);
        return mChain.size();
    }

    bool CChain::isValid()
    {
        std::lock_guard<std::recursive_mutex> guard(Mutex);
        return validateBlocks(mChain);
    }

    void CChain::stop()
    {
        mRunning = false;
        mServer->stop();
        for (auto client : mClients)
            client->stop();
        mStopped = true;
    }

    bool CChain::isRunning()
    {
        return !mStopped;
    }

    std::string CChain::getHostName()
    {
        return mHostName;
    }

    uint32_t CChain::getNetPort()
    {
        return mNetPort;
    }

    net::CClient *CChain::connectNewClient(const std::string &hostname, uint32_t port, bool child)
    {
        std::lock_guard<std::recursive_mutex> guard(Mutex);
        net::CClient *client = new net::CClient(this, hostname, port, child);
        mClients.push_back(client);
        mLog.writeLine("Connect Client: " + hostname + ":" + std::to_string(port));
        client->start();
        return client;
    }

    std::vector<net::CClient *> *CChain::getClientsPtr()
    {
        return &mClients;
    }

    bool CChain::isReady()
    {
        return mReady;
    }

    void CChain::insertBlock(CBlock *block)
    {
        std::lock_guard<std::recursive_mutex> guard(Mutex);
        if (mChain.empty())
            mCurrentBlock = block;
        mChain.insert(mChain.begin(), block);
    }

    void CChain::pushBlock(CBlock *block)
    {
        std::lock_guard<std::recursive_mutex> guard(Mutex);
        if (!mChain.empty())
        {
            block->setPrevBlock(mCurrentBlock);
        }
        mChain.push_back(block);
        mCurrentBlock = block;
    }

    void CChain::clear()
    {
        std::lock_guard<std::recursive_mutex> guard(Mutex);
        for (std::vector<CBlock *>::iterator it = mChain.begin(); it != mChain.end(); ++it)
        {
            delete (*it);
        }
        mChain.clear();
        mCurrentBlock = nullptr;
    }

    bool CChain::hasHash(uint8_t *hash, uint32_t depth)
    {
        std::lock_guard<std::recursive_mutex> guard(Mutex);
        uint32_t c = 0;
        CBlock *cur = mCurrentBlock;
        do
        {
            if (memcmp(cur->getHash(), hash, SHA256_DIGEST_LENGTH) == 0)
                return true;
            c++;
        } while ((cur = cur->getPrevBlock()) && (depth == 0 || c <= depth));
        return false;
    }
    bool CChain::validateBlocks(const std::vector<CBlock *> &blocks)
    {
        if (blocks.empty())
            return false;
        CBlock *previous = nullptr;
        for (size_t i = 0; i < blocks.size(); ++i)
        {
            auto block = blocks[i];
            if (block->getPrevBlock() != previous)
                return false;
            if (previous)
            {
                if (memcmp(block->getPrevHash(), previous->getHash(), SHA256_DIGEST_LENGTH))
                    return false;
            }
            else if (block->hasPrevHash())
                return false;
            // The last block is the mutable working block; all finalized blocks must pass both checks.
            if (i + 1 < blocks.size() && (!block->isValid() || !block->isDifficulty(mDifficulty) || !hasValidSignature(block)))
                return false;
            previous = block;
        }
        return true;
    }
    void CChain::replaceChain(std::vector<CBlock *> &blocks)
    {
        std::lock_guard<std::recursive_mutex> guard(Mutex);
        if (!validateBlocks(blocks) || !blocks.back()->isValid() || !blocks.back()->isDifficulty(mDifficulty))
            throw std::runtime_error("Invalid synchronized chain.");
        clear();
        mChain.swap(blocks);
        mCurrentBlock = mChain.back();
        // Persist finalized blocks; the last transferred block is the working block.
        for (size_t i = 0; i + 1 < mChain.size(); ++i)
            mStorage->save(mChain[i], i + 1);
    }
    bool CChain::acceptBlock(net::CPacket *packet)
    {
        std::lock_guard<std::recursive_mutex> guard(Mutex);
        if (!isValid()) return false;
        if (!mCurrentBlock || hasHash(packet->mHash, 0) || mCurrentBlock->getDataSize())
            return false;
        auto previous = mCurrentBlock->getPrevBlock();
        if (memcmp(packet->mPrevHash, mCurrentBlock->getPrevHash(), SHA256_DIGEST_LENGTH))
            return false;
        std::unique_ptr<CBlock> block(new CBlock(previous, packet->mHash));
        block->setCreatedTS(packet->mCreatedTS);
        block->setNonce(packet->mNonce);
        block->appendData(packet->mData, packet->mDataSize);
        if (!block->isValid() || !block->isDifficulty(mDifficulty) || !hasValidSignature(block.get()))
            return false;
        delete mCurrentBlock;
        mChain.pop_back();
        mCurrentBlock = block.release();
        mChain.push_back(mCurrentBlock);
        mStorage->save(mCurrentBlock, mChain.size());
        auto finalized = mCurrentBlock;
        mCurrentBlock = new CBlock(finalized);
        mCurrentBlock->mine(mDifficulty);
        mChain.push_back(mCurrentBlock);
        distributeBlock(finalized);
        return true;
    }

    bool CChain::hasValidSignature(CBlock *block) const
    {
        if (!mTrustedSigners && mTrustedSigningPublicKey.empty())
            return true;
        try
        {
            return mTrustedSigners ? mTrustedSigners->verify(block->getSignedData()) : block->verifySignedData(mTrustedSigningPublicKey);
        }
        catch (const std::exception &)
        {
            return false;
        }
    }

    void CChain::requireSignedData(const std::string &trustedPublicKeyPem)
    {
        std::lock_guard<std::recursive_mutex> guard(Mutex);
        if (mTrustedSigners)
            throw std::runtime_error("Cannot downgrade an administrator-managed signer registry.");
        if (trustedPublicKeyPem.empty())
            throw std::invalid_argument("Trusted public key is required.");
        if (!mTrustedSigningPublicKey.empty())
        {
            if (mTrustedSigningPublicKey == trustedPublicKeyPem)
                return;
            throw std::runtime_error("Trusted signer policy is already pinned.");
        }
        CSignedData::validatePublicKey(trustedPublicKeyPem);
        for (size_t i = 0; i + 1 < mChain.size(); ++i)
        {
            if (!mChain[i]->verifySignedData(trustedPublicKeyPem))
                throw std::runtime_error("Existing finalized block does not match trusted signer.");
        }
        if (mCurrentBlock->getDataSize() && !mCurrentBlock->verifySignedData(trustedPublicKeyPem))
            throw std::runtime_error("Current data does not match trusted signer.");
        mTrustedSigningPublicKey = trustedPublicKeyPem;
    }

    void CChain::requireTrustedSigners(const uint8_t* bytes, uint32_t size, const std::string& administratorPublicKeyPem)
    {
        auto admin = CSignedData::normalizePublicKey(administratorPublicKeyPem);
        auto candidate = std::make_unique<CTrustedSigners>(CTrustedSigners::fromBinary(bytes, size, admin));
        std::lock_guard<std::recursive_mutex> guard(Mutex);
        if (mTrustedSigners) {
            if (mTrustedRegistryAdministrator != admin)
                throw std::runtime_error("Pinned registry administrator cannot change.");
            mTrustedSigners->validateSuccessor(*candidate);
        }
        for (size_t i = 0; i < mChain.size(); ++i) {
            bool finalized = i + 1 < mChain.size();
            if (finalized || mChain[i]->getDataSize()) {
                if (!candidate->verify(mChain[i]->getSignedData()))
                    throw std::runtime_error("Existing block is not signed by its registered signer ID/key.");
            }
        }
        mTrustedRegistryAdministrator = std::move(admin);
        mTrustedSigners = std::move(candidate);
        mTrustedSigningPublicKey.clear();
    }

}