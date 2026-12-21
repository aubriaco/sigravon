/*
 * Copyright 2023-2024 Alessandro Ubriaco. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").
 * You may not use this file except in the compliance with the License.
 * You may obtain a copy of the license in the file LICENSE.txt
 * in the source distribution.
 */
#include "CStorageLocal.h"
#include <sys/types.h>
#include <sys/stat.h>
#include <string.h>
#include <stdexcept>
#include <algorithm>
#include <memory>
#include <set>

namespace { struct FileCloser { void operator()(FILE* file) const noexcept { if (file) fclose(file); } }; }

namespace blockchain
{
    namespace storage
    {
        std::string CStorageLocal::mDefaultBasePath("data/");

        void CStorageLocal::setDefaultBasePath(const std::string &path)
        {
            mDefaultBasePath = path;
            if (path.size() > 1 && path[path.size() - 1] != '/')
                mDefaultBasePath.push_back('/');
        }

        CStorageLocal::CStorageLocal() : mLog("Storage"), mBasePath(mDefaultBasePath)
        {
            struct stat info;
            if (stat(mBasePath.c_str(), &info) != 0 || !(info.st_mode & S_IFDIR))
            {
                int status = mkdir(mBasePath.c_str(), S_IRWXU | S_IRWXG | S_IROTH | S_IXOTH); // create the directory
            }

            loadMetaData(); // attempt to load the metadata
        }

        CStorageLocal::~CStorageLocal()
        {
        }

        void CStorageLocal::loadChain(std::vector<CBlock*>* chain)
        {
            if (!mMetaData.count("LAST_BLOCK_HASH")) return;
            if (mMetaData["LAST_BLOCK_HASH"].size() != SHA256_DIGEST_LENGTH ||
                !mMetaData.count("BLOCK_COUNT") || mMetaData["BLOCK_COUNT"].size() != sizeof(uint64_t))
                throw std::runtime_error("Invalid chain metadata lengths.");
            uint64_t expected = 0;
            memcpy(&expected, mMetaData["BLOCK_COUNT"].data(), sizeof(expected));
            if (!expected) throw std::runtime_error("Invalid stored block count.");
            for (auto old : *chain) delete old;
            chain->clear();
            auto owned = std::make_unique<CBlock>(nullptr, mMetaData["LAST_BLOCK_HASH"].data());
            load(owned.get());
            chain->push_back(owned.get());
            CBlock* current = owned.release();
            std::set<std::string> seen{current->getHashStr()};
            while (current->hasPrevHash()) {
                if (chain->size() >= expected) throw std::runtime_error("Stored chain exceeds declared block count.");
                owned = std::make_unique<CBlock>(nullptr, current->getPrevHash());
                if (!seen.insert(owned->getHashStr()).second) throw std::runtime_error("Cycle in stored chain.");
                load(owned.get());
                chain->insert(chain->begin(), owned.get());
                current->setPrevBlock(owned.get());
                current = owned.release();
            }
            if (chain->size() != expected) throw std::runtime_error("Manifest: Chain size does not match BLOCK_COUNT.");
        }

        void CStorageLocal::load(CBlock *block)
        {
            std::string path(mBasePath + block->getHashStr());
            std::unique_ptr<FILE, FileCloser> file(fopen(path.c_str(), "rb"));
            if (file)
            {
                size_t r;
                uint32_t version = 0;
                r = fread(&version, sizeof(uint32_t), 1, file.get());
                if (r != 1)
                    throw std::runtime_error("Could not read version.");

                if (version != Version) throw std::runtime_error("Unsupported stored block version.");

                uint8_t hash[SHA256_DIGEST_LENGTH];
                r = fread(hash, sizeof(uint8_t), SHA256_DIGEST_LENGTH, file.get());
                if (r != SHA256_DIGEST_LENGTH)
                    throw std::runtime_error("Could not read hash.");

                if (memcmp(hash, block->getHash(), SHA256_DIGEST_LENGTH))
                    throw std::runtime_error("Stored block header hash does not match filename.");

                uint8_t prevHash[SHA256_DIGEST_LENGTH];
                r = fread(prevHash, sizeof(uint8_t), SHA256_DIGEST_LENGTH, file.get());
                if (r != SHA256_DIGEST_LENGTH)
                    throw std::runtime_error("Could not read prevHash.");

                block->setPrevHash(prevHash);

                time_t createdTS = 0;
                r = fread(&createdTS, sizeof(time_t), 1, file.get());
                if (r != 1)
                    throw std::runtime_error("Could not read createdTS.");

                block->setCreatedTS(createdTS);

                uint32_t nonce = 0;
                r = fread(&nonce, sizeof(uint32_t), 1, file.get());
                if (r != 1)
                    throw std::runtime_error("Could not read nonce.");

                block->setNonce(nonce);

                uint32_t dataSize = 0;
                r = fread(&dataSize, sizeof(uint32_t), 1, file.get());
                if (r != 1)
                    throw std::runtime_error("Could not read dataSize.");

                if (dataSize > 16 * 1024 * 1024)
                    throw std::runtime_error("Block exceeds size limit.");
                auto data = std::make_unique<uint8_t[]>(dataSize);
                uint8_t *ptr = data.get();
                for (uint32_t n = 0; n < dataSize; n += mChunkSize)
                {
                    auto wanted = std::min(mChunkSize, dataSize - n);
                    r = fread(ptr, sizeof(uint8_t), wanted, file.get());
                    if (r != wanted)
                        throw std::runtime_error("Could not read data chunk.");
                    ptr += r;
                }

                block->setAllocatedData(data.release(), dataSize);

                if (fgetc(file.get()) != EOF || ferror(file.get()))
                    throw std::runtime_error("Trailing bytes or read failure in stored block.");
                if (!block->isValid()) throw std::runtime_error("Stored block hash verification failed.");
            }
            else
                throw std::runtime_error("Block file not found.");
        }

        void CStorageLocal::save(CBlock *block, uint64_t blockCount)
        {
            std::string path(mBasePath + block->getHashStr());
            FILE *file = fopen(path.c_str(), "wb");
            if (file)
            {
                fwrite(&Version, sizeof(uint32_t), 1, file);
                fwrite(block->getHash(), sizeof(uint8_t), SHA256_DIGEST_LENGTH, file);
                fwrite(block->getPrevHash(), sizeof(uint8_t), SHA256_DIGEST_LENGTH, file);
                time_t createdTS = block->getCreatedTS();
                fwrite(&createdTS, sizeof(time_t), 1, file);
                uint32_t nonce = block->getNonce();
                fwrite(&nonce, sizeof(uint32_t), 1, file);
                uint32_t dataSize = block->getDataSize();
                fwrite(&dataSize, sizeof(uint32_t), 1, file);
                fwrite(block->getData(), sizeof(uint8_t), dataSize, file);
                fclose(file);

                mMetaData["LAST_BLOCK_HASH"] = std::basic_string<uint8_t>((uint8_t *)block->getHash(), SHA256_DIGEST_LENGTH);
                mMetaData["LAST_BLOCK_HASH_STR"] = std::basic_string<uint8_t>((uint8_t *)block->getHashStr().data(), block->getHashStr().size());
                mMetaData["BLOCK_COUNT"] = std::basic_string<uint8_t>((uint8_t *)&blockCount, sizeof(uint64_t));
                saveMetaData();
            }
        }

        void CStorageLocal::loadMetaData()
        {
            std::string metaDataFn(mBasePath + "metadata");
            std::unique_ptr<FILE, FileCloser> file(fopen(metaDataFn.c_str(), "rb"));
            if (file)
            {
                decltype(mMetaData) parsed;
                size_t r = 0;

                uint32_t version = 0;
                r = fread(&version, sizeof(uint32_t), 1, file.get());
                if (r != 1)
                    throw std::runtime_error("Could not read version.");

                if (version != Version) throw std::runtime_error("Unsupported metadata version.");

                uint64_t varCount = 0;
                r = fread(&varCount, sizeof(uint64_t), 1, file.get());
                if (r != 1)
                    throw std::runtime_error("Could not read varCount.");

                if (varCount > 128) throw std::runtime_error("Invalid metadata field count.");
                for (uint64_t n = 0; n < varCount; n++)
                {

                    uint32_t varSize = 0;
                    r = fread(&varSize, sizeof(uint32_t), 1, file.get());
                    if (r != 1)
                        throw std::runtime_error("Could not read varSize.");

                    if (!varSize || varSize > 1024) throw std::runtime_error("Invalid metadata name size.");
                    std::string varName;
                    varName.resize(varSize);

                    r = fread((void *)varName.data(), sizeof(char), varSize, file.get());
                    if (r != varSize)
                        throw std::runtime_error("Could not read varName.");

                    uint32_t valSize = 0;
                    r = fread(&valSize, sizeof(uint32_t), 1, file.get());
                    if (r != 1)
                        throw std::runtime_error("Could not read valSize.");

                    if (valSize > 1024 * 1024) throw std::runtime_error("Invalid metadata value size.");
                    std::basic_string<uint8_t> varVal;
                    if (valSize != 0)
                    {
                        varVal.resize(valSize);

                        r = fread((void *)varVal.data(), sizeof(uint8_t), valSize, file.get());
                        if (r != valSize)
                            throw std::runtime_error("Could not read varVal.");
                    }

                    if (!parsed.emplace(varName, varVal).second) throw std::runtime_error("Duplicate metadata field.");
                }

                if (fgetc(file.get()) != EOF || ferror(file.get())) throw std::runtime_error("Trailing bytes or read failure in metadata.");
                mMetaData.swap(parsed);
            }
        }

        void CStorageLocal::saveMetaData()
        {
            std::string metaDataFn(mBasePath + "metadata");
            FILE *file = fopen(metaDataFn.c_str(), "wb");
            if (file)
            {
                fwrite(&Version, sizeof(uint32_t), 1, file);
                uint64_t varCount = mMetaData.size();
                fwrite(&varCount, sizeof(uint64_t), 1, file);
                if (varCount != 0)
                {
                    for (std::map<std::string, std::basic_string<uint8_t>>::iterator it = mMetaData.begin(); it != mMetaData.end(); ++it)
                    {
                        std::string varName(it->first);
                        uint32_t varSize = varName.size();
                        if (varSize == 0)
                            continue;
                        fwrite(&varSize, sizeof(uint32_t), 1, file);
                        fwrite(varName.c_str(), sizeof(char), varName.size(), file);
                        std::basic_string<uint8_t> varVal(it->second);
                        uint32_t valSize = varVal.size();
                        fwrite(&valSize, sizeof(uint32_t), 1, file);
                        if (valSize != 0)
                            fwrite(varVal.c_str(), sizeof(uint8_t), varVal.size(), file);
                    }
                }
                fclose(file);
            }
        }

        void CStorageLocal::dispose()
        {
            delete this;
        }
    }
}
