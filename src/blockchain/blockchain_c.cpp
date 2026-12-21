/*---------------------------------------------------------------------------------------------
 *  Copyright (c) by Solusek Systems. All rights reserved.
 *--------------------------------------------------------------------------------------------*/

#include "blockchain_c.h"
#include "CChain.h"
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <sstream>
#include <locale>
#include <stdexcept>

struct bc_chain
{
    std::unique_ptr<blockchain::CChain> value;
    std::mutex calls;
};
namespace
{
    thread_local char errorText[1024] = {};
    template <class F>
    int32_t protect(F action) noexcept
    {
        errorText[0] = 0;
        try
        {
            action();
            return 0;
        }
        catch (const std::exception &e)
        {
            std::snprintf(errorText, sizeof(errorText), "%s", e.what());
        }
        catch (...)
        {
            std::snprintf(errorText, sizeof(errorText), "%s", "Unknown native exception.");
        }
        return -1;
    }
    void require(bool condition, const char *error)
    {
        if (!condition)
            throw std::invalid_argument(error);
    }
    std::string hex(const uint8_t *bytes, uint32_t size)
    {
        const char digits[] = "0123456789abcdef";
        std::string result;
        result.reserve(static_cast<size_t>(size) * 2);
        for (uint32_t i = 0; i < size; ++i)
        {
            result += digits[bytes[i] >> 4];
            result += digits[bytes[i] & 15];
        }
        return result;
    }
}
extern "C"
{
    const char *bc_last_error(void) { return errorText; }
    void bc_free_string(char *value) { delete[] value; }
    int32_t bc_create(const char *host, uint16_t port, int32_t difficulty, int32_t storage, bc_chain **result)
    {
        if (result)
            *result = nullptr;
        return protect([&]
                       {
        require(result && host && *host, "Host and output handle are required.");
        require(difficulty >= 0 && difficulty <= 32, "Difficulty must be between 0 and 32 bytes.");
        require(storage == 0 || storage == 1, "Storage must be 0 or 1.");
        auto handle = std::make_unique<bc_chain>();
        handle->value = std::make_unique<blockchain::CChain>(host, port, difficulty,
            static_cast<blockchain::storage::E_STORAGE_TYPE>(storage));
        *result = handle.release(); });
    }
    int32_t bc_destroy(bc_chain *chain)
    {
        return protect([&]
                       { delete chain; });
    }
    int32_t bc_stop(bc_chain *chain)
    {
        return protect([&]
                       {
                           require(chain, "Chain handle is required.");
                           std::lock_guard<std::mutex> call(chain->calls);
                           chain->value->stop(); // Do not hold the chain mutex while joining workers.
                       });
    }
    int32_t bc_commit(bc_chain *chain, const uint8_t *data, uint32_t size)
    {
        return protect([&]
                       {
        require(chain, "Chain handle is required.");
        require(data || size == 0, "Payload is required when size is nonzero.");
        require(size <= 16u * 1024u * 1024u, "Payload exceeds 16 MiB.");
        std::lock_guard<std::mutex> call(chain->calls);
        std::lock_guard<std::recursive_mutex> lock(chain->value->Mutex);
        require(chain->value->isRunning(), "Chain is stopped.");
        chain->value->appendToCurrentBlock(const_cast<uint8_t*>(data), size);
        chain->value->nextBlock(); });
    }
    int32_t bc_block_count(bc_chain *chain, uint64_t *result)
    {
        if (result)
            *result = 0;
        return protect([&]
                       {
        require(chain && result, "Chain and output count are required.");
        std::lock_guard<std::mutex> call(chain->calls);
        *result = chain->value->getBlockCount(); });
    }
    int32_t bc_is_valid(bc_chain *chain, int32_t *result)
    {
        if (result)
            *result = 0;
        return protect([&]
                       {
        require(chain && result, "Chain and output flag are required.");
        std::lock_guard<std::mutex> call(chain->calls);
        *result = chain->value->isValid() ? 1 : 0; });
    }
    int32_t bc_read_block_json(bc_chain *chain, uint64_t index, char **result)
    {
        if (result)
            *result = nullptr;
        return protect([&]
                       {
        require(chain && result, "Chain and output string are required.");
        std::lock_guard<std::mutex> call(chain->calls);
        std::lock_guard<std::recursive_mutex> lock(chain->value->Mutex);
        const auto& blocks = *chain->value->getChainPtr();
        require(index < blocks.size(), "Block index is out of range.");
        auto block = blocks[static_cast<size_t>(index)];
        std::ostringstream json;
        json.imbue(std::locale::classic());
        json << "{\"index\":" << index << ",\"createdUnixSeconds\":" << static_cast<int64_t>(block->getCreatedTS())
             << ",\"nonce\":" << block->getNonce() << ",\"isFinalized\":" << (index + 1 < blocks.size() ? "true" : "false")
             << ",\"hash\":\"" << block->getHashStr() << "\",\"previousHash\":\"" << block->getPrevHashStr()
             << "\",\"dataHex\":\"" << hex(block->getData(), block->getDataSize()) << "\"}";
        auto text = json.str();
        auto copy = std::make_unique<char[]>(text.size() + 1);
        std::memcpy(copy.get(), text.c_str(), text.size() + 1);
        *result = copy.release(); });
    }
    int32_t bc_require_signed_data(bc_chain *chain, const char *public_key_pem)
    {
        return protect([&]
                       {
            require(chain && public_key_pem, "Chain and trusted public key are required.");
            std::lock_guard<std::mutex> call(chain->calls);
            chain->value->requireSignedData(public_key_pem); });
    }
    void bc_free_data(uint8_t *data) { delete[] data; }
    int32_t bc_read_block_data(bc_chain *chain, uint64_t index, uint8_t **result, uint32_t *size)
    {
        if (result)
            *result = nullptr;
        if (size)
            *size = 0;
        return protect([&]
                       {
            require(chain && result && size, "Chain and output pointers are required.");
            std::lock_guard<std::mutex> call(chain->calls);
            std::lock_guard<std::recursive_mutex> lock(chain->value->Mutex);
            const auto& blocks = *chain->value->getChainPtr();
            require(index < blocks.size(), "Block index is out of range.");
            auto block = blocks[static_cast<size_t>(index)];
            auto copy = std::make_unique<uint8_t[]>(block->getDataSize());
            if (block->getDataSize()) std::memcpy(copy.get(), block->getData(), block->getDataSize());
            *size = block->getDataSize(); *result = copy.release(); });
    }
    int32_t bc_require_trusted_signers(bc_chain* chain, const uint8_t* registry, uint32_t size,
                                     const char* administrator_public_key_pem)
    {
        return protect([&] {
            require(chain && registry && administrator_public_key_pem, "Chain, registry and administrator key are required.");
            std::lock_guard<std::mutex> call(chain->calls);
            chain->value->requireTrustedSigners(registry, size, administrator_public_key_pem);
        });
    }

    int32_t bc_create_trusted(const char* host, uint16_t port, int32_t difficulty, int32_t storage,
                             const uint8_t* registry, uint32_t size, const char* administrator_public_key_pem,
                             bc_chain** result)
    {
        if (result) *result = nullptr;
        return protect([&] {
            require(result && host && *host && registry && administrator_public_key_pem,
                    "Host, registry, administrator and output handle are required.");
            require(difficulty >= 0 && difficulty <= 32, "Difficulty must be between 0 and 32 bytes.");
            require(storage == 0 || storage == 1, "Storage must be 0 or 1.");
            auto handle = std::make_unique<bc_chain>();
            handle->value = std::make_unique<blockchain::CChain>(host, port, difficulty,
                static_cast<blockchain::storage::E_STORAGE_TYPE>(storage), registry, size, administrator_public_key_pem);
            *result = handle.release();
        });
    }

}
