/*---------------------------------------------------------------------------------------------
 *  Copyright (c) by Solusek Systems. All rights reserved.
 *--------------------------------------------------------------------------------------------*/

#include "CTrustedSigners.h"
#include <algorithm>
#include <cstring>
#include <stdexcept>
namespace blockchain
{
    namespace
    {
        void require(bool condition, const char *message)
        {
            if (!condition)
                throw std::runtime_error(message);
        }
        class Reader
        {
            const uint8_t *mBytes;
            size_t mSize, mOffset = 0;

        public:
            Reader(const uint8_t *bytes, size_t size) : mBytes(bytes), mSize(size) {}
            const uint8_t *take(size_t n)
            {
                require(n <= mSize - mOffset, "Truncated trusted-signer registry.");
                auto p = mBytes + mOffset;
                mOffset += n;
                return p;
            }
            uint32_t u32()
            {
                auto p = take(4);
                return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3];
            }
            uint64_t u64()
            {
                auto hi = u32();
                return (uint64_t(hi) << 32) | u32();
            }
            bool done() const { return mOffset == mSize; }
        };
    }
    CTrustedSigners CTrustedSigners::fromBinary(const uint8_t *bytes, uint32_t size, const std::string &administratorPublicKeyPem)
    {
        CSignedData::validatePublicKey(administratorPublicKeyPem);
        auto envelope = CSignedData::fromBinary(bytes, size);
        require(envelope.getKeyId() == "blockchain-trust-registry-v1", "Wrong registry signature domain.");
        require(envelope.verify(administratorPublicKeyPem), "Registry is not signed by the trusted administrator.");
        Reader r(envelope.getPayload(), envelope.getPayloadSize());
        require(std::memcmp(r.take(8), "BCTR\0\1\0\0", 8) == 0, "Unknown trusted-signer registry format.");
        CTrustedSigners registry;
        auto id = r.take(32);
        std::copy(id, id + 32, registry.mRegistryId.begin());
        registry.mRevision = r.u64();
        require(registry.mRevision > 0, "Registry revision must be positive.");
        auto count = r.u32();
        require(count <= 1024, "Registry exceeds 1024 signers.");
        for (uint32_t i = 0; i < count; ++i)
        {
            auto idSize = r.u32(), pemSize = r.u32();
            require(idSize > 0 && idSize <= CSignedData::MaxKeyIdSize && pemSize > 0 && pemSize <= 16384,
                    "Invalid signer ID or public key length.");
            auto idBytes = r.take(idSize);
            std::string keyId(reinterpret_cast<const char *>(idBytes), idSize);
            auto pemBytes = r.take(pemSize);
            std::string pem(reinterpret_cast<const char *>(pemBytes), pemSize);
            require(keyId != "blockchain-trust-registry-v1", "Reserved signer ID.");
            auto normalized = CSignedData::normalizePublicKey(pem);
            require(registry.mKeys.emplace(keyId, std::move(normalized)).second, "Duplicate signer ID.");
        }
        require(r.done(), "Trailing bytes in trusted-signer registry.");
        registry.mPayload.assign(envelope.getPayload(), envelope.getPayload() + envelope.getPayloadSize());
        return registry;
    }
    bool CTrustedSigners::verify(const CSignedData &data) const
    {
        auto key = mKeys.find(data.getKeyId());
        return key != mKeys.end() && data.verify(key->second);
    }
    void CTrustedSigners::validateSuccessor(const CTrustedSigners &next) const
    {
        require(mRegistryId == next.mRegistryId, "Trusted registry identity cannot change.");
        require(next.mRevision >= mRevision, "Trusted registry revision cannot roll back.");
        if (next.mRevision == mRevision)
        {
            require(mPayload == next.mPayload, "Conflicting content at the same registry revision.");
            return;
        }
        for (const auto &key : mKeys)
        {
            auto found = next.mKeys.find(key.first);
            require(found != next.mKeys.end() && found->second == key.second,
                    "Existing signer IDs cannot be removed or assigned to another key.");
        }
    }
}
