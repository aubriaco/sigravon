/*---------------------------------------------------------------------------------------------
 *  Copyright (c) by Solusek Systems. All rights reserved.
 *--------------------------------------------------------------------------------------------*/

#ifndef BLOCKCHAIN_C_SIGNED_DATA_H
#define BLOCKCHAIN_C_SIGNED_DATA_H
#include <cstdint>
#include <string>
#include <vector>
#include <utility>

namespace blockchain
{
    // Owns serialized bytes. Never persist a C++ object, vector, or pointer value.
    // Fixed network-order header + key ID + readable payload + DER signature.
    class CSignedData
    {
    public:
        static constexpr uint32_t MaxSize = 16u * 1024u * 1024u;
        static constexpr uint32_t MaxKeyIdSize = 1024;
        static CSignedData sign(const uint8_t *payload, uint32_t size,
                                const std::string &keyId, const std::string &privateKeyPem,
                                const std::string &password = {});
        static CSignedData fromBinary(const uint8_t *data, uint32_t size);
        static std::string normalizePublicKey(const std::string& publicKeyPem);
        static void validatePublicKey(const std::string &publicKeyPem);
        bool verify(const std::string &trustedPublicKeyPem) const;
        const uint8_t *getData() const noexcept { return mBytes.data(); }
        uint32_t getSize() const noexcept { return static_cast<uint32_t>(mBytes.size()); }
        const uint8_t *getPayload() const noexcept;
        uint32_t getPayloadSize() const noexcept;
        std::string getKeyId() const;

    private:
        explicit CSignedData(std::vector<uint8_t> bytes) : mBytes(std::move(bytes)) {}
        std::vector<uint8_t> mBytes;
    };
}
#endif
