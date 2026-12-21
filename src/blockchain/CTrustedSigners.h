/*---------------------------------------------------------------------------------------------
 *  Copyright (c) by Solusek Systems. All rights reserved.
 *--------------------------------------------------------------------------------------------*/

#ifndef BLOCKCHAIN_C_TRUSTED_SIGNERS_H
#define BLOCKCHAIN_C_TRUSTED_SIGNERS_H
#include "CSignedData.h"
#include <array>
#include <map>
#include <string>
#include <vector>

namespace blockchain
{
    // Immutable administrator-signed registry. Contains public keys only.
    class CTrustedSigners
    {
    public:
        static CTrustedSigners fromBinary(const uint8_t *bytes, uint32_t size,
                                          const std::string &trustedAdministratorPublicKeyPem);
        bool verify(const CSignedData &data) const;
        // Throws if registry identity changes, a prior ID/key is removed/rebound, or revision rolls back.
        void validateSuccessor(const CTrustedSigners &next) const;
        uint64_t getRevision() const noexcept { return mRevision; }
        size_t getSignerCount() const noexcept { return mKeys.size(); }

    private:
        std::array<uint8_t, 32> mRegistryId{};
        uint64_t mRevision = 0;
        std::map<std::string, std::string> mKeys;
        std::vector<uint8_t> mPayload;
    };
}
#endif
