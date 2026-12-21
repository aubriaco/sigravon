/*---------------------------------------------------------------------------------------------
 *  Copyright (c) by Solusek Systems. All rights reserved.
 *--------------------------------------------------------------------------------------------*/

#include "CSignedData.h"
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/objects.h>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <limits>
#include <climits>

namespace blockchain
{
    namespace
    {
        constexpr size_t HeaderSize = 16;
        constexpr uint32_t MaxSignatureSize = 72; // ASN.1 DER ECDSA P-256 signature.
        using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
        using Bio = std::unique_ptr<BIO, decltype(&BIO_free)>;
        using Context = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
        void require(bool ok, const char *error)
        {
            if (!ok)
                throw std::runtime_error(error);
        }
        uint32_t read32(const uint8_t *p)
        {
            return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3];
        }
        void append32(std::vector<uint8_t> &out, uint32_t n)
        {
            out.push_back(n >> 24);
            out.push_back(n >> 16);
            out.push_back(n >> 8);
            out.push_back(n);
        }
        int passwordCallback(char *buf, int size, int, void *user)
        {
            const auto &password = *static_cast<const std::string *>(user);
            if (size <= 0 || password.size() >= static_cast<size_t>(size))
                return 0;
            std::memcpy(buf, password.data(), password.size());
            return static_cast<int>(password.size());
        }
        Key loadKey(const std::string &pem, bool signing, const std::string &password = {})
        {
            require(!pem.empty() && pem.size() <= INT_MAX, "Invalid PEM key size.");
            Bio bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), BIO_free);
            require(bool(bio), "Could not allocate key reader.");
            Key key(signing ? PEM_read_bio_PrivateKey(bio.get(), nullptr, passwordCallback, const_cast<std::string *>(&password))
                            : PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr),
                    EVP_PKEY_free);
            require(bool(key), "Could not read PEM key (or private-key password is incorrect).");
            char group[80] = {};
            size_t length = 0;
            require(EVP_PKEY_is_a(key.get(), "EC") == 1 &&
                        EVP_PKEY_get_group_name(key.get(), group, sizeof(group), &length) == 1 &&
                        OBJ_txt2nid(group) == NID_X9_62_prime256v1,
                    "An ECDSA P-256 key is required.");
            return key;
        }
    }
    CSignedData CSignedData::sign(const uint8_t *payload, uint32_t size,
                                  const std::string &keyId, const std::string &privateKeyPem,
                                  const std::string &password)
    {
        require(payload || size == 0, "Payload pointer is null.");
        require(!keyId.empty() && keyId.size() <= MaxKeyIdSize, "Key ID must contain 1 to 1024 bytes.");
        require(uint64_t(HeaderSize) + keyId.size() + size + 4 + MaxSignatureSize <= MaxSize,
                "Signed payload exceeds block size limit.");
        std::vector<uint8_t> bytes = {'B', 'C', 'S', 'D', 0, 1, 0, 1}; // version=1, ECDSA-P256-SHA256=1.
        append32(bytes, static_cast<uint32_t>(keyId.size()));
        append32(bytes, size);
        bytes.insert(bytes.end(), keyId.begin(), keyId.end());
        if (size)
            bytes.insert(bytes.end(), payload, payload + size);
        auto key = loadKey(privateKeyPem, true, password);
        Context ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        require(bool(ctx) && EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, key.get()) == 1,
                "Could not initialize signature.");
        require(EVP_DigestSignUpdate(ctx.get(), bytes.data(), bytes.size()) == 1, "Could not hash signed data.");
        size_t signatureSize = 0;
        require(EVP_DigestSignFinal(ctx.get(), nullptr, &signatureSize) == 1 && signatureSize <= MaxSignatureSize,
                "Could not determine signature size.");
        std::vector<uint8_t> signature(signatureSize);
        require(EVP_DigestSignFinal(ctx.get(), signature.data(), &signatureSize) == 1, "Could not sign data.");
        signature.resize(signatureSize);
        append32(bytes, static_cast<uint32_t>(signatureSize));
        bytes.insert(bytes.end(), signature.begin(), signature.end());
        return CSignedData(std::move(bytes));
    }
    CSignedData CSignedData::fromBinary(const uint8_t *data, uint32_t size)
    {
        require(data && size >= HeaderSize + 4 && size <= MaxSize, "Invalid signed-data size.");
        require(std::memcmp(data, "BCSD\0\1\0\1", 8) == 0, "Unknown signed-data format, version or algorithm.");
        uint32_t keySize = read32(data + 8), payloadSize = read32(data + 12);
        require(keySize > 0 && keySize <= MaxKeyIdSize, "Invalid key ID size.");
        uint64_t prefix = HeaderSize + uint64_t(keySize) + payloadSize;
        require(prefix + 4 <= size, "Truncated signed data.");
        uint32_t signatureSize = read32(data + prefix);
        require(signatureSize > 0 && signatureSize <= MaxSignatureSize && prefix + 4 + signatureSize == size,
                "Invalid signature size or trailing bytes.");
        return CSignedData(std::vector<uint8_t>(data, data + size));
    }
    void CSignedData::validatePublicKey(const std::string &publicKeyPem)
    {
        auto key = loadKey(publicKeyPem, false);
        std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(
            EVP_PKEY_CTX_new(key.get(), nullptr), EVP_PKEY_CTX_free);
        require(bool(ctx) && EVP_PKEY_public_check(ctx.get()) == 1, "Invalid P-256 public key.");
    }
    std::string CSignedData::normalizePublicKey(const std::string& publicKeyPem)
    {
        validatePublicKey(publicKeyPem);
        auto key = loadKey(publicKeyPem, false);
        Bio output(BIO_new(BIO_s_mem()), BIO_free);
        require(bool(output) && PEM_write_bio_PUBKEY(output.get(), key.get()) == 1, "Could not encode public key.");
        char* data = nullptr;
        auto size = BIO_get_mem_data(output.get(), &data);
        require(size > 0, "Could not encode public key.");
        return std::string(data, static_cast<size_t>(size));
    }
    bool CSignedData::verify(const std::string &trustedPublicKeyPem) const
    {
        auto key = loadKey(trustedPublicKeyPem, false);
        size_t prefix = HeaderSize + read32(mBytes.data() + 8) + uint64_t(getPayloadSize());
        uint32_t signatureSize = read32(mBytes.data() + prefix);
        Context ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        require(bool(ctx) && EVP_DigestVerifyInit(ctx.get(), nullptr, EVP_sha256(), nullptr, key.get()) == 1,
                "Could not initialize signature verification.");
        require(EVP_DigestVerifyUpdate(ctx.get(), mBytes.data(), prefix) == 1, "Could not hash signed data.");
        return EVP_DigestVerifyFinal(ctx.get(), mBytes.data() + prefix + 4, signatureSize) == 1;
    }
    const uint8_t *CSignedData::getPayload() const noexcept { return mBytes.data() + HeaderSize + read32(mBytes.data() + 8); }
    uint32_t CSignedData::getPayloadSize() const noexcept { return read32(mBytes.data() + 12); }
    std::string CSignedData::getKeyId() const
    {
        return std::string(reinterpret_cast<const char *>(mBytes.data() + HeaderSize), read32(mBytes.data() + 8));
    }
}
