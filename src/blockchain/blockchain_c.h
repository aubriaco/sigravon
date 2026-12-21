/*---------------------------------------------------------------------------------------------
 *  Copyright (c) by Solusek Systems. All rights reserved.
 *--------------------------------------------------------------------------------------------*/

/* C ABI for libblockchain. Strings are UTF-8. */
#ifndef BLOCKCHAIN_C_H
#define BLOCKCHAIN_C_H
#include <stdint.h>
#if defined(_WIN32)
#if defined(BLOCKCHAIN_BUILDING_LIBRARY)
#define BC_API __declspec(dllexport)
#else
#define BC_API __declspec(dllimport)
#endif
#else
#define BC_API __attribute__((visibility("default")))
#endif
#ifdef __cplusplus
extern "C"
{
#endif
    typedef struct bc_chain bc_chain;
    /* 0 = success; -1 = failure. Read bc_last_error immediately on the same thread.
     * host must be an IPv4 address. port=0 selects an ephemeral listener port.
     * storage: 0=in-memory, 1=existing process-relative data/ storage.
     * Destroy only after all calls using the handle have completed. */
    BC_API int32_t bc_create(const char *host, uint16_t port, int32_t difficulty,
                             int32_t storage, bc_chain **result);
    /* Configures trust before loading chain records and before accepting peer traffic. */
    BC_API int32_t bc_create_trusted(const char *host, uint16_t port, int32_t difficulty, int32_t storage,
                                    const uint8_t *registry, uint32_t size,
                                    const char *administrator_public_key_pem, bc_chain **result);
    BC_API int32_t bc_destroy(bc_chain *chain);
    BC_API int32_t bc_stop(bc_chain *chain);
    BC_API int32_t bc_commit(bc_chain *chain, const uint8_t *data, uint32_t size);
    /* Pins the trusted P-256 public key for all finalized data on this instance.
     * Call before commits/connections and on every restart. Cannot change or disable. */
    /* Registry envelope must be signed by the separately pinned administrator.
     * Higher revisions may add keys, never remove or rebind historical signer IDs. */
    BC_API int32_t bc_require_trusted_signers(bc_chain *chain, const uint8_t *registry,
                                            uint32_t size, const char *administrator_public_key_pem);
    BC_API int32_t bc_require_signed_data(bc_chain *chain, const char *public_key_pem);
    /* Allocate an exact binary copy of mData. No JSON; free with bc_free_data. */
    BC_API int32_t bc_read_block_data(bc_chain *chain, uint64_t index, uint8_t **result, uint32_t *size);
    BC_API void bc_free_data(uint8_t *data);
    /* Includes the final mutable working block. */
    BC_API int32_t bc_block_count(bc_chain *chain, uint64_t *result);
    /* Checks finalized blocks and links, matching CChain::isValid semantics. */
    BC_API int32_t bc_is_valid(bc_chain *chain, int32_t *result);
    /* Zero-based index, oldest first. Allocates a UTF-8 JSON snapshot containing
     * index, createdUnixSeconds, nonce, isFinalized, hash, previousHash, dataHex.
     * Free the returned string with bc_free_string, including on managed errors. */
    BC_API int32_t bc_read_block_json(bc_chain *chain, uint64_t index, char **result);
    BC_API void bc_free_string(char *value);
    /* Borrowed thread-local error text, valid until the next API call on this thread. */
    BC_API const char *bc_last_error(void);
#ifdef __cplusplus
}
#endif
#endif
