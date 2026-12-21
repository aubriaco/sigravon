/*---------------------------------------------------------------------------------------------
 *  Copyright (c) by Solusek Systems. All rights reserved.
 *--------------------------------------------------------------------------------------------*/

#include "blockchain/blockchain_c.h"
#include <cassert>
#include <cstring>
#include <iostream>
int main()
{
    bc_chain *chain = nullptr;
    assert(bc_create("127.0.0.1", 0, -1, 0, &chain) == -1 && !chain);
    assert(std::strlen(bc_last_error()) > 0);
    assert(bc_create("127.0.0.1", 0, 0, 0, &chain) == 0 && chain);
    uint64_t count = 0;
    int32_t valid = 0;
    assert(bc_block_count(chain, &count) == 0 && count == 1);
    uint8_t bytes[] = {0, 1, 127, 128, 255};
    assert(bc_commit(chain, bytes, sizeof(bytes)) == 0);
    assert(bc_block_count(chain, &count) == 0 && count == 2);
    assert(bc_is_valid(chain, &valid) == 0 && valid == 1);
    char *json = nullptr;
    assert(bc_read_block_json(chain, 0, &json) == 0);
    assert(strstr(json, "\"dataHex\":\"00017f80ff\"") && strstr(json, "\"isFinalized\":true"));
    bc_free_string(json);
    assert(bc_read_block_json(chain, 1, &json) == 0 && strstr(json, "\"isFinalized\":false"));
    bc_free_string(json);
    assert(bc_read_block_json(chain, UINT64_MAX, &json) == -1 && json == nullptr);
    assert(bc_commit(chain, nullptr, 1) == -1);
    assert(bc_commit(chain, bytes, 16u * 1024u * 1024u + 1) == -1);
    assert(bc_stop(chain) == 0 && bc_stop(chain) == 0);
    assert(bc_commit(chain, bytes, 1) == -1);
    assert(bc_destroy(chain) == 0 && bc_destroy(nullptr) == 0);
    assert(bc_block_count(nullptr, &count) == -1);
    bc_free_string(nullptr);
    std::cout << "C ABI checks passed.\n";
}
