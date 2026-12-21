/*---------------------------------------------------------------------------------------------
 *  Copyright (c) by Solusek Systems. All rights reserved.
 *--------------------------------------------------------------------------------------------*/

#include "../src/blockchain/CChain.h"
#include <cassert>
#include <thread>
#include <sys/socket.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <iostream>
using namespace blockchain;
struct Transport : net::INet
{
    Transport(int fd) { mSocket = fd; }
};
struct SyncClient : net::CClient
{
    SyncClient(CChain *chain, int fd) : CClient(chain, "127.0.0.1", 1, false) { mSocket = fd; }
    using CClient::init;
};
int main()
{
    int fd[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    Transport sender(fd[0]), receiver(fd[1]);
    net::CPacket packet;
    packet.mMessageType = net::EMT_PING;
    uint8_t payload[] = {1, 2, 3};
    packet.setData(payload, 3);
    net::CPacket copied(packet);
    payload[0] = 9;
    assert(copied.mData[0] == 1);
    std::thread tx([&]
                   { sender.sendPacket(&copied); });
    auto received = receiver.recvPacket();
    tx.join();
    assert(received.mDataSize == 3 && received.mData[0] == 1);
    close(fd[0]);
    close(fd[1]);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    Transport fragmented(fd[1]);
    std::thread fragments([&]
                          {
        uint32_t fields[] = {1, (uint32_t)net::EMT_PING, 0, 0};
        for (auto v : fields) { auto n = htonl(v); auto b = (char*)&n;
            for (int i=0;i<4;++i) { assert(write(fd[0], b+i, 1)==1); usleep(1000); }
        }
        char hashes[64] = {}; write(fd[0], hashes, 64);
        uint32_t zero=0; write(fd[0], &zero, 4); });
    auto partial = fragmented.recvPacket();
    fragments.join();
    assert(partial.mVersion == 1);
    close(fd[0]);
    close(fd[1]);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    Transport disconnected(fd[1]);
    uint32_t one = htonl(1);
    write(fd[0], &one, 4);
    close(fd[0]);
    bool threw = false;
    try
    {
        disconnected.recvPacket();
    }
    catch (const std::exception &)
    {
        threw = true;
    }
    assert(threw);
    close(fd[1]);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    Transport bounded(fd[1]);
    uint32_t header[4] = {htonl(1), 0, 0, 0};
    write(fd[0], header, sizeof(header));
    char hashes[64] = {};
    write(fd[0], hashes, 64);
    uint32_t huge = htonl(0xffffffff);
    write(fd[0], &huge, 4);
    threw = false;
    try
    {
        bounded.recvPacket();
    }
    catch (const std::exception &)
    {
        threw = true;
    }
    assert(threw);
    close(fd[0]);
    close(fd[1]);

    CChain chain("127.0.0.1", 0, 1, storage::EST_NONE);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    auto before = chain.getCurrentBlock();
    auto count = chain.getBlockCount();
    {
        SyncClient sync(&chain, fd[1]);
        Transport peer(fd[0]);
        std::thread unchanged([&]
                              {
            auto request = peer.recvPacket(); assert(request.mMessageType == net::EMT_INIT_CHAIN);
            net::CPacket response; response.mMessageType = net::EMT_CHAIN_INFO; peer.sendPacket(&response);
            response.mMessageType = net::EMT_ACK; peer.sendPacket(&response); });
        sync.init();
        unchanged.join();
        assert(chain.getBlockCount() == count && chain.getCurrentBlock() == before);
    }
    close(fd[0]);
    auto draft = chain.getCurrentBlock();
    CBlock mined(draft->getPrevBlock());
    mined.setCreatedTS(draft->getCreatedTS());
    uint8_t data[] = {4, 5};
    mined.appendData(data, 2);
    mined.mine(1);
    net::CPacket incoming;
    incoming.mData = mined.getData();
    incoming.mDataSize = 2;
    incoming.mCreatedTS = mined.getCreatedTS();
    incoming.mNonce = mined.getNonce();
    memcpy(incoming.mHash, mined.getHash(), 32);
    memcpy(incoming.mPrevHash, mined.getPrevHash(), 32);
    incoming.mHash[0] ^= 1;
    assert(!chain.acceptBlock(&incoming));
    incoming.mHash[0] ^= 1;
    assert(chain.acceptBlock(&incoming));
    assert(chain.isValid());
    assert(!chain.acceptBlock(&incoming));
    auto finalized = chain.getCurrentBlock()->getPrevBlock();
    assert(!memcmp(finalized->getHash(), incoming.mHash, 32));
    finalized->getPrevHash()[0] ^= 1;
    assert(!chain.isValid());
    finalized->getPrevHash()[0] ^= 1;
    chain.stop();
    std::cout << "All regression checks passed.\n";
}
