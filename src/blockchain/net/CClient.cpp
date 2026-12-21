/*
 * Copyright 2023-2024 Alessandro Ubriaco. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").
 * You may not use this file except in the compliance with the License.
 * You may obtain a copy of the license in the file LICENSE.txt
 * in the source distribution.
 */
#include "CClient.h"
#include "../CChain.h"
#include <stdexcept>
#include <arpa/inet.h>
#include <unistd.h>
#include <string.h>
#include <iostream>
#include <signal.h>
#include <algorithm>
#include <memory>

#define PCHAIN ((CChain *)mChain)

namespace blockchain
{
    namespace net
    {
        CClient::CClient(void *chain, const std::string &host, uint32_t port, bool child) : mLog("Client")
        {
            mChain = chain;
            mHost = host;
            mPort = port;
            mChild = child;
            mSocket = 0;
            mReady = false;
            mRunning = false;
            mStopped = false;
            mWorkerThread = 0;
            mPingConfirm = false;
            memset((char *)&mAddr, 0, sizeof(mAddr));
            mAddr.sin_family = AF_INET;
            mAddr.sin_port = htons(port);
            std::cout << host << "\n";
            if (inet_pton(AF_INET, host.c_str(), &mAddr.sin_addr) <= 0)
                throw std::runtime_error("Invalid host to connect to.");
        }

        CClient::~CClient()
        {
            stop();
            if (mWorkerThread)
                pthread_join(mWorkerThread, nullptr);
            if (mSocket > 0)
                close(mSocket);
        }

        void CClient::start()
        {
            mRunning = true;
            mSocket = socket(AF_INET, SOCK_STREAM, 0);
            if (mSocket < 0)
                throw std::runtime_error("Could not open socket.");

            mLog.writeLine("Connecting...");

            if (connect(mSocket, (struct sockaddr *)&mAddr, sizeof(mAddr)) < 0)
                throw std::runtime_error("Failed to connect to host.");

            mLog.writeLine("Connected to host:  " + mHost + ":" + std::to_string(mPort));

            startWorker();
        }

        void CClient::startWorker()
        {
            pthread_attr_t tattr;
            pthread_attr_init(&tattr);
            pthread_attr_setdetachstate(&tattr, PTHREAD_CREATE_JOINABLE);
            if (pthread_create(&mWorkerThread, &tattr, &static_worker, this) != 0)
                throw std::runtime_error("Failed to start client worker thread.");
            pthread_attr_destroy(&tattr);
        }

        void *CClient::static_worker(void *param)
        {
            CClient *client = (CClient *)param;
            client->worker();
            return 0;
        }

        void CClient::worker()
        {
            try
            {
                struct timeval timeout;
                timeout.tv_sec = 10;
                timeout.tv_usec = 0;
                if (setsockopt(mSocket, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeval)) < 0)
                    std::runtime_error("Could not setup socket send timeout.");
                if (setsockopt(mSocket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeval)) < 0)
                    std::runtime_error("Could not setup socket timeout.");

                // Register node hostname
                CPacket writePacket, gotPacket;
                writePacket.mMessageType = EMT_NODE_REGISTER;
                mLog.writeLine("Hostname size: " + std::to_string(PCHAIN->getHostName().size()));
                writePacket.setData((uint8_t *)PCHAIN->getHostName().c_str(), PCHAIN->getHostName().size());
                sendPacket(&writePacket);

                gotPacket = recvPacket();
                gotPacket.destroyData();
                if (gotPacket.mMessageType != EMT_ACK)
                    throw std::runtime_error("Server has rejected client.");

                mLog.writeLine("Server has acknoledged client.");

                // Register node port for other node to connect back as a client
                writePacket.reset();
                writePacket.mMessageType = EMT_NODE_REGISTER_PORT;
                uint32_t netPort = PCHAIN->getNetPort();
                writePacket.setData((uint8_t *)&netPort, sizeof(uint32_t));
                sendPacket(&writePacket);

                gotPacket = recvPacket();
                gotPacket.destroyData();
                if (gotPacket.mMessageType != EMT_ACK)
                    throw std::runtime_error("Server has rejected client port.");

                bool initialized = mChild;

                writePacket.reset();
                // Main loop
                while (mRunning)
                {
                    // Will always ping every 0.5 seconds (maybe this is too little? maybe too much?)
                    writePacket.mMessageType = EMT_PING;
                    sendPacket(&writePacket);
                    gotPacket = recvPacket();
                    processPacket(&gotPacket, writePacket.mMessageType);
                    gotPacket.destroyData();

                    if (!initialized)
                    {
                        // Initialize if not initialized
                        init();
                        initialized = true;
                    }
                    if (!mReady)
                        mReady = true;

                    // Process queue
                    while (true)
                    {
                        CPacket next;
                        {
                            std::lock_guard<std::mutex> guard(mQueueMutex);
                            if (mQueue.empty())
                                break;
                            next = mQueue.front();
                            mQueue.pop();
                        }
                        sendPacket(&next);
                        next.destroyData();
                        gotPacket = recvPacket();
                        processPacket(&gotPacket, next.mMessageType);
                        gotPacket.destroyData();
                    }

                    usleep(50000);
                }

                gotPacket.destroyData();
            }
            catch (const std::exception &e)
            {
                mLog.errorLine(std::string("Error: ") + e.what());
            }
            shutdown(mSocket, SHUT_RDWR);
            // The owner closes the descriptor after joining the worker.
            mLog.writeLine("Closed.");
            mStopped = true;
        }

        void CClient::init()
        {
            CPacket writePacket;

            // Request initialize chain
            writePacket.mMessageType = EMT_INIT_CHAIN;
            {
                std::lock_guard<std::recursive_mutex> guard(PCHAIN->Mutex);
                memcpy(writePacket.mHash, PCHAIN->getCurrentBlock()->getHash(), SHA256_DIGEST_LENGTH);
            }
            sendPacket(&writePacket);
            CPacket gotPacket = recvPacket();

            if (gotPacket.mMessageType != EMT_CHAIN_INFO)
                throw std::runtime_error("Sync error: expected chain info.");
            gotPacket = recvPacket();
            if (gotPacket.mMessageType == EMT_ACK)
                return; // Unchanged chain.
            std::vector<CBlock *> blocks;
            try
            {
                while (gotPacket.mMessageType == EMT_WRITE_BLOCK)
                {
                    std::unique_ptr<CBlock> block(new CBlock(nullptr, gotPacket.mHash));
                    block->setPrevHash(gotPacket.mPrevHash);
                    block->setCreatedTS(gotPacket.mCreatedTS);
                    block->setNonce(gotPacket.mNonce);
                    block->appendData(gotPacket.mData, gotPacket.mDataSize);
                    if (!block->isValid())
                        throw std::runtime_error("Invalid received block hash.");
                    if (!blocks.empty())
                    {
                        if (memcmp(blocks.front()->getPrevHash(), block->getHash(), SHA256_DIGEST_LENGTH))
                            throw std::runtime_error("Invalid received chain link.");
                        blocks.front()->setPrevBlock(block.get());
                    }
                    blocks.insert(blocks.begin(), block.release());
                    gotPacket = recvPacket();
                }
                if (gotPacket.mMessageType != EMT_ACK || blocks.empty())
                    throw std::runtime_error("Incomplete sync.");
                PCHAIN->replaceChain(blocks);
            }
            catch (...)
            {
                for (auto block : blocks)
                    delete block;
                throw;
            }
        }

        void CClient::processPacket(CPacket *packet, EMessageType responseTo)
        {
            // Response from ping request
            if (responseTo == EMT_PING)
            {
                if (packet->mMessageType != EMT_PING)
                    throw std::runtime_error("Failed to get ping back from server.");
                else if (!mPingConfirm)
                {
                    mLog.writeLine("Confirmed ping from server. Will continue to ping...");
                    mPingConfirm = true;
                }
            }

            // Response when packet was distributed
            else if (responseTo == EMT_WRITE_BLOCK)
            {
                if (packet->mMessageType == EMT_ACK)
                    mLog.writeLine("Client " + mHost + ": responded with ACK.");
                else if (packet->mMessageType == EMT_ERR)
                    mLog.writeLine("Client " + mHost + ": responded with ERR.");
            }
        }

        void CClient::stop()
        {
            mRunning = false;
            if (mSocket > 0)
                shutdown(mSocket, SHUT_RDWR);
        }

        // Send distribute block
        void CClient::sendBlock(CBlock *block)
        {
            CPacket packet;
            packet.mMessageType = EMT_WRITE_BLOCK;
            packet.mData = block->getData();
            packet.mDataSize = block->getDataSize();
            memcpy(packet.mHash, block->getHash(), SHA256_DIGEST_LENGTH);
            memcpy(packet.mPrevHash, block->getPrevHash(), SHA256_DIGEST_LENGTH);
            packet.mCreatedTS = block->getCreatedTS();
            packet.mNonce = block->getNonce();
            std::lock_guard<std::mutex> guard(mQueueMutex);
            mQueue.push(packet);
        }

    }
}