/*
 * Copyright 2023-2024 Alessandro Ubriaco. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").
 * You may not use this file except in the compliance with the License.
 * You may obtain a copy of the license in the file LICENSE.txt
 * in the source distribution.
 */
#include "INet.h"
#include <stdexcept>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <cerrno>
#include <memory>

namespace blockchain
{
    namespace net
    {
        INet::INet()
        {
            mSocket = 0;
        }

        void INet::readExact(void *data, size_t size)
        {
            auto ptr = static_cast<uint8_t *>(data);
            while (size)
            {
                ssize_t n = recv(mSocket, ptr, size, 0);
                if (n < 0 && errno == EINTR)
                    continue;
                if (n <= 0)
                    throw std::runtime_error("Connection closed or receive failed.");
                ptr += n;
                size -= n;
            }
        }
        void INet::writeExact(const void *data, size_t size)
        {
            auto ptr = static_cast<const uint8_t *>(data);
            while (size)
            {
                ssize_t n = send(mSocket, ptr, size, MSG_NOSIGNAL);
                if (n < 0 && errno == EINTR)
                    continue;
                if (n <= 0)
                    throw std::runtime_error("Connection closed or send failed.");
                ptr += n;
                size -= n;
            }
        }

        CPacket INet::recvPacket()
        {
            if (mSocket == 0)
                throw std::runtime_error("INet: Socket is null.");
            CPacket packet;
            packet.mVersion = recvUInt();
            packet.mMessageType = (EMessageType)recvUInt();
            packet.mNonce = recvUInt();
            packet.mCreatedTS = (time_t)recvUInt();
            // Hash
            uint8_t *hashData = recvDataAlloc(SHA256_DIGEST_LENGTH);
            memcpy(packet.mHash, hashData, SHA256_DIGEST_LENGTH);
            delete[] hashData;
            // Prev hash
            hashData = recvDataAlloc(SHA256_DIGEST_LENGTH);
            memcpy(packet.mPrevHash, hashData, SHA256_DIGEST_LENGTH);
            delete[] hashData;
            packet.mDataSize = recvUInt();
            if (packet.mDataSize > 16 * 1024 * 1024)
                throw std::runtime_error("Packet exceeds 16 MiB limit.");
            if (packet.mDataSize != 0)
            {
                packet.mData = recvDataAlloc(packet.mDataSize);
                packet.mTrackDataAlloc = true;
            }
            return packet;
        }

        void INet::sendPacket(CPacket *packet)
        {
            if (mSocket == 0)
                throw std::runtime_error("INet: Socket is null.");
            sendUInt(packet->mVersion);
            sendUInt(packet->mMessageType);
            sendUInt(packet->mNonce);
            sendUInt(packet->mCreatedTS);
            sendData(packet->mHash, SHA256_DIGEST_LENGTH);
            sendData(packet->mPrevHash, SHA256_DIGEST_LENGTH);
            sendUInt(packet->mDataSize);
            if (packet->mDataSize != 0 && packet->mData)
                sendData(packet->mData, packet->mDataSize);
        }

        uint32_t INet::recvUInt()
        {
            uint32_t netNum = 0;
            readExact(&netNum, sizeof(uint32_t));
            return ntohl(netNum);
        }

        void INet::sendUInt(uint32_t num)
        {
            uint32_t netNum = htonl(num);
            writeExact(&netNum, sizeof(uint32_t));
        }

        int32_t INet::recvInt()
        {
            uint32_t netNum = 0;
            readExact(&netNum, sizeof(uint32_t));
            return ntohl(netNum);
        }

        void INet::sendInt(int32_t num)
        {
            uint32_t netNum = htonl((uint32_t)num);
            writeExact(&netNum, sizeof(uint32_t));
        }

        uint64_t INet::recvUInt64()
        {
            uint32_t netHigh = 0;
            uint32_t netLow = 0;
            readExact(&netHigh, sizeof(uint32_t));
            readExact(&netLow, sizeof(uint32_t));

            return (((uint64_t)ntohl(netHigh) & 0xFFFFFFFFLL) << 32) | ((uint64_t)ntohl(netLow));
        }

        void INet::sendUInt64(uint64_t num)
        {
            uint32_t netHigh = htonl((uint32_t)(num >> 32));
            uint32_t netLow = htonl((uint32_t)(num & 0xFFFFFFFFLL));
            writeExact(&netHigh, sizeof(uint32_t));
            writeExact(&netLow, sizeof(uint32_t));
        }

        uint8_t *INet::recvDataAlloc(uint64_t size)
        {
            std::unique_ptr<uint8_t[]> data(new uint8_t[size]);
            readExact(data.get(), size);
            return data.release();
        }

        void INet::sendData(uint8_t *data, uint64_t size)
        {
            writeExact(data, size);
        }
    }
}
