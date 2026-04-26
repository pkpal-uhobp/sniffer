#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

class TcpUdpPacket {
public:
    TcpUdpPacket(const uint8_t* data, size_t length, size_t baseOffset, uint8_t protocol, size_t ipPayloadLength);

    bool parse();

    uint16_t srcPort() const { return srcPort_; }
    uint16_t dstPort() const { return dstPort_; }
    uint8_t tcpFlags() const { return tcpFlags_; }
    size_t payloadOffset() const { return payloadOffset_; }
    size_t payloadLength() const { return payloadLength_; }
    uint8_t protocol() const { return protocol_; }

    std::string flagsToString() const;

private:
    const uint8_t* data_ = nullptr;
    size_t length_ = 0;
    size_t baseOffset_ = 0;
    uint8_t protocol_ = 0;
    size_t ipPayloadLength_ = 0;

    uint16_t srcPort_ = 0;
    uint16_t dstPort_ = 0;
    uint8_t tcpFlags_ = 0;
    size_t payloadOffset_ = 0;
    size_t payloadLength_ = 0;
};

