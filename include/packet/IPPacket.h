#pragma once

#include "packet/TcpUdpPacket.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

class IPPacket {
public:
    IPPacket(const uint8_t* data, size_t length, size_t baseOffset);

    bool parse();

    const std::string& srcIp() const { return srcIp_; }
    const std::string& dstIp() const { return dstIp_; }
    uint8_t protocol() const { return protocol_; }
    uint8_t ttl() const { return ttl_; }
    size_t headerLength() const { return headerLength_; }
    size_t payloadOffset() const { return payloadOffset_; }
    size_t payloadLength() const { return payloadLength_; }
    const TcpUdpPacket* transportPacket() const { return transportPacket_ ? &(*transportPacket_) : nullptr; }

private:
    const uint8_t* data_ = nullptr;
    size_t length_ = 0;
    size_t baseOffset_ = 0;

    std::string srcIp_;
    std::string dstIp_;
    uint8_t protocol_ = 0;
    uint8_t ttl_ = 0;
    size_t headerLength_ = 0;
    size_t payloadOffset_ = 0;
    size_t payloadLength_ = 0;
    std::optional<TcpUdpPacket> transportPacket_;
};

