#include "packet/IPPacket.h"

#include "util/ByteUtils.h"


namespace {
constexpr size_t kMinIpHeaderLen = 20;
constexpr uint8_t kProtoTcp = 6;
constexpr uint8_t kProtoUdp = 17;
constexpr uint8_t kProtoIcmp = 1;
}

IPPacket::IPPacket(const uint8_t* data, size_t length, size_t baseOffset)
    : data_(data), length_(length), baseOffset_(baseOffset) {}

bool IPPacket::parse() {
    // Validate IPv4 header before reading variable-length fields.
    if (length_ < kMinIpHeaderLen) {
        return false;
    }

    uint8_t versionIhl = data_[0];
    uint8_t version = versionIhl >> 4;
    uint8_t ihl = versionIhl & 0x0F;
    if (version != 4) {
        return false;
    }

    headerLength_ = static_cast<size_t>(ihl) * 4;
    if (headerLength_ < kMinIpHeaderLen || headerLength_ > length_) {
        return false;
    }

    ttl_ = data_[8];
    protocol_ = data_[9];

    uint16_t totalLen = static_cast<uint16_t>(data_[2] << 8 | data_[3]);
    if (totalLen < headerLength_ || totalLen > length_) {
        totalLen = static_cast<uint16_t>(length_);
    }

    srcIp_ = ByteUtils::formatIPv4(data_ + 12);
    dstIp_ = ByteUtils::formatIPv4(data_ + 16);

    payloadOffset_ = baseOffset_ + headerLength_;
    payloadLength_ = totalLen - headerLength_;

    if (protocol_ == kProtoTcp || protocol_ == kProtoUdp || protocol_ == kProtoIcmp) {
        const uint8_t* l4Start = data_ + headerLength_;
        size_t l4Len = length_ - headerLength_;
        transportPacket_.emplace(l4Start, l4Len, payloadOffset_, protocol_, payloadLength_);
        return transportPacket_->parse();
    }

    return true;
}




