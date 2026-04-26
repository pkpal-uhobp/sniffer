#include "packet/TcpUdpPacket.h"

#include <sstream>

namespace {
constexpr uint8_t kProtoTcp = 6;
constexpr uint8_t kProtoUdp = 17;
constexpr uint8_t kProtoIcmp = 1;
constexpr size_t kTcpHeaderMin = 20;
constexpr size_t kUdpHeaderLen = 8;
constexpr size_t kIcmpHeaderLen = 8;
}

TcpUdpPacket::TcpUdpPacket(const uint8_t* data, size_t length, size_t baseOffset, uint8_t protocol, size_t ipPayloadLength)
    : data_(data), length_(length), baseOffset_(baseOffset), protocol_(protocol), ipPayloadLength_(ipPayloadLength) {}

bool TcpUdpPacket::parse() {
    // Validate L4 header and compute payload boundaries safely.
    if (protocol_ == kProtoTcp) {
        if (length_ < kTcpHeaderMin) {
            return false;
        }
        srcPort_ = static_cast<uint16_t>(data_[0] << 8 | data_[1]);
        dstPort_ = static_cast<uint16_t>(data_[2] << 8 | data_[3]);
        uint8_t dataOffset = static_cast<uint8_t>((data_[12] >> 4) & 0x0F) * 4;
        if (dataOffset < kTcpHeaderMin || dataOffset > length_) {
            return false;
        }
        tcpFlags_ = data_[13];
        payloadOffset_ = baseOffset_ + dataOffset;
        payloadLength_ = ipPayloadLength_ > dataOffset ? ipPayloadLength_ - dataOffset : 0;
        return true;
    }

    if (protocol_ == kProtoUdp) {
        if (length_ < kUdpHeaderLen) {
            return false;
        }
        srcPort_ = static_cast<uint16_t>(data_[0] << 8 | data_[1]);
        dstPort_ = static_cast<uint16_t>(data_[2] << 8 | data_[3]);
        payloadOffset_ = baseOffset_ + kUdpHeaderLen;
        payloadLength_ = ipPayloadLength_ > kUdpHeaderLen ? ipPayloadLength_ - kUdpHeaderLen : 0;
        return true;
    }

    if (protocol_ == kProtoIcmp) {
        payloadOffset_ = baseOffset_ + kIcmpHeaderLen;
        payloadLength_ = ipPayloadLength_ > kIcmpHeaderLen ? ipPayloadLength_ - kIcmpHeaderLen : 0;
        return true;
    }

    return false;
}

std::string TcpUdpPacket::flagsToString() const {
    if (protocol_ != kProtoTcp) {
        return "";
    }

    std::ostringstream out;
    if (tcpFlags_ & 0x01) out << "FIN|";
    if (tcpFlags_ & 0x02) out << "SYN|";
    if (tcpFlags_ & 0x04) out << "RST|";
    if (tcpFlags_ & 0x08) out << "PSH|";
    if (tcpFlags_ & 0x10) out << "ACK|";
    if (tcpFlags_ & 0x20) out << "URG|";
    if (tcpFlags_ & 0x40) out << "ECE|";
    if (tcpFlags_ & 0x80) out << "CWR|";
    std::string flags = out.str();
    if (!flags.empty()) {
        flags.pop_back();
    }
    return flags;
}

