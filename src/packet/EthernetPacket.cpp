#include "packet/EthernetPacket.h"

#include "util/ByteUtils.h"

#include <cstring>

namespace {
constexpr size_t kEtherHeaderLen = 14;
constexpr uint16_t kEtherTypeIpv4 = 0x0800;
}

EthernetPacket::EthernetPacket(const pcap_pkthdr* header, const uint8_t* data)
    : Packet(header, data) {}

bool EthernetPacket::parse() {
    // Parse Ethernet header fields with strict length checks.
    if (rawPayload_.size() < kEtherHeaderLen) {
        return false;
    }

    dstMac_ = ByteUtils::formatMac(rawPayload_.data());
    srcMac_ = ByteUtils::formatMac(rawPayload_.data() + 6);
    etherType_ = static_cast<uint16_t>(rawPayload_[12] << 8 | rawPayload_[13]);

    if (etherType_ == kEtherTypeIpv4) {
        const uint8_t* ipStart = rawPayload_.data() + kEtherHeaderLen;
        size_t ipLen = rawPayload_.size() - kEtherHeaderLen;
        ipPacket_.emplace(ipStart, ipLen, kEtherHeaderLen);
        return ipPacket_->parse();
    }

    return true;
}

