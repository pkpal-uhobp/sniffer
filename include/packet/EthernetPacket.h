#pragma once

#include "packet/Packet.h"
#include "packet/IPPacket.h"

#include <optional>
#include <string>

class EthernetPacket final : public Packet {
public:
    EthernetPacket(const pcap_pkthdr* header, const uint8_t* data);

    bool parse() override;

    const std::string& srcMac() const { return srcMac_; }
    const std::string& dstMac() const { return dstMac_; }
    uint16_t etherType() const { return etherType_; }
    const IPPacket* ipPacket() const { return ipPacket_ ? &(*ipPacket_) : nullptr; }

private:
    std::string srcMac_;
    std::string dstMac_;
    uint16_t etherType_ = 0;
    std::optional<IPPacket> ipPacket_;
};

