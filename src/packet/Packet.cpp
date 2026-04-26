#include "packet/Packet.h"

Packet::Packet(const pcap_pkthdr* header, const uint8_t* data) {
    if (header != nullptr) {
        timestamp_ = header->ts;
        length_ = header->caplen;
        rawPayload_.assign(data, data + header->caplen);
    }
}

