#pragma once

#ifdef _WIN32
#include <winsock2.h>
#else
#include <sys/time.h>
#endif

#include <pcap.h>
#include <cstdint>
#include <vector>

class Packet {
public:
    Packet(const pcap_pkthdr* header, const uint8_t* data);
    virtual ~Packet() = default;

    virtual bool parse() = 0;

    const timeval& timestamp() const { return timestamp_; }
    uint32_t length() const { return length_; }
    const std::vector<uint8_t>& rawPayload() const { return rawPayload_; }

protected:
    timeval timestamp_{};
    uint32_t length_ = 0;
    std::vector<uint8_t> rawPayload_;
};
