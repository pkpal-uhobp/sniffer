#pragma once

#include <pcap.h>

#include <string>
#include <vector>

class PacketCaptureEngine {
public:
    PacketCaptureEngine();
    ~PacketCaptureEngine();

    bool open(const std::string& device, int snapLen, bool promisc, int timeoutMs, std::string& error);
    bool setFilter(const std::string& bpf, std::string& error);
    bool startCapture(int packetCount, pcap_handler callback, u_char* user, std::string& error);
    void stopCapture();
    pcap_dumper_t* openDumper(const std::string& path, std::string& error);
    void closeDumper(pcap_dumper_t* dumper);
    void close();

    pcap_t* handle() const { return handle_; }

    static bool listDevices(std::vector<std::string>& devices, std::string& error);

private:
    pcap_t* handle_ = nullptr;
};

