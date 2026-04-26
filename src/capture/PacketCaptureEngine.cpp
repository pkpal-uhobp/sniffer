#include "capture/PacketCaptureEngine.h"

PacketCaptureEngine::PacketCaptureEngine() = default;

PacketCaptureEngine::~PacketCaptureEngine() {
    close();
}

bool PacketCaptureEngine::open(const std::string& device, int snapLen, bool promisc, int timeoutMs, std::string& error) {
    char errbuf[PCAP_ERRBUF_SIZE] = {0};
    handle_ = pcap_open_live(device.c_str(), snapLen, promisc ? 1 : 0, timeoutMs, errbuf);
    if (!handle_) {
        error = errbuf;
        return false;
    }
    return true;
}

bool PacketCaptureEngine::setFilter(const std::string& bpf, std::string& error) {
    if (bpf.empty()) {
        return true;
    }
    bpf_program program{};
    if (pcap_compile(handle_, &program, bpf.c_str(), 1, PCAP_NETMASK_UNKNOWN) < 0) {
        error = pcap_geterr(handle_);
        return false;
    }
    if (pcap_setfilter(handle_, &program) < 0) {
        error = pcap_geterr(handle_);
        pcap_freecode(&program);
        return false;
    }
    pcap_freecode(&program);
    return true;
}

bool PacketCaptureEngine::startCapture(int packetCount, pcap_handler callback, u_char* user, std::string& error) {
    if (!handle_) {
        error = "Capture handle not initialized";
        return false;
    }
    int result = pcap_loop(handle_, packetCount, callback, user);
    if (result == -1) {
        error = pcap_geterr(handle_);
        return false;
    }
    return true;
}

void PacketCaptureEngine::stopCapture() {
    if (handle_) {
        pcap_breakloop(handle_);
    }
}

pcap_dumper_t* PacketCaptureEngine::openDumper(const std::string& path, std::string& error) {
    if (!handle_) {
        error = "Capture handle not initialized";
        return nullptr;
    }
    pcap_dumper_t* dumper = pcap_dump_open(handle_, path.c_str());
    if (!dumper) {
        error = pcap_geterr(handle_);
        return nullptr;
    }
    return dumper;
}

void PacketCaptureEngine::closeDumper(pcap_dumper_t* dumper) {
    if (dumper) {
        pcap_dump_close(dumper);
    }
}

void PacketCaptureEngine::close() {
    if (handle_) {
        pcap_close(handle_);
        handle_ = nullptr;
    }
}

bool PacketCaptureEngine::listDevices(std::vector<std::string>& devices, std::string& error) {
    pcap_if_t* alldevs = nullptr;
    char errbuf[PCAP_ERRBUF_SIZE] = {0};
    if (pcap_findalldevs(&alldevs, errbuf) < 0) {
        error = errbuf;
        return false;
    }
    for (pcap_if_t* dev = alldevs; dev != nullptr; dev = dev->next) {
        if (dev->name) {
            devices.emplace_back(dev->name);
        }
    }
    pcap_freealldevs(alldevs);
    return true;
}

