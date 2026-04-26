#include "util/ByteUtils.h"

#include <pcap.h>
#include <iomanip>
#include <sstream>

#include <time.h>

namespace ByteUtils {

std::string formatMac(const uint8_t* mac) {
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (int i = 0; i < 6; ++i) {
        out << std::setw(2) << static_cast<int>(mac[i]);
        if (i != 5) {
            out << ':';
        }
    }
    return out.str();
}

std::string formatIPv4(const uint8_t* addrBytes) {
    std::ostringstream out;
    out << static_cast<int>(addrBytes[0]) << '.'
        << static_cast<int>(addrBytes[1]) << '.'
        << static_cast<int>(addrBytes[2]) << '.'
        << static_cast<int>(addrBytes[3]);
    return out.str();
}

std::string formatTimestamp(const timeval& tv) {
    std::tm tmSnapshot{};
#ifdef _WIN32
    time_t seconds = static_cast<time_t>(tv.tv_sec);
    localtime_s(&tmSnapshot, &seconds);
#else
    time_t seconds = static_cast<time_t>(tv.tv_sec);
    localtime_r(&seconds, &tmSnapshot);
#endif
    char buf[32] = {0};
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tmSnapshot);
    std::ostringstream out;
    out << buf << '.' << std::setw(6) << std::setfill('0') << tv.tv_usec;
    return out.str();
}

std::string hexDump(const uint8_t* data, size_t len) {
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (size_t i = 0; i < len; ++i) {
        out << std::setw(2) << static_cast<int>(data[i]);
        if (i + 1 != len) {
            out << ' ';
        }
    }
    return out.str();
}

std::string asciiDump(const uint8_t* data, size_t len) {
    std::string out;
    out.reserve(len);
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = static_cast<unsigned char>(data[i]);
        out.push_back((c >= 32 && c <= 126) ? static_cast<char>(c) : '.');
    }
    return out;
}

}


