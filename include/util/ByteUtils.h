#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

struct timeval;

namespace ByteUtils {
std::string formatMac(const uint8_t* mac);
std::string formatIPv4(const uint8_t* addrBytes);
std::string formatTimestamp(const timeval& tv);
std::string hexDump(const uint8_t* data, size_t len);
std::string asciiDump(const uint8_t* data, size_t len);
}



