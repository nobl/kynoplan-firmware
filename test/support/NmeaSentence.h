#pragma once
// A complete NMEA line for suites that feed the receiver's output byte by byte.
#include <cstdint>
#include <cstdio>
#include <string>

/// "$" + body + the "*hh" checksum + CRLF.
inline std::string nmea(const std::string &body)
{
    uint8_t cs = 0;
    for (char c : body)
        cs ^= (uint8_t)c;
    char tail[8];
    snprintf(tail, sizeof(tail), "*%02X\r\n", cs);
    return "$" + body + tail;
}
