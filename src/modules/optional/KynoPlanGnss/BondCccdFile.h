#pragma once

#if defined(KYNOPLAN_GNSS_STREAM)

#include <stddef.h>
#include <stdint.h>

// Bluefruit's bond file is [len][keys][len][name][len][CCCD blob]. Its bond_save_cccd_dfr() writes a blob of another
// length one byte too far (the length read moves the position), so every later load fails; this is the replacement.
namespace kynoplan
{

enum class BondCccdSave : uint8_t { WRITTEN, UNCHANGED, REFUSED };

// Writes only from the CCCD field on; REFUSED, nothing written, if keys or name do not parse. An old tail stays: the
// loader ignores it, and truncate() of littlefs 1.7 destroys a file cut to a 128-byte block boundary.
// File: an open read-write Adafruit LittleFS File on the device.
template <class File> BondCccdSave bondCccdRewrite(File &f, size_t keyLen, const uint8_t *blob, size_t len)
{
    if (len == 0 || len > 0xFF || !f.seek(0))
        return BondCccdSave::REFUSED;
    const uint32_t size = f.size();
    for (int field = 0; field < 2; field++) {
        const int n = f.read();
        if (n <= 0 || (field == 0 && (size_t)n != keyLen) || f.position() + (uint32_t)n > size || !f.seek(f.position() + n))
            return BondCccdSave::REFUSED;
    }
    const uint32_t at = f.position();
    if (size >= at + 1 + len && f.read() == (int)len) {
        size_t i = 0;
        while (i < len && f.read() == blob[i])
            i++;
        if (i == len)
            return BondCccdSave::UNCHANGED;
    }
    if (!f.seek(at) || f.write((uint8_t)len) != 1 || f.write(blob, len) != len)
        return BondCccdSave::REFUSED; // a partial write is behind the keys and the name only
    return BondCccdSave::WRITTEN;
}

} // namespace kynoplan

#endif // KYNOPLAN_GNSS_STREAM
