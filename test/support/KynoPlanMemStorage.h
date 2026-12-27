#pragma once
// The KynoPlan enrollment file in RAM, for suites that drive EnrollmentStore without a filesystem: scripted failures,
// call counts and a slow flash. A failed write leaves the previous content, as AtomicFileStorage does.
#if defined(KYNOPLAN_GNSS_STREAM)

#include "UptimeClock.h"
#include "modules/optional/KynoPlanGnss/EnrollmentStore.h"
#include <cstring>
#include <vector>

namespace kptest
{

class MemStorage : public kynoplan::EnrollmentStorage
{
  public:
    std::vector<uint8_t> data;
    bool exists = false;
    bool failRead = false; // an existing file that cannot be read
    bool failWrite = false;
    bool failRemove = false;
    int reads = 0;
    int attempts = 0;          // every write call, failed or not
    int writes = 0;            // the writes that held
    uint32_t writeHoldsMs = 0; // a slow flash: each write advances the test clock this much

    ReadStatus read(uint8_t *buf, size_t cap, size_t &n) override
    {
        n = 0;
        reads++;
        if (!exists)
            return ReadStatus::MISSING;
        if (failRead)
            return ReadStatus::ERROR;
        n = data.size() < cap ? data.size() : cap;
        memcpy(buf, data.data(), n);
        return ReadStatus::OK;
    }
    bool write(const uint8_t *buf, size_t len) override
    {
        attempts++;
        if (writeHoldsMs)
            Time::advanceTestMillis(writeHoldsMs);
        if (failWrite)
            return false;
        data.assign(buf, buf + len);
        exists = true;
        writes++;
        return true;
    }
    bool remove() override
    {
        if (failRemove)
            return false;
        data.clear();
        exists = false;
        return true;
    }
};

} // namespace kptest

#endif // KYNOPLAN_GNSS_STREAM
