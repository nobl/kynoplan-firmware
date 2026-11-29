#include "KynoPlanGnss.h"

#if defined(KYNOPLAN_GNSS_STREAM)
#include "KynoPlanGnssModule.h"
#endif

void setupKynoPlanGnss()
{
#if defined(KYNOPLAN_GNSS_STREAM)
    if (!kynoplanGnssModule) {
        kynoplanGnssModule = new KynoPlanGnssModule();
        kynoplanGnssModule->start();
    }
#endif
}
