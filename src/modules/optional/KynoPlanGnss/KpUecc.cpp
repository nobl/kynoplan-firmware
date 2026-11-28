// Vendored micro-ecc v1.0 (BSD-2-Clause, Copyright 2014 Kenneth MacKay; third_party/micro-ecc/VENDORED.txt), built
// as C++ inside extern "C" so the symbols match uECC.h, configured by KpUeccConfig.h.
#if defined(KYNOPLAN_GNSS_STREAM)
#include "KpUeccConfig.h"

extern "C" {
#include "third_party/micro-ecc/uECC.c.inc"
}
#endif
