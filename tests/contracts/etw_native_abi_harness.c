/* CONTRACT-12 executable layout harness.
 * Build on Windows with the same compiler used for aegis_etw_helper.dll:
 *   cl /W4 /std:c11 etw_native_abi_harness.c /Fe:etw_native_abi_harness.exe
 * The harness has no ETW side effects; it validates the distributable header.
 */
#include <stdio.h>
#include <stddef.h>
#include "../../shared/abi/etw_native_abi.h"
#include "../../shared/abi/etw_native_runtime.h"

int main(void) {
    if (sizeof(aegis_etw_event_t) != 80 || sizeof(aegis_etw_stats_t) != 16) {
        return 1;
    }
    if (offsetof(aegis_etw_event_t, keyword) != 32 ||
        offsetof(aegis_etw_event_t, timestamp_ns) != 40 ||
        offsetof(aegis_etw_event_t, ext_data_offset) != 72) {
        return 2;
    }
    if (AEGIS_ETW_ABI_VERSION != 1u || AEGIS_ETW_TLV_MAGIC != 0x54474541u) {
        return 3;
    }
    if (aegis_etw_classify_consumer_ready(AEGIS_ETW_WAIT_SIGNALED, 0) != 0 ||
        aegis_etw_classify_consumer_ready(AEGIS_ETW_WAIT_SIGNALED, 5) != -11 ||
        aegis_etw_classify_consumer_ready(AEGIS_ETW_WAIT_TIMEOUT, 0) != -12 ||
        aegis_etw_classify_consumer_ready(AEGIS_ETW_WAIT_FAILED, 0) != -13) {
        return 4;
    }
    if (aegis_etw_classify_stop(1, 1) != 0 ||
        aegis_etw_classify_stop(0, 1) != -8 ||
        aegis_etw_classify_stop(1, 0) != -9 ||
        aegis_etw_classify_stop(0, 0) != -9) {
        return 5;
    }
    int64_t timestamp_ns = -1;
    if (!aegis_etw_qpc_to_ns(INT64_C(10000000), UINT64_C(10000000), &timestamp_ns) ||
        timestamp_ns != INT64_C(1000000000)) {
        return 6;
    }
    if (!aegis_etw_qpc_to_ns(INT64_C(15000000), UINT64_C(10000000), &timestamp_ns) ||
        timestamp_ns != INT64_C(1500000000)) {
        return 7;
    }
    if (aegis_etw_qpc_to_ns(INT64_C(1), 0, &timestamp_ns) ||
        aegis_etw_qpc_to_ns(INT64_MAX, UINT64_C(1), &timestamp_ns) ||
        aegis_etw_qpc_to_ns(INT64_C(1), UINT64_C(1), NULL)) {
        return 8;
    }
    puts("ETW_NATIVE_ABI_OK");
    return 0;
}
