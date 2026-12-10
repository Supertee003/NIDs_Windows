#ifndef AEGIS_ETW_NATIVE_RUNTIME_H
#define AEGIS_ETW_NATIVE_RUNTIME_H

/* CONTRACT-12 implementation helpers shared with the side-effect-free C test
 * harness. This header adds no exported ABI symbols and includes no Windows
 * headers, so its behavior can be qualified without opening an ETW session. */
#include <limits.h>
#include <stdint.h>
#include "etw_native_abi.h"

#define AEGIS_ETW_READY_TIMEOUT_MS 5000u

enum {
    AEGIS_ETW_WAIT_SIGNALED = 0,
    AEGIS_ETW_WAIT_TIMEOUT = 1,
    AEGIS_ETW_WAIT_FAILED = 2
};

/* `open_status` is zero only after OpenTraceW returned a valid trace handle.
 * `wait_status` is normalized above because Win32 WAIT_* values are not a
 * portable dependency of the contract test harness. */
static inline int aegis_etw_classify_consumer_ready(int wait_status,
                                                     int open_status) {
    if (wait_status == AEGIS_ETW_WAIT_SIGNALED) {
        return open_status == 0 ? 0 : AEGIS_ETW_ERR_CONSUMER_OPEN;
    }
    if (wait_status == AEGIS_ETW_WAIT_TIMEOUT) {
        return AEGIS_ETW_ERR_CONSUMER_READY_TIMEOUT;
    }
    return AEGIS_ETW_ERR_CONSUMER_READY_WAIT;
}

/* Stop is successful only after both the ETW controller and consumer worker
 * have completed. This classifier mirrors the public helper return contract. */
static inline int aegis_etw_classify_stop(int controller_stopped,
                                          int consumer_joined) {
    if (!consumer_joined) return AEGIS_ETW_ERR_CLOSE;
    if (!controller_stopped) return AEGIS_ETW_ERR_STOP;
    return 0;
}

/* Convert non-negative QPC ticks to integer nanoseconds without intermediate
 * overflow. Supported Windows QPC frequencies are far below the explicit
 * multiplication bound; reject impossible/unrepresentable inputs rather than
 * returning a wrapped or mislabeled timestamp. Output is unchanged on failure. */
static inline int aegis_etw_qpc_to_ns(int64_t qpc_ticks,
                                       uint64_t qpc_frequency,
                                       int64_t *timestamp_ns) {
    const uint64_t ns_per_second = UINT64_C(1000000000);
    uint64_t ticks;
    uint64_t whole_seconds;
    uint64_t remainder;
    uint64_t whole_ns;
    uint64_t fractional_ns;

    if (timestamp_ns == NULL || qpc_ticks < 0 || qpc_frequency == 0 ||
        qpc_frequency > UINT64_MAX / ns_per_second) {
        return 0;
    }

    ticks = (uint64_t)qpc_ticks;
    whole_seconds = ticks / qpc_frequency;
    remainder = ticks % qpc_frequency;
    if (whole_seconds > (uint64_t)INT64_MAX / ns_per_second) {
        return 0;
    }
    whole_ns = whole_seconds * ns_per_second;
    fractional_ns = (remainder * ns_per_second) / qpc_frequency;
    if (fractional_ns > (uint64_t)INT64_MAX - whole_ns) {
        return 0;
    }

    *timestamp_ns = (int64_t)(whole_ns + fractional_ns);
    return 1;
}

#endif
