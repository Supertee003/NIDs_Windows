#ifndef AEGIS_ETW_NATIVE_ABI_H
#define AEGIS_ETW_NATIVE_ABI_H

/* CONTRACT-12: public ETW helper ABI v1.
 *
 * This header is the single C declaration source for the native helper and its
 * consumers. It intentionally contains only fixed-width data and opaque API
 * signatures; ETW/Windows implementation details remain private to the DLL.
 * The event and stats records are borrowed/read-only at callback boundaries.
 */
#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32) && !defined(AEGIS_ETW_BUILD)
#define AEGIS_ETW_API __declspec(dllimport)
#else
#define AEGIS_ETW_API
#endif

#define AEGIS_ETW_ABI_VERSION 1u
#define AEGIS_ETW_TLV_MAGIC 0x54474541u
#define AEGIS_ETW_TLV_IMAGE 1u
#define AEGIS_ETW_TLV_CMDLINE 2u
#define AEGIS_ETW_TLV_FILE 3u
#define AEGIS_ETW_TLV_REGISTRY 4u
#define AEGIS_ETW_TLV_PARENT_PID 5u

/* aegis_etw_event_t is 80 bytes on the supported x64 ABI. */
typedef struct aegis_etw_event {
    uint32_t event_id;
    uint8_t provider_guid[16];
    uint8_t version;
    uint8_t channel;
    uint8_t level;
    uint8_t opcode;
    uint16_t task;
    uint64_t keyword;
    int64_t timestamp_ns; /* QPC ticks converted to integer nanoseconds */
    uint32_t process_id;
    uint32_t thread_id;
    uint64_t image_base;
    uint32_t image_size;
    uint16_t ext_data_len;
    uint32_t ext_data_offset;
} aegis_etw_event_t;

typedef struct aegis_etw_stats {
    uint32_t events_lost;
    uint32_t realtime_buffers_lost;
    uint32_t log_buffers_lost;
    uint32_t free_buffers;
} aegis_etw_stats_t;

typedef void (*aegis_etw_cb_t)(void *ctx, const aegis_etw_event_t *event,
                               const uint8_t *ext_data, size_t ext_len);

/* Return codes: 0 success; negative values are helper-owned validation or
 * lifecycle failures. Other nonzero values are native ETW status codes. */
#define AEGIS_ETW_ERR_ACTIVE (-1)
#define AEGIS_ETW_ERR_ALLOC (-2)
#define AEGIS_ETW_ERR_THREAD (-3)
#define AEGIS_ETW_ERR_NO_PROVIDER (-4)
#define AEGIS_ETW_ERR_NAME (-5)
#define AEGIS_ETW_ERR_PROVIDER_UNREGISTERED (-6)
#define AEGIS_ETW_ERR_PROVIDER_QUERY (-7)
#define AEGIS_ETW_ERR_STOP (-8)
#define AEGIS_ETW_ERR_CLOSE (-9)
#define AEGIS_ETW_ERR_READY_EVENT (-10)
#define AEGIS_ETW_ERR_CONSUMER_OPEN (-11)
#define AEGIS_ETW_ERR_CONSUMER_READY_TIMEOUT (-12)
#define AEGIS_ETW_ERR_CONSUMER_READY_WAIT (-13)
#define AEGIS_ETW_ERR_QPC_CLOCK (-14)

AEGIS_ETW_API int aegis_etw_start(const char *session_name,
                                  const uint8_t (*providers)[16],
                                  size_t provider_count);
AEGIS_ETW_API int aegis_etw_stop(const char *session_name);
AEGIS_ETW_API int aegis_etw_set_callback(aegis_etw_cb_t callback, void *ctx);
AEGIS_ETW_API int aegis_etw_query_stats(aegis_etw_stats_t *out);

#if defined(__cplusplus)
#define AEGIS_ETW_STATIC_ASSERT static_assert
#else
#define AEGIS_ETW_STATIC_ASSERT _Static_assert
#endif

AEGIS_ETW_STATIC_ASSERT(sizeof(aegis_etw_event_t) == 80,
                        "CONTRACT-12 event size drift");
AEGIS_ETW_STATIC_ASSERT(offsetof(aegis_etw_event_t, event_id) == 0,
                        "CONTRACT-12 event_id offset drift");
AEGIS_ETW_STATIC_ASSERT(offsetof(aegis_etw_event_t, provider_guid) == 4,
                        "CONTRACT-12 provider_guid offset drift");
AEGIS_ETW_STATIC_ASSERT(offsetof(aegis_etw_event_t, keyword) == 32,
                        "CONTRACT-12 keyword offset drift");
AEGIS_ETW_STATIC_ASSERT(offsetof(aegis_etw_event_t, timestamp_ns) == 40,
                        "CONTRACT-12 timestamp offset drift");
AEGIS_ETW_STATIC_ASSERT(offsetof(aegis_etw_event_t, ext_data_len) == 68,
                        "CONTRACT-12 ext_data_len offset drift");
AEGIS_ETW_STATIC_ASSERT(offsetof(aegis_etw_event_t, ext_data_offset) == 72,
                        "CONTRACT-12 ext_data_offset offset drift");
AEGIS_ETW_STATIC_ASSERT(sizeof(aegis_etw_stats_t) == 16,
                        "CONTRACT-12 stats size drift");

#undef AEGIS_ETW_STATIC_ASSERT
#endif
