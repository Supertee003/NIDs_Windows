/* II01 - ETW Native Helper (C side)
 * AEGIS NIDS v5.0+
 *
 * Calls StartTraceW / ProcessTrace / EnableTraceEx2 against kernel + user-mode
 * providers. Buffers events in a per-session ring and invokes the registered
 * callback when an event is flushed.
 */

#include <windows.h>
#include <tdh.h>
#include <evntrace.h>
#include <evntcons.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#define AEGIS_ETW_BUILD 1
#include "../../shared/abi/etw_native_abi.h"
#include "../../shared/abi/etw_native_runtime.h"

#define AEGIS_ETW_BUFFER_SIZE (256 * 1024)

/* QLOSS-ETW-PACE-001: session loss counters. A real-time session keeps unsent
 * records in its own buffers, so a consumer that paces itself can move loss
 * INTO the provider instead of the pipeline queue. That is a silent-loss class
 * unless it is counted, so the helper exposes the controller's own accounting
 * (ControlTraceW QUERY): EventsLost is the session's discarded-record count and
 * FreeBuffers says how much room the pause still has. */
typedef struct {
    TRACEHANDLE session_handle;
    volatile LONG64 consumer_handle;
    EVENT_TRACE_PROPERTIES* properties;
    wchar_t session_name[64];
    aegis_etw_cb_t callback;
    void* callback_ctx;
    volatile LONG running;
    volatile LONG consumer_open_status;
    HANDLE consumer_thread;
    HANDLE consumer_ready_event;
    uint64_t qpc_frequency;
    uint8_t ext_buffer[AEGIS_ETW_BUFFER_SIZE];
} aegis_etw_session_t;

static aegis_etw_session_t g_session;
/* Static initialization keeps callback synchronization valid across restart. */
static SRWLOCK g_lock = SRWLOCK_INIT;
static SRWLOCK g_lifecycle_lock = SRWLOCK_INIT;

/* GAP-012 bullet 5: refuse ready for non-registered provider GUIDs.
 * EnableTraceEx2 succeeds silently for a GUID no provider registered, so
 * membership must be checked before the session exists. A size query
 * against the provider manifest is enough: registered -> the API reports
 * the required buffer (or success); not registered -> ERROR_NOT_FOUND.
 * Any other status is inconclusive and fails closed (rc -7) rather than
 * risking another silent-loss session. Returns 1 registered, 0 not
 * registered, -1 inconclusive. */
/* Microsoft-Windows-Kernel-Process: the pipeline only consumes ProcessStart
 * (Id 1); Thread/Image/Stop records are dropped by the pre-decode gate. Enable
 * only WINEVENT_KEYWORD_PROCESS (0x10) so the provider does not emit the rest.
 * The provider template (v0..v4) carries ImageName and no CommandLine field
 * (PROCESS-CMDLINE-001, E5 2026-11-18); PROCESS-CMDLINE-002 now recovers the
 * command line read-only from the started process on this same event. */
static const uint8_t k_kernel_process_guid[16] = {
    0xD6, 0x2C, 0xFB, 0x22, 0x7B, 0x0E, 0x2B, 0x42,
    0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16,
};
/* 2026-12-03 re-confirmation: asking for 0x10 and then for every keyword of this
 * provider still produced no CommandLine property, so the mask stays at the one
 * keyword the pipeline actually needs. */
#define AEGIS_WINEVENT_KEYWORD_PROCESS 0x10ULL

static int provider_is_registered(const uint8_t guid_bytes[16]) {
    GUID guid;
    memcpy(&guid, guid_bytes, sizeof(guid));
    ULONG size = 0;
    ULONG status = TdhEnumerateManifestProviderEvents(&guid, NULL, &size);
    if (status == ERROR_NOT_FOUND) return 0;
    if (status == ERROR_SUCCESS || status == ERROR_INSUFFICIENT_BUFFER) return 1;
    fprintf(stderr, "[ETW] provider metadata query inconclusive: status=%lu\n", status);
    return -1;
}

static int append_tlv(uint16_t kind, const uint8_t* data, uint16_t len, uint16_t* used) {
    if (data == NULL || used == NULL || (size_t)*used + 4u + len > AEGIS_ETW_BUFFER_SIZE ||
        (size_t)*used + 4u + len > UINT16_MAX) return 0;
    uint8_t* dst = g_session.ext_buffer + *used;
    memcpy(dst, &kind, sizeof(kind));
    memcpy(dst + 2, &len, sizeof(len));
    memcpy(dst + 4, data, len);
    *used = (uint16_t)(*used + 4u + len);
    return 1;
}

/* PROCESS-CMDLINE-002: Kernel-Process ProcessStart (Id 1, v0..v4) has no
 * CommandLine field (PROCESS-CMDLINE-001, E5 2026-11-18). Recover it read-only
 * from the started process and carry the bytes on the EXISTING AEGT TLV kind 2
 * channel. No CanonicalEvent field, rule, golden vector, authority or
 * host-effect change. NtQueryInformationProcess is resolved dynamically so the
 * helper keeps its current import table. */
typedef struct {
    unsigned short Length;
    unsigned short MaximumLength;
    wchar_t* Buffer;
} aegis_unicode_string_t;
typedef long aegis_ntstatus_t;
typedef aegis_ntstatus_t (NTAPI *aegis_query_process_info_fn)(
    HANDLE, int, void*, unsigned long, unsigned long*);

static int append_process_command_line(uint32_t process_id, uint16_t* used) {
    if (process_id == 0 || used == NULL) return 0;
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == NULL) return 0;
    aegis_query_process_info_fn query = (aegis_query_process_info_fn)
        GetProcAddress(ntdll, "NtQueryInformationProcess");
    if (query == NULL) return 0;

    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, process_id);
    if (process == NULL) return 0; /* short-lived process: counted as no command line */

    uint8_t raw[8192];
    unsigned long need = 0;
    aegis_ntstatus_t status = query(process, 60, raw, (unsigned long)sizeof(raw), &need);
    CloseHandle(process);
    if (status < 0 || need < (unsigned long)sizeof(aegis_unicode_string_t) ||
        need > (unsigned long)sizeof(raw)) return 0;

    const aegis_unicode_string_t* text = (const aegis_unicode_string_t*)raw;
    if (text->Length == 0 || text->Length > 4096 || (text->Length % sizeof(wchar_t)) != 0) return 0;
    uintptr_t base = (uintptr_t)raw;
    uintptr_t begin = (uintptr_t)text->Buffer;
    if (begin < base || begin + text->Length > base + need) return 0; /* reject alien pointer */

    int wide_len = (int)(text->Length / sizeof(wchar_t));
    int out_len = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
        (const wchar_t*)begin, wide_len, NULL, 0, NULL, NULL);
    if (out_len <= 0 || out_len > 4096) return 0;
    uint8_t out[4096];
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
        (const wchar_t*)begin, wide_len, (char*)out, out_len, NULL, NULL) <= 0) return 0;
    return append_tlv(AEGIS_ETW_TLV_CMDLINE, out, (uint16_t)out_len, used);
}

static void append_property_utf8(PEVENT_RECORD rec, LPCWSTR property, uint16_t kind, uint16_t* used) {
    PROPERTY_DATA_DESCRIPTOR desc = {0};
    desc.PropertyName = (ULONGLONG)(ULONG_PTR)property;
    ULONG size = 0;
    if (TdhGetPropertySize(rec, 0, NULL, 1, &desc, &size) != ERROR_SUCCESS || size == 0 || size > 4096) return;
    uint8_t raw[4096];
    if (TdhGetProperty(rec, 0, NULL, 1, &desc, size, raw) != ERROR_SUCCESS) return;
    int wide_len = (int)(size / sizeof(wchar_t));
    while (wide_len > 0 && ((wchar_t*)raw)[wide_len - 1] == L'\0') wide_len--;
    if (wide_len <= 0) return;
    int out_len = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                                      (const wchar_t*)raw, wide_len, NULL, 0, NULL, NULL);
    if (out_len <= 0 || out_len > 4096) return;
    uint8_t out[4096];
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                            (const wchar_t*)raw, wide_len, (char*)out, out_len, NULL, NULL) <= 0) return;
    append_tlv(kind, out, (uint16_t)out_len, used);
}

static void append_property_u32(PEVENT_RECORD rec, LPCWSTR property, uint16_t kind, uint16_t* used) {
    PROPERTY_DATA_DESCRIPTOR desc = {0};
    desc.PropertyName = (ULONGLONG)(ULONG_PTR)property;
    ULONG size = sizeof(uint32_t);
    uint32_t value = 0;
    if (TdhGetProperty(rec, 0, NULL, 1, &desc, size, (PBYTE)&value) == ERROR_SUCCESS) {
        append_tlv(kind, (const uint8_t*)&value, sizeof(value), used);
    }
}

static int is_kernel_process_start(PEVENT_RECORD rec) {
    return rec->EventHeader.EventDescriptor.Id == 1 &&
           memcmp(&rec->EventHeader.ProviderId, k_kernel_process_guid, 16) == 0;
}

static uint16_t decode_tdh_properties(PEVENT_RECORD rec) {
    uint32_t magic = AEGIS_ETW_TLV_MAGIC;
    uint16_t used = sizeof(magic);
    memcpy(g_session.ext_buffer, &magic, sizeof(magic));
    /* Names are intentionally allow-listed; unknown provider properties are ignored. */
    append_property_utf8(rec, L"ImageName", AEGIS_ETW_TLV_IMAGE, &used);
    /* A provider that really publishes CommandLine wins; otherwise recover it
     * from the started process on Kernel-Process ProcessStart only. Never
     * fabricate bytes for a host whose event template has no such field. */
    const uint16_t cmdline_before = used;
    append_property_utf8(rec, L"CommandLine", AEGIS_ETW_TLV_CMDLINE, &used);
    if (used == cmdline_before && is_kernel_process_start(rec)) {
        uint32_t process_id = 0;
        PROPERTY_DATA_DESCRIPTOR desc = {0};
        desc.PropertyName = (ULONGLONG)(ULONG_PTR)L"ProcessID";
        unsigned long size = sizeof(process_id);
        if (TdhGetProperty(rec, 0, NULL, 1, &desc, size, (PBYTE)&process_id) == ERROR_SUCCESS) {
            append_process_command_line(process_id, &used);
        }
    }
    append_property_utf8(rec, L"FileName", AEGIS_ETW_TLV_FILE, &used);
    append_property_utf8(rec, L"KeyName", AEGIS_ETW_TLV_REGISTRY, &used);
    append_property_u32(rec, L"ParentId", AEGIS_ETW_TLV_PARENT_PID, &used);
    return used;
}

static void NTAPI event_record_callback(_In_ PEVENT_RECORD rec) {
    if (rec == NULL || rec->EventHeader.EventDescriptor.Id == 0) return;
    aegis_etw_event_t out = {0};
    out.event_id = rec->EventHeader.EventDescriptor.Id;
    memcpy(out.provider_guid, &rec->EventHeader.ProviderId, sizeof(out.provider_guid));
    out.version = rec->EventHeader.EventDescriptor.Version;
    out.channel = rec->EventHeader.EventDescriptor.Channel;
    out.level = rec->EventHeader.EventDescriptor.Level;
    out.opcode = rec->EventHeader.EventDescriptor.Opcode;
    out.task = rec->EventHeader.EventDescriptor.Task;
    out.keyword = rec->EventHeader.EventDescriptor.Keyword;
    if (!aegis_etw_qpc_to_ns((int64_t)rec->EventHeader.TimeStamp.QuadPart,
                             g_session.qpc_frequency, &out.timestamp_ns)) {
        fprintf(stderr, "[ETW] invalid QPC timestamp; dropping event_id=%lu\n",
                rec->EventHeader.EventDescriptor.Id);
        return;
    }
    out.process_id = rec->EventHeader.ProcessId;
    out.thread_id = rec->EventHeader.ThreadId;

    /* Decode allow-listed event properties through TDH into a bounded TLV. */
    uint16_t ext_len = decode_tdh_properties(rec);
    if (rec->ExtendedData != NULL && rec->ExtendedDataCount > 0) {
        for (USHORT i = 0; i < rec->ExtendedDataCount; i++) {
            if (rec->ExtendedData[i].ExtType == EVENT_HEADER_EXT_TYPE_RELATED_ACTIVITYID) continue;
            USHORT dlen = rec->ExtendedData[i].DataSize;
            if ((size_t)ext_len + 4u + dlen > AEGIS_ETW_BUFFER_SIZE ||
                (size_t)ext_len + 4u + dlen > UINT16_MAX) break;
            /* Preserve raw extended data only as a length-delimited TLV. */
            uint16_t raw_kind = 0x7FFF;
            memcpy(g_session.ext_buffer + ext_len, &raw_kind, sizeof(raw_kind));
            memcpy(g_session.ext_buffer + ext_len + 2, &dlen, sizeof(dlen));
            memcpy(g_session.ext_buffer + ext_len + 4,
                   (const void*)(ULONG_PTR)rec->ExtendedData[i].DataPtr, dlen);
            ext_len = (uint16_t)(ext_len + 4u + dlen);
        }
    }
    out.ext_data_len = ext_len;
    out.ext_data_offset = 0;

    AcquireSRWLockExclusive(&g_lock);
    if (g_session.callback && InterlockedCompareExchange(&g_session.running, 1, 1)) {
        g_session.callback(g_session.callback_ctx, &out, g_session.ext_buffer, ext_len);
    }
    ReleaseSRWLockExclusive(&g_lock);
}

static DWORD WINAPI consumer_thread(LPVOID arg) {
    (void)arg;
    PROCESSTRACE_HANDLE trace = OpenTraceW(&((EVENT_TRACE_LOGFILEW){
        .LoggerName = g_session.session_name,
        .ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
        .EventRecordCallback = event_record_callback,
    }));
    if (trace == INVALID_PROCESSTRACE_HANDLE) {
        DWORD error = GetLastError();
        InterlockedExchange(&g_session.consumer_open_status,
                            (LONG)(error ? error : ERROR_INVALID_HANDLE));
        InterlockedExchange64(&g_session.consumer_handle, 0);
        if (g_session.consumer_ready_event) SetEvent(g_session.consumer_ready_event);
        return 1;
    }
    InterlockedExchange(&g_session.consumer_open_status, 0);
    InterlockedExchange64(&g_session.consumer_handle, (LONG64)trace);
    if (g_session.consumer_ready_event) SetEvent(g_session.consumer_ready_event);
    ProcessTrace(&trace, 1, NULL, NULL);
    if (InterlockedCompareExchange64(&g_session.consumer_handle, 0, (LONG64)trace) == (LONG64)trace)
        CloseTrace(trace);
    return 0;
}

static int cleanup_failed_consumer_start(int start_error) {
    InterlockedExchange(&g_session.running, 0);
    ULONG stop_status = ControlTraceW(g_session.session_handle, g_session.session_name,
                                      g_session.properties, EVENT_TRACE_CONTROL_STOP);
    if (stop_status != ERROR_SUCCESS && stop_status != ERROR_WMI_INSTANCE_NOT_FOUND) {
        fprintf(stderr, "[ETW] cleanup after consumer start failure failed: status=%lu; retaining resources\n",
                stop_status);
        return start_error;
    }
    if (g_session.consumer_thread) {
        DWORD wait_result = WaitForSingleObject(g_session.consumer_thread, INFINITE);
        if (wait_result != WAIT_OBJECT_0) {
            DWORD error = (wait_result == WAIT_FAILED) ? GetLastError() : ERROR_INVALID_DATA;
            fprintf(stderr, "[ETW] consumer join after start failure failed: result=%lu error=%lu; retaining resources\n",
                    wait_result, error);
            return AEGIS_ETW_ERR_CLOSE;
        }
        CloseHandle(g_session.consumer_thread);
        g_session.consumer_thread = NULL;
    }
    g_session.session_handle = 0;
    if (g_session.consumer_ready_event) {
        CloseHandle(g_session.consumer_ready_event);
        g_session.consumer_ready_event = NULL;
    }
    if (g_session.properties) {
        free(g_session.properties);
        g_session.properties = NULL;
    }
    g_session.qpc_frequency = 0;
    return start_error;
}

static int aegis_etw_start_impl(const char* session_name, const uint8_t (*providers)[16], size_t provider_count) {
    if (g_session.session_handle != 0 || g_session.consumer_thread != NULL ||
        g_session.consumer_ready_event != NULL || g_session.properties != NULL) {
        fprintf(stderr, "[ETW] start rejected: session already active\\n");
        return -1;
    }
    LARGE_INTEGER qpc_frequency;
    if (!QueryPerformanceFrequency(&qpc_frequency) || qpc_frequency.QuadPart <= 0) {
        fprintf(stderr, "[ETW] QueryPerformanceFrequency failed; refusing QPC session\n");
        return AEGIS_ETW_ERR_QPC_CLOCK;
    }
    g_session.qpc_frequency = (uint64_t)qpc_frequency.QuadPart;
    /* ETW-STR-046: checked conversion. An unchecked MultiByteToWideChar
     * can truncate without NUL-terminating (or best-fit map invalid
     * UTF-8), handing StartTraceW a garbage session name. The Zig caller
     * passes a short constant today, but the C boundary must not trust
     * that: conversion failure fails closed before any handle exists. */
    if (!session_name || session_name[0] == '\0' ||
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, session_name, -1,
                            g_session.session_name, 64) <= 0) {
        fprintf(stderr, "[ETW] invalid session name (empty, invalid UTF-8, or too long)\\n");
        return -5;
    }
    /* GAP-012 bullet 5: validate every requested provider against host
     * registration BEFORE any session state exists, so an unknown GUID can
     * never produce a ready session with zero events. rc -6 = not
     * registered, rc -7 = registration query inconclusive (fail closed). */
    for (size_t i = 0; i < provider_count; i++) {
        int registered = provider_is_registered(providers[i]);
        if (registered == 0) {
            fprintf(stderr, "[ETW] provider %zu is not host-registered; refusing ready state\n", i);
            return -6;
        }
        if (registered < 0) {
            fprintf(stderr, "[ETW] provider %zu registration unknown; refusing ready state\n", i);
            return -7;
        }
    }
    size_t prop_size = sizeof(EVENT_TRACE_PROPERTIES) + 256 * sizeof(WCHAR);
    g_session.properties = (EVENT_TRACE_PROPERTIES*)calloc(1, prop_size);
    if (!g_session.properties) {
        fprintf(stderr, "[ETW] properties allocation failed\\n");
        return -2;
    }
    g_session.properties->Wnode.BufferSize = (ULONG)prop_size;
    g_session.properties->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    g_session.properties->Wnode.ClientContext = 1; // QPC
    g_session.properties->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    g_session.properties->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    g_session.properties->BufferSize = 256;
    g_session.properties->MinimumBuffers = 8;
    g_session.properties->MaximumBuffers = 32;

    ULONG status = StartTraceW(&g_session.session_handle, g_session.session_name, g_session.properties);
    if (status == ERROR_ALREADY_EXISTS) {
        // A stale session must not be treated as ours: stop it and create a
        // clean session so provider state and callback ownership are known.
        ULONG stop_status = ControlTraceW(g_session.session_handle, g_session.session_name,
                                          g_session.properties, EVENT_TRACE_CONTROL_STOP);
        fprintf(stderr, "[ETW] stale session stop status=%lu\\n", stop_status);
        g_session.session_handle = 0;
        status = StartTraceW(&g_session.session_handle, g_session.session_name, g_session.properties);
    }
    if (status != ERROR_SUCCESS) {
        fprintf(stderr, "[ETW] StartTraceW failed: status=%lu\\n", status);
        free(g_session.properties);
        g_session.properties = NULL;
        return (int)status;
    }

    size_t enabled_providers = 0;
    for (size_t i = 0; i < provider_count; i++) {
        GUID guid;
        memcpy(&guid, providers[i], 16);
        ENABLE_TRACE_PARAMETERS params = {0};
        params.Version = ENABLE_TRACE_PARAMETERS_VERSION_2;
        params.EnableProperty = EVENT_ENABLE_PROPERTY_SID | EVENT_ENABLE_PROPERTY_TS_ID |
                                  EVENT_ENABLE_PROPERTY_STACK_TRACE;
        const uint64_t match_any =
            memcmp(providers[i], k_kernel_process_guid, 16) == 0 ? AEGIS_WINEVENT_KEYWORD_PROCESS : 0ULL;
        status = EnableTraceEx2(g_session.session_handle, &guid, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                                TRACE_LEVEL_VERBOSE, match_any, 0, 0, &params);
        if (status != ERROR_SUCCESS) {
            fprintf(stderr, "[ETW] EnableTraceEx2 failed for provider %zu: %lu\n", i, status);
        } else {
            enabled_providers++;
        }
    }

    if (enabled_providers == 0) {
        fprintf(stderr, "[ETW] no providers enabled; refusing ready state\n");
        ULONG stop_status = ControlTraceW(g_session.session_handle, g_session.session_name,
                                          g_session.properties, EVENT_TRACE_CONTROL_STOP);
        if (stop_status == ERROR_SUCCESS || stop_status == ERROR_WMI_INSTANCE_NOT_FOUND) {
            g_session.session_handle = 0;
            free(g_session.properties);
            g_session.properties = NULL;
        } else {
            fprintf(stderr, "[ETW] cleanup after provider enable failure failed: status=%lu; retaining session state\n",
                    stop_status);
        }
        return -4;
    }

    InterlockedExchange(&g_session.running, 1);
    g_session.consumer_ready_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!g_session.consumer_ready_event) {
        DWORD error = GetLastError();
        InterlockedExchange(&g_session.running, 0);
        ULONG stop_status = ControlTraceW(g_session.session_handle, g_session.session_name,
                                          g_session.properties, EVENT_TRACE_CONTROL_STOP);
        if (stop_status == ERROR_SUCCESS || stop_status == ERROR_WMI_INSTANCE_NOT_FOUND) {
            g_session.session_handle = 0;
            free(g_session.properties);
            g_session.properties = NULL;
        } else {
            fprintf(stderr, "[ETW] cleanup after readiness-event failure failed: status=%lu; retaining session state\n",
                    stop_status);
        }
        fprintf(stderr, "[ETW] CreateEventW failed: error=%lu\n", error);
        return -10;
    }
    InterlockedExchange(&g_session.consumer_open_status, INT32_MIN);
    g_session.consumer_thread = CreateThread(NULL, 0, consumer_thread, NULL, 0, NULL);
    if (!g_session.consumer_thread) {
        fprintf(stderr, "[ETW] CreateThread failed: error=%lu\\n", GetLastError());
        InterlockedExchange(&g_session.running, 0);
        ULONG stop_status = ControlTraceW(g_session.session_handle, g_session.session_name,
                                          g_session.properties, EVENT_TRACE_CONTROL_STOP);
        if (stop_status == ERROR_SUCCESS || stop_status == ERROR_WMI_INSTANCE_NOT_FOUND) {
            g_session.session_handle = 0;
            free(g_session.properties);
            g_session.properties = NULL;
            CloseHandle(g_session.consumer_ready_event);
            g_session.consumer_ready_event = NULL;
        } else {
            fprintf(stderr, "[ETW] cleanup after CreateThread failure failed: status=%lu; retaining session state\\n",
                    stop_status);
            CloseHandle(g_session.consumer_ready_event);
            g_session.consumer_ready_event = NULL;
        }
        return -3;
    }
    DWORD wait_result = WaitForSingleObject(g_session.consumer_ready_event,
                                            AEGIS_ETW_READY_TIMEOUT_MS);
    int wait_status = (wait_result == WAIT_OBJECT_0) ? AEGIS_ETW_WAIT_SIGNALED :
                      (wait_result == WAIT_TIMEOUT) ? AEGIS_ETW_WAIT_TIMEOUT :
                      AEGIS_ETW_WAIT_FAILED;
    LONG open_status = InterlockedCompareExchange(&g_session.consumer_open_status, 0, 0);
    int ready_error = aegis_etw_classify_consumer_ready(wait_status, (int)open_status);
    if (ready_error != 0) {
        DWORD wait_error = wait_result == WAIT_FAILED ? GetLastError() : 0;
        fprintf(stderr, "[ETW] consumer readiness failed: result=%lu open_status=%ld error=%lu\n",
                wait_result, (long)open_status, wait_error);
        return cleanup_failed_consumer_start(ready_error);
    }
    return 0;
}

int aegis_etw_start(const char* session_name, const uint8_t (*providers)[16], size_t provider_count) {
    AcquireSRWLockExclusive(&g_lifecycle_lock);
    int rc = aegis_etw_start_impl(session_name, providers, provider_count);
    ReleaseSRWLockExclusive(&g_lifecycle_lock);
    return rc;
}

static int aegis_etw_stop_impl(const char* session_name) {
    (void)session_name;
    InterlockedExchange(&g_session.running, 0);

    /* Finish an in-flight callback before allowing its Zig context to die. */
    AcquireSRWLockExclusive(&g_lock);
    g_session.callback = NULL;
    g_session.callback_ctx = NULL;
    ReleaseSRWLockExclusive(&g_lock);

    if (g_session.session_handle) {
        ULONG status = ControlTraceW(g_session.session_handle, g_session.session_name,
                                     g_session.properties, EVENT_TRACE_CONTROL_STOP);
        if (status != ERROR_SUCCESS && status != ERROR_WMI_INSTANCE_NOT_FOUND) {
            fprintf(stderr, "[ETW] ControlTrace stop failed: status=%lu; retaining session resources\\n", status);
            if (g_session.consumer_thread && g_session.consumer_ready_event) {
                DWORD ready_result = WaitForSingleObject(g_session.consumer_ready_event,
                                                         AEGIS_ETW_READY_TIMEOUT_MS);
                if (ready_result != WAIT_OBJECT_0) {
                    DWORD error = (ready_result == WAIT_FAILED) ? GetLastError() : ERROR_INVALID_DATA;
                    fprintf(stderr, "[ETW] consumer readiness wait failed: result=%lu error=%lu\\n",
                            ready_result, error);
                    return aegis_etw_classify_stop(0, 0);
                }
                LONG64 trace_value = InterlockedExchange64(&g_session.consumer_handle, 0);
                if (trace_value != 0) {
                    ULONG close_status = CloseTrace((PROCESSTRACE_HANDLE)trace_value);
                    if (close_status != ERROR_SUCCESS && close_status != ERROR_CTX_CLOSE_PENDING) {
                        fprintf(stderr, "[ETW] CloseTrace after stop failure failed: status=%lu\\n", close_status);
                        return aegis_etw_classify_stop(0, 0);
                    }
                }
                DWORD wait_result = WaitForSingleObject(g_session.consumer_thread, INFINITE);
                if (wait_result != WAIT_OBJECT_0) {
                    DWORD error = (wait_result == WAIT_FAILED) ? GetLastError() : ERROR_INVALID_DATA;
                    fprintf(stderr, "[ETW] consumer join after stop failure failed: result=%lu error=%lu\\n",
                            wait_result, error);
                    return aegis_etw_classify_stop(0, 0);
                }
                CloseHandle(g_session.consumer_thread);
                g_session.consumer_thread = NULL;
            }
            return aegis_etw_classify_stop(0, 1);
        }
        g_session.session_handle = 0;
    }
    if (g_session.consumer_thread) {
        /* A successful stop of a real-time session releases ProcessTrace.
         * Do not release session state unless the worker is actually joined. */
        DWORD wait_result = WaitForSingleObject(g_session.consumer_thread, INFINITE);
        if (wait_result != WAIT_OBJECT_0) {
            DWORD error = (wait_result == WAIT_FAILED) ? GetLastError() : ERROR_INVALID_DATA;
            fprintf(stderr, "[ETW] consumer join failed: result=%lu error=%lu; retaining resources\\n",
                    wait_result, error);
            return aegis_etw_classify_stop(1, 0);
        }
        CloseHandle(g_session.consumer_thread);
        g_session.consumer_thread = NULL;
    }
    if (g_session.consumer_ready_event) {
        CloseHandle(g_session.consumer_ready_event);
        g_session.consumer_ready_event = NULL;
    }
    if (g_session.properties) {
        free(g_session.properties);
        g_session.properties = NULL;
    }
    g_session.qpc_frequency = 0;
    return aegis_etw_classify_stop(1, 1);
}

int aegis_etw_stop(const char* session_name) {
    AcquireSRWLockExclusive(&g_lifecycle_lock);
    int rc = aegis_etw_stop_impl(session_name);
    ReleaseSRWLockExclusive(&g_lifecycle_lock);
    return rc;
}

/* QLOSS-ETW-PACE-001: read this session's own loss accounting.
 *
 * ControlTraceW(QUERY) writes into the EVENT_TRACE_PROPERTIES it is given, and
 * the stored `g_session.properties` is what stop relies on, so the query uses a
 * scratch buffer: asking a question must not disturb the state used to end the
 * session. Returns 0 only on ERROR_SUCCESS; any other status is reported to the
 * caller, which keeps its previously published values rather than inventing a
 * zero. The lifecycle lock is taken shared so a query can never race stop. */
int aegis_etw_query_stats(aegis_etw_stats_t* out) {
    if (out == NULL) return -1;
    memset(out, 0, sizeof(*out));

    AcquireSRWLockShared(&g_lifecycle_lock);
    if (g_session.session_handle == 0) {
        ReleaseSRWLockShared(&g_lifecycle_lock);
        return -2;
    }
    size_t prop_size = sizeof(EVENT_TRACE_PROPERTIES) + 256 * sizeof(WCHAR);
    EVENT_TRACE_PROPERTIES* props = (EVENT_TRACE_PROPERTIES*)calloc(1, prop_size);
    if (props == NULL) {
        ReleaseSRWLockShared(&g_lifecycle_lock);
        return -3;
    }
    props->Wnode.BufferSize = (ULONG)prop_size;
    props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);

    ULONG status = ControlTraceW(g_session.session_handle, g_session.session_name,
                                 props, EVENT_TRACE_CONTROL_QUERY);
    if (status == ERROR_SUCCESS) {
        out->events_lost = props->EventsLost;
        out->realtime_buffers_lost = props->RealTimeBuffersLost;
        out->log_buffers_lost = props->LogBuffersLost;
        out->free_buffers = props->FreeBuffers;
    }
    free(props);
    ReleaseSRWLockShared(&g_lifecycle_lock);
    return (int)status;
}

int aegis_etw_set_callback(aegis_etw_cb_t cb, void* ctx) {
    AcquireSRWLockExclusive(&g_lifecycle_lock);
    AcquireSRWLockExclusive(&g_lock);
    g_session.callback = cb;
    g_session.callback_ctx = ctx;
    ReleaseSRWLockExclusive(&g_lock);
    ReleaseSRWLockExclusive(&g_lifecycle_lock);
    return 0;
}
