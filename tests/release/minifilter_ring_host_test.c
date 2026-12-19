/* Host regression harness for the real minifilter ring storage functions in
 * drivers/minifilter/aegis_minifilter_comm.c (RING-DYNAMIC-001).
 *
 * Compiled as a user-mode executable against tests/release/minifilter_ring_stub
 * with -DAEGIS_RING_HOST_TEST. It exercises the exact production C code for
 * init/write/read/stats/destroy with simulated pool allocation; it does not
 * load a driver and is E2 evidence only.
 */
#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fltKernel.h"
#include "aegis_minifilter.h"

/* Required by aegis_minifilter_comm.c (extern in real driver). */
PFLT_FILTER g_FilterHandle = NULL;
PAEGIS_RING_BUFFER g_EventRing = NULL;

static size_t g_live_allocs = 0;
static int    g_fail_next_allocs = 0;
static long long g_clock_ticks = 0;

PVOID ExAllocatePool2(POOL_FLAGS Flags, size_t NumberOfBytes, ULONG Tag)
{
    void* p;
    (void)Flags;
    (void)Tag;
    if (g_fail_next_allocs > 0) {
        g_fail_next_allocs--;
        return NULL;
    }
    p = malloc(NumberOfBytes);
    if (!p) return NULL;
    memset(p, 0xCC, NumberOfBytes);
    g_live_allocs++;
    return p;
}

VOID ExFreePoolWithTag(PVOID Pool, ULONG Tag)
{
    (void)Tag;
    assert(Pool != NULL);
    assert(g_live_allocs > 0);
    free(Pool);
    g_live_allocs--;
}

VOID KeQuerySystemTime(PLARGE_INTEGER CurrentTime)
{
    g_clock_ticks++;
    CurrentTime->QuadPart = g_clock_ticks;
}

static void make_path(WCHAR* out, ULONG seq)
{
    char tmp[64];
    int n;
    sprintf(tmp, "C:\\storm\\file_%lu.tmp", (unsigned long)seq);
    n = (int)strlen(tmp);
    assert(n < 219);
    for (int i = 0; i <= n; i++) out[i] = (WCHAR)(unsigned char)tmp[i];
}

static void expect_empty_stats(void)
{
    ULONG total = 99, dropped = 99, used = 99, cap = 0;
    AegisRingGetStats(&total, &dropped, &used, &cap);
    assert(total == 0);
    assert(dropped == 0);
    assert(used == 0);
    /* 139 chunks * 1024 records * 472 bytes = 67,178,496 >= 64 MiB. */
    assert(cap >= (ULONG)AEGIS_RING_MAX_SIZE);
}

static void test_basic_fifo_and_stats(void)
{
    WCHAR path[220];
    PUCHAR buf = (PUCHAR)malloc(256u * 1024u);
    ULONG total = 0, dropped = 0, used = 0, cap = 0, n = 0;

    assert(sizeof(AEGIS_EVENT_RECORD) == 472);
    assert(offsetof(AEGIS_EVENT_RECORD, Timestamp) == 16);
    assert(offsetof(AEGIS_EVENT_RECORD, NameLen) == 28);
    assert(offsetof(AEGIS_EVENT_RECORD, Path) == 30);
    assert(buf != NULL);

    assert(AegisRingInitialize(AEGIS_RING_SIZE) == STATUS_SUCCESS);
    expect_empty_stats();

    for (ULONG i = 1; i <= 3; i++) {
        make_path(path, i);
        assert(AegisRingWriteEvent(AEGIS_EVT_FILE, i, i + 10,
            (NTSTATUS)(i * 100), path) == STATUS_SUCCESS);
    }
    AegisRingGetStats(&total, &dropped, &used, &cap);
    assert(total == 3 && dropped == 0);
    assert(used == 3u * sizeof(AEGIS_EVENT_RECORD));

    memset(buf, 0, 256u * 1024u);
    n = AegisRingReadEvents(buf, 256u * 1024u);
    assert(n == 3u * (ULONG)sizeof(AEGIS_EVENT_RECORD));
    for (ULONG i = 1; i <= 3; i++) {
        const AEGIS_EVENT_RECORD* rec =
            (const AEGIS_EVENT_RECORD*)(buf + (i - 1) * sizeof(AEGIS_EVENT_RECORD));
        char expect[64];
        ULONG len = 0;
        assert(rec->EventType == AEGIS_EVT_FILE);
        assert(rec->Size == sizeof(AEGIS_EVENT_RECORD));
        assert(rec->ProcessId == i);
        assert(rec->ParentPid == i + 10);
        assert(rec->Status == (NTSTATUS)(i * 100));
        assert(rec->Timestamp.QuadPart > 0);
        sprintf(expect, "C:\\storm\\file_%lu.tmp", (unsigned long)i);
        while (expect[len]) len++;
        assert(rec->NameLen == len);
        for (ULONG j = 0; j < len; j++)
            assert(rec->Path[j] == (WCHAR)(unsigned char)expect[j]);
    }
    AegisRingGetStats(&total, &dropped, &used, &cap);
    assert(total == 3 && dropped == 0 && used == 0);

    AegisRingDestroy();
    assert(g_live_allocs == 0);
    assert(AegisRingReadEvents(buf, 256u * 1024u) == 0);
    free(buf);
}

/* Regression for the 2026-12-19 resume storm: the fixed 16 MiB ring held
 * 35,544 records and refused 5,961 more (>41,505 in one burst). With dynamic
 * chunks the same 45,000-record burst must be accepted and drained in FIFO
 * order with DroppedEvents still 0. */
static void test_resume_storm_45000_records_no_drop(void)
{
    enum { STORM = 45000 };
    WCHAR path[220];
    PUCHAR buf = (PUCHAR)malloc(256u * 1024u);
    size_t recovered = 0;
    ULONG total = 0, dropped = 0, used = 0, cap = 0, n = 0;

    assert(buf != NULL);
    assert(AegisRingInitialize(AEGIS_RING_SIZE) == STATUS_SUCCESS);

    for (ULONG i = 0; i < STORM; i++) {
        make_path(path, i);
        assert(AegisRingWriteEvent(AEGIS_EVT_FILE, i + 1, 7, 0, path)
            == STATUS_SUCCESS);
    }
    AegisRingGetStats(&total, &dropped, &used, &cap);
    assert(total == STORM);
    assert(dropped == 0);
    assert(used == (ULONG)STORM * (ULONG)sizeof(AEGIS_EVENT_RECORD));

    while ((n = AegisRingReadEvents(buf, 256u * 1024u)) > 0) {
        assert(n % (ULONG)sizeof(AEGIS_EVENT_RECORD) == 0);
        for (ULONG off = 0; off < n; off += (ULONG)sizeof(AEGIS_EVENT_RECORD)) {
            const AEGIS_EVENT_RECORD* rec =
                (const AEGIS_EVENT_RECORD*)(buf + off);
            assert(rec->Size == sizeof(AEGIS_EVENT_RECORD));
            assert(rec->ProcessId == (ULONG)recovered + 1);
            assert(rec->ParentPid == 7);
            assert(rec->EventType == AEGIS_EVT_FILE);
            recovered++;
        }
    }
    assert(recovered == STORM);
    AegisRingGetStats(&total, &dropped, &used, &cap);
    assert(total == STORM);
    assert(dropped == 0);
    assert(used == 0);

    /* After the backlog drains, memory returns to ring + retained chunks. */
    assert(g_live_allocs > 1);
    assert(g_live_allocs <= 1 + 40);
    AegisRingDestroy();
    assert(g_live_allocs == 0);
    free(buf);
}

static void test_interleaved_recycle_preserves_fifo(void)
{
    enum { FIRST = 3000, MID = 2500, SECOND = 5000, TOTAL = FIRST + SECOND };
    WCHAR path[220];
    const size_t mid_bytes = MID * sizeof(AEGIS_EVENT_RECORD);
    PUCHAR buf = (PUCHAR)malloc(mid_bytes);
    size_t expected = 0;

    assert(buf != NULL);
    assert(AegisRingInitialize(AEGIS_RING_SIZE) == STATUS_SUCCESS);

    for (ULONG i = 0; i < FIRST; i++) {
        make_path(path, i);
        assert(AegisRingWriteEvent(AEGIS_EVT_FILE, i + 1, 0, 0, path)
            == STATUS_SUCCESS);
    }
    /* Read exactly MID records (outSize is a multiple of the record size). */
    ULONG n = AegisRingReadEvents(buf, (ULONG)mid_bytes);
    assert(n == (ULONG)mid_bytes);
    for (ULONG off = 0; off < n; off += (ULONG)sizeof(AEGIS_EVENT_RECORD)) {
        const AEGIS_EVENT_RECORD* rec =
            (const AEGIS_EVENT_RECORD*)(buf + off);
        assert(rec->ProcessId == (ULONG)expected + 1);
        expected++;
    }
    assert(expected == MID);

    for (ULONG i = FIRST; i < TOTAL; i++) {
        make_path(path, i);
        assert(AegisRingWriteEvent(AEGIS_EVT_FILE, i + 1, 0, 0, path)
            == STATUS_SUCCESS);
    }
    while ((n = AegisRingReadEvents(buf, (ULONG)mid_bytes)) > 0) {
        assert(n % (ULONG)sizeof(AEGIS_EVENT_RECORD) == 0);
        for (ULONG off = 0; off < n; off += (ULONG)sizeof(AEGIS_EVENT_RECORD)) {
            const AEGIS_EVENT_RECORD* rec =
                (const AEGIS_EVENT_RECORD*)(buf + off);
            assert(rec->ProcessId == (ULONG)expected + 1);
            expected++;
        }
    }
    assert(expected == TOTAL);
    AegisRingDestroy();
    assert(g_live_allocs == 0);
    free(buf);
}

static void test_hard_cap_drops_are_counted(void)
{
    enum { WRITE = 143000 };
    const ULONG chunk_payload =
        AEGIS_RING_CHUNK_RECORDS * (ULONG)sizeof(AEGIS_EVENT_RECORD);
    const ULONG max_chunks = (AEGIS_RING_MAX_SIZE + chunk_payload - 1) / chunk_payload;
    const ULONG capacity = max_chunks * AEGIS_RING_CHUNK_RECORDS;
    WCHAR path[220];
    PUCHAR buf = NULL;
    ULONG accepted = 0, refused = 0;
    ULONG total = 0, dropped = 0, used = 0, cap = 0;

    assert(AegisRingInitialize(AEGIS_RING_SIZE) == STATUS_SUCCESS);
    for (ULONG i = 0; i < WRITE; i++) {
        make_path(path, i);
        NTSTATUS st = AegisRingWriteEvent(AEGIS_EVT_FILE, i + 1, 0, 0, path);
        if (st == STATUS_SUCCESS) {
            accepted++;
        } else {
            assert(st == STATUS_INSUFFICIENT_RESOURCES);
            refused++;
        }
    }
    assert(accepted == capacity);
    assert(refused == WRITE - capacity);
    assert(refused > 0);
    AegisRingGetStats(&total, &dropped, &used, &cap);
    assert(total == capacity);
    assert(dropped == refused);
    assert(used == capacity * (ULONG)sizeof(AEGIS_EVENT_RECORD));
    assert(cap >= (ULONG)AEGIS_RING_MAX_SIZE);

    /* Drain everything and verify the oldest records survived in order. */
    buf = (PUCHAR)malloc(1024u * 1024u);
    assert(buf != NULL);
    size_t recovered = 0;
    ULONG n;
    while ((n = AegisRingReadEvents(buf, 1024u * 1024u)) > 0) {
        for (ULONG off = 0; off < n; off += (ULONG)sizeof(AEGIS_EVENT_RECORD)) {
            const AEGIS_EVENT_RECORD* rec =
                (const AEGIS_EVENT_RECORD*)(buf + off);
            assert(rec->ProcessId == (ULONG)recovered + 1);
            recovered++;
        }
    }
    assert(recovered == capacity);
    AegisRingGetStats(&total, &dropped, &used, &cap);
    assert(total == capacity && dropped == refused && used == 0);
    assert(g_live_allocs <= 1 + 40);
    AegisRingDestroy();
    assert(g_live_allocs == 0);
    free(buf);
}

static void test_pool_failure_is_counted_not_silent(void)
{
    WCHAR path[220];
    PUCHAR buf = (PUCHAR)malloc(4096);
    ULONG total = 0, dropped = 0, used = 0, cap = 0, n = 0;
    assert(buf != NULL);

    /* Ring control allocation fails -> init reports the status. */
    g_fail_next_allocs = 1;
    assert(AegisRingInitialize(AEGIS_RING_SIZE) == STATUS_INSUFFICIENT_RESOURCES);
    assert(g_live_allocs == 0);

    assert(AegisRingInitialize(AEGIS_RING_SIZE) == STATUS_SUCCESS);
    /* Fill the first chunk, then force the growth allocation to fail. */
    for (ULONG i = 0; i < AEGIS_RING_CHUNK_RECORDS; i++) {
        make_path(path, i);
        assert(AegisRingWriteEvent(AEGIS_EVT_FILE, i + 1, 0, 0, path)
            == STATUS_SUCCESS);
    }
    g_fail_next_allocs = 1;
    make_path(path, AEGIS_RING_CHUNK_RECORDS);
    assert(AegisRingWriteEvent(AEGIS_EVT_FILE, 999, 0, 0, path)
        == STATUS_INSUFFICIENT_RESOURCES);
    AegisRingGetStats(&total, &dropped, &used, &cap);
    assert(total == AEGIS_RING_CHUNK_RECORDS);
    assert(dropped == 1);
    assert(used == (ULONG)AEGIS_RING_CHUNK_RECORDS * (ULONG)sizeof(AEGIS_EVENT_RECORD));

    while ((n = AegisRingReadEvents(buf, 4096)) > 0) {
        /* drain in 8-record pieces */
        assert(n > 0);
    }
    AegisRingDestroy();
    assert(g_live_allocs == 0);
    free(buf);
}

int main(void)
{
    test_basic_fifo_and_stats();
    test_resume_storm_45000_records_no_drop();
    test_interleaved_recycle_preserves_fifo();
    test_hard_cap_drops_are_counted();
    test_pool_failure_is_counted_not_silent();
    printf("PASS (5 cases)\n");
    return 0;
}
