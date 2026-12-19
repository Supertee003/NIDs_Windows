/**
 * aegis_minifilter_comm.c - Communication Port + Ring Buffer (C5)
 *
 * C4: FilterConnectCommunicationPort for user-mode Zig reader
 * C5: Ring buffer implementation + MessageNotify event delivery
 */

#include "aegis_minifilter.h"

extern PFLT_FILTER g_FilterHandle;

/* ====== Communication Port Globals ====== */
PFLT_PORT g_ServerPort = NULL;
PFLT_PORT g_ClientPort = NULL;

/* ================================================================
   Ring Buffer Implementation (C5)

   DEEP-AUDIT-20261127 #50: the ring's spin lock used to live INSIDE the
   ring allocation, so a callback that had passed the NULL check could
   dereference a freed ring while unload destroyed it (UAF / race class).
   The lock and the active flag now live at file scope: their lifetime is
   independent of the pool allocation, and every ring touch — write,
   read, stats, destroy — happens under g_RingLock with g_RingActive as
   the accept/tear-down gate. Destroy marks the ring inactive under the
   lock, so once it holds the lock no in-flight writer can still be
   touching the ring memory.
   ================================================================ */
static KSPIN_LOCK g_RingLock;
static BOOLEAN g_RingLockReady = FALSE;   /* set once, DriverEntry context */
static BOOLEAN g_RingActive = FALSE;

/* ================================================================
   Ring storage helpers (RING-DYNAMIC-001)

   All helpers run under g_RingLock. A chunk is allocated only when the
   tail is full; finished head chunks are recycled through FreeList and
   any excess above the retained budget is returned to non-paged pool.
   ================================================================ */
static AEGIS_RING_CHUNK *RingAcquireChunkLocked(PAEGIS_RING_BUFFER ring)
{
    AEGIS_RING_CHUNK *chunk;

    if (ring->FreeList) {
        chunk = ring->FreeList;
        ring->FreeList = chunk->Next;
        ring->FreeChunks--;
    } else {
        if (ring->AllocatedChunks >= ring->MaxChunks)
            return NULL;
        chunk = (PAEGIS_RING_CHUNK)ExAllocatePool2(
            POOL_FLAG_NON_PAGED, sizeof(AEGIS_RING_CHUNK), 'gcEA');
        if (!chunk)
            return NULL;
        ring->AllocatedChunks++;
    }
    chunk->Next = NULL;
    chunk->Count = 0;
    chunk->ReadIndex = 0;
    return chunk;
}

static VOID RingReleaseChunkLocked(PAEGIS_RING_BUFFER ring,
    PAEGIS_RING_CHUNK chunk)
{
    chunk->Next = ring->FreeList;
    ring->FreeList = chunk;
    ring->FreeChunks++;

    /* Keep at most RetainedChunks spare chunks (the old fixed-ring budget);
     * anything above that was burst headroom and returns to the pool. */
    while (ring->FreeChunks > ring->RetainedChunks) {
        AEGIS_RING_CHUNK *victim = ring->FreeList;
        ring->FreeList = victim->Next;
        ring->FreeChunks--;
        ring->AllocatedChunks--;
        ExFreePoolWithTag(victim, 'gcEA');
    }
}

NTSTATUS AegisRingInitialize(ULONG size)
{
    PAEGIS_RING_BUFFER ring;
    ULONG chunkPayload;
    ULONG retained;
    ULONG maxChunks;

    if (size == 0)
        return STATUS_INVALID_PARAMETER;

    if (!g_RingLockReady) {
        /* DriverEntry context: single-threaded, no concurrent access yet. */
        KeInitializeSpinLock(&g_RingLock);
        g_RingLockReady = TRUE;
    }

    chunkPayload = AEGIS_RING_CHUNK_RECORDS * (ULONG)sizeof(AEGIS_EVENT_RECORD);
    retained = (size + chunkPayload - 1) / chunkPayload;
    if (retained == 0)
        retained = 1;
    maxChunks = (AEGIS_RING_MAX_SIZE + chunkPayload - 1) / chunkPayload;
    if (maxChunks < retained)
        maxChunks = retained;

    ring = (PAEGIS_RING_BUFFER)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, sizeof(AEGIS_RING_BUFFER), 'giEA');
    if (!ring)
        return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(ring, sizeof(AEGIS_RING_BUFFER));
    ring->RetainedChunks = retained;
    ring->MaxChunks = maxChunks;

    g_EventRing = ring;
    g_RingActive = TRUE;
    DbgPrint("[AEGIS MF] Ring buffer dynamic: retain %u KB, max %u KB\n",
        size / 1024, (maxChunks * chunkPayload) / 1024);
    return STATUS_SUCCESS;
}

VOID AegisRingDestroy(void)
{
    PAEGIS_RING_BUFFER ring;
    PAEGIS_RING_CHUNK chunk;
    PAEGIS_RING_CHUNK next;
    KIRQL oldIrql;

    if (!g_RingLockReady)
        return;   /* never initialized: nothing to free */

    /* Take the ring out of service under the lock. Every writer, reader and
     * stats caller checks g_RingActive inside that same lock, so once this
     * critical section completes no in-flight callback can still be touching
     * the ring memory, and none can start a new one. */
    KeAcquireSpinLock(&g_RingLock, &oldIrql);
    g_RingActive = FALSE;
    ring = g_EventRing;
    g_EventRing = NULL;
    KeReleaseSpinLock(&g_RingLock, oldIrql);

    if (!ring)
        return;

    chunk = ring->Head;
    while (chunk) {
        next = chunk->Next;
        ExFreePoolWithTag(chunk, 'gcEA');
        chunk = next;
    }
    chunk = ring->FreeList;
    while (chunk) {
        next = chunk->Next;
        ExFreePoolWithTag(chunk, 'gcEA');
        chunk = next;
    }
    ExFreePoolWithTag(ring, 'giEA');
}

NTSTATUS AegisRingWriteEvent(ULONG type, ULONG pid, ULONG parentPid,
    NTSTATUS status, PWSTR path)
{
    KIRQL oldIrql;
    AEGIS_EVENT_RECORD evt;
    ULONG evtSize = sizeof(AEGIS_EVENT_RECORD);
    PAEGIS_RING_BUFFER ring;
    AEGIS_RING_CHUNK *chunk;

    if (!g_RingLockReady)
        return STATUS_NOT_FOUND;

    RtlZeroMemory(&evt, sizeof(evt));
    evt.EventType  = type;
    evt.Size      = evtSize;
    evt.ProcessId = pid;
    evt.ParentPid = parentPid;
    KeQuerySystemTime(&evt.Timestamp);
    evt.Status    = status;

    if (path) {
        ULONG len = 0;
        while (path[len] && len < 219) len++;
        RtlCopyMemory(evt.Path, path, len * sizeof(WCHAR));
        evt.NameLen = (USHORT)len;
    }

    KeAcquireSpinLock(&g_RingLock, &oldIrql);

    /* In-lock liveness check: a concurrent unload may have taken the ring
     * out of service after this callback started (#50). */
    if (!g_RingActive || !g_EventRing) {
        KeReleaseSpinLock(&g_RingLock, oldIrql);
        return STATUS_NOT_FOUND;
    }
    ring = g_EventRing;

    /* Grow by whole chunks only while a burst actually needs headroom. */
    if (!ring->Tail || ring->Tail->Count >= AEGIS_RING_CHUNK_RECORDS) {
        chunk = RingAcquireChunkLocked(ring);
        if (!chunk) {
            ring->DroppedEvents++;
            KeReleaseSpinLock(&g_RingLock, oldIrql);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        if (ring->Tail)
            ring->Tail->Next = chunk;
        else
            ring->Head = chunk;
        ring->Tail = chunk;
    }

    RtlCopyMemory(&ring->Tail->Records[ring->Tail->Count], &evt, evtSize);
    ring->Tail->Count++;
    ring->UsedRecords++;
    ring->TotalEvents++;

    KeReleaseSpinLock(&g_RingLock, oldIrql);
    return STATUS_SUCCESS;
}

ULONG AegisRingReadEvents(PUCHAR outBuf, ULONG outSize)
{
    KIRQL oldIrql;
    ULONG copied = 0;
    ULONG evtSize = sizeof(AEGIS_EVENT_RECORD);
    PAEGIS_RING_BUFFER ring;
    AEGIS_RING_CHUNK *head;

    if (!outBuf || outSize == 0)
        return 0;

    KeAcquireSpinLock(&g_RingLock, &oldIrql);

    if (!g_RingActive || !g_EventRing) {
        KeReleaseSpinLock(&g_RingLock, oldIrql);
        return 0;
    }
    ring = g_EventRing;

    while (ring->Head && (outSize - copied) >= evtSize) {
        head = ring->Head;
        if (head->ReadIndex < head->Count) {
            RtlCopyMemory(outBuf + copied,
                &head->Records[head->ReadIndex], evtSize);
            copied += evtSize;
            head->ReadIndex++;
            ring->UsedRecords--;
        }
        if (head->ReadIndex >= head->Count) {
            ring->Head = head->Next;
            if (!ring->Head)
                ring->Tail = NULL;
            RingReleaseChunkLocked(ring, head);
        }
    }

    KeReleaseSpinLock(&g_RingLock, oldIrql);
    return copied;
}

VOID AegisRingGetStats(PULONG totalEvents, PULONG droppedEvents,
    PULONG usedBytes, PULONG capacity)
{
    KIRQL oldIrql;
    PAEGIS_RING_BUFFER ring;

    if (!g_RingLockReady) return;

    KeAcquireSpinLock(&g_RingLock, &oldIrql);
    if (!g_RingActive || !g_EventRing) {
        KeReleaseSpinLock(&g_RingLock, oldIrql);
        return;
    }
    ring = g_EventRing;
    if (totalEvents)   *totalEvents   = ring->TotalEvents;
    if (droppedEvents) *droppedEvents = ring->DroppedEvents;
    if (usedBytes)     *usedBytes     = AEGIS_RING_USED(ring);
    if (capacity)      *capacity      =
        ring->MaxChunks * AEGIS_RING_CHUNK_RECORDS * (ULONG)sizeof(AEGIS_EVENT_RECORD);
    KeReleaseSpinLock(&g_RingLock, oldIrql);
}

/* ================================================================
   Communication Port Callbacks (C4)
   ================================================================ */

NTSTATUS AegisFilterMessageNotify(
    PVOID portCookie,
    PVOID inputBuffer,
    ULONG inputBufferLength,
    PVOID outputBuffer,
    ULONG outputBufferLength,
    PULONG returnOutputBufferLength)
{
    ULONG cmd = 0;

    UNREFERENCED_PARAMETER(portCookie);

    if (!inputBuffer || inputBufferLength < sizeof(ULONG))
        return STATUS_INVALID_PARAMETER;

    cmd = *(PULONG)inputBuffer;

    switch (cmd) {
    case AEGIS_MSG_READ_EVENTS:
        if (!outputBuffer || outputBufferLength == 0)
            return STATUS_BUFFER_TOO_SMALL;
        *returnOutputBufferLength = AegisRingReadEvents(
            (PUCHAR)outputBuffer, outputBufferLength);
        return STATUS_SUCCESS;

    case AEGIS_MSG_GET_STATS: {
        ULONG total = 0, dropped = 0, used = 0, cap = 0;
        AegisRingGetStats(&total, &dropped, &used, &cap);
        if (!outputBuffer || outputBufferLength < 4 * sizeof(ULONG))
            return STATUS_BUFFER_TOO_SMALL;
        ((PULONG)outputBuffer)[0] = total;
        ((PULONG)outputBuffer)[1] = dropped;
        ((PULONG)outputBuffer)[2] = used;
        ((PULONG)outputBuffer)[3] = cap;
        *returnOutputBufferLength = 4 * sizeof(ULONG);
        return STATUS_SUCCESS;
    }

    default:
        return STATUS_INVALID_DEVICE_REQUEST;
    }
}

#ifndef AEGIS_RING_HOST_TEST
NTSTATUS AegisFilterConnectNotify(
    PFLT_PORT clientPort,
    PVOID portCookie,
    PVOID connectionContext,
    ULONG contextSize,
    PVOID* connectionCookie)
{
    UNREFERENCED_PARAMETER(portCookie);
    UNREFERENCED_PARAMETER(connectionContext);
    UNREFERENCED_PARAMETER(contextSize);

    DbgPrint("[AEGIS MF] Client connected\n");
    g_ClientPort = clientPort;
    *connectionCookie = NULL;
    return STATUS_SUCCESS;
}

VOID AegisFilterDisconnectNotify(PVOID connectionCookie)
{
    UNREFERENCED_PARAMETER(connectionCookie);
    DbgPrint("[AEGIS MF] Client disconnected\n");
    /* Filter Manager calls this on user disconnect and before filter unload.
     * Close the connection endpoint here; the server port has a different
     * handle and is closed by AegisFilterDisconnect below. */
    if (g_ClientPort && g_FilterHandle)
        FltCloseClientPort(g_FilterHandle, &g_ClientPort);
}

/* ================================================================
   Communication Port Setup / Teardown (C4)
   ================================================================ */

NTSTATUS AegisFilterConnect(PFLT_PORT* serverPort, PFLT_PORT* clientPort)
{
    NTSTATUS status;
    PSECURITY_DESCRIPTOR sd = NULL;

    DbgPrint("[AEGIS MF] Creating port: %ws\n", AEGIS_FILTER_PORT_NAME);

    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[AEGIS MF] BuildSecurityDescriptor failed: 0x%08X\n", status);
        return status;
    }

    UNICODE_STRING portName;
    RtlInitUnicodeString(&portName, AEGIS_FILTER_PORT_NAME);

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &portName,
        OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, sd);

    /* WDK 10.0.28000: 8 params (4th = ServerPortCookie) */
    status = FltCreateCommunicationPort(g_FilterHandle, serverPort, &oa,
        NULL,
        AegisFilterConnectNotify, AegisFilterDisconnectNotify,
        AegisFilterMessageNotify, 1);

    FltFreeSecurityDescriptor(sd);

    if (!NT_SUCCESS(status)) {
        DbgPrint("[AEGIS MF] FltCreateCommunicationPort failed: 0x%08X\n", status);
        return status;
    }

    DbgPrint("[AEGIS MF] Communication port created\n");
    return STATUS_SUCCESS;
}

VOID AegisFilterDisconnect(void)
{
    if (g_ServerPort) {
        FltCloseCommunicationPort(g_ServerPort);
        g_ServerPort = NULL;
    }
}
#endif /* !AEGIS_RING_HOST_TEST */
