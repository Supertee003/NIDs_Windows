/* Host-only minimal stand-in for <fltKernel.h>.
 *
 * Used ONLY by tests/release/test_minifilter_ring.py to compile the real ring
 * storage code from drivers/minifilter/aegis_minifilter_comm.c (with
 * -DAEGIS_RING_HOST_TEST guarding the Filter Manager port setup) as an
 * ordinary user-mode program. This is not a driver build and does not claim
 * kernel loading or host qualification.
 */
#ifndef AEGIS_FLTKERNEL_HOST_TEST_STUB_H
#define AEGIS_FLTKERNEL_HOST_TEST_STUB_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef unsigned long       ULONG;
typedef unsigned short      USHORT;
typedef unsigned char       UCHAR;
typedef unsigned char       BOOLEAN;
typedef long                NTSTATUS;
typedef long long           LONGLONG;
typedef void*               PVOID;
typedef const void*         PCVOID;
typedef void                VOID;
typedef unsigned char*      PUCHAR;
typedef ULONG*              PULONG;
typedef unsigned short      WCHAR;
typedef WCHAR*              PWSTR;
typedef const WCHAR*        PCWSTR;
typedef void*               HANDLE;
typedef uint64_t            POOL_FLAGS;
typedef uintptr_t           KSPIN_LOCK;
typedef UCHAR               KIRQL;

typedef struct _LARGE_INTEGER {
    LONGLONG QuadPart;
} LARGE_INTEGER, *PLARGE_INTEGER;

typedef struct _FLT_FILTER { int unused; } FLT_FILTER, *PFLT_FILTER;
typedef struct _FLT_PORT   { int unused; } FLT_PORT, *PFLT_PORT;

#define FALSE 0
#define TRUE  1
#define NULL_PTR ((void*)0)

#define STATUS_SUCCESS              ((NTSTATUS)0x00000000L)
#define STATUS_INVALID_PARAMETER    ((NTSTATUS)0xC000000DL)
#define STATUS_NOT_FOUND            ((NTSTATUS)0xC0000225L)
#define STATUS_INSUFFICIENT_RESOURCES ((NTSTATUS)0xC000009AL)
#define STATUS_BUFFER_TOO_SMALL     ((NTSTATUS)0xC0000023L)
#define STATUS_INVALID_DEVICE_REQUEST ((NTSTATUS)0xC0000010L)
#define NT_SUCCESS(Status)          (((NTSTATUS)(Status)) >= 0)

#define POOL_FLAG_NON_PAGED         0x0000000000000001ULL

PVOID ExAllocatePool2(POOL_FLAGS Flags, size_t NumberOfBytes, ULONG Tag);
VOID  ExFreePoolWithTag(PVOID Pool, ULONG Tag);

static inline void KeInitializeSpinLock(KSPIN_LOCK* SpinLock) { *SpinLock = 0; }
static inline void KeAcquireSpinLock(KSPIN_LOCK* SpinLock, KIRQL* OldIrql) {
    (void)SpinLock;
    *OldIrql = 0;
}
static inline void KeReleaseSpinLock(KSPIN_LOCK* SpinLock, KIRQL OldIrql) {
    (void)SpinLock;
    (void)OldIrql;
}
VOID KeQuerySystemTime(PLARGE_INTEGER CurrentTime);

#define RtlZeroMemory(Destination, Length) memset((Destination), 0, (Length))
#define RtlCopyMemory(Destination, Source, Length) \
    memcpy((Destination), (Source), (Length))
#define UNREFERENCED_PARAMETER(P) ((void)(P))
#define DbgPrint(...) ((void)0)

#endif /* AEGIS_FLTKERNEL_HOST_TEST_STUB_H */
