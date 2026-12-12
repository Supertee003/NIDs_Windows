#!/usr/bin/env python3
"""Probe a named pipe's ownership state (read-only, no side effects).

Prints one line: RELEASED (name not found) or OWNED (instance exists, with
the win32 error a client sees). Used by the 2026-12-12 bounded-stop proof:
after a service stop the control pipe must be RELEASED, not owned by a
wedged PID.
"""
import ctypes
import sys

GENERIC_READ_WRITE = 0x80000000 | 0x40000000
OPEN_EXISTING = 3
INVALID_HANDLE = 0xFFFFFFFF  # matches INVALID_HANDLE_VALUE low half on Win64

_MEANING = {
    2: "CONNECT_NO_INSTANCE (released)",
    5: "ACCESS_DENIED (owned, tighter DACL)",
    231: "PIPE_BUSY (owned, all instances busy)",
}


def probe(name: str) -> str:
    path = "\\\\.\\pipe\\" + name
    handle = ctypes.windll.kernel32.CreateFileW(
        path, GENERIC_READ_WRITE, 0, None, OPEN_EXISTING, 0, None
    )
    if handle not in (INVALID_HANDLE, 0):
        ctypes.windll.kernel32.CloseHandle(handle)
        return "OWNED (instance accepted a connect)"
    err = ctypes.GetLastError()
    if err == 2:
        return "RELEASED (no instance)"
    return "OWNED? ({})".format(_MEANING.get(err, f"win32_error {err}"))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: probe_control_pipe.py <pipe-name-without-prefix>")
        raise SystemExit(2)
    print(probe(sys.argv[1]))
