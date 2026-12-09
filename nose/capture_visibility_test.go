// C6 capture visibility / shutdown pins. No pipe, Npcap, elevation or
// host effect. No CanonicalEvent layout or rule changes.
package main

import (
	"strings"
	"testing"
	"time"
)

func TestNoseCaptureBPFAdmitsVLAN(t *testing.T) {
	for _, term := range []string{"vlan", "ip", "ip6", "or"} {
		if !strings.Contains(noseCaptureBPF, term) {
			t.Fatalf("noseCaptureBPF %q missing %q", noseCaptureBPF, term)
		}
	}
}

// BPF-OFFSET-001 regression: libpcap/Npcap shifts decode offsets after the
// first `vlan` keyword. A filter that leads with `vlan` (the pre-fix
// `vlan or ip or ip6`) therefore fails to match untagged frames on a real
// Ethernet-link NIC — a live Wi-Fi adapter captured 0 packets and stalled
// network detection. The untagged group must lead, and each tag must carry
// its own inner test.
func TestNoseCaptureBPFAdmitsUntaggedIPFirst(t *testing.T) {
	idxIP := strings.Index(noseCaptureBPF, "(ip or ip6)")
	idxVlan := strings.Index(noseCaptureBPF, "vlan")
	if idxIP == -1 || idxVlan == -1 || idxIP > idxVlan {
		t.Fatalf("noseCaptureBPF %q must lead with the untagged (ip or ip6) group before any vlan term", noseCaptureBPF)
	}
	if !strings.Contains(noseCaptureBPF, "vlan and (ip or ip6)") {
		t.Fatalf("noseCaptureBPF %q must scope VLAN tags to inner IP", noseCaptureBPF)
	}
	if strings.HasPrefix(strings.TrimSpace(noseCaptureBPF), "vlan") {
		t.Fatalf("noseCaptureBPF %q must not lead with vlan (offset-shift drops untagged IP)", noseCaptureBPF)
	}
}

// LOOPBACK-BPF-001: Npcap's loopback adapter is DLT_NULL. The strict VLAN
// filter aborts capture there before the Zig pipe is dialed, so the exact
// loopback selector must use a DLT_NULL-compatible filter while every other
// selector keeps full VLAN/QinQ visibility.
func TestCaptureBPFForAdapterLinkType(t *testing.T) {
	for _, term := range []string{"ip", "ip6", "or"} {
		if !strings.Contains(noseLoopbackBPF, term) {
			t.Fatalf("noseLoopbackBPF %q missing %q", noseLoopbackBPF, term)
		}
	}
	if strings.Contains(noseLoopbackBPF, "vlan") {
		t.Fatalf("noseLoopbackBPF %q still contains unsupported vlan primitive", noseLoopbackBPF)
	}

	cases := []struct {
		iface string
		want  string
	}{
		{loopbackInterface, noseLoopbackBPF},
		{strings.ToUpper(loopbackInterface), noseLoopbackBPF},
		{"  " + loopbackInterface + " ", noseLoopbackBPF},
		{`\Device\NPF_{5FD31C6E-DE48-44CB-838E-14667A04DA4B}`, noseCaptureBPF},
		{"", noseCaptureBPF},
	}
	for _, tc := range cases {
		if got := captureBPFFor(tc.iface); got != tc.want {
			t.Fatalf("captureBPFFor(%q) = %q, want %q", tc.iface, got, tc.want)
		}
	}
}

func TestMonotonicNowNSIsProcessRelative(t *testing.T) {
	first := monotonicNowNS()
	// Wall-clock UnixNano is ~1.7e18; process-relative must be < one hour.
	const oneHourNS uint64 = 3_600_000_000_000
	if first >= oneHourNS {
		t.Fatalf("monotonic_ns %d is wall-clock, not process-relative", first)
	}
	time.Sleep(time.Millisecond)
	second := monotonicNowNS()
	if second < first {
		t.Fatalf("monotonic_ns went backwards: %d -> %d", first, second)
	}
}

func TestCollectorStopHelpersRespectClosedChannel(t *testing.T) {
	stop := make(chan struct{})
	if collectorStopped(stop) {
		t.Fatal("open stop channel must not report stopped")
	}
	if sleepOrStop(stop, time.Millisecond) {
		t.Fatal("sleepOrStop must return false on timer")
	}
	close(stop)
	if !collectorStopped(stop) {
		t.Fatal("closed stop channel must report stopped")
	}
	started := time.Now()
	if !sleepOrStop(stop, time.Hour) {
		t.Fatal("sleepOrStop must return true immediately on closed stop")
	}
	if time.Since(started) > time.Second {
		t.Fatal("sleepOrStop blocked despite closed stop channel")
	}
}
