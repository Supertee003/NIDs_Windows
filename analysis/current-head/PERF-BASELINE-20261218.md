# Performance Baseline — 2026-12-18 (S9) + Fuzz Smoke (S10)

**Source:** branch `dev/fresh-eyes-100` @ `e04b50a` (build source `2bb8668` + S5);
**Host:** Microsoft Windows 11 Home Single Language 10.0.26300 (build 26300),
Intel Core i9-11900H @ 2.50 GHz, 15.8 GB RAM;
**Harness:** `zig build core-tools` → `zig-out/bin/aegis_perf_bench.exe`
(`src/perf_bench_main.zig`, Phase 41 suite), warmup=10, iterations=200 (latency mode).
Two configurations measured; both are **in-process synthetic benchmarks**, not
live packet rates — live drop counters under real traffic are the soak
window's evidence, kept separate by design.

## Results — `aegis_perf_bench latency` (200 iterations)

| Benchmark | default build ops/s | p50 | p95 | p99 | ReleaseSafe ops/s | p50 | p95 | p99 |
|---|---|---|---|---|---|---|---|---|
| ProcessTracker (100 creates) | 20,875 | 44.2 µs | 65.3 µs | 86.4 µs | 18,947 | 48.1 µs | 78.4 µs | 95.3 µs |
| FileIntegrityStore (50 baselines + observes) | 59,409 | 16.1 µs | 19.1 µs | 26.3 µs | 58,832 | 16.2 µs | 19.4 µs | 29.8 µs |
| RegistryWatchQueue (100 enqueues) | 61,747 | 16.2 µs | 16.3 µs | 17.6 µs | 60,898 | 16.3 µs | 16.6 µs | 17.6 µs |
| Federation codec (10 enc+dec) | 407,664 (77.8 MB/s) | 2.4 µs | 3.0 µs | 3.1 µs | 448,129 (85.5 MB/s) | 2.2 µs | 2.4 µs | 2.5 µs |
| CrossNodeAggregator (50 reports) | 131,415 | 6.8 µs | 10.3 µs | 10.9 µs | 173,853 | 5.0 µs | 7.6 µs | 10.1 µs |
| Full pipeline (4 events → incidents) | 27,963 | 35.2 µs | 39.2 µs | 42.2 µs | 33,597 | 29.7 µs | 30.2 µs | 34.4 µs |

`quick` mode (100 iterations, default build) is consistent in magnitude
(pipeline 33,658 ops/s) and all suite thresholds pass
(ProcessTracker ≥1,000; FileIntegrityStore ≥500; RegistryWatchQueue ≥5,000;
codec ≥10,000; aggregator ≥1,000; pipeline ≥500 ops/s).

## Fuzz smoke (S10)

`zig build fuzz` → `aegis_fuzz.exe` (`src/fuzz_entry.zig` → `src/tests/fuzz_main.zig`):
fixed-seed PRNG harness, 1,000 iterations feeding random buffers (≤1 KiB) to
the Aho-Corasick matcher and the packet decoder, with GeneralPurposeAllocator
leak detection failing the run on any leak (FUZZ-LEAK-147). Result 2026-12-18:
exit 0 in 0.31 s, no leak report. **Honest scope:** this is a deterministic
smoke harness, *not* coverage-guided fuzzing (libFuzzer campaign not run);
a coverage-guided campaign remains an owner time-boxing decision (S10).

## Limitations (do not quote these numbers as live throughput)

- Synthetic, in-process, single-threaded harness workloads; no NIC, Npcap,
  ETW provider, disk, or cross-process pipe in the loop.
- 200-iteration samples: p99 has wide variance (see ProcessTracker spread
  between the two configurations); treat as order-of-magnitude baselines.
- No CPU/memory saturation curve, no queue-depth-under-load sweep, no
  events/sec at the production ingress — those need a live-traffic E5/E6
  window (roadmap S9 follow-up), and no optimization is justified by this
  data alone (measure → profile → then optimize, per directive §7).
