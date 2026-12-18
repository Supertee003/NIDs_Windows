// I01 - Repository Bootstrap: build.zig
// AEGIS NIDS v5.0+ â€” Master Build File
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{
        .default_target = .{ .os_tag = .windows, .cpu_arch = .x86_64 },
    });
    // Declare this option explicitly for Zig 0.13.0. Some 0.13 builds do
    // not expose the standard helper's `-Doptimize` registration reliably
    // when the build graph is loaded from a cached Windows build runner.
    // QLOSS-CONSUMER-001: this defaulted to .Debug, so the daemon that shipped
    // and every measurement taken from it ran an unoptimized binary. The
    // forensic append alone costs ~34 us/record in Debug versus ~12 us in
    // ReleaseSafe (measured on the 4 KiB record path), and that cost sits on the
    // single consumer thread. ReleaseSafe keeps every runtime safety check, so
    // the default now ships an optimized binary with checks intact; pass
    // -Doptimize=Debug explicitly for a debug session.
    const optimize = b.option(std.builtin.OptimizeMode, "optimize", "Build optimization mode") orelse .ReleaseSafe;

    // SLICE-C-LAB: lab-only prevention-gate open path. Defaults to false and
    // is never passed by release/CI scripts (pinned by
    // tests/security/test_prevention_gate_surface.py). A default build has no
    // code path that can open the gate (docs/SLICE_C_LAB_GATE_DESIGN.md).
    const lab_prevention_gate = b.option(bool, "lab-prevention-gate", "LAB ONLY: compile in the prevention-gate open path (never for production)") orelse false;

    // ----- Core NIDS Executable -----
    const exe = b.addExecutable(.{
        .name = "aegis_nids",
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    exe.linkLibC();

    // SLICE-C-LAB: surfaced to src/daemon.zig only (main.zig graph).
    const gate_build_opts = b.addOptions();
    gate_build_opts.addOption(bool, "lab_prevention_gate", lab_prevention_gate);
    // S5/N-01: the VERSION file at the repo root is the single product-version
    // authority (packaging identity, currently 6.0.0). Banner, subsystem
    // registrations and the version handler read it from here; the Python
    // surfaces read the same file. Missing VERSION fails the build closed.
    const product_version_raw = std.fs.cwd().readFileAlloc(b.allocator, "VERSION", 64) catch {
        std.debug.print("error: VERSION file missing at repo root (single product-version source)\n", .{});
        std.process.exit(1);
    };
    const product_version = std.mem.trim(u8, product_version_raw, " \t\r\n");
    gate_build_opts.addOption([]const u8, "product_version", product_version);
    exe.root_module.addOptions("build_options", gate_build_opts);

    // Link Windows system libraries
    exe.linkSystemLibrary("ws2_32");
    exe.linkSystemLibrary("advapi32");
    exe.linkSystemLibrary("kernel32");
    exe.linkSystemLibrary("user32");
    exe.linkSystemLibrary("ole32");
    exe.linkSystemLibrary("secur32");
    exe.linkSystemLibrary("ntdll");
    exe.linkSystemLibrary("tdh"); // ETW TDH helpers

    // Npcap (located via NPCAP_DIR env, %LOCALAPPDATA%\NpcapSDK, or C:\Npcap)
    var npcap_inc: ?[]const u8 = null;
    var npcap_lib: ?[]const u8 = null;
    if (std.process.getEnvVarOwned(b.allocator, "NPCAP_DIR")) |npcap_dir| {
        npcap_inc = b.pathJoin(&.{ npcap_dir, "Include" });
        npcap_lib = b.pathJoin(&.{ npcap_dir, "Lib", "x64" });
    } else |_| {
        if (std.process.getEnvVarOwned(b.allocator, "LOCALAPPDATA")) |local| {
            const sdk_lib = b.pathJoin(&.{ local, "NpcapSDK", "Lib", "x64" });
            if (std.fs.cwd().access(sdk_lib, .{})) |_| {
                npcap_inc = b.pathJoin(&.{ local, "NpcapSDK", "Include" });
                npcap_lib = sdk_lib;
            } else |_| {}
        } else |_| {}
        if (npcap_lib == null) {
            npcap_inc = "C:/Npcap/Include";
            npcap_lib = "C:/Npcap/Lib/x64";
        }
    }
    exe.addIncludePath(.{ .cwd_relative = npcap_inc.? });
    exe.addLibraryPath(.{ .cwd_relative = npcap_lib.? });
    exe.linkSystemLibrary("wpcap");
    exe.linkSystemLibrary("Packet");

    b.installArtifact(exe);

    // ----- Rust PEP import library (aegis_pep.dll built via `cargo build --release`) -----
    if (std.fs.cwd().access("target/release/aegis_pep.dll.lib", .{})) |_| {
        std.fs.cwd().copyFile(
            "target/release/aegis_pep.dll.lib",
            std.fs.cwd(),
            "target/release/aegis_pep.lib",
            .{},
        ) catch {};
        exe.addLibraryPath(.{ .cwd_relative = "target/release" });
        exe.linkSystemLibrary("aegis_pep");
        // Keep the runtime DLL paired with the import library used above.
        // Without this install step, zig-out/bin may retain an older DLL and
        // Windows fails before main() with STATUS_ENTRYPOINT_NOT_FOUND when a
        // newly-added FFI export is imported by the executable.
        b.installBinFile("target/release/aegis_pep.dll", "aegis_pep.dll");
    } else |_| {
        std.debug.print("WARNING: target/release/aegis_pep.dll.lib not found; run `cargo build --release` first\n", .{});
    }

    // ----- Native helper import libraries (REBUILD-003: exe links helpers too) -----
    // src/main.zig pulls fim.zig + etw_realtime.zig, which declare
    // extern "aegis_fim_helper" / "aegis_etw_helper" symbols. The import
    // libraries come from CMake (target/helpers) or the zig-cc stubs.
    const target_helper_exists = blk: {
        std.fs.cwd().access("target/helpers/aegis_fim_helper.lib", .{}) catch break :blk false;
        break :blk true;
    };
    const cmake_helper_exists = blk: {
        std.fs.cwd().access("build/Release/aegis_fim_helper.lib", .{}) catch break :blk false;
        break :blk true;
    };
    const helper_dir: ?[]const u8 = if (target_helper_exists)
        "target/helpers"
    else if (cmake_helper_exists)
        "build/Release"
    else
        null;
    if (helper_dir) |dir| {
        exe.addLibraryPath(.{ .cwd_relative = dir });
        exe.linkSystemLibrary("aegis_fim_helper");
        exe.linkSystemLibrary("aegis_etw_helper");
    } else {
        std.debug.print("WARNING: target/helpers/aegis_*_helper.lib not found; run cmake or build zig-cc stubs\n", .{});
    }

    // ----- Run Step -----
    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    if (b.args) |args| run_cmd.addArgs(args);
    const run_step = b.step("run", "Run AEGIS NIDS");
    run_step.dependOn(&run_cmd.step);

    // ----- Tests -----
    // REBUILD-003: relocated test configs (configs/test/) are surfaced to the
    // test graph through build options — @embedFile cannot cross the src/
    // module root, and the single source of truth stays in configs/test/.
    const opts = b.addOptions();
    const hc_json = std.fs.cwd().readFileAlloc(b.allocator, "configs/test/host_correlator_config.json", 4 * 1024 * 1024) catch "";
    const it_json = std.fs.cwd().readFileAlloc(b.allocator, "configs/test/integration_test_config.json", 1 * 1024 * 1024) catch "";
    const pb_json = std.fs.cwd().readFileAlloc(b.allocator, "configs/test/perf_benchmark_config.json", 1 * 1024 * 1024) catch "";
    opts.addOption([]const u8, "host_correlator_config_json", hc_json);
    opts.addOption([]const u8, "integration_test_config_json", it_json);
    opts.addOption([]const u8, "perf_benchmark_config_json", pb_json);
    // T3-TSIR-025: the TS-authored golden IR shared with the Zig loader.
    // Same pattern (file stays in ts_policy/, bytes surface via options).
    const pir_json = std.fs.cwd().readFileAlloc(b.allocator, "ts_policy/tests/fixtures/policy_ir_002.json", 1 * 1024 * 1024) catch "";
    opts.addOption([]const u8, "policy_ir_fixture_json", pir_json);
    // S4: shared canonical policy vectors stay outside src/; surface via
    // options so the Zig E2 test reads the same bytes as TS/Python/Rust.
    const pcv_json = std.fs.cwd().readFileAlloc(b.allocator, "shared/vectors/policy_canonical_v1.json", 1 * 1024 * 1024) catch "";
    opts.addOption([]const u8, "policy_canonical_v1_vector_json", pcv_json);

    const tests = b.addTest(.{
        .root_source_file = b.path("src/all_tests.zig"),
        .target = target,
        .optimize = optimize,
    });
    tests.root_module.addOptions("core_test_configs", opts);
    // S5: modules in the test graph (daemon/state_machine/handler_registry)
    // import the same build_options as the exe root; attach it here too.
    tests.root_module.addOptions("build_options", gate_build_opts);
    tests.linkLibC();

    // Windows system libs used by test modules (ETW via tdh)
    tests.linkSystemLibrary("tdh");
    tests.linkSystemLibrary("advapi32");
    tests.linkSystemLibrary("ntdll");

    // Native helper DLLs (aegis_etw_helper / aegis_fim_helper).
    // Real builds come from CMake; for unit tests we link the zig cc stubs.
    if (helper_dir) |dir| {
        tests.addLibraryPath(.{ .cwd_relative = dir });
        tests.linkSystemLibrary("aegis_etw_helper");
        tests.linkSystemLibrary("aegis_fim_helper");
    } else {
        std.debug.print("WARNING: target/helpers/aegis_*_helper.lib not found; build test stubs via zig cc\n", .{});
    }

    // Rust PEP import library (pep_bindings.zig is reached by unit tests
    // through the policy stub, so the tests artifact must resolve -laegis_pep).
    if (std.fs.cwd().access("target/release/aegis_pep.dll.lib", .{})) |_| {
        std.fs.cwd().copyFile(
            "target/release/aegis_pep.dll.lib",
            std.fs.cwd(),
            "target/release/aegis_pep.lib",
            .{},
        ) catch {};
        tests.addLibraryPath(.{ .cwd_relative = "target/release" });
        tests.linkSystemLibrary("aegis_pep");
    } else |_| {
        std.debug.print("WARNING: target/release/aegis_pep.dll.lib not found for tests; run `cargo build --release` first\n", .{});
    }

    // Compile operator/CLI/harness imports separately from the unit runner.
    // This artifact is a dependency of `test` for compile coverage only; it
    // is deliberately never passed to addRunArtifact.
    const compile_only_tests = b.addTest(.{
        .root_source_file = b.path("src/compile_only_imports.zig"),
        .target = target,
        .optimize = optimize,
    });
    compile_only_tests.root_module.addOptions("core_test_configs", opts);
    compile_only_tests.root_module.addOptions("build_options", gate_build_opts);
    compile_only_tests.linkLibC();
    compile_only_tests.linkSystemLibrary("tdh");
    compile_only_tests.linkSystemLibrary("advapi32");
    compile_only_tests.linkSystemLibrary("ntdll");
    if (helper_dir) |dir| {
        compile_only_tests.addLibraryPath(.{ .cwd_relative = dir });
        compile_only_tests.linkSystemLibrary("aegis_etw_helper");
        compile_only_tests.linkSystemLibrary("aegis_fim_helper");
    }
    if (std.fs.cwd().access("target/release/aegis_pep.lib", .{})) |_| {
        compile_only_tests.addLibraryPath(.{ .cwd_relative = "target/release" });
        compile_only_tests.linkSystemLibrary("aegis_pep");
    } else |_| {
        std.debug.print("WARNING: target/release/aegis_pep.lib not found for compile-only tests\n", .{});
    }

    const run_tests = b.addRunArtifact(tests);
    run_tests.addPathDir(b.pathFromRoot("target/helpers"));
    run_tests.addPathDir(b.pathFromRoot("target/release"));
    // TEST-HYGIENE-001: run the unit binary from the repository root so the
    // host-conditional proofs (shield DLL, built exe PE flags) resolve their
    // fixed relative paths instead of skipping. The loopback federation tests
    // are hermetic (ephemeral 127.0.0.1 ports), so the default gate opts in
    // instead of leaving nine grey skips in every run.
    run_tests.setCwd(b.path("."));
    run_tests.setEnvironmentVariable("AEGIS_TCP_INTEGRATION", "1");
    // A cached run step must never report green for tests that did not execute.
    run_tests.has_side_effects = true;
    // The PE-flag proof machine-checks zig-out/bin/aegis_nids.exe; make the
    // install edge a dependency so a clean checkout builds it first.
    run_tests.step.dependOn(b.getInstallStep());
    // The shield positive-path proof needs the cargo-built screening DLL. Build
    // it as part of the test edge so the proof executes instead of skipping.
    const shield_build = b.addSystemCommand(&.{
        "cargo", "build", "--release", "--manifest-path", "shield/Cargo.toml",
    });
    shield_build.setCwd(b.path("."));
    run_tests.step.dependOn(&shield_build.step);
    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_tests.step);

    // Real loopback TCP checks are opt-in integration tests. Keeping them in
    // a separate target makes `zig build test` hermetic under restricted
    // hosts while preserving an explicit authorized-host proof command.
    const network_integration_tests = b.addTest(.{
        // BUILD-NETINT-001: the aggregator file lives under src/tests/ and
        // cannot import ../../federation while it is the module root, which
        // made this step fail to compile. Root the step at the module whose
        // tests we want to run.
        .root_source_file = b.path("src/federation/federation_tcp.zig"),
        .target = target,
        .optimize = optimize,
    });
    network_integration_tests.linkLibC();
    const run_network_integration = b.addRunArtifact(network_integration_tests);
    run_network_integration.setCwd(b.path("."));
    run_network_integration.setEnvironmentVariable("AEGIS_TCP_INTEGRATION", "1");
    run_network_integration.has_side_effects = true;
    const network_integration_step = b.step("test-network-integration", "Run real loopback TCP integration tests (authorized network host only)");
    network_integration_step.dependOn(&run_network_integration.step);

    const compile_only_step = b.step("compile-only", "Compile operator and CLI tests without running them");
    compile_only_step.dependOn(&compile_only_tests.step);
    test_step.dependOn(&compile_only_tests.step);

    // ----- SCOPE-103: out-of-unit harness execution -----
    // The integration/proof harnesses were compiled at best and executed by
    // nobody: `core-tools` only builds two CLIs and `compile_only_imports`
    // never runs. This artifact gives ~350 harness tests a real run edge so
    // rot is visible in a gate instead of on an operator's desk. Scopes stay
    // declared in tests/security/test_zig_test_scope.py.
    const out_of_unit_tests = b.addTest(.{
        .root_source_file = b.path("src/out_of_unit_tests.zig"),
        .target = target,
        .optimize = optimize,
    });
    out_of_unit_tests.root_module.addOptions("core_test_configs", opts);
    out_of_unit_tests.linkLibC();
    out_of_unit_tests.linkSystemLibrary("tdh");
    out_of_unit_tests.linkSystemLibrary("advapi32");
    out_of_unit_tests.linkSystemLibrary("ntdll");
    if (helper_dir) |dir| {
        out_of_unit_tests.addLibraryPath(.{ .cwd_relative = dir });
        out_of_unit_tests.linkSystemLibrary("aegis_etw_helper");
        out_of_unit_tests.linkSystemLibrary("aegis_fim_helper");
    }
    if (std.fs.cwd().access("target/release/aegis_pep.lib", .{})) |_| {
        out_of_unit_tests.addLibraryPath(.{ .cwd_relative = "target/release" });
        out_of_unit_tests.linkSystemLibrary("aegis_pep");
    } else |_| {
        std.debug.print("WARNING: target/release/aegis_pep.lib not found for out-of-unit tests\n", .{});
    }
    const run_out_of_unit = b.addRunArtifact(out_of_unit_tests);
    run_out_of_unit.addPathDir(b.pathFromRoot("target/helpers"));
    run_out_of_unit.addPathDir(b.pathFromRoot("target/release"));
    run_out_of_unit.setCwd(b.path("."));
    run_out_of_unit.setEnvironmentVariable("AEGIS_TCP_INTEGRATION", "1");
    run_out_of_unit.has_side_effects = true;
    const out_of_unit_step = b.step("test-out-of-unit", "Run integration/proof harness tests (operator scope)");
    out_of_unit_step.dependOn(&run_out_of_unit.step);
    // SCOPE-103: the harnesses run in ~1s, so they belong in the default gate
    // instead of being an optional step nobody invokes. A rot here is now a
    // failing `zig build test`, not a surprise on an operator's desk.
    test_step.dependOn(out_of_unit_step);

    // ----- Fuzz target -----
    const fuzz = b.addExecutable(.{
        .name = "aegis_fuzz",
        .root_source_file = b.path("src/fuzz_entry.zig"),
        .target = target,
        .optimize = optimize,
    });
    b.installArtifact(fuzz);
    const fuzz_step = b.step("fuzz", "Build fuzz targets");
    fuzz_step.dependOn(b.getInstallStep());

    // ----- REBUILD-003: Core proof/benchmark CLI tools -----
    // These src/core entrypoints were orphaned by the src/ migration (no build
    // root, never compiled as executables). They are operator tools, not
    // production runtime: perf benchmarking and cross-subsystem integration
    // scenario runs. Each links the same system libraries as the main exe.
    const core_tools = .{
        .{ "aegis_perf_bench", "src/perf_bench_main.zig" },
        .{ "aegis_integration_test", "src/integration_test_main.zig" },
    };
    inline for (core_tools) |tool| {
        const tool_exe = b.addExecutable(.{
            .name = tool[0],
            .root_source_file = b.path(tool[1]),
            .target = target,
            .optimize = optimize,
        });
        tool_exe.linkLibC();
        tool_exe.linkSystemLibrary("ws2_32");
        tool_exe.linkSystemLibrary("advapi32");
        tool_exe.linkSystemLibrary("kernel32");
        tool_exe.linkSystemLibrary("user32");
        tool_exe.linkSystemLibrary("ole32");
        tool_exe.linkSystemLibrary("secur32");
        tool_exe.linkSystemLibrary("ntdll");
        b.installArtifact(tool_exe);
    }
    const core_tools_step = b.step("core-tools", "Build core proof/benchmark CLI tools");
    core_tools_step.dependOn(b.getInstallStep());
}
