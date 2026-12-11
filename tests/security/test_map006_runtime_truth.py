"""MAP-006: machine-readable runtime claims must match current source wiring.

These are source/map consistency checks only. They do not claim Windows E5,
production host-effect capability, or live XDR receipt/replay integration.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def _json(name: str) -> dict:
    return json.loads((REPO / name).read_text(encoding="utf-8"))


def _source_exists(path: str) -> bool:
    if any(token in path for token in ("*", "?", "[")):
        return any(REPO.glob(path))
    return (REPO / path).is_file()


def test_runtime_manifest_is_detection_only_and_does_not_claim_e5() -> None:
    manifest = _json("runtime_manifest.json")
    notes = manifest["notes"]
    assert "permanently out of scope" in notes["enforcement_mode"].lower()
    assert "not_proven" in notes["host_verification_status"].lower()
    assert any("Go Nose" in stage for stage in manifest["golden_path"])
    assert not any("direct Npcap" in stage for stage in manifest["golden_path"])
    assert not any("wfp (windows enforcement)" in stage.lower() for stage in manifest["golden_path"])

    for module in (
        "src/capture/npcap_capture.zig",
        "src/capture/proto/l7_payload.zig",
        "src/detection/proto_anomaly.zig",
        "src/xdr/xdr_incident_fabric.zig",
    ):
        assert manifest["modules"][module]["status"] == "LAB"
        assert manifest["modules"][module]["golden_path"] is False

    wfp = manifest["modules"]["src/policy/wfp_production.zig"]
    assert wfp["status"] == "REAL"
    assert wfp["golden_path"] is False
    assert "fail-closed" in wfp["role"].lower()


def test_go_transport_boundary_is_not_mislabeled_as_c_abi() -> None:
    system = _json("SYSTEM_MAP.json")
    components = {item["id"]: item for item in system["components"]}
    assert "length-prefixed windows named pipe" in components["go_nose"]["boundary"].lower()
    aggregator = components["aggregator"]["boundary"]
    assert "REST sidecar" in aggregator
    assert "c abi -> zig" not in aggregator.lower()

    contract = _json("CONTRACT_MAP.json")
    canonical = next(item for item in contract["contracts"] if item["id"] == "CONTRACT-01")
    assert "Python Brain" in canonical["producer"]
    assert "not this wire schema" in canonical["producer"]
    assert "EventQueue" in canonical["consumer"]


def test_go_aggregator_is_an_optional_local_log_sidecar() -> None:
    system = _json("SYSTEM_MAP.json")
    aggregator = next(item for item in system["components"] if item["id"] == "aggregator")
    assert aggregator["plane"] == "PLANE-E"
    assert "optional local ndjson alert aggregation" in aggregator["role"].lower()
    assert "rest sidecar" in aggregator["boundary"].lower()
    assert "loopback :9200" in aggregator["boundary"].lower()
    assert aggregator["classification"] == "SUPPORT"
    assert "multi-node" not in aggregator["role"].lower()
    assert "Canonical Event output" in aggregator["note"]

    manifest = _json("runtime_manifest.json")
    assert not any("aggregator" in stage.lower() for stage in manifest["golden_path"])
    server = (REPO / "go/aggregator/server_runtime.go").read_text(encoding="utf-8")
    collector = (REPO / "go/aggregator/collector.go").read_text(encoding="utf-8")
    assert "NewCollector(absLogPath, aggregator)" in server
    assert 'http.Server{Addr: apiAddr(apiPort)' in server
    assert "os.Open(c.filePath)" in collector


def test_cpp_bridge_manifest_matches_runtime_reachability_and_authority() -> None:
    manifest = _json("runtime_manifest.json")
    bridge_init = manifest["modules"]["src/core/bridge_init.zig"]
    assert bridge_init["status"] == "REAL"
    assert "optional loader" in bridge_init["role"].lower()
    assert "no host-effect authority" in bridge_init["role"].lower()

    adapter = manifest["modules"]["src/windows/cpp_adapter.zig"]
    assert adapter["status"] == "SUPPORT"
    assert adapter["golden_path"] is False
    assert "no production caller" in adapter["role"].lower()

    daemon = (REPO / "src/daemon.zig").read_text(encoding="utf-8")
    loader = (REPO / "src/core/bridge_init.zig").read_text(encoding="utf-8")
    tests = (REPO / "src/all_tests.zig").read_text(encoding="utf-8")
    assert "bridge_init.initAll()" in daemon
    assert '"aegis_ipc.dll"' in loader
    assert '"windows/cpp_adapter.zig"' in tests

    cpp = (REPO / "bridge/aegis_ipc.cpp").read_text(encoding="utf-8")
    assert "direct mutation disabled" in cpp
    assert "return -2" in cpp


def test_operator_dashboards_are_distinct_components() -> None:
    system = _json("SYSTEM_MAP.json")
    components = {item["id"]: item for item in system["components"]}
    native = components["dashboard"]
    web = components["web_dashboard"]
    assert "native egui" in native["role"].lower()
    assert native["entrypoint"] == "aegis_dashboard/src/main.rs"
    assert "flask" in web["role"].lower()
    assert web["entrypoint"] == "tools/aegisctl/web_dashboard/app.py"
    assert "127.0.0.1" in web["boundary"]
    assert "aegisctl" in web["boundary"].lower()

    app = (REPO / web["entrypoint"]).read_text(encoding="utf-8")
    cli = (REPO / "tools/aegisctl.py").read_text(encoding="utf-8")
    assert 'app.run(host="127.0.0.1"' in app
    assert "def cmd_dashboard(args)" in cli


def test_data_flow_is_production_detection_only_and_all_file_paths_exist() -> None:
    flow_map = _json("FLOW_MAP.json")
    data = next(flow for flow in flow_map["flows"] if flow["id"] == "DATA-001")
    assert data["status"] == "PRODUCTION_DETECTION_ONLY"
    assert "IDS Evidence Receipt" in data["name"]
    assert "enforcement" not in data["name"].lower()
    assert any("host effects" in layer.get("note", "").lower() for layer in data["layers"])
    ingress = next(layer for layer in data["layers"] if layer["step"] == 3)
    pep_return = next(layer for layer in data["layers"] if layer["step"] == 10)
    assert ingress["contract"] == "CONTRACT-01"
    assert "not a C ABI" in ingress["note"]
    assert pep_return["contract"] == "CONTRACT-02"

    for flow in flow_map["flows"]:
        for layer in flow["layers"]:
            for field in ("file", "consumer_file", "receipt_contract", "bridge_file"):
                path = layer.get(field)
                if path is not None:
                    assert _source_exists(path), f"{flow['id']} step {layer['step']} has invalid {field}: {path!r}"


def test_brain_reference_flow_is_not_confused_with_optional_python_runtime_flow() -> None:
    flow_map = _json("FLOW_MAP.json")
    reference = next(flow for flow in flow_map["flows"] if flow["id"] == "BRAIN-001")
    runtime = next(flow for flow in flow_map["flows"] if flow["id"] == "BRAIN-002")

    assert reference["status"] == "LAB_TEST_ONLY_NOT_RUNTIME_WIRED"
    assert "quarantined from the daemon" in reference["description"]
    assert runtime["status"] == "OPTIONAL_ADVISORY_NOT_A_DIRECT_POLICY_DECISION"
    assert "not a direct ThreatScore-to-policy command" in runtime["description"]
    returned = next(layer for layer in runtime["layers"] if layer["step"] == 4)
    assert "source=detection_brain" in returned["output"]
    assert runtime["contract"] == "CONTRACT-11"
    assert all(layer.get("contract") == "CONTRACT-11" for layer in runtime["layers"][:4])
    contract = next(c for c in _json("CONTRACT_MAP.json")["contracts"] if c["id"] == "CONTRACT-11")
    assert contract["frozen"] is False
    assert contract["authority"].endswith("Brain messages do not authorize policy or host effects. Pipe write success is not queue-admission evidence.")
    assert _source_exists(contract["file"])
    assert "independent optional branch" in next(layer for layer in _json("FLOW_MAP.json")["flows"] if layer["id"] == "DATA-001")["layers"][14]["note"]


def test_authority_and_system_maps_keep_pep_and_xdr_boundaries() -> None:
    authority = _json("AUTHORITY_MAP.json")
    invariants = "\n".join(authority["invariants"]).lower()
    assert "production host-effect activation is out of scope" in invariants
    assert "rust pep" in invariants
    assert "contradictory source-of-truth documents" in [item.lower() for item in authority["stop_the_line"]]

    system = _json("SYSTEM_MAP.json")
    modules = system["components"][0]["modules"]
    engine = next(module for module in modules if module["name"] == "xdr/xdr_engine")
    fabric = next(module for module in modules if module["name"] == "xdr/xdr_incident_fabric")
    assert "not production-wired" in engine["role"].lower()
    assert "selected" in fabric["role"].lower() and "advisory" in fabric["role"].lower()


def test_production_gate_and_ids_receipt_order_match_the_maps() -> None:
    build = (REPO / "build.zig").read_text(encoding="utf-8")
    daemon = (REPO / "src/daemon.zig").read_text(encoding="utf-8")
    pep = (REPO / "src/policy/pep_bindings.zig").read_text(encoding="utf-8")
    wfp = (REPO / "src/policy/wfp_production.zig").read_text(encoding="utf-8")
    processor = (REPO / "src/pipeline/event_processor.zig").read_text(encoding="utf-8")

    assert "lab-prevention-gate" in build and "orelse false" in build
    assert "if (build_options.lab_prevention_gate)" in daemon
    assert "if (policy.isHostMutating(action) and !gate_open) return .escalate;" in pep
    assert "return .unavailable;" in wfp

    append_at = processor.index("const forensic_seq = appendForensicRecord(")
    hash_at = processor.index("forensic_ring.recordHash(forensic_seq)")
    issue_at = processor.index("ids_receipt.issue(")
    assert append_at < hash_at < issue_at


def test_optional_bridge_event_abi_is_explicit_and_separate_from_canonical() -> None:
    contract_map = _json("CONTRACT_MAP.json")
    contract = next(item for item in contract_map["contracts"] if item["id"] == "CONTRACT-06")
    assert "76-byte packed" in contract["schema"]
    assert contract["authority"].find("not canonical event identity") >= 0
    flow_map = _json("FLOW_MAP.json")
    flow = next(item for item in flow_map["flows"] if item["id"] == "BRIDGE-OPTIONAL-001")
    assert flow["contract"] == "CONTRACT-06"
    assert "optional" in flow["description"].lower()
    header = (REPO / "bridge/aegis_ipc.hpp").read_text(encoding="utf-8")
    assert "static_assert(sizeof(IpcEvent) == 76" in header
    cpp = (REPO / "bridge/aegis_ipc.cpp").read_text(encoding="utf-8")
    assert "event->schema_version != kBridgeEventSchemaVersion" in cpp
    vector = (REPO / "tests/contracts/bridge_event_v2.bin").read_bytes()
    assert len(vector) == 76


def test_aggregator_http_surface_is_read_only_for_callers() -> None:
    system = _json("SYSTEM_MAP.json")
    aggregator = next(item for item in system["components"] if item["id"] == "aggregator")
    assert "read-only" in aggregator["boundary"].lower()
    assert "/api/purge returns 410 gone" in aggregator["note"].lower()

    flow_map = _json("FLOW_MAP.json")
    flow = next(item for item in flow_map["flows"] if item["id"] == "AGGREGATOR-LOCAL-REST-001")
    assert flow["status"] == "OPTIONAL_READ_ONLY_SUPPORT"
    assert "purge is retired" in flow["description"].lower()

    runtime = (REPO / "go/aggregator/main.go").read_text(encoding="utf-8")
    assert "http.StatusGone" in runtime
    assert "PurgeOlder(DEFAULT_MAX_AGE_HRS * time.Hour)" in runtime
    server = (REPO / "go/aggregator/server_runtime.go").read_text(encoding="utf-8")
    assert 'mux.HandleFunc("/api/purge", server.handlePurge)' in server
    assert "def purge_old_alerts" not in (REPO / "scripts/aegis_api.py").read_text(encoding="utf-8")


def test_shield_provider_load_is_not_reported_as_active_screening() -> None:
    system = _json("SYSTEM_MAP.json")
    shield = next(item for item in system["components"] if item["id"] == "shield")
    assert "may load/probe" in shield["role"].lower()
    assert "not consumed" in shield["boundary"].lower()

    flow_map = _json("FLOW_MAP.json")
    flow = next(item for item in flow_map["flows"] if item["id"] == "SHIELD-OPTIONAL-001")
    assert flow["status"] == "LOAD_ONLY_NOT_RUNTIME_CONSUMED"
    assert flow["contract"] == "CONTRACT-07"

    contract_map = _json("CONTRACT_MAP.json")
    contract = next(item for item in contract_map["contracts"] if item["id"] == "CONTRACT-07")
    assert contract["production_consumption"] == "NOT_WIRED"
    assert "host-effect authority" in contract["authority"].lower()


def test_mouth_health_edges_and_operator_inventory_match_source() -> None:
    system = _json("SYSTEM_MAP.json")
    components = {item["id"]: item for item in system["components"]}
    mouth = components["mouth"]
    cli = components["aegisctl"]
    assert mouth["plane"] == "PLANE-E"
    assert "system.health" in mouth["role"]
    assert "no enforcement" in mouth["boundary"].lower()
    assert cli["entrypoint"] == "tools/aegisctl.py"
    assert cli["artifact"] == "interpreted"

    authority = _json("AUTHORITY_MAP.json")
    plane_e = next(item for item in authority["planes"] if item["id"] == "PLANE-E")
    mouth_authority = next(item for item in plane_e["components"] if item["id"] == "RUST_MOUTH")
    assert "host effects" in " ".join(mouth_authority["does_not_own"])

    contracts = _json("CONTRACT_MAP.json")["contracts"]
    mouth_contract = next(item for item in contracts if item["id"] == "CONTRACT-08")
    assert mouth_contract["file"] == "shared/protocol/mouth_health_v1.md"
    flow = next(item for item in _json("FLOW_MAP.json")["flows"] if item["id"] == "MOUTH-HEALTH-001")
    assert flow["contract"] == "CONTRACT-08"
    assert len(flow["layers"]) == 3
    assert "system.health" in flow["layers"][1]["input"]

    mouth_source = (REPO / "mouth/windows_sec_monitor.rs").read_text(encoding="utf-8")
    assert 'b"{\\"command\\":\\"system.health\\",\\"payload\\":{}}\\0"' in mouth_source
    assert "READ_BUDGET_MS" in mouth_source and "READ_CAP_BYTES" in mouth_source
    assert "aegis-mouth-health" in mouth_source


def test_operator_surface_matrix_covers_all_current_operator_clients() -> None:
    matrix = (REPO / "docs/OPERATOR-SURFACE-MATRIX.md").read_text(encoding="utf-8")
    for expected in ("aegisctl", "Native egui dashboard", "Flask web console", "Mouth DEFCON TUI", "TypeScript"):
        assert expected in matrix
    assert "Windows verification gaps" in matrix
    assert "no surface can authorize host effects" in matrix


def test_runtime_component_matrix_matches_current_inventory() -> None:
    system = _json("SYSTEM_MAP.json")
    matrix = (REPO / "docs/runtime/COMPONENT_MATRIX.md").read_text(encoding="utf-8")
    assert "must not be used as a launch or release runbook" in matrix
    assert "no component can authorize a host effect" in matrix
    for component in system["components"]:
        assert f"`{component['id']}`" in matrix
    assert "Brain IPS actions" not in matrix


def test_current_operator_guides_match_source_authority_and_entrypoints() -> None:
    start = (REPO / "docs/START-HERE.md").read_text(encoding="utf-8")
    assert _json("SYSTEM_MAP.json")["head_sha"] in start
    # The phase status in START-HERE must match the recorded gate ledger; the
    # Phase 1 census closed on 2026-12-09 and later phases keep their own rows.
    assert "Phase 1 gate: PASS" in start
    assert "Phase 8 soak is last" in start
    assert (REPO / "docs/gates/PHASE-GATES-20261209.md").is_file()
    assert "No E5, E6, E7" in start or "do not establish full-suite, Windows E5, E6, E7" in start
    assert "f42a536" not in start

    manual = (REPO / "docs/AEGIS_Operator_Usage_Manual.md").read_text(encoding="utf-8")
    assert "No component authorizes production host effects" in manual
    assert "WFP driver `aegis_wfp.sys` หากต้องการ enforcement" not in manual
    assert "sc.exe start AegisWfp" not in manual

    pro = (REPO / "docs/AEGIS_Pro_Control_Center_Console.md").read_text(encoding="utf-8")
    assert "not the Rust PEP or a WFP enforcement panel" in pro
    assert "MOUTH : Rust PEP/Tier3 state" not in pro
    assert "does not reload rules" in pro
    assert "does not provide `--mode snapshot`" in pro

    sprint = (REPO / "docs/SPRINT_2_PLAN.md").read_text(encoding="utf-8")
    assert "HISTORICAL / SUPERSEDED" in sprint
    roadmap = (REPO / "docs/AEGIS_NIDS_New_Roadmap_and_Production_Readiness.md").read_text(encoding="utf-8")
    assert "HISTORICAL / SUPERSEDED" in roadmap
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert "docs/architecture/ARCHITECTURE_CANONICAL.md" in readme
    assert "docs/architecture/ARCHITECTURE-TRUTH.md)" not in readme

    owner = (REPO / "docs/OWNER-ACTIONS.md").read_text(encoding="utf-8")
    assert _json("SYSTEM_MAP.json")["head_sha"] in owner
    assert "The owner has authorized repository development" in owner
    assert "Do not wait for another owner decision" in owner
    assert "The soak remains the last qualification stage" in owner
    assert "Do not edit the owner-maintained" in owner
    assert "all source files stay frozen" not in owner

    daemon = (REPO / "src/daemon.zig").read_text(encoding="utf-8")
    state = (REPO / "src/policy/tier3_state.zig").read_text(encoding="utf-8")
    assert "shield_screen.tryLoadDefault()" in daemon
    assert "tier3.g_tier3.payload_screening = true" not in daemon
    assert "payload_screening = true" not in state
    production_zig = [
        path for path in (REPO / "src").rglob("*.zig")
        if path.name != "shield_screen.zig"
    ]
    assert not any(
        "shield_screen.screen(" in line and not line.lstrip().startswith("//")
        for path in production_zig
        for line in path.read_text(encoding="utf-8").splitlines()
    )

    manifest = _json("runtime_manifest.json")
    assert "does not consume shield_screen.screen() verdicts" in " ".join(manifest["authority_invariants"]).lower()


def test_agents_build_source_header_matches_current_maps() -> None:
    sha = _json("SYSTEM_MAP.json")["head_sha"]
    agents = (REPO / "AGENTS.md").read_text(encoding="utf-8")
    match = re.search(r"^\*\*BUILD SOURCE HEAD:\*\* `([0-9a-f]{40})`", agents, re.MULTILINE)
    assert match is not None
    assert match.group(1) == sha
    assert _json("FLOW_MAP.json")["head_sha"] == sha
    assert _json("AUTHORITY_MAP.json")["head_sha"] == sha
    assert _json("CONTRACT_MAP.json")["head_sha"] == sha
    assert _json("EVIDENCE_INDEX.json")["head_sha"] == sha
    assert "release is NOT SHIPPABLE" in agents


def test_typescript_policy_ir_is_an_optional_mirror_not_runtime_policy_input() -> None:
    contracts = _json("CONTRACT_MAP.json")["contracts"]
    policy_ir = next(item for item in contracts if item["id"] == "CONTRACT-05")
    assert "optional policy_ir.json mirror" in policy_ir["consumer"].lower()
    assert "no direct typescript ir artifact input" in policy_ir["consumer"].lower()
    assert policy_ir["production_consumption"] == (
        "OPTIONAL_MIRROR_AND_READ_ONLY_SIMULATION; does not replace or feed production runtime PolicySet"
    )

    flow_map = _json("FLOW_MAP.json")
    policy_flow = next(item for item in flow_map["flows"] if item["id"] == "POLICY-IR-OPTIONAL-001")
    assert policy_flow["contract"] == "CONTRACT-05"
    assert len(policy_flow["layers"]) == 4
    assert [layer["component"] for layer in policy_flow["layers"]] == [
        "ts_policy", "zig_core", "zig_core", "zig_core"
    ]
    assert all("Rust PEP" in layer.get("note", "") or "Rust PEP" in policy_flow["description"]
               for layer in policy_flow["layers"][-1:])

    daemon = (REPO / "src/daemon.zig").read_text(encoding="utf-8")
    handlers = (REPO / "src/control/handler_registry.zig").read_text(encoding="utf-8")
    exporter = (REPO / "ts_policy/src/exporter.ts").read_text(encoding="utf-8")
    pep_abi = (REPO / "src/policy/pep_bindings.zig").read_text(encoding="utf-8")
    assert "verify-only mirror" in daemon
    assert "NEVER replaces the" in daemon and "runtime PolicySet" in daemon
    assert '"policy_ir.json"' in daemon and "verifyEnvelope" in daemon
    assert "policySimulate" in handlers and "no TS policy IR loaded" in handlers
    assert "export function exportIRJson" in exporter
    assert "writeFile" not in exporter and "node:fs" not in exporter
    assert "Policy IR" not in pep_abi


def test_cross_language_flow_edges_reference_their_declared_contracts() -> None:
    flows = {item["id"]: item for item in _json("FLOW_MAP.json")["flows"]}
    expectations = {
        "FFI-001": {1: "CONTRACT-02", 2: "CONTRACT-02", 3: "CONTRACT-02"},
        "FFI-003": {1: "CONTRACT-01", 2: "CONTRACT-01"},
        "HOST-001": {2: "CONTRACT-10", 4: "CONTRACT-04"},
        "BRIDGE-OPTIONAL-001": {1: "CONTRACT-06", 3: "CONTRACT-06"},
        "POLICY-IR-OPTIONAL-001": {2: "CONTRACT-05"},
    }
    for flow_id, steps in expectations.items():
        layers = {layer["step"]: layer for layer in flows[flow_id]["layers"]}
        for step, contract_id in steps.items():
            assert layers[step]["contract"] == contract_id


def test_ffi004_is_dispositioned_as_optional_policy_artifact_alias() -> None:
    flows = {item["id"]: item for item in _json("FLOW_MAP.json")["flows"]}
    policy_flow = flows["POLICY-IR-OPTIONAL-001"]
    assert policy_flow["legacy_workstream_ids"] == ["FFI-004"]
    assert "not a direct FFI boundary" in policy_flow["description"]
    assert policy_flow["status"] == "OPTIONAL_MIRROR_AND_READ_ONLY_SIMULATION_NOT_PRODUCTION_POLICY_SOURCE"


def test_etw_native_c_abi_is_mapped_to_its_specific_contract() -> None:
    contracts = _json("CONTRACT_MAP.json")["contracts"]
    contract = next(item for item in contracts if item["id"] == "CONTRACT-12")
    assert contract["file"] == "shared/abi/etw_native_abi.md"
    assert contract["header"] == "shared/abi/etw_native_abi.h"
    assert contract["frozen"] is True
    assert "80-byte event record" in contract["schema"]
    flow = next(item for item in _json("FLOW_MAP.json")["flows"] if item["id"] == "FFI-002")
    assert flow["contract"] == "CONTRACT-12"
    assert all(layer["contract"] == "CONTRACT-12" for layer in flow["layers"])
    assert "CONTRACT-03" not in flow["contract"]
    assert _source_exists(contract["file"])
    assert _source_exists(contract["header"])


def test_every_mapped_component_has_a_flow_reference_and_flow_refs_resolve() -> None:
    component_ids = {item["id"] for item in _json("SYSTEM_MAP.json")["components"]}
    flow_map = _json("FLOW_MAP.json")
    referenced = set()
    for flow in flow_map["flows"]:
        for layer in flow["layers"]:
            component = layer.get("component")
            if component is not None:
                assert component in component_ids, f"{flow['id']} references unknown component {component}"
                referenced.add(component)
    assert referenced == component_ids


def test_kernel_driver_census_matches_current_build_flow_and_authority_maps() -> None:
    system = _json("SYSTEM_MAP.json")
    components = {item["id"]: item for item in system["components"]}
    wfp = components["wfp_kernel_driver"]
    minifilter = components["minifilter_driver"]
    assert wfp["entrypoint"] == "drivers/wfp_callout/aegis_wfp.c"
    assert "startup removes" in wfp["role"].lower()
    assert minifilter["entrypoint"] == "drivers/minifilter/aegis_minifilter.c"
    assert "issue #50" in minifilter["note"].lower()

    build = _json("build_truth.json")["build_commands"]
    assert build["wfp_driver"]["produces"] == ["build/x64/wfp/aegis_wfp.sys"]
    assert build["minifilter_driver"]["produces"] == [
        "build/x64/minifilter/aegis_minifilter.sys"
    ]
    runtime = _json("runtime_manifest.json")["modules"]
    assert runtime["drivers/wfp_callout/aegis_wfp.c"]["golden_path"] is False
    assert runtime["drivers/minifilter/aegis_minifilter.c"]["golden_path"] is False

    flows = _json("FLOW_MAP.json")["flows"]
    wfp_flow = next(item for item in flows if item["id"] == "WFP-TELEMETRY-001")
    cleanup = next(item for item in flows if item["id"] == "WFP-STARTUP-CLEANUP-001")
    teardown = next(item for item in flows if item["id"] == "MINIFILTER-TEARDOWN-001")
    assert wfp_flow["contract"] == "CONTRACT-09"
    assert cleanup["status"] == "SOURCE_E2_PASS; WINDOWS_NOT_PROVEN"
    assert teardown["status"] == "PORT_API_FIXED_E2; WINDOWS_NOT_PROVEN"
    minifilter_ingress = next(layer for layer in teardown["layers"] if layer["step"] == 4)
    assert minifilter_ingress["contract"] == "CONTRACT-10"
    assert "remove=true, which waits for in-flight process callbacks" in teardown["description"].lower()
    contracts = {item["id"] for item in _json("CONTRACT_MAP.json")["contracts"]}
    assert {"CONTRACT-09", "CONTRACT-10"} <= contracts

    authority = _json("AUTHORITY_MAP.json")
    plane_a = next(item for item in authority["planes"] if item["id"] == "PLANE-A")
    authority_ids = {item["id"] for item in plane_a["components"]}
    assert {"WFP_KERNEL_DRIVER", "MINIFILTER_DRIVER"} <= authority_ids


def test_minifilter_disconnect_closes_client_port_with_filter_manager_api() -> None:
    comm = (REPO / "drivers/minifilter/aegis_minifilter_comm.c").read_text(
        encoding="utf-8", errors="ignore"
    )
    disconnect_start = comm.index("VOID AegisFilterDisconnectNotify(")
    setup_start = comm.index("NTSTATUS AegisFilterConnect(", disconnect_start)
    callback = comm[disconnect_start:setup_start]
    cleanup_start = comm.index("VOID AegisFilterDisconnect(void)")
    cleanup = comm[cleanup_start:]
    driver = (REPO / "drivers/minifilter/aegis_minifilter.c").read_text(
        encoding="utf-8", errors="ignore"
    )
    unload_start = driver.rindex("NTSTATUS AegisFilterUnload(")
    unload = driver[unload_start:]

    assert "FltCloseClientPort(g_FilterHandle, &g_ClientPort)" in callback
    assert "FltCloseCommunicationPort(g_ClientPort)" not in comm
    assert "FltCloseCommunicationPort(g_ServerPort)" in cleanup
    assert unload.index("PsSetCreateProcessNotifyRoutineEx(AegisProcessCallback, TRUE)") < unload.index("FltUnregisterFilter(g_FilterHandle)") < unload.index("AegisRingDestroy()")
