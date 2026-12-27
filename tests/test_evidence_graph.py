"""Tests for the AI-EDR evidence graph and incident timeline builder (Phase 2)."""
from __future__ import annotations

from pathlib import Path

from src.common.event_schema import CanonicalEvent
from src.runtime.evidence_graph import EvidenceGraphBuilder


def _proc(
    pid: int = 5001,
    create_time: float = 1700000500.0,
    name: str = "sim_enc.exe",
    ppid: int | None = 1200,
    parent_instance_id: str | None = "1200:1700000100.000000",
    username: str = "alice",
) -> dict:
    return {
        "pid": pid,
        "create_time": create_time,
        "process_instance_id": f"{pid}:{create_time:.6f}",
        "name": name,
        "exe": f"C:\\Lab\\{name}",
        "ppid": ppid,
        "parent_instance_id": parent_instance_id,
        "username": username,
    }


def _file_event(
    event_type: str,
    path: str,
    *,
    ts: float,
    proc: dict | None,
    attribution_class: str = "DIRECT_OS",
    attribution_confidence: float = 0.95,
    priority_class: str = "P1",
    is_honeypot: bool = False,
) -> CanonicalEvent:
    return CanonicalEvent(
        event_type=event_type,
        source_adapter="windows_etw_file_io" if attribution_class == "DIRECT_OS" else "watchdog_fallback",
        endpoint_id="ep-win-01",
        host_id="WIN-LAB-01",
        event_time=ts,
        user_id="alice",
        priority_class=priority_class,
        attribution_class=attribution_class,
        attribution_confidence=attribution_confidence,
        file={
            "path": path,
            "extension": Path(path).suffix.lower(),
            "is_honeypot": is_honeypot,
        },
        process=proc,
    )


def test_correlates_full_entity_chain_and_builds_process_tree(tmp_path: Path) -> None:
    builder = EvidenceGraphBuilder()
    child = _proc(
        pid=5001,
        create_time=1700000500.0,
        name="powershell.exe",
        ppid=1200,
        parent_instance_id="1200:1700000100.000000",
    )
    target_file = str(tmp_path / "docs" / "report.docx")

    builder.ingest_event(
        _file_event("file_modified", target_file, ts=1700001000.0, proc=child),
        incident_id=7,
    )

    snap = builder.snapshot(incident_id=7)
    node_types = {n["type"] for n in snap["graph"]["nodes"]}
    assert {"host", "user", "process", "file", "directory", "incident"}.issubset(node_types)
    assert target_file in snap["affected_files"]

    # Process tree shows parent -> child spawn relationship
    tree = snap["process_tree"]
    assert len(tree) == 1
    assert tree[0]["process_instance_id"] == "1200:1700000100.000000"
    assert len(tree[0]["children"]) == 1
    assert tree[0]["children"][0]["process_instance_id"] == child["process_instance_id"]
    assert tree[0]["children"][0]["name"] == "powershell.exe"

    # Process -> file edge is marked causal for DIRECT_OS
    pf_edges = [
        e for e in snap["graph"]["edges"]
        if e["source"].startswith("process:") and e["target"].startswith("file:")
    ]
    assert len(pf_edges) == 1
    assert pf_edges[0]["relation"] == "performed_file_modified"
    assert pf_edges[0]["metadata"]["causal"] is True
    assert pf_edges[0]["metadata"]["attribution_class"] == "DIRECT_OS"


def test_temporal_and_unknown_preserve_attribution_honesty_and_gaps(tmp_path: Path) -> None:
    builder = EvidenceGraphBuilder()
    temporal_proc = _proc(pid=6001, create_time=1700000600.0, name="sync.exe", parent_instance_id=None)
    f_temp = str(tmp_path / "notes.txt")
    f_unk = str(tmp_path / "orphan.bin")

    entry_temp = builder.ingest_event(
        _file_event(
            "file_modified",
            f_temp,
            ts=1700002000.0,
            proc=temporal_proc,
            attribution_class="TEMPORAL",
            attribution_confidence=0.35,
        ),
        incident_id=8,
    )
    entry_unk = builder.ingest_event(
        _file_event(
            "file_modified",
            f_unk,
            ts=1700002005.0,
            proc=None,
            attribution_class="UNKNOWN",
            attribution_confidence=0.0,
        ),
        incident_id=8,
    )

    assert entry_temp["attribution_display"] == "attribution unavailable"
    assert entry_unk["attribution_display"] == "attribution unavailable"

    snap = builder.snapshot(incident_id=8)
    assert snap["summary"]["unresolved_telemetry_gaps"] == 1
    assert snap["unresolved_telemetry_gaps"][0]["path"] == f_unk

    pf_edges = [
        e for e in snap["graph"]["edges"]
        if e["source"].startswith("process:") and e["target"].startswith("file:")
    ]
    assert len(pf_edges) == 1
    assert pf_edges[0]["relation"] == "temporally_overlapped_file"
    assert pf_edges[0]["metadata"]["causal"] is False
    assert pf_edges[0]["metadata"]["display_label"] == "attribution unavailable"


def test_evasion_alerts_and_table_record_exports(tmp_path: Path) -> None:
    builder = EvidenceGraphBuilder()
    proc = _proc(pid=7001, create_time=1700000700.0, name="svchost.exe", parent_instance_id=None)
    f1 = str(tmp_path / "ledger.xlsx")

    builder.ingest_event(
        _file_event(
            "file_modified",
            f1,
            ts=1700003000.0,
            proc=proc,
            attribution_class="INJECTION_SUSPECTED",
            attribution_confidence=0.75,
        ),
        incident_id=12,
    )
    builder.ingest_evasion_alert(
        {
            "alert_id": "inj-1",
            "detector": "injection_detector",
            "evidence_family": "process_identity",
            "severity": "High",
            "entity_type": "process",
            "entity_id": proc["process_instance_id"],
            "reason": "unsigned DLL loaded from Temp",
            "detected_ts": 1700003001.0,
            "details": {"signal_type": "unexpected_module_load"},
        },
        incident_id=12,
        host_id="WIN-LAB-01",
    )
    builder.ingest_evasion_alert(
        {
            "alert_id": "lw-1",
            "detector": "long_window_evasion_detector",
            "evidence_family": "rate_and_fanout_long_window",
            "severity": "High",
            "entity_type": "user",
            "entity_id": "alice",
            "reason": "slow throttled spread over 4 hours",
            "detected_ts": 1700003002.0,
            "details": {"pattern": "slow_throttled_spread"},
        },
        incident_id=12,
        host_id="WIN-LAB-01",
    )

    timeline = builder.incident_timeline(incident_id=12)
    assert len(timeline) == 3
    assert [item["entry_type"] for item in timeline] == [
        "canonical_event",
        "evasion_alert",
        "evasion_alert",
    ]
    assert timeline[1]["priority_class"] == "P0"

    tables = builder.export_table_records(incident_id=12)
    assert len(tables["events"]) == 1
    assert tables["events"][0]["incident_id"] == 12
    assert tables["events"][0]["attribution_class"] == "INJECTION_SUSPECTED"
    assert any(p["process_instance_id"] == proc["process_instance_id"] for p in tables["processes"])
    evidence_types = {row["evidence_type"] for row in tables["evidence"]}
    assert evidence_types == {"process_file_link", "evasion_alert"}


def test_bounded_eviction_preserves_incident_nodes(tmp_path: Path) -> None:
    builder = EvidenceGraphBuilder(max_nodes=32, max_edges=64, max_timeline=64)
    proc = _proc(pid=8001, create_time=1700000800.0, name="bulk.exe", parent_instance_id=None)

    for idx in range(45):
        builder.ingest_event(
            _file_event(
                "file_modified",
                str(tmp_path / f"dir_{idx}" / f"f_{idx}.txt"),
                ts=1700004000.0 + idx,
                proc=proc,
            ),
            incident_id=99,
        )

    snap = builder.snapshot(incident_id=99)
    assert snap["summary"]["node_count"] <= 32
    assert snap["summary"]["edge_count"] <= 64
    assert snap["summary"]["evicted_nodes"] > 0
    assert any(n["id"] == "incident:99" for n in snap["graph"]["nodes"])