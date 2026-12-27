"""Evidence graph and incident timeline builder for AI-EDR investigation (Phase 2)."""
from __future__ import annotations

import os
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

from src.common.event_schema import CanonicalEvent


def _norm_path(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


class EvidenceGraphBuilder:
    """Correlates process, file, directory, user, host, and incident relationships.

    Honors Blueprint Sections 3.2 and 7.1 (RGX-A1):
    - Bounded node, edge, and timeline storage for steady memory usage.
    - Explicit attribution_class, source, and confidence on every process -> file link.
    - Displays "attribution unavailable" for TEMPORAL/UNKNOWN links instead of
      claiming causal attribution.
    - Exports table-ready records aligned with Member 4's events/processes/evidence
      schema and investigator-facing timeline views.
    """

    def __init__(
        self,
        max_nodes: int = 2048,
        max_edges: int = 4096,
        max_timeline: int = 2048,
    ) -> None:
        self.max_nodes = max(32, int(max_nodes))
        self.max_edges = max(64, int(max_edges))
        self.max_timeline = max(64, int(max_timeline))

        self._lock = threading.Lock()
        self._nodes: dict[str, dict[str, Any]] = {}
        self._edges: dict[tuple[str, str, str], dict[str, Any]] = {}
        self._timeline: deque[dict[str, Any]] = deque(maxlen=self.max_timeline)
        self._telemetry_gaps: deque[dict[str, Any]] = deque(maxlen=256)
        self._evicted_nodes: int = 0
        self._evicted_edges: int = 0

    def _upsert_node(
        self,
        node_id: str,
        node_type: str,
        label: str,
        ts: float,
        attributes: dict[str, Any] | None = None,
    ) -> None:
        existing = self._nodes.get(node_id)
        if existing is None:
            if len(self._nodes) >= self.max_nodes:
                victim = min(
                    self._nodes.keys(),
                    key=lambda k: (
                        self._nodes[k]["type"] == "incident",
                        self._nodes[k]["last_seen_ts"],
                    ),
                )
                self._nodes.pop(victim, None)
                self._evicted_nodes += 1
            self._nodes[node_id] = {
                "id": node_id,
                "type": node_type,
                "label": label,
                "first_seen_ts": ts,
                "last_seen_ts": ts,
                "attributes": dict(attributes or {}),
            }
        else:
            existing["last_seen_ts"] = max(existing["last_seen_ts"], ts)
            if label and existing["label"] in {"", "unknown"}:
                existing["label"] = label
            if attributes:
                for key, val in attributes.items():
                    if val is not None:
                        existing["attributes"][key] = val

    def _upsert_edge(
        self,
        source: str,
        target: str,
        relation: str,
        ts: float,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        edge_key = (source, target, relation)
        existing = self._edges.get(edge_key)
        if existing is None:
            if len(self._edges) >= self.max_edges:
                victim = min(
                    self._edges.keys(),
                    key=lambda k: self._edges[k]["last_seen_ts"],
                )
                self._edges.pop(victim, None)
                self._evicted_edges += 1
            self._edges[edge_key] = {
                "source": source,
                "target": target,
                "relation": relation,
                "count": 1,
                "first_seen_ts": ts,
                "last_seen_ts": ts,
                "metadata": dict(metadata or {}),
            }
        else:
            existing["count"] += 1
            existing["last_seen_ts"] = max(existing["last_seen_ts"], ts)
            if metadata:
                for key, val in metadata.items():
                    if val is not None:
                        existing["metadata"][key] = val

    @staticmethod
    def _display_attribution(
        attribution_class: str, proc: dict[str, Any] | None
    ) -> str:
        if attribution_class in {"TEMPORAL", "UNKNOWN"} or not proc:
            return "attribution unavailable"
        name = proc.get("name") or "unknown"
        inst = proc.get("process_instance_id") or str(proc.get("pid", ""))
        if attribution_class == "INJECTION_SUSPECTED":
            return f"INJECTION_SUSPECTED ({name} {inst})"
        if attribution_class == "REMOTE_SHARE":
            return f"REMOTE_SHARE ({name})"
        return f"{name} ({inst})"

    def ingest_event(
        self,
        event: CanonicalEvent | dict[str, Any],
        *,
        incident_id: int | str | None = None,
    ) -> dict[str, Any]:
        """Add a CanonicalEvent into the evidence graph and timeline."""
        data = event.to_dict() if isinstance(event, CanonicalEvent) else dict(event)
        ts = float(data.get("event_time") or time.time())
        event_id = str(data.get("event_id") or "")
        event_type = str(data.get("event_type") or "")
        host_id = str(data.get("host_id") or "unknown-host")
        endpoint_id = str(data.get("endpoint_id") or "unknown-endpoint")
        attr_class = str(data.get("attribution_class") or "UNKNOWN")
        attr_conf = float(data.get("attribution_confidence") or 0.0)
        provenance = data.get("provenance") or {}
        attr_source = str(
            provenance.get("attribution_source")
            or data.get("source_adapter")
            or "unknown"
        )

        proc = data.get("process") if isinstance(data.get("process"), dict) else None
        file_meta = data.get("file") if isinstance(data.get("file"), dict) else None
        user_name = (
            (proc.get("username") if proc else None)
            or data.get("user_id")
        )

        host_node = f"host:{host_id}"
        user_node = f"user:{user_name}" if user_name else None
        proc_node: str | None = None
        parent_node: str | None = None
        file_node: str | None = None
        dir_node: str | None = None
        inc_node = f"incident:{incident_id}" if incident_id is not None else None

        with self._lock:
            self._upsert_node(
                host_node,
                "host",
                host_id,
                ts,
                {"endpoint_id": endpoint_id, "host_id": host_id},
            )

            if user_node:
                self._upsert_node(
                    user_node,
                    "user",
                    str(user_name),
                    ts,
                    {"username": str(user_name)},
                )
                self._upsert_edge(user_node, host_node, "active_on", ts)

            if proc and proc.get("process_instance_id"):
                proc_inst = str(proc["process_instance_id"])
                proc_node = f"process:{proc_inst}"
                self._upsert_node(
                    proc_node,
                    "process",
                    str(proc.get("name") or proc_inst),
                    ts,
                    {
                        "process_instance_id": proc_inst,
                        "pid": proc.get("pid"),
                        "create_time": proc.get("create_time"),
                        "name": proc.get("name"),
                        "exe": proc.get("exe"),
                        "ppid": proc.get("ppid"),
                        "parent_instance_id": proc.get("parent_instance_id"),
                        "username": proc.get("username"),
                        "signer": proc.get("signer"),
                        "sha256": proc.get("sha256"),
                        "last_attribution_class": attr_class,
                    },
                )
                self._upsert_edge(proc_node, host_node, "runs_on", ts)
                if user_node:
                    self._upsert_edge(user_node, proc_node, "owns_process", ts)

                parent_inst = proc.get("parent_instance_id")
                if parent_inst:
                    parent_node = f"process:{parent_inst}"
                    self._upsert_node(
                        parent_node,
                        "process",
                        f"pid:{proc.get('ppid')}" if proc.get("ppid") is not None else str(parent_inst),
                        ts,
                        {
                            "process_instance_id": str(parent_inst),
                            "pid": proc.get("ppid"),
                        },
                    )
                    self._upsert_edge(parent_node, proc_node, "spawned", ts)

            if file_meta and file_meta.get("path"):
                raw_path = str(file_meta["path"])
                norm_file = _norm_path(raw_path)
                norm_dir = str(Path(norm_file).parent)
                file_node = f"file:{norm_file}"
                dir_node = f"directory:{norm_dir}"

                self._upsert_node(
                    file_node,
                    "file",
                    Path(raw_path).name or raw_path,
                    ts,
                    {
                        "path": raw_path,
                        "extension": file_meta.get("extension") or Path(raw_path).suffix.lower(),
                        "is_honeypot": bool(file_meta.get("is_honeypot")),
                        "old_path": file_meta.get("old_path"),
                    },
                )
                self._upsert_node(
                    dir_node,
                    "directory",
                    norm_dir,
                    ts,
                    {"path": norm_dir},
                )
                self._upsert_edge(file_node, dir_node, "in_directory", ts)
                self._upsert_edge(dir_node, host_node, "resides_on", ts)

                if proc_node:
                    relation = (
                        "temporally_overlapped_file"
                        if attr_class == "TEMPORAL"
                        else f"performed_{event_type}"
                    )
                    self._upsert_edge(
                        proc_node,
                        file_node,
                        relation,
                        ts,
                        {
                            "attribution_class": attr_class,
                            "attribution_source": attr_source,
                            "attribution_confidence": attr_conf,
                            "causal": attr_class == "DIRECT_OS",
                            "display_label": self._display_attribution(attr_class, proc),
                        },
                    )
                    self._upsert_edge(
                        proc_node,
                        dir_node,
                        "touched_directory",
                        ts,
                        {"attribution_class": attr_class},
                    )
                else:
                    self._telemetry_gaps.append(
                        {
                            "ts": ts,
                            "event_id": event_id,
                            "event_type": event_type,
                            "path": raw_path,
                            "attribution_class": attr_class,
                            "reason": provenance.get(
                                "attribution_reason", "process attribution unavailable"
                            ),
                        }
                    )

            if inc_node:
                self._upsert_node(
                    inc_node,
                    "incident",
                    f"Incident #{incident_id}",
                    ts,
                    {"incident_id": incident_id},
                )
                self._upsert_edge(inc_node, host_node, "occurred_on", ts)
                if proc_node:
                    self._upsert_edge(
                        inc_node,
                        proc_node,
                        "involves_process",
                        ts,
                        {
                            "attribution_class": attr_class,
                            "attribution_confidence": attr_conf,
                        },
                    )
                if file_node:
                    self._upsert_edge(inc_node, file_node, "affects_file", ts)
                if dir_node:
                    self._upsert_edge(inc_node, dir_node, "affects_directory", ts)

            timeline_entry = {
                "ts": ts,
                "entry_type": "canonical_event",
                "event_id": event_id,
                "event_type": event_type,
                "priority_class": data.get("priority_class", "P1"),
                "incident_id": incident_id,
                "host_id": host_id,
                "endpoint_id": endpoint_id,
                "user_id": user_name,
                "process_instance_id": proc.get("process_instance_id") if proc else None,
                "process_name": proc.get("name") if proc else None,
                "file_path": file_meta.get("path") if file_meta else None,
                "attribution_class": attr_class,
                "attribution_confidence": attr_conf,
                "attribution_source": attr_source,
                "attribution_display": self._display_attribution(attr_class, proc),
                "collector_health": data.get("collector_health", "HEALTHY"),
                "source_adapter": data.get("source_adapter"),
            }
            self._timeline.append(timeline_entry)
            return timeline_entry

    def ingest_evasion_alert(
        self,
        alert: dict[str, Any],
        *,
        incident_id: int | str | None = None,
        host_id: str | None = None,
    ) -> dict[str, Any]:
        """Attach an injection or long-window evasion alert to the graph and timeline."""
        ts = float(alert.get("detected_ts") or time.time())
        alert_id = str(alert.get("alert_id") or f"alert-{int(ts * 1000)}")
        entity_type = str(alert.get("entity_type") or "unknown")
        entity_id = str(alert.get("entity_id") or "")

        alert_node = f"evidence:{alert_id}"
        with self._lock:
            self._upsert_node(
                alert_node,
                "evidence",
                f"{alert.get('detector', 'detector')}:{alert_id}",
                ts,
                {
                    "alert_id": alert_id,
                    "detector": alert.get("detector"),
                    "evidence_family": alert.get("evidence_family"),
                    "severity": alert.get("severity"),
                    "reason": alert.get("reason"),
                    "details": dict(alert.get("details") or {}),
                },
            )

            if entity_type == "process" and entity_id:
                target_node = f"process:{entity_id}"
                self._upsert_node(
                    target_node,
                    "process",
                    entity_id,
                    ts,
                    {"process_instance_id": entity_id},
                )
                self._upsert_edge(alert_node, target_node, "corroborates_process", ts)
            elif entity_type == "directory_tree" and entity_id:
                target_node = f"directory:{entity_id}"
                self._upsert_node(
                    target_node,
                    "directory",
                    entity_id,
                    ts,
                    {"path": entity_id},
                )
                self._upsert_edge(alert_node, target_node, "corroborates_directory", ts)
            elif entity_type == "user" and entity_id:
                target_node = f"user:{entity_id}"
                self._upsert_node(
                    target_node,
                    "user",
                    entity_id,
                    ts,
                    {"username": entity_id},
                )
                self._upsert_edge(alert_node, target_node, "corroborates_user", ts)

            if incident_id is not None:
                inc_node = f"incident:{incident_id}"
                self._upsert_node(
                    inc_node,
                    "incident",
                    f"Incident #{incident_id}",
                    ts,
                    {"incident_id": incident_id},
                )
                self._upsert_edge(inc_node, alert_node, "supported_by_evidence", ts)

            if host_id:
                host_node = f"host:{host_id}"
                self._upsert_node(host_node, "host", host_id, ts, {"host_id": host_id})
                self._upsert_edge(alert_node, host_node, "observed_on", ts)

            entry = {
                "ts": ts,
                "entry_type": "evasion_alert",
                "event_id": alert_id,
                "event_type": str(alert.get("detector") or "evasion_alert"),
                "priority_class": "P0" if alert.get("detector") == "injection_detector" else "P1",
                "incident_id": incident_id,
                "host_id": host_id,
                "entity_type": entity_type,
                "entity_id": entity_id,
                "evidence_family": alert.get("evidence_family"),
                "severity": alert.get("severity"),
                "reason": alert.get("reason"),
            }
            self._timeline.append(entry)
            return entry

    def process_tree(self) -> list[dict[str, Any]]:
        """Build a parent -> children process tree from observed process nodes."""
        with self._lock:
            proc_nodes = {
                nid: dict(node)
                for nid, node in self._nodes.items()
                if node["type"] == "process"
            }
            children_map: dict[str, list[str]] = {nid: [] for nid in proc_nodes}
            has_parent: set[str] = set()
            for (src, dst, rel) in self._edges:
                if rel == "spawned" and src in proc_nodes and dst in proc_nodes:
                    children_map[src].append(dst)
                    has_parent.add(dst)

        def _build(nid: str, visited: set[str]) -> dict[str, Any]:
            node = proc_nodes[nid]
            attrs = node["attributes"]
            kids = []
            if nid not in visited:
                visited.add(nid)
                for child_id in sorted(children_map.get(nid, [])):
                    kids.append(_build(child_id, visited))
            return {
                "process_instance_id": attrs.get("process_instance_id"),
                "pid": attrs.get("pid"),
                "name": attrs.get("name") or node["label"],
                "exe": attrs.get("exe"),
                "last_attribution_class": attrs.get("last_attribution_class"),
                "children": kids,
            }

        roots = sorted(nid for nid in proc_nodes if nid not in has_parent)
        return [_build(root, set()) for root in roots]

    def incident_timeline(
        self, incident_id: int | str | None = None, limit: int = 200
    ) -> list[dict[str, Any]]:
        """Return chronological timeline entries (optionally filtered to one incident)."""
        with self._lock:
            entries = list(self._timeline)
        if incident_id is not None:
            entries = [e for e in entries if e.get("incident_id") == incident_id]
        entries.sort(key=lambda item: item["ts"])
        return entries[-max(1, int(limit)) :]

    def export_table_records(
        self, incident_id: int | str | None = None
    ) -> dict[str, list[dict[str, Any]]]:
        """Export normalized rows ready for Member 4's events, processes, and evidence tables."""
        with self._lock:
            timeline = list(self._timeline)
            nodes = list(self._nodes.values())
            edges = list(self._edges.values())

        if incident_id is not None:
            timeline = [e for e in timeline if e.get("incident_id") == incident_id]

        events_rows = [
            {
                "event_id": item["event_id"],
                "ts": item["ts"],
                "event_type": item["event_type"],
                "priority_class": item["priority_class"],
                "incident_id": item.get("incident_id"),
                "host_id": item.get("host_id"),
                "endpoint_id": item.get("endpoint_id"),
                "process_instance_id": item.get("process_instance_id"),
                "file_path": item.get("file_path"),
                "attribution_class": item.get("attribution_class"),
                "attribution_confidence": item.get("attribution_confidence"),
                "attribution_display": item.get("attribution_display"),
                "source_adapter": item.get("source_adapter"),
            }
            for item in timeline
            if item["entry_type"] == "canonical_event"
        ]

        processes_rows = [
            {
                "process_instance_id": node["attributes"].get("process_instance_id"),
                "pid": node["attributes"].get("pid"),
                "create_time": node["attributes"].get("create_time"),
                "name": node["attributes"].get("name") or node["label"],
                "exe": node["attributes"].get("exe"),
                "ppid": node["attributes"].get("ppid"),
                "parent_instance_id": node["attributes"].get("parent_instance_id"),
                "username": node["attributes"].get("username"),
                "signer": node["attributes"].get("signer"),
                "sha256": node["attributes"].get("sha256"),
                "first_seen_ts": node["first_seen_ts"],
                "last_seen_ts": node["last_seen_ts"],
            }
            for node in nodes
            if node["type"] == "process"
        ]

        evidence_rows: list[dict[str, Any]] = []
        for edge in edges:
            if edge["source"].startswith("process:") and edge["target"].startswith("file:"):
                meta = edge["metadata"]
                evidence_rows.append(
                    {
                        "evidence_type": "process_file_link",
                        "source_node": edge["source"],
                        "target_node": edge["target"],
                        "relation": edge["relation"],
                        "count": edge["count"],
                        "attribution_class": meta.get("attribution_class"),
                        "attribution_source": meta.get("attribution_source"),
                        "confidence": meta.get("attribution_confidence"),
                        "causal": meta.get("causal", False),
                        "display_label": meta.get("display_label"),
                        "first_seen_ts": edge["first_seen_ts"],
                        "last_seen_ts": edge["last_seen_ts"],
                    }
                )
        for node in nodes:
            if node["type"] == "evidence":
                attrs = node["attributes"]
                evidence_rows.append(
                    {
                        "evidence_type": "evasion_alert",
                        "alert_id": attrs.get("alert_id"),
                        "detector": attrs.get("detector"),
                        "evidence_family": attrs.get("evidence_family"),
                        "severity": attrs.get("severity"),
                        "reason": attrs.get("reason"),
                        "first_seen_ts": node["first_seen_ts"],
                        "last_seen_ts": node["last_seen_ts"],
                    }
                )

        return {
            "events": events_rows,
            "processes": processes_rows,
            "evidence": evidence_rows,
        }

    def snapshot(self, incident_id: int | str | None = None) -> dict[str, Any]:
        """Return an investigator-facing graph and timeline snapshot."""
        with self._lock:
            nodes = list(self._nodes.values())
            edges = list(self._edges.values())
            gaps = list(self._telemetry_gaps)
            evicted_nodes = self._evicted_nodes
            evicted_edges = self._evicted_edges

        affected_files = [
            node["attributes"].get("path")
            for node in nodes
            if node["type"] == "file" and node["attributes"].get("path")
        ]
        candidate_processes = [
            {
                "process_instance_id": node["attributes"].get("process_instance_id"),
                "pid": node["attributes"].get("pid"),
                "name": node["attributes"].get("name") or node["label"],
                "exe": node["attributes"].get("exe"),
                "last_attribution_class": node["attributes"].get("last_attribution_class"),
                "display_label": self._display_attribution(
                    str(node["attributes"].get("last_attribution_class") or "UNKNOWN"),
                    node["attributes"],
                ),
            }
            for node in nodes
            if node["type"] == "process"
        ]

        return {
            "incident_id": incident_id,
            "summary": {
                "node_count": len(nodes),
                "edge_count": len(edges),
                "timeline_count": len(self._timeline),
                "unresolved_telemetry_gaps": len(gaps),
                "evicted_nodes": evicted_nodes,
                "evicted_edges": evicted_edges,
            },
            "process_tree": self.process_tree(),
            "candidate_processes": candidate_processes,
            "affected_files": sorted(affected_files),
            "timeline": self.incident_timeline(incident_id=incident_id, limit=100),
            "unresolved_telemetry_gaps": gaps[-25:],
            "graph": {
                "nodes": nodes,
                "edges": edges,
            },
        }