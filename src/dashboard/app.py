from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pandas as pd
import plotly.graph_objects as go
import requests
import streamlit as st


API_URL = os.getenv("RANSOMGUARD_API_URL", "http://127.0.0.1:8000")
PROJECT_ROOT = Path(__file__).resolve().parents[2]
FEATURE_LABELS = {
    "hi_ent_frac_w": "High-entropy encryption-like writes",
    "overwrite_mean": "Overwriting recently read data",
    "d_nw_rate": "Write rate rising",
    "top_region_mean": "Writes concentrated in one disk region",
    "n_w_sum": "Burst of write operations",
    "bytes_w_sum": "Write volume",
    "ent_mean_w": "Average write entropy",
}
STATE_COLORS = {
    "Normal": "#2ca02c",
    "Suspicious": "#f1c40f",
    "High": "#e67e22",
    "Critical": "#d62728",
}


def _auth_headers() -> dict[str, str]:
    token = st.session_state.get("api_token") or os.getenv("RANSOMGUARD_API_TOKEN", "")
    return {"Authorization": f"Bearer {token}"} if token else {}


def get_json(path: str, *, use_auth: bool = False) -> Any:
    headers = _auth_headers() if use_auth else {}
    response = requests.get(f"{API_URL}{path}", headers=headers, timeout=3)
    response.raise_for_status()
    return response.json()


def post_json(path: str, payload: dict[str, Any] | None = None, *, use_auth: bool = True) -> Any:
    headers = _auth_headers() if use_auth else {}
    response = requests.post(f"{API_URL}{path}", json=payload, headers=headers, timeout=5)
    response.raise_for_status()
    return response.json()


def _read_results() -> str:
    path = PROJECT_ROOT / "docs" / "RESULTS.md"
    if not path.exists():
        return "RESULTS.md is not available in this build."
    return path.read_text(encoding="utf-8")


def _feature_availability_badge(latest: dict[str, Any]) -> str:
    status_map = latest.get("feature_status")
    if not isinstance(status_map, dict) or not status_map:
        return "Feature availability: unrecorded"
    counts = {"Direct": 0, "Proxy": 0, "Missing": 0}
    for val in status_map.values():
        key = str(val)
        counts[key] = counts.get(key, 0) + 1
    return (
        f"Features — Direct: {counts['Direct']} · "
        f"Proxy: {counts['Proxy']} · Missing: {counts['Missing']}"
    )


def _render_header(latest: dict[str, Any], replay: dict[str, Any], state_payload: dict[str, Any]) -> None:
    source = latest.get("source") or replay.get("status", "IDLE")
    state = latest.get("state", "Normal")
    risk = float(latest.get("risk", 0.0))
    color = STATE_COLORS.get(state, "#7f8c8d")
    source_label = source if source in {"LIVE", "IDLE"} else f"REPLAY · {replay.get('trace_id', '')}"
    st.markdown(
        f"### Source: `{source_label}` &nbsp; "
        f"<span style='color:{color};font-weight:700'>● {state}</span>",
        unsafe_allow_html=True,
    )
    unack = state_payload.get("unacknowledged_critical", [])
    if unack:
        st.error(f"{len(unack)} unacknowledged Critical incident(s) awaiting responder review!")

    gauge = go.Figure(go.Indicator(
        mode="gauge+number",
        value=risk,
        number={"suffix": "%"},
        title={"text": "Current risk"},
        gauge={
            "axis": {"range": [0, 100]},
            "bar": {"color": color},
            "steps": [
                {"range": [0, 30], "color": "#dff0d8"},
                {"range": [30, 60], "color": "#fff3cd"},
                {"range": [60, 80], "color": "#fde2c3"},
                {"range": [80, 100], "color": "#f8d7da"},
            ],
            "threshold": {"line": {"color": color, "width": 4}, "value": risk},
        },
    ))
    gauge.update_layout(height=230, margin={"t": 40, "b": 0, "l": 20, "r": 20})
    col1, col2, col3, col4 = st.columns([2, 1, 1, 1])
    col1.plotly_chart(gauge, use_container_width=True)
    col2.metric("State", state)
    col3.metric("Trajectory", latest.get("trajectory", "Stable"))
    audit_info = state_payload.get("audit", {})
    col4.metric("Audit Chain", "VALID" if audit_info.get("valid", True) else "TAMPERED")
    st.caption(_feature_availability_badge(latest))


def _render_timeline(history: list[dict[str, Any]]) -> None:
    if not history:
        st.info("No risk windows have been recorded yet.")
        return
    frame = pd.DataFrame(history)
    figure = go.Figure()
    bands = [(0, 30, "#dff0d8"), (30, 60, "#fff3cd"), (60, 80, "#fde2c3"), (80, 100, "#f8d7da")]
    for low, high, color in bands:
        figure.add_hrect(y0=low, y1=high, fillcolor=color, opacity=0.35, line_width=0)
    figure.add_trace(go.Scatter(
        x=frame["ts"], y=frame["risk"], mode="lines+markers",
        name="Risk", line={"color": "#1f77b4"},
        customdata=frame[["state", "trajectory"]].to_numpy(),
        hovertemplate="Risk %{y:.1f}%<br>%{customdata[0]} · %{customdata[1]}<extra></extra>",
    ))
    rapid = frame[frame["trajectory"] == "Rapid"]
    if not rapid.empty:
        figure.add_trace(go.Scatter(
            x=[rapid.iloc[0]["ts"]], y=[rapid.iloc[0]["risk"]],
            mode="markers", name="Rapid trajectory",
            marker={"size": 12, "color": "#8e44ad", "symbol": "diamond"},
        ))
    figure.update_yaxes(range=[0, 100], title="Risk %")
    figure.update_xaxes(title="Time")
    figure.update_layout(height=360, margin={"t": 20, "b": 30, "l": 40, "r": 20})
    st.plotly_chart(figure, use_container_width=True)


def _render_explanation(latest: dict[str, Any]) -> None:
    rows = latest.get("explanation", [])
    if not rows:
        st.info("No explanation is available yet.")
        return
    frame = pd.DataFrame(rows)
    frame["label"] = frame["feature"].map(FEATURE_LABELS).fillna(frame["feature"])
    frame = frame.sort_values("value")
    figure = go.Figure(go.Bar(
        x=frame["value"], y=frame["label"], orientation="h",
        marker_color="#5b8ff9",
    ))
    figure.update_layout(height=300, margin={"t": 15, "b": 20, "l": 20, "r": 20})
    st.plotly_chart(figure, use_container_width=True)
    families = latest.get("evidence_families")
    if isinstance(families, dict):
        st.caption(
            f"Independent evidence families: {families.get('independent_family_count', 0)} · "
            f"Stage corroboration allowed: {families.get('stage_corroboration_allowed', False)}"
        )


def _render_stage(latest: dict[str, Any], meta: dict[str, Any]) -> None:
    probs = latest.get("stage_probs", {})
    if not probs:
        st.info("Stage probabilities are not available yet.")
        return
    names = ("Normal", "Pre-encryption", "Encryption")
    columns = st.columns(3)
    for column, name in zip(columns, names):
        value = float(probs.get(name, 0.0))
        column.progress(min(max(value, 0.0), 1.0), text=f"{name}: {value:.1%}")
    current = latest.get("stage", "Normal")
    lead = meta.get("median_lead_time_s")
    if current == "Pre-encryption" and float(probs.get("Pre-encryption", 0.0)) > 0.5 and lead is not None:
        st.warning(f"Next stage likely: Encryption within approximately {lead:g} seconds.")
    else:
        st.caption(f"Current stage: {current}")


def _render_incidents(state: dict[str, Any]) -> None:
    incidents = state.get("active_incidents", [])
    if not incidents:
        st.info("No active incidents.")
        return
    for incident in incidents:
        incident_id = int(incident["id"])
        ack_tag = "Acknowledged" if incident.get("acknowledged") else "UNACKNOWLEDGED"
        st.warning(f"Incident #{incident_id} · {incident['source']} · {incident['status']} · {ack_tag}")
        timeline = get_json(f"/incidents/{incident_id}/timeline")
        st.dataframe(pd.DataFrame(timeline), use_container_width=True, hide_index=True)

        try:
            target_preview = get_json(f"/incidents/{incident_id}/targets")
            if target_preview.get("targets"):
                st.caption("Server-resolved evidence targets (P-08 / RGX-S2):")
                st.dataframe(pd.DataFrame(target_preview["targets"]), use_container_width=True, hide_index=True)
        except requests.RequestException:
            pass

        col1, col2, col3 = st.columns(3)
        role = st.session_state.get("auth_role", "Anonymous")
        can_respond = role in {"Responder", "Administrator"}
        if not can_respond:
            st.info(f"Signed-in role '{role}' is read-only for response actions (`Responder` or `Administrator` required).")
        if col1.button("Acknowledge", key=f"ack-{incident_id}", disabled=role not in {"Analyst", "Responder", "Administrator"}):
            try:
                post_json(f"/incidents/{incident_id}/acknowledge")
                st.success(f"Incident #{incident_id} acknowledged")
            except requests.RequestException as exc:
                st.error(f"Auth/action failed: {exc}")
        if col2.button("Isolate (Server Targets)", key=f"isolate-{incident_id}", disabled=not can_respond):
            try:
                result = post_json("/response/isolate", {"incident_id": incident_id})
                st.success(f"Isolation recorded: {result.get('mode', 'UNKNOWN')}")
            except requests.RequestException as exc:
                st.error(f"Isolation blocked: {exc}")
        if col3.button("Release", key=f"release-{incident_id}", disabled=not can_respond):
            try:
                result = post_json("/response/release", {"incident_id": incident_id})
                st.success(f"Incident status: {result.get('status', 'UNKNOWN')}")
            except requests.RequestException as exc:
                st.error(f"Release failed: {exc}")


def _render_controls(traces: list[dict[str, Any]], replay: dict[str, Any]) -> str | None:
    st.sidebar.header("Session & Filter")
    source_choice = st.sidebar.selectbox("Channel filter (P-06)", ["ALL", "REPLAY", "LIVE"])
    with st.sidebar.expander("API Session Auth (RGX-S1)"):
        username = st.text_input("Username", key="auth_user")
        password = st.text_input("Password", type="password", key="auth_pass")
        mfa_code = st.text_input("MFA code (optional)", type="password", key="auth_mfa")
        if st.button("Sign in"):
            try:
                res = post_json(
                    "/auth/token",
                    {"username": username, "password": password, "mfa_code": mfa_code or None},
                    use_auth=False,
                )
                st.session_state["api_token"] = res["access_token"]
                st.session_state["auth_role"] = res["role"]
                st.success(f"Signed in as {res['role']}")
            except requests.RequestException as exc:
                st.error(f"Sign-in failed: {exc}")
        st.caption(f"Current role: {st.session_state.get('auth_role', 'Anonymous')}")

    st.sidebar.header("Replay controls")
    options = {f"{item.get('family', '')} · {item['trace_id']}": item["trace_id"] for item in traces}
    selected = st.sidebar.selectbox("Test trace", list(options)) if options else None
    speed = st.sidebar.slider("Speed", 1, 20, 10)
    total = max(int(replay.get("total", 1)), 1)
    current_position = min(int(replay.get("position", 0)), total - 1)
    if total > 1:
        position = st.sidebar.slider("Position", 0, total - 1, current_position)
    else:
        position = 0
        st.sidebar.caption("Position: 0 (single-window trace)")
    if selected and st.sidebar.button("Start replay"):
        post_json("/replay/start", {"trace_id": options[selected], "speed": speed, "position": position}, use_auth=False)
        st.rerun()
    if st.sidebar.button("Pause"):
        post_json("/replay/pause", use_auth=False)
        st.rerun()
    if st.sidebar.button("Resume"):
        post_json("/replay/resume", use_auth=False)
        st.rerun()
    if st.sidebar.button("Stop"):
        post_json("/replay/stop", use_auth=False)
        st.rerun()
    if st.sidebar.button("Seek"):
        post_json(f"/replay/seek?position={position}", use_auth=False)
        st.rerun()
    st.sidebar.caption("Replay uses held-out test traces only.")
    return None if source_choice == "ALL" else source_choice


def render_dashboard() -> None:
    try:
        traces = get_json("/traces")
        state_preview = get_json("/state")
    except requests.RequestException as exc:
        st.error(f"Backend unavailable: {exc}")
        st.info("Start the API with scripts\\run_agent.bat and refresh this page.")
        return

    replay_preview = state_preview.get("replay") or {}
    source_filter = _render_controls(traces, replay_preview)
    qs = f"?source={source_filter}" if source_filter else ""
    hist_qs = f"?n=300&source={source_filter}" if source_filter else "?n=300"

    try:
        state = get_json(f"/state{qs}") if source_filter else state_preview
        history = get_json(f"/history{hist_qs}")
    except requests.RequestException as exc:
        st.error(f"Failed loading filtered state: {exc}")
        return

    latest = state.get("latest") or {}
    replay = state.get("replay") or {}
    _render_header(latest, replay, state)
    if replay.get("status") == "complete":
        st.success(f"Replay complete · Ground truth: {replay.get('ground_truth', 'available')}")

    tabs = st.tabs([
        "Overview",
        "Investigation",
        "Model Evidence",
        "Response & Recovery Centre",
        "Audit & Fleet",
        "Data & Limits",
    ])
    with tabs[0]:
        st.subheader("Risk timeline")
        _render_timeline(history)
        left, right = st.columns(2)
        with left:
            st.subheader("Why this score")
            _render_explanation(latest)
        with right:
            st.subheader("Attack stage")
            _render_stage(latest, state.get("model", {}))
        st.subheader("Affected assets")
        st.dataframe(pd.DataFrame(state.get("assets", [])), use_container_width=True, hide_index=True)
        if state.get("live", {}).get("top_processes"):
            st.subheader("Top live writers")
            st.dataframe(pd.DataFrame(state["live"]["top_processes"]), use_container_width=True, hide_index=True)
    with tabs[1]:
        st.subheader("Investigation Workspace (`P-21`)")
        if _auth_headers():
            try:
                ev_rows = get_json("/api/v1/events?limit=50", use_auth=True)
                proc_rows = get_json("/api/v1/processes?limit=50", use_auth=True)
                st.caption("Observed Processes")
                st.dataframe(pd.DataFrame(proc_rows), use_container_width=True, hide_index=True)
                st.caption("Recent Canonical Telemetry Events")
                st.dataframe(pd.DataFrame(ev_rows), use_container_width=True, hide_index=True)
            except requests.RequestException as exc:
                st.info(f"Investigation details unavailable: {exc}")
        else:
            st.info("Sign in via sidebar API Session Auth to inspect events and processes.")
    with tabs[2]:
        st.markdown(_read_results())
    with tabs[3]:
        mode = state.get("response", {}).get("mode", "UNKNOWN")
        st.caption(f"Response mode: **{mode}** · Server-resolved targets required (`RGX-S2`)")
        _render_incidents(state)
    with tabs[4]:
        st.subheader("Tamper-evident audit chain, forwarding & enrolled endpoints")
        st.json(state.get("audit", {}))
        if _auth_headers():
            try:
                audit_data = get_json("/api/v1/audit?limit=50", use_auth=True)
                st.dataframe(pd.DataFrame(audit_data.get("entries", [])), use_container_width=True, hide_index=True)
                fwd_rows = get_json("/api/v1/audit/forwarding?limit=25", use_auth=True)
                if fwd_rows:
                    st.caption("Off-host audit forwarding heads (`RGX-S3`)")
                    st.dataframe(pd.DataFrame(fwd_rows), use_container_width=True, hide_index=True)
                endpoints = get_json("/api/v1/endpoints", use_auth=True)
                st.dataframe(pd.DataFrame(endpoints), use_container_width=True, hide_index=True)
            except requests.RequestException as exc:
                st.info(f"Audit/Fleet details require valid API session: {exc}")
        else:
            st.info("Sign in via sidebar API Session Auth to inspect audit records and enrolled hosts.")
    with tabs[5]:
        st.markdown(
            "### Data and limits\n"
            "- Replay uses held-out RanSAP test traces and finalized feature rows locally.\n"
            "- Stage labels are weak-derived, not human annotated.\n"
            "- Live risk is rule-based and separate from the ML model.\n"
            "- Models represent 2021-2022-era families; post-2022 performance is not guaranteed.\n"
            "- No live ransomware was executed.\n"
            "- NapierOne and CIC-MalMem classifiers remain deferred pending Phase 2 sign-off."
        )


st.set_page_config(page_title="RansomGuard X", layout="wide")
st.title("RansomGuard X")
if hasattr(st, "fragment"):
    @st.fragment(run_every="1s")
    def _auto_refresh() -> None:
        render_dashboard()
    _auto_refresh()
else:
    render_dashboard()
