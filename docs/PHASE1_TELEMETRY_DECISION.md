# Phase 1 Architecture Decision: Native Collector & OS Telemetry (`RGX-T1`, `RGX-A1`)

**Owner:** Member 2 (Endpoint Agent, Telemetry and Investigation Lead)  
**Reviewers:** Member 1 (Detection/ML), Member 3 (Response), Member 4 (Platform/Security)  
**Phase:** Phase 1 — Sentinel Correctness  
**Status:** Recorded for Phase 1 Gate

## 1. Decision Summary

* **Phase 1–2 (Prototype & AI-EDR Evaluation):** Keep the core endpoint agent in
  **Python**, pairing the `watchdog` fallback adapter with the bounded
  `ProcessAttributor` (`pid` + `create_time`), `WindowsETWTelemetryAdapter`
  hook, and explicit `attribution_class` labeling (`DIRECT_OS`, `TEMPORAL`,
  `REMOTE_SHARE`, `INJECTION_SUSPECTED`, `UNKNOWN`).
* **Phase 3–4 (Pre-Production / Elevated Windows Agent):** Introduce a small
  **native user-mode Windows ETW collector helper (C++ or Rust)** running as a
  hardened Windows Service (`NT AUTHORITY\SYSTEM` or `SeSystemProfilePrivilege`)
  that streams `Microsoft-Windows-Kernel-File` and
  `Microsoft-Windows-Kernel-Process` events over a narrow authenticated local
  channel into the Python pipeline.
* **Kernel File-System Minifilter Driver (Deferred / Out of Scope for Prototype):**
  Do **not** build a Windows kernel-mode minifilter driver during the academic/
  prototype phases due to EV code-signing, WHQL/Microsoft Hardware Dev Center
  attestation, kernel stability (BSOD) risk, and long-term maintenance cost.

## 2. Options Evaluated

| Option | Attribution Quality (`DIRECT_OS`) | Privilege & Signing Cost | Maintenance & Risk | Decision |
| :--- | :--- | :--- | :--- | :--- |
| **A. Python `watchdog` + `psutil` only** | Low (`TEMPORAL` / `UNKNOWN` for short-lived writes; open-handle check races fast encryptors) | None (standard user) | Very low | **Fallback only** — insufficient for automatic fail-safe containment (`RGX-R1`) |
| **B. Python agent + Native user-mode Windows ETW service (C++/Rust)** | High (`DIRECT_OS` via `Kernel-File` + `Kernel-Process` events with PID + creation time) | Elevated Windows service + standard Authenticode code signing (~$200–$500/yr) | Medium — no kernel crash risk; clean privilege separation | **Selected path for hardened endpoint deployment** |
| **C. Custom Windows Kernel Minifilter Driver (C/C++)** | Highest (synchronous pre-write interception and blocking before disk commit) | EV code-signing certificate + Microsoft WHQL / Attestation signing + secure build pipeline | High — kernel bugs cause BSOD; strict Windows update testing required | **Deferred** beyond prototype scope |

## 3. Operational & Safety Consequences

1. **Honest Attribution Today (`RGX-A1`):** When running unprivileged without an
   active ETW kernel session, `WindowsETWTelemetryAdapter.health()` explicitly
   reports `privilege_gap: true`. File events without an open-handle match are
   labeled `TEMPORAL` or `UNKNOWN` (`display_label: "attribution unavailable"`)
   and set `can_authorize_containment = False`, ensuring no automatic fail-safe
   containment can trigger on a guess.
2. **Event Loss Visibility (`RGX-O1`):** Both ETW sessions and the Python queue
   pipeline can drop events under extreme I/O bursts. `PriorityEventQueue`
   protects `P0` events via bounded memory + disk spill and enters a visible
   `BLIND` state with a durable loss counter if `P0` loss ever occurs.
3. **Privilege Separation (`RGX-T1`, Section 9.2):** Keeping observation
   (collector) separate from containment (Member 3 response helper) allows the
   future native ETW helper to remain read-only while containment stays gated
   behind Member 4's minimum security slice.
4. **Remote-Share & Injection Limits (`RGX-A1`):** Even with native ETW,
   encryption arriving over SMB/network shares appears as `REMOTE_SHARE`
   (requiring source-host investigation in Phase 5) and injected processes are
   tagged `INJECTION_SUSPECTED` rather than trusted `DIRECT_OS`.