# Restricted Agent Console Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a floating, application-scoped natural-language Agent console with process candidate confirmation and a 10-second automatic best-choice fallback.

**Architecture:** A pure controller ranks candidate process snapshots and owns countdown/deferred-command state. The existing internal OpenAI-compatible tool agent invokes only registry tools; Tkinter consumes queued commands and renders the floating console on its own thread.

**Tech Stack:** Python 3.11, Tkinter, existing OpenAI-compatible Chat Completions tool calling, pytest.

---

### Task 1: Candidate controller

**Files:**
- Create: `network_monitor/agent_control.py`
- Create: `tests/test_agent_control.py`

- [ ] Write tests for name-filtered process scoring, no-match behavior, explicit selection, and 10-second automatic selection.
- [ ] Run `python -m pytest tests/test_agent_control.py -q` and verify the missing-module failure.
- [ ] Implement `ProcessCandidate`, `CandidateSelectionController`, and deterministic scoring.
- [ ] Re-run the test and verify it passes.

### Task 2: Restricted Agent tools

**Files:**
- Modify: `network_monitor/mcp_tools.py`
- Modify: `tests/test_mcp_tools.py`

- [ ] Write tests for `find_process_candidates` and `configure_monitoring` command payloads.
- [ ] Run the targeted test and verify it fails.
- [ ] Register both tools with strict schemas; `find_process_candidates` returns only snapshot candidates and `configure_monitoring` only queues duration/report options.
- [ ] Re-run the test and verify it passes.

### Task 3: UI command integration

**Files:**
- Modify: `network_monitor/ui.py`
- Modify: `tests/test_agent_control.py`

- [ ] Write tests for deferring `start_monitoring` until candidate selection and for no-match cancellation.
- [ ] Run the test and verify it fails.
- [ ] Publish process snapshots, process selection commands, run the controller from `_tick`, and apply a selected PID before deferred commands.
- [ ] Re-run the test and verify it passes.

### Task 4: Floating console

**Files:**
- Modify: `network_monitor/ui.py`
- Modify: `README.md`

- [ ] Add a menu action opening one always-on-top `Toplevel` with transcript, input, send button, candidate list, countdown label, and cancel control.
- [ ] Dispatch natural-language messages through `OpenAICompatibleToolAgent` on the existing background-result queue.
- [ ] Append model replies and automatic-selection decisions to the transcript.
- [ ] Document the restricted permission boundary and required OpenAI tool-calling support.

### Task 5: Verification

- [ ] Run `python -m pytest tests -q`.
- [ ] Run `python -m compileall -q app.py network_monitor`.
- [ ] Run the Chinese UTF-8 mojibake checker over changed source and README files.
- [ ] Manually enter a game request, verify a multi-candidate list, wait 10 seconds, and confirm exactly one selected PID starts monitoring.
