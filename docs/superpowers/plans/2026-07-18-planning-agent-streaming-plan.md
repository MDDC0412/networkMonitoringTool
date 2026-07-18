# 规划型 Agent 与流式控制台 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Provide a streaming, application-scoped planning Agent that discovers and validates process, node, hostname and LAN targets, then automatically executes the best visible plan after a cancellable 10-second window.

**Architecture:** Pure planning/session types own target candidate ranking, request identity and deferred command release. `MCPToolRegistry` exposes only local discovery and monitoring tools. The Tkinter UI supplies snapshots and applies queued commands on the main thread; the OpenAI-compatible client publishes streaming text and tool-status events through a queue.

**Tech Stack:** Python 3.11, Tkinter, urllib, OpenAI-compatible Chat Completions SSE, pytest.

---

### Task 1: General target candidates and request guard

**Files:**
- Modify: `network_monitor/agent_control.py`
- Modify: `tests/test_agent_control.py`

- [ ] Write failing tests for a node/LAN/custom candidate score ordering, 10-second automatic selection, request-scoped deferred commands, cancellation, and rejection of concurrent requests.
- [ ] Run `python -m pytest tests/test_agent_control.py -q` and verify the tests fail because the generic candidate/session API is absent.
- [ ] Implement `TargetCandidate`, `AgentRequestGuard`, and deterministic candidate scoring. `AgentRequestGuard` must associate every deferred command with the active request ID and only release it after that request is selected.
- [ ] Re-run `python -m pytest tests/test_agent_control.py -q` and verify it passes.

### Task 2: Verified discovery MCP tools

**Files:**
- Modify: `network_monitor/mcp_tools.py`
- Modify: `tests/test_mcp_tools.py`

- [ ] Write failing tests for `list_builtin_nodes`, `resolve_hostname`, `get_default_gateway`, `find_lan_candidates`, and request-tagged mutating command payloads.
- [ ] Run `python -m pytest tests/test_mcp_tools.py -q` and verify the tests fail because the tools are absent or commands lack request IDs.
- [ ] Extend `build_monitoring_registry` with injected providers for nodes, hostname resolution, gateway and LAN candidates. Keep schemas strict and all providers read-only. Extend the command submitter signature to attach a request ID supplied by the Agent runtime.
- [ ] Re-run `python -m pytest tests/test_mcp_tools.py -q` and verify it passes.

### Task 3: Streaming OpenAI-compatible tool agent

**Files:**
- Modify: `network_monitor/ai_orchestrator.py`
- Modify: `tests/test_ai_orchestrator.py`

- [ ] Write failing tests for emitting `request_started`, text delta, tool started/completed, final and error events from a streamed response, plus the non-stream JSON fallback.
- [ ] Run `python -m pytest tests/test_ai_orchestrator.py -q` and verify the tests fail because event streaming is absent.
- [ ] Add an event callback to `OpenAICompatibleToolAgent.run`. Implement SSE `data:` parsing, assemble fragmented tool calls by index, emit visible lifecycle events, execute only registry tools, and retain non-stream response compatibility.
- [ ] Re-run `python -m pytest tests/test_ai_orchestrator.py -q` and verify it passes.

### Task 4: UI planning integration and auto execution

**Files:**
- Modify: `network_monitor/ui.py`
- Modify: `tests/test_agent_control.py`

- [ ] Write failing tests for a request that queues `start_monitoring` before showing candidates, cancellation dropping only that request's commands, and no candidate allowing no target mutation.
- [ ] Run `python -m pytest tests/test_agent_control.py -q` and verify the tests fail.
- [ ] Publish node and LAN snapshots; implement local providers for node matching, DNS resolution, default gateway and LAN scoring. Replace the PID-only confirmation fields with `AgentRequestGuard` and generic target candidates. Ensure only Agent-tagged commands are deferred; direct UI commands retain current behavior.
- [ ] Add target application commands for process, node, custom domain/IP and LAN candidates. Render a plan/candidate list with score rationale, 10-second countdown and cancellation. On explicit choice or deadline, apply the selected target and then release the active request's deferred commands.
- [ ] Re-run `python -m pytest tests/test_agent_control.py -q` and verify it passes.

### Task 5: Console feedback and chart minimum sizing

**Files:**
- Modify: `network_monitor/ui.py`
- Modify: `network_monitor/charts.py`

- [ ] Write a failing chart sizing test for the chart minimum height configuration and a UI-independent transcript-event formatting test.
- [ ] Run the focused tests and verify the new assertions fail.
- [ ] Change the console result queue to carry Agent lifecycle events. Display immediate receipt, planning/tool status and append text deltas to one mutable Agent message. Disable sending while a request or plan is pending.
- [ ] Put the monitoring charts in a vertically scrollable viewport and give each chart a fixed minimum observable canvas height so the statistics panel cannot collapse the packet-loss graph.
- [ ] Re-run the focused tests and verify they pass.

### Task 6: User documentation and verification

**Files:**
- Modify: `README.md`
- Create: `docs/agent-usage.md`

- [ ] Add a user-facing Agent guide: supported tasks, natural-language examples, discovery behavior, score/10-second auto-execution rules, cancellation, streaming status, AI configuration, and permission boundary.
- [ ] Link the guide from README and update the feature description without changing unrelated documentation.
- [ ] Run `python -m pytest tests -q`.
- [ ] Run `python -m compileall -q app.py network_monitor`.
- [ ] Run `python C:/Users/Disillusionment/.codex/skills/detect-chinese-mojibake/scripts/check_chinese_mojibake.py README.md docs/agent-usage.md network_monitor/*.py tests/*.py`.
