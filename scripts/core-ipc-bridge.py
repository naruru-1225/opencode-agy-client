#!/usr/bin/env python3
"""Isolated stdio JSON-RPC bridge for CORE Router/Platform integration.

Imports CORE's real `core_router` (and reports `core_memory`/`core_delegation`/
`core_incident` availability) from `--core-root` without modifying CORE or
making any external network/model/Drive calls.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from enum import Enum
import importlib
import json
import sys
from pathlib import Path
from typing import Any

PROTOCOL_VERSION = "core.ipc.v1"
MAX_FRAME_BYTES = 128 * 1024


def _serialize(obj: Any) -> Any:
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, datetime):
        return obj.astimezone(timezone.utc).isoformat()
    if is_dataclass(obj) and not isinstance(obj, type):
        return {k: _serialize(v) for k, v in asdict(obj).items()}
    if isinstance(obj, dict):
        return {str(k): _serialize(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [_serialize(v) for v in obj]
    return obj


def _parse_axes(raw: Any, DifficultyAxes: Any) -> Any:
    if not isinstance(raw, dict):
        return None
    return DifficultyAxes(
        reasoning=float(raw.get("reasoning", 1.0)),
        execution_integration=float(raw.get("execution_integration", 1.0)),
        ambiguity=float(raw.get("ambiguity", 1.0)),
        verification=float(raw.get("verification", 1.0)),
        context=float(raw.get("context", 1.0)),
    )


def _ok(req_id: Any, result: Any) -> dict[str, Any]:
    return {"protocolVersion": PROTOCOL_VERSION, "id": req_id, "ok": True, "result": _serialize(result)}


def _err(req_id: Any, code: str, message: str) -> dict[str, Any]:
    return {
        "protocolVersion": PROTOCOL_VERSION,
        "id": req_id,
        "ok": False,
        "error": {"code": code, "message": message},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--core-root", required=True)
    args = parser.parse_args(argv)

    core_root = Path(args.core_root).resolve()
    if not (core_root / "core_router").is_dir():
        print(f"core_router not found under {core_root}", file=sys.stderr)
        return 2

    sys.path.insert(0, str(core_root))
    import core_router  # type: ignore

    from core_router import (  # type: ignore
        DifficultyAxes,
        FailureReason,
        OperatingMode,
        RouterRequest,
        RouterService,
        TaskCategory,
        build_default_registry,
        build_synthetic_quota_manager,
    )
    from core_router.contracts import (  # type: ignore
        ROUTER_ENGINE_VERSION,
        ROUTER_SCHEMA_VERSION,
    )

    optional_modules = {}
    for mod in ("core_memory", "core_delegation", "core_incident"):
        try:
            importlib.import_module(mod)
            optional_modules[mod] = True
        except Exception:
            optional_modules[mod] = False

    now = datetime.now(timezone.utc)
    service = RouterService(build_default_registry(now), build_synthetic_quota_manager(now))

    # Isolated in-memory stores for synthetic IPC integration testing only.
    memory_notes: dict[str, list[dict[str, Any]]] = {}
    delegations: dict[str, dict[str, Any]] = {}
    incidents: list[dict[str, Any]] = []
    heartbeats: list[dict[str, Any]] = []

    while True:
        raw = sys.stdin.buffer.readline(MAX_FRAME_BYTES + 1)
        if not raw:
            break
        if len(raw) > MAX_FRAME_BYTES:
            resp = _err(None, "FRAME_TOO_LARGE", "Request exceeded max frame bytes")
            sys.stdout.write(json.dumps(resp, ensure_ascii=False, separators=(",", ":")) + "\n")
            sys.stdout.flush()
            continue

        req_id: Any = None
        try:
            msg = json.loads(raw.decode("utf-8"))
            if not isinstance(msg, dict):
                raise ValueError("Request must be a JSON object")
            req_id = msg.get("id")
            if msg.get("protocolVersion") != PROTOCOL_VERSION:
                resp = _err(req_id, "VERSION_MISMATCH", f"Expected {PROTOCOL_VERSION}")
            else:
                method = msg.get("method")
                params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

                if method == "handshake":
                    client_id = str(params.get("clientId", "")).strip()
                    if not client_id:
                        resp = _err(req_id, "INVALID_CLIENT_ID", "clientId is required")
                    else:
                        resp = _ok(
                            req_id,
                            {
                                "protocolVersion": PROTOCOL_VERSION,
                                "routerSchemaVersion": ROUTER_SCHEMA_VERSION,
                                "routerEngineVersion": ROUTER_ENGINE_VERSION,
                                "clientId": client_id,
                                "serverId": "core-ipc-bridge",
                                "authorizesExecution": False,
                                "capabilities": {
                                    "router": True,
                                    "memory": optional_modules["core_memory"],
                                    "delegation": optional_modules["core_delegation"],
                                    "incident": optional_modules["core_incident"],
                                },
                            },
                        )
                elif method == "router.list_models":
                    models = service.list_models()
                    resp = _ok(req_id, {"models": list(models)})
                elif method == "router.route":
                    mode_raw = params.get("mode", "Balanced")
                    cat_raw = params.get("taskCategory", "general")
                    axes = _parse_axes(params.get("axes"), DifficultyAxes)
                    req = RouterRequest(
                        task_id=str(params.get("taskId", "")),
                        client_id=str(params.get("clientId", "windows_opencode")),
                        task_category=TaskCategory(cat_raw),
                        summary=str(params.get("summary", "")),
                        axes=axes,
                        mode=OperatingMode(mode_raw),
                        explicit_entry_id=params.get("explicitEntryId"),
                        requested_at=datetime.now(timezone.utc),
                    )
                    out = service.route(req)
                    resp = _ok(req_id, out)
                elif method == "router.re_evaluate":
                    axes = _parse_axes(params.get("newAxes"), DifficultyAxes)
                    new_mode = OperatingMode(params["newMode"]) if "newMode" in params and params["newMode"] else None
                    out = service.re_evaluate(
                        str(params.get("taskId", "")),
                        new_axes=axes,
                        new_mode=new_mode,
                        reason=str(params.get("reason", "dynamic_re_evaluation")),
                        now=datetime.now(timezone.utc),
                    )
                    resp = _ok(req_id, out)
                elif method == "router.request_fallback":
                    out = service.request_fallback(
                        str(params.get("taskId", "")),
                        failed_entry_id=str(params.get("failedEntryId", "")),
                        failure_reason=FailureReason(params.get("failureReason", "external_service_error")),
                        now=datetime.now(timezone.utc),
                    )
                    resp = _ok(req_id, out)
                elif method == "router.cancel":
                    out = service.cancel(
                        str(params.get("taskId", "")),
                        reason=str(params.get("reason", "owner_cancelled")),
                        now=datetime.now(timezone.utc),
                    )
                    resp = _ok(req_id, out)
                elif method == "router.get_quota_summary":
                    resp = _ok(req_id, service.get_quota_summary(now=datetime.now(timezone.utc)))
                elif method == "router.get_telemetry":
                    resp = _ok(req_id, service.get_telemetry())
                elif method == "memory.record_note":
                    project_id = str(params.get("projectId", "")).strip()
                    text = str(params.get("text", "")).strip()
                    prov = params.get("provenance")
                    if not project_id or not text or not isinstance(prov, dict):
                        resp = _err(req_id, "INVALID_MEMORY_NOTE", "projectId, text, and provenance required")
                    else:
                        entry = {
                            "refId": f"mem_{project_id}_{len(memory_notes.get(project_id, [])) + 1}",
                            "projectId": project_id,
                            "text": text,
                            "provenance": prov,
                            "isDirectOwnerSpeech": bool(params.get("isDirectOwnerSpeech", False)) and prov.get("sourceSystem") == "owner",
                        }
                        memory_notes.setdefault(project_id, []).append(entry)
                        resp = _ok(req_id, {"accepted": True, "refId": entry["refId"]})
                elif method == "memory.get_context":
                    project_id = str(params.get("projectId", "")).strip()
                    notes = memory_notes.get(project_id, [])
                    resp = _ok(req_id, {"projectId": project_id, "notes": notes})
                elif method == "delegation.submit":
                    did = str(params.get("delegationId", "")).strip()
                    if params.get("previouslyDeniedByUser") is True:
                        resp = _err(req_id, "DELEGATION_BYPASS_DENIED", "Cannot delegate a user-denied operation")
                    elif not did:
                        resp = _err(req_id, "INVALID_DELEGATION", "delegationId required")
                    else:
                        rec = {
                            "delegationId": did,
                            "status": "completed",
                            "synthetic": True,
                            "summary": f"synthetic_delegation_accepted:{params.get('toAgent', 'unknown')}",
                            "artifacts": [],
                        }
                        delegations[did] = rec
                        resp = _ok(req_id, rec)
                elif method == "delegation.status":
                    did = str(params.get("delegationId", "")).strip()
                    rec = delegations.get(did)
                    if rec is None:
                        resp = _err(req_id, "NOT_FOUND", f"Unknown delegationId: {did}")
                    else:
                        resp = _ok(req_id, rec)
                elif method == "incident.report":
                    incidents.append(dict(params))
                    resp = _ok(req_id, {"accepted": True, "count": len(incidents)})
                elif method == "monitor.heartbeat":
                    heartbeats.append(dict(params))
                    resp = _ok(req_id, {"alive": True, "count": len(heartbeats)})
                else:
                    resp = _err(req_id, "UNKNOWN_METHOD", f"Unsupported method: {method}")
        except Exception as exc:
            resp = _err(req_id, "INTERNAL_ERROR", f"{type(exc).__name__}: {exc}")

        sys.stdout.write(json.dumps(resp, ensure_ascii=False, separators=(",", ":")) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
