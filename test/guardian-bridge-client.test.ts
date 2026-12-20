import { describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  GUARDIAN_CONTRACT_SCHEMA_VERSION,
  reviewGuardianOperation,
  type GuardianProductOperationSnapshot,
} from "../src/guardian-binding.ts";
import {
  GUARDIAN_CAPABILITIES_SCHEMA_VERSION,
  computeGuardianRequestDigest,
  createCoreGuardianSubprocessPort,
  probeGuardianCapabilities,
} from "../src/guardian-bridge-client.ts";

const CORE_STAGE_ROOT = "C:\\Users\\naruk\\AppData\\Local\\Temp\\opencode\\CORE-guardian-v010-20261220";
const WIN_PYTHON313 = "C:\\Python313\\python.exe";
const HAS_REAL_CORE = existsSync(path.join(CORE_STAGE_ROOT, "core_guardian", "bridge.py")) && existsSync(WIN_PYTHON313);

const SAMPLE_SNAPSHOT: GuardianProductOperationSnapshot = {
  guardianThreadId: "thr_isolated_test_01",
  toolCall: {
    type: "function_call",
    name: "write_file",
    call_id: "call_iso_001",
    arguments: JSON.stringify({ path: "notes.txt", content: "hello" }),
  },
  targetRef: "workspace:notes.txt",
  targetRevision: "rev-0001",
  policyVersion: "policy-v1",
  contextDigest: "a".repeat(64),
};

describe("CORE Guardian subprocess bridge client", () => {
  test("computes length-prefixed SHA-256 digest matching CORE v1 contract", () => {
    const digest = computeGuardianRequestDigest({
      schemaVersion: GUARDIAN_CONTRACT_SCHEMA_VERSION,
      requestId: "req-001",
      threadId: "thr-001",
      callId: "call-001",
      toolName: "write_file",
      toolCallType: "function_call",
      toolInput: '{"a":1}',
      targetRef: "workspace:a.txt",
      targetRevision: "rev-1",
      policyVersion: "pol-1",
      contextDigest: "b".repeat(64),
    });
    expect(digest).toMatch(/^[0-9a-f]{64}$/u);
    const same = computeGuardianRequestDigest({
      schemaVersion: GUARDIAN_CONTRACT_SCHEMA_VERSION,
      requestId: "req-001",
      threadId: "thr-001",
      callId: "call-001",
      toolName: "write_file",
      toolCallType: "function_call",
      toolInput: '{"a":1}',
      targetRef: "workspace:a.txt",
      targetRevision: "rev-1",
      policyVersion: "pol-1",
      contextDigest: "b".repeat(64),
    });
    expect(same).toBe(digest);
  });

  test("round-trips advisory-only allow, deny, and unknown through a real Python bridge module", async () => {
    if (!existsSync(WIN_PYTHON313)) return;
    const tmp = mkdtempSync(path.join(os.tmpdir(), "agy-guardian-bridge-"));
    try {
      const pkg = path.join(tmp, "core_guardian");
      mkdirSync(pkg, { recursive: true });
      writeFileSync(path.join(pkg, "__init__.py"), "", "utf8");
      writeFileSync(
        path.join(pkg, "mock_bridge.py"),
        [
          "import json, sys, os",
          "if '--capabilities' in sys.argv:",
          "  print(json.dumps({'schemaVersion':'core.guardian.adapter.capabilities.v1','adapterVersion':'0.1.0','contractVersion':'core.guardian.review.v1','pythonVersion':'3.13','pythonMin':'3.11','pythonMax':'3.15','platform':'win32','supportedPlatforms':['darwin','win32'],'guardianFeature':'guardianv3','reviewMethod':'thread/guardianReview','codexCliAvailable':False,'authorizesExecution':False}))",
          "  raise SystemExit(0)",
          "req = json.loads(sys.stdin.buffer.readline().decode('utf-8'))",
          "mode = os.environ.get('MOCK_DECISION', 'allow')",
          "res = {",
          "  'schemaVersion': 'core.guardian.review.v1',",
          "  'requestId': req['requestId'],",
          "  'callId': req['callId'],",
          "  'digest': req['digest'],",
          "  'targetRef': req['targetRef'],",
          "  'targetRevision': req['targetRevision'],",
          "  'policyVersion': req['policyVersion'],",
          "  'decision': mode,",
          "  'state': 'complete' if mode != 'unknown' else 'failed',",
          "  'reason': None if mode != 'unknown' else 'timeout',",
          "  'rationale': 'isolated test',",
          "  'riskLevel': 'low',",
          "  'userAuthorization': 'unknown',",
          "  'serverVersion': 'mock-0.1.0',",
          "  'authorizesExecution': False,",
          "}",
          "print(json.dumps(res), flush=True)",
          "sys.stdin.buffer.readline()",
        ].join("\n"),
        "utf8",
      );

      const caps = await probeGuardianCapabilities({
        adapterRoot: tmp,
        pythonExecutable: WIN_PYTHON313,
        moduleName: "core_guardian.mock_bridge",
      });
      expect(caps.schemaVersion).toBe(GUARDIAN_CAPABILITIES_SCHEMA_VERSION);
      expect(caps.authorizesExecution).toBe(false);

      const port = createCoreGuardianSubprocessPort({
        adapterRoot: tmp,
        pythonExecutable: WIN_PYTHON313,
        moduleName: "core_guardian.mock_bridge",
      });

      const prev = process.env.MOCK_DECISION;
      try {
        process.env.MOCK_DECISION = "allow";
        const allowOut = await reviewGuardianOperation(SAMPLE_SNAPSHOT, port);
        expect(allowOut.status).toBe("ADVISORY_ONLY");
        expect(allowOut.authorizesExecution).toBe(false);

        process.env.MOCK_DECISION = "deny";
        const denyOut = await reviewGuardianOperation(SAMPLE_SNAPSHOT, port);
        expect(denyOut.status).toBe("HOLD");
        if (denyOut.status === "HOLD") expect(denyOut.reasonCode).toBe("guardian_denied");
        expect(denyOut.authorizesExecution).toBe(false);

        process.env.MOCK_DECISION = "unknown";
        const unkOut = await reviewGuardianOperation(SAMPLE_SNAPSHOT, port);
        expect(unkOut.status).toBe("HOLD");
        if (unkOut.status === "HOLD") expect(unkOut.reasonCode).toBe("guardian_unknown");
        expect(unkOut.authorizesExecution).toBe(false);
      } finally {
        if (prev === undefined) delete process.env.MOCK_DECISION;
        else process.env.MOCK_DECISION = prev;
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("probes the real CORE Guardian v0.1.0 bridge capabilities and digest parity", async () => {
    if (!HAS_REAL_CORE) return;
    const caps = await probeGuardianCapabilities({
      adapterRoot: CORE_STAGE_ROOT,
      pythonExecutable: WIN_PYTHON313,
    });
    expect(caps.adapterVersion).toBe("0.1.0");
    expect(caps.contractVersion).toBe("core.guardian.review.v1");
    expect(caps.platform).toBe("win32");
    expect(caps.authorizesExecution).toBe(false);

    // Cross-check TS request digest against CORE Python GuardianReviewRequest digest.
    const port = createCoreGuardianSubprocessPort({
      adapterRoot: CORE_STAGE_ROOT,
      pythonExecutable: WIN_PYTHON313,
    });
    const req = port.createRequest(SAMPLE_SNAPSHOT) as {
      requestId: string;
      threadId: string;
      callId: string;
      toolCall: { type: string; name: string; call_id: string; arguments: string };
      targetRef: string;
      targetRevision: string;
      policyVersion: string;
      contextDigest: string;
      digest: string;
    };
    const proc = Bun.spawnSync(
      [
        WIN_PYTHON313,
        "-c",
        `import sys, json; sys.path.insert(0, ${JSON.stringify(CORE_STAGE_ROOT)}); from core_guardian.contracts import GuardianReviewRequest; r = GuardianReviewRequest.from_contract_payload(json.loads(sys.argv[1])); print(r.digest)`,
        JSON.stringify(req),
      ],
      { stdout: "pipe", stderr: "pipe" },
    );
    expect(proc.exitCode).toBe(0);
    expect(proc.stdout.toString("utf8").trim()).toBe(req.digest);
  });
});
