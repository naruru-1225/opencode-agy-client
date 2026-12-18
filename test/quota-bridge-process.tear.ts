import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { assert, choice, host, test, type Choice } from "@anomaly/tear/mbt";
import {
  clearAgyQuotaCache,
} from "../src/binary.js";
import {
  QUOTA_BRIDGE_TOKEN_ENV,
  startAgyQuotaBridge,
  type AgyQuotaBridgeHandle,
} from "../src/quota-bridge.js";

const VALID_TOKEN = "p".repeat(40);
const TIMEOUT_MS = 350;

const FAKE_AGY_LINES = [
  'const fs = require("node:fs");',
  'const path = require("node:path");',
  'const dir = process.cwd();',
  'const apiKey = process.env.GEMINI_API_KEY || "";',
  'const mode = apiKey.split(";")[0].replace(/^fakemode=/, "");',
  'const args = process.argv.slice(2);',
  'const jsonFlag = args.includes("--json");',
  'fs.appendFileSync(path.join(dir, "calls.log"), JSON.stringify({ mode, args }) + "\\n");',
  'function writePid(name) { fs.writeFileSync(path.join(dir, name + ".pid"), String(process.pid)); }',
  'function writeMarker(name) { fs.writeFileSync(path.join(dir, name), "1"); }',
  'const JSON_OUTPUT = JSON.stringify({ command: { data: { groups: [{ name: "Gemini", buckets: [{ name: "5 Hour Remaining", remaining_fraction: 0.75, reset_time: "2026-12-12T05:00:00Z" }] }] } } });',
  'const TSV_OUTPUT = "Gemini\\t5 Hour Remaining\\t42\\t2026-12-12T05:00:00Z\\nClaude / GPT\\tWeekly\\t80\\t2026-12-19T05:00:00Z\\n";',
  'if (mode === "successJson") {',
  '  if (!jsonFlag) { process.stderr.write("expected --json\\n"); process.exit(2); }',
  '  process.stdout.write(JSON_OUTPUT);',
  '  process.exit(0);',
  '}',
  'if (mode === "fallbackTsv") {',
  '  if (jsonFlag) { process.stderr.write("unknown flag: --json\\n"); process.exit(1); }',
  '  process.stdout.write(TSV_OUTPUT);',
  '  process.exit(0);',
  '}',
  'if (mode === "emptyBuckets") {',
  '  process.stdout.write(JSON.stringify({ command: { data: { groups: [] } } }));',
  '  process.exit(0);',
  '}',
  'if (mode === "timeout") {',
  '  writePid("timeout");',
  '  setInterval(() => {}, 1000);',
  '}',
  'if (mode === "oversized") {',
  '  writePid("oversized");',
  '  const chunk = Buffer.alloc(1024 * 1024 + 128 * 1024, 120);',
  '  process.stdout.write(chunk);',
  '  setInterval(() => {}, 1000);',
  '}',
  'if (mode === "slowSuccess") {',
  '  writePid("slowSuccess");',
  '  writeMarker("slowSuccess.started");',
  '  setTimeout(() => {',
  '    process.stdout.write(JSON_OUTPUT, () => {',
  '      writeMarker("slowSuccess.done");',
  '      process.exit(0);',
  '    });',
  '  }, 150);',
  '}',
];

type Action =
  | { readonly op: "reqSuccessJson" }
  | { readonly op: "reqFallbackTsv" }
  | { readonly op: "reqTimeoutAndKill" }
  | { readonly op: "reqOversizedStdout" }
  | { readonly op: "reqEmptyBuckets" }
  | { readonly op: "reqBadHost" }
  | { readonly op: "close" };

interface App {
  tempDir: string;
  prevAgyBin: string | undefined;
  prevTokenEnv: string | undefined;
  handle: AgyQuotaBridgeHandle;
  token: string;
  currentMode: string;
  fetchedCallbacks: number;
  errorCallbacks: number;
  lateCallbacks: number;
  lastEntries: readonly unknown[];
  lastText: string;
  lastUpdatedAt: number | undefined;
  lastError: string | undefined;
  closed: boolean;
  closeDone: boolean;
  probePromise: Promise<void> | undefined;
  probePending: boolean;
  queue: Promise<void>;
}

interface Snap {
  readonly closed: boolean;
  readonly closeDone: boolean;
  readonly active: boolean;
  readonly fetchedCallbacks: number;
  readonly errorCallbacks: number;
  readonly lateCallbacks: number;
  readonly probePending: boolean;
}

interface HttpOutcome {
  readonly status: number | "err";
  readonly body: any;
  readonly text: string;
  readonly elapsedMs: number;
  readonly error?: string;
}

function isPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code === "EPERM";
  }
}

async function waitForPidDead(pid: number, timeoutMs = 2_000): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (!isPidAlive(pid)) return true;
    await new Promise<void>((resolve) => setTimeout(resolve, 15));
  }
  return !isPidAlive(pid);
}

async function waitForFile(file: string, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (fs.existsSync(file)) return true;
    await new Promise<void>((resolve) => setTimeout(resolve, 10));
  }
  return fs.existsSync(file);
}

function readPid(dir: string, name: string): number | undefined {
  try {
    const raw = fs.readFileSync(path.join(dir, name + ".pid"), "utf8").trim();
    const value = Number(raw);
    return Number.isInteger(value) && value > 0 ? value : undefined;
  } catch {
    return undefined;
  }
}

function readCalls(dir: string): Array<{ readonly mode: string; readonly args: readonly string[] }> {
  try {
    const raw = fs.readFileSync(path.join(dir, "calls.log"), "utf8");
    return raw
      .split(/\r?\n/)
      .filter((line) => line.trim().length > 0)
      .map((line) => JSON.parse(line));
  } catch {
    return [];
  }
}

function clearFiles(app: App, names: readonly string[]): void {
  for (const name of names) {
    try {
      fs.rmSync(path.join(app.tempDir, name), { force: true });
    } catch {}
  }
}

function prepareMode(app: App, mode: string, files: readonly string[]): void {
  clearFiles(app, ["calls.log", ...files]);
  app.currentMode = mode;
}

async function requestBridge(app: App): Promise<HttpOutcome> {
  const started = Date.now();
  try {
    const res = await fetch(app.handle.url, {
      headers: { Authorization: "Bearer " + app.token },
    });
    const text = await res.text();
    let body: any = text;
    try {
      body = JSON.parse(text);
    } catch {}
    return { status: res.status, body, text, elapsedMs: Date.now() - started };
  } catch (err) {
    return {
      status: "err",
      body: undefined,
      text: "",
      elapsedMs: Date.now() - started,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

async function runSerialized<T>(app: App, fn: () => Promise<T>): Promise<T> {
  const previous = app.queue;
  let release!: () => void;
  app.queue = new Promise<void>((resolve) => {
    release = resolve;
  });
  await previous;
  try {
    return await fn();
  } finally {
    release();
  }
}

async function closeBridge(app: App): Promise<void> {
  if (app.closeDone) {
    const elapsedStarted = Date.now();
    await app.handle.close();
    assert(Date.now() - elapsedStarted < 2_000, "close-idempotent-and-fast", "repeated close() did not resolve quickly");
    assert(!app.handle.active, "close-sets-inactive", "handle.active stayed true after repeated close()");
    return;
  }

  prepareMode(app, "slowSuccess", [
    "slowSuccess.pid",
    "slowSuccess.started",
    "slowSuccess.done",
    "timeout.pid",
    "oversized.pid",
  ]);
  const fetchedBefore = app.fetchedCallbacks;
  const errorsBefore = app.errorCallbacks;
  let probeSettled = false;
  const probe = fetch(app.handle.url, {
    headers: { Authorization: "Bearer " + app.token },
  })
    .then(async (res) => {
      await res.text().catch(() => {});
    })
    .catch(() => {})
    .finally(() => {
      probeSettled = true;
    });
  app.probePromise = probe;
  app.probePending = true;

  const startedFile = path.join(app.tempDir, "slowSuccess.started");
  const started = await waitForFile(startedFile, 2_000);
  assert(started, "close-probe-starts-child", "close probe did not start the fake agy child before close()");

  app.closed = true;
  const closeStarted = Date.now();
  const first = app.handle.close();
  const second = app.handle.close();
  await Promise.all([first, second]);
  const closeElapsed = Date.now() - closeStarted;
  assert(closeElapsed < 3_000, "close-terminates-quickly", "close() took " + closeElapsed + "ms");
  assert(!app.handle.active, "close-sets-inactive", "handle.active stayed true after close()");

  const doneFile = path.join(app.tempDir, "slowSuccess.done");
  const finished = await waitForFile(doneFile, 3_000);
  assert(finished, "close-probe-finishes-child", "close probe child did not finish");
  await new Promise<void>((resolve) => setTimeout(resolve, 250));
  await probe;
  assert(probeSettled, "close-probe-http-settled", "close probe fetch did not settle");

  const probePid = readPid(app.tempDir, "slowSuccess");
  assert(probePid !== undefined, "close-probe-pid-recorded", "close probe child did not record its pid");
  if (probePid !== undefined) {
    const dead = await waitForPidDead(probePid, 2_000);
    assert(dead, "close-probe-child-exits", "close probe child process " + probePid + " stayed alive");
  }
  assert(
    app.fetchedCallbacks === fetchedBefore && app.errorCallbacks === errorsBefore,
    "close-suppresses-late-callbacks",
    "late callback fired after close(): fetched=" + app.fetchedCallbacks + "/" + fetchedBefore + " errors=" + app.errorCallbacks + "/" + errorsBefore,
  );
  assert(app.lateCallbacks === 0, "close-no-late-callback-count", "late callback counter is " + app.lateCallbacks);
  app.probePending = false;
  app.closeDone = true;
}

const bridgeHost = host<App, Action, void, Snap>({
  async open() {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "agy-quota-bridge-proc-"));
    const prevAgyBin = process.env.AGY_BIN;
    const prevTokenEnv = process.env[QUOTA_BRIDGE_TOKEN_ENV];
    const scriptPath = process.platform === "win32" ? path.join(tempDir, "usage") : path.join(tempDir, "agy");
    const scriptSource = (process.platform === "win32" ? "" : "#!/usr/bin/env bun\n") + FAKE_AGY_LINES.join("\n") + "\n";
    fs.writeFileSync(scriptPath, scriptSource, "utf8");
    let agyBin: string;
    if (process.platform === "win32") {
      agyBin = path.join(tempDir, "agy.exe");
      try {
        fs.linkSync(process.execPath, agyBin);
      } catch {
        fs.copyFileSync(process.execPath, agyBin);
      }
    } else {
      fs.chmodSync(scriptPath, 0o755);
      agyBin = scriptPath;
    }
    process.env.AGY_BIN = agyBin;
    clearAgyQuotaCache();
    const app: App = {
      tempDir,
      prevAgyBin,
      prevTokenEnv,
      handle: undefined as unknown as AgyQuotaBridgeHandle,
      token: VALID_TOKEN,
      currentMode: "successJson",
      fetchedCallbacks: 0,
      errorCallbacks: 0,
      lateCallbacks: 0,
      lastEntries: [],
      lastText: "",
      lastUpdatedAt: undefined,
      lastError: undefined,
      closed: false,
      closeDone: false,
      probePromise: undefined,
      probePending: false,
      queue: Promise.resolve(),
    };
    try {
      const handle = await startAgyQuotaBridge({
        getAgyVersion: () => "1.6.0",
        resolveAuth: async () => ({
          authMethod: "gemini-api-key",
          apiKey: "fakemode=" + app.currentMode,
        }),
        token: VALID_TOKEN,
        port: 0,
        cwd: tempDir,
        timeoutMs: TIMEOUT_MS,
        cacheTtlMs: 0,
        failureCacheTtlMs: 0,
        usageEnv: { AGY_BIN: agyBin },
        onQuotaFetched: (payload) => {
          app.fetchedCallbacks += 1;
          if (app.closed) app.lateCallbacks += 1;
          app.lastEntries = payload.entries;
          app.lastText = payload.text;
          app.lastUpdatedAt = payload.updatedAt;
        },
        onQuotaError: (err) => {
          app.errorCallbacks += 1;
          if (app.closed) app.lateCallbacks += 1;
          app.lastError = err instanceof Error ? err.message : String(err);
        },
      });
      app.handle = handle;
      return app;
    } catch (err) {
      if (prevAgyBin === undefined) delete process.env.AGY_BIN;
      else process.env.AGY_BIN = prevAgyBin;
      if (prevTokenEnv === undefined) delete process.env[QUOTA_BRIDGE_TOKEN_ENV];
      else process.env[QUOTA_BRIDGE_TOKEN_ENV] = prevTokenEnv;
      try {
        fs.rmSync(tempDir, { recursive: true, force: true });
      } catch {}
      throw err;
    }
  },
  async act(app, action) {
    await runSerialized(app, async () => {
      if (action.op === "close") {
        await closeBridge(app);
        return;
      }
      if (app.closeDone) return;
      if (action.op === "reqSuccessJson") {
        prepareMode(app, "successJson", ["timeout.pid", "oversized.pid", "slowSuccess.pid"]);
        const fetchedBefore = app.fetchedCallbacks;
        const errorsBefore = app.errorCallbacks;
        const outcome = await requestBridge(app);
        await new Promise<void>((resolve) => setImmediate(resolve));
        assert(outcome.status === 200, "success-json-returns-200", "expected 200, got " + outcome.status + " " + outcome.text);
        const entry = outcome.body?.entries?.[0];
        assert(
          outcome.body?.version === "quota-v1" &&
            Array.isArray(outcome.body.entries) &&
            outcome.body.entries.length === 1 &&
            entry.kind === "percent" &&
            entry.resultType === "quota" &&
            entry.name === "Gemini 5h" &&
            entry.label === "Gemini 5h" &&
            entry.percentRemaining === 75 &&
            entry.resetTimeIso === "2026-12-12T05:00:00.000Z",
          "success-json-returns-quota-v1-payload",
          "unexpected payload: " + outcome.text,
        );
        assert(
          app.fetchedCallbacks - fetchedBefore === 1,
          "success-json-triggers-on-quota-fetched-once",
          "onQuotaFetched delta=" + (app.fetchedCallbacks - fetchedBefore),
        );
        assert(
          app.errorCallbacks - errorsBefore === 0,
          "success-json-no-error-callback",
          "onQuotaError delta=" + (app.errorCallbacks - errorsBefore),
        );
        assert(
          app.lastEntries.length === 1 &&
            app.lastText.includes("## Antigravity Quota") &&
            app.lastText.includes("75%") &&
            typeof app.lastUpdatedAt === "number" &&
            app.lastUpdatedAt > 0,
          "success-json-callback-carries-quota",
          "callback payload was empty or malformed",
        );
        const calls = readCalls(app.tempDir);
        assert(
          calls.length === 1 && calls[0].mode === "successJson" && calls[0].args.includes("--json"),
          "success-json-spawns-agy-once",
          "calls=" + JSON.stringify(calls),
        );
        return;
      }
      if (action.op === "reqFallbackTsv") {
        prepareMode(app, "fallbackTsv", ["timeout.pid", "oversized.pid", "slowSuccess.pid"]);
        const fetchedBefore = app.fetchedCallbacks;
        const errorsBefore = app.errorCallbacks;
        const outcome = await requestBridge(app);
        await new Promise<void>((resolve) => setImmediate(resolve));
        assert(outcome.status === 200, "fallback-tsv-returns-200", "expected 200, got " + outcome.status + " " + outcome.text);
        const entries = outcome.body?.entries;
        assert(
          outcome.body?.version === "quota-v1" &&
            Array.isArray(entries) &&
            entries.length === 2 &&
            entries[0].name === "Gemini 5h" &&
            entries[0].percentRemaining === 42 &&
            entries[0].resetTimeIso === "2026-12-12T05:00:00.000Z" &&
            entries[1].name === "Claude/GPT Weekly" &&
            entries[1].percentRemaining === 80 &&
            entries[1].resetTimeIso === "2026-12-19T05:00:00.000Z",
          "fallback-tsv-returns-quota-v1-payload",
          "unexpected payload: " + outcome.text,
        );
        assert(
          app.fetchedCallbacks - fetchedBefore === 1,
          "fallback-tsv-triggers-on-quota-fetched-once",
          "onQuotaFetched delta=" + (app.fetchedCallbacks - fetchedBefore),
        );
        assert(
          app.errorCallbacks - errorsBefore === 0,
          "fallback-tsv-no-error-callback",
          "onQuotaError delta=" + (app.errorCallbacks - errorsBefore),
        );
        const calls = readCalls(app.tempDir);
        assert(
          calls.length === 2 &&
            calls[0].mode === "fallbackTsv" &&
            calls[0].args.includes("--json") &&
            calls[1].mode === "fallbackTsv" &&
            !calls[1].args.includes("--json"),
          "fallback-tsv-retries-plain-usage",
          "calls=" + JSON.stringify(calls),
        );
        return;
      }
      if (action.op === "reqTimeoutAndKill") {
        prepareMode(app, "timeout", ["timeout.pid", "oversized.pid", "slowSuccess.pid"]);
        const fetchedBefore = app.fetchedCallbacks;
        const errorsBefore = app.errorCallbacks;
        const outcome = await requestBridge(app);
        await new Promise<void>((resolve) => setImmediate(resolve));
        assert(outcome.status === 502, "timeout-returns-502", "expected 502, got " + outcome.status + " " + outcome.text);
        assert(
          outcome.elapsedMs < 5_000,
          "timeout-response-bounded",
          "timeout response took " + outcome.elapsedMs + "ms",
        );
        assert(
          app.fetchedCallbacks - fetchedBefore === 0,
          "timeout-no-on-quota-fetched",
          "onQuotaFetched delta=" + (app.fetchedCallbacks - fetchedBefore),
        );
        assert(
          app.errorCallbacks - errorsBefore === 1,
          "timeout-triggers-on-quota-error-once",
          "onQuotaError delta=" + (app.errorCallbacks - errorsBefore),
        );
        const pid = readPid(app.tempDir, "timeout");
        assert(pid !== undefined, "timeout-child-pid-recorded", "slow child did not record its pid");
        if (pid !== undefined) {
          const dead = await waitForPidDead(pid, 2_000);
          assert(dead, "timeout-kills-slow-child", "slow child process " + pid + " stayed alive after timeout");
        }
        assert(
          typeof outcome.body?.error === "string" && outcome.body.error.includes("timed out"),
          "timeout-error-message",
          "unexpected timeout error: " + outcome.text,
        );
        return;
      }
      if (action.op === "reqOversizedStdout") {
        prepareMode(app, "oversized", ["timeout.pid", "oversized.pid", "slowSuccess.pid"]);
        const fetchedBefore = app.fetchedCallbacks;
        const errorsBefore = app.errorCallbacks;
        const outcome = await requestBridge(app);
        await new Promise<void>((resolve) => setImmediate(resolve));
        assert(
          outcome.status === 502,
          "oversized-stdout-returns-502",
          "expected 502, got " + outcome.status + " " + outcome.text,
        );
        assert(
          outcome.elapsedMs < 5_000,
          "oversized-stdout-response-bounded",
          "oversized response took " + outcome.elapsedMs + "ms",
        );
        assert(
          app.fetchedCallbacks - fetchedBefore === 0,
          "oversized-stdout-no-on-quota-fetched",
          "onQuotaFetched delta=" + (app.fetchedCallbacks - fetchedBefore),
        );
        assert(
          app.errorCallbacks - errorsBefore === 1,
          "oversized-stdout-triggers-on-quota-error-once",
          "onQuotaError delta=" + (app.errorCallbacks - errorsBefore),
        );
        const pid = readPid(app.tempDir, "oversized");
        assert(pid !== undefined, "oversized-stdout-child-pid-recorded", "oversized child did not record its pid");
        if (pid !== undefined) {
          const dead = await waitForPidDead(pid, 2_000);
          assert(dead, "oversized-stdout-kills-child", "oversized child process " + pid + " stayed alive");
        }
        assert(
          typeof outcome.body?.error === "string" &&
            outcome.body.error.includes("stdout exceeded 1048576 bytes"),
          "oversized-stdout-error-message",
          "unexpected oversized error: " + outcome.text,
        );
        return;
      }
      if (action.op === "reqEmptyBuckets") {
        prepareMode(app, "emptyBuckets", ["timeout.pid", "oversized.pid", "slowSuccess.pid"]);
        const fetchedBefore = app.fetchedCallbacks;
        const errorsBefore = app.errorCallbacks;
        const outcome = await requestBridge(app);
        await new Promise<void>((resolve) => setImmediate(resolve));
        assert(
          outcome.status === 503,
          "empty-buckets-returns-503",
          "expected 503, got " + outcome.status + " " + outcome.text,
        );
        assert(
          typeof outcome.body?.error === "string" &&
            outcome.body.error.includes("No quota buckets returned by agy usage"),
          "empty-buckets-error-message",
          "unexpected empty buckets error: " + outcome.text,
        );
        assert(
          app.fetchedCallbacks - fetchedBefore === 0,
          "empty-buckets-no-on-quota-fetched",
          "onQuotaFetched delta=" + (app.fetchedCallbacks - fetchedBefore),
        );
        assert(
          app.errorCallbacks - errorsBefore === 0,
          "empty-buckets-no-on-quota-error",
          "onQuotaError delta=" + (app.errorCallbacks - errorsBefore),
        );
        const calls = readCalls(app.tempDir);
        assert(calls.length === 1, "empty-buckets-spawns-agy-once", "calls=" + JSON.stringify(calls));
        return;
      }

      prepareMode(app, "successJson", ["timeout.pid", "oversized.pid", "slowSuccess.pid"]);
      const fetchedBefore = app.fetchedCallbacks;
      const errorsBefore = app.errorCallbacks;
      const badHost = await new Promise<{ status: number; text: string }>((resolve, reject) => {
        const req = http.request(
          {
            host: "127.0.0.1",
            port: app.handle.port,
            path: "/quota",
            method: "GET",
            headers: {
              Host: "evil.example",
              Authorization: "Bearer " + app.token,
            },
          },
          (res) => {
            let text = "";
            res.setEncoding("utf8");
            res.on("data", (chunk) => {
              text += chunk;
            });
            res.on("end", () => resolve({ status: res.statusCode ?? 0, text }));
          },
        );
        req.on("error", reject);
        req.end();
      });
      await new Promise<void>((resolve) => setImmediate(resolve));
      assert(badHost.status === 403, "bad-host-returns-403", "expected 403, got " + badHost.status + " " + badHost.text);
      assert(
        badHost.text.includes("Forbidden host"),
        "bad-host-error-message",
        "unexpected bad host body: " + badHost.text,
      );
      assert(
        app.fetchedCallbacks - fetchedBefore === 0,
        "bad-host-no-on-quota-fetched",
        "onQuotaFetched delta=" + (app.fetchedCallbacks - fetchedBefore),
      );
      assert(
        app.errorCallbacks - errorsBefore === 0,
        "bad-host-no-on-quota-error",
        "onQuotaError delta=" + (app.errorCallbacks - errorsBefore),
      );
      const badHostCalls = readCalls(app.tempDir);
      assert(badHostCalls.length === 0, "bad-host-does-not-spawn-agy", "calls=" + JSON.stringify(badHostCalls));
    });
  },
  observe(app): Snap {
    return {
      closed: app.closed,
      closeDone: app.closeDone,
      active: app.handle?.active ?? false,
      fetchedCallbacks: app.fetchedCallbacks,
      errorCallbacks: app.errorCallbacks,
      lateCallbacks: app.lateCallbacks,
      probePending: app.probePending,
    };
  },
  async close(app) {
    try {
      await app.queue.catch(() => {});
      if (app.probePromise) {
        await Promise.race([
          app.probePromise.catch(() => {}),
          new Promise<void>((resolve) => setTimeout(resolve, 1_500)),
        ]);
      }
      if (app.handle) await app.handle.close().catch(() => {});
      app.closed = true;
      app.closeDone = true;
    } finally {
      for (const name of ["timeout", "oversized", "slowSuccess"]) {
        const pid = readPid(app.tempDir, name);
        if (pid !== undefined && isPidAlive(pid)) {
          try {
            process.kill(pid, "SIGKILL");
          } catch {}
        }
      }
      clearAgyQuotaCache();
      if (app.prevAgyBin === undefined) delete process.env.AGY_BIN;
      else process.env.AGY_BIN = app.prevAgyBin;
      if (app.prevTokenEnv === undefined) delete process.env[QUOTA_BRIDGE_TOKEN_ENV];
      else process.env[QUOTA_BRIDGE_TOKEN_ENV] = app.prevTokenEnv;
      try {
        fs.rmSync(app.tempDir, { recursive: true, force: true });
      } catch {}
    }
  },
});

export default test<Action, Record<string, never>, { bridge: typeof bridgeHost }>({
  id: "quota-bridge-process",
  maxSteps: 8,
  concurrency: 2,
  hosts: { bridge: bridgeHost },
  state: () => ({}),
  choices(w): Choice<Action>[] {
    const snap = w.snapshots.bridge;
    if (snap.closeDone) return [];
    return [
      choice({ op: "reqSuccessJson" }, 3),
      choice({ op: "reqFallbackTsv" }, 3),
      choice({ op: "reqTimeoutAndKill" }, 2),
      choice({ op: "reqOversizedStdout" }, 2),
      choice({ op: "reqEmptyBuckets" }, 2),
      choice({ op: "reqBadHost" }, 2),
      choice({ op: "close" }, 2),
    ];
  },
  act(w, action) {
    w.hosts.bridge.send(action);
  },
  check(w) {
    const snap = w.snapshots.bridge;
    assert(
      snap.lateCallbacks === 0,
      "no-late-callbacks-after-close",
      "observed " + snap.lateCallbacks + " callback(s) after close()",
    );
    assert(!snap.closeDone || !snap.active, "closed-handle-is-inactive", "handle remained active after close()");
    assert(!snap.probePending || snap.closed, "probe-runs-only-while-closing", "close probe pending on an open bridge");
  },
});
