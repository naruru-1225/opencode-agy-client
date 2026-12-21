import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import {
  CORE_IPC_PROTOCOL_VERSION,
  CoreHttpClient,
  CoreIpcError,
  readCoreTokenFile,
  validateCoreEndpointUrl,
} from "../src/core-ipc-client.js";
import { createCoreIpcDelegationPort, submitSafeDelegation } from "../src/delegation-client.js";

const FAKE_TOKEN = "syn-test-bearer-token-value-12345";

function startMockCoreServer(validToken: string) {
  let delayMs = 0;
  let forceVersion: string | null = null;
  let lastAuthHeader: string | undefined;

  const server = http.createServer(async (req, res) => {
    lastAuthHeader = req.headers.authorization;
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
      requestId: string;
      taskId?: string | null;
      clientId: string;
      operation: string;
    };

    if (delayMs > 0) {
      await new Promise((r) => setTimeout(r, delayMs));
    }

    const base = {
      protocolVersion: forceVersion ?? CORE_IPC_PROTOCOL_VERSION,
      serverVersion: "core.service/0.2.0-rc2",
      requestId: body.requestId,
      taskId: body.taskId ?? null,
      operation: body.operation,
      compatibility: { protocolVersion: CORE_IPC_PROTOCOL_VERSION, compatible: true },
      respondedAt: new Date().toISOString(),
      deduplicated: false,
    };

    if (req.headers.authorization !== `Bearer ${validToken}`) {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          ...base,
          ok: false,
          result: null,
          error: {
            code: "UNAUTHORIZED",
            message: "Invalid or missing client credentials",
            retryable: false,
            details: {},
          },
        }),
      );
      return;
    }

    const ok = (result: Record<string, unknown>) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ...base, ok: true, result, error: null }));
    };

    if (body.operation === "system.handshake") {
      ok({
        accepted: true,
        clientId: body.clientId,
        protocolVersion: CORE_IPC_PROTOCOL_VERSION,
        minCompatibleProtocolVersion: CORE_IPC_PROTOCOL_VERSION,
        serverVersion: "core.service/0.2.0-rc2",
        mode: "restricted",
        capabilities: ["system.handshake", "system.health", "router.route", "delegation.submit"],
        authorizesExecution: false,
      });
      return;
    }
    if (body.operation === "system.health") {
      ok({ status: "ok", mode: "restricted" });
      return;
    }
    if (body.operation === "router.route") {
      ok({ status: "selected", selected_entry_id: "external:sonnet:low", authorizesExecution: false });
      return;
    }
    if (body.operation === "delegation.submit") {
      ok({ delegationId: "del-http-1", status: "completed", summary: "ok", artifacts: [] });
      return;
    }
    if (body.operation === "test.redirect") {
      res.writeHead(307, { Location: "http://127.0.0.1:9/leak-target" });
      res.end();
      return;
    }
    ok({});
  });

  return {
    server,
    setDelay: (ms: number) => {
      delayMs = ms;
    },
    setForceVersion: (v: string | null) => {
      forceVersion = v;
    },
    getLastAuthHeader: () => lastAuthHeader,
  };
}

describe("CoreHttpClient remote HTTPS/tokenFile transport", () => {
  test("validates endpoint URL scheme and rejects embedded credentials", () => {
    expect(validateCoreEndpointUrl("https://mac-mini.tail15d30f.ts.net:8443/v1/rpc")).toBe(
      "https://mac-mini.tail15d30f.ts.net:8443/v1/rpc",
    );
    expect(validateCoreEndpointUrl("http://127.0.0.1:8766/v1/rpc")).toBe(
      "http://127.0.0.1:8766/v1/rpc",
    );
    expect(() => validateCoreEndpointUrl("http://mac-mini.tail15d30f.ts.net:8443/v1/rpc")).toThrow();
    expect(() => validateCoreEndpointUrl("https://user:pass@example.com/v1/rpc")).toThrow();
    expect(() => validateCoreEndpointUrl("ftp://example.com/v1/rpc")).toThrow();
  });

  test("validates tokenFile strictly without leaking secret values", () => {
    const tmp = mkdtempSync(path.join(os.tmpdir(), "agy-core-tok-"));
    try {
      expect(() => readCoreTokenFile(path.join(tmp, "missing.token"))).toThrow();
      const empty = path.join(tmp, "empty.token");
      writeFileSync(empty, "   \n", "utf8");
      expect(() => readCoreTokenFile(empty)).toThrow();
      const multi = path.join(tmp, "multi.token");
      writeFileSync(multi, "line1\nline2\n", "utf8");
      expect(() => readCoreTokenFile(multi)).toThrow();
      const valid = path.join(tmp, "valid.token");
      writeFileSync(valid, `${FAKE_TOKEN}\n`, "utf8");
      expect(readCoreTokenFile(valid)).toBe(FAKE_TOKEN);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("supports handshake, router/delegation calls, auth rejection, timeout, version mismatch, disconnect and recovery", async () => {
    const tmp = mkdtempSync(path.join(os.tmpdir(), "agy-core-http-"));
    const tokenFile = path.join(tmp, "core.token");
    const badTokenFile = path.join(tmp, "bad.token");
    writeFileSync(tokenFile, `${FAKE_TOKEN}\n`, "utf8");
    writeFileSync(badTokenFile, "wrong-token\n", "utf8");

    const mock = startMockCoreServer(FAKE_TOKEN);
    await new Promise<void>((r) => mock.server.listen(0, "127.0.0.1", r));
    const addr = mock.server.address();
    if (!addr || typeof addr === "string") throw new Error("Failed to bind mock server");
    const url = `http://127.0.0.1:${addr.port}/v1/rpc`;

    try {
      // 1. Wrong token -> UNAUTHORIZED without leaking token
      const badClient = new CoreHttpClient({ endpointUrl: url, tokenFile: badTokenFile, timeoutMs: 2_000 });
      let badErr = "";
      try {
        await badClient.connect();
      } catch (e) {
        badErr = e instanceof CoreIpcError ? `${e.code}:${e.message}` : String(e);
      }
      expect(badErr).toContain("UNAUTHORIZED");
      expect(badErr).not.toContain("wrong-token");

      // 2. Valid token -> handshake, health, router, delegation
      const client = new CoreHttpClient({ endpointUrl: url, tokenFile, clientId: "windows_opencode", timeoutMs: 2_000 });
      const hs = await client.connect();
      expect(hs.accepted).toBe(true);
      expect(hs.authorizesExecution).toBe(false);
      expect(mock.getLastAuthHeader()).toBe(`Bearer ${FAKE_TOKEN}`);

      const health = await client.call<{ status: string }>("system.health");
      expect(health.status).toBe("ok");

      const routed = await client.call<{ status: string; authorizesExecution: boolean }>("router.route", {});
      expect(routed.status).toBe("selected");
      expect(routed.authorizesExecution).toBe(false);

      const dPort = createCoreIpcDelegationPort(client);
      const del = await submitSafeDelegation(
        {
          delegationId: "del-http-1",
          fromAgent: "opencode",
          toAgent: "mofuta",
          task: "synthetic summary",
          allowedScope: ["read"],
          callerAllowedScope: ["read"],
          maxDurationMs: 2000,
          previouslyDeniedByUser: false,
          provenance: {
            sourceSystem: "opencode-windows",
            sourceRef: "test:http-del",
            recordedAtIso: "2026-12-21T00:40:00Z",
          },
        },
        dPort,
      );
      expect(del.status).toBe("completed");

      // 3. Protocol mismatch -> PROTOCOL_INCOMPATIBLE
      mock.setForceVersion("core.ipc/v99.0");
      let verCode = "";
      try {
        await client.call("system.health");
      } catch (e) {
        verCode = e instanceof CoreIpcError ? e.code : String(e);
      }
      expect(verCode).toBe("PROTOCOL_INCOMPATIBLE");
      mock.setForceVersion(null);

      // 4. Timeout -> TIMEOUT (retryable)
      await client.connect();
      mock.setDelay(350);
      const fastClient = new CoreHttpClient({ endpointUrl: url, tokenFile, timeoutMs: 120 });
      let toCode = "";
      try {
        await fastClient.connect();
      } catch (e) {
        toCode = e instanceof CoreIpcError ? e.code : String(e);
      }
      expect(toCode).toBe("TIMEOUT");
      mock.setDelay(0);

      // 5. HTTP redirect must be rejected so Bearer token is never forwarded
      let redirectCode = "";
      try {
        await client.call("test.redirect");
      } catch (e) {
        redirectCode = e instanceof CoreIpcError ? e.code : String(e);
      }
      expect(redirectCode).toBe("DISCONNECTED");

      // 6. Recovery after transient failure
      const hsRec = await client.connect();
      expect(hsRec.accepted).toBe(true);
      await client.close();
      expect(client.isConnected).toBe(false);
    } finally {
      mock.server.close();
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
