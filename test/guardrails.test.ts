import { afterEach, beforeEach, describe, expect, spyOn, test } from "bun:test";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { APICallError } from "@ai-sdk/provider";
import { gen, property } from "@anomaly/tear/pbt";
import { propTest } from "@anomaly/tear/pbt/bun";
import { Model } from "@opencode/plugin";
import { Schema } from "effect";
import { readAcpPermissionOptions, validateAcpPermissionOutcome } from "../src/acp-client.js";
import plugin from "../src/index.js";
import {
  CODE_MODE_TIMEOUT_MS,
  buildForwardedMcpServers,
  parseClampedTimeoutMs,
  resolveCodeModeMcpTargets,
  resolveValidatedProxiedMcpCwd,
} from "../src/code-mode-config.js";
import { CodeModeHost } from "../src/code-mode-host.js";
import { fetchTool, htmlToMarkdown, htmlToText, isPrivateAddress, isPrivateIpv4, isPrivateIpv6, normalizeGlobPattern, requestPinnedTarget } from "../src/code-mode-mcp.mjs";
import {
  extractQuestionAnswersFromForm,
  formatQuestionAnswersMarkdown,
  formatQuestionToolOutput,
  mapElicitationToOpenCodeForm,
  mapFormAnswerToElicitationContent,
} from "../src/session-forms.js";
import {
  canonicalizePluginMcpToolName,
  classifyPermissionAssertError,
  isCodeModeToolName,
  resolveWorktreeToolKind,
} from "../src/session-permissions.js";
import {
  deriveCodeModeSummary,
  formatCodeModeToolOutput,
  normalizeToolInput,
  serializeCappedToolInput,
  toOpenCodeTodos,
  truncateToolOutput,
  type NormalizedStep,
} from "../src/session-tools.js";
import {
  AgySessionBridge,
  COOLDOWN_MAX_MS,
  COOLDOWN_MIN_MS,
  buildCodeModeInstructionBlock,
  clearReloadHandoverRegistry,
  collectAntigravityNativeRulePaths,
  createAcpApiCallError,
  deriveSafeShellSavePattern,
  deriveToolTitle,
  extractOpenCodeInstructions,
  formatStatusMarkdown,
  formatStatusPlain,
  mapAcpStopReason,
  normalizeToolDisplayName,
  parseHistoryCheckpoints,
  toUpstreamApiCallError,
  unwrapLazyMcpToolCall,
  type AgyStatusSnapshot,
} from "../src/session-bridge.js";
import { fingerprintPromptGroups, summarizeTitleFromMessages } from "../src/prompt-guard.js";
import { isOpenCodeSkillToolName } from "../src/skill-bridge.js";
import { SubagentBroker, hasSensitiveShellToken, isAgyCommand, isBlockedSubagentName } from "../src/subagent-broker.js";
import { isOpenCodeWorktreeToolName } from "../src/worktree-bridge.js";
import {
  AgyQuotaCredentialConflictError,
  AgyNotFoundError,
  buildAgySpawnEnv,
  clearAgyQuotaCache,
  fetchAgyQuotaStructured,
  getLastSeenAgyQuota,
  isVersionAtLeast,
  parseSemver,
  resolveAgyBinary,
  resolveAgyBinaryDiagnostic,
  resolveAuthMethodDetailed,
  shouldFallbackToPlainAgyUsage,
  type AgyQuotaBucket,
} from "../src/binary.js";
import { startAgyQuotaBridge, toQuotaV1Payload, type AgyQuotaBridgeHandle } from "../src/quota-bridge.js";
import { AgyRpc } from "../src/rpc.js";
import { SETTINGS_MIGRATED_STORAGE_KEY, SETTINGS_STORAGE_KEY } from "../src/settings-store.js";
import {
  formatQuotaSidebar,
  formatRpcError,
  formatSidebarAlert,
  resolveTuiOptions,
  shouldShowQuotaIndicator,
} from "../src/tui-helpers.js";
import plugin from "../src/index.js";

/**
 * Fills the OpenCode v2 plugin services a partial test context omits, so `plugin.setup`
 * always receives the transforms a real v2.5.1 host provides.
 */
function withPluginServices(ctx: any) {
  return {
    mcp: { transform: async () => ({ dispose: async () => {} }) },
    websearch: { transform: async () => ({ dispose: async () => {} }) },
    tool: { transform: async () => ({ dispose: async () => {} }) },
    integration: {
      transform: async () => ({ dispose: async () => {} }),
      connection: { active: async () => undefined, resolve: async () => undefined, status: async () => {} },
    },
    command: { transform: async () => ({ dispose: async () => {} }) },
    ...ctx,
  };
}

const octet = gen.int({ min: 0, max: 255 });
const ipv4 = gen.tuple(octet, octet, octet, octet);
const hexGroup = gen.int({ min: 0, max: 0xffff }).map((value) => value.toString(16));

const privateIpv4 = gen.oneOf(
  ipv4.map(([, b, c, d]) => `127.${b}.${c}.${d}`),
  ipv4.map(([, b, c, d]) => `10.${b}.${c}.${d}`),
  ipv4.map(([, b, c, d]) => `172.${16 + (b % 16)}.${c}.${d}`),
  ipv4.map(([a, b, c]) => `192.168.${a}.${b}`),
  ipv4.map(([a, b]) => `169.254.${a}.${b}`),
  ipv4.map(([, b, c, d]) => `100.${64 + (b % 64)}.${c}.${d}`),
  ipv4.map(([a, b, c]) => `0.${a}.${b}.${c}`),
  ipv4.map(([a, b, c, d]) => `${224 + (a % 32)}.${b}.${c}.${d}`),
);

const malformedIpv4 = gen.oneOf(
  gen.tuple(octet, octet, octet).map(([a, b, c]) => `${a}.${b}.${c}`),
  gen.tuple(octet, octet, octet, octet, octet).map(([a, b, c, d, e]) => `${a}.${b}.${c}.${d}.${e}`),
  gen.tuple(octet, octet, octet).map(([a, b, c]) => `x.${a}.${b}.${c}`),
  gen.tuple(octet, octet, octet).map(([a, b, c]) => `${a}.${b}.${c}.${256 + (a % 744)}`),
);

const publicIpv4 = gen
  .tuple(gen.int({ min: 1, max: 254 }), gen.constantFrom("1.1.1", "8.8.8", "93.184.216"))
  .map(([d, base]) => `${base}.${d}`);

const ipv4Case = gen.oneOf(
  privateIpv4.map((ip) => ({ ip, expected: true })),
  malformedIpv4.map((ip) => ({ ip, expected: true })),
  publicIpv4.map((ip) => ({ ip, expected: false })),
);

propTest(
  "isPrivateIpv4 classifies private, reserved, malformed, and public IPv4 addresses",
  property(ipv4Case, ({ ip, expected }) => {
    expect(isPrivateIpv4(ip)).toBe(expected);
    if (!expected) expect(isPrivateAddress(ip)).toBe(false);
  }),
);

const privateIpv6 = gen.oneOf(
  gen.constant("::"),
  gen.constant("::1"),
  hexGroup.map((h) => `fe80::${h}`),
  hexGroup.map((h) => `fc00::${h}`),
  hexGroup.map((h) => `fd12::${h}`),
  hexGroup.map((h) => `ff02::${h}`),
  hexGroup.map((h) => `2001:db8::${h}`),
  gen.int({ min: 0, max: 255 }).map((d) => `::ffff:127.0.0.${d}`),
  gen.int({ min: 0, max: 255 }).map((d) => `::ffff:10.0.0.${d}`),
  gen.constant("::ffff:7f00:1"),
);

const overfullIpv6 = gen.int({ min: 3, max: 6 }).flatMap((headCount) =>
  gen
    .array(hexGroup, { minLength: headCount, maxLength: headCount })
    .flatMap((head) =>
      gen
        .array(hexGroup, { minLength: 9 - headCount, maxLength: 6 })
        .map((tail) => `${head.join(":")}::${tail.join(":")}`),
    ),
);

const malformedIpv6 = gen.oneOf(
  gen.tuple(hexGroup, hexGroup).map(([a, b]) => `${a}::${b}::1`),
  gen.constantFrom("zz::1", "fe80::gggg", "12345::1", "::ffff:1.2.3.999"),
  overfullIpv6,
);

const publicIpv6 = gen.int({ min: 1, max: 255 }).map((h) => `2606:4700:4700::${h.toString(16)}`);

const ipv6Case = gen.oneOf(
  privateIpv6.map((addr) => ({ addr, expected: true })),
  malformedIpv6.map((addr) => ({ addr, expected: true })),
  publicIpv6.map((addr) => ({ addr, expected: false })),
);

propTest(
  "isPrivateIpv6 fails closed on private, IPv4-mapped private, and malformed IPv6 addresses without throwing",
  property(ipv6Case, ({ addr, expected }) => {
    expect(() => isPrivateIpv6(addr)).not.toThrow();
    expect(isPrivateIpv6(addr)).toBe(expected);
  }).example([{ addr: "0:0:0::0:0:0:0:0:0", expected: true }]),
);

const agyCommand = gen
  .tuple(
    gen.constantFrom("", "echo ok && ", "ls | ", "cmd; "),
    gen.constantFrom("", "C:\\bin\\", "/usr/local/bin/"),
    gen.constantFrom("agy", "agy.exe"),
    gen.constantFrom("", " --help", " run", " status"),
  )
  .map(([prefix, dir, binary, args]) => `${prefix}${dir}${binary}${args}`);

const agyCase = gen.oneOf(
  agyCommand.map((command) => ({ command, expected: true })),
  gen
    .constantFrom("git status", "ls -la", "bun test", "echo strategy")
    .map((command) => ({ command, expected: false })),
);

propTest(
  "isAgyCommand detects agy invocations across prefixes, separators, and suffixes",
  property(agyCase, ({ command, expected }) => {
    expect(isAgyCommand(command)).toBe(expected);
  }),
);

const sensitiveCommand = gen
  .tuple(
    gen.constantFrom("cat ", "type ", "echo ", "env FOO="),
    gen.constantFrom("", '"', "'"),
    gen.constantFrom(".env", ".ssh/id_rsa", "dir/credentials.json", "/etc/passwd"),
  )
  .map(([prefix, quote, path]) => `${prefix}${quote}${path}${quote}`);

const shellCase = gen.oneOf(
  sensitiveCommand.map((command) => ({ command, expected: true })),
  gen
    .constantFrom("cat src/index.ts", "ls src", "cat .env.example")
    .map((command) => ({ command, expected: false })),
);

propTest(
  "hasSensitiveShellToken blocks sensitive paths across quotes and assignments",
  property(shellCase, ({ command, expected }) => {
    expect(hasSensitiveShellToken(command)).toBe(expected);
  }),
);

const binaryPlatformAndSegments = gen.tuple(
  gen.constantFrom("win32", "linux", "darwin"),
  gen.array(gen.constantFrom("missing-a", "missing-b", "missing-c"), { minLength: 0, maxLength: 3 }),
);

propTest(
  "resolveAgyBinaryDiagnostic returns null path when agy is missing everywhere",
  property(binaryPlatformAndSegments, ([platform, segments]) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agy-bin-missing-"));
    try {
      const missingDirs = segments.map((segment) => path.join(dir, segment));
      const env: NodeJS.ProcessEnv = {
        PATH: missingDirs.join(path.delimiter),
        HOME: dir,
        USERPROFILE: dir,
        LOCALAPPDATA: dir,
      };
      expect(resolveAgyBinaryDiagnostic(env, platform)).toEqual({ path: null, error: null });
      expect(resolveAgyBinary(env, platform)).toBe("agy");
      const missingBin = path.join(dir, "missing-bin", "agy");
      const diagnostic = resolveAgyBinaryDiagnostic({ ...env, AGY_BIN: missingBin }, platform);
      expect(diagnostic.path).toBeNull();
      expect(diagnostic.error).not.toBeNull();
      expect(diagnostic.error).toContain("AGY_BIN");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }),
);

function withTempDir<T>(prefix: string, fn: (dir: string) => T | Promise<T>): Promise<T> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  return Promise.resolve()
    .then(() => fn(dir))
    .finally(() => {
      fs.rmSync(dir, { recursive: true, force: true });
    });
}

async function callCodeModeRpc(
  server: { readonly url: string; readonly headers: readonly { readonly name: string; readonly value: string }[] },
  method: string,
  params?: unknown,
) {
  const token = server.headers[0]!.value.replace(/^Bearer /, "");
  const res = await fetch(server.url, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  expect(res.status).toBe(200);
  return (await res.json()) as any;
}

describe("Code Mode webfetch htmlToMarkdown", () => {
  test("converts headings, links, code blocks, lists, blockquotes, tables, and strips scripts/unsafe links", () => {
    const html = `
      <!doctype html>
      <html>
        <head><title>Ignored Head</title><style>body{color:red}</style></head>
        <body>
          <!-- secret comment -->
          <script>alert("xss")</script>
          <h1>Guide &amp; API</h1>
          <p>Read <a href="/docs/tools">the docs</a>, <a href="javascript:alert(1)">bad link</a>, and <strong>bold</strong> <em>text</em> with <code>npm test</code>.</p>
          <pre><code class="language-ts">const x = 1 &lt; 2;\n</code></pre>
          <ul><li>First item</li><li>Second<br/>line</li></ul>
          <ol><li>Step A</li><li>Step B</li></ol>
          <blockquote><p>Quoted note</p></blockquote>
          <table><tr><th>Key</th><th>Value</th></tr><tr><td>a</td><td>b</td></tr></table>
        </body>
      </html>
    `;
    const md = htmlToMarkdown(html, "https://example.com/start/index.html");
    expect(md).not.toContain("Ignored Head");
    expect(md).not.toContain("alert(");
    expect(md).not.toContain("secret comment");
    expect(md).toContain("# Guide & API");
    expect(md).toContain("[the docs](https://example.com/docs/tools)");
    expect(md).toContain("bad link");
    expect(md).not.toContain("javascript:");
    expect(md).toContain("**bold** *text*");
    expect(md).toContain("`npm test`");
    expect(md).toContain("```ts\nconst x = 1 < 2;\n```");
    expect(md).toContain("- First item\n- Second\n  line");
    expect(md).toContain("1. Step A\n2. Step B");
    expect(md).toContain("> Quoted note");
    expect(md).toContain("| Key | Value |\n| --- | --- |\n| a | b |");

    const plain = htmlToText("<h1>Title</h1><p>Hello &amp; world</p>");
    expect(plain).toBe("Title\nHello & world");
  });
});

describe("Code Mode tools.opencode.websearch", () => {
  test("stays hidden when disabled by websearch transform, without providers, or without permission.assert", async () => {
    await withTempDir("agy-cm-ws-hidden-", async (root) => {
      let providersCalls = 0;
      let websearchDisabled = true;
      const disabledHost = new CodeModeHost(root, { enabled: true }, () => [], {
        isWebsearchDisabled: () => websearchDisabled,
        websearch: {
          providers: async () => {
            providersCalls += 1;
            return { data: [{ id: "tavily", name: "Tavily" }] };
          },
          query: async () => ({ data: { providerID: "tavily", results: [] } }),
        },
        permission: { assert: async () => {} },
      });
      const emptyHost = new CodeModeHost(root, { enabled: true }, () => [], {
        isWebsearchDisabled: () => false,
        websearch: {
          providers: async () => ({ data: [] }),
          query: async () => ({ data: { providerID: "tavily", results: [] } }),
        },
        permission: { assert: async () => {} },
      });
      const noPermHost = new CodeModeHost(root, { enabled: true }, () => [], {
        isWebsearchDisabled: () => false,
        websearch: {
          providers: async () => ({ data: [{ id: "tavily", name: "Tavily" }] }),
          query: async () => ({ data: { providerID: "tavily", results: [] } }),
        },
      });
      try {
        expect(await disabledHost.refreshWebsearchState(root)).toBe(false);
        expect(disabledHost.getOpenCodeToolNames()).not.toContain("websearch");
        expect(providersCalls).toBe(0);

        websearchDisabled = false;
        expect(await disabledHost.refreshWebsearchState(root)).toBe(true);
        expect(disabledHost.getOpenCodeToolNames()).toContain("websearch");
        expect(providersCalls).toBe(1);

        // Flipping back to disabled hides the tool immediately even before refreshWebsearchState completes.
        websearchDisabled = true;
        expect(disabledHost.getOpenCodeToolNames()).not.toContain("websearch");
        expect(await disabledHost.refreshWebsearchState(root)).toBe(false);

        expect(await emptyHost.refreshWebsearchState(root)).toBe(false);
        expect(emptyHost.getOpenCodeToolNames()).not.toContain("websearch");

        expect(await noPermHost.refreshWebsearchState(root)).toBe(false);
        expect(noPermHost.getOpenCodeToolNames()).not.toContain("websearch");
      } finally {
        await Promise.all([disabledHost.dispose(), emptyHost.dispose(), noPermHost.dispose()]);
      }
    });
  });

  test("executes via code:execute with websearch permission check, providerID forwarding, secret scrubbing, and snippet capping", async () => {
    await withTempDir("agy-cm-ws-active-", async (root) => {
      const asserted: any[] = [];
      const queried: any[] = [];
      let deny = false;
      const host = new CodeModeHost(
        root,
        { enabled: true },
        () => [],
        {
          isWebsearchDisabled: () => false,
          websearch: {
            providers: async () => ({ data: [{ id: "tavily", name: "Tavily" }, { id: "exa", name: "Exa" }] }),
            query: async (input) => {
              queried.push(input);
              return {
                data: {
                  providerID: input.providerID ?? "tavily",
                  results: [
                    {
                      url: "https://example.com/a",
                      title: "Result A",
                      content: `Secret sk-ant-api03-1234567890abcdef1234567890abcdef and ${"x".repeat(300)}`,
                      time: { published: 1700000000 },
                    },
                    {
                      url: "https://example.com/b",
                      title: "Result B",
                      content: "Second item",
                      time: {},
                    },
                  ],
                },
              };
            },
          },
          permission: {
            assert: async (input) => {
              asserted.push(input);
              if (deny) throw new Error("Permission denied for websearch");
            },
          },
        },
        () => "build",
      );
      try {
        const server = await host.buildMcpServer("sess-ws-1", root);
        expect(server).toBeDefined();
        expect(host.getOpenCodeToolNames()).toContain("websearch");

        const instructions = buildCodeModeInstructionBlock([], host.getOpenCodeToolNames());
        expect(instructions).toContain("tools.opencode.websearch");
        expect(instructions).toContain("native search_web");

        const init = await callCodeModeRpc(server!, "initialize", {});
        expect(init.result.instructions).toContain("tools.opencode.websearch");
        const listed = await callCodeModeRpc(server!, "tools/list", {});
        expect(listed.result.tools[0].description).toContain('format?: "markdown" | "text" | "raw" | "json"');

        const okCall = await callCodeModeRpc(server!, "tools/call", {
          name: "execute",
          arguments: {
            code: `
              const found = await search({ namespace: "opencode", tool: "websearch" });
              const res = await tools.opencode.websearch({ query: "bun release notes", providerID: "exa", limit: 1, maxContentChars: 120 });
              return { foundCount: found.length, res };
            `,
          },
        });
        expect(okCall.result.isError).not.toBe(true);
        const parsed = JSON.parse(okCall.result.content[0].text).result;
        expect(parsed.foundCount).toBe(1);
        expect(parsed.res.providerID).toBe("exa");
        expect(parsed.res.results).toHaveLength(1);
        expect(parsed.res.results[0].url).toBe("https://example.com/a");
        expect(parsed.res.results[0].published).toBe(1700000000);
        expect(parsed.res.results[0].truncated).toBe(true);
        expect(parsed.res.results[0].content.length).toBeLessThanOrEqual(120);
        expect(parsed.res.results[0].content).not.toContain("sk-ant-api03");
        expect(asserted[0]).toMatchObject({
          sessionID: "sess-ws-1",
          agent: "build",
          action: "websearch",
          resources: ["bun release notes"],
          save: ["*"],
        });
        expect(queried[0]).toMatchObject({ query: "bun release notes", providerID: "exa" });

        deny = true;
        const deniedCall = await callCodeModeRpc(server!, "tools/call", {
          name: "execute",
          arguments: { code: `return await tools.opencode.websearch({ query: "blocked query" });` },
        });
        expect(deniedCall.result.isError).toBe(true);
        expect(deniedCall.result.content[0].text).toContain("Permission denied for websearch");
        expect(queried).toHaveLength(1);

        const badFormat = await callCodeModeRpc(server!, "tools/call", {
          name: "execute",
          arguments: { code: `return await tools.webfetch({ url: "https://example.com", format: "xml" });` },
        });
        expect(badFormat.result.isError).toBe(true);
        expect(badFormat.result.content[0].text).toContain("format must be one of 'markdown', 'text', 'raw', or 'json'");
      } finally {
        await host.dispose();
      }
    });
  });
});

describe("Code Mode v2 worker DX, fetch, search, and telemetry", () => {
  async function withCodeModeHost<T>(root: string, fn: (call: (code: string) => Promise<{ readonly isError: boolean; readonly payload: any; readonly text: string }>) => Promise<T>): Promise<T> {
    const host = new CodeModeHost(root, { enabled: true }, () => []);
    try {
      const server = await host.buildMcpServer("sess-cm2", root);
      expect(server).toBeDefined();
      const call = async (code: string) => {
        const res = await callCodeModeRpc(server!, "tools/call", { name: "execute", arguments: { code } });
        const textValue = res.result.content[0].text as string;
        return { isError: res.result.isError === true, payload: JSON.parse(textValue), text: textValue };
      };
      return await fn(call);
    } finally {
      await host.dispose();
    }
  }

  test("tools.read supports lineNumbers with offset, keeps default output unchanged, and supports final-expression return", async () => {
    await withTempDir("agy-cm2-read-", async (root) => {
      fs.writeFileSync(path.join(root, "sample.txt"), "alpha\nbeta\ngamma\ndelta", "utf8");
      await withCodeModeHost(root, async (call) => {
        const numbered = await call(`return await tools.read({ path: "sample.txt", offset: 2, limit: 2, lineNumbers: true });`);
        expect(numbered.isError).toBe(false);
        expect(numbered.payload.result).toMatchObject({ path: "sample.txt", content: "2: beta\n3: gamma", totalLines: 4, truncated: true });
        const plain = await call(`return await tools.read({ path: "sample.txt", offset: 2, limit: 2 });`);
        expect(plain.payload.result.content).toBe("beta\ngamma");
        const implicit = await call("1 + 2");
        expect(implicit.payload.result).toBe(3);
        const implicitAwait = await call(`(await tools.read({ path: "sample.txt", limit: 1 })).content`);
        expect(implicitAwait.payload.result).toBe("alpha");
      });
    });
  });

  test("tools.glob sortBy mtime sorts across more than 1,000 matching files", async () => {
    await withTempDir("agy-cm2-glob-", async (root) => {
      const oldTime = new Date("2020-01-01T00:00:00Z"), newTime = new Date("2030-01-01T00:00:00Z");
      for (let i = 0; i < 1005; i += 1) {
        const file = path.join(root, "f" + String(i).padStart(4, "0") + ".txt");
        fs.writeFileSync(file, "x", "utf8");
        fs.utimesSync(file, oldTime, oldTime);
      }
      const newest = path.join(root, "zzz-newest.txt");
      fs.writeFileSync(newest, "newest", "utf8");
      fs.utimesSync(newest, newTime, newTime);
      await withCodeModeHost(root, async (call) => {
        const res = await call(`return await tools.glob({ pattern: "*.txt", sortBy: "mtime" });`);
        expect(res.isError).toBe(false);
        expect(res.payload.result.truncated).toBe(true);
        expect(res.payload.result.files).toHaveLength(1000);
        expect(res.payload.result.files[0]).toBe("zzz-newest.txt");
      });
    });
  });

  test("tools.grep streams matches with context and maxMatchesPerFile and reports skippedFiles", async () => {
    await withTempDir("agy-cm2-grep-", async (root) => {
      fs.writeFileSync(path.join(root, "lines.txt"), "zero\nneedle one\nafter one\nmid\nneedle two\nafter two\nneedle three\n", "utf8");
      fs.writeFileSync(path.join(root, "binary.txt"), Buffer.from([0x6e, 0x65, 0x65, 0x64, 0x6c, 0x65, 0, 1, 2]));
      fs.writeFileSync(path.join(root, "image.png"), "needle");
      fs.writeFileSync(path.join(root, "big.txt"), Buffer.alloc(2 * 1024 * 1024 + 16, 0x61));
      await withCodeModeHost(root, async (call) => {
        const res = await call(`return await tools.grep({ pattern: "needle", contextLines: 1, maxMatchesPerFile: 2 });`);
        expect(res.isError).toBe(false);
        const result = res.payload.result;
        expect(result.skippedFiles).toBe(3);
        expect(result.truncated).toBe(false);
        expect(result.matches).toEqual([
          { path: "lines.txt", line: 2, text: "needle one", before: ["zero"], after: ["after one"] },
          { path: "lines.txt", line: 5, text: "needle two", before: ["mid"], after: ["after two"] },
        ]);
      });
    });
  });

  test("tools.grep supports multiline matching, filesOnly, and context", async () => {
    await withTempDir("agy-cm2-multi-", async (root) => {
      fs.writeFileSync(path.join(root, "multi.txt"), "begin\nfoo\nbar\nend\nfoo bar\n", "utf8");
      await withCodeModeHost(root, async (call) => {
        const res = await call(`return await tools.grep({ pattern: "foo\\\\s+bar", multiline: true, contextLines: 1, maxMatchesPerFile: 1 });`);
        expect(res.isError).toBe(false);
        expect(res.payload.result.matches).toEqual([
          { path: "multi.txt", line: 2, text: "foo\nbar", before: ["begin"], after: ["end"] },
        ]);
        expect(res.payload.result.skippedFiles).toBe(0);
        const filesOnly = await call(`return await tools.grep({ pattern: "foo\\\\s+bar", multiline: true, filesOnly: true });`);
        expect(filesOnly.isError).toBe(false);
        expect(filesOnly.payload.result.files).toEqual([{ path: "multi.txt", count: 2 }]);
        expect(filesOnly.payload.result.skippedFiles).toBe(0);
      });
    });
  });

  test("fetch validates methods, body, headers, redirect mode, and blocks private addresses", async () => {
    const limits = { maxFileBytes: 1024, maxOutputBytes: 1024, maxToolCalls: 4, timeoutMs: 5_000 };
    const fetchError = async (url: unknown, init: unknown): Promise<Error | undefined> => {
      try {
        await fetchTool(url as any, init as any, limits as any);
        return undefined;
      } catch (error) {
        return error as Error;
      }
    };
    const methodError = await fetchError("https://example.com", { method: "POST" });
    expect(methodError).toBeInstanceOf(TypeError);
    expect(methodError?.message).toContain("only supports GET and HEAD");
    const putError = await fetchError("https://example.com", { method: "PUT" });
    expect(putError).toBeInstanceOf(TypeError);
    expect(putError?.message).toContain("only supports GET and HEAD");
    const bodyError = await fetchError("https://example.com", { body: "payload" });
    expect(bodyError).toBeInstanceOf(TypeError);
    expect(bodyError?.message).toContain("does not support a request body");
    for (const header of ["Host", "Authorization", "Proxy-Authorization", "Cookie", "Connection", "Content-Length", "Transfer-Encoding", "Upgrade", "TE"]) {
      const headerError = await fetchError("https://example.com", { headers: { [header]: "blocked" } });
      expect(headerError).toBeInstanceOf(TypeError);
      expect(headerError?.message).toContain("does not allow");
    }
    const headerValueError = await fetchError("https://example.com", { headers: { "X-Number": 5 } });
    expect(headerValueError).toBeInstanceOf(TypeError);
    const redirectError = await fetchError("https://example.com", { redirect: "sometimes" });
    expect(redirectError).toBeInstanceOf(TypeError);
    expect(redirectError?.message).toContain("redirect");
    const initError = await fetchError("https://example.com", "bad-init");
    expect(initError).toBeInstanceOf(TypeError);
    expect(initError?.message).toContain("plain object");
    const urlError = await fetchError(123, undefined);
    expect(urlError).toBeInstanceOf(TypeError);
    expect(urlError?.message).toContain("non-empty string");
    const privateError = await fetchError("http://127.0.0.1:9/", undefined);
    expect(privateError?.message).toContain("blocked a private address");
    const localError = await fetchError("http://localhost:9/", undefined);
    expect(localError?.message).toContain("blocked a local or private host");
  });

  test("requestPinnedTarget supports GET and HEAD while keeping Host authoritative", async () => {
    const seen: Array<{ readonly method?: string; readonly host?: string; readonly marker?: string }> = [];
    const server = http.createServer((req, res) => {
      seen.push({ method: req.method, host: req.headers.host, marker: typeof req.headers["x-marker"] === "string" ? req.headers["x-marker"] : undefined });
      res.writeHead(200, { "Content-Type": "text/plain", "X-Reply": "ok" });
      if (req.method === "HEAD") res.end(); else res.end("hello");
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    try {
      const address = server.address() as { readonly port: number };
      const expectedHost = "127.0.0.1:" + address.port;
      const target = { url: new URL("http://127.0.0.1:" + address.port + "/path?x=1"), hostname: "127.0.0.1", address: "127.0.0.1", family: 4 };
      const headRes = await requestPinnedTarget(target as any, { Host: "evil.example", "X-Marker": "head" }, undefined, "HEAD");
      expect(headRes.statusCode).toBe(200);
      expect(headRes.headers["x-reply"]).toBe("ok");
      headRes.resume();
      const getRes = await requestPinnedTarget(target as any, { "X-Marker": "get" }, undefined, "GET");
      let body = "";
      for await (const chunk of getRes) body += String(chunk);
      expect(body).toBe("hello");
      expect(seen[0]).toMatchObject({ method: "HEAD", host: expectedHost, marker: "head" });
      expect(seen[1]).toMatchObject({ method: "GET", host: expectedHost, marker: "get" });
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  test("read-only fetch global is exposed in Code Mode and enforces validation and SSRF blocking", async () => {
    await withTempDir("agy-cm2-fetch-", async (root) => {
      await withCodeModeHost(root, async (call) => {
        const ssrf = await call(`return await fetch("http://127.0.0.1:9/");`);
        expect(ssrf.isError).toBe(true);
        expect(ssrf.payload.error).toContain("blocked a private address");
        const post = await call(`return await fetch("https://example.com", { method: "POST" });`);
        expect(post.isError).toBe(true);
        expect(post.payload.error).toContain("only supports GET and HEAD");
      });
    });
  });

  test("search discovers built-in tools, ranks fields, and paginates with offset and limit", async () => {
    await withTempDir("agy-cm2-search-", async (root) => {
      await withCodeModeHost(root, async (call) => {
        const all = await call(`return await search({ namespace: "builtin" });`);
        expect(all.isError).toBe(false);
        expect(all.payload.result.map((item: any) => item.tool)).toEqual(["read", "glob", "grep", "webfetch", "fetch"]);
        expect(all.payload.result.every((item: any) => item.server === "builtin")).toBe(true);
        expect(all.payload.result[0].params).toHaveProperty("path");
        const ranked = await call(`return await search({ query: "fetch", namespace: "builtin" });`);
        expect(ranked.isError).toBe(false);
        expect(ranked.payload.result[0].tool).toBe("fetch");
        expect(ranked.payload.result.map((item: any) => item.tool)).toEqual(["fetch", "webfetch"]);
        const missing = await call(`return await search({ query: "zzzznotfound", namespace: "builtin" });`);
        expect(missing.payload.result).toEqual([]);
        const page1 = await call(`return await search({ namespace: "builtin", limit: 2, offset: 0 });`);
        const page2 = await call(`return await search({ namespace: "builtin", limit: 2, offset: 2 });`);
        const page3 = await call(`return await search({ namespace: "builtin", limit: 2, offset: 4 });`);
        const page4 = await call(`return await search({ namespace: "builtin", limit: 2, offset: 10 });`);
        expect(page1.payload.result.map((item: any) => item.tool)).toEqual(["read", "glob"]);
        expect(page2.payload.result.map((item: any) => item.tool)).toEqual(["grep", "webfetch"]);
        expect(page3.payload.result.map((item: any) => item.tool)).toEqual(["fetch"]);
        expect(page4.payload.result).toEqual([]);
      });
    });
  });

  test("Code Mode records inner tool calls in recentExecutions and reports completedCalls on failure", async () => {
    await withTempDir("agy-cm2-telemetry-", async (root) => {
      fs.writeFileSync(path.join(root, "sample.txt"), "hello\nworld", "utf8");
      const host = new CodeModeHost(root, { enabled: true }, () => []);
      try {
        const server = await host.buildMcpServer("sess-telemetry", root);
        expect(server).toBeDefined();
        const ok = await callCodeModeRpc(server!, "tools/call", {
          name: "execute",
          arguments: { code: `const read = await tools.read({ path: "sample.txt", lineNumbers: true }); const glob = await tools.glob({ pattern: "**/*.txt" }); const found = await search({ namespace: "builtin", limit: 1 }); return { content: read.content, files: glob.files, found: found.map((t) => t.tool) };` },
        });
        expect(ok.result.isError).not.toBe(true);
        const parsed = JSON.parse(ok.result.content[0].text).result;
        expect(parsed).toEqual({ content: "1: hello\n2: world", files: ["sample.txt"], found: ["read"] });
        const diagnostics = host.getDiagnostics();
        expect(diagnostics.activeCalls).toEqual([]);
        expect(diagnostics.recentExecutions.length).toBeGreaterThanOrEqual(1);
        const last = diagnostics.recentExecutions.at(-1)!;
        expect(last.sessionID).toBe("sess-telemetry");
        expect(last.ok).toBe(true);
        expect(last.startedAt).toBeLessThanOrEqual(last.finishedAt);
        expect(last.durationMs).toBe(last.finishedAt - last.startedAt);
        expect(last.error).toBeUndefined();
        expect(last.toolCalls.map((call) => call.tool)).toEqual(["read", "glob", "search"]);
        for (const call of last.toolCalls) {
          expect(call.status).toBe("completed");
          expect(typeof call.durationMs).toBe("number");
          expect(call.durationMs).toBeGreaterThanOrEqual(0);
        }
        expect(last.toolCalls[0].input).toEqual({ path: "sample.txt", lineNumbers: true });
        expect(last.toolCalls[1].input).toEqual({ pattern: "**/*.txt" });
        expect(last.toolCalls[2].input).toEqual({ namespace: "builtin", limit: 1 });

        const failing = await callCodeModeRpc(server!, "tools/call", {
          name: "execute",
          arguments: { code: `await tools.read({ path: "missing.txt" }); return 1;` },
        });
        expect(failing.result.isError).toBe(true);
        const failurePayload = JSON.parse(failing.result.content[0].text);
        expect(failurePayload.error).toContain("missing.txt");
        expect(Array.isArray(failurePayload.completedCalls)).toBe(true);
        expect(failurePayload.completedCalls).toHaveLength(1);
        expect(failurePayload.completedCalls[0]).toMatchObject({ tool: "read", status: "error", input: { path: "missing.txt" } });
        expect(typeof failurePayload.completedCalls[0].durationMs).toBe("number");
        const failedDiagnostics = host.getDiagnostics();
        expect(failedDiagnostics.activeCalls).toEqual([]);
        const failedExecution = failedDiagnostics.recentExecutions.at(-1)!;
        expect(failedExecution.ok).toBe(false);
        expect(failedExecution.error).toContain("missing.txt");
        expect(failedExecution.toolCalls).toHaveLength(1);
        expect(failedExecution.toolCalls[0].status).toBe("error");
      } finally {
        await host.dispose();
      }
    });
  });

  test("normalizeToolInput derives code mode descriptions from comments and referenced tools without overwriting existing ones", () => {
    const commentedCode = "// Inspect auth flow\nreturn await tools.read({ path: 'a.ts' });";
    const commented = normalizeToolInput({ code: commentedCode }, "code mode") as Record<string, unknown>;
    expect(commented.description).toBe("Inspect auth flow");
    expect(commented.code).toBe(commentedCode);

    const derived = normalizeToolInput(
      {
        code: "const a = await tools.read({ path: 'a' }); const b = await tools.grep({ pattern: 'x' }); const s = await search({ query: 'q' }); const f = await fetch('https://example.com');",
      },
      "code mode",
    ) as Record<string, unknown>;
    expect(derived.description).toBe("read + grep + search + fetch");

    const preserved = normalizeToolInput({ description: "Keep custom", code: "// Ignored\nreturn 1;" }, "code mode") as Record<string, unknown>;
    expect(preserved.description).toBe("Keep custom");
    expect(deriveCodeModeSummary("return 1;")).toBeUndefined();
  });

  test("formatCodeModeToolOutput unwraps success and error envelopes and scrubs secrets", () => {
    expect(formatCodeModeToolOutput(JSON.stringify({ result: { a: 1 }, logs: ["hi"] }))).toBe('{\n  "a": 1\n}\n\nLogs:\nhi');
    expect(formatCodeModeToolOutput(JSON.stringify({ result: "plain text" }))).toBe("plain text");
    expect(formatCodeModeToolOutput(JSON.stringify({ result: null, logs: ["only log"] }))).toBe("Logs:\nonly log");

    const envelope = {
      error: "boom",
      kind: "ToolFailure",
      location: { line: 2, column: 4 },
      suggestions: ["tools.read"],
      completedCalls: [{ tool: "glob", status: "completed", durationMs: 5 }],
      logs: ["step 1"],
    };
    expect(formatCodeModeToolOutput(JSON.stringify(envelope), true)).toBe(
      [
        "[ToolFailure] boom (line 2, col 4)",
        "Suggestions: tools.read",
        "",
        "Completed calls:",
        "- glob (completed, 5ms)",
        "",
        "Logs:",
        "step 1",
      ].join("\n"),
    );

    const scrubbed = formatCodeModeToolOutput(
      JSON.stringify({ error: "Authorization: Bearer sk-abcdefghijklmnop", kind: "ToolFailure" }),
      true,
    );
    expect(scrubbed).toContain("[ToolFailure] Authorization: [REDACTED]");
    expect(scrubbed).not.toContain("sk-abcdefghijklmnop");
    expect(formatCodeModeToolOutput("plain raw")).toBe("plain raw");
  });

  test("CodeModeHost initialize instructions match buildCodeModeInstructionBlock and tool definition documents v2 features", async () => {
    await withTempDir("agy-cm2-instr-", async (root) => {
      const host = new CodeModeHost(root, { enabled: true }, () => []);
      try {
        const server = await host.buildMcpServer("sess-instr", root);
        expect(server).toBeDefined();
        const init = await callCodeModeRpc(server!, "initialize", {});
        const expected = buildCodeModeInstructionBlock(host.getProxiedMcpNames(), host.getOpenCodeToolNames());
        expect(init.result.instructions).toBe(expected);
        expect(init.result.instructions).toContain("fetch(url, init?)");
        expect(init.result.instructions).toContain("offset?");
        const listed = await callCodeModeRpc(server!, "tools/list", {});
        const description = listed.result.tools[0].description as string;
        expect(description).toContain("final expression");
        expect(description).toContain("lineNumbers?");
        expect(description).toContain("multiline?");
        expect(description).toContain("skippedFiles");
        expect(description).toContain("fetch(url, init?)");
        expect(description).toContain("offset?");
        expect(description).toContain('format?: "markdown" | "text" | "raw" | "json"');
      } finally {
        await host.dispose();
      }
    });
  });
});

interface ReloadTestStorage {
  readonly data: Map<string, unknown>;
  get(key: string): Promise<unknown>;
  set(key: string, value: unknown): Promise<void>;
  remove(key: string): Promise<void>;
}

function createReloadTestStorage(): ReloadTestStorage {
  const data = new Map<string, unknown>();
  return {
    data,
    get: async (key) => data.get(key),
    set: async (key, value) => {
      data.set(key, value);
    },
    remove: async (key) => {
      data.delete(key);
    },
  };
}

function createReloadTestBridge(options: {
  readonly directory: string;
  readonly storage: ReloadTestStorage;
  readonly session: Record<string, unknown>;
  readonly resolveSessionProviderID?: (sessionID: string) => Promise<string | undefined>;
}): AgySessionBridge {
  const ctx = {
    location: { directory: options.directory, project: { id: "proj_reload" } },
    storage: options.storage,
    permission: { assert: async () => {} },
    provider: { reload: async () => {} },
    session: options.session,
  } as any;
  return new AgySessionBridge(ctx, options.directory, {
    disableHandover: true,
    codeMode: { enabled: false },
    skills: false,
    worktrees: false,
    ...(options.resolveSessionProviderID ? { resolveSessionProviderID: options.resolveSessionProviderID } : {}),
  } as any);
}

function markInterruptedTurn(bridge: AgySessionBridge, sessionID: string): void {
  const session = (bridge as any).getOrCreateSession(sessionID);
  session.activeTurn = {
    modelID: "gemini-3-pro-preview",
    partSeq: 0,
    activeNativeTools: new Map(),
    emittedStepCallIds: new Set(),
    pendingStepCallIds: new Set(),
    resolvedQuestionsByCallId: new Map(),
    resolvedQuestionQueue: [],
    hasStreamedContent: false,
  };
}

const RELOAD_RESUME_PROMPT = "[OpenCode plugin reloaded; continue from where you left off.]";
const delay = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

describe("AgySessionBridge reload auto-resume", () => {
  test("isolates interrupted turn records by location and leaves foreign records intact", async () => {
    await withTempDir("agy-reload-location-", async (root) => {
      const dirA = path.join(root, "a");
      const dirB = path.join(root, "b");
      fs.mkdirSync(dirA);
      fs.mkdirSync(dirB);
      const storage = createReloadTestStorage();
      const synthetic: any[] = [];
      const session = {
        get: async ({ sessionID }: any) => ({ id: sessionID, model: { providerID: "agy-client" } }),
        wait: async () => {},
        synthetic: async (input: any) => {
          synthetic.push(input);
        },
      };

      const owner = createReloadTestBridge({ directory: dirA, storage, session });
      markInterruptedTurn(owner, "ses_loc");
      await owner.disposeAll({ allowHandover: false });
      expect(storage.data.size).toBe(1);

      const foreign = createReloadTestBridge({ directory: dirB, storage, session });
      await foreign.resumeInterruptedTurns();
      expect(synthetic).toHaveLength(0);
      expect(storage.data.size).toBe(1);
      await foreign.disposeAll({ allowHandover: false });

      const ownerReloaded = createReloadTestBridge({ directory: dirA, storage, session });
      await ownerReloaded.resumeInterruptedTurns({ jitterMaxMs: 0 });
      expect(synthetic.map((input) => input.sessionID)).toEqual(["ses_loc"]);
      expect(storage.data.size).toBe(0);
      await ownerReloaded.disposeAll({ allowHandover: false });
    });
  });

  test("claims only matching sessions from a legacy unscoped interrupted-turns record", async () => {
    await withTempDir("agy-reload-legacy-", async (root) => {
      const dirA = path.join(root, "a");
      const dirB = path.join(root, "b");
      fs.mkdirSync(dirA);
      fs.mkdirSync(dirB);
      const storage = createReloadTestStorage();
      const legacyKey = "opencode-agy-client:interrupted-turns";
      storage.data.set(legacyKey, { savedAt: Date.now(), sessions: ["ses_legacy_a", "ses_legacy_b"] });
      const synthetic: any[] = [];
      const locations: Record<string, string> = { ses_legacy_a: dirA, ses_legacy_b: dirB };
      const session = {
        get: async ({ sessionID }: any) => ({
          id: sessionID, model: { providerID: "agy-client" }, location: { directory: locations[sessionID] },
        }),
        wait: async () => {},
        synthetic: async (input: any) => {
          synthetic.push(input);
        },
      };

      const bridgeA = createReloadTestBridge({ directory: dirA, storage, session });
      await bridgeA.resumeInterruptedTurns({ jitterMaxMs: 0 });
      expect(synthetic.map((input) => input.sessionID)).toEqual(["ses_legacy_a"]);
      expect(storage.data.get(legacyKey)).toEqual({ savedAt: expect.any(Number), sessions: ["ses_legacy_b"] });
      await bridgeA.disposeAll({ allowHandover: false });

      const bridgeB = createReloadTestBridge({ directory: dirB, storage, session });
      await bridgeB.resumeInterruptedTurns({ jitterMaxMs: 0 });
      expect(synthetic.map((input) => input.sessionID)).toEqual(["ses_legacy_a", "ses_legacy_b"]);
      expect(storage.data.has(legacyKey)).toBe(false);
      await bridgeB.disposeAll({ allowHandover: false });
    });
  });

  test("keeps the record when a second reload disposes during a pending settle wait", async () => {
    await withTempDir("agy-reload-rapid-", async (root) => {
      const directory = path.join(root, "loc");
      fs.mkdirSync(directory);
      const storage = createReloadTestStorage();
      const synthetic: any[] = [];
      let blockWait = true;
      let signalWaitStarted: () => void = () => {};
      const waitStarted = new Promise<void>((resolve) => {
        signalWaitStarted = resolve;
      });
      const session = {
        get: async ({ sessionID }: any) => ({ id: sessionID, model: { providerID: "agy-client" } }),
        wait: async () => {
          if (!blockWait) return;
          signalWaitStarted();
          await new Promise<void>(() => {});
        },
        synthetic: async (input: any) => {
          synthetic.push(input);
        },
      };

      const owner = createReloadTestBridge({ directory, storage, session });
      markInterruptedTurn(owner, "ses_rapid");
      await owner.disposeAll({ allowHandover: false });

      const reloading = createReloadTestBridge({ directory, storage, session });
      const resume = reloading.resumeInterruptedTurns({ jitterMaxMs: 0 });
      await Promise.race([waitStarted, delay(50)]);
      await reloading.disposeAll({ allowHandover: false });
      await resume;
      expect(synthetic).toHaveLength(0);
      expect(storage.data.size).toBe(1);

      blockWait = false;
      const third = createReloadTestBridge({ directory, storage, session });
      await third.resumeInterruptedTurns({ jitterMaxMs: 0 });
      expect(synthetic.map((input) => input.sessionID)).toEqual(["ses_rapid"]);
      expect(storage.data.size).toBe(0);
      await third.disposeAll({ allowHandover: false });
    });
  });

  test("waits for the session to settle before queueing the synthetic resume", async () => {
    await withTempDir("agy-reload-order-", async (root) => {
      const directory = path.join(root, "loc");
      fs.mkdirSync(directory);
      const storage = createReloadTestStorage();
      const events: string[] = [];
      const synthetic: any[] = [];
      const session = {
        get: async ({ sessionID }: any) => ({ id: sessionID, model: { providerID: "agy-client" } }),
        wait: async () => {
          await delay(5);
          events.push("wait:resolved");
        },
        synthetic: async (input: any) => {
          events.push(`synthetic:${input.delivery ?? "none"}`);
          synthetic.push(input);
        },
      };

      const owner = createReloadTestBridge({ directory, storage, session });
      markInterruptedTurn(owner, "ses_idle");
      await owner.disposeAll({ allowHandover: false });

      const reloading = createReloadTestBridge({ directory, storage, session });
      await reloading.resumeInterruptedTurns({ jitterMaxMs: 0 });
      expect(events).toEqual(["wait:resolved", "synthetic:queue"]);
      expect(synthetic[0]).toEqual({
        sessionID: "ses_idle",
        text: RELOAD_RESUME_PROMPT,
        description: "opencode-agy-client reload resume",
        delivery: "queue",
        resume: true,
      });
      expect(storage.data.size).toBe(0);
      await reloading.disposeAll({ allowHandover: false });
    });
  });

  test("retries a transient synthetic failure and clears the record on success", async () => {
    await withTempDir("agy-reload-retry-", async (root) => {
      const directory = path.join(root, "loc");
      fs.mkdirSync(directory);
      const storage = createReloadTestStorage();
      const synthetic: any[] = [];
      let attempts = 0;
      const session = {
        get: async ({ sessionID }: any) => ({ id: sessionID, model: { providerID: "agy-client" } }),
        wait: async () => {},
        synthetic: async (input: any) => {
          attempts += 1;
          if (attempts === 1) throw new Error("transient delivery failure");
          synthetic.push(input);
        },
      };

      const owner = createReloadTestBridge({ directory, storage, session });
      markInterruptedTurn(owner, "ses_retry");
      await owner.disposeAll({ allowHandover: false });

      const reloading = createReloadTestBridge({ directory, storage, session });
      await reloading.resumeInterruptedTurns({ retryDelaysMs: [5], jitterMaxMs: 0 });
      expect(attempts).toBe(2);
      expect(synthetic.map((input) => input.sessionID)).toEqual(["ses_retry"]);
      expect(storage.data.size).toBe(0);
      expect(reloading.getStartupWarnings()).toHaveLength(0);
      await reloading.disposeAll({ allowHandover: false });
    });
  });

  test("records a startup warning and clears the record when retries are exhausted", async () => {
    await withTempDir("agy-reload-exhausted-", async (root) => {
      const directory = path.join(root, "loc");
      fs.mkdirSync(directory);
      const storage = createReloadTestStorage();
      let attempts = 0;
      const session = {
        get: async ({ sessionID }: any) => ({ id: sessionID, model: { providerID: "agy-client" } }),
        wait: async () => {},
        synthetic: async () => {
          attempts += 1;
          throw new Error("permanent delivery failure");
        },
      };

      const owner = createReloadTestBridge({ directory, storage, session });
      markInterruptedTurn(owner, "ses_exhaust");
      await owner.disposeAll({ allowHandover: false });

      const reloading = createReloadTestBridge({ directory, storage, session });
      await reloading.resumeInterruptedTurns({ retryDelaysMs: [1, 1], jitterMaxMs: 0 });
      expect(attempts).toBe(3);
      const warnings = reloading.getStartupWarnings();
      expect(warnings).toHaveLength(1);
      expect(warnings[0].category).toBe("reload resume");
      expect(warnings[0].message).toContain("ses_exhaust");
      expect(warnings[0].message).toContain("permanent delivery failure");
      expect(storage.data.size).toBe(0);
      expect(reloading.getStatusSummary()).toContain("reload resume");
      await reloading.disposeAll({ allowHandover: false });
    });
  });

  test("resumes an agent-inherited agy-client session that has no model field", async () => {
    await withTempDir("agy-reload-agent-", async (root) => {
      const directory = path.join(root, "loc");
      fs.mkdirSync(directory);
      const storage = createReloadTestStorage();
      const synthetic: any[] = [];
      const resolved: string[] = [];
      const session = {
        get: async ({ sessionID }: any) => ({ id: sessionID, agent: "build" }),
        wait: async () => {},
        synthetic: async (input: any) => {
          synthetic.push(input);
        },
      };

      const owner = createReloadTestBridge({ directory, storage, session });
      markInterruptedTurn(owner, "ses_agent");
      await owner.disposeAll({ allowHandover: false });

      const reloading = createReloadTestBridge({
        directory,
        storage,
        session,
        resolveSessionProviderID: async (sessionID) => {
          resolved.push(sessionID);
          return "agy-client";
        },
      });
      await reloading.resumeInterruptedTurns({ retryDelaysMs: [], jitterMaxMs: 0 });
      expect(resolved).toEqual(["ses_agent"]);
      expect(synthetic.map((input) => input.sessionID)).toEqual(["ses_agent"]);
      expect(storage.data.size).toBe(0);
      await reloading.disposeAll({ allowHandover: false });
    });
  });
});

describe("ACP MCP server hash-suffix normalization and reload handover", () => {
    test("strips 8-hex disambiguation suffixes from plugin MCP tool names and preserves third-party names", () => {
      expect(
        unwrapLazyMcpToolCall("call_mcp_tool", {
          ServerName: "code_f5437ac6",
          ToolName: "execute",
          Arguments: { code: "return 1;" },
        }),
      ).toEqual({
        effectiveName: "mcp_code_execute",
        effectiveInput: { code: "return 1;" },
        unwrapped: true,
      });
      expect(
        unwrapLazyMcpToolCall("call_mcp_tool", {
          ServerName: "opencode-subagent_ddd60268",
          ToolName: "run",
          Arguments: { agent: "explore" },
        }).effectiveName,
      ).toBe("mcp_opencode-subagent_run");
      expect(
        unwrapLazyMcpToolCall("call_mcp_tool", {
          ServerName: "opencode-skill_9a5aebfa",
          ToolName: "load",
          Arguments: { id: "commit" },
        }).effectiveName,
      ).toBe("mcp_opencode-skill_load");
      expect(
        unwrapLazyMcpToolCall("call_mcp_tool", {
          ServerName: "opencode-worktree_31d11329",
          ToolName: "worktree_create",
          Arguments: { name: "feat" },
        }).effectiveName,
      ).toBe("mcp_opencode-worktree_worktree_create");
      expect(
        unwrapLazyMcpToolCall("call_mcp_tool", {
          ServerName: "custom_deadbeef",
          ToolName: "query",
          Arguments: {},
        }).effectiveName,
      ).toBe("mcp_custom_deadbeef_query");

      expect(normalizeToolDisplayName("mcp_code_f5437ac6_execute")).toBe("code mode");
      expect(normalizeToolDisplayName("mcp_opencode-subagent_ddd60268_run")).toBe("subagent");
      expect(normalizeToolDisplayName("mcp_opencode-subagent_40ef021d_cancel")).toBe("subagent cancel");
      expect(normalizeToolDisplayName("mcp_opencode-skill_9a5aebfa_load")).toBe("skill");
      expect(normalizeToolDisplayName("mcp_opencode-skill_af993202_list")).toBe("skill list");
      expect(normalizeToolDisplayName("mcp_opencode-worktree_31d11329_worktree_create")).toBe("worktree create");
      expect(normalizeToolDisplayName("mcp_opencode-worktree_7638040d_worktree_list")).toBe("worktree list");
      expect(normalizeToolDisplayName("mcp_opencode-worktree_7638040d_worktree_remove")).toBe("worktree remove");
      expect(normalizeToolDisplayName("mcp_opencode-worktree_7638040d_session_move")).toBe("session move");

      expect(isOpenCodeSkillToolName("mcp_opencode-skill_9a5aebfa_load")).toBe(true);
      expect(isOpenCodeWorktreeToolName("mcp_opencode-worktree_31d11329_worktree_create")).toBe(true);
      expect(isBlockedSubagentName("run", "opencode-subagent_ddd60268")).toBe(true);
      expect(isBlockedSubagentName("opencode-subagent_ddd60268")).toBe(true);
      expect(isBlockedSubagentName("worktree_remove", "opencode-worktree_31d11329")).toBe(true);

      expect(
        deriveToolTitle(
          {
            sessionUpdate: "tool_call",
            title: "mcp_code_f5437ac6_execute",
            rawInput: { code: "return await tools.read({ path: 'README.md' });" },
          } as any,
          "code mode",
          true,
        ),
      ).toBe("read");
    });

    test("maps suffixed Code Mode, skill, and worktree permission requests to canonical actions and omits Code Mode script", async () => {
      const asserted: any[] = [];
      const directory = process.cwd();
      const bridge = new AgySessionBridge(
        {
          location: { directory, project: { id: "proj_perm" } },
          storage: createReloadTestStorage(),
          permission: {
            assert: async (req: any) => {
              asserted.push(req);
            },
          },
          provider: { reload: async () => {} },
          session: { get: async () => ({ data: { id: "ses_perm" } }) },
        } as any,
        directory,
        { disableHandover: true, codeMode: { enabled: false }, skills: false, worktrees: false },
      );

      try {
        const s = (bridge as any).getOrCreateSession("ses_perm");
        s.cwd = directory;
        s.agent = "build";
        s.acpSessionId = "acp-1";
        const permOpts = [{ optionId: "allow_once", kind: "allow_once", name: "Allow" }];

        await (bridge as any).handlePermissionRequest(s, {
          sessionId: "acp-1",
          options: permOpts,
          toolCall: {
            toolCallId: "c1",
            name: "call_mcp_tool",
            title: "Run call_mcp_tool",
            rawInput: {
              ServerName: "code_f5437ac6",
              ToolName: "execute",
              Arguments: { code: "return tools.read({ path: 'secret.txt' });" },
            },
          },
        });
        await (bridge as any).handlePermissionRequest(s, {
          sessionId: "acp-1",
          options: permOpts,
          toolCall: {
            toolCallId: "c2",
            name: "call_mcp_tool",
            title: "Run call_mcp_tool",
            rawInput: {
              ServerName: "opencode-skill_9a5aebfa",
              ToolName: "load",
              Arguments: { id: "commit" },
            },
          },
        });
        await (bridge as any).handlePermissionRequest(s, {
          sessionId: "acp-1",
          options: permOpts,
          toolCall: {
            toolCallId: "c3",
            name: "call_mcp_tool",
            title: "Run call_mcp_tool",
            rawInput: {
              ServerName: "opencode-worktree_31d11329",
              ToolName: "worktree_create",
              Arguments: { name: "feat-hash" },
            },
          },
        });

        expect(asserted[0].action).toBe("antigravity.opencode_execute");
        expect(asserted[0].save).toEqual([directory]);
        expect(asserted[0].metadata.rawInput).toBeUndefined();
        expect(asserted[0].metadata.readOnly).toBe(true);
        expect(asserted[1].action).toBe("skill");
        expect(asserted[1].resources).toEqual(["commit"]);
        expect(asserted[1].save).toEqual(["commit"]);
        expect(asserted[2].action).toBe("antigravity.opencode_worktree");
        expect(asserted[2].resources).toEqual(["feat-hash"]);
        expect(asserted[2].save).toBeUndefined();
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });

    test("cold-spawns agy acp on reload when plugin-hosted loopback MCP servers rotate and still resumes saved session ID", async () => {
      await clearReloadHandoverRegistry();
      const directory = process.cwd();
      const storage = createReloadTestStorage();
      const procs: Array<{ id: number; disposed: boolean; resumedIds: string[] }> = [];
      let nextProcId = 0;

      const makeProc = (options: any): any => {
        const id = ++nextProcId;
        const handlers = { onUpdate: options?.onUpdate, onExit: options?.onExit };
        const rec = { id, disposed: false, resumedIds: [] as string[] };
        procs.push(rec);
        const proc: any = {
          id,
          isClosed: false,
          agentVersion: "1.6.0",
          supportsEmbeddedContext: () => true,
          supportsImage: () => true,
          supportsResumeSession: () => true,
          supportsForkSession: () => true,
          supportsCloseSession: () => true,
          initialize: async () => ({ agentInfo: { version: "1.6.0" } }),
          authenticateIfConfigured: async () => false,
          withAuthRetry: async <T,>(fn: () => Promise<T>) => await fn(),
          newSession: async () => ({ sessionId: `acp-${id}`, models: { currentModelId: "gemini-4-neon" } }),
          resumeSession: async (sid: string) => {
            rec.resumedIds.push(sid);
            return { sessionId: sid, models: { currentModelId: "gemini-4-neon" } };
          },
          setConfigOption: async () => ({ configOptions: [] }),
          setModel: async () => ({}),
          prompt: async () => {
            handlers.onUpdate?.("acp-1", { sessionUpdate: "agent_message_chunk", content: { type: "text", text: "ok" } });
            return { stopReason: "end_turn" };
          },
          notifyCancel: () => {},
          closeSession: async () => {},
          rebindHandlers: (next: any) => Object.assign(handlers, next),
          setMcpServers: () => {},
          dispose: async () => {
            if (rec.disposed) return;
            rec.disposed = true;
            proc.isClosed = true;
            handlers.onExit?.(0, null, "");
          },
        };
        return proc;
      };

      const makeBridge = (port: number, token: string) =>
        new AgySessionBridge(
          {
            location: { directory, project: { id: "proj_handover" } },
            storage,
            permission: { assert: async () => {} },
            provider: { reload: async () => {} },
            session: { get: async ({ sessionID }: any) => ({ id: sessionID, location: { directory } }) },
          } as any,
          directory,
          {
            codeMode: { enabled: false },
            skills: false,
            worktrees: false,
            subagentBroker: {
              isEnabled: true,
              hasActiveRuns: () => false,
              buildMcpServer: async () => ({
                type: "http",
                name: "opencode-subagent",
                url: `http://127.0.0.1:${port}/mcp`,
                headers: [{ name: "Authorization", value: `Bearer ${token}` }],
              }),
              revokeSession: async () => {},
            } as any,
            createProc: makeProc,
          },
        );

      const runTurn = async (bridge: AgySessionBridge, historyTurns: number) => {
        const prompt: any[] = [];
        for (let i = 0; i < historyTurns; i++) {
          prompt.push({ role: "user", content: [{ type: "text", text: `turn-${i}` }] });
          prompt.push({ role: "assistant", content: [{ type: "text", text: "ok" }] });
        }
        prompt.push({ role: "user", content: [{ type: "text", text: `turn-${historyTurns}` }] });
        const model = bridge.createLanguageModel("gemini-4-neon");
        const { stream } = await model.doStream({
          prompt,
          headers: { "x-opencode-session-id": "ses_rot", "x-opencode-request-kind": "primary", "x-opencode-agent": "build" },
        } as any);
        const reader = stream.getReader();
        for (;;) {
          const { done } = await reader.read();
          if (done) break;
        }
      };

      const b1 = makeBridge(41001, "tok-1");
      let b2: AgySessionBridge | undefined;
      try {
        await runTurn(b1, 0);
        expect(procs.length).toBe(1);
        await b1.disposeAll({ allowHandover: true });
        expect(procs[0].disposed).toBe(true);

        b2 = makeBridge(41002, "tok-2");
        await runTurn(b2, 1);
        expect(procs.length).toBe(2);
        expect(procs[1].resumedIds).toEqual(["acp-1"]);
      } finally {
        await b2?.disposeAll({ allowHandover: false }).catch(() => {});
        await clearReloadHandoverRegistry();
      }
    });

    test("cold-spawns agy acp when forwarded MCP config changes across handover, and reuses proc when unchanged", async () => {
      await clearReloadHandoverRegistry();
      const directory = process.cwd();
      const storage = createReloadTestStorage();
      const procs: Array<{ id: number; disposed: boolean; resumedIds: string[] }> = [];
      let nextProcId = 0;

      const makeProc = (options: any): any => {
        const id = ++nextProcId;
        const handlers = { onUpdate: options?.onUpdate, onExit: options?.onExit };
        const rec = { id, disposed: false, resumedIds: [] as string[] };
        procs.push(rec);
        const proc: any = {
          id,
          isClosed: false,
          agentVersion: "1.6.0",
          supportsEmbeddedContext: () => true,
          supportsImage: () => true,
          supportsResumeSession: () => true,
          supportsForkSession: () => true,
          supportsCloseSession: () => true,
          initialize: async () => ({ agentInfo: { version: "1.6.0" } }),
          authenticateIfConfigured: async () => false,
          withAuthRetry: async <T,>(fn: () => Promise<T>) => await fn(),
          newSession: async () => ({ sessionId: `acp-${id}`, models: { currentModelId: "gemini-4-neon" } }),
          resumeSession: async (sid: string) => {
            rec.resumedIds.push(sid);
            return { sessionId: sid, models: { currentModelId: "gemini-4-neon" } };
          },
          setConfigOption: async () => ({ configOptions: [] }),
          setModel: async () => ({}),
          prompt: async () => {
            handlers.onUpdate?.("acp-1", { sessionUpdate: "agent_message_chunk", content: { type: "text", text: "ok" } });
            return { stopReason: "end_turn" };
          },
          notifyCancel: () => {},
          closeSession: async () => {},
          rebindHandlers: (next: any) => Object.assign(handlers, next),
          setMcpServers: () => {},
          dispose: async () => {
            if (rec.disposed) return;
            rec.disposed = true;
            proc.isClosed = true;
            handlers.onExit?.(0, null, "");
          },
        };
        return proc;
      };

      const makeBridge = (argVersion: string) =>
        new AgySessionBridge(
          {
            location: { directory, project: { id: "proj_handover_fwd" } },
            storage,
            permission: { assert: async () => {} },
            provider: { reload: async () => {} },
            session: { get: async ({ sessionID }: any) => ({ id: sessionID, location: { directory } }) },
          } as any,
          directory,
          {
            codeMode: { enabled: false },
            skills: false,
            worktrees: false,
            mcpForward: { enabled: true, allow: ["browse"], deny: [] },
            getOpenCodeMcpServers: () =>
              new Map([["browse", { type: "local", command: ["node", "browse.mjs", argVersion] }]]),
            createProc: makeProc,
          },
        );

      const runTurn = async (bridge: AgySessionBridge, historyTurns: number) => {
        const prompt: any[] = [];
        for (let i = 0; i < historyTurns; i++) {
          prompt.push({ role: "user", content: [{ type: "text", text: `turn-${i}` }] });
          prompt.push({ role: "assistant", content: [{ type: "text", text: "ok" }] });
        }
        prompt.push({ role: "user", content: [{ type: "text", text: `turn-${historyTurns}` }] });
        const model = bridge.createLanguageModel("gemini-4-neon");
        const { stream } = await model.doStream({
          prompt,
          headers: { "x-opencode-session-id": "ses_fwd", "x-opencode-request-kind": "primary", "x-opencode-agent": "build" },
        } as any);
        const reader = stream.getReader();
        for (;;) {
          const { done } = await reader.read();
          if (done) break;
        }
      };

      const b1 = makeBridge("--v1");
      let b2: AgySessionBridge | undefined;
      let b3: AgySessionBridge | undefined;
      try {
        await runTurn(b1, 0);
        expect(procs.length).toBe(1);
        await b1.disposeAll({ allowHandover: true });
        expect(procs[0].disposed).toBe(false);

        // Unchanged forwarded MCP config reuses parked proc 1.
        b2 = makeBridge("--v1");
        await runTurn(b2, 1);
        expect(procs.length).toBe(1);
        expect(procs[0].resumedIds).toEqual(["acp-1"]);
        await b2.disposeAll({ allowHandover: true });
        expect(procs[0].disposed).toBe(false);

        // Changed forwarded MCP config discards parked proc 1 and cold-spawns proc 2.
        b3 = makeBridge("--v2");
        await runTurn(b3, 2);
        expect(procs[0].disposed).toBe(true);
        expect(procs.length).toBe(2);
        expect(procs[1].resumedIds).toEqual(["acp-1"]);
      } finally {
        await b3?.disposeAll({ allowHandover: false }).catch(() => {});
        await clearReloadHandoverRegistry();
      }
    });
});

describe("extractOpenCodeInstructions filtering and deduplication", () => {
  test("skips core/codemode-agents and core/secrets while preserving non-core and allowed core entries", () => {
    const system = [
      { text: "base harness prompt" },
      {
        metadata: {
          experimental: {
            instructions: [
              { key: "core/date", text: "Today is 2026-12-12" },
              { key: "core/codemode", text: "Code Mode catalog" },
              { key: "core/codemode-agents", text: "## llm() in Code Mode\nUse await llm(...)" },
              { key: "core/secrets", text: "<env-secrets>\n  - MY_SECRET (project)\n</env-secrets>" },
              { key: "core/reference-guidance", text: "Project reference: docs/arch.md" },
              { key: "plugin/custom", text: "Custom plugin note" },
            ],
          },
        },
      },
    ];

    const extracted = extractOpenCodeInstructions(system);
    expect(extracted).toBe("Custom plugin note\n\nProject reference: docs/arch.md");
    expect(extracted).not.toContain("llm()");
    expect(extracted).not.toContain("MY_SECRET");
  });

  test("deduplicates workspace, ancestor, always-on rules, global, and symlinked native Antigravity rules while keeping OpenCode-only files", async () => {
    await withTempDir("agy-instr-dedup-", (root) => {
      const repoRoot = path.join(root, "repo");
      const subDir = path.join(repoRoot, "packages", "app");
      const homeDir = path.join(root, "home");
      fs.mkdirSync(path.join(repoRoot, ".git"), { recursive: true });
      fs.mkdirSync(subDir, { recursive: true });
      fs.mkdirSync(path.join(repoRoot, ".agents", "rules"), { recursive: true });
      fs.mkdirSync(path.join(homeDir, ".gemini", "config", "rules"), { recursive: true });
      fs.mkdirSync(path.join(homeDir, ".config", "opencode"), { recursive: true });

      const rootAgents = path.join(repoRoot, "AGENTS.md");
      const subAgents = path.join(subDir, "AGENTS.md");
      const alwaysOnRule = path.join(repoRoot, ".agents", "rules", "always.md");
      const manualRule = path.join(repoRoot, ".agents", "rules", "manual.md");
      const globalAgents = path.join(homeDir, ".gemini", "AGENTS.md");
      const claudeMd = path.join(repoRoot, "CLAUDE.md");
      const customRule = path.join(subDir, "custom-opencode.md");
      const linkedGeminiDir = path.join(homeDir, ".config", "opencode", "linked-gemini");

      fs.writeFileSync(rootAgents, "root agents rule", "utf8");
      fs.writeFileSync(subAgents, "sub agents rule", "utf8");
      fs.writeFileSync(alwaysOnRule, "---\ntrigger: always_on\n---\nAlways active rule", "utf8");
      fs.writeFileSync(manualRule, "---\ntrigger: manual\n---\nManual checklist rule", "utf8");
      fs.writeFileSync(globalAgents, "global gemini rule", "utf8");
      fs.writeFileSync(claudeMd, "claude-only rule", "utf8");
      fs.writeFileSync(customRule, "custom opencode rule", "utf8");
      fs.symlinkSync(path.join(homeDir, ".gemini"), linkedGeminiDir, process.platform === "win32" ? "junction" : "dir");
      const linkedGlobalAgents = path.join(linkedGeminiDir, "AGENTS.md");

      const nativePaths = collectAntigravityNativeRulePaths({ cwd: subDir, homeDir });
      expect(nativePaths.size).toBeGreaterThanOrEqual(4);

      const coreInstructionsText = [
        `Instructions from: ${rootAgents.replace(/\\/g, "/")}\nroot agents rule`,
        `Instructions from: ${alwaysOnRule}\nAlways active rule`,
        `Instructions from: ${manualRule}\nManual checklist rule`,
        `Instructions from: ${linkedGlobalAgents}\nglobal gemini rule`,
        `Instructions from: ${claudeMd}\nclaude-only rule`,
        `Instructions from: custom-opencode.md\ncustom opencode rule`,
      ].join("\n\n");

      const cwdInstructionsText = `Instructions from: AGENTS.md\nsub agents rule`;

      const system = [
        { text: "base" },
        {
          metadata: {
            experimental: {
              instructions: [
                { key: "core/instructions", text: coreInstructionsText },
                { key: "core/cwd-instructions", text: cwdInstructionsText },
              ],
            },
          },
        },
      ];

      const extracted = extractOpenCodeInstructions(system, { cwd: subDir, homeDir });
      expect(extracted).toBeDefined();
      expect(extracted).not.toContain("root agents rule");
      expect(extracted).not.toContain("sub agents rule");
      expect(extracted).not.toContain("Always active rule");
      expect(extracted).not.toContain("global gemini rule");
      expect(extracted).toContain("Manual checklist rule");
      expect(extracted).toContain("claude-only rule");
      expect(extracted).toContain("custom opencode rule");
    });
  });

  test("returns undefined when every core/instructions file is natively loaded by Antigravity", async () => {
    await withTempDir("agy-instr-empty-", (root) => {
      const repoRoot = path.join(root, "repo");
      const homeDir = path.join(root, "home");
      fs.mkdirSync(path.join(repoRoot, ".git"), { recursive: true });
      fs.mkdirSync(homeDir, { recursive: true });
      const rootAgents = path.join(repoRoot, "AGENTS.md");
      fs.writeFileSync(rootAgents, "only native rule", "utf8");

      const system = [
        { text: "base" },
        {
          metadata: {
            experimental: {
              instructions: [
                { key: "core/instructions", text: `Instructions from: ${rootAgents}\nonly native rule` },
                { key: "core/codemode-agents", text: "## llm() in Code Mode" },
                { key: "core/secrets", text: "<env-secrets>\n  - TOKEN (global)\n</env-secrets>" },
              ],
            },
          },
        },
      ];

      expect(extractOpenCodeInstructions(system, { cwd: repoRoot, homeDir })).toBeUndefined();
    });
  });

  test("does not walk above cwd when no .git repository ancestor exists", async () => {
    await withTempDir("agy-instr-nogit-", (root) => {
      const parentDir = path.join(root, "parent");
      const childDir = path.join(parentDir, "child");
      const homeDir = path.join(root, "home");
      fs.mkdirSync(childDir, { recursive: true });
      fs.mkdirSync(homeDir, { recursive: true });
      const parentAgents = path.join(parentDir, "AGENTS.md");
      const childAgents = path.join(childDir, "AGENTS.md");
      fs.writeFileSync(parentAgents, "parent rule outside git", "utf8");
      fs.writeFileSync(childAgents, "child rule", "utf8");

      const system = [
        { text: "base" },
        {
          metadata: {
            experimental: {
              instructions: [
                {
                  key: "core/instructions",
                  text: [
                    `Instructions from: ${parentAgents}\nparent rule outside git`,
                    `Instructions from: ${childAgents}\nchild rule`,
                  ].join("\n\n"),
                },
              ],
            },
          },
        },
      ];

      const extracted = extractOpenCodeInstructions(system, { cwd: childDir, homeDir });
      expect(extracted).toContain("parent rule outside git");
      expect(extracted).not.toContain("child rule");
    });
  });
});

describe("status formatting and diagnostics", () => {
  const sampleSnapshot: AgyStatusSnapshot = {
    pluginVersion: "0.6.1",
    agyVersion: "1.5.29",
    agyBinaryPath: "C:\\tools\\agy.exe",
    nativeCommandCount: 9,
    auth: {
      method: "oauth-personal",
      source: "connection",
      connectionLabel: "Google login",
      warning: "Check account policy",
    },
    sessions: {
      tracked: 2,
      liveProcesses: 1,
      activeTurns: 1,
      maxConcurrentTurns: 3,
      queuedTurns: 1,
    },
    catalog: {
      total: 8,
      deprecated: 1,
    },
    cachedQuota: {
      buckets: [
        { group: "Gemini 3 Pro", window: "5 Hour Remaining", percentRemaining: 100 },
        { group: "Gemini 3 Flash", window: "Weekly Remaining", percentRemaining: 92 },
        { group: "Claude / GPT", window: "5 Hour Remaining", percentRemaining: 80 },
      ],
      ageMs: 125_000,
    },
    bridges: {
      codeMode: {
        state: "enabled",
        openCodeTools: ["models", "worktree_list", "websearch"],
        proxiedMcps: ["context7"],
        connectedMcps: ["context7"],
        activeExecutions: 0,
        workerNode: "C:\\Program Files\\nodejs\\node.exe",
        workerPath: "C:\\plugin\\src\\code-mode-mcp.mjs",
      },
      skills: { state: "enabled", activeSessions: 1 },
      worktrees: { state: "enabled", tools: ["worktree_list", "worktree_create"], activeSessions: 1 },
      subagents: {
        state: "ready",
        serverName: "opencode-subagent",
        activeRuns: 0,
        maxOutputBytes: 65536,
        modelResolution: "override > agent.model > OpenCode default (non-agy-client)",
      },
      forwardedMcp: [],
      quotaBridge: { enabled: true, active: true, url: "http://127.0.0.1:47921/quota", fallback: true },
    },
    session: {
      sessionID: "ses_abc123456789",
      agent: "build",
      modelId: "gemini-4-hydrogen-low",
      busy: false,
      liveProcess: true,
      acpSessionId: "acp_1234567890abcdef123456",
      idleMs: 180_000,
      cwd: "D:\\work\\repo",
      revertStaged: true,
      lastError: "transient network error",
      skills: { state: "attached", count: 3 },
      contextUsed: 24100,
      contextSize: 1048576,
      stepsSummary: "2/4 · Run tests",
      permissionWaits: [{ tool: "shell", durationText: "1.2s", outcome: "approved" }],
    },
    warnings: [{ category: "quota bridge", message: "fallback port in use" }],
    cooldowns: [{ bucket: "global", remainingSec: 42, reason: "RESOURCE_EXHAUSTED" }],
  };

  test("formatStatusMarkdown renders concise default view with hoisted alerts and cached quota", () => {
    const md = formatStatusMarkdown(sampleSnapshot);
    expect(md).toContain("## Antigravity Status");
    expect(md.indexOf("> **Alerts**")).toBeLessThan(md.indexOf("| Runtime | Value |"));
    expect(md).toContain("Cooldown (`global`): 42s remaining (RESOURCE_EXHAUSTED)");
    expect(md).toContain("Warning (`auth`): Check account policy");
    expect(md).toContain("Warning (`quota bridge`): fallback port in use");
    expect(md).toContain("| Plugin | `0.6.1` |");
    expect(md).toContain("| agy CLI | `v1.5.29` |");
    expect(md).toContain("| Quota (cached) | Gemini 92%, Claude/GPT 80% (2m ago) |");
    expect(md).toContain("2 tracked, 1 live ACP process, 1/3 active turns, 1 queued");
    expect(md).toContain("`acp_123456789...`");
    expect(md).toContain("last active 3m ago");
    expect(md).toContain("| Subagents | ready | 0 active runs |");
    expect(md).not.toContain("### Diagnostics");
    expect(md).not.toContain("C:\\tools\\agy.exe");
    expect(md).not.toContain("Permission waits");
  });

  test("formatStatusMarkdown verbose includes full ACP ID, diagnostics table, and session debug rows", () => {
    const md = formatStatusMarkdown(sampleSnapshot, { verbose: true });
    expect(md).toContain("### Diagnostics");
    expect(md).toContain("`acp_1234567890abcdef123456`");
    expect(md).toContain("`C:\\tools\\agy.exe`");
    expect(md).toContain("| ACP commands | 9 discovered |");
    expect(md).toContain("| Quota bridge | active http://127.0.0.1:47921/quota (auto port fallback) |");
    expect(md).toContain("`C:\\Program Files\\nodejs\\node.exe` · `C:\\plugin\\src\\code-mode-mcp.mjs`");
    expect(md).toContain("override > agent.model > OpenCode default (non-agy-client)");
    expect(md).toContain("- **Workspace**: `D:\\work\\repo`");
    expect(md).toContain("- **Revert**: staged");
    expect(md).toContain("- **Last error**: transient network error");
    expect(md).toContain("- **Permission waits**: shell 1.2s (approved)");
  });

  test("formatStatusPlain renders aligned plain text for TUI dialogs in default and verbose modes", () => {
    const plain = formatStatusPlain(sampleSnapshot);
    expect(plain).not.toContain("## Antigravity Status");
    expect(plain).not.toContain("| Runtime |");
    expect(plain.indexOf("Alerts\n")).toBe(0);
    expect(plain).toContain("Quota         Gemini 92%, Claude/GPT 80% (2m ago)");
    expect(plain).toContain("Subagents     ready (0 active runs)");
    expect(plain).not.toContain("\nDiagnostics\n");

    const plainVerbose = formatStatusPlain(sampleSnapshot, { verbose: true });
    expect(plainVerbose).toContain("\nDiagnostics\n");
    expect(plainVerbose).toContain("C:\\tools\\agy.exe");
    expect(plainVerbose).toContain("acp_1234567890abcdef123456");
    expect(plainVerbose).toContain("shell 1.2s (approved)");
  });

  test("formatStatusMarkdown and formatStatusPlain surface live and recent Code Mode telemetry", () => {
    const enabledCodeMode = sampleSnapshot.bridges.codeMode as Extract<AgyStatusSnapshot["bridges"]["codeMode"], { state: "enabled" }>;
    const telemetry: AgyStatusSnapshot = {
      ...sampleSnapshot,
      bridges: {
        ...sampleSnapshot.bridges,
        codeMode: {
          ...enabledCodeMode,
          activeExecutions: 1,
          activeCalls: [
            { tool: "read", status: "running", durationMs: 12 },
            { tool: "grep", status: "completed", durationMs: 4 },
          ],
          recentExecutions: [
            { ok: true, durationMs: 42, toolCount: 2, tools: ["read", "grep"] },
            { ok: false, durationMs: 18, toolCount: 1, tools: ["fetch"], error: "blocked" },
          ],
        },
      },
    };

    const md = formatStatusMarkdown(telemetry);
    expect(md).toContain("1 active run, running: read");
    const mdVerbose = formatStatusMarkdown(telemetry, { verbose: true });
    expect(mdVerbose).toContain("active runs: 1, running: read");
    expect(mdVerbose).toContain("| Code Mode active | read (running), grep (completed) |");
    expect(mdVerbose).toContain("| Code Mode recent | ok 42ms (read, grep); err 18ms (fetch) |");

    const plain = formatStatusPlain(telemetry);
    expect(plain).toContain("enabled (3 OpenCode tools, 1 proxied MCP, 1 active run, running: read)");
    const plainVerbose = formatStatusPlain(telemetry, { verbose: true });
    expect(plainVerbose).toContain("Code Mode active");
    expect(plainVerbose).toContain("read (running), grep (completed)");
    expect(plainVerbose).toContain("ok 42ms (read, grep); err 18ms (fetch)");
  });

  test("getLastSeenAgyQuota returns undefined when cache is cold", () => {
    expect(getLastSeenAgyQuota({ authMethod: "oauth-personal", apiKeyFingerprint: "nonexistent-fp" })).toBeUndefined();
  });
});

describe("ToS fail-stop hardening", () => {
  test("latches mid-turn ToS error beyond 60s, publishes connection status, blocks turns and quota, and clears on credential change", async () => {
    await withTempDir("agy-tos-latch-", async (root) => {
      const storage = createReloadTestStorage();
      const publishedStatuses: Array<{ readonly connection: any; readonly status: any }> = [];
      let activeMethod: "oauth-personal" | "agent-platform" = "oauth-personal";
      const ctx: any = {
        location: { directory: root, project: { id: "proj_tos" } },
        storage,
        provider: { reload: async () => {} },
        integration: {
          connection: {
            active: async () => ({ id: `conn_${activeMethod}`, label: activeMethod }),
            resolve: async () => ({ credential: { type: "external", methodID: activeMethod } }),
            status: async (input: any) => {
              publishedStatuses.push({ connection: input.connection, status: input.status });
            },
          },
        },
        session: { get: async () => ({}) },
      };

      const bridge = new AgySessionBridge(ctx, root, {
        disableHandover: true,
        codeMode: { enabled: false },
        skills: false,
        worktrees: false,
        probeRunner: async () => undefined,
      });
      try {
        const auth = await bridge.resolveAuth();
        const session = (bridge as any).getOrCreateSession("ses_tos_1");
        session.authIdentity = auth.identity;
        const turn: any = {
          modelID: "gemini-4-hydrogen-low",
          partSeq: 0,
          activeNativeTools: new Map(),
          emittedStepCallIds: new Set(),
          pendingStepCallIds: new Set(),
          resolvedQuestionsByCallId: new Map(),
          resolvedQuestionQueue: [],
          hasStreamedContent: false,
        };
        session.activeTurn = turn;

        (bridge as any).handleUpstreamApiError(
          session,
          turn,
          "Antigravity is disabled in this account for violation of Terms of Service.",
          undefined,
          undefined,
          "gemini-4-hydrogen-low",
          true,
        );
        await new Promise((r) => setTimeout(r, 15));

        expect(publishedStatuses.length).toBeGreaterThanOrEqual(1);
        const latestPublished = publishedStatuses[publishedStatuses.length - 1];
        expect(latestPublished.status?.status).toBe("needs_auth");
        expect(latestPublished.status?.url).toBe("https://antigravity.google/terms");
        expect(latestPublished.status?.message).toContain("Terms of Service");

        // Expire the 60s cooldown bucket and verify the ToS latch still blocks turns, status, and quota.
        (bridge as any).cooldownsByBucket.clear();
        expect(await bridge.checkGlobalBlockReason(auth.identity)).toContain("Terms of Service");
        expect(bridge.getStatusMarkdown("ses_tos_1")).toContain("Account disabled (`tos`)");
        expect(bridge.getStatusSummary("ses_tos_1")).toContain("Account disabled [tos]");

        const model = bridge.createLanguageModel("gemini-4-hydrogen-low");
        const streamRes = await model.doStream({
          prompt: [{ role: "user", content: [{ type: "text", text: "hello" }] }],
          headers: { "x-opencode-session-id": "ses_tos_1", "x-opencode-request-kind": "primary" },
        } as any);
        const chunks: any[] = [];
        const reader = streamRes.stream.getReader();
        while (true) {
          const next = await reader.read();
          if (next.done) break;
          chunks.push(next.value);
        }
        expect(chunks.some((c) => c.type === "text-delta")).toBe(false);
        const errorChunk = chunks.find((c) => c.type === "error");
        expect(errorChunk).toBeDefined();
        expect(APICallError.isInstance(errorChunk.error)).toBe(true);
        expect(errorChunk.error.statusCode).toBe(403);
        expect(errorChunk.error.isRetryable).toBe(false);
        expect(errorChunk.error.message).toContain("Terms of Service");
        expect(errorChunk.error.responseHeaders?.["retry-after"]).toBeUndefined();
        expect(
          chunks.some(
            (c) => c.type === "finish" && c.finishReason?.unified === "error" && c.finishReason?.raw === "tos_disabled",
          ),
        ).toBe(true);

        // Switching credentials clears both the ToS latch and the global block.
        activeMethod = "agent-platform";
        await bridge.handleCredentialChanged("agy-client");
        const nextAuth = await bridge.resolveAuth();
        expect(await bridge.checkGlobalBlockReason(nextAuth.identity)).toBeUndefined();
        expect(bridge.getStatusSummary("ses_tos_1")).not.toContain("Account disabled [tos]");
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("quota bridge pauses with HTTP 503 when getQuotaPauseReason returns a global block", async () => {
    const token = "a".repeat(32);
    let pauseReason: string | undefined = "Antigravity global cooldown active (55s remaining) after upstream API error (PERMISSION_DENIED).";
    const handle = await startAgyQuotaBridge({
      getAgyVersion: () => "1.5.29",
      token,
      port: 0,
      resolveAuth: async () => ({ authMethod: "oauth-personal", identity: "conn:personal:oauth-personal" }),
      getQuotaPauseReason: () => pauseReason,
    });
    try {
      const res = await fetch(handle.url, { headers: { Authorization: `Bearer ${token}` } });
      expect(res.status).toBe(503);
      const body = (await res.json()) as { error?: string };
      expect(body.error).toContain("global cooldown active");
      pauseReason = undefined;
    } finally {
      await handle.close();
    }
  });
});

describe("OpenCode todowrite mapping", () => {
  const STEPS: readonly NormalizedStep[] = [
    { title: "Write tests", status: "done" },
    { title: "Implement mapping", status: "in_progress" },
    { title: "Review docs", status: "pending" },
    { title: "Broken step", status: "failed" },
  ];
  const EXPECTED_CHECKLIST = "[x] Write tests\n[~] Implement mapping\n[ ] Review docs\n[!] Broken step";
  const EXPECTED_STEPS_INPUT_STEPS = [
    { title: "Write tests", status: "done" },
    { title: "Implement mapping", status: "in_progress" },
    { title: "Review docs", status: "pending" },
    { title: "Broken step", status: "failed" },
  ];
  const EXPECTED_TODOS = [
    { content: "Write tests", status: "completed" },
    { content: "Implement mapping", status: "in_progress" },
    { content: "Review docs", status: "pending" },
    { content: "[failed] Broken step", status: "cancelled" },
  ];
  const STEP_UPDATE_KINDS = ["plan", "update_steps"] as const;

  function buildStepsUpdate(kind: (typeof STEP_UPDATE_KINDS)[number]): any {
    return kind === "plan"
      ? { sessionUpdate: "plan", entries: STEPS.map((step) => ({ ...step })) }
      : {
          sessionUpdate: "tool_call",
          toolCallId: "tc_steps_1",
          name: "update_steps",
          rawInput: { steps: STEPS.map((step) => ({ ...step })) },
        };
  }

  function createStepsTestBridge(directory: string, todoToolEnabled: boolean): AgySessionBridge {
    const ctx = {
      location: { directory, project: { id: "proj_steps" } },
      storage: createReloadTestStorage(),
      permission: { assert: async () => {} },
      provider: { reload: async () => {} },
      session: { get: async () => ({}) },
    } as any;
    return new AgySessionBridge(ctx, directory, {
      disableHandover: true,
      codeMode: { enabled: false },
      skills: false,
      worktrees: false,
      isTodoToolEnabled: () => todoToolEnabled,
      refreshTodoToolEnabled: async () => todoToolEnabled,
      needsTodoToolRefresh: () => false,
    });
  }

  function collectStepsParts(
    bridge: AgySessionBridge,
    sessionID: string,
    kind: (typeof STEP_UPDATE_KINDS)[number],
  ): any[] {
    const session = (bridge as any).getOrCreateSession(sessionID);
    const parts: any[] = [];
    session.activeTurn = {
      modelID: "gemini-4-neon",
      controller: { enqueue: (part: any) => parts.push(part) },
      partSeq: 0,
      activeNativeTools: new Map(),
      emittedStepCallIds: new Set(),
      pendingStepCallIds: new Set(),
      resolvedQuestionsByCallId: new Map(),
      resolvedQuestionQueue: [],
      hasStreamedContent: false,
    };
    (bridge as any).handleAcpUpdate(session, buildStepsUpdate(kind));
    return parts;
  }

  test("toOpenCodeTodos maps every ACP step status and tags failed steps once", () => {
    expect(toOpenCodeTodos(STEPS)).toEqual(EXPECTED_TODOS);
    expect(
      toOpenCodeTodos([
        { title: "Optional cleanup", status: "skipped" },
        { title: "[failed] Already tagged", status: "failed" },
      ]),
    ).toEqual([
      { content: "Optional cleanup", status: "cancelled" },
      { content: "[failed] Already tagged", status: "cancelled" },
    ]);
  });

  test("emitStepsUpdate keeps the steps tool with a description subtitle when todowrite is unavailable", async () => {
    await withTempDir("agy-steps-tool-", async (root) => {
      const bridge = createStepsTestBridge(root, false);
      try {
        for (const [index, kind] of STEP_UPDATE_KINDS.entries()) {
          const parts = collectStepsParts(bridge, `ses_steps_${index}`, kind);
          expect(parts.map((part) => part.type)).toEqual([
            "tool-input-start",
            "tool-input-delta",
            "tool-input-end",
            "tool-call",
            "tool-result",
          ]);
          const [start, delta, end, call, result] = parts;
          const expectedCallId = kind === "plan" ? "steps_1" : "tc_steps_1";
          expect(start.toolName).toBe("steps");
          expect(start.id).toBe(expectedCallId);
          expect(start.title).toBe("2/4 · Implement mapping");
          expect(delta.id).toBe(expectedCallId);
          expect(end.id).toBe(expectedCallId);
          expect(call.toolName).toBe("steps");
          expect(call.providerExecuted).toBe(true);
          expect(call.dynamic).toBe(true);
          expect(call.providerMetadata).toEqual({ "agy-client": { acp: true } });
          expect(delta.delta).toBe(call.input);
          const input = JSON.parse(call.input);
          expect(input.description).toBe("2/4 · Implement mapping");
          expect("summary" in input).toBe(false);
          expect(input.steps).toEqual(EXPECTED_STEPS_INPUT_STEPS);
          expect(result.toolName).toBe("steps");
          expect(result.isError).toBe(false);
          expect(result.result).toEqual({ type: "text", value: EXPECTED_CHECKLIST });
        }
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("emitStepsUpdate emits todowrite todos when the todowrite tool is available", async () => {
    await withTempDir("agy-todowrite-tool-", async (root) => {
      const bridge = createStepsTestBridge(root, true);
      try {
        for (const [index, kind] of STEP_UPDATE_KINDS.entries()) {
          const parts = collectStepsParts(bridge, `ses_todos_${index}`, kind);
          expect(parts.map((part) => part.type)).toEqual([
            "tool-input-start",
            "tool-input-delta",
            "tool-input-end",
            "tool-call",
            "tool-result",
          ]);
          const [start, delta, , call, result] = parts;
          const expectedCallId = kind === "plan" ? "todowrite_1" : "tc_steps_1";
          expect(start.toolName).toBe("todowrite");
          expect(start.id).toBe(expectedCallId);
          expect(start.title).toBe("2/4 · Implement mapping");
          expect(call.toolName).toBe("todowrite");
          expect(call.providerExecuted).toBe(true);
          expect(call.dynamic).toBe(true);
          expect(call.providerMetadata).toEqual({ "agy-client": { acp: true } });
          expect(delta.delta).toBe(call.input);
          const input = JSON.parse(call.input);
          expect(input).toEqual({ todos: EXPECTED_TODOS });
          expect("description" in input).toBe(false);
          expect(result.toolName).toBe("todowrite");
          expect(result.isError).toBe(false);
          expect(result.result).toEqual({ todos: EXPECTED_TODOS });
        }
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });
});

describe("Code Mode tool result wire format", () => {
  function createCodeModeResultBridge(directory: string): AgySessionBridge {
    const ctx = {
      location: { directory, project: { id: "proj_code_mode_result" } },
      storage: createReloadTestStorage(),
      permission: { assert: async () => {} },
      provider: { reload: async () => {} },
      session: { get: async () => ({}) },
    } as any;
    return new AgySessionBridge(ctx, directory, {
      disableHandover: true,
      codeMode: { enabled: false },
      skills: false,
      worktrees: false,
      isTodoToolEnabled: () => false,
      refreshTodoToolEnabled: async () => false,
      needsTodoToolRefresh: () => false,
    });
  }

  function collectToolResultParts(bridge: AgySessionBridge, sessionID: string, updates: any[]): any[] {
    const session = (bridge as any).getOrCreateSession(sessionID);
    const parts: any[] = [];
    session.activeTurn = {
      modelID: "gemini-4-neon",
      controller: { enqueue: (part: any) => parts.push(part) },
      partSeq: 0,
      activeNativeTools: new Map(),
      emittedStepCallIds: new Set(),
      pendingStepCallIds: new Set(),
      resolvedQuestionsByCallId: new Map(),
      resolvedQuestionQueue: [],
      hasStreamedContent: false,
    };
    for (const update of updates) (bridge as any).handleAcpUpdate(session, update);
    session.activeTurn = undefined;
    return parts;
  }

  test("wraps non-error Code Mode string results as text so OpenCode dev does not JSON-stringify them twice", async () => {
    await withTempDir("agy-code-mode-result-", async (root) => {
      const bridge = createCodeModeResultBridge(root);
      try {
        const parts = collectToolResultParts(bridge, "ses_cm_text", [
          {
            sessionUpdate: "tool_call",
            toolCallId: "tc_cm_text",
            name: "mcp_code_f5437ac6_execute",
            rawInput: { code: "return await tools.read({ path: 'README.md' });" },
          },
          {
            sessionUpdate: "tool_call_update",
            toolCallId: "tc_cm_text",
            status: "completed",
            rawOutput: JSON.stringify({ result: "plain result", logs: ["log line"] }),
          },
        ]);
        const call = parts.find((part) => part.type === "tool-call");
        const result = parts.find((part) => part.type === "tool-result");
        expect(call.toolName).toBe("code mode");
        expect(result.toolName).toBe("code mode");
        expect(result.isError).toBe(false);
        expect(result.result).toEqual({ type: "text", value: "plain result\n\nLogs:\nlog line" });
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("passes failed Code Mode results through as error strings so OpenCode core emits type error", async () => {
    await withTempDir("agy-code-mode-error-", async (root) => {
      const bridge = createCodeModeResultBridge(root);
      try {
        const parts = collectToolResultParts(bridge, "ses_cm_error", [
          {
            sessionUpdate: "tool_call",
            toolCallId: "tc_cm_error",
            name: "mcp_code_f5437ac6_execute",
            rawInput: { code: "throw new Error('boom');" },
          },
          {
            sessionUpdate: "tool_call_update",
            toolCallId: "tc_cm_error",
            status: "failed",
            rawOutput: JSON.stringify({ kind: "error", error: "boom", suggestions: ["read"] }),
          },
        ]);
        const result = parts.find((part) => part.type === "tool-result");
        expect(result.toolName).toBe("code mode");
        expect(result.isError).toBe(true);
        expect(result.result).toBe("[error] boom\nSuggestions: read");
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("leaves non-error object tool results unwrapped", async () => {
    await withTempDir("agy-object-result-", async (root) => {
      const bridge = createCodeModeResultBridge(root);
      try {
        const expected = { file: "README.md", lines: 3 };
        const parts = collectToolResultParts(bridge, "ses_obj_result", [
          { sessionUpdate: "tool_call", toolCallId: "tc_obj_result", name: "read", rawInput: { path: "README.md" } },
          { sessionUpdate: "tool_call_update", toolCallId: "tc_obj_result", status: "completed", rawOutput: expected },
        ]);
        const result = parts.find((part) => part.type === "tool-result");
        expect(result.toolName).toBe("read");
        expect(result.isError).toBe(false);
        expect(result.result).toEqual(expected);
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });
});

describe("provider model registration", () => {
  test("generated agy-client/* model entries opt out of OpenCode session warming while preserving bridgeGeneration", async () => {
    await withTempDir("agy-model-warming-", async (root) => {
      const storage = createReloadTestStorage();
      const addedProviders: any[] = [];
      const ctx: any = {
        location: { directory: root, project: { id: "proj_warming" } },
        options: {
          quotaBridge: { enabled: false },
          codeMode: { enabled: false },
          skills: false,
          worktrees: false,
        },
        storage,
        provider: {
          transform: async (fn: (editor: any) => void) => {
            fn({
              get: () => undefined,
              remove: () => {},
              add: (entry: any) => {
                addedProviders.push(entry);
              },
            });
          },
          reload: async () => {},
        },
        aisdk: { hook: async () => {} },
        session: {
          hook: async () => {},
          get: async () => ({}),
        },
      };

      const cleanup = await plugin.setup(withPluginServices(ctx));
      try {
        expect(addedProviders).toHaveLength(1);
        const models = addedProviders[0]?.models;
        expect(Array.isArray(models)).toBe(true);
        expect(models.length).toBeGreaterThan(0);

        const generations = new Set<string>();
        for (const model of models) {
          expect(model.providerID).toBe("agy-client");
          expect(typeof model.settings?.opencodeAgyClientBridgeGeneration).toBe("string");
          expect(model.settings.opencodeAgyClientBridgeGeneration.length).toBeGreaterThan(0);
          generations.add(model.settings.opencodeAgyClientBridgeGeneration);
          expect(model.settings?.cache).toEqual({ warming: false });
          expect(model.settings?.cache?.warming).toBe(false);
          expect(model.settings?.compaction).toBeUndefined();
          expect(() => Schema.decodeUnknownSync(Model.Info)(model)).not.toThrow();
        }
        expect(generations.size).toBe(1);
      } finally {
        await cleanup?.();
      }
    });
  });

  test("omits settings.compaction on aisdk:agy-client models and preserves compaction hook fallback summary", async () => {
    await withTempDir("agy-model-compaction-", async (root) => {
      const storage = createReloadTestStorage();
      const addedProviders: any[] = [];
      let compactionHook: ((input: any) => Promise<void> | void) | undefined;
      const ctx: any = {
        location: { directory: root, project: { id: "proj_compaction" } },
        options: {
          quotaBridge: { enabled: false },
          codeMode: { enabled: false },
          skills: false,
          worktrees: false,
        },
        storage,
        provider: {
          transform: async (fn: (editor: any) => void) => {
            fn({
              get: () => undefined,
              remove: () => {},
              add: (entry: any) => {
                addedProviders.push(entry);
              },
            });
          },
          reload: async () => {},
        },
        aisdk: { hook: async () => {} },
        session: {
          hook: async (name: string, fn: any, filter?: any) => {
            if (name === "compaction" && filter?.providerID === "agy-client") {
              compactionHook = fn;
            }
          },
          get: async () => ({}),
        },
      };

      const cleanup = await plugin.setup(withPluginServices(ctx));
      try {
        expect(addedProviders).toHaveLength(1);
        for (const model of addedProviders[0].models) {
          expect(model.settings?.compaction).toBeUndefined();
        }
        expect(compactionHook).toBeDefined();

        const skippedInput: any = { sessionID: "sess_uncompacted", result: undefined };
        await compactionHook!(skippedInput);
        expect(skippedInput.result).toEqual({
          summary: "Antigravity manages conversation context natively inside its ACP session; OpenCode local compaction was skipped.",
          metadata: { "agy-client": { localStatus: true, compactionSkipped: true } },
        });
        expect(skippedInput.result.native).toBeUndefined();
        expect(Object.hasOwn(skippedInput.result, "native")).toBe(false);

        const existingResult = { summary: "existing" };
        const preservedInput: any = { sessionID: "sess_uncompacted", result: existingResult };
        await compactionHook!(preservedInput);
        expect(preservedInput.result).toBe(existingResult);
      } finally {
        await cleanup?.();
      }
    });
  });
});

describe("synchronous session fork hook", () => {
  function createMockEventQueue() {
    const queued: any[] = [];
    let notify: (() => void) | undefined;
    let closed = false;
    return {
      push(evt: any) {
        queued.push(evt);
        notify?.();
        notify = undefined;
      },
      close() {
        closed = true;
        notify?.();
        notify = undefined;
      },
      subscribe({ signal }: { signal?: AbortSignal } = {}) {
        const onAbort = () => {
          closed = true;
          notify?.();
          notify = undefined;
        };
        signal?.addEventListener("abort", onAbort, { once: true });
        return {
          async *[Symbol.asyncIterator]() {
            while (!closed && !signal?.aborted) {
              if (queued.length > 0) {
                yield queued.shift();
                continue;
              }
              await new Promise<void>((resolve) => {
                notify = resolve;
              });
            }
          },
        };
      },
    };
  }

  function createFakeForkProc(options?: { readonly onFork?: (acpSessionId: string, cwd: string) => Promise<{ sessionId: string }> }) {
    const forkCalls: Array<{ readonly acpSessionId: string; readonly cwd: string }> = [];
    const closeCalls: string[] = [];
    const proc: any = {
      isClosed: false,
      supportsForkSession: () => true,
      supportsCloseSession: () => true,
      forkSession: async (acpSessionId: string, cwd: string) => {
        forkCalls.push({ acpSessionId, cwd });
        if (options?.onFork) return await options.onFork(acpSessionId, cwd);
        return { sessionId: `acp_fork_${forkCalls.length}` };
      },
      closeSession: async (sessionId: string) => {
        closeCalls.push(sessionId);
      },
      dispose: async () => {
        proc.isClosed = true;
      },
    };
    return { proc, forkCalls, closeCalls };
  }

  function createPluginSetupFixture(options: {
    readonly root: string;
    readonly storage: ReloadTestStorage;
    readonly sessionsById: Record<string, any>;
    readonly eventQueue?: ReturnType<typeof createMockEventQueue>;
    readonly onForkHookRegister?: () => void | Promise<void>;
  }) {
    const sessionHooks = new Map<string, Array<(input: any) => any>>();
    options.storage.data.set(SETTINGS_STORAGE_KEY, {
      codeMode: { enabled: false },
      skills: false,
      worktrees: false,
      quotaBridge: { enabled: false },
    });
    options.storage.data.set(SETTINGS_MIGRATED_STORAGE_KEY, { migratedAt: 0, version: 1 });
    const ctx: any = {
      location: { directory: options.root, project: { id: "proj_fork_test" } },
      options: {},
      storage: options.storage,
      provider: {
        transform: async (fn: any) => {
          const map = new Map<string, any>();
          fn({
            get: (id: string) => map.get(id),
            add: (entry: any) => map.set(entry?.info?.id, entry),
            remove: (id: string) => map.delete(id),
          });
        },
        reload: async () => {},
      },
      aisdk: {
        hook: async () => ({ dispose: async () => {} }),
      },
      session: {
        get: async ({ sessionID }: { sessionID: string }) => options.sessionsById[sessionID],
        hook: async (name: string, cb: (input: any) => any) => {
          if (name === "fork" && options.onForkHookRegister) {
            await options.onForkHookRegister();
          }
          const list = sessionHooks.get(name) ?? [];
          list.push(cb);
          sessionHooks.set(name, list);
          return { dispose: async () => {} };
        },
      },
      ...(options.eventQueue
        ? {
            event: {
              subscribe: (opts: any) => options.eventQueue!.subscribe(opts),
            },
          }
        : {}),
    };
    return { ctx, sessionHooks };
  }

  test("session.hook('fork') immediately forks and persists state, and subsequent session.forked event is a no-op", async () => {
    await withTempDir("agy-sync-fork-hook-", async (root) => {
      const storage = createReloadTestStorage();
      const forkCwd = path.join(root, "fork-worktree");
      fs.mkdirSync(forkCwd, { recursive: true });
      const eventQueue = createMockEventQueue();
      const sessionsById: Record<string, any> = {
        ses_fork_1: {
          id: "ses_fork_1",
          fork: {
            sessionID: "ses_parent",
            boundary: { type: "through", messageID: "msg_2" },
          },
          location: { directory: forkCwd },
        },
      };
      const { ctx, sessionHooks } = createPluginSetupFixture({
        root,
        storage,
        sessionsById,
        eventQueue,
      });

      let capturedBridge: AgySessionBridge | undefined;
      const hydrateSpy = spyOn(AgySessionBridge.prototype, "hydrateCatalog").mockImplementation(async function (this: AgySessionBridge) {
        capturedBridge = this;
      });
      let dispose: (() => Promise<void>) | undefined;
      try {
        dispose = (await plugin.setup(withPluginServices(ctx))) as () => Promise<void>;
        expect(capturedBridge).toBeDefined();
        const forkHooks = sessionHooks.get("fork") ?? [];
        expect(forkHooks.length).toBe(1);

        const { proc, forkCalls, closeCalls } = createFakeForkProc();
        const parentHistory = [
          { role: "user", hash: "u1" },
          { role: "assistant", hash: "a1" },
        ];
        (capturedBridge as any).sessions.set("ses_parent", {
          sessionID: "ses_parent",
          cwd: root,
          agent: "plan",
          lastActivityAt: Date.now(),
          lastError: null,
          acpSessionId: "acp_parent_1",
          proc,
          injectedAgentInstructions: "plan",
          injectedOpenCodeInstructionsHash: "instr_hash_123",
          lastOpenCodeDate: "2026-12-12",
          historyCheckpoints: parentHistory,
        });

        await forkHooks[0]({ sessionID: "ses_fork_1" });

        expect(forkCalls).toEqual([{ acpSessionId: "acp_parent_1", cwd: forkCwd }]);
        expect(closeCalls).toEqual(["acp_fork_1"]);
        expect(storage.data.get("opencode-agy-client:session:ses_fork_1")).toBe("acp_fork_1");
        expect(storage.data.get("opencode-agy-client:agent:ses_fork_1")).toBe("plan");
        expect(storage.data.get("opencode-agy-client:instructions:ses_fork_1")).toBe("instr_hash_123");
        expect(storage.data.get("opencode-agy-client:date:ses_fork_1")).toBe("2026-12-12");
        expect(storage.data.get("opencode-agy-client:history:ses_fork_1")).toEqual({
          checkpoints: parentHistory,
          interrupted: false,
        });

        // Subsequent session.forked SSE event and lazy-fork fallback must be no-ops.
        eventQueue.push({
          type: "session.forked",
          data: {
            sessionID: "ses_fork_1",
            parentID: "ses_parent",
            boundary: { type: "through", messageID: "msg_2" },
          },
        });
        await new Promise((r) => setTimeout(r, 25));
        await capturedBridge!.ensureLazyForkFromParent("ses_fork_1", "ses_parent");

        expect(forkCalls).toHaveLength(1);
        expect(closeCalls).toEqual(["acp_fork_1"]);
      } finally {
        hydrateSpy.mockRestore();
        eventQueue.close();
        await dispose?.();
      }
    });
  });

  test("session.hook('fork') safely ignores non-through boundaries, missing live parents, and hook registration failures", async () => {
    await withTempDir("agy-sync-fork-safe-", async (root) => {
      const storage = createReloadTestStorage();
      const sessionsById: Record<string, any> = {
        ses_before: {
          id: "ses_before",
          fork: { sessionID: "ses_parent", boundary: { type: "before", messageID: "msg_1" } },
          location: { directory: root },
        },
        ses_missing_parent: {
          id: "ses_missing_parent",
          fork: { sessionID: "ses_nonexistent", boundary: { type: "through", messageID: "msg_1" } },
          location: { directory: root },
        },
        ses_closed_parent: {
          id: "ses_closed_parent",
          fork: { sessionID: "ses_dead_parent", boundary: { type: "through", messageID: "msg_1" } },
          location: { directory: root },
        },
        ses_no_fork: {
          id: "ses_no_fork",
          location: { directory: root },
        },
      };
      const { ctx, sessionHooks } = createPluginSetupFixture({
        root,
        storage,
        sessionsById,
      });

      let capturedBridge: AgySessionBridge | undefined;
      const hydrateSpy = spyOn(AgySessionBridge.prototype, "hydrateCatalog").mockImplementation(async function (this: AgySessionBridge) {
        capturedBridge = this;
      });
      let dispose: (() => Promise<void>) | undefined;
      let disposeThrowing: (() => Promise<void>) | undefined;
      try {
        dispose = (await plugin.setup(withPluginServices(ctx))) as () => Promise<void>;
        const forkHook = (sessionHooks.get("fork") ?? [])[0];
        expect(forkHook).toBeDefined();

        const liveParent = createFakeForkProc();
        const closedParent = createFakeForkProc();
        closedParent.proc.isClosed = true;
        (capturedBridge as any).sessions.set("ses_parent", {
          sessionID: "ses_parent",
          cwd: root,
          agent: "build",
          lastActivityAt: Date.now(),
          lastError: null,
          acpSessionId: "acp_parent_live",
          proc: liveParent.proc,
        });
        (capturedBridge as any).sessions.set("ses_dead_parent", {
          sessionID: "ses_dead_parent",
          cwd: root,
          agent: "build",
          lastActivityAt: Date.now(),
          lastError: null,
          acpSessionId: "acp_parent_dead",
          proc: closedParent.proc,
        });

        await forkHook({ sessionID: "ses_before" });
        await forkHook({ sessionID: "ses_missing_parent" });
        await forkHook({ sessionID: "ses_closed_parent" });
        await forkHook({ sessionID: "ses_no_fork" });

        expect(liveParent.forkCalls).toHaveLength(0);
        expect(closedParent.forkCalls).toHaveLength(0);
        expect([...storage.data.keys()].sort()).toEqual(
          [SETTINGS_MIGRATED_STORAGE_KEY, SETTINGS_STORAGE_KEY, "opencode-agy-client:integration-migrated:v1"].sort(),
        );

        // Plugin setup stays resilient if ctx.session.hook("fork", ...) rejects.
        const throwingFixture = createPluginSetupFixture({
          root,
          storage: createReloadTestStorage(),
          sessionsById: {},
          onForkHookRegister: () => Promise.reject(new Error("unsupported fork hook")),
        });
        disposeThrowing = (await plugin.setup(withPluginServices(throwingFixture.ctx))) as () => Promise<void>;
      } finally {
        hydrateSpy.mockRestore();
        await disposeThrowing?.();
        await dispose?.();
      }
    });
  });

  test("concurrent handleSessionForked and ensureLazyForkFromParent coalesce via pendingForks with one forkSession RPC", async () => {
    await withTempDir("agy-sync-fork-race-", async (root) => {
      const storage = createReloadTestStorage();
      const bridge = createReloadTestBridge({
        directory: root,
        storage,
        session: {
          get: async () => ({ location: { directory: root } }),
        },
      });
      try {
        let releaseFork!: () => void;
        const forkGate = new Promise<void>((resolve) => {
          releaseFork = resolve;
        });
        const { proc, forkCalls, closeCalls } = createFakeForkProc({
          onFork: async () => {
            await forkGate;
            return { sessionId: "acp_fork_coalesced" };
          },
        });
        (bridge as any).sessions.set("ses_parent", {
          sessionID: "ses_parent",
          cwd: root,
          agent: "build",
          lastActivityAt: Date.now(),
          lastError: null,
          acpSessionId: "acp_parent_race",
          proc,
          injectedAgentInstructions: "build",
        });

        let hookDone = false;
        let eventDone = false;
        let lazyDone = false;
        const p1 = bridge
          .handleSessionForked("ses_race", { parentID: "ses_parent", boundary: { type: "through", messageID: "msg_1" }, cwd: root })
          .then(() => {
            hookDone = true;
          });
        const p2 = bridge
          .handleSessionForked("ses_race", { parentID: "ses_parent", boundary: { type: "through", messageID: "msg_1" } })
          .then(() => {
            eventDone = true;
          });
        const p3 = bridge.ensureLazyForkFromParent("ses_race", "ses_parent").then(() => {
          lazyDone = true;
        });

        await new Promise((r) => setTimeout(r, 15));
        expect(hookDone).toBe(false);
        expect(eventDone).toBe(false);
        expect(lazyDone).toBe(false);
        expect(forkCalls).toHaveLength(1);

        releaseFork();
        await Promise.all([p1, p2, p3]);

        expect(hookDone).toBe(true);
        expect(eventDone).toBe(true);
        expect(lazyDone).toBe(true);
        expect(forkCalls).toHaveLength(1);
        expect(closeCalls).toEqual(["acp_fork_coalesced"]);
        expect(storage.data.get("opencode-agy-client:session:ses_race")).toBe("acp_fork_coalesced");
        expect(storage.data.get("opencode-agy-client:agent:ses_race")).toBe("build");
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });
});

describe("Provider model limits and pricing lookup", () => {
  test("AgySessionBridge.getPricingProviderId maps auth methods to reference pricing providers", async () => {
    const prevEnvAuth = process.env.AGY_AUTH_METHOD;
    delete process.env.AGY_AUTH_METHOD;
    try {
      await withTempDir("agy-pricing-provider-", async (root) => {
        const storage = createReloadTestStorage();
        let activeConnection: any;
        let resolvedCredential: any;
        const ctx: any = {
          location: { directory: root, project: { id: "proj_pricing" } },
          storage,
          provider: { reload: async () => {} },
          integration: {
            connection: {
              active: async () => activeConnection,
              resolve: async () => ({ credential: resolvedCredential }),
              status: async () => {},
            },
          },
          session: { get: async () => ({}) },
        };

        const bridge = new AgySessionBridge(ctx, root, {
          disableHandover: true,
          codeMode: { enabled: false },
          skills: false,
          worktrees: false,
        });
        try {
          expect(bridge.getPricingProviderId()).toBeUndefined();

          activeConnection = { id: "conn_key", label: "API Key" };
          resolvedCredential = { type: "key", key: "test-gemini-key" };
          await bridge.resolveAuth();
          expect(bridge.getPricingProviderId()).toBe("google");

          activeConnection = { id: "conn_vertex", label: "Vertex AI" };
          resolvedCredential = { type: "external", methodID: "agent-platform" };
          await bridge.resolveAuth();
          expect(bridge.getPricingProviderId()).toBe("google-vertex");

          activeConnection = { id: "conn_oauth_personal", label: "Personal" };
          resolvedCredential = { type: "external", methodID: "oauth-personal" };
          await bridge.resolveAuth();
          expect(bridge.getPricingProviderId()).toBeUndefined();

          activeConnection = { id: "conn_oauth_business", label: "Business" };
          resolvedCredential = { type: "external", methodID: "oauth-business" };
          await bridge.resolveAuth();
          expect(bridge.getPricingProviderId()).toBeUndefined();

          activeConnection = undefined;
          resolvedCredential = undefined;
          await bridge.resolveAuth();
          expect(bridge.getPricingProviderId()).toBeUndefined();
        } finally {
          await bridge.disposeAll({ allowHandover: false });
        }

        const optionVertexBridge = new AgySessionBridge(ctx, root, {
          authMethod: "agent-platform",
          disableHandover: true,
          codeMode: { enabled: false },
          skills: false,
          worktrees: false,
        });
        try {
          await optionVertexBridge.resolveAuth();
          expect(optionVertexBridge.getPricingProviderId()).toBe("google-vertex");
        } finally {
          await optionVertexBridge.disposeAll({ allowHandover: false });
        }
      });
    } finally {
      if (prevEnvAuth === undefined) delete process.env.AGY_AUTH_METHOD;
      else process.env.AGY_AUTH_METHOD = prevEnvAuth;
    }
  });

  test("provider.transform sets limit.output to 0, omits limit.input, and resolves google, google-vertex, and OAuth pricing", async () => {
    const prevEnvAuth = process.env.AGY_AUTH_METHOD;
    delete process.env.AGY_AUTH_METHOD;
    const googleProCost = [{ input: 1.25, output: 10, cache: { read: 0.31, write: 0 } }];
    const vertexProCost = [{ input: 1.5, output: 12, cache: { read: 0.375, write: 0 } }];
    const googleOnlyCost = [{ input: 0.5, output: 3, cache: { read: 0.1, write: 0 } }];

    const runTransformForAuth = async (authCase: {
      readonly connection?: any;
      readonly credential?: any;
    }): Promise<any[]> =>
      withTempDir("agy-provider-transform-", async (root) => {
        const storage = createReloadTestStorage();
        await storage.set("opencode-agy-client:catalog:v1", {
          version: 1,
          models: [
            {
              id: "gemini-2.5-pro",
              name: "Gemini 2.5 Pro",
              variants: [{ id: "high", acpModelId: "gemini-2.5-pro-high", thoughtLevel: "high" }],
              defaultAcpModelId: "gemini-2.5-pro",
              contextLimit: 200_000,
            },
            {
              id: "gemini-google-only",
              name: "Gemini Google Only",
              variants: [],
              defaultAcpModelId: "gemini-google-only",
            },
          ],
          probed: {},
          contextLimits: {},
        });
        await storage.set("opencode-agy-client:integration-migrated:v1", true);

        const catalogByProvider: Record<string, { readonly models: Map<string, any> }> = {
          google: {
            models: new Map([
              ["gemini-2.5-pro", { family: "gemini-pro-google", cost: googleProCost }],
              ["gemini-google-only", { family: "gemini-special-family", cost: googleOnlyCost }],
            ]),
          },
          "google-vertex": {
            models: new Map([
              // Vertex omits `family` for gemini-2.5-pro to verify family falls back to `google`,
              // and omits `gemini-google-only` to verify Vertex does not borrow `google` pricing.
              ["gemini-2.5-pro", { cost: vertexProCost }],
            ]),
          },
        };

        let addedProvider: any;
        const ctx: any = {
          options: {
            quotaBridge: { enabled: false },
            codeMode: { enabled: false },
            skills: false,
            worktrees: false,
          },
          location: { directory: root, project: { id: "proj_transform" } },
          storage,
          integration: {
            transform: async () => {},
            connection: {
              active: async () => authCase.connection,
              resolve: async () => (authCase.credential ? { credential: authCase.credential } : undefined),
              status: async () => {},
            },
          },
          provider: {
            reload: async () => {},
            transform: async (fn: (editor: any) => void) => {
              fn({
                get: (id: string) => catalogByProvider[id],
                remove: () => {},
                add: (entry: any) => {
                  addedProvider = entry;
                },
              });
            },
          },
          aisdk: { hook: async () => {} },
          session: {
            hook: async () => {},
            get: async () => ({}),
          },
        };

        const dispose = await (plugin as any).setup(withPluginServices(ctx));
        try {
          expect(addedProvider).toBeDefined();
          return addedProvider.models as any[];
        } finally {
          if (typeof dispose === "function") await dispose();
        }
      });

    try {
      // 1. gemini-api-key -> google pricing + limit: { context, output: 0 }
      const apiKeyModels = await runTransformForAuth({
        connection: { id: "conn_key", label: "Gemini API key" },
        credential: { type: "key", key: "test-gemini-key" },
      });
      const apiKeyPro = apiKeyModels.find((m) => m.id === "gemini-2.5-pro");
      const apiKeyOnly = apiKeyModels.find((m) => m.id === "gemini-google-only");
      expect(apiKeyPro.limit).toEqual({ context: 200_000, output: 0 });
      expect(Object.hasOwn(apiKeyPro.limit, "input")).toBe(false);
      expect(apiKeyPro.cost).toEqual(googleProCost);
      expect(apiKeyPro.family).toBe("gemini-pro-google");
      expect(apiKeyOnly.limit).toEqual({ context: 1_048_576, output: 0 });
      expect(Object.hasOwn(apiKeyOnly.limit, "input")).toBe(false);
      expect(apiKeyOnly.cost).toEqual(googleOnlyCost);
      expect(apiKeyOnly.family).toBe("gemini-special-family");
      for (const entry of apiKeyModels) {
        expect(() => Schema.decodeUnknownSync(Model.Info)(entry)).not.toThrow();
      }

      // 2. agent-platform -> google-vertex pricing + google family fallback (no google cost bleed)
      const vertexModels = await runTransformForAuth({
        connection: { id: "conn_vertex", label: "Vertex AI" },
        credential: { type: "external", methodID: "agent-platform" },
      });
      const vertexPro = vertexModels.find((m) => m.id === "gemini-2.5-pro");
      const vertexOnly = vertexModels.find((m) => m.id === "gemini-google-only");
      expect(vertexPro.limit).toEqual({ context: 200_000, output: 0 });
      expect(Object.hasOwn(vertexPro.limit, "input")).toBe(false);
      expect(vertexPro.cost).toEqual(vertexProCost);
      expect(vertexPro.family).toBe("gemini-pro-google");
      expect(vertexOnly.limit).toEqual({ context: 1_048_576, output: 0 });
      expect(vertexOnly.cost).toEqual([]);
      expect(vertexOnly.family).toBe("gemini-special-family");
      for (const entry of vertexModels) {
        expect(() => Schema.decodeUnknownSync(Model.Info)(entry)).not.toThrow();
      }

      // 3. OAuth personal / business / cached -> cost: [] with google family inference preserved
      for (const oauthCase of [
        {
          connection: { id: "conn_oauth_p", label: "Personal" },
          credential: { type: "external", methodID: "oauth-personal" },
        },
        {
          connection: { id: "conn_oauth_b", label: "Business" },
          credential: { type: "external", methodID: "oauth-business" },
        },
        {},
      ]) {
        const oauthModels = await runTransformForAuth(oauthCase);
        const oauthPro = oauthModels.find((m) => m.id === "gemini-2.5-pro");
        const oauthOnly = oauthModels.find((m) => m.id === "gemini-google-only");
        expect(oauthPro.limit).toEqual({ context: 200_000, output: 0 });
        expect(Object.hasOwn(oauthPro.limit, "input")).toBe(false);
        expect(oauthPro.cost).toEqual([]);
        expect(oauthPro.family).toBe("gemini-pro-google");
        expect(oauthOnly.cost).toEqual([]);
        expect(oauthOnly.family).toBe("gemini-special-family");
        for (const entry of oauthModels) {
          expect(() => Schema.decodeUnknownSync(Model.Info)(entry)).not.toThrow();
        }
      }
    } finally {
      if (prevEnvAuth === undefined) delete process.env.AGY_AUTH_METHOD;
      else process.env.AGY_AUTH_METHOD = prevEnvAuth;
    }
  });

  test("provider.transform populates time.released, Vertex @default catalog lookup, and variant effort settings", async () => {
    const prevEnvAuth = process.env.AGY_AUTH_METHOD;
    delete process.env.AGY_AUTH_METHOD;
    const vertexExactCost = [{ input: 1.5, output: 12, cache: { read: 0.375, write: 0 } }];
    const vertexDefaultCost = [{ input: 3, output: 15, cache: { read: 0.3, write: 3.75 } }];
    const googleDefaultOnlyCost = [{ input: 9, output: 9, cache: { read: 0, write: 0 } }];

    const runTransform = async (
      authCase: { readonly connection?: any; readonly credential?: any },
      catalogByProvider: Record<string, { readonly models: unknown }>,
    ): Promise<any[]> =>
      withTempDir("agy-catalog-metadata-", async (root) => {
        const storage = createReloadTestStorage();
        await storage.set("opencode-agy-client:catalog:v1", {
          version: 1,
          models: [
            {
              id: "gemini-2.5-pro",
              name: "Gemini 2.5 Pro",
              variants: [
                { id: "low", acpModelId: "gemini-2.5-pro-low", thoughtLevel: "low" },
                { id: "high", acpModelId: "gemini-2.5-pro-high", thoughtLevel: " high " },
                { id: "custom-no-effort", acpModelId: "gemini-2.5-pro-custom" },
                { id: "blank-effort", acpModelId: "gemini-2.5-pro-blank", thoughtLevel: "   " },
              ],
              defaultAcpModelId: "gemini-2.5-pro",
              contextLimit: 200_000,
            },
            {
              id: "claude-sonnet-4-5",
              name: "Claude Sonnet 4.5",
              variants: [{ id: "xhigh", acpModelId: "claude-sonnet-4-5-xhigh", thoughtLevel: "xhigh" }],
              defaultAcpModelId: "claude-sonnet-4-5",
            },
            {
              id: "gemini-vertex-fallback-date",
              name: "Gemini Vertex Fallback Date",
              variants: [],
              defaultAcpModelId: "gemini-vertex-fallback-date",
            },
            {
              id: "gemini-uncataloged",
              name: "Gemini Uncataloged",
              variants: [],
              defaultAcpModelId: "gemini-uncataloged",
            },
          ],
          probed: {},
          contextLimits: {},
        });
        await storage.set("opencode-agy-client:integration-migrated:v1", true);

        let addedProvider: any;
        const ctx: any = {
          options: {
            quotaBridge: { enabled: false },
            codeMode: { enabled: false },
            skills: false,
            worktrees: false,
          },
          location: { directory: root, project: { id: "proj_catalog_meta" } },
          storage,
          integration: {
            transform: async () => {},
            connection: {
              active: async () => authCase.connection,
              resolve: async () => (authCase.credential ? { credential: authCase.credential } : undefined),
              status: async () => {},
            },
          },
          provider: {
            reload: async () => {},
            transform: async (fn: (editor: any) => void) => {
              fn({
                get: (id: string) => catalogByProvider[id],
                remove: () => {},
                add: (entry: any) => {
                  addedProvider = entry;
                },
              });
            },
          },
          aisdk: { hook: async () => {} },
          session: {
            hook: async () => {},
            get: async () => ({}),
          },
        };

        const dispose = await (plugin as any).setup(withPluginServices(ctx));
        try {
          expect(addedProvider).toBeDefined();
          return addedProvider.models as any[];
        } finally {
          if (typeof dispose === "function") await dispose();
        }
      });

    const catalogsWithMaps = {
      google: {
        models: new Map<string, any>([
          ["gemini-2.5-pro", { family: "gemini-pro-google", time: { released: 1_742_860_800_000 }, cost: vertexExactCost }],
          // Deliberately keyed with @default under `google` to verify @default fallback is Vertex-only.
          ["claude-sonnet-4-5@default", { family: "should-not-match-google", time: { released: 1_760_000_000_000 }, cost: googleDefaultOnlyCost }],
          ["gemini-vertex-fallback-date", { family: "gemini-fallback", time: { released: 1_745_000_000_000 } }],
          ["gemini-uncataloged", { time: { released: Number.NaN } }],
        ]),
      },
      "google-vertex": {
        models: new Map<string, any>([
          // Exact match takes precedence over @default when both exist.
          ["gemini-2.5-pro", { time: { released: 1_743_000_000_000 }, cost: vertexExactCost }],
          ["gemini-2.5-pro@default", { time: { released: 1_700_000_000_000 }, cost: vertexDefaultCost }],
          // Only @default exists on google-vertex.
          ["claude-sonnet-4-5@default", { family: "claude-sonnet", time: { released: 1_759_104_000_000 }, cost: vertexDefaultCost }],
          // Zero released timestamp in Vertex should fall back to google reference released timestamp.
          ["gemini-vertex-fallback-date", { time: { released: 0 }, cost: vertexExactCost }],
        ]),
      },
    };

    try {
      // 1. agent-platform (google-vertex): exact > @default, @default resolves cost/family/released, fallback to google released on 0
      const vertexModels = await runTransform(
        {
          connection: { id: "conn_vertex_meta", label: "Vertex AI" },
          credential: { type: "external", methodID: "agent-platform" },
        },
        catalogsWithMaps,
      );
      const vertexPro = vertexModels.find((m) => m.id === "gemini-2.5-pro");
      const vertexClaude = vertexModels.find((m) => m.id === "claude-sonnet-4-5");
      const vertexFallbackDate = vertexModels.find((m) => m.id === "gemini-vertex-fallback-date");
      const vertexUncataloged = vertexModels.find((m) => m.id === "gemini-uncataloged");

      expect(vertexPro.time).toEqual({ released: 1_743_000_000_000 });
      expect(vertexPro.cost).toEqual(vertexExactCost);
      expect(vertexPro.settings.compaction).toBeUndefined();
      expect(vertexPro.variants).toEqual([
        { id: "low", settings: { effort: "low" } },
        { id: "high", settings: { effort: "high" } },
        { id: "custom-no-effort" },
        { id: "blank-effort" },
      ]);
      expect(Object.hasOwn(vertexPro.variants[2], "settings")).toBe(false);
      expect(Object.hasOwn(vertexPro.variants[3], "settings")).toBe(false);

      expect(vertexClaude.cost).toEqual(vertexDefaultCost);
      expect(vertexClaude.family).toBe("claude-sonnet");
      expect(vertexClaude.time).toEqual({ released: 1_759_104_000_000 });
      expect(vertexClaude.variants).toEqual([{ id: "xhigh", settings: { effort: "xhigh" } }]);

      expect(vertexFallbackDate.time).toEqual({ released: 1_745_000_000_000 });
      expect(vertexFallbackDate.cost).toEqual(vertexExactCost);
      expect(vertexUncataloged.time).toEqual({ released: 0 });
      for (const entry of vertexModels) {
        expect(() => Schema.decodeUnknownSync(Model.Info)(entry)).not.toThrow();
      }

      // 2. agent-platform with plain-object catalog records also supports @default lookup
      const vertexRecordModels = await runTransform(
        {
          connection: { id: "conn_vertex_record", label: "Vertex AI" },
          credential: { type: "external", methodID: "agent-platform" },
        },
        {
          google: { models: {} },
          "google-vertex": {
            models: {
              "claude-sonnet-4-5@default": {
                family: "claude-sonnet-record",
                time: { released: 1_759_104_000_000 },
                cost: vertexDefaultCost,
              },
            },
          },
        },
      );
      const recordClaude = vertexRecordModels.find((m) => m.id === "claude-sonnet-4-5");
      expect(recordClaude.cost).toEqual(vertexDefaultCost);
      expect(recordClaude.family).toBe("claude-sonnet-record");
      expect(recordClaude.time).toEqual({ released: 1_759_104_000_000 });

      // 3. gemini-api-key (google): uses google time.released and does NOT use @default suffix fallback
      const googleModels = await runTransform(
        {
          connection: { id: "conn_google_meta", label: "Gemini API key" },
          credential: { type: "key", key: "test-gemini-key" },
        },
        catalogsWithMaps,
      );
      const googlePro = googleModels.find((m) => m.id === "gemini-2.5-pro");
      const googleClaude = googleModels.find((m) => m.id === "claude-sonnet-4-5");
      expect(googlePro.time).toEqual({ released: 1_742_860_800_000 });
      expect(googleClaude.cost).toEqual([]);
      expect(googleClaude.family).toBe("claude-sonnet-4-5");
      expect(googleClaude.time).toEqual({ released: 0 });
      for (const entry of googleModels) {
        expect(() => Schema.decodeUnknownSync(Model.Info)(entry)).not.toThrow();
      }

      // 4. OAuth personal: inherits google reference time.released while keeping cost: [] and no @default lookup
      const oauthModels = await runTransform(
        {
          connection: { id: "conn_oauth_meta", label: "Personal" },
          credential: { type: "external", methodID: "oauth-personal" },
        },
        catalogsWithMaps,
      );
      const oauthPro = oauthModels.find((m) => m.id === "gemini-2.5-pro");
      const oauthClaude = oauthModels.find((m) => m.id === "claude-sonnet-4-5");
      expect(oauthPro.time).toEqual({ released: 1_742_860_800_000 });
      expect(oauthPro.cost).toEqual([]);
      expect(oauthClaude.time).toEqual({ released: 0 });
      expect(oauthClaude.cost).toEqual([]);
      for (const entry of oauthModels) {
        expect(() => Schema.decodeUnknownSync(Model.Info)(entry)).not.toThrow();
      }
    } finally {
      if (prevEnvAuth === undefined) delete process.env.AGY_AUTH_METHOD;
      else process.env.AGY_AUTH_METHOD = prevEnvAuth;
    }
  });
});

async function drainStream(
  stream: ReadableStream<any>,
): Promise<{ readonly text: string; readonly rawFinish?: string; readonly unifiedFinish?: string; readonly error?: unknown }> {
  const chunks: string[] = [];
  let rawFinish: string | undefined;
  let unifiedFinish: string | undefined;
  let error: unknown;
  const reader = stream.getReader();
  while (true) {
    const next = await reader.read();
    if (next.done) break;
    if (next.value?.type === "text-delta" && typeof next.value.delta === "string") chunks.push(next.value.delta);
    if (next.value?.type === "error") error = next.value.error;
    if (next.value?.type === "finish") {
      rawFinish = next.value.finishReason?.raw;
      unifiedFinish = next.value.finishReason?.unified;
    }
  }
  return { text: chunks.join(""), rawFinish, unifiedFinish, error };
}

function makeFakeTurn(
  modelID: string,
  captured: { text: string; rawFinish?: string; unifiedFinish?: string; error?: unknown },
): any {
  return {
    modelID,
    partSeq: 0,
    activeNativeTools: new Map(),
    emittedStepCallIds: new Set(),
    pendingStepCallIds: new Set(),
    resolvedQuestionsByCallId: new Map(),
    resolvedQuestionQueue: [],
    hasStreamedContent: false,
    controller: {
      enqueue(part: any) {
        if (part?.type === "text-delta" && typeof part.delta === "string") captured.text += part.delta;
        if (part?.type === "error") captured.error = part.error;
        if (part?.type === "finish") {
          captured.rawFinish = part.finishReason?.raw;
          captured.unifiedFinish = part.finishReason?.unified;
        }
      },
      close() {},
    },
  };
}

describe("quota error classification and bucket cooldown policy", () => {
  test("enforces 60s minimum floor for short burst and unavailable errors and surfaces model/API-key guidance", async () => {
    await withTempDir("agy-quota-floor-", async (root) => {
      const storage = createReloadTestStorage();
      const bridge = createReloadTestBridge({
        directory: root,
        storage,
        session: { get: async () => ({}) },
      });
      try {
        const session = (bridge as any).getOrCreateSession("ses_floor");

        // Short burst retry (15s) must still observe the 60s minimum floor.
        const burstCaptured = { text: "", rawFinish: undefined as string | undefined, unifiedFinish: undefined as string | undefined, error: undefined as unknown };
        const burstTurn = makeFakeTurn("gemini-4-hydrogen-low", burstCaptured);
        session.activeTurn = burstTurn;
        const beforeBurst = Date.now();
        (bridge as any).handleUpstreamApiError(
          session,
          burstTurn,
          "RESOURCE_EXHAUSTED (code 429): Too many requests per minute. Please retry in 15s.",
          undefined,
          undefined,
          "gemini-4-hydrogen-low",
          true,
        );
        const burstCooldown = (bridge as any).cooldownForModel("gemini-4-hydrogen-low");
        expect(burstCooldown?.kind).toBe("burst");
        expect(burstCooldown?.retrySeconds).toBe(15);
        expect(burstCooldown.until - beforeBurst).toBeGreaterThanOrEqual(COOLDOWN_MIN_MS - 250);
        expect(burstCooldown.until - beforeBurst).toBeLessThanOrEqual(COOLDOWN_MIN_MS + 2_000);
        expect(burstCaptured.text).toBe("");
        expect(burstCaptured.unifiedFinish).toBe("error");
        expect(burstCaptured.rawFinish).toBe("quota_cooldown");
        expect(APICallError.isInstance(burstCaptured.error)).toBe(true);
        const burstErr = burstCaptured.error as APICallError;
        expect(burstErr.statusCode).toBe(429);
        expect(burstErr.isRetryable).toBe(false);
        expect(Number(burstErr.responseHeaders?.["retry-after"])).toBeGreaterThanOrEqual(59);
        expect(burstErr.message).toContain("60s cooldown");
        expect(burstErr.message).toContain("15s");

        // Unavailable / zero-quota model stays at 60s floor and suggests switching model or API key.
        (bridge as any).cooldownsByBucket.clear();
        const unavailCaptured = { text: "", rawFinish: undefined as string | undefined, unifiedFinish: undefined as string | undefined, error: undefined as unknown };
        const unavailTurn = makeFakeTurn("claude-sonnet-4-6", unavailCaptured);
        session.activeTurn = unavailTurn;
        const beforeUnavail = Date.now();
        (bridge as any).handleUpstreamApiError(
          session,
          unavailTurn,
          "RESOURCE_EXHAUSTED (code 429): Quota exceeded for metric generate_content_free_tier_requests, limit: 0. Retry in 5h.",
          undefined,
          undefined,
          "claude-sonnet-4-6",
          false,
        );
        const unavailCooldown = (bridge as any).cooldownForModel("claude-sonnet-4-6");
        expect(unavailCooldown?.kind).toBe("unavailable");
        expect(unavailCooldown.until - beforeUnavail).toBeGreaterThanOrEqual(COOLDOWN_MIN_MS - 250);
        expect(unavailCooldown.until - beforeUnavail).toBeLessThanOrEqual(COOLDOWN_MIN_MS + 2_000);
        expect(unavailCaptured.text).toBe("");
        expect(unavailCaptured.unifiedFinish).toBe("error");
        expect(unavailCaptured.rawFinish).toBe("quota_cooldown");
        expect(APICallError.isInstance(unavailCaptured.error)).toBe(true);
        const unavailErr = unavailCaptured.error as APICallError;
        expect(unavailErr.statusCode).toBe(429);
        expect(unavailErr.isRetryable).toBe(false);
        expect(unavailErr.responseBody).toContain("insufficient_quota");
        expect(unavailErr.message).toContain("model unavailable or zero quota");
        expect(unavailErr.message).toContain("/connect");

        const blocked = await drainStream(
          (
            await bridge.createLanguageModel("claude-sonnet-4-6").doStream({
              prompt: [{ role: "user", content: [{ type: "text", text: "hi" }] }],
              headers: { "x-opencode-session-id": "ses_floor", "x-opencode-request-kind": "primary" },
            } as any)
          ).stream,
        );
        expect(blocked.text).toBe("");
        expect(blocked.unifiedFinish).toBe("error");
        expect(blocked.rawFinish).toBe("circuit_open");
        expect(APICallError.isInstance(blocked.error)).toBe(true);
        const blockedErr = blocked.error as APICallError;
        expect(blockedErr.statusCode).toBe(429);
        expect(blockedErr.isRetryable).toBe(false);
        expect(Number(blockedErr.responseHeaders?.["retry-after"])).toBeGreaterThanOrEqual(1);
        expect(blockedErr.message).toContain("model unavailable or zero quota");
        expect(blockedErr.message).toContain("/connect");
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("extends allowance bucket cooldown to parsed reset duration, caps at 24h, leaves sibling buckets usable, and formats status", async () => {
    await withTempDir("agy-quota-extend-", async (root) => {
      const storage = createReloadTestStorage();
      let activeMethod: "oauth-personal" | "agent-platform" = "oauth-personal";
      const procSpawns: string[] = [];
      const ctx: any = {
        location: { directory: root, project: { id: "proj_quota" } },
        storage,
        permission: { assert: async () => {} },
        provider: { reload: async () => {} },
        integration: {
          connection: {
            active: async () => ({ id: `conn_${activeMethod}`, label: activeMethod }),
            resolve: async () => ({ credential: { type: "external", methodID: activeMethod } }),
            status: async () => {},
          },
        },
        session: { get: async ({ sessionID }: any) => ({ id: sessionID, location: { directory: root } }) },
      };
      const bridge = new AgySessionBridge(ctx, root, {
        disableHandover: true,
        codeMode: { enabled: false },
        skills: false,
        worktrees: false,
        createProc: (options: any): any => {
          procSpawns.push(options?.env?.OPENCODE_SESSION_ID ?? "unknown");
          const handlers = { onUpdate: options?.onUpdate, onExit: options?.onExit };
          return {
            isClosed: false,
            agentVersion: "1.6.0",
            supportsEmbeddedContext: () => true,
            supportsImage: () => true,
            supportsResumeSession: () => true,
            supportsForkSession: () => true,
            supportsCloseSession: () => true,
            initialize: async () => ({ agentInfo: { version: "1.6.0" } }),
            authenticateIfConfigured: async () => false,
            withAuthRetry: async <T,>(fn: () => Promise<T>) => await fn(),
            newSession: async () => ({ sessionId: "acp-sib-1", models: { currentModelId: "claude-sonnet-4-6" } }),
            setConfigOption: async () => ({ configOptions: [] }),
            setModel: async () => ({}),
            prompt: async () => {
              handlers.onUpdate?.("acp-sib-1", { sessionUpdate: "agent_message_chunk", content: { type: "text", text: "sibling ok" } });
              return { stopReason: "end_turn" };
            },
            notifyCancel: () => {},
            closeSession: async () => {},
            rebindHandlers: (next: any) => Object.assign(handlers, next),
            setMcpServers: () => {},
            dispose: async () => {},
          };
        },
      });

      try {
        await bridge.resolveAuth();
        const session = (bridge as any).getOrCreateSession("ses_ext");
        const captured = { text: "", rawFinish: undefined as string | undefined, unifiedFinish: undefined as string | undefined, error: undefined as unknown };
        const turn = makeFakeTurn("gemini-4-hydrogen-low", captured);
        session.activeTurn = turn;

        const before = Date.now();
        (bridge as any).handleUpstreamApiError(
          session,
          turn,
          "5-hour usage limit reached. Please retry in 5h18m24s.",
          undefined,
          undefined,
          "gemini-4-hydrogen-low",
          true,
        );

        const geminiCooldown = (bridge as any).cooldownForModel("gemini-4-hydrogen-low");
        expect(geminiCooldown?.bucket).toBe("gemini");
        expect(geminiCooldown?.kind).toBe("allowance");
        expect(geminiCooldown?.retrySeconds).toBe(19_104);
        expect(geminiCooldown.until - before).toBeGreaterThanOrEqual(19_104_000 - 2_000);
        expect(geminiCooldown.until - before).toBeLessThanOrEqual(19_104_000 + 2_000);
        expect(captured.text).toBe("");
        expect(captured.unifiedFinish).toBe("error");
        expect(captured.rawFinish).toBe("quota_cooldown");
        expect(APICallError.isInstance(captured.error)).toBe(true);
        const capAllowanceErr = captured.error as APICallError;
        expect(capAllowanceErr.statusCode).toBe(429);
        expect(capAllowanceErr.isRetryable).toBe(false);
        expect(Number(capAllowanceErr.responseHeaders?.["retry-after"])).toBeGreaterThanOrEqual(19_100);
        expect(capAllowanceErr.message).toContain("resets in 5h 18m");

        // Status surfaces human-readable remaining duration and kind.
        expect(bridge.getStatusMarkdown("ses_ext")).toContain("Cooldown (`gemini`, allowance): 5h 18m remaining");
        expect(bridge.getStatusSummary("ses_ext")).toContain("Cooldown [gemini allowance]: 5h 18m remaining");

        // Covered gemini model is blocked by circuit_open with human-readable duration.
        const blocked = await drainStream(
          (
            await bridge.createLanguageModel("gemini-4-neon").doStream({
              prompt: [{ role: "user", content: [{ type: "text", text: "blocked?" }] }],
              headers: { "x-opencode-session-id": "ses_ext", "x-opencode-request-kind": "primary" },
            } as any)
          ).stream,
        );
        expect(blocked.text).toBe("");
        expect(blocked.unifiedFinish).toBe("error");
        expect(blocked.rawFinish).toBe("circuit_open");
        expect(APICallError.isInstance(blocked.error)).toBe(true);
        const blockedExtErr = blocked.error as APICallError;
        expect(blockedExtErr.statusCode).toBe(429);
        expect(blockedExtErr.isRetryable).toBe(false);
        expect(Number(blockedExtErr.responseHeaders?.["retry-after"])).toBeGreaterThanOrEqual(19_000);
        expect(blockedExtErr.message).toContain("5h 18m remaining");

        // Sibling claude-gpt bucket remains usable without tripping circuit_open.
        expect((bridge as any).cooldownForModel("claude-sonnet-4-6")).toBeUndefined();
        const sibling = await drainStream(
          (
            await bridge.createLanguageModel("claude-sonnet-4-6").doStream({
              prompt: [{ role: "user", content: [{ type: "text", text: "sibling works" }] }],
              headers: { "x-opencode-session-id": "ses_sib", "x-opencode-request-kind": "primary" },
            } as any)
          ).stream,
        );
        expect(sibling.error).toBeUndefined();
        expect(sibling.unifiedFinish).toBe("stop");
        expect(sibling.rawFinish).toBe("end_turn");
        expect(sibling.text).toContain("sibling ok");
        expect(procSpawns).toHaveLength(1);

        // Huge/malformed reset window is capped at 24h (COOLDOWN_MAX_MS).
        (bridge as any).cooldownsByBucket.clear();
        const capCaptured = { text: "", rawFinish: undefined as string | undefined, unifiedFinish: undefined as string | undefined, error: undefined as unknown };
        const capTurn = makeFakeTurn("gemini-4-hydrogen-low", capCaptured);
        session.activeTurn = capTurn;
        const beforeCap = Date.now();
        (bridge as any).handleUpstreamApiError(
          session,
          capTurn,
          "Individual quota reached. Quota resets in 999h.",
          undefined,
          undefined,
          "gemini-4-hydrogen-low",
          false,
        );
        const cappedCooldown = (bridge as any).cooldownForModel("gemini-4-hydrogen-low");
        expect(cappedCooldown.until - beforeCap).toBeGreaterThanOrEqual(COOLDOWN_MAX_MS - 2_000);
        expect(cappedCooldown.until - beforeCap).toBeLessThanOrEqual(COOLDOWN_MAX_MS + 2_000);
        expect(APICallError.isInstance(capCaptured.error)).toBe(true);
        expect((capCaptured.error as APICallError).message).toContain("1d cooldown");

        const cappedBlocked = await drainStream(
          (
            await bridge.createLanguageModel("gemini-4-hydrogen-low").doStream({
              prompt: [{ role: "user", content: [{ type: "text", text: "still capped?" }] }],
              headers: { "x-opencode-session-id": "ses_ext", "x-opencode-request-kind": "primary" },
            } as any)
          ).stream,
        );
        expect(cappedBlocked.text).toBe("");
        expect(cappedBlocked.unifiedFinish).toBe("error");
        expect(cappedBlocked.rawFinish).toBe("circuit_open");
        expect(APICallError.isInstance(cappedBlocked.error)).toBe(true);
        const cappedBlockedErr = cappedBlocked.error as APICallError;
        expect(cappedBlockedErr.statusCode).toBe(429);
        expect(cappedBlockedErr.isRetryable).toBe(false);
        expect(cappedBlockedErr.message).toContain("1d remaining");
        expect(cappedBlockedErr.message).toContain("quota resets in");

        // Switching credentials to a new auth identity clears bucket cooldowns.
        activeMethod = "agent-platform";
        await bridge.handleCredentialChanged("agy-client");
        expect((bridge as any).cooldownForModel("gemini-4-hydrogen-low")).toBeUndefined();

        // Global 403 / PERMISSION_DENIED stays at 60s even when text mentions a longer duration.
        const globalCaptured = { text: "", rawFinish: undefined as string | undefined, unifiedFinish: undefined as string | undefined, error: undefined as unknown };
        const globalTurn = makeFakeTurn("gemini-4-hydrogen-low", globalCaptured);
        session.activeTurn = globalTurn;
        const beforeGlobal = Date.now();
        (bridge as any).handleUpstreamApiError(
          session,
          globalTurn,
          "PERMISSION_DENIED (code 403): access denied; retry in 5h.",
          undefined,
          undefined,
          "gemini-4-hydrogen-low",
          false,
        );
        const globalCooldown = (bridge as any).cooldownForModel("claude-sonnet-4-6");
        expect(globalCooldown?.bucket).toBe("global");
        expect(globalCooldown.until - beforeGlobal).toBeGreaterThanOrEqual(COOLDOWN_MIN_MS - 250);
        expect(globalCooldown.until - beforeGlobal).toBeLessThanOrEqual(COOLDOWN_MIN_MS + 2_000);
        expect(globalCaptured.text).toBe("");
        expect(globalCaptured.unifiedFinish).toBe("error");
        expect(globalCaptured.rawFinish).toBe("api_error_halted");
        expect(APICallError.isInstance(globalCaptured.error)).toBe(true);
        const globalErr = globalCaptured.error as APICallError;
        expect(globalErr.statusCode).toBe(403);
        expect(globalErr.isRetryable).toBe(false);
        expect(Number(globalErr.responseHeaders?.["retry-after"])).toBeGreaterThanOrEqual(59);
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });
});

describe("history checkpoint interrupted state", () => {
  test("parseHistoryCheckpoints accepts legacy arrays and object records", () => {
    const legacy = [
      { hash: "h1", role: "user" },
      { hash: "", role: "user" },
      { hash: "h2", role: "invalid" },
      { hash: "h3", role: "assistant" },
    ];
    expect(parseHistoryCheckpoints(legacy)).toEqual({
      checkpoints: [
        { hash: "h1", role: "user" },
        { hash: "h3", role: "assistant" },
      ],
      interrupted: false,
    });
    expect(
      parseHistoryCheckpoints({
        checkpoints: [{ hash: "h1", role: "user" }],
        interrupted: true,
      }),
    ).toEqual({
      checkpoints: [{ hash: "h1", role: "user" }],
      interrupted: true,
    });
    expect(
      parseHistoryCheckpoints({
        checkpoints: [{ hash: "h1", role: "user" }],
      }),
    ).toEqual({
      checkpoints: [{ hash: "h1", role: "user" }],
      interrupted: false,
    });
    expect(parseHistoryCheckpoints({ checkpoints: [], interrupted: true })).toEqual({
      checkpoints: [],
      interrupted: false,
    });
    expect(parseHistoryCheckpoints(undefined)).toEqual({
      checkpoints: [],
      interrupted: false,
    });
  });

  const makeHistoryBridgeHarness = (
    directory: string,
    options: {
      readonly storage?: ReturnType<typeof createReloadTestStorage>;
      readonly onPrompt: (args: {
        readonly callIndex: number;
        readonly sessionId: string;
        readonly blocks: readonly any[];
        readonly handlers: { onUpdate?: (...args: any[]) => void };
        readonly registerCancel: (fn: () => void) => void;
      }) => Promise<any>;
    },
  ) => {
    const storage = options.storage ?? createReloadTestStorage();
    const newSessionIds: string[] = [];
    const promptCalls: Array<{ readonly sessionId: string; readonly blocks: readonly any[] }> = [];
    let nextProcId = 0;
    let nextSessionNum = 0;
    let promptCallCount = 0;

    const makeProc = (procOptions: any): any => {
      const id = ++nextProcId;
      const handlers = { onUpdate: procOptions?.onUpdate, onExit: procOptions?.onExit };
      let cancelCallback: (() => void) | undefined;
      const proc: any = {
        id,
        isClosed: false,
        agentVersion: "1.6.0",
        supportsEmbeddedContext: () => true,
        supportsImage: () => true,
        supportsResumeSession: () => true,
        supportsForkSession: () => true,
        supportsCloseSession: () => true,
        initialize: async () => ({ agentInfo: { version: "1.6.0" } }),
        authenticateIfConfigured: async () => false,
        withAuthRetry: async <T,>(fn: () => Promise<T>) => await fn(),
        newSession: async () => {
          const sid = `acp-${++nextSessionNum}`;
          newSessionIds.push(sid);
          return { sessionId: sid, models: { currentModelId: "gemini-4-neon" } };
        },
        resumeSession: async (sid: string) => ({ sessionId: sid, models: { currentModelId: "gemini-4-neon" } }),
        forkSession: async () => ({ sessionId: `acp-fork-${++nextSessionNum}`, models: { currentModelId: "gemini-4-neon" } }),
        setConfigOption: async () => ({ configOptions: [] }),
        setModel: async () => ({}),
        prompt: async (sessionId: string, blocks: readonly any[]) => {
          const callIndex = ++promptCallCount;
          promptCalls.push({ sessionId, blocks });
          cancelCallback = undefined;
          return await options.onPrompt({
            callIndex,
            sessionId,
            blocks,
            handlers,
            registerCancel: (fn) => {
              cancelCallback = fn;
            },
          });
        },
        notifyCancel: () => {
          cancelCallback?.();
        },
        closeSession: async () => {},
        rebindHandlers: (next: any) => Object.assign(handlers, next),
        setMcpServers: () => {},
        dispose: async () => {
          if (proc.isClosed) return;
          proc.isClosed = true;
          handlers.onExit?.(0, null, "");
        },
      };
      return proc;
    };

    const bridge = new AgySessionBridge(
      {
        location: { directory, project: { id: "proj_history" } },
        storage,
        permission: { assert: async () => {} },
        provider: { reload: async () => {} },
        session: { get: async ({ sessionID }: any) => ({ id: sessionID, location: { directory } }) },
      } as any,
      directory,
      {
        codeMode: { enabled: false },
        skills: false,
        worktrees: false,
        disableHandover: true,
        createProc: makeProc,
      },
    );

    const drainStream = async (stream: ReadableStream<any>) => {
      const chunks: any[] = [];
      const reader = stream.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks.push(value);
      }
      return chunks;
    };

    return { bridge, storage, newSessionIds, promptCalls, drainStream };
  };

  test("persists interrupted checkpoints on cancel resolution and catch, continues without reset/handoff, and clears interrupted on next completion", async () => {
    await withTempDir("agy-interrupt-sync-", async (directory) => {
      for (const cancelMode of ["resolve", "reject"] as const) {
        const sid = `ses_int_${cancelMode}`;
        const historyKey = `opencode-agy-client:history:${sid}`;
        let promptStarted: () => void = () => {};
        const waitPromptStarted = new Promise<void>((resolve) => {
          promptStarted = resolve;
        });

        const harness = makeHistoryBridgeHarness(directory, {
          onPrompt: async ({ callIndex, sessionId, handlers, registerCancel }) => {
            if (callIndex === 1) {
              handlers.onUpdate?.(sessionId, {
                sessionUpdate: "agent_message_chunk",
                content: { type: "text", text: "Partial streamed text" },
              });
              promptStarted();
              return await new Promise((resolve, reject) => {
                registerCancel(() => {
                  if (cancelMode === "resolve") resolve({ stopReason: "cancelled" });
                  else reject(new Error("Request cancelled"));
                });
              });
            }
            handlers.onUpdate?.(sessionId, {
              sessionUpdate: "agent_message_chunk",
              content: { type: "text", text: "Completed reply" },
            });
            return { stopReason: "end_turn" };
          },
        });

        try {
          const model = harness.bridge.createLanguageModel("gemini-4-neon");
          const user1 = { role: "user", content: [{ type: "text", text: "Start long task" }] };
          const turn1 = await model.doStream({
            prompt: [user1],
            headers: { "x-opencode-session-id": sid, "x-opencode-request-kind": "primary", "x-opencode-agent": "build" },
          } as any);
          const drain1 = harness.drainStream(turn1.stream);
          await waitPromptStarted;
          await harness.bridge.handleInterrupt(sid, "Interrupted by user");
          await drain1;

          const savedAfterCancel = harness.storage.data.get(historyKey) as { checkpoints: unknown[]; interrupted: boolean };
          expect(savedAfterCancel).toEqual({
            checkpoints: fingerprintPromptGroups([user1]).map(({ hash, role }) => ({ hash, role })),
            interrupted: true,
          });
          expect(harness.newSessionIds).toHaveLength(1);

          // Next turn includes OpenCode's unmarked partial assistant reply; should continue without reset or handoff.
          const partialAssistant = { role: "assistant", content: [{ type: "text", text: "Partial streamed text" }] };
          const user2 = { role: "user", content: [{ type: "text", text: "Continue cleanly" }] };
          const turn2 = await model.doStream({
            prompt: [user1, partialAssistant, user2],
            headers: { "x-opencode-session-id": sid, "x-opencode-request-kind": "primary", "x-opencode-agent": "build" },
          } as any);
          await harness.drainStream(turn2.stream);

          expect(harness.newSessionIds).toHaveLength(1);
          const secondBlocksText = harness.promptCalls[1].blocks.map((b: any) => String(b.text ?? "")).join("\n");
          expect(secondBlocksText).toContain("Continue cleanly");
          expect(secondBlocksText).not.toContain("Partial streamed text");
          expect(secondBlocksText).not.toContain("Context from external-provider turns");
          expect(secondBlocksText).not.toContain("Conversation handoff");

          const savedAfterComplete = harness.storage.data.get(historyKey) as { checkpoints: unknown[]; interrupted: boolean };
          expect(savedAfterComplete.interrupted).toBe(false);
          expect(savedAfterComplete.checkpoints).toHaveLength(3);
        } finally {
          await harness.bridge.disposeAll({ allowHandover: false });
        }
      }
    });
  });

  test("interrupted turn followed by an external model turn catches up only after the skipped partial reply", async () => {
    await withTempDir("agy-interrupt-ext-", async (directory) => {
      const sid = "ses_int_ext";
      let promptStarted: () => void = () => {};
      const waitPromptStarted = new Promise<void>((resolve) => {
        promptStarted = resolve;
      });

      const harness = makeHistoryBridgeHarness(directory, {
        onPrompt: async ({ callIndex, sessionId, handlers, registerCancel }) => {
          if (callIndex === 1) {
            promptStarted();
            return await new Promise((resolve) => {
              registerCancel(() => resolve({ stopReason: "cancelled" }));
            });
          }
          handlers.onUpdate?.(sessionId, {
            sessionUpdate: "agent_message_chunk",
            content: { type: "text", text: "Back on Antigravity" },
          });
          return { stopReason: "end_turn" };
        },
      });

      try {
        const model = harness.bridge.createLanguageModel("gemini-4-neon");
        const user1 = { role: "user", content: [{ type: "text", text: "Initial request" }] };
        const turn1 = await model.doStream({
          prompt: [user1],
          headers: { "x-opencode-session-id": sid, "x-opencode-request-kind": "primary", "x-opencode-agent": "build" },
        } as any);
        const drain1 = harness.drainStream(turn1.stream);
        await waitPromptStarted;
        await harness.bridge.handleInterrupt(sid, "Interrupted by user");
        await drain1;

        const turn2 = await model.doStream({
          prompt: [
            user1,
            { role: "assistant", content: [{ type: "text", text: "Interrupted partial fragment" }] },
            { role: "user", content: [{ type: "text", text: "External follow-up" }] },
            { role: "assistant", content: [{ type: "text", text: "External model answer" }] },
            { role: "user", content: [{ type: "text", text: "Resume with Antigravity" }] },
          ],
          headers: { "x-opencode-session-id": sid, "x-opencode-request-kind": "primary", "x-opencode-agent": "build" },
        } as any);
        await harness.drainStream(turn2.stream);

        expect(harness.newSessionIds).toHaveLength(1);
        const secondBlocksText = harness.promptCalls[1].blocks.map((b: any) => String(b.text ?? "")).join("\n");
        expect(secondBlocksText).toContain("Context from external-provider turns");
        expect(secondBlocksText).toContain("External follow-up");
        expect(secondBlocksText).toContain("External model answer");
        expect(secondBlocksText).not.toContain("Interrupted partial fragment");
      } finally {
        await harness.bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("interrupted ACP turn after a completed tool call continues on the existing ACP session", async () => {
    await withTempDir("agy-interrupt-completed-tool-", async (directory) => {
      const sid = "ses_int_completed_tool";
      const historyKey = `opencode-agy-client:history:${sid}`;
      let promptStarted: () => void = () => {};
      const waitPromptStarted = new Promise<void>((resolve) => {
        promptStarted = resolve;
      });

      const harness = makeHistoryBridgeHarness(directory, {
        onPrompt: async ({ callIndex, sessionId, handlers, registerCancel }) => {
          if (callIndex === 1) {
            handlers.onUpdate?.(sessionId, {
              sessionUpdate: "tool_call",
              toolCallId: "tc_done",
              name: "read",
              title: "Read README.md",
              rawInput: { path: "README.md" },
            });
            handlers.onUpdate?.(sessionId, {
              sessionUpdate: "tool_call_update",
              toolCallId: "tc_done",
              status: "completed",
              rawOutput: "readme contents",
            });
            handlers.onUpdate?.(sessionId, {
              sessionUpdate: "agent_message_chunk",
              content: { type: "text", text: "Partial streamed text after tool" },
            });
            promptStarted();
            return await new Promise((resolve) => {
              registerCancel(() => resolve({ stopReason: "cancelled" }));
            });
          }
          handlers.onUpdate?.(sessionId, {
            sessionUpdate: "agent_message_chunk",
            content: { type: "text", text: "Continued on same session" },
          });
          return { stopReason: "end_turn" };
        },
      });

      try {
        const model = harness.bridge.createLanguageModel("gemini-4-neon");
        const user1 = { role: "user", content: [{ type: "text", text: "Read the readme" }] };
        const turn1 = await model.doStream({
          prompt: [user1],
          headers: { "x-opencode-session-id": sid, "x-opencode-request-kind": "primary", "x-opencode-agent": "build" },
        } as any);
        const drain1 = harness.drainStream(turn1.stream);
        await waitPromptStarted;
        await harness.bridge.handleInterrupt(sid, "Interrupted by user");
        await drain1;

        const savedAfterCancel = harness.storage.data.get(historyKey) as { checkpoints: unknown[]; interrupted: boolean };
        expect(savedAfterCancel).toEqual({
          checkpoints: fingerprintPromptGroups([user1]).map(({ hash, role }) => ({ hash, role })),
          interrupted: true,
        });
        expect(harness.newSessionIds).toHaveLength(1);

        const assistantWithCompletedTool = {
          role: "assistant",
          providerMetadata: { "agy-client": { acp: true } },
          content: [
            { type: "tool-call", toolCallId: "tc_done", toolName: "read", input: { path: "README.md" }, providerExecuted: true },
            { type: "tool-result", toolCallId: "tc_done", toolName: "read", output: { type: "json", value: "readme contents" } },
            { type: "text", text: "Partial streamed text after tool" },
          ],
        };
        const user2 = { role: "user", content: [{ type: "text", text: "Continue after interrupt" }] };
        const turn2 = await model.doStream({
          prompt: [user1, assistantWithCompletedTool, user2],
          headers: { "x-opencode-session-id": sid, "x-opencode-request-kind": "primary", "x-opencode-agent": "build" },
        } as any);
        await harness.drainStream(turn2.stream);

        expect(harness.newSessionIds).toHaveLength(1);
        const secondBlocksText = harness.promptCalls[1].blocks.map((b: any) => String(b.text ?? "")).join("\n");
        expect(secondBlocksText).toContain("Continue after interrupt");
        expect(secondBlocksText).not.toContain("Partial streamed text after tool");
        expect(secondBlocksText).not.toContain("Context from external-provider turns");
        expect(secondBlocksText).not.toContain("Conversation handoff");
        const savedAfterComplete = harness.storage.data.get(historyKey) as { checkpoints: unknown[]; interrupted: boolean };
        expect(savedAfterComplete.interrupted).toBe(false);
      } finally {
        await harness.bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("interrupted turn with tool-call resets ACP, API errors do not persist interrupted, reset clears state, and fork preserves checkpoints", async () => {
    await withTempDir("agy-interrupt-guards-", async (directory) => {
      // 1) Interrupted turn with tool-call triggers reset instead of skipping.
      const sidTool = "ses_int_tool";
      let startedTool: () => void = () => {};
      const waitTool = new Promise<void>((resolve) => {
        startedTool = resolve;
      });
      const harness = makeHistoryBridgeHarness(directory, {
        onPrompt: async ({ callIndex, sessionId, handlers, registerCancel }) => {
          if (callIndex === 1) {
            startedTool();
            return await new Promise((resolve) => {
              registerCancel(() => resolve({ stopReason: "cancelled" }));
            });
          }
          if (callIndex === 3) {
            throw new Error("RESOURCE_EXHAUSTED (code 429)");
          }
          handlers.onUpdate?.(sessionId, {
            sessionUpdate: "agent_message_chunk",
            content: { type: "text", text: "ok" },
          });
          return { stopReason: "end_turn" };
        },
      });

      try {
        const model = harness.bridge.createLanguageModel("gemini-4-neon");
        const user1 = { role: "user", content: [{ type: "text", text: "Run tool" }] };
        const turn1 = await model.doStream({
          prompt: [user1],
          headers: { "x-opencode-session-id": sidTool, "x-opencode-request-kind": "primary", "x-opencode-agent": "build" },
        } as any);
        const drain1 = harness.drainStream(turn1.stream);
        await waitTool;
        await harness.bridge.handleInterrupt(sidTool, "Interrupted by user");
        await drain1;

        const turn2 = await model.doStream({
          prompt: [
            user1,
            {
              role: "assistant",
              content: [{ type: "tool-call", toolCallId: "tc_1", toolName: "read", input: { path: "a.ts" } }],
            },
            { role: "user", content: [{ type: "text", text: "After tool interrupt" }] },
          ],
          headers: { "x-opencode-session-id": sidTool, "x-opencode-request-kind": "primary", "x-opencode-agent": "build" },
        } as any);
        await harness.drainStream(turn2.stream);
        expect(harness.newSessionIds).toHaveLength(2);

        // 2) handleSessionForked preserves checkpoints in object format.
        await harness.bridge.handleSessionForked("ses_int_fork_child", {
          parentID: sidTool,
          boundary: { type: "through" },
        });
        const forkedHistory = harness.storage.data.get("opencode-agy-client:history:ses_int_fork_child") as {
          checkpoints: unknown[];
          interrupted: boolean;
        };
        expect(forkedHistory.interrupted).toBe(false);
        expect(forkedHistory.checkpoints.length).toBeGreaterThan(0);

        // 3) API error abort must not persist interrupted checkpoints.
        const sidApi = "ses_int_api";
        const turnApi = await model.doStream({
          prompt: [{ role: "user", content: [{ type: "text", text: "Trigger quota" }] }],
          headers: { "x-opencode-session-id": sidApi, "x-opencode-request-kind": "primary", "x-opencode-agent": "build" },
        } as any);
        await harness.drainStream(turnApi.stream);
        expect(harness.storage.data.has(`opencode-agy-client:history:${sidApi}`)).toBe(false);

        // 4) resetSession clears persisted history and interrupted state.
        await harness.bridge.resetSession(sidTool, { reason: "test reset" });
        expect(harness.storage.data.has(`opencode-agy-client:history:${sidTool}`)).toBe(false);
      } finally {
        await harness.bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("revert rebuild persists checkpoints only up to the last closed tool pair", async () => {
    await withTempDir("agy-revert-boundary-", async (directory) => {
      const sid = "ses_revert_boundary";
      const historyKey = `opencode-agy-client:history:${sid}`;
      const harness = makeHistoryBridgeHarness(directory, {
        onPrompt: async ({ sessionId, handlers }) => {
          handlers.onUpdate?.(sessionId, {
            sessionUpdate: "agent_message_chunk",
            content: { type: "text", text: "completed" },
          });
          return { stopReason: "end_turn" };
        },
      });

      try {
        const model = harness.bridge.createLanguageModel("gemini-4-neon");
        const headers = {
          "x-opencode-session-id": sid,
          "x-opencode-request-kind": "primary",
          "x-opencode-agent": "build",
        };
        const user1 = { role: "user", content: [{ type: "text", text: "Start the task" }] };
        const turn1 = await model.doStream({ prompt: [user1], headers } as any);
        await harness.drainStream(turn1.stream);
        expect(harness.storage.data.get(historyKey)).toEqual({
          checkpoints: fingerprintPromptGroups([user1]).map(({ hash, role }) => ({ hash, role })),
          interrupted: false,
        });

        harness.bridge.markRevertStaged(sid, true);
        const danglingCall = {
          role: "assistant",
          content: [{ type: "tool-call", toolCallId: "tc_revert", toolName: "read", input: { path: "a.ts" } }],
        };
        const user2 = { role: "user", content: [{ type: "text", text: "After the revert" }] };
        const turn2 = await model.doStream({ prompt: [user1, danglingCall, user2], headers } as any);
        await harness.drainStream(turn2.stream);

        expect(harness.newSessionIds).toHaveLength(2);
        expect(harness.storage.data.get(historyKey)).toEqual({
          checkpoints: fingerprintPromptGroups([user1]).map(({ hash, role }) => ({ hash, role })),
          interrupted: false,
        });
      } finally {
        await harness.bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("upgrades legacy array history checkpoints seamlessly on read and completion", async () => {
    await withTempDir("agy-legacy-history-", async (directory) => {
      const sid = "ses_legacy_hist";
      const storage = createReloadTestStorage();
      const user1 = { role: "user", content: [{ type: "text", text: "Legacy turn 1" }] };
      const assistant1 = {
        role: "assistant",
        providerMetadata: { "agy-client": { acp: true } },
        content: [{ type: "text", text: "Legacy reply 1" }],
      };
      storage.data.set(`opencode-agy-client:session:${sid}`, "acp-legacy-1");
      storage.data.set(
        `opencode-agy-client:history:${sid}`,
        fingerprintPromptGroups([user1]).map(({ hash, role }) => ({ hash, role })),
      );

      const harness = makeHistoryBridgeHarness(directory, {
        storage,
        onPrompt: async ({ sessionId, handlers }) => {
          handlers.onUpdate?.(sessionId, {
            sessionUpdate: "agent_message_chunk",
            content: { type: "text", text: "Upgraded reply 2" },
          });
          return { stopReason: "end_turn" };
        },
      });

      try {
        const model = harness.bridge.createLanguageModel("gemini-4-neon");
        const turn2 = await model.doStream({
          prompt: [user1, assistant1, { role: "user", content: [{ type: "text", text: "Turn 2" }] }],
          headers: { "x-opencode-session-id": sid, "x-opencode-request-kind": "primary", "x-opencode-agent": "build" },
        } as any);
        await harness.drainStream(turn2.stream);

        expect(harness.newSessionIds).toHaveLength(0);
        const blocksText = harness.promptCalls[0].blocks.map((b: any) => String(b.text ?? "")).join("\n");
        expect(blocksText).toContain("Turn 2");
        expect(blocksText).not.toContain("Conversation handoff");
        expect(blocksText).not.toContain("Context from external-provider turns");

        const upgraded = storage.data.get(`opencode-agy-client:history:${sid}`) as {
          checkpoints: unknown[];
          interrupted: boolean;
        };
        expect(upgraded.interrupted).toBe(false);
        expect(upgraded.checkpoints).toHaveLength(3);
      } finally {
        await harness.bridge.disposeAll({ allowHandover: false });
      }
    });
  });
});

describe("catalog and health probe", () => {
  const sampleSessionModels = (id: string, name: string) => ({
    models: {
      currentModelId: `${id}-medium`,
      availableModels: [
        { modelId: `${id}-low`, name },
        { modelId: `${id}-medium`, name },
      ],
    },
    configOptions: [
      { id: "model", currentValue: id, options: [{ value: id, name }] },
      {
        id: "thought_level",
        currentValue: "medium",
        options: [
          { value: "low", name: "Low" },
          { value: "medium", name: "Medium" },
        ],
      },
    ],
  });

  function makeProbeHarness(options?: {
    readonly directory?: string;
    readonly hasConnection?: boolean;
    readonly activeThrows?: boolean;
    readonly resolveThrows?: boolean;
    readonly authMethod?: "oauth-personal" | "oauth-business" | "agent-platform" | "key";
    readonly apiKey?: string;
    readonly binaryPath?: string | null;
    readonly binaryError?: string | null;
    readonly storedCatalog?: unknown;
    readonly storedCooldowns?: unknown;
    readonly probeRunner?: (input: any) => Promise<any>;
    readonly createProc?: (opts: any) => any;
  }) {
    const directory = options?.directory ?? path.join(path.parse(process.cwd()).root, "opencode-synthetic-probe");
    const storage = createReloadTestStorage();
    if (options?.storedCatalog !== undefined) {
      void storage.set("opencode-agy-client:catalog:v1", options.storedCatalog);
    }
    if (options?.storedCooldowns !== undefined) {
      void storage.set("opencode-agy-client:cooldowns:v1", options.storedCooldowns);
    }
    const publishedStatuses: Array<{ readonly connection: any; readonly status: any }> = [];
    let reloadCount = 0;
    let hasConnection = options?.hasConnection ?? true;
    let authMethod = options?.authMethod ?? "oauth-personal";
    let apiKey = options?.apiKey ?? "AIzaSy-test-secret-key-1234567890";
    let connId = `conn_${authMethod}`;
    let connType: string | undefined;

    const ctx: any = {
      location: { directory, project: { id: "proj_probe" } },
      storage,
      provider: {
        reload: async () => {
          reloadCount += 1;
        },
      },
      integration: {
        connection: {
          active: async () => {
            if (options?.activeThrows) throw new Error("connection lookup failed");
            return hasConnection ? { id: connId, ...(connType ? { type: connType } : {}), label: authMethod } : undefined;
          },
          resolve: async () => {
            if (options?.resolveThrows) throw new Error("credential lookup failed");
            return authMethod === "key"
              ? { credential: { type: "key", key: apiKey } }
              : { credential: { type: "external", methodID: authMethod } };
          },
          status: async (input: any) => {
            publishedStatuses.push({ connection: input.connection, status: input.status });
          },
        },
      },
      session: { get: async () => ({}) },
    };

    const bridge = new AgySessionBridge(ctx, directory, {
      disableHandover: true,
      codeMode: { enabled: false },
      skills: false,
      worktrees: false,
      resolveBinaryDiagnostic: () => ({
        path: options?.binaryPath === undefined ? "/mock/bin/agy" : options.binaryPath,
        error: options?.binaryError ?? null,
      }),
      ...(options?.probeRunner ? { probeRunner: options.probeRunner } : {}),
      ...(options?.createProc ? { createProc: options.createProc } : {}),
    });

    return {
      bridge,
      storage,
      publishedStatuses,
      getReloadCount: () => reloadCount,
      setConnection: (next: {
        readonly active?: boolean;
        readonly authMethod?: "oauth-personal" | "oauth-business" | "agent-platform" | "key";
        readonly apiKey?: string;
        readonly id?: string;
        readonly type?: string;
      }) => {
        if (next.active !== undefined) hasConnection = next.active;
        if (next.authMethod !== undefined) authMethod = next.authMethod;
        if (next.apiKey !== undefined) apiKey = next.apiKey;
        if (next.type !== undefined) connType = next.type;
        connId = next.id ?? `conn_${authMethod}`;
      },
    };
  }

  test("triggers one-shot startup probe on empty catalog and skips when temp dir, missing binary, or no active connection", async () => {
    let probeCalls = 0;
    const h = makeProbeHarness({
      probeRunner: async () => {
        probeCalls += 1;
        return {
          agentVersion: "1.6.0",
          ...sampleSessionModels("gemini-4-discovered", "Gemini 4 Discovered"),
        };
      },
    });
    try {
      await h.bridge.hydrateCatalog();
      await h.bridge.resolveAuth();
      expect(h.bridge.hasHydratedCatalog()).toBe(false);
      expect(h.bridge.canStartEmptyCatalogProbe()).toBe(true);

      const outcome = await h.bridge.maybeStartEmptyCatalogProbe();
      expect(outcome).toEqual({ status: "ok" });
      expect(probeCalls).toBe(1);
      expect(h.bridge.hasHydratedCatalog()).toBe(true);
      expect(h.bridge.getAgyVersion()).toBe("1.6.0");
      expect(h.bridge.getModels().some((m) => m.id === "gemini-4-discovered")).toBe(true);
      expect(h.getReloadCount()).toBe(1);

      const persisted = await h.storage.get("opencode-agy-client:catalog:v1");
      expect(Array.isArray(persisted?.models)).toBe(true);
      expect(persisted.models.some((m: any) => m.id === "gemini-4-discovered")).toBe(true);
      expect(h.publishedStatuses[h.publishedStatuses.length - 1]?.status).toBeUndefined();

      // Once hydrated, non-forced startup probe skips.
      expect(h.bridge.canStartEmptyCatalogProbe()).toBe(false);
      expect(await h.bridge.maybeStartEmptyCatalogProbe()).toEqual({ status: "skipped", reason: "catalog-hydrated" });
      expect(probeCalls).toBe(1);
    } finally {
      await h.bridge.disposeAll({ allowHandover: false });
    }

    // Skipped in temp directories.
    await withTempDir("agy-probe-tmp-", async (tmpDir) => {
      let tmpCalls = 0;
      const tmpHarness = makeProbeHarness({
        directory: tmpDir,
        probeRunner: async () => {
          tmpCalls += 1;
          return sampleSessionModels("gemini-tmp", "Gemini Tmp");
        },
      });
      try {
        await tmpHarness.bridge.hydrateCatalog();
        await tmpHarness.bridge.resolveAuth();
        expect(tmpHarness.bridge.canStartEmptyCatalogProbe()).toBe(false);
        expect(await tmpHarness.bridge.maybeStartEmptyCatalogProbe()).toEqual({ status: "skipped", reason: "temp-directory" });
        expect(tmpCalls).toBe(0);
      } finally {
        await tmpHarness.bridge.disposeAll({ allowHandover: false });
      }
    });

    // Skipped when binary is missing.
    let missingBinCalls = 0;
    const missingBin = makeProbeHarness({
      binaryPath: null,
      probeRunner: async () => {
        missingBinCalls += 1;
        return sampleSessionModels("gemini-missing", "Gemini Missing");
      },
    });
    try {
      await missingBin.bridge.hydrateCatalog();
      await missingBin.bridge.resolveAuth();
      expect(missingBin.bridge.canStartEmptyCatalogProbe()).toBe(false);
      expect(await missingBin.bridge.maybeStartEmptyCatalogProbe()).toEqual({ status: "skipped", reason: "binary-missing" });
      expect(await missingBin.bridge.probeCatalogAndHealth({ force: true })).toEqual({ status: "skipped", reason: "binary-missing" });
      expect(missingBinCalls).toBe(0);
    } finally {
      await missingBin.bridge.disposeAll({ allowHandover: false });
    }

    // Skipped when no active connection exists.
    let noConnCalls = 0;
    const noConn = makeProbeHarness({
      hasConnection: false,
      probeRunner: async () => {
        noConnCalls += 1;
        return sampleSessionModels("gemini-noconn", "Gemini NoConn");
      },
    });
    try {
      await noConn.bridge.hydrateCatalog();
      await noConn.bridge.resolveAuth();
      expect(noConn.bridge.canStartEmptyCatalogProbe()).toBe(false);
      expect(await noConn.bridge.maybeStartEmptyCatalogProbe()).toEqual({ status: "skipped", reason: "no-active-connection" });
      expect(noConnCalls).toBe(0);
    } finally {
      await noConn.bridge.disposeAll({ allowHandover: false });
    }
  });

  test("quota-grade auth resolution rejects connection lookup errors without changing legacy fallback resolution", async () => {
    const activeFailure = makeProbeHarness({ activeThrows: true });
    try {
      expect((await activeFailure.bridge.resolveAuth()).source).toBe("cached-login");
      await expect(activeFailure.bridge.resolveAuth({ strict: true })).rejects.toThrow("Unable to resolve the active Antigravity integration connection");
    } finally {
      await activeFailure.bridge.disposeAll({ allowHandover: false });
    }

    const credentialFailure = makeProbeHarness({ resolveThrows: true });
    try {
      expect((await credentialFailure.bridge.resolveAuth()).source).toBe("cached-login");
      await expect(credentialFailure.bridge.resolveAuth({ strict: true })).rejects.toThrow("Unable to resolve the active Antigravity integration credential");
    } finally {
      await credentialFailure.bridge.disposeAll({ allowHandover: false });
    }
  });

  test("skips startup probe when a fresh catalog was hydrated from storage", async () => {
    let probeCalls = 0;
    const h = makeProbeHarness({
      storedCatalog: {
        version: 1,
        refreshedAt: Date.now(),
        models: [
          {
            id: "gemini-cached",
            name: "Gemini Cached",
            family: "gemini-cached",
            defaultAcpModelId: "gemini-cached",
            variants: [],
          },
        ],
        probed: {},
        contextLimits: {},
      },
      probeRunner: async () => {
        probeCalls += 1;
        return sampleSessionModels("gemini-fresh", "Gemini Fresh");
      },
    });
    try {
      await h.bridge.hydrateCatalog();
      await h.bridge.resolveAuth();
      expect(h.bridge.hasHydratedCatalog()).toBe(true);
      expect(h.bridge.canStartEmptyCatalogProbe()).toBe(false);
      expect(await h.bridge.maybeStartEmptyCatalogProbe()).toEqual({ status: "skipped", reason: "catalog-hydrated" });
      expect(await h.bridge.probeCatalogAndHealth()).toEqual({ status: "skipped", reason: "catalog-hydrated" });
      expect(probeCalls).toBe(0);
    } finally {
      await h.bridge.disposeAll({ allowHandover: false });
    }
  });

  test("refreshes a legacy catalog once and discovers new ACP model variants", async () => {
    let probeCalls = 0;
    const h = makeProbeHarness({
      storedCatalog: {
        version: 1,
        models: [{ id: "gemini-old", name: "Old", defaultAcpModelId: "gemini-old", variants: [] }],
        probed: {},
        contextLimits: {},
      },
      probeRunner: async () => {
        probeCalls += 1;
        return {
          models: { availableModels: ["low", "medium", "high", "xhigh"].map((level) => ({ modelId: `gemini-helium-${level}` })) },
          configOptions: [{ id: "model", options: [{ value: "gemini-helium", name: "Helium" }] }],
        };
      },
    });
    try {
      await h.bridge.hydrateCatalog();
      await h.bridge.resolveAuth();
      expect(h.bridge.canStartEmptyCatalogProbe()).toBe(true);
      expect(await h.bridge.maybeStartEmptyCatalogProbe()).toEqual({ status: "ok" });
      expect(h.bridge.getModels().find((m) => m.id === "gemini-helium")?.variants.map((v) => v.id))
        .toEqual(["low", "medium", "high", "xhigh"]);
      expect(h.bridge.canStartEmptyCatalogProbe()).toBe(false);
      expect(probeCalls).toBe(1);
      const saved = await h.storage.get("opencode-agy-client:catalog:v1");
      expect(typeof saved.refreshedAt).toBe("number");
    } finally {
      await h.bridge.disposeAll({ allowHandover: false });
    }
  });

  test("triggers forced catalog and health probe on credential.switched for agy-client", async () => {
    const probedMethods: Array<string | undefined> = [];
    const h = makeProbeHarness({
      storedCatalog: {
        version: 1,
        models: [
          {
            id: "gemini-old",
            name: "Gemini Old",
            family: "gemini-old",
            defaultAcpModelId: "gemini-old",
            variants: [],
          },
        ],
        probed: {},
        contextLimits: {},
      },
      probeRunner: async (input) => {
        probedMethods.push(input.auth.method);
        return sampleSessionModels("gemini-business", "Gemini Business");
      },
    });
    try {
      await h.bridge.hydrateCatalog();
      const initialAuth = await h.bridge.resolveAuth();
      const initialRevision = h.bridge.getQuotaAuthRevision();
      expect(await h.bridge.isQuotaAuthCurrent(initialAuth)).toBe(true);
      expect(h.bridge.hasHydratedCatalog()).toBe(true);

      // Credential events for other integrations are ignored.
      expect(await h.bridge.handleCredentialChanged("anthropic")).toBe(false);
      expect(h.bridge.getQuotaAuthRevision()).toBe(initialRevision);
      await h.bridge.waitForCatalogProbe();
      expect(probedMethods).toEqual([]);

      // Explicit /connect switch for agy-client probes even though catalog was already hydrated.
      h.setConnection({ authMethod: "oauth-business" });
      expect(await h.bridge.handleCredentialChanged("agy-client")).toBe(true);
      expect(h.bridge.getQuotaAuthRevision()).toBeGreaterThan(initialRevision);
      expect(await h.bridge.isQuotaAuthCurrent(initialAuth)).toBe(false);
      await h.bridge.waitForCatalogProbe();
      expect(probedMethods).toEqual(["oauth-business"]);
      expect(h.bridge.getModels().some((m) => m.id === "gemini-business")).toBe(true);
      expect(h.publishedStatuses[h.publishedStatuses.length - 1]?.status).toBeUndefined();

      // Disconnecting (no active connection) does not probe.
      h.setConnection({ active: false });
      await h.bridge.handleCredentialChanged("agy-client");
      await h.bridge.waitForCatalogProbe();
      expect(probedMethods).toEqual(["oauth-business"]);
    } finally {
      await h.bridge.disposeAll({ allowHandover: false });
    }
  });

  test("coalesces concurrent probe calls so probes never overlap", async () => {
    let probeCalls = 0;
    let inFlight = 0;
    let maxInFlight = 0;
    let releaseFirst!: () => void;
    const firstGate = new Promise<void>((resolve) => {
      releaseFirst = resolve;
    });

    const h = makeProbeHarness({
      probeRunner: async () => {
        probeCalls += 1;
        inFlight += 1;
        maxInFlight = Math.max(maxInFlight, inFlight);
        try {
          await firstGate;
          return sampleSessionModels("gemini-coalesced", "Gemini Coalesced");
        } finally {
          inFlight -= 1;
        }
      },
    });
    try {
      await h.bridge.resolveAuth();
      const p1 = h.bridge.probeCatalogAndHealth({ force: true });
      const p2 = h.bridge.probeCatalogAndHealth({ force: true });
      const p3 = h.bridge.probeCatalogAndHealth();
      expect(p1).toBe(p2);
      expect(p2).toBe(p3);
      releaseFirst();
      const results = await Promise.all([p1, p2, p3]);
      expect(results).toEqual([{ status: "ok" }, { status: "ok" }, { status: "ok" }]);
      expect(probeCalls).toBe(1);
      expect(maxInFlight).toBe(1);
    } finally {
      await h.bridge.disposeAll({ allowHandover: false });
    }
  });

  test("aborts stale in-flight probe on credential switch and runs replacement probe sequentially", async () => {
    const startedMethods: Array<string | undefined> = [];
    let inFlight = 0;
    let maxInFlight = 0;
    let firstAborted = false;
    let notifyFirstStarted!: () => void;
    const firstStarted = new Promise<void>((resolve) => {
      notifyFirstStarted = resolve;
    });

    const h = makeProbeHarness({
      authMethod: "oauth-personal",
      probeRunner: async (input) => {
        startedMethods.push(input.auth.method);
        inFlight += 1;
        maxInFlight = Math.max(maxInFlight, inFlight);
        try {
          if (input.auth.method === "oauth-personal") {
            notifyFirstStarted();
            await new Promise<void>((resolve) => {
              if (input.signal.aborted) {
                firstAborted = true;
                resolve();
                return;
              }
              input.signal.addEventListener(
                "abort",
                () => {
                  firstAborted = true;
                  resolve();
                },
                { once: true },
              );
            });
            return undefined;
          }
          return sampleSessionModels("gemini-switched-seq", "Gemini Switched Seq");
        } finally {
          inFlight -= 1;
        }
      },
    });
    try {
      await h.bridge.resolveAuth();
      const firstProbe = h.bridge.probeCatalogAndHealth({ force: true });
      await firstStarted;

      h.setConnection({ authMethod: "oauth-business" });
      await h.bridge.handleCredentialChanged("agy-client");
      const firstOutcome = await firstProbe;
      await h.bridge.waitForCatalogProbe();

      expect(firstAborted).toBe(true);
      expect(firstOutcome).toEqual({ status: "skipped", reason: "aborted" });
      expect(startedMethods).toEqual(["oauth-personal", "oauth-business"]);
      expect(maxInFlight).toBe(1);
      expect(h.bridge.getModels().some((m) => m.id === "gemini-switched-seq")).toBe(true);
    } finally {
      await h.bridge.disposeAll({ allowHandover: false });
    }
  });

  test("applies a connection's cached catalog immediately on switch before the refresh probe finishes", async () => {
    let personalProbes = 0;
    let notifyRefreshStarted!: () => void;
    const refreshStarted = new Promise<void>((resolve) => {
      notifyRefreshStarted = resolve;
    });
    let releaseRefresh!: () => void;
    const refreshGate = new Promise<void>((resolve) => {
      releaseRefresh = resolve;
    });

    const h = makeProbeHarness({
      authMethod: "oauth-personal",
      probeRunner: async (input) => {
        if (input.auth.method === "oauth-business") return sampleSessionModels("gemini-business", "Gemini Business");
        personalProbes += 1;
        if (personalProbes > 1) {
          notifyRefreshStarted();
          await refreshGate;
        }
        return sampleSessionModels("gemini-personal", "Gemini Personal");
      },
    });
    try {
      await h.bridge.resolveAuth();
      expect(await h.bridge.probeCatalogAndHealth({ force: true })).toEqual({ status: "ok" });
      await h.bridge.waitForCatalogProbe();
      expect(h.bridge.getModels().some((m) => m.id === "gemini-personal")).toBe(true);

      h.setConnection({ authMethod: "oauth-business" });
      await h.bridge.handleCredentialChanged("agy-client");
      await h.bridge.waitForCatalogProbe();
      expect(h.bridge.getModels().some((m) => m.id === "gemini-business")).toBe(true);
      const reloadsBeforeSwitchBack = h.getReloadCount();

      h.setConnection({ authMethod: "oauth-personal" });
      const switchingBack = h.bridge.handleCredentialChanged("agy-client");
      await refreshStarted;

      // The cached catalog and the new source connection apply while the refresh probe is still running.
      expect((h.bridge.getSourceConnection() as any)?.id).toBe("conn_oauth-personal");
      expect(h.bridge.getModels().some((m) => m.id === "gemini-personal")).toBe(true);
      expect(h.bridge.getModels().some((m) => m.id === "gemini-business")).toBe(false);
      expect(h.getReloadCount()).toBe(reloadsBeforeSwitchBack + 1);
      expect(await switchingBack).toBe(true);

      releaseRefresh();
      await h.bridge.waitForCatalogProbe();
      expect(h.bridge.getModels().some((m) => m.id === "gemini-personal")).toBe(true);
    } finally {
      releaseRefresh();
      await h.bridge.disposeAll({ allowHandover: false });
    }
  });

  test("drops a stale catalog probe result when the active connection changes mid-flight", async () => {
    let probeCalls = 0;
    let notifyStarted!: () => void;
    const started = new Promise<void>((resolve) => {
      notifyStarted = resolve;
    });
    let releaseStale!: () => void;
    const staleGate = new Promise<void>((resolve) => {
      releaseStale = resolve;
    });

    const h = makeProbeHarness({
      authMethod: "oauth-personal",
      probeRunner: async () => {
        probeCalls += 1;
        if (probeCalls === 1) {
          notifyStarted();
          await staleGate;
          return sampleSessionModels("gemini-stale", "Gemini Stale");
        }
        return sampleSessionModels("gemini-fresh", "Gemini Fresh");
      },
    });
    try {
      // Two distinct connection records resolve the same auth identity, so only the connection key changes.
      h.setConnection({ id: "conn_shared", type: "personal" });
      await h.bridge.resolveAuth();
      const staleProbe = h.bridge.probeCatalogAndHealth({ force: true });
      await started;

      h.setConnection({ id: "conn_shared", type: "business" });
      await h.bridge.resolveAuth();
      releaseStale();

      expect(await staleProbe).toEqual({ status: "skipped", reason: "connection-changed" });
      await h.bridge.waitForCatalogProbe();
      expect(probeCalls).toBe(2);
      expect(h.bridge.getModels().some((m) => m.id === "gemini-stale")).toBe(false);
      expect(h.bridge.getModels().some((m) => m.id === "gemini-fresh")).toBe(true);
      expect(h.getReloadCount()).toBe(1);
    } finally {
      releaseStale();
      await h.bridge.disposeAll({ allowHandover: false });
    }
  });

  test("does not reload the provider when a probe returns an identical catalog for the same connection", async () => {
    const h = makeProbeHarness({
      probeRunner: async () => sampleSessionModels("gemini-same", "Gemini Same"),
    });
    try {
      await h.bridge.resolveAuth();
      expect(await h.bridge.probeCatalogAndHealth({ force: true })).toEqual({ status: "ok" });
      await h.bridge.waitForCatalogProbe();
      expect(h.getReloadCount()).toBe(1);
      expect(await h.bridge.reloadIfChanged()).toBe(false);
      expect(h.getReloadCount()).toBe(1);

      expect(await h.bridge.probeCatalogAndHealth({ force: true })).toEqual({ status: "ok" });
      await h.bridge.waitForCatalogProbe();
      expect(h.bridge.getModels().some((m) => m.id === "gemini-same")).toBe(true);
      expect(h.getReloadCount()).toBe(1);
    } finally {
      await h.bridge.disposeAll({ allowHandover: false });
    }
  });

  test("skips the queued replacement probe while a global cooldown or ToS latch is active", async () => {
    const runGuardedReprobe = async (trip: (bridge: AgySessionBridge) => void) => {
      let probeCalls = 0;
      let notifyStarted!: () => void;
      const started = new Promise<void>((resolve) => {
        notifyStarted = resolve;
      });
      let releaseStale!: () => void;
      const staleGate = new Promise<void>((resolve) => {
        releaseStale = resolve;
      });
      const h = makeProbeHarness({
        probeRunner: async () => {
          probeCalls += 1;
          if (probeCalls === 1) {
            notifyStarted();
            await staleGate;
            return sampleSessionModels("gemini-blocked-stale", "Gemini Blocked Stale");
          }
          return sampleSessionModels("gemini-blocked-fresh", "Gemini Blocked Fresh");
        },
      });
      try {
        h.setConnection({ id: "conn_guard", type: "personal" });
        await h.bridge.resolveAuth();
        const staleProbe = h.bridge.probeCatalogAndHealth({ force: true });
        await started;
        h.setConnection({ id: "conn_guard", type: "business" });
        await h.bridge.resolveAuth();
        trip(h.bridge);
        releaseStale();
        expect(await staleProbe).toEqual({ status: "skipped", reason: "connection-changed" });
        await h.bridge.waitForCatalogProbe();
        expect(probeCalls).toBe(1);
        expect(h.bridge.getModels().some((m) => m.id === "gemini-blocked-stale")).toBe(false);
        expect(h.bridge.getModels().some((m) => m.id === "gemini-blocked-fresh")).toBe(false);
      } finally {
        releaseStale();
        await h.bridge.disposeAll({ allowHandover: false });
      }
    };

    await runGuardedReprobe((bridge) => {
      bridge.recordUsageFailure("RESOURCE_EXHAUSTED (code 429): RetryDelay: 60s");
      expect(bridge.getGlobalBlockState().kind).not.toBe("none");
    });
    await runGuardedReprobe((bridge) => {
      bridge.recordUsageFailure("Antigravity is disabled in this account for violation of Terms of Service.");
      expect(bridge.getTosDisabledState()?.reason).toContain("Terms of Service");
    });
  });

  test("skips probing when a global cooldown or ToS disable latch is active", async () => {
    let cooldownProbeCalls = 0;
    const cooldownHarness = makeProbeHarness({
      storedCooldowns: {
        global: { until: Date.now() + 50_000, reason: "RESOURCE_EXHAUSTED (429)" },
      },
      probeRunner: async () => {
        cooldownProbeCalls += 1;
        return sampleSessionModels("gemini-blocked", "Gemini Blocked");
      },
    });
    try {
      await cooldownHarness.bridge.resolveAuth();
      const outcome = await cooldownHarness.bridge.probeCatalogAndHealth({ force: true });
      expect(outcome.status).toBe("skipped");
      expect(outcome.reason).toContain("global cooldown active");
      expect(cooldownProbeCalls).toBe(0);
    } finally {
      await cooldownHarness.bridge.disposeAll({ allowHandover: false });
    }

    let tosProbeCalls = 0;
    const tosHarness = makeProbeHarness({
      probeRunner: async () => {
        tosProbeCalls += 1;
        throw new Error("Antigravity is disabled in this account for violation of Terms of Service.");
      },
    });
    try {
      const auth = await tosHarness.bridge.resolveAuth();
      const first = await tosHarness.bridge.probeCatalogAndHealth({ force: true });
      expect(first.status).toBe("error");
      expect(tosProbeCalls).toBe(1);
      expect(await tosHarness.bridge.checkGlobalBlockReason(auth.identity)).toContain("Terms of Service");

      const latestStatus = tosHarness.publishedStatuses[tosHarness.publishedStatuses.length - 1];
      expect(latestStatus?.status?.status).toBe("needs_auth");
      expect(latestStatus?.status?.url).toBe("https://antigravity.google/terms");

      // Expire the 60s cooldown bucket so only the ToS latch remains; probe still skips!
      (tosHarness.bridge as any).cooldownsByBucket.clear();
      const second = await tosHarness.bridge.probeCatalogAndHealth({ force: true });
      expect(second.status).toBe("skipped");
      expect(second.reason).toContain("Terms of Service");
      expect(tosProbeCalls).toBe(1);
    } finally {
      await tosHarness.bridge.disposeAll({ allowHandover: false });
    }
  });

  test("publishes scrubbed needs_auth status on probe auth failure without retrying", async () => {
    let probeCalls = 0;
    const secretKey = "AIzaSy-super-secret-probe-key-999999";
    const h = makeProbeHarness({
      authMethod: "key",
      apiKey: secretKey,
      probeRunner: async () => {
        probeCalls += 1;
        throw new Error(`Invalid GEMINI_API_KEY (${secretKey}) (ACP code -32000)`);
      },
    });
    try {
      await h.bridge.resolveAuth();
      const outcome = await h.bridge.probeCatalogAndHealth({ force: true });
      expect(outcome.status).toBe("error");
      expect(probeCalls).toBe(1);

      const latest = h.publishedStatuses[h.publishedStatuses.length - 1];
      expect(latest?.status?.status).toBe("needs_auth");
      expect(latest?.status?.url).toBe("https://aistudio.google.com/apikey");
      expect(latest?.status?.message).toContain("GEMINI_API_KEY");
      expect(latest?.status?.message).not.toContain(secretKey);
    } finally {
      await h.bridge.disposeAll({ allowHandover: false });
    }
  });

  test("default probe runner spawns temp AcpProcess without MCP servers or prompts and aborts cleanly on disposeAll", async () => {
    const events: string[] = [];
    let receivedMcpServers: unknown;
    let promptCalled = false;

    const h = makeProbeHarness({
      createProc: (opts) => {
        receivedMcpServers = opts.mcpServers;
        events.push("spawn");
        const proc: any = {
          isClosed: false,
          agentVersion: "1.6.2",
          initialize: async () => {
            events.push("initialize");
            return { agentInfo: { version: "1.6.2" } };
          },
          authenticateIfConfigured: async (method?: string) => {
            events.push(`auth:${method ?? "none"}`);
            return Boolean(method);
          },
          withAuthRetry: async <T>(fn: () => Promise<T>) => fn(),
          newSession: async () => {
            events.push("session/new");
            return {
              sessionId: "acp_probe_1",
              ...sampleSessionModels("gemini-default-runner", "Gemini Default Runner"),
            };
          },
          prompt: async () => {
            promptCalled = true;
            throw new Error("prompt must never be called during probe");
          },
          supportsCloseSession: () => true,
          closeSession: async (sid: string) => {
            events.push(`session/close:${sid}`);
          },
          dispose: async (graceMs = 1500) => {
            proc.isClosed = true;
            events.push(`dispose:${graceMs}`);
          },
        };
        return proc;
      },
    });
    try {
      await h.bridge.resolveAuth();
      const outcome = await h.bridge.probeCatalogAndHealth({ force: true });
      expect(outcome).toEqual({ status: "ok" });
      expect(receivedMcpServers).toEqual([]);
      expect(promptCalled).toBe(false);
      expect(events).toEqual(["spawn", "initialize", "auth:oauth-personal", "session/new", "session/close:acp_probe_1", "dispose:1500"]);
      expect(h.bridge.getModels().some((m) => m.id === "gemini-default-runner")).toBe(true);
    } finally {
      await h.bridge.disposeAll({ allowHandover: false });
    }

    // In-flight probe is aborted and disposed cleanly during disposeAll().
    let abortDisposeGrace: number | undefined;
    let releaseInit!: () => void;
    const initStarted = new Promise<void>((resolve) => {
      releaseInit = resolve;
    });
    const abortHarness = makeProbeHarness({
      createProc: () => {
        let rejectInit!: (err: Error) => void;
        const proc: any = {
          isClosed: false,
          initialize: () => {
            releaseInit();
            return new Promise((_resolve, reject) => {
              rejectInit = reject;
            });
          },
          supportsCloseSession: () => true,
          closeSession: async () => {},
          dispose: async (graceMs = 1500) => {
            if (abortDisposeGrace === undefined) abortDisposeGrace = graceMs;
            proc.isClosed = true;
            rejectInit?.(new Error("AcpProcess halted immediately"));
          },
        };
        return proc;
      },
    });
    await abortHarness.bridge.resolveAuth();
    const inFlightProbe = abortHarness.bridge.probeCatalogAndHealth({ force: true });
    await initStarted;
    await abortHarness.bridge.disposeAll({ allowHandover: false });
    const abortedOutcome = await inFlightProbe;
    expect(abortedOutcome).toEqual({ status: "skipped", reason: "disposed" });
    expect(abortDisposeGrace).toBe(0);
    expect(abortHarness.publishedStatuses).toEqual([]);
  });
});

describe("TUI options and sidebar formatting", () => {
  test("resolveTuiOptions defaults sidebar to true when enabled and honors tui.sidebar: false", () => {
    expect(resolveTuiOptions(undefined)).toEqual({
      enabled: true,
      commands: true,
      quotaIndicator: "auto",
      sidebar: true,
    });
    expect(resolveTuiOptions({ tui: false })).toEqual({
      enabled: false,
      commands: false,
      quotaIndicator: false,
      sidebar: false,
    });
    expect(resolveTuiOptions({ tui: { enabled: false, sidebar: true } })).toEqual({
      enabled: false,
      commands: false,
      quotaIndicator: false,
      sidebar: false,
    });
    expect(resolveTuiOptions({ tui: { sidebar: false } })).toEqual({
      enabled: true,
      commands: true,
      quotaIndicator: "auto",
      sidebar: false,
    });
    expect(resolveTuiOptions({ tui: { quotaIndicator: false } })).toEqual({
      enabled: true,
      commands: true,
      quotaIndicator: false,
      sidebar: true,
    });
    expect(shouldShowQuotaIndicator("auto", true)).toBe(false);
    expect(shouldShowQuotaIndicator("auto", false)).toBe(true);
  });

  test("AgyRpc status schema includes tui.sidebar alongside existing TUI fields", () => {
    const tuiProps = (AgyRpc as any).methods.status.output.properties.tui.properties;
    expect(tuiProps.enabled).toEqual({ type: "boolean" });
    expect(tuiProps.commands).toEqual({ type: "boolean" });
    expect(tuiProps.sidebar).toEqual({ type: "boolean" });
  });

  test("formatQuotaSidebar formats multi-bucket rows with bars, levels, and reset countdowns", () => {
    const nowMs = Date.parse("2026-12-12T10:00:00Z");
    const view = formatQuotaSidebar(
      [
        { name: "Gemini 5h", label: "Gemini 5h", percentRemaining: 100 },
        {
          name: "Gemini Weekly",
          label: "Gemini Weekly",
          percentRemaining: 35,
          resetTimeIso: "2026-12-14T12:00:00Z",
        },
        {
          name: "Claude/GPT 5h",
          label: "Claude/GPT 5h",
          percentRemaining: 15,
          resetTimeIso: "2026-12-12T13:15:00Z",
        },
        {
          name: "Past Reset",
          label: "Past Reset",
          percentRemaining: 36,
          resetTimeIso: "2026-12-12T09:59:00Z",
        },
        { name: "Invalid", label: "Invalid", percentRemaining: Number.NaN },
      ],
      { nowMs },
    );

    expect(view).toBeDefined();
    expect(view?.title).toBe("Antigravity Quota");
    expect(view?.alert).toBeUndefined();
    expect(view?.rows).toHaveLength(4);
    expect(view?.rows[0]).toMatchObject({
      label: "Gemini 5h",
      filled: "████████████████████████",
      empty: "",
      pct: 100,
      pctText: "100%",
      resetText: "full",
      level: "ok",
    });
    expect(view?.rows[1]).toMatchObject({
      label: "Gemini Weekly",
      filled: "████████",
      empty: "░░░░░░░░░░░░░░░░",
      pct: 35,
      pctText: "35%",
      resetText: "in 2d 2h",
      level: "warn",
    });
    expect(view?.rows[2]).toMatchObject({
      label: "Claude/GPT 5h",
      filled: "████",
      empty: "░░░░░░░░░░░░░░░░░░░░",
      pct: 15,
      pctText: "15%",
      resetText: "in 3h 15m",
      level: "low",
    });
    expect(view?.rows[3]).toMatchObject({
      label: "Past Reset",
      pct: 36,
      pctText: "36%",
      resetText: "resetting",
      level: "ok",
    });
  });

  test("formatQuotaSidebar returns undefined when empty and supports alert-only and combined views", () => {
    expect(formatQuotaSidebar([])).toBeUndefined();
    expect(formatQuotaSidebar([], { alert: "   \n  " })).toBeUndefined();

    const cooldownView = formatQuotaSidebar([], {
      alert: "Antigravity global cooldown active (55s remaining) after upstream API error (PERMISSION_DENIED).",
    });
    expect(cooldownView).toEqual({
      title: "Antigravity Quota",
      rows: [],
      alert: {
        level: "warn",
        text: "Antigravity global cooldown active (55s remaining) after upstream API error (PERMISSION_DENIED).",
      },
    });

    const tosView = formatQuotaSidebar(
      [{ name: "Gemini 5h", label: "Gemini 5h", percentRemaining: 82 }],
      { alert: "Antigravity is disabled in this account for violation of Terms of Service." },
    );
    expect(tosView?.rows).toHaveLength(1);
    expect(tosView?.alert).toEqual({
      level: "low",
      text: "Antigravity is disabled in this account for violation of Terms of Service.",
    });

    const longAlert = formatSidebarAlert(`line 1\n${"x".repeat(200)}`);
    expect(longAlert?.level).toBe("low");
    expect(longAlert?.text.length).toBeLessThanOrEqual(160);
    expect(longAlert?.text.endsWith("…")).toBe(true);
    expect(longAlert?.text).not.toContain("\n");
  });

  test("formatRpcError extracts Error, string, message, and nested data.message", () => {
    expect(formatRpcError(new Error("first\nsecond"))).toBe("first second");
    expect(formatRpcError({ data: { message: "quota paused" } })).toBe("quota paused");
    expect(formatRpcError({ message: "direct error" })).toBe("direct error");
    expect(formatRpcError("raw text")).toBe("raw text");
    expect(formatRpcError(null)).toBe("Antigravity request failed.");
  });

  test("AgyRpc schema defines status markdown/block, quota_failed kind/untilMs, quota_updated snapshot, and state_changed", () => {
    const rpcDef = AgyRpc as any;
    expect(rpcDef.methods.status.output.properties.markdown).toEqual({ type: "string" });
    expect(rpcDef.methods.status.output.properties.block.properties.kind).toEqual({
      type: "string",
      enum: ["cooldown", "tos_disabled", "none"],
    });
    expect(rpcDef.methods.status.output.properties.block.properties.untilMs).toEqual({ type: "number" });
    expect(rpcDef.methods.status.output.properties.block.properties.message).toEqual({ type: "string" });

    expect(rpcDef.methods.quota.errors.quota_failed.properties.kind).toEqual({
      type: "string",
      enum: ["cooldown", "tos_disabled", "none"],
    });
    expect(rpcDef.methods.quota.errors.quota_failed.properties.untilMs).toEqual({ type: "number" });

    const quotaUpdatedProps = rpcDef.events.quota_updated.schema.properties;
    expect(quotaUpdatedProps.entries.type).toBe("array");
    expect(quotaUpdatedProps.text).toEqual({ type: "string" });
    expect(quotaUpdatedProps.updatedAt).toEqual({ type: "number" });
    expect(rpcDef.events.quota_updated.schema.required).toEqual(["count", "text", "entries", "updatedAt"]);

    const stateChangedProps = rpcDef.events.state_changed.schema.properties;
    expect(stateChangedProps.kind).toEqual({
      type: "string",
      enum: ["cooldown", "tos_disabled", "none"],
    });
    expect(stateChangedProps.untilMs).toEqual({ type: "number" });
    expect(stateChangedProps.message).toEqual({ type: "string" });
  });

  test("AgySessionBridge emits structured state_changed on cooldown/ToS trip and credential.switched clear", async () => {
    const store = new Map<string, any>();
    const storage = {
      get: async (k: string) => store.get(k),
      set: async (k: string, v: any) => {
        store.set(k, v);
      },
      remove: async (k: string) => {
        store.delete(k);
      },
    };
    const emitted: Array<{ kind: string; untilMs?: number; message?: string }> = [];
    let activeConn: any = { id: "conn_1", label: "Google login", method: "oauth-personal" };
    const ctx: any = {
      storage,
      location: { directory: process.cwd(), project: { id: "proj_state_changed" } },
      provider: { reload: async () => {} },
      integration: {
        connection: {
          active: async () => activeConn,
          resolve: async () => undefined,
          status: async () => {},
        },
      },
      session: { get: async () => ({}) },
    };

    const bridge = new AgySessionBridge(ctx, process.cwd(), {
      codeMode: { enabled: false },
      skills: false,
      worktrees: false,
      disableHandover: true,
      onBlockStateChanged: (state) => emitted.push(state),
    });

    try {
      await bridge.resolveAuth();
      expect(await bridge.checkGlobalBlockState()).toEqual({ kind: "none" });

      // Trip global cooldown
      (bridge as any).tripCircuitBreaker("PERMISSION_DENIED upstream error", "global");
      const cooldownState = await bridge.checkGlobalBlockState();
      expect(cooldownState.kind).toBe("cooldown");
      expect(typeof cooldownState.untilMs).toBe("number");
      expect(cooldownState.untilMs!).toBeGreaterThan(Date.now());
      expect(emitted.at(-1)?.kind).toBe("cooldown");
      expect(emitted.at(-1)?.untilMs).toBe(cooldownState.untilMs);

      // Latch ToS disabled -> transitions to tos_disabled
      (bridge as any).latchTosDisabled(
        bridge.getLastAuthIdentity(),
        "Antigravity is disabled in this account for violation of Terms of Service",
      );
      const tosState = await bridge.checkGlobalBlockState();
      expect(tosState.kind).toBe("tos_disabled");
      expect(tosState.message).toContain("Terms of Service");
      expect(emitted.at(-1)?.kind).toBe("tos_disabled");

      // Switching credentials clears ToS latch and global cooldown, emitting { kind: "none" }
      activeConn = { id: "conn_2", label: "Gemini API key", method: "key" };
      await bridge.handleCredentialChanged("agy-client");
      expect(await bridge.checkGlobalBlockState()).toEqual({ kind: "none" });
      expect(emitted.at(-1)).toEqual({ kind: "none" });
    } finally {
      await bridge.disposeAll({ allowHandover: false });
    }
  });

  test("plugin RPC status returns markdown and block, and quota returns structured quota_failed when blocked", async () => {
    const store = new Map<string, any>();
    const untilMs = Date.now() + 120_000;
    store.set("opencode-agy-client:cooldowns:v1", {
      global: { until: untilMs, reason: "PERMISSION_DENIED test" },
    });
    const storage = {
      get: async (k: string) => store.get(k),
      set: async (k: string, v: any) => {
        store.set(k, v);
      },
      remove: async (k: string) => {
        store.delete(k);
      },
    };
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "agy-rpc-state-"));
    let registeredHandlers: Record<string, any> | undefined;
    const rpcEvents: Array<{ name: string; data: any }> = [];
    let pushEvent!: (evt: any) => void;
    let closeEvents!: () => void;
    const eventQueue: any[] = [];
    let eventResolver: ((val: IteratorResult<any>) => void) | undefined;
    let eventsClosed = false;
    pushEvent = (evt: any) => {
      if (eventResolver) {
        const resolve = eventResolver;
        eventResolver = undefined;
        resolve({ value: evt, done: false });
      } else {
        eventQueue.push(evt);
      }
    };
    closeEvents = () => {
      eventsClosed = true;
      if (eventResolver) {
        const resolve = eventResolver;
        eventResolver = undefined;
        resolve({ value: undefined, done: true });
      }
    };

    const ctx: any = {
      options: {
        quotaBridge: { enabled: false },
        codeMode: { enabled: false },
        skills: false,
        worktrees: false,
      },
      location: { directory: root, project: { id: "proj_rpc_state" } },
      storage,
      provider: {
        reload: async () => {},
        transform: async (fn: (editor: any) => void) => {
          fn({ get: () => undefined, remove: () => {}, add: () => {} });
        },
      },
      aisdk: { hook: async () => {} },
      session: { hook: async () => {}, get: async () => ({}) },
      event: {
        subscribe: ({ signal }: { signal?: AbortSignal }) => {
          signal?.addEventListener("abort", closeEvents, { once: true });
          return {
            [Symbol.asyncIterator]() {
              return {
                next: () => {
                  if (eventQueue.length > 0) return Promise.resolve({ value: eventQueue.shift(), done: false });
                  if (eventsClosed) return Promise.resolve({ value: undefined, done: true });
                  return new Promise<IteratorResult<any>>((resolve) => {
                    eventResolver = resolve;
                  });
                },
              };
            },
          };
        },
      },
      rpc: {
        register: async (_def: any, handlers: Record<string, any>) => {
          registeredHandlers = handlers;
          return {
            events: {
              emit: async (name: string, data: any) => {
                rpcEvents.push({ name, data });
              },
            },
            dispose: async () => {},
          };
        },
      },
    };

    const dispose = await (plugin as any).setup(withPluginServices(ctx));
    try {
      expect(registeredHandlers).toBeDefined();

      const statusRes = await registeredHandlers!.status({});
      expect(typeof statusRes.summary).toBe("string");
      expect(typeof statusRes.markdown).toBe("string");
      expect(statusRes.markdown).toContain("Antigravity");
      expect(statusRes.block?.kind).toBe("cooldown");
      expect(statusRes.block?.untilMs).toBe(untilMs);

      const errorCalls: Array<{ type: string; message: string; data: any }> = [];
      const quotaErr = await registeredHandlers!.quota(
        {},
        {
          error: (type: string, message: string, data: any) => {
            const payload = { type, message, data };
            errorCalls.push(payload);
            return payload;
          },
        },
      );
      expect(errorCalls).toHaveLength(1);
      expect(quotaErr.type).toBe("quota_failed");
      expect(quotaErr.data.kind).toBe("cooldown");
      expect(quotaErr.data.untilMs).toBe(untilMs);
      expect(typeof quotaErr.data.message).toBe("string");

      // credential.switched clears persisted cooldown and emits state_changed { kind: "none" }
      pushEvent({ type: "credential.switched", data: { integrationID: "agy-client" } });
      for (let i = 0; i < 40 && !rpcEvents.some((e) => e.name === "state_changed"); i += 1) {
        await new Promise((r) => setTimeout(r, 10));
      }
      expect(rpcEvents).toContainEqual({ name: "state_changed", data: { kind: "none" } });
      const clearedStatus = await registeredHandlers!.status({});
      expect(clearedStatus.block).toEqual({ kind: "none" });
    } finally {
      closeEvents();
      if (typeof dispose === "function") await dispose();
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("mapAcpStopReason finish-reason mapping", () => {
  test("maps known stop reasons, treats max_turn_requests and unrecognized values as stop, and preserves refusal/error", () => {
    expect(mapAcpStopReason(undefined)).toEqual({ unified: "stop", raw: "end_turn" });
    expect(mapAcpStopReason("   ")).toEqual({ unified: "stop", raw: "end_turn" });
    expect(mapAcpStopReason("end_turn")).toEqual({ unified: "stop", raw: "end_turn" });
    expect(mapAcpStopReason("cancelled")).toEqual({ unified: "stop", raw: "cancelled" });
    expect(mapAcpStopReason("max_turn_requests")).toEqual({ unified: "stop", raw: "max_turn_requests" });
    expect(mapAcpStopReason("max_tokens")).toEqual({ unified: "length", raw: "max_tokens" });
    expect(mapAcpStopReason("refusal")).toEqual({ unified: "content-filter", raw: "refusal" });
    expect(mapAcpStopReason("error")).toEqual({ unified: "error", raw: "error" });
    expect(mapAcpStopReason("pause_turn")).toEqual({ unified: "stop", raw: "pause_turn" });
    expect(mapAcpStopReason("  future_acp_reason  ")).toEqual({ unified: "stop", raw: "future_acp_reason" });
  });
});

describe("summarizeTitleFromMessages local title extraction", () => {
  test("parses standard <message> prompts and OpenCode v2 <conversation> regeneration prompts cleanly", () => {
    expect(
      summarizeTitleFromMessages([
        {
          role: "user",
          content: [{ type: "text", text: "Here is the first message of the conversation:\n<message>\nFix OAuth redirect loop\n</message>" }],
        },
      ]),
    ).toBe("Fix OAuth redirect loop");

    expect(
      summarizeTitleFromMessages([
        {
          role: "user",
          content: [
            {
              type: "text",
              text:
                "Here is the conversation so far:\n<conversation>\nOriginal request:\nRefactor session bridge error handling\n\nRecent conversation:\nUser: Refactor session bridge error handling\nAssistant: Sure, updating session-bridge.ts now.\n</conversation>",
            },
          ],
        },
      ]),
    ).toBe("Refactor session bridge error handling");

    expect(
      summarizeTitleFromMessages([
        {
          role: "user",
          content: [
            {
              type: "text",
              text:
                "<conversation>\nOriginal request:\nFix line 1\nand line 2\n\nRecent conversation:\nUser: Follow-up detail\n</conversation>",
            },
          ],
        },
      ]),
    ).toBe("Fix line 1 and line 2");

    expect(
      summarizeTitleFromMessages([
        {
          role: "user",
          content: [
            {
              type: "text",
              text:
                "Here is the conversation so far:\n<conversation>\nOriginal request:\nUnclosed conversation prompt for title refresh\n\nRecent conversation:\nUser: More context",
            },
          ],
        },
      ]),
    ).toBe("Unclosed conversation prompt for title refresh");

    expect(
      summarizeTitleFromMessages([
        {
          role: "user",
          content: [
            {
              type: "text",
              text:
                "Here is the conversation so far:\n<conversation>\nRecent conversation:\nUser: Investigate flaky tear model tests\nAssistant: Looking at the seed now.\n</conversation>",
            },
          ],
        },
      ]),
    ).toBe("Investigate flaky tear model tests");

    // Nested tags inside content must not confuse outer prompt detection.
    expect(
      summarizeTitleFromMessages([
        {
          role: "user",
          content: [
            {
              type: "text",
              text:
                "Here is the conversation so far:\n<conversation>\nOriginal request:\nParse <message> wrapper cleanly\n\nRecent conversation:\nUser: Done\n</conversation>",
            },
          ],
        },
      ]),
    ).toBe("Parse <message> wrapper cleanly");

    expect(
      summarizeTitleFromMessages([
        {
          role: "user",
          content: [
            {
              type: "text",
              text: "Here is the first message of the conversation:\n<message>\nHandle <conversation> tag in parser\n</message>",
            },
          ],
        },
      ]),
    ).toBe("Handle <conversation> tag in parser");

    // Long original request is truncated at a word boundary within 60 chars.
    const longTitle = summarizeTitleFromMessages([
      {
        role: "user",
        content: [
          {
            type: "text",
            text:
              "Here is the conversation so far:\n<conversation>\nOriginal request:\nImplement typed APICallError classification across all hard upstream failure paths in session bridge\n\nRecent conversation:\nUser: Thanks\n</conversation>",
          },
        ],
      },
    ]);
    expect(longTitle).toBeDefined();
    expect(longTitle!.length).toBeLessThanOrEqual(60);
    expect(longTitle!.endsWith("...")).toBe(true);
    expect(longTitle).not.toContain("Here is the conversation so far");
    expect(longTitle).not.toContain("<conversation>");
  });
});

describe("typed APICallError emission for hard upstream failures", () => {
  test("toUpstreamApiCallError classifies overflow, auth, ToS, quota, overload, and generic failures as non-retryable APICallError", () => {
    const overflow = toUpstreamApiCallError(new Error("INVALID_ARGUMENT: input token count exceeds the maximum allowed context length"));
    expect(APICallError.isInstance(overflow)).toBe(true);
    expect(overflow.statusCode).toBe(400);
    expect(overflow.isRetryable).toBe(false);
    expect(overflow.responseBody).toContain("context_length_exceeded");

    const payload = toUpstreamApiCallError(new Error("HTTP 413 Payload Too Large"));
    expect(payload.statusCode).toBe(413);
    expect(payload.isRetryable).toBe(false);

    const auth = toUpstreamApiCallError(new Error("401 UNAUTHENTICATED: invalid api key"));
    expect(auth.statusCode).toBe(401);
    expect(auth.isRetryable).toBe(false);
    expect(auth.responseBody).toContain("authentication_error");

    const tos = toUpstreamApiCallError(new Error("Antigravity is disabled in this account for violation of Terms of Service."));
    expect(tos.statusCode).toBe(403);
    expect(tos.isRetryable).toBe(false);
    expect(tos.responseHeaders?.["retry-after"]).toBeUndefined();

    const overloaded = toUpstreamApiCallError(new Error("503 UNAVAILABLE: model overloaded, please retry in 45s"));
    expect(overloaded.statusCode).toBe(503);
    expect(overloaded.isRetryable).toBe(false);
    expect(overloaded.responseHeaders?.["retry-after"]).toBe("45");

    const crash = toUpstreamApiCallError(new Error("agy acp exited (code=1, signal=null): crashed in 5s"));
    expect(crash.statusCode).toBe(500);
    expect(crash.isRetryable).toBe(false);
    expect(crash.responseHeaders?.["retry-after"]).toBeUndefined();

    // Retryable APICallError inputs are coerced to non-retryable to preserve zero-retry compliance.
    const coerced = toUpstreamApiCallError(
      new APICallError({
        message: "upstream 429",
        url: "acp://agy",
        requestBodyValues: {},
        statusCode: 429,
        isRetryable: true,
      }),
    );
    expect(coerced.statusCode).toBe(429);
    expect(coerced.isRetryable).toBe(false);

    // Secrets are scrubbed from APICallError message and responseBody.
    const scrubbed = createAcpApiCallError({
      message: "Authorization: Bearer sk-secret-token-1234567890 failed",
      statusCode: 401,
      errorCode: "authentication_error",
    });
    expect(scrubbed.message).not.toContain("sk-secret-token-1234567890");
    expect(scrubbed.responseBody).not.toContain("sk-secret-token-1234567890");
  });

  test("doStream emits typed APICallError on prompt overflow failure and doGenerate throws APICallError on circuit_open", async () => {
    await withTempDir("agy-api-call-err-", async (root) => {
      const storage = createReloadTestStorage();
      const ctx: any = {
        location: { directory: root, project: { id: "proj_err" } },
        storage,
        permission: { assert: async () => {} },
        provider: { reload: async () => {} },
        session: { get: async ({ sessionID }: any) => ({ id: sessionID, location: { directory: root } }) },
      };
      const bridge = new AgySessionBridge(ctx, root, {
        disableHandover: true,
        codeMode: { enabled: false },
        skills: false,
        worktrees: false,
        createProc: (options: any): any => {
          const handlers = { onUpdate: options?.onUpdate, onExit: options?.onExit };
          return {
            isClosed: false,
            agentVersion: "1.6.0",
            supportsEmbeddedContext: () => true,
            supportsImage: () => true,
            supportsResumeSession: () => true,
            supportsForkSession: () => true,
            supportsCloseSession: () => true,
            initialize: async () => ({ agentInfo: { version: "1.6.0" } }),
            authenticateIfConfigured: async () => false,
            withAuthRetry: async <T,>(fn: () => Promise<T>) => await fn(),
            newSession: async () => ({ sessionId: "acp-err-1", models: { currentModelId: "gemini-4-neon" } }),
            setConfigOption: async () => ({ configOptions: [] }),
            setModel: async () => ({}),
            prompt: async () => {
              throw new Error("prompt is too long: input token count 2000000 exceeds the maximum context window");
            },
            notifyCancel: () => {},
            closeSession: async () => {},
            rebindHandlers: (next: any) => Object.assign(handlers, next),
            setMcpServers: () => {},
            dispose: async () => {},
          };
        },
      });
      try {
        const model = bridge.createLanguageModel("gemini-4-neon");
        const streamRes = await model.doStream({
          prompt: [{ role: "user", content: [{ type: "text", text: "huge prompt" }] }],
          headers: { "x-opencode-session-id": "ses_overflow", "x-opencode-request-kind": "primary" },
        } as any);
        const drained = await drainStream(streamRes.stream);
        expect(drained.text).toBe("");
        expect(drained.unifiedFinish).toBe("error");
        expect(drained.rawFinish).toBe("error");
        expect(APICallError.isInstance(drained.error)).toBe(true);
        const overflowErr = drained.error as APICallError;
        expect(overflowErr.statusCode).toBe(400);
        expect(overflowErr.isRetryable).toBe(false);
        expect(overflowErr.responseBody).toContain("context_length_exceeded");

        // Trip a cooldown and verify doGenerate throws the typed APICallError with retry-after.
        (bridge as any).tripCircuitBreaker("5-hour usage limit reached. Please retry in 2h.", "gemini", {
          kind: "allowance",
          retrySeconds: 7200,
        });
        let caught: unknown;
        try {
          await model.doGenerate({
            prompt: [{ role: "user", content: [{ type: "text", text: "blocked generate" }] }],
            headers: { "x-opencode-session-id": "ses_overflow", "x-opencode-request-kind": "primary" },
          } as any);
        } catch (err) {
          caught = err;
        }
        expect(APICallError.isInstance(caught)).toBe(true);
        const genErr = caught as APICallError;
        expect(genErr.statusCode).toBe(429);
        expect(genErr.isRetryable).toBe(false);
        expect(Number(genErr.responseHeaders?.["retry-after"])).toBeGreaterThanOrEqual(7100);
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("plugin retry hook keeps { retry: false } even for typed APICallError failures", async () => {
    await withTempDir("agy-retry-hook-", async (root) => {
      const storage = createReloadTestStorage();
      let retryHook: ((input: any) => void) | undefined;
      const ctx: any = {
        location: { directory: root, project: { id: "proj_retry" } },
        options: {
          quotaBridge: { enabled: false },
          codeMode: { enabled: false },
          skills: false,
          worktrees: false,
        },
        storage,
        provider: {
          transform: async (fn: (editor: any) => void) => {
            fn({ get: () => undefined, remove: () => {}, add: () => {} });
          },
          reload: async () => {},
        },
        aisdk: { hook: async () => {} },
        session: {
          get: async () => ({}),
          hook: async (name: string, fn: any) => {
            if (name === "retry") retryHook = fn;
          },
        },
      };
      const cleanup = (await plugin.setup(withPluginServices(ctx))) as (() => Promise<void>) | undefined;
      try {
        expect(typeof retryHook).toBe("function");
        const retryInput: any = {
          error: createAcpApiCallError({ message: "429 rate limited", statusCode: 429, retryAfterSeconds: 60 }),
          decision: { retry: true },
        };
        retryHook!(retryInput);
        expect(retryInput.decision).toEqual({ retry: false });
      } finally {
        await cleanup?.();
      }
    });
  });
});

describe("Code Mode MCP lifecycle, transforms, and LocalConfig options", () => {
  function createPluginEventQueue() {
    const queued: any[] = [];
    let notify: (() => void) | undefined;
    let closed = false;
    return {
      push(evt: any) {
        queued.push(evt);
        notify?.();
        notify = undefined;
      },
      subscribe({ signal }: { signal?: AbortSignal } = {}) {
        const onAbort = () => {
          closed = true;
          notify?.();
          notify = undefined;
        };
        signal?.addEventListener("abort", onAbort, { once: true });
        return {
          async *[Symbol.asyncIterator]() {
            while (!closed && !signal?.aborted) {
              if (queued.length > 0) {
                yield queued.shift();
                continue;
              }
              await new Promise<void>((resolve) => {
                notify = resolve;
              });
            }
          },
        };
      },
    };
  }

  test("registers one persistent mcp, websearch, and tool transform, tracks later host re-applies, and disposes each once", async () => {
    await withTempDir("agy-transforms-", async (root) => {
      const storage = createReloadTestStorage();
      const eventQueue = createPluginEventQueue();
      let mcpTransformCalls = 0;
      let mcpTransformDisposed = 0;
      let mcpTransformCallback: ((editor: any) => void) | undefined;
      let websearchTransformCalls = 0;
      let websearchTransformDisposed = 0;
      let websearchTransformCallback: ((editor: any) => void) | undefined;
      // Simulate real OpenCode plugin load order: opencode-agy-client setup() runs
      // BEFORE builtin opencode.config.websearch sets default=false.
      let websearchDefault: string | false | undefined = undefined;
      let websearchProvidersCalls = 0;
      let toolTransformCalls = 0;
      let toolTransformDisposed = 0;
      let toolTransformCallback: ((editor: any) => void) | undefined;
      let currentToolIds = ["read", "edit"];
      let registeredStatusHandler: ((input: any) => Promise<any>) | undefined;
      let currentMcpEntries: Array<readonly [string, any]> = [
        ["alpha", { type: "local", command: [process.execPath, "-e", ""] }],
      ];

      const ctx: any = {
        location: { directory: root, project: { id: "proj_transforms" } },
        options: {
          quotaBridge: { enabled: false },
          codeMode: { enabled: true, mcpAllow: ["alpha"] },
          skills: false,
          worktrees: false,
        },
        storage,
        mcp: {
          transform: async (fn: (editor: any) => void) => {
            mcpTransformCalls += 1;
            mcpTransformCallback = fn;
            fn({ list: () => currentMcpEntries });
            return {
              dispose: async () => {
                mcpTransformDisposed += 1;
              },
            };
          },
        },
        websearch: {
          transform: async (fn: (editor: any) => void) => {
            websearchTransformCalls += 1;
            websearchTransformCallback = fn;
            fn({ default: { get: () => websearchDefault } });
            return {
              dispose: async () => {
                websearchTransformDisposed += 1;
              },
            };
          },
          providers: async () => {
            websearchProvidersCalls += 1;
            return { data: [{ id: "tavily", name: "Tavily" }] };
          },
          query: async () => ({ data: { providerID: "tavily", results: [] } }),
        },
        tool: {
          transform: async (fn: (editor: any) => void) => {
            toolTransformCalls += 1;
            toolTransformCallback = fn;
            fn({ list: () => currentToolIds.map((id) => ({ id, name: id })) });
            return {
              dispose: async () => {
                toolTransformDisposed += 1;
              },
            };
          },
        },
        rpc: {
          register: async (_def: any, handlers: any) => {
            registeredStatusHandler = handlers.status;
            return { dispose: async () => {}, events: { emit: async () => {} } };
          },
        },
        permission: {
          assert: async () => {},
        },
        provider: {
          transform: async () => {},
          reload: async () => {},
        },
        aisdk: { hook: async () => {} },
        session: {
          hook: async () => {},
          get: async () => ({}),
        },
        event: {
          subscribe: (opts: any) => eventQueue.subscribe(opts),
        },
      };

      const cleanup = await plugin.setup(withPluginServices(ctx));
      try {
        expect(mcpTransformCalls).toBe(1);
        expect(websearchTransformCalls).toBe(1);
        expect(toolTransformCalls).toBe(1);
        expect(websearchTransformDisposed).toBe(0);
        expect(toolTransformDisposed).toBe(0);

        // Builtin opencode.config.websearch now loads AFTER setup() and re-applies the transform with default=false.
        websearchDefault = false;
        websearchTransformCallback?.({ default: { get: () => websearchDefault } });
        await new Promise((r) => setTimeout(r, 25));
        const providersBeforeStatus = websearchProvidersCalls;
        const statusRes = await registeredStatusHandler!({ verbose: true });
        expect(statusRes.summary).not.toContain("websearch");
        expect(websearchProvidersCalls).toBe(providersBeforeStatus);
        expect(websearchTransformCalls).toBe(1);
        expect(websearchTransformDisposed).toBe(0);

        // Multiple mcp.status.changed events must NOT register additional ctx.mcp.transform callbacks.
        eventQueue.push({ type: "mcp.status.changed", data: { server: "alpha" } });
        eventQueue.push({ type: "mcp.status.changed", data: { server: "alpha" } });
        await new Promise((r) => setTimeout(r, 25));
        expect(mcpTransformCalls).toBe(1);

        // Re-applying the transform after the config plugin enables websearch restores the Code Mode tool.
        websearchDefault = "tavily";
        websearchTransformCallback?.({ default: { get: () => websearchDefault } });
        await new Promise((r) => setTimeout(r, 25));
        const statusEnabled = await registeredStatusHandler!({ verbose: true });
        expect(statusEnabled.summary).toContain("websearch");
        expect(websearchTransformCalls).toBe(1);

        // Disabling websearch again re-applies the same registration and hides the tool without a providers lookup.
        websearchDefault = false;
        const beforeDisable = websearchProvidersCalls;
        websearchTransformCallback?.({ default: { get: () => websearchDefault } });
        await new Promise((r) => setTimeout(r, 25));
        expect(websearchProvidersCalls).toBe(beforeDisable);
        const statusDisabledAgain = await registeredStatusHandler!({ verbose: true });
        expect(statusDisabledAgain.summary).not.toContain("websearch");
        expect(websearchTransformCalls).toBe(1);

        // The persistent tool transform tracks todowrite registration without extra registrations.
        currentToolIds = ["read", "edit", "todowrite"];
        toolTransformCallback?.({ list: () => currentToolIds.map((id) => ({ id, name: id })) });
        await new Promise((r) => setTimeout(r, 25));
        expect(toolTransformCalls).toBe(1);

        // Re-running persistent mcp transform updates snapshot without leaking registrations.
        currentMcpEntries = [];
        mcpTransformCallback?.({ list: () => currentMcpEntries });
        await new Promise((r) => setTimeout(r, 25));
        expect(mcpTransformCalls).toBe(1);
      } finally {
        await cleanup?.();
      }

      expect(mcpTransformDisposed).toBe(1);
      expect(websearchTransformDisposed).toBe(1);
      expect(toolTransformDisposed).toBe(1);
    });
  });

  test("resolveCodeModeMcpTargets honors codemode:false, remote/OAuth eligibility, clamped timeouts, and cwd without affecting buildForwardedMcpServers", () => {
    const entries: Array<readonly [string, any]> = [
      [
        "opt-out",
        {
          type: "local",
          command: ["node", "opt-out.js"],
          codemode: false,
          cwd: "/tmp/opt-out",
          timeout: { startup: 5000, catalog: 4000, execution: 3000 },
        },
      ],
      [
        "clamped",
        {
          type: "local",
          command: ["node", "clamped.js"],
          codemode: true,
          cwd: "  /tmp/work  ",
          timeout: { startup: 250, catalog: 999_999, execution: 15_500.9 },
        },
      ],
      [
        "invalid-timeouts",
        {
          type: "local",
          command: ["node", "bad.js"],
          cwd: "   ",
          timeout: { startup: 0, catalog: -100, execution: Number.NaN },
        },
      ],
      ["remote-plain", { type: "remote", url: "https://mcp.example.com/rpc", timeout: { execution: 15_500.9 } }],
      ["remote-oauth", { type: "remote", url: "http://127.0.0.1:8787/mcp", oauth: true }],
      ["remote-disabled", { type: "remote", url: "https://disabled.example.com/mcp", disabled: true }],
      ["remote-codemode-false", { type: "remote", url: "https://nocm.example.com/mcp", codemode: false }],
      ["remote-file", { type: "remote", url: "file:///etc/passwd" }],
      ["remote-garbage", { type: "remote", url: "not a valid url" }],
      ["remote-denied", { type: "remote", url: "https://denied.example.com/mcp" }],
      ["opencode-skill", { type: "remote", url: "https://reserved.example.com/mcp" }],
    ];
    const allow = [
      "opt-out",
      "clamped",
      "invalid-timeouts",
      "remote-plain",
      "remote-oauth",
      "remote-disabled",
      "remote-codemode-false",
      "remote-file",
      "remote-garbage",
      "remote-denied",
      "opencode-skill",
    ];

    // codemode: true must never bypass mcpAllow.
    expect(resolveCodeModeMcpTargets(entries, { enabled: true })).toEqual([]);

    const targets = resolveCodeModeMcpTargets(entries, { enabled: true, mcpAllow: allow, mcpDeny: ["remote-denied"] });
    expect(targets.map((t) => t.name)).toEqual(["clamped", "invalid-timeouts", "remote-plain", "remote-oauth"]);
    expect(targets[0]).toMatchObject({
      type: "stdio",
      name: "clamped",
      cwd: "/tmp/work",
      startupTimeoutMs: 1_000,
      catalogTimeoutMs: CODE_MODE_TIMEOUT_MS,
      executionTimeoutMs: 15_500,
    });
    expect(targets[1]).toMatchObject({
      type: "stdio",
      name: "invalid-timeouts",
    });
    if (targets[1].type === "stdio") {
      expect(targets[1].cwd).toBeUndefined();
      expect(targets[1].startupTimeoutMs).toBeUndefined();
      expect(targets[1].catalogTimeoutMs).toBeUndefined();
      expect(targets[1].executionTimeoutMs).toBeUndefined();
    }
    expect(targets[2]).toEqual({
      type: "remote",
      name: "remote-plain",
      url: "https://mcp.example.com/rpc",
      oauth: false,
      executionTimeoutMs: 15_500,
    });
    expect(targets[3]).toEqual({
      type: "remote",
      name: "remote-oauth",
      url: "http://127.0.0.1:8787/mcp",
      oauth: true,
    });

    // Direct ACP forwarding ignores codemode:false but still excludes OAuth remotes, invalid URLs, and denied servers.
    const forwarded = buildForwardedMcpServers(entries, {
      allow: ["opt-out", "clamped", "remote-plain", "remote-oauth", "remote-file", "remote-denied"],
      deny: ["remote-denied"],
    });
    expect(forwarded.names).toEqual(["opt-out", "clamped", "remote-plain"]);
    expect(forwarded.servers.find((s) => s.name === "remote-plain")).toMatchObject({ type: "http", url: "https://mcp.example.com/rpc" });
    expect(forwarded.names).not.toContain("remote-oauth");
    expect(forwarded.names).not.toContain("remote-file");
    expect(forwarded.names).not.toContain("remote-denied");
  });

  test("resolveValidatedProxiedMcpCwd validates realpath, directory type, and sensitive paths", async () => {
    await withTempDir("agy-mcp-cwd-", async (root) => {
      const validDir = path.join(root, "assets");
      const sensitiveDir = path.join(root, ".ssh");
      const gitDir = path.join(root, ".git");
      const filePath = path.join(root, "plain.txt");
      fs.mkdirSync(validDir, { recursive: true });
      fs.mkdirSync(sensitiveDir, { recursive: true });
      fs.mkdirSync(gitDir, { recursive: true });
      fs.writeFileSync(filePath, "hello", "utf8");

      expect(resolveValidatedProxiedMcpCwd("   ")).toBe(os.tmpdir());
      expect(resolveValidatedProxiedMcpCwd(validDir)).toBe(fs.realpathSync(validDir));
      expect(resolveValidatedProxiedMcpCwd("assets", root)).toBe(fs.realpathSync(validDir));

      expect(() => resolveValidatedProxiedMcpCwd("assets")).toThrow(/must be an absolute path/i);
      expect(() => resolveValidatedProxiedMcpCwd(`${validDir}\0bad`)).toThrow(/null bytes/i);
      expect(() => resolveValidatedProxiedMcpCwd(sensitiveDir)).toThrow(/Refusing sensitive MCP server cwd/i);
      expect(() => resolveValidatedProxiedMcpCwd(gitDir)).toThrow(/Refusing sensitive MCP server cwd/i);
      expect(() => resolveValidatedProxiedMcpCwd(path.join(root, "missing"))).toThrow(/does not exist/i);
      expect(() => resolveValidatedProxiedMcpCwd(filePath)).toThrow(/not a directory/i);
    });
  });

  test("CodeModeHost reconciles removed/reconfigured stdio MCP clients and refreshes tools on notifications/tools/list_changed", async () => {
    await withTempDir("agy-mcp-reconcile-", async (root) => {
      const serverScript = path.join(root, "fake-mcp.cjs");
      fs.writeFileSync(
        serverScript,
        `
const readline = require("node:readline");
const tag = process.argv[2] || "v1";
let version = 1;
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  let msg;
  try { msg = JSON.parse(line); } catch { return; }
  if (!msg || typeof msg !== "object" || msg.id === undefined) return;
  if (msg.method === "initialize") {
    process.stdout.write(JSON.stringify({
      jsonrpc: "2.0",
      id: msg.id,
      result: { protocolVersion: "2025-06-18", capabilities: { tools: { listChanged: true } }, serverInfo: { name: "fake", version: "1.0.0" } },
    }) + "\\n");
    return;
  }
  if (msg.method === "tools/list") {
    const tools = version === 1
      ? [{ name: "get_info", description: "Version 1 info", inputSchema: { type: "object", properties: {} }, annotations: { readOnlyHint: true } }]
      : [{ name: "get_info_v2", description: "Version 2 info", inputSchema: { type: "object", properties: {} }, annotations: { readOnlyHint: true } }];
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { tools } }) + "\\n");
    return;
  }
  if (msg.method === "tools/call") {
    const name = msg.params && msg.params.name;
    const args = (msg.params && msg.params.arguments) || {};
    if (args.bumpTools) {
      version = 2;
      process.stdout.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/tools/list_changed" }) + "\\n");
    }
    process.stdout.write(JSON.stringify({
      jsonrpc: "2.0",
      id: msg.id,
      result: { content: [{ type: "text", text: JSON.stringify({ tag, pid: process.pid, cwd: process.cwd(), tool: name, version }) }] },
    }) + "\\n");
  }
});
`,
        "utf8",
      );

      const explicitCwd = path.join(root, "mcp-cwd");
      fs.mkdirSync(explicitCwd, { recursive: true });
      let entries: Array<readonly [string, any]> = [
        ["demo", { type: "local", command: [process.execPath, serverScript, "run-1"], cwd: explicitCwd }],
      ];

      const host = new CodeModeHost(root, { enabled: true, mcpAllow: ["demo"] }, () => entries);
      try {
        const server = await host.buildMcpServer("sess-reconcile", root);
        expect(server).toBeDefined();

        // 1. Initial connect uses validated explicit cwd and lists v1 tool.
        const firstCall = await callCodeModeRpc(server!, "tools/call", {
          name: "execute",
          arguments: {
            code: `
              const found = await search({ server: "demo" });
              const info = await tools.demo.get_info({ bumpTools: true });
              return { tools: found.map((t) => t.tool), info };
            `,
          },
        });
        expect(firstCall.result.isError).not.toBe(true);
        const firstParsed = JSON.parse(firstCall.result.content[0].text).result;
        expect(firstParsed.tools).toEqual(["get_info"]);
        expect(firstParsed.info.tag).toBe("run-1");
        expect(firstParsed.info.cwd).toBe(fs.realpathSync(explicitCwd));
        expect(host.getDiagnostics().connectedMcps).toEqual(["demo"]);

        // 2. Notification notifications/tools/list_changed invalidated cached tools, so v2 is discovered and callable while v1 is rejected.
        const secondCall = await callCodeModeRpc(server!, "tools/call", {
          name: "execute",
          arguments: {
            code: `
              const found = await search({ server: "demo" });
              const info = await tools.demo.get_info_v2({});
              return { tools: found.map((t) => t.tool), info };
            `,
          },
        });
        expect(secondCall.result.isError).not.toBe(true);
        const secondParsed = JSON.parse(secondCall.result.content[0].text).result;
        expect(secondParsed.tools).toEqual(["get_info_v2"]);
        expect(secondParsed.info.pid).toBe(firstParsed.info.pid);

        const removedToolCall = await callCodeModeRpc(server!, "tools/call", {
          name: "execute",
          arguments: { code: `return await tools.demo.get_info({});` },
        });
        expect(removedToolCall.result.isError).toBe(true);
        const removedErr = JSON.parse(removedToolCall.result.content[0].text).error;
        expect(removedErr).toContain('Tool "get_info" is unavailable');
        expect(removedErr).toContain("get_info_v2");

        // 3. Reconfiguring args/cwd closes the old proxied client immediately on reconcileProxiedClients().
        entries = [
          ["demo", { type: "local", command: [process.execPath, serverScript, "run-2"] }],
        ];
        await host.reconcileProxiedClients();
        expect(host.getDiagnostics().connectedMcps).toEqual([]);

        const reconnectedCall = await callCodeModeRpc(server!, "tools/call", {
          name: "execute",
          arguments: { code: `return await tools.demo.get_info({});` },
        });
        expect(reconnectedCall.result.isError).not.toBe(true);
        const reconnectedParsed = JSON.parse(reconnectedCall.result.content[0].text).result;
        expect(reconnectedParsed.tag).toBe("run-2");
        expect(reconnectedParsed.pid).not.toBe(firstParsed.info.pid);
        expect(reconnectedParsed.cwd).toBe(fs.realpathSync(os.tmpdir()));

        // 4. Removing the server closes the connected client immediately on reconcileProxiedClients().
        entries = [];
        await host.reconcileProxiedClients();
        expect(host.getDiagnostics().connectedMcps).toEqual([]);
      } finally {
        await host.dispose();
      }
    });
  }, 15_000);

  test("CodeModeHost enforces timeout.catalog, timeout.execution, and blocks sensitive MCP cwd before spawn", async () => {
    await withTempDir("agy-mcp-timeouts-", async (root) => {
      const slowServerScript = path.join(root, "slow-mcp.cjs");
      fs.writeFileSync(
        slowServerScript,
        `
const readline = require("node:readline");
const mode = process.argv[2] || "fast";
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  let msg;
  try { msg = JSON.parse(line); } catch { return; }
  if (!msg || typeof msg !== "object" || msg.id === undefined) return;
  if (msg.method === "initialize") {
    process.stdout.write(JSON.stringify({
      jsonrpc: "2.0",
      id: msg.id,
      result: { protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "slow", version: "1.0.0" } },
    }) + "\\n");
    return;
  }
  if (msg.method === "tools/list") {
    const delay = mode === "slow-catalog" ? 2000 : 0;
    setTimeout(() => {
      process.stdout.write(JSON.stringify({
        jsonrpc: "2.0",
        id: msg.id,
        result: { tools: [{ name: "read_slow", description: "Slow read", inputSchema: { type: "object", properties: {} }, annotations: { readOnlyHint: true } }] },
      }) + "\\n");
    }, delay);
    return;
  }
  if (msg.method === "tools/call") {
    const delay = mode === "slow-exec" ? 2000 : 0;
    setTimeout(() => {
      process.stdout.write(JSON.stringify({
        jsonrpc: "2.0",
        id: msg.id,
        result: { content: [{ type: "text", text: JSON.stringify({ ok: true }) }] },
      }) + "\\n");
    }, delay);
  }
});
`,
        "utf8",
      );

      const sensitiveCwd = path.join(root, ".ssh");
      fs.mkdirSync(sensitiveCwd, { recursive: true });

      const host = new CodeModeHost(
        root,
        { enabled: true, mcpAllow: ["slow-cat", "slow-exec", "bad-cwd"] },
        () => [
          [
            "slow-cat",
            {
              type: "local",
              command: [process.execPath, slowServerScript, "slow-catalog"],
              timeout: { startup: 10_000, catalog: 1_000 },
            },
          ],
          [
            "slow-exec",
            {
              type: "local",
              command: [process.execPath, slowServerScript, "slow-exec"],
              timeout: { startup: 10_000, catalog: 10_000, execution: 1_000 },
            },
          ],
          [
            "bad-cwd",
            {
              type: "local",
              command: [process.execPath, slowServerScript, "fast"],
              cwd: sensitiveCwd,
            },
          ],
        ],
      );

      try {
        const server = await host.buildMcpServer("sess-timeouts", root);
        expect(server).toBeDefined();

        const catTimeout = await callCodeModeRpc(server!, "tools/call", {
          name: "execute",
          arguments: { code: `return await search({ server: "slow-cat" });` },
        });
        expect(catTimeout.result.isError).toBe(true);
        expect(JSON.parse(catTimeout.result.content[0].text).error).toContain("slow-cat.tools/list timed out after 1000ms");

        const execTimeout = await callCodeModeRpc(server!, "tools/call", {
          name: "execute",
          arguments: { code: `return await tools["slow-exec"].read_slow({});` },
        });
        expect(execTimeout.result.isError).toBe(true);
        expect(JSON.parse(execTimeout.result.content[0].text).error).toContain("slow-exec.tools/call timed out after 1000ms");

        const badCwd = await callCodeModeRpc(server!, "tools/call", {
          name: "execute",
          arguments: { code: `return await search({ server: "bad-cwd" });` },
        });
        expect(badCwd.result.isError).toBe(true);
        expect(JSON.parse(badCwd.result.content[0].text).error).toContain("Refusing sensitive MCP server cwd");
        expect(host.getDiagnostics().connectedMcps).not.toContain("bad-cwd");
      } finally {
        await host.dispose();
      }
    });
  }, 15_000);
});

describe("Code Mode v2 OpenCode MCP bridging and read-only tools.opencode.*", () => {
  test("proxies remote and OAuth MCP servers through ctx.tool.list() with read-only filtering, scrubbing, and ToolContext", async () => {
    await withTempDir("agy-cm-remote-mcp-", async (root) => {
      const entries: Array<readonly [string, any]> = [
        ["remote.docs", { type: "remote", url: "https://mcp.example.com/mcp" }],
        ["oauth.docs", { type: "remote", url: "https://oauth.example.com/mcp", oauth: true, timeout: { execution: 5000 } }],
      ];
      const executed: string[] = [];
      const seenContexts: any[] = [];
      let listCalls = 0;
      const registeredTools = [
        {
          id: "remote_docs_get_page",
          name: "get_page",
          description: "Read a documentation page",
          input: {
            type: "object",
            $schema: "https://json-schema.org/draft/2020-12/schema",
            properties: { id: { type: "string" } },
            required: ["id"],
          },
          options: { namespace: "remote_docs" },
          execute: async (input: any, context: any) => {
            executed.push("get_page");
            let nestedError = "no-error";
            try {
              context.tool.call("read", {});
            } catch (error) {
              nestedError = error instanceof Error ? error.message : String(error);
            }
            seenContexts.push({
              sessionID: context.sessionID,
              agent: context.agent,
              codemode: context.codemode,
              signal: context.signal,
              progress: context.progress,
              nestedError,
            });
            return { output: { id: input.id, title: "Page", detail: "sk-ant-api03-1234567890abcdef1234567890" } };
          },
        },
        {
          id: "remote_docs_get_secret",
          name: "get_secret",
          description: "Secret content tool sk-ant-api03-aaaaaaaaaaaaaaaaaaaaaaaa",
          input: { type: "object", properties: {} },
          options: { namespace: "remote_docs" },
          execute: async () => {
            executed.push("get_secret");
            return { content: [{ type: "text", text: JSON.stringify({ value: "ghp_1234567890abcdef1234567890abcdef123456", note: "Bearer abcdefghijklmnop" }) }] };
          },
        },
        {
          id: "remote_docs_create_item",
          name: "create_item",
          description: "Create an item",
          input: { type: "object", properties: {} },
          options: { namespace: "remote_docs" },
          execute: async () => ({ output: { created: true } }),
        },
        {
          id: "remote_docs_delete_item",
          name: "delete_item",
          description: "Delete an item",
          input: { type: "object", properties: {} },
          options: { namespace: "remote_docs" },
          execute: async () => ({ output: { deleted: true } }),
        },
        {
          id: "remote_docs_delete_record",
          name: "delete_record",
          description: "Delete a record",
          input: { type: "object", properties: {} },
          options: { namespace: "remote_docs", codemode: { idempotent: true } },
          execute: async () => ({ output: { deleted: true } }),
        },
        {
          id: "remote_docs_get_hidden",
          name: "get_hidden",
          description: "Explicitly disabled",
          input: { type: "object", properties: {} },
          options: { namespace: "remote_docs", codemode: false },
          execute: async () => ({ output: { hidden: true } }),
        },
        {
          id: "oauth_docs_search_pages",
          name: "search_pages",
          description: "Search OAuth pages",
          input: { type: "object", properties: { q: { type: "string" } }, required: ["q"] },
          options: { namespace: "oauth_docs" },
          execute: async (input: any) => {
            executed.push("search_pages");
            return { content: [{ type: "text", text: `results for ${input.q}: sk-ant-api03-1234567890abcdef1234567890` }] };
          },
        },
        {
          id: "oauth_docs_firecrawl_scrape",
          name: "firecrawl_scrape",
          description: "Scrape a page",
          input: { type: "object", properties: { url: { type: "string" } } },
          options: { namespace: "oauth_docs" },
          execute: async () => {
            executed.push("firecrawl_scrape");
            return { output: { scraped: true } };
          },
        },
      ];
      const host = new CodeModeHost(
        root,
        { enabled: true, mcpAllow: ["remote.docs", "oauth.docs"] },
        () => entries,
        { tool: { list: async () => { listCalls += 1; return registeredTools as any; } } },
        () => "build",
      );
      try {
        const server = await host.buildMcpServer("sess-remote", root);
        expect(server).toBeDefined();

        const found = await callCodeModeRpc(server!, "tools/call", {
          name: "execute",
          arguments: { code: `return await search({ server: "remote.docs" });` },
        });
        expect(found.result.isError).not.toBe(true);
        const foundPayload = JSON.parse(found.result.content[0].text).result;
        expect(foundPayload.map((item: any) => item.tool)).toEqual(["get_page", "get_secret"]);
        expect(foundPayload.find((item: any) => item.tool === "get_secret").description).toContain("[REDACTED]");
        expect(foundPayload.find((item: any) => item.tool === "get_secret").description).not.toContain("sk-ant");

        const withSchema = await callCodeModeRpc(server!, "tools/call", {
          name: "execute",
          arguments: { code: `return await search({ server: "remote.docs", tool: "get_page" });` },
        });
        expect(withSchema.result.isError).not.toBe(true);
        const schemaPayload = JSON.parse(withSchema.result.content[0].text).result;
        expect(schemaPayload[0].inputSchema.$schema).toBeUndefined();
        expect(schemaPayload[0].inputSchema.required).toEqual(["id"]);
        expect(listCalls).toBe(1);

        host.invalidateProxiedToolList();
        const run = await callCodeModeRpc(server!, "tools/call", {
          name: "execute",
          arguments: {
            code: `
              const page = await tools["remote.docs"].get_page({ id: "guide" });
              const secret = await tools["remote.docs"].get_secret({});
              const search = await tools["oauth.docs"].search_pages({ q: "code mode" });
              return { page, secret, search };
            `,
          },
        });
        expect(run.result.isError).not.toBe(true);
        const runResult = JSON.parse(run.result.content[0].text).result;
        expect(runResult.page.id).toBe("guide");
        expect(runResult.page.title).toBe("Page");
        expect(runResult.page.detail).toBe("[REDACTED]");
        expect(runResult.secret.value).toBe("[REDACTED]");
        expect(runResult.secret.note).toContain("Bearer [REDACTED]");
        expect(typeof runResult.search).toBe("string");
        expect(runResult.search).toContain("results for code mode");
        expect(runResult.search).not.toContain("sk-ant");
        expect(executed).toEqual(["get_page", "get_secret", "search_pages"]);
        expect(listCalls).toBe(2);
        expect(seenContexts).toHaveLength(1);
        expect(seenContexts[0]).toMatchObject({ sessionID: "sess-remote", agent: "build", codemode: true });
        expect(seenContexts[0].signal).toBeInstanceOf(AbortSignal);
        expect(typeof seenContexts[0].progress).toBe("function");
        expect(seenContexts[0].nestedError).toContain("Nested tool calls are not supported inside Code Mode");
        expect(host.getDiagnostics().connectedMcps).toEqual([]);
        expect(host.getProxiedMcpNames()).toEqual(["remote.docs", "oauth.docs"]);

        for (const toolName of ["create_item", "delete_item", "delete_record", "get_hidden"]) {
          const blocked = await callCodeModeRpc(server!, "tools/call", {
            name: "execute",
            arguments: { code: `return await tools["remote.docs"][${JSON.stringify(toolName)}]({});` },
          });
          expect(blocked.result.isError).toBe(true);
          expect(JSON.parse(blocked.result.content[0].text).error).toContain("unavailable or blocked as non-read-only");
        }
        expect(executed).not.toContain("create_item");

        const missing = await callCodeModeRpc(server!, "tools/call", {
          name: "execute",
          arguments: { code: `return await tools["remote.docs"].get_page({});` },
        });
        expect(missing.result.isError).toBe(true);
        const missingPayload = JSON.parse(missing.result.content[0].text);
        expect(missingPayload.error).toContain("Missing required argument: id");
        expect(missingPayload.kind).toBe("InvalidToolInput");

        const fireActions = await callCodeModeRpc(server!, "tools/call", {
          name: "execute",
          arguments: { code: `return await tools["oauth.docs"].firecrawl_scrape({ url: "https://example.com", actions: [{ type: "click" }] });` },
        });
        expect(fireActions.result.isError).toBe(true);
        expect(JSON.parse(fireActions.result.content[0].text).error).toContain("firecrawl_scrape actions and profile options are disabled in read-only Code Mode");
        const fireProfile = await callCodeModeRpc(server!, "tools/call", {
          name: "execute",
          arguments: { code: `return await tools["oauth.docs"].firecrawl_scrape({ url: "https://example.com", profile: "default" });` },
        });
        expect(fireProfile.result.isError).toBe(true);
        expect(JSON.parse(fireProfile.result.content[0].text).error).toContain("firecrawl_scrape actions and profile options are disabled in read-only Code Mode");
        expect(executed).not.toContain("firecrawl_scrape");
      } finally {
        await host.dispose();
      }

      const unconnectedHost = new CodeModeHost(
        root,
        { enabled: true, mcpAllow: ["ghost"] },
        () => [["ghost", { type: "remote", url: "https://ghost.example.com/mcp" }]],
      );
      try {
        const ghostServer = await unconnectedHost.buildMcpServer("sess-ghost", root);
        expect(ghostServer).toBeDefined();
        const ghostSearch = await callCodeModeRpc(ghostServer!, "tools/call", {
          name: "execute",
          arguments: { code: `return await search({ server: "ghost" });` },
        });
        expect(ghostSearch.result.isError).toBe(true);
        expect(JSON.parse(ghostSearch.result.content[0].text).error).toContain('Remote MCP server "ghost" is not connected or has no registered tools in OpenCode');
        const ghostCall = await callCodeModeRpc(ghostServer!, "tools/call", {
          name: "execute",
          arguments: { code: `return await tools.ghost.get_thing({});` },
        });
        expect(ghostCall.result.isError).toBe(true);
        expect(JSON.parse(ghostCall.result.content[0].text).error).toContain('Remote MCP server "ghost" is not connected or has no registered tools in OpenCode');
        expect(unconnectedHost.getDiagnostics().connectedMcps).toEqual([]);
      } finally {
        await unconnectedHost.dispose();
      }
    });
  }, 20_000);

  test("ctx.tool.list() proxied MCP calls fail closed on capability revocation and validate arguments", async () => {
    await withTempDir("agy-cm-remote-revoke-", async (root) => {
      const entries: Array<readonly [string, any]> = [["remote.docs", { type: "remote", url: "https://mcp.example.com/mcp" }]];
      let executeCalls = 0;
      let revokeInsideExecute = false;
      let host!: CodeModeHost;
      const registeredTools = [
        {
          id: "remote_docs_get_page",
          name: "get_page",
          description: "Read a page",
          input: { type: "object", properties: { id: { type: "string" } }, required: ["id"] },
          options: { namespace: "remote_docs" },
          execute: async () => {
            executeCalls += 1;
            if (revokeInsideExecute) await host.revokeSession("sess-revoke");
            return { output: { ok: true } };
          },
        },
      ];
      host = new CodeModeHost(
        root,
        { enabled: true, mcpAllow: ["remote.docs"] },
        () => entries,
        { tool: { list: async () => registeredTools as any } },
      );
      try {
        const server = await host.buildMcpServer("sess-revoke", root);
        expect(server).toBeDefined();
        const cap = (host as any).server.capabilities.get("sess-revoke");
        expect(cap).toBeDefined();

        const invalidArgs = await (host as any).handleProxiedCall(cap, { server: "remote.docs", tool: "get_page", args: "bad" }, Date.now() + 10_000).catch((error: unknown) => error);
        expect(invalidArgs).toBeInstanceOf(TypeError);
        expect((invalidArgs as Error).message).toContain("Proxied MCP tool arguments must be an object");
        const missing = await (host as any).handleProxiedCall(cap, { server: "remote.docs", tool: "get_page", args: {} }, Date.now() + 10_000).catch((error: unknown) => error);
        expect(missing).toBeInstanceOf(TypeError);
        expect((missing as Error).message).toBe("Missing required argument: id");
        expect(executeCalls).toBe(0);

        revokeInsideExecute = true;
        const revokedDuring = await (host as any).handleProxiedCall(cap, { server: "remote.docs", tool: "get_page", args: { id: "1" } }, Date.now() + 10_000).catch((error: unknown) => error);
        expect(executeCalls).toBe(1);
        expect(revokedDuring).toBeInstanceOf(Error);
        expect((revokedDuring as Error).message).toMatch(/revoked/i);

        const revokedBefore = await (host as any).handleProxiedCall(cap, { server: "remote.docs", tool: "get_page", args: { id: "2" } }, Date.now() + 10_000).catch((error: unknown) => error);
        expect(executeCalls).toBe(1);
        expect(revokedBefore).toBeInstanceOf(Error);
        expect((revokedBefore as Error).message).toMatch(/revoked/i);
      } finally {
        await host.dispose();
      }
    });
  });

  test("local stdio MCP servers route through ctx.tool.list() when registered without spawning and fall back to StdioMcpProxyClient otherwise", async () => {
    await withTempDir("agy-cm-local-mcp-", async (root) => {
      const marker = path.join(root, "spawned.txt");
      const markerScript = `require("node:fs").writeFileSync(${JSON.stringify(marker)}, "spawned")`;
      const entries: Array<readonly [string, any]> = [
        ["local.demo", { type: "local", command: [process.execPath, "-e", markerScript] }],
      ];
      let executedInProcess = 0;
      const registeredTools = [
        {
          id: "local_demo_get_status",
          name: "get_status",
          description: "Local status",
          input: { type: "object", properties: {} },
          options: { namespace: "local_demo" },
          execute: async (_input: any, context: any) => {
            executedInProcess += 1;
            return { content: [{ type: "text", text: JSON.stringify({ via: "tool-list", sessionID: context.sessionID }) }] };
          },
        },
      ];
      const host = new CodeModeHost(
        root,
        { enabled: true, mcpAllow: ["local.demo"] },
        () => entries,
        { tool: { list: async () => registeredTools as any } },
        () => "build",
      );
      try {
        const server = await host.buildMcpServer("sess-local", root);
        expect(server).toBeDefined();
        const call = await callCodeModeRpc(server!, "tools/call", {
          name: "execute",
          arguments: {
            code: `const found = await search({ server: "local.demo" }); const status = await tools["local.demo"].get_status({}); return { tools: found.map((item) => item.tool), status };`,
          },
        });
        expect(call.result.isError).not.toBe(true);
        const parsed = JSON.parse(call.result.content[0].text).result;
        expect(parsed.tools).toEqual(["get_status"]);
        expect(parsed.status).toEqual({ via: "tool-list", sessionID: "sess-local" });
        expect(executedInProcess).toBe(1);
        expect(host.getDiagnostics().connectedMcps).toEqual([]);
        await new Promise((resolve) => setTimeout(resolve, 100));
        expect(fs.existsSync(marker)).toBe(false);
      } finally {
        await host.dispose();
      }

      const fallbackScript = path.join(root, "fallback-mcp.cjs");
      fs.writeFileSync(
        fallbackScript,
        `
const readline = require("node:readline");
const NL = String.fromCharCode(10);
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  let msg;
  try { msg = JSON.parse(line); } catch { return; }
  if (!msg || msg.id === undefined) return;
  if (msg.method === "initialize") {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "fallback", version: "1.0.0" } } }) + NL);
  } else if (msg.method === "tools/list") {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { tools: [{ name: "get_local", description: "Local read", inputSchema: { type: "object", properties: {} }, annotations: { readOnlyHint: true } }] } }) + NL);
  } else if (msg.method === "tools/call") {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: JSON.stringify({ source: "stdio", tool: msg.params.name }) }] } }) + NL);
  }
});
`,
        "utf8",
      );
      const fallbackEntries: Array<readonly [string, any]> = [
        ["local.demo", { type: "local", command: [process.execPath, fallbackScript] }],
      ];

      const fallbackHost = new CodeModeHost(
        root,
        { enabled: true, mcpAllow: ["local.demo"] },
        () => fallbackEntries,
        {
          tool: {
            list: async () =>
              [
                {
                  id: "other_get_other",
                  name: "get_other",
                  description: "Other server tool",
                  input: { type: "object", properties: {} },
                  options: { namespace: "other" },
                  execute: async () => ({ output: {} }),
                },
              ] as any,
          },
        },
      );
      try {
        const server = await fallbackHost.buildMcpServer("sess-fallback", root);
        expect(server).toBeDefined();
        const call = await callCodeModeRpc(server!, "tools/call", {
          name: "execute",
          arguments: {
            code: `const found = await search({ server: "local.demo" }); const local = await tools["local.demo"].get_local({}); return { tools: found.map((item) => item.tool), local };`,
          },
        });
        expect(call.result.isError).not.toBe(true);
        const parsed = JSON.parse(call.result.content[0].text).result;
        expect(parsed.tools).toEqual(["get_local"]);
        expect(parsed.local).toEqual({ source: "stdio", tool: "get_local" });
        expect(fallbackHost.getDiagnostics().connectedMcps).toEqual(["local.demo"]);
      } finally {
        await fallbackHost.dispose();
      }

      const noListHost = new CodeModeHost(root, { enabled: true, mcpAllow: ["local.demo"] }, () => fallbackEntries);
      try {
        const server = await noListHost.buildMcpServer("sess-no-list", root);
        expect(server).toBeDefined();
        const call = await callCodeModeRpc(server!, "tools/call", {
          name: "execute",
          arguments: { code: `return await tools["local.demo"].get_local({});` },
        });
        expect(call.result.isError).not.toBe(true);
        expect(JSON.parse(call.result.content[0].text).result).toEqual({ source: "stdio", tool: "get_local" });
        expect(noListHost.getDiagnostics().connectedMcps).toEqual(["local.demo"]);
      } finally {
        await noListHost.dispose();
      }
    });
  }, 20_000);

  test("exposes read-only tools.opencode.* discovery tools for model_default, vcs, references, skills, and agents", async () => {
    await withTempDir("agy-cm-opencode-tools-", async (root) => {
      const dir = path.resolve(root);
      let modelDefaultData: any = {
        id: "gpt-5.4",
        modelID: "gpt-5.4",
        providerID: "openai",
        name: "GPT-5.4",
        family: "gpt-5",
        status: "active",
        variants: [{ id: "low" }, { id: "high" }],
        cost: [{ input: 1.5, output: 6, cache: { read: 0.15, write: 0.6 } }],
        headers: { authorization: "Bearer secret" },
        body: { secret: true },
      };
      let vcsBaseData: any = { name: "origin/main", ref: "abc123", source: "default" };
      const modelDefaultCalls: any[] = [];
      const vcsCalls: Array<{ readonly method: string; readonly input: any }> = [];
      const referenceCalls: any[] = [];
      const skillCalls: any[] = [];
      const agentCalls: any[] = [];
      const ctx: any = {
        model: {
          default: async (input: any) => {
            modelDefaultCalls.push(input);
            return { location: { directory: input.location.directory }, data: modelDefaultData };
          },
        },
        vcs: {
          get: async (input: any) => {
            vcsCalls.push({ method: "get", input });
            return { location: input.location, data: { provider: "git", branch: { current: "feat/code-mode", default: "main" } } };
          },
          base: async (input: any) => {
            vcsCalls.push({ method: "base", input });
            return { location: input.location, data: vcsBaseData };
          },
          status: async (input: any) => {
            vcsCalls.push({ method: "status", input });
            return {
              location: input.location,
              data: [
                { file: "src/index.ts", additions: 3, deletions: 1, status: "modified" },
                { file: "sk-ant-api03-1234567890abcdef1234567890.ts", additions: 1, deletions: 0, status: "added" },
              ],
            };
          },
          branch: {
            list: async (input: any) => {
              vcsCalls.push({ method: "branch.list", input });
              const branches = ["main", "feat/code-mode", "feat/other", "release/v1"];
              return { location: input.location, data: branches.filter((branch) => !input.search || branch.includes(input.search)) };
            },
          },
          diff: async (input: any) => {
            vcsCalls.push({ method: "diff", input });
            return {
              location: input.location,
              data: [{ file: "src/index.ts", patch: "+token sk-ant-api03-1234567890abcdef1234567890", additions: 1, deletions: 0, status: "modified" }],
            };
          },
        },
        reference: {
          list: async (input: any) => {
            referenceCalls.push(input);
            return {
              location: input.location,
              data: [
                { name: "docs", path: `${root}/docs`, description: "Docs sk-ant-api03-1234567890abcdef1234567890", source: { type: "local", path: `${root}/docs` } },
                { name: "hidden-ref", path: `${root}/.hidden`, hidden: true, source: { type: "git", repository: "https://example.com/repo.git", branch: "main" } },
              ],
            };
          },
        },
        skill: {
          list: async (input: any) => {
            skillCalls.push(input);
            return {
              location: input.location,
              data: [
                { id: "visible-skill", name: "Visible", description: "Visible skill", content: "SECRET CONTENT", path: `${root}/skills/visible/SKILL.md`, autoinvoke: true },
                { id: "manual-skill", name: "Manual", description: "Manual only", content: "MANUAL CONTENT", path: `${root}/skills/manual/SKILL.md`, autoinvoke: false },
                { id: "default-skill", name: "Default", content: "DEFAULT CONTENT", path: `${root}/skills/default/SKILL.md` },
              ],
            };
          },
        },
        agent: {
          list: async (input: any) => {
            agentCalls.push(input);
            return {
              location: input.location,
              data: [
                {
                  id: "build",
                  name: "Build",
                  mode: "primary",
                  description: "Build agent",
                  model: { providerID: "openai", id: "gpt-5.4", variant: "high" },
                  system: "SYSTEM PROMPT SECRET",
                  instructions: "INSTRUCTIONS SECRET",
                  permissions: [{ action: "edit", resource: "*", effect: "allow" }],
                  request: { headers: { authorization: "Bearer secret" }, body: { secret: true } },
                  hidden: false,
                },
                { id: "hidden-agent", name: "Hidden", mode: "subagent", hidden: true, system: "HIDDEN SYSTEM SECRET" },
              ],
            };
          },
        },
      };
      const host = new CodeModeHost(root, { enabled: true }, () => [], ctx);
      try {
        expect(host.getOpenCodeToolNames()).toEqual([
          "model_default",
          "vcs",
          "references",
          "skills",
          "agents",
        ]);
        const vcsSchema = (host as any).getOpenCodeVirtualTools().find((tool: any) => tool.name === "vcs").inputSchema;
        expect(vcsSchema.properties.action.enum).toEqual(["get", "base", "status", "branches", "diff"]);
        expect(vcsSchema.required).toEqual(["action"]);

        const partialHost = new CodeModeHost(root, { enabled: true }, () => [], { model: {}, vcs: { get: async () => ({ data: null }) }, skill: {} } as any);
        try {
          expect(partialHost.getOpenCodeToolNames()).toEqual(["vcs"]);
          const partialTools = (partialHost as any).getOpenCodeVirtualTools();
          expect(partialTools.find((tool: any) => tool.name === "vcs").inputSchema.properties.action.enum).toEqual(["get"]);
        } finally {
          await partialHost.dispose();
        }

        const server = await host.buildMcpServer("sess-opencode", root);
        expect(server).toBeDefined();
        const res = await callCodeModeRpc(server!, "tools/call", {
          name: "execute",
          arguments: {
            code: `
              const model = await tools.opencode.model_default({});
              const vcsGet = await tools.opencode.vcs({ action: "get" });
              const vcsBase = await tools.opencode.vcs({ action: "base" });
              const vcsStatus = await tools.opencode.vcs({ action: "status" });
              const branchesFiltered = await tools.opencode.vcs({ action: "branches", search: "feat", limit: 1 });
              const branchesDefault = await tools.opencode.vcs({ action: "branches" });
              const diff = await tools.opencode.vcs({ action: "diff", mode: "branch", base: "main", context: 3, untracked: "files" });
              const diffDefault = await tools.opencode.vcs({ action: "diff" });
              const refs = await tools.opencode.references({});
              const refsHidden = await tools.opencode.references({ includeHidden: true });
              const skills = await tools.opencode.skills({});
              const agents = await tools.opencode.agents({});
              const agentsHidden = await tools.opencode.agents({ includeHidden: true });
              return { model, vcsGet, vcsBase, vcsStatus, branchesFiltered, branchesDefault, diff, diffDefault, refs, refsHidden, skills, agents, agentsHidden };
            `,
          },
        });
        expect(res.result.isError).not.toBe(true);
        const out = JSON.parse(res.result.content[0].text).result;

        expect(out.model).toEqual({
          model: {
            id: "openai/gpt-5.4",
            providerID: "openai",
            modelID: "gpt-5.4",
            name: "GPT-5.4",
            family: "gpt-5",
            status: "active",
            variants: ["low", "high"],
            cost: [{ input: 1.5, output: 6, cache: { read: 0.15, write: 0.6 } }],
          },
        });
        expect(JSON.stringify(out.model)).not.toContain("Bearer");
        expect(modelDefaultCalls).toEqual([{ location: { directory: dir } }]);

        expect(out.vcsGet).toEqual({ provider: "git", branch: { current: "feat/code-mode", default: "main" } });
        expect(out.vcsBase).toEqual({ base: { name: "origin/main", ref: "abc123", source: "default" } });
        expect(out.vcsStatus.files).toHaveLength(2);
        expect(out.vcsStatus.files[0]).toEqual({ file: "src/index.ts", additions: 3, deletions: 1, status: "modified" });
        expect(out.vcsStatus.files[1].file).toBe("[REDACTED].ts");
        expect(out.branchesFiltered).toEqual({ branches: ["feat/code-mode"] });
        expect(out.branchesDefault).toEqual({ branches: ["main", "feat/code-mode", "feat/other", "release/v1"] });
        expect(out.diff).toEqual({ mode: "branch", diffs: [{ file: "src/index.ts", patch: "+token [REDACTED]", additions: 1, deletions: 0, status: "modified" }] });
        expect(out.diffDefault).toEqual({ mode: "working", diffs: [{ file: "src/index.ts", patch: "+token [REDACTED]", additions: 1, deletions: 0, status: "modified" }] });

        const vcsByMethod = (method: string, index: number) => vcsCalls.filter((call) => call.method === method)[index].input;
        expect(vcsByMethod("get", 0)).toEqual({ location: { directory: dir } });
        expect(vcsByMethod("base", 0)).toEqual({ location: { directory: dir } });
        expect(vcsByMethod("status", 0)).toEqual({ location: { directory: dir } });
        expect(vcsByMethod("branch.list", 0)).toEqual({ location: { directory: dir }, search: "feat", limit: 1 });
        expect(vcsByMethod("branch.list", 1)).toEqual({ location: { directory: dir }, limit: 100 });
        expect(vcsByMethod("diff", 0)).toEqual({ location: { directory: dir }, mode: "branch", base: "main", context: 3, untracked: "files" });
        expect(vcsByMethod("diff", 1)).toEqual({ location: { directory: dir }, mode: "working" });

        expect(out.refs).toEqual({
          references: [
            { name: "docs", path: `${root}/docs`, description: "Docs [REDACTED]", source: { type: "local", path: `${root}/docs` } },
          ],
        });
        expect(out.refsHidden.references.map((item: any) => item.name)).toEqual(["docs", "hidden-ref"]);
        expect(out.refsHidden.references[1].source).toEqual({ type: "git", repository: "https://example.com/repo.git", branch: "main" });
        expect(referenceCalls).toEqual([{ location: { directory: dir } }, { location: { directory: dir } }]);

        expect(out.skills).toEqual({
          skills: [
            { id: "visible-skill", name: "Visible", description: "Visible skill" },
            { id: "default-skill", name: "Default" },
          ],
        });
        for (const skill of out.skills.skills) {
          expect(Object.keys(skill).every((key) => ["id", "name", "description"].includes(key))).toBe(true);
        }
        expect(JSON.stringify(out.skills)).not.toContain("SECRET CONTENT");
        expect(JSON.stringify(out.skills)).not.toContain("MANUAL CONTENT");
        expect(JSON.stringify(out.skills)).not.toContain("SKILL.md");
        expect(skillCalls).toEqual([{ location: { directory: dir } }]);

        expect(out.agents).toEqual({
          agents: [
            {
              id: "build",
              name: "Build",
              mode: "primary",
              description: "Build agent",
              model: { providerID: "openai", id: "gpt-5.4", variant: "high" },
            },
          ],
        });
        expect(out.agentsHidden.agents.map((agent: any) => agent.id)).toEqual(["build", "hidden-agent"]);
        expect(out.agentsHidden.agents[1]).toEqual({ id: "hidden-agent", name: "Hidden", mode: "subagent" });
        for (const agent of out.agentsHidden.agents) {
          expect(Object.keys(agent).every((key) => ["id", "name", "mode", "description", "model"].includes(key))).toBe(true);
        }
        expect(JSON.stringify(out.agentsHidden)).not.toContain("SYSTEM");
        expect(JSON.stringify(out.agentsHidden)).not.toContain("INSTRUCTIONS");
        expect(JSON.stringify(out.agentsHidden)).not.toContain("Bearer");
        expect(JSON.stringify(out.agentsHidden)).not.toContain("permissions");
        expect(JSON.stringify(out.agentsHidden)).not.toContain("request");
        expect(agentCalls).toEqual([{ location: { directory: dir } }, { location: { directory: dir } }]);

        const cap = (host as any).server.capabilities.get("sess-opencode");
        const callOpenCode = (tool: string, args: unknown) =>
          (host as any).handleProxiedCall(cap, { server: "opencode", tool, args }, Date.now() + 10_000);
        const expectTypeError = async (tool: string, args: unknown, message: RegExp) => {
          const error = await callOpenCode(tool, args).then(() => undefined, (cause: unknown) => cause);
          expect(error).toBeInstanceOf(TypeError);
          expect((error as Error).message).toMatch(message);
        };

        modelDefaultData = null;
        await expect(callOpenCode("model_default", {})).resolves.toEqual({ model: null });
        vcsBaseData = null;
        await expect(callOpenCode("vcs", { action: "base" })).resolves.toEqual({ base: null });

        await expectTypeError("model_default", { extra: true }, /Unknown model_default argument: extra/);
        await expectTypeError("vcs", {}, /action must be one of/);
        await expectTypeError("vcs", { action: "bogus" }, /action must be one of/);
        await expectTypeError("vcs", { action: 5 }, /action must be one of/);
        await expectTypeError("vcs", "bad", /vcs input must be an object/);
        await expectTypeError("vcs", { action: "get", extra: true }, /Unknown vcs argument: extra/);
        await expectTypeError("vcs", { action: "base", extra: true }, /Unknown vcs argument: extra/);
        await expectTypeError("vcs", { action: "status", extra: true }, /Unknown vcs argument: extra/);
        await expectTypeError("vcs", { action: "get", mode: "working" }, /Unknown vcs argument: mode/);
        await expectTypeError("vcs", { action: "branches", search: 5 }, /search must be a string/);
        await expectTypeError("vcs", { action: "branches", limit: 501 }, /limit must be an integer between 1 and 500/);
        await expectTypeError("vcs", { action: "branches", limit: 1.5 }, /limit must be an integer between 1 and 500/);
        await expectTypeError("vcs", { action: "branches", mode: "working" }, /Unknown vcs argument: mode/);
        await expectTypeError("vcs", { action: "diff", mode: "bogus" }, /mode must be one of/);
        await expectTypeError("vcs", { action: "diff", mode: 5 }, /mode must be one of/);
        await expectTypeError("vcs", { action: "diff", base: 5 }, /base must be a string/);
        await expectTypeError("vcs", { action: "diff", context: 21 }, /context must be an integer between 0 and 20/);
        await expectTypeError("vcs", { action: "diff", context: 1.5 }, /context must be an integer between 0 and 20/);
        await expectTypeError("vcs", { action: "diff", untracked: "all" }, /untracked must be "files" or "folders"/);
        await expectTypeError("vcs", { action: "diff", search: "x" }, /Unknown vcs argument: search/);
        await expectTypeError("references", { includeHidden: "yes" }, /includeHidden must be a boolean/);
        await expectTypeError("skills", { extra: true }, /Unknown skills argument: extra/);
        await expectTypeError("agents", { includeHidden: 1 }, /includeHidden must be a boolean/);
      } finally {
        await host.dispose();
      }
    });
  }, 20_000);
});
describe('SubagentBroker mode: "all" and session.agent.selected drift', () => {
  async function callSubagentMcp(
    server: { readonly url: string; readonly headers: readonly { readonly name: string; readonly value: string }[] },
    method: string,
    params?: unknown,
  ) {
    const res = await fetch(server.url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: server.headers[0]!.value,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    const text = await res.text();
    return { status: res.status, body: text ? JSON.parse(text) : undefined };
  }

  test('supports mode: "all" agents for child discovery and parent subagent permission policies', async () => {
    await withTempDir("agy-subagent-mode-all-", async (root) => {
      const sessions = new Map<string, any>([
        ["p-build", { id: "p-build", agent: "build", model: { providerID: "agy-client", id: "gemini-3-pro" }, location: { directory: root } }],
        ["p-restricted", { id: "p-restricted", agent: "restricted-all", model: { providerID: "agy-client", id: "gemini-3-pro" }, location: { directory: root } }],
        ["p-denied", { id: "p-denied", agent: "denied-all", model: { providerID: "agy-client", id: "gemini-3-pro" }, location: { directory: root } }],
      ]);
      const permissionEffects: Array<{ agent: string; target: string; effect?: string }> = [];
      let evaluateHook: ((event: any) => void | Promise<void>) | undefined;
      let nextChild = 0;

      const ctx: any = {
        session: {
          get: async ({ sessionID }: { sessionID: string }) => sessions.get(sessionID),
          create: async (input: any) => {
            const id = `child-${++nextChild}`;
            const child = {
              id,
              parentID: input.parentID,
              agent: input.agent,
              model: input.model,
              location: { directory: root },
              metadata: input.metadata ?? {},
              permissions: input.permissions ?? [],
            };
            sessions.set(id, child);
            return child;
          },
          prompt: async () => {},
          wait: async () => {},
          context: async () => [],
          interrupt: async () => {},
          remove: async () => {},
          hook: async () => ({ dispose: () => {} }),
        },
        permission: {
          assert: async (req: any) => {
            const event: any = {
              sessionID: req.sessionID,
              action: req.action,
              resources: req.resources,
              metadata: req.metadata,
              effect: undefined,
            };
            await evaluateHook?.(event);
            permissionEffects.push({ agent: req.agent, target: req.resources?.[0], effect: event.effect });
          },
          list: async () => [],
          reply: async () => {},
          hook: async (name: string, cb: (event: any) => void | Promise<void>) => {
            if (name === "evaluate") evaluateHook = cb;
            return { dispose: () => {} };
          },
        },
        tool: {
          hook: async () => ({ dispose: () => {} }),
        },
        agent: {
          list: async () => ({
            data: [
              { id: "build", mode: "primary", model: { providerID: "openai", id: "gpt-5.4" }, permissions: [] },
              { id: "explore", mode: "subagent", model: { providerID: "openai", id: "gpt-5.4" }, permissions: [{ action: "edit", resource: "*", effect: "deny" }] },
              { id: "reviewer", mode: "all", description: "Code reviewer", model: { providerID: "openai", id: "gpt-5.4" }, permissions: [] },
              { id: "agy-only", mode: "all", model: { providerID: "agy-client", id: "gemini-3-pro" }, permissions: [] },
              { id: "hidden-all", mode: "all", hidden: true, model: { providerID: "openai", id: "gpt-5.4" }, permissions: [] },
              {
                id: "restricted-all",
                mode: "all",
                model: { providerID: "openai", id: "gpt-5.4" },
                permissions: [
                  { action: "subagent", resource: "explore", effect: "deny" },
                  { action: "subagent", resource: "reviewer", effect: "allow" },
                ],
              },
              {
                id: "denied-all",
                mode: "all",
                model: { providerID: "openai", id: "gpt-5.4" },
                permissions: [{ action: "subagent", resource: "*", effect: "deny" }],
              },
            ],
          }),
        },
        model: {
          list: async () => ({ data: [{ providerID: "openai", id: "gpt-5.4", type: "chat" }] }),
          default: async () => ({ data: { providerID: "openai", id: "gpt-5.4" } }),
        },
      };

      const broker = new SubagentBroker(ctx, root);
      try {
        const buildServer = await broker.buildMcpServer("p-build", root, "build");
        expect(buildServer).toBeDefined();
        const buildTools = await callSubagentMcp(buildServer!, "tools/list");
        const buildAgentEnum: string[] = buildTools.body.result.tools[0].inputSchema.properties.agent.enum;
        expect(buildAgentEnum).toContain("explore");
        expect(buildAgentEnum).toContain("reviewer");
        expect(buildAgentEnum).toContain("restricted-all");
        expect(buildAgentEnum).not.toContain("build");
        expect(buildAgentEnum).not.toContain("agy-only");
        expect(buildAgentEnum).not.toContain("hidden-all");

        const restrictedServer = await broker.buildMcpServer("p-restricted", root, "restricted-all");
        expect(restrictedServer).toBeDefined();
        const restrictedTools = await callSubagentMcp(restrictedServer!, "tools/list");
        const restrictedAgentEnum: string[] = restrictedTools.body.result.tools[0].inputSchema.properties.agent.enum;
        expect(restrictedAgentEnum).not.toContain("explore");
        expect(restrictedAgentEnum).toContain("reviewer");

        const runRes = await callSubagentMcp(restrictedServer!, "tools/call", {
          name: "run",
          arguments: { description: "Review patch", prompt: "Check diff", agent: "reviewer" },
        });
        expect(runRes.status).toBe(200);
        expect(runRes.body.result.isError).toBe(false);
        expect(permissionEffects).toEqual([{ agent: "restricted-all", target: "reviewer", effect: "allow" }]);

        const buildRunRes = await callSubagentMcp(buildServer!, "tools/call", {
          name: "run",
          arguments: { description: "Review from build", prompt: "Check diff", agent: "reviewer" },
        });
        expect(buildRunRes.status).toBe(200);
        expect(buildRunRes.body.result.isError).toBe(false);
        expect(permissionEffects.at(-1)).toEqual({ agent: "build", target: "reviewer", effect: "ask" });

        const deniedServer = await broker.buildMcpServer("p-denied", root, "denied-all");
        expect(deniedServer).toBeUndefined();
      } finally {
        await broker.dispose();
      }
    });
  });

  test('plugin subscribes to "session.agent.selected" and SubagentBroker aborts child runs on real-time AGENT_DRIFT', async () => {
    await withTempDir("agy-subagent-agent-drift-", async (root) => {
      const subscribedTypes: string[][] = [];
      const storage = createReloadTestStorage();
      const pluginCtx: any = {
        location: { directory: root, project: { id: "proj_agent_drift" } },
        options: {
          quotaBridge: { enabled: false },
          codeMode: { enabled: false },
          skills: false,
          worktrees: false,
        },
        storage,
        provider: {
          transform: async (fn: (editor: any) => void) => {
            fn({ get: () => undefined, remove: () => {}, add: () => {} });
          },
          reload: async () => {},
        },
        aisdk: { hook: async () => {} },
        session: { hook: async () => {}, get: async () => ({}) },
        event: {
          subscribe: ({ types, signal }: { types: string[]; signal?: AbortSignal }) => {
            subscribedTypes.push(types);
            return {
              async *[Symbol.asyncIterator]() {
                if (signal?.aborted) return;
                await new Promise<void>((resolve) => signal?.addEventListener("abort", () => resolve(), { once: true }));
              },
            };
          },
        },
      };

      const cleanup = await plugin.setup(withPluginServices(pluginCtx));
      try {
        expect(subscribedTypes.length).toBeGreaterThan(0);
        expect(subscribedTypes[0]).toContain("session.agent.selected");
      } finally {
        await cleanup?.();
      }

      const sessions = new Map<string, any>([
        ["p1", { id: "p1", agent: "build", model: { providerID: "agy-client", id: "gemini-3-pro" }, location: { directory: root } }],
      ]);
      const interrupted: string[] = [];
      let releaseChildWait!: () => void;
      const childWaitPromise = new Promise<void>((resolve) => {
        releaseChildWait = resolve;
      });
      const brokerCtx: any = {
        session: {
          get: async ({ sessionID }: { sessionID: string }) => sessions.get(sessionID),
          create: async (input: any) => {
            const child = {
              id: "child-drift-1",
              parentID: input.parentID,
              agent: input.agent,
              model: input.model,
              location: { directory: root },
              metadata: input.metadata ?? {},
              permissions: input.permissions ?? [],
            };
            sessions.set(child.id, child);
            return child;
          },
          prompt: async () => {},
          wait: async () => childWaitPromise,
          context: async () => [],
          interrupt: async ({ sessionID }: { sessionID: string }) => {
            interrupted.push(sessionID);
            releaseChildWait();
          },
          remove: async () => {},
          hook: async () => ({ dispose: () => {} }),
        },
        permission: {
          assert: async () => {},
          list: async () => [],
          reply: async () => {},
          hook: async () => ({ dispose: () => {} }),
        },
        tool: { hook: async () => ({ dispose: () => {} }) },
        agent: {
          list: async () => ({
            data: [
              { id: "build", mode: "primary", permissions: [] },
              { id: "reviewer", mode: "all", model: { providerID: "openai", id: "gpt-5.4" }, permissions: [] },
            ],
          }),
        },
        model: {
          list: async () => ({ data: [{ providerID: "openai", id: "gpt-5.4", type: "chat" }] }),
          default: async () => ({ data: { providerID: "openai", id: "gpt-5.4" } }),
        },
      };

      const broker = new SubagentBroker(brokerCtx, root);
      try {
        const server = await broker.buildMcpServer("p1", root, "build");
        expect(server).toBeDefined();
        const runRes = await callSubagentMcp(server!, "tools/call", {
          name: "run",
          arguments: { description: "Review code", prompt: "Inspect module", agent: "reviewer" },
        });
        expect(runRes.body.result.isError).toBe(false);
        expect(broker.hasActiveRuns("p1")).toBe(true);

        // Same agent does not trigger drift
        await broker.handleEvent({
          type: "session.agent.selected",
          data: { sessionID: "child-drift-1", agent: "reviewer" },
        });
        expect(interrupted).toEqual([]);
        expect(broker.hasActiveRuns("p1")).toBe(true);

        // Switching child away from configured agent aborts immediately with AGENT_DRIFT
        await broker.handleEvent({
          type: "session.agent.selected",
          data: { sessionID: "child-drift-1", agent: "build", previous: "reviewer" },
        });
        expect(interrupted).toEqual(["child-drift-1"]);
      } finally {
        releaseChildWait();
        await broker.dispose();
      }
    });
  });

  test('AGENT_DRIFT and AGENT_NOT_ALLOWED errors name the expected and observed agents with a recovery hint', async () => {
    await withTempDir("agy-subagent-drift-messages-", async (root) => {
      const sessions = new Map<string, any>([
        ["p1", { id: "p1", agent: "build", model: { providerID: "agy-client", id: "gemini-3-pro" }, location: { directory: root } }],
        [
          "child-drifted",
          {
            id: "child-drifted",
            parentID: "p1",
            agent: "explore",
            model: { providerID: "openai", id: "gpt-5.4" },
            location: { directory: root },
            metadata: { opencodeAgyClientSubagent: { parentSessionID: "p1", agent: "reviewer", model: "openai/gpt-5.4" } },
          },
        ],
        [
          "child-renamed",
          {
            id: "child-renamed",
            parentID: "p1",
            agent: "reviewer",
            model: { providerID: "openai", id: "gpt-5.4" },
            location: { directory: root },
            metadata: { opencodeAgyClientSubagent: { parentSessionID: "p1", agent: "reviewer", model: "openai/gpt-5.4" } },
          },
        ],
      ]);
      let createAgentOverride: string | undefined;
      let nextChild = 0;

      const ctx: any = {
        session: {
          get: async ({ sessionID }: { sessionID: string }) => sessions.get(sessionID),
          create: async (input: any) => {
            const child = {
              id: `child-created-${++nextChild}`,
              parentID: input.parentID,
              agent: createAgentOverride ?? input.agent,
              model: input.model,
              location: { directory: root },
              metadata: input.metadata ?? {},
              permissions: input.permissions ?? [],
            };
            sessions.set(child.id, child);
            return child;
          },
          prompt: async () => {},
          wait: async () => {},
          context: async () => [],
          interrupt: async () => {},
          remove: async () => {},
          hook: async () => ({ dispose: () => {} }),
        },
        permission: {
          assert: async () => {},
          list: async () => [],
          reply: async () => {},
          hook: async () => ({ dispose: () => {} }),
        },
        tool: { hook: async () => ({ dispose: () => {} }) },
        agent: {
          list: async () => ({
            data: [
              { id: "build", mode: "primary", model: { providerID: "openai", id: "gpt-5.4" }, permissions: [] },
              { id: "explore", mode: "subagent", model: { providerID: "openai", id: "gpt-5.4" }, permissions: [] },
              { id: "reviewer", mode: "subagent", model: { providerID: "openai", id: "gpt-5.4" }, permissions: [] },
            ],
          }),
        },
        model: {
          list: async () => ({ data: [{ providerID: "openai", id: "gpt-5.4", type: "chat" }] }),
          default: async () => ({ data: { providerID: "openai", id: "gpt-5.4" } }),
        },
      };

      const broker = new SubagentBroker(ctx, root);
      try {
        const server = await broker.buildMcpServer("p1", root, "build");
        expect(server).toBeDefined();

        const unknownRes = await callSubagentMcp(server!, "tools/call", {
          name: "run",
          arguments: { description: "Unknown agent", prompt: "Inspect module", agent: "ghost" },
        });
        expect(unknownRes.body.result.isError).toBe(true);
        const unknownError = JSON.parse(unknownRes.body.result.content[0].text).error;
        expect(unknownError.code).toBe("AGENT_NOT_ALLOWED");
        expect(unknownError.message).toContain('Subagent agent "ghost" is not an allowed non-agy-client subagent');
        expect(unknownError.message).toContain("(available: explore, reviewer)");
        expect(unknownError.message).toContain('Retry with one of the available agents, or start a fresh subagent session if "ghost" was renamed.');

        const mismatchRes = await callSubagentMcp(server!, "tools/call", {
          name: "run",
          arguments: { description: "Mismatched agent", prompt: "Inspect module", sessionID: "child-renamed", agent: "explore" },
        });
        expect(mismatchRes.body.result.isError).toBe(true);
        const mismatchError = JSON.parse(mismatchRes.body.result.content[0].text).error;
        expect(mismatchError.code).toBe("AGENT_NOT_ALLOWED");
        expect(mismatchError.message).toContain('Requested agent "explore" does not match existing subagent session agent "reviewer"');
        expect(mismatchError.message).toContain('Retry with agent "reviewer", or start a fresh subagent session after an agent rename.');

        const recordedDriftRes = await callSubagentMcp(server!, "tools/call", {
          name: "run",
          arguments: { description: "Recorded drift", prompt: "Inspect module", sessionID: "child-drifted" },
        });
        expect(recordedDriftRes.body.result.isError).toBe(true);
        const recordedDriftError = JSON.parse(recordedDriftRes.body.result.content[0].text).error;
        expect(recordedDriftError.code).toBe("AGENT_DRIFT");
        expect(recordedDriftError.message).toBe('OpenCode subagent child switched from "reviewer" to "explore"');

        createAgentOverride = "build";
        const createdDriftRes = await callSubagentMcp(server!, "tools/call", {
          name: "run",
          arguments: { description: "Created drift", prompt: "Inspect module", agent: "reviewer" },
        });
        expect(createdDriftRes.body.result.isError).toBe(true);
        const createdDriftError = JSON.parse(createdDriftRes.body.result.content[0].text).error;
        expect(createdDriftError.code).toBe("AGENT_DRIFT");
        expect(createdDriftError.message).toBe('OpenCode subagent child switched from "reviewer" to "build"');

        createAgentOverride = "";
        const clearedAgentRes = await callSubagentMcp(server!, "tools/call", {
          name: "run",
          arguments: { description: "Cleared agent", prompt: "Inspect module", agent: "reviewer" },
        });
        expect(clearedAgentRes.body.result.isError).toBe(true);
        const clearedAgentError = JSON.parse(clearedAgentRes.body.result.content[0].text).error;
        expect(clearedAgentError.code).toBe("AGENT_DRIFT");
        expect(clearedAgentError.message).toBe('OpenCode subagent child switched from "reviewer" to "none"');
      } finally {
        await broker.dispose();
      }
    });
  });
});

describe("SubagentBroker regression: dispose race, settled cancel, and reload restore", () => {
  async function callBrokerMcp(
    server: { readonly url: string; readonly headers: readonly { readonly name: string; readonly value: string }[] },
    method: string,
    params?: unknown,
  ) {
    const res = await fetch(server.url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: server.headers[0]!.value,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    const text = await res.text();
    return { status: res.status, body: text ? JSON.parse(text) : undefined };
  }

  async function waitUntil(predicate: () => boolean, timeoutMs = 2_000): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (!predicate() && Date.now() < deadline) await delay(5);
  }

  function createBrokerContext(options: {
    readonly root: string;
    readonly storage: ReloadTestStorage;
    readonly sessions: Map<string, any>;
    readonly nextChildID: () => string;
    readonly wait: (input: { sessionID: string }) => Promise<void>;
    readonly context: (input: { sessionID: string }) => Promise<any[]>;
    readonly remove?: (sessionID: string) => Promise<void> | void;
    readonly interrupt?: (input: { sessionID: string }) => Promise<void> | void;
    readonly synthetic?: (input: any) => Promise<void> | void;
    readonly permissionList?: () => Promise<any[]>;
  }): any {
    return {
      storage: options.storage,
      session: {
        get: async ({ sessionID }: { sessionID: string }) => options.sessions.get(sessionID),
        create: async (input: any) => {
          const child = {
            id: options.nextChildID(),
            parentID: input.parentID,
            agent: input.agent,
            model: input.model,
            location: { directory: options.root },
            metadata: input.metadata ?? {},
            permissions: input.permissions ?? [],
          };
          options.sessions.set(child.id, child);
          return child;
        },
        prompt: async () => {},
        wait: async (input: { sessionID: string }) => {
          await options.wait(input);
        },
        context: async (input: { sessionID: string }) => options.context(input),
        interrupt: async (input: { sessionID: string }) => {
          await options.interrupt?.(input);
        },
        remove: async ({ sessionID }: { sessionID: string }) => {
          await options.remove?.(sessionID);
          options.sessions.delete(sessionID);
        },
        synthetic: async (input: any) => {
          await options.synthetic?.(input);
        },
        hook: async () => ({ dispose: () => {} }),
      },
      permission: {
        assert: async () => {},
        list: async () => (options.permissionList ? await options.permissionList() : []),
        reply: async () => {},
        hook: async () => ({ dispose: () => {} }),
      },
      tool: { hook: async () => ({ dispose: () => {} }) },
      agent: {
        list: async () => ({
          data: [
            { id: "build", mode: "primary", model: { providerID: "openai", id: "gpt-5.4" }, permissions: [] },
            { id: "reviewer", mode: "all", model: { providerID: "openai", id: "gpt-5.4" }, permissions: [] },
          ],
        }),
      },
      model: {
        list: async () => ({ data: [{ providerID: "openai", id: "gpt-5.4", type: "chat" }] }),
        default: async () => ({ data: { providerID: "openai", id: "gpt-5.4" } }),
      },
    };
  }

  test("dispose race preserves the child session and lets a reloaded broker restore the interrupted run", async () => {
    await withTempDir("agy-subagent-dispose-race-", async (root) => {
      const storage = createReloadTestStorage();
      const sessions = new Map<string, any>([
        ["p1", { id: "p1", agent: "build", model: { providerID: "agy-client", id: "gemini-3-pro" }, location: { directory: root }, permissions: [] }],
      ]);
      const removeCalls: string[] = [];
      const synthetic: any[] = [];
      let interrupted = false;
      let releaseWait: (() => void) | undefined;
      const waitGate = new Promise<void>((resolve) => {
        releaseWait = resolve;
      });
      const childID = "child-dispose-race";
      let reloadedSyntheticDelivered = false;

      const ctx = createBrokerContext({
        root,
        storage,
        sessions,
        nextChildID: () => childID,
        wait: async ({ sessionID }) => {
          if (sessionID === childID && !interrupted) await waitGate;
        },
        interrupt: async ({ sessionID }) => {
          if (sessionID === childID) {
            interrupted = true;
            releaseWait?.();
          }
        },
        remove: (sessionID) => {
          removeCalls.push(sessionID);
        },
        context: async () => [],
        permissionList: async () => {
          await new Promise<void>((resolve) => setImmediate(resolve));
          return [];
        },
      });

      const broker = new SubagentBroker(ctx, root);
      try {
        const server = await broker.buildMcpServer("p1", root, "build");
        expect(server).toBeDefined();
        const runRes = await callBrokerMcp(server!, "tools/call", {
          name: "run",
          arguments: { description: "Background task", prompt: "Inspect module", agent: "reviewer" },
        });
        expect(runRes.status).toBe(200);
        expect(runRes.body.result.isError).toBe(false);
        expect(broker.hasActiveRuns("p1")).toBe(true);

        await broker.dispose();
      } finally {
        releaseWait?.();
      }

      expect(removeCalls).toEqual([]);
      const persistedEntry = [...storage.data.entries()].find(([key]) => key.startsWith("opencode-agy-client:interrupted-subagents:"));
      expect(persistedEntry).toBeDefined();
      const persisted = persistedEntry![1] as { savedAt?: number; runs?: Array<{ childSessionID?: string }> };
      expect(typeof persisted.savedAt).toBe("number");
      expect(persisted.runs?.map((item) => item.childSessionID)).toEqual([childID]);
      expect(sessions.has(childID)).toBe(true);

      const reloadCtx = createBrokerContext({
        root,
        storage,
        sessions,
        nextChildID: () => "unused-child",
        wait: async ({ sessionID }) => {
          if (sessionID === childID && !interrupted) await waitGate;
        },
        context: async () =>
          reloadedSyntheticDelivered
            ? [{ type: "assistant", finish: "stop", content: [{ type: "text", text: "resumed done" }] }]
            : [],
        synthetic: async (input) => {
          reloadedSyntheticDelivered = true;
          synthetic.push(input);
        },
      });
      const reloaded = new SubagentBroker(reloadCtx, root);
      try {
        await reloaded.hydrateReloadCancelledChildren();
        await reloaded.restoreInterruptedRuns();
        expect(synthetic).toEqual([
          {
            sessionID: childID,
            text: "[OpenCode plugin reloaded; continue your subagent task from where you left off.]",
            description: "opencode-agy-client subagent reload resume",
            delivery: "queue",
            resume: true,
          },
        ]);
        await waitUntil(() => !reloaded.hasActiveRuns("p1"));
      } finally {
        await reloaded.dispose();
      }
    });
  });

  test("settled non-dispose cancel preserves the child session and removals happen only when the child stays unsettled", async () => {
    await withTempDir("agy-subagent-settled-cancel-", async (root) => {
      const storage = createReloadTestStorage();
      const sessions = new Map<string, any>([
        ["p1", { id: "p1", agent: "build", model: { providerID: "agy-client", id: "gemini-3-pro" }, location: { directory: root }, permissions: [] }],
      ]);
      const removeCalls: string[] = [];
      let interrupted = false;
      let releaseWait: (() => void) | undefined;
      const waitGate = new Promise<void>((resolve) => {
        releaseWait = resolve;
      });
      const childID = "child-settled-cancel";
      const ctx = createBrokerContext({
        root,
        storage,
        sessions,
        nextChildID: () => childID,
        wait: async ({ sessionID }) => {
          if (sessionID === childID && !interrupted) await waitGate;
        },
        interrupt: async ({ sessionID }) => {
          if (sessionID === childID) {
            interrupted = true;
            releaseWait?.();
          }
        },
        remove: (sessionID) => {
          removeCalls.push(sessionID);
        },
        context: async () => [],
        permissionList: async () => {
          await new Promise<void>((resolve) => setImmediate(resolve));
          return [];
        },
      });
      const broker = new SubagentBroker(ctx, root);
      try {
        const server = await broker.buildMcpServer("p1", root, "build");
        expect(server).toBeDefined();
        const runRes = await callBrokerMcp(server!, "tools/call", {
          name: "run",
          arguments: { description: "Background task", prompt: "Inspect module", agent: "reviewer" },
        });
        expect(runRes.body.result.isError).toBe(false);
        const cancelRes = await callBrokerMcp(server!, "tools/call", {
          name: "cancel",
          arguments: { sessionID: childID },
        });
        expect(cancelRes.status).toBe(200);
        expect(cancelRes.body.result.isError).toBe(false);
      } finally {
        releaseWait?.();
        await broker.dispose();
      }
      expect(removeCalls).toEqual([]);
      expect(sessions.has(childID)).toBe(true);
    });

    await withTempDir("agy-subagent-unsettled-cancel-", async (root) => {
      const storage = createReloadTestStorage();
      const sessions = new Map<string, any>([
        ["p1", { id: "p1", agent: "build", model: { providerID: "agy-client", id: "gemini-3-pro" }, location: { directory: root }, permissions: [] }],
      ]);
      const removeCalls: string[] = [];
      let phase: "pending" | "unsettled" = "pending";
      let releaseWait: (() => void) | undefined;
      const waitGate = new Promise<void>((resolve) => {
        releaseWait = resolve;
      });
      const childID = "child-unsettled-cancel";
      const ctx = createBrokerContext({
        root,
        storage,
        sessions,
        nextChildID: () => childID,
        wait: async ({ sessionID }) => {
          if (sessionID !== childID) return;
          if (phase === "pending") await waitGate;
          if (phase === "unsettled") throw new Error("child did not settle");
        },
        interrupt: async ({ sessionID }) => {
          if (sessionID === childID) {
            phase = "unsettled";
            releaseWait?.();
          }
        },
        remove: (sessionID) => {
          removeCalls.push(sessionID);
        },
        context: async () => [],
      });
      const broker = new SubagentBroker(ctx, root);
      try {
        const server = await broker.buildMcpServer("p1", root, "build");
        expect(server).toBeDefined();
        const runRes = await callBrokerMcp(server!, "tools/call", {
          name: "run",
          arguments: { description: "Background task", prompt: "Inspect module", agent: "reviewer" },
        });
        expect(runRes.body.result.isError).toBe(false);
        const cancelRes = await callBrokerMcp(server!, "tools/call", {
          name: "cancel",
          arguments: { sessionID: childID },
        });
        expect(cancelRes.status).toBe(200);
        expect(cancelRes.body.result.isError).toBe(false);
      } finally {
        releaseWait?.();
        await broker.dispose();
      }
      expect(removeCalls).toEqual([childID]);
    });
  });

  test("finishRun clears reload cancellation suppression once a restored child run succeeds", async () => {
    await withTempDir("agy-subagent-restore-success-", async (root) => {
      const storage = createReloadTestStorage();
      const parentID = "p1";
      const childID = "child-restored-success";
      const model = { providerID: "openai", id: "gpt-5.4" };
      const sessions = new Map<string, any>([
        [parentID, { id: parentID, agent: "build", model: { providerID: "agy-client", id: "gemini-3-pro" }, location: { directory: root }, permissions: [] }],
        [
          childID,
          {
            id: childID,
            parentID,
            agent: "reviewer",
            model,
            location: { directory: root },
            metadata: { opencodeAgyClientSubagent: { parentSessionID: parentID, agent: "reviewer", model: "openai/gpt-5.4" } },
          },
        ],
      ]);
      storage.data.set("opencode-agy-client:interrupted-subagents", {
        savedAt: Date.now(),
        runs: [
          {
            runID: "run-restored-success",
            parentSessionID: parentID,
            childSessionID: childID,
            parentCwd: root,
            description: "Restored task",
            agent: "reviewer",
            model,
            readOnly: false,
          },
        ],
      });
      let syntheticDelivered = false;
      const ctx = createBrokerContext({
        root,
        storage,
        sessions,
        nextChildID: () => "unused-child",
        wait: async () => {},
        context: async () =>
          syntheticDelivered
            ? [{ type: "assistant", finish: "stop", content: [{ type: "text", text: "restored done" }] }]
            : [],
        synthetic: async () => {
          syntheticDelivered = true;
        },
      });
      const broker = new SubagentBroker(ctx, root);
      try {
        await broker.hydrateReloadCancelledChildren();
        expect(broker.shouldSuppressCancelledNotice(childID)).toBe(true);
        await broker.restoreInterruptedRuns();
        await waitUntil(() => !broker.hasActiveRuns(parentID));
        expect(syntheticDelivered).toBe(true);
        expect(broker.hasActiveRuns(parentID)).toBe(false);
        expect(broker.shouldSuppressCancelledNotice(childID)).toBe(false);
      } finally {
        await broker.dispose();
      }
    });
  });

  test("legacy unscoped interrupted-turn record claims sessions with top-level directory", async () => {
    await withTempDir("agy-reload-legacy-directory-", async (root) => {
      const directory = path.join(root, "loc");
      fs.mkdirSync(directory);
      const storage = createReloadTestStorage();
      const legacyKey = "opencode-agy-client:interrupted-turns";
      storage.data.set(legacyKey, { savedAt: Date.now(), sessions: ["ses_legacy_directory"] });
      const synthetic: any[] = [];
      const session = {
        get: async ({ sessionID }: any) => ({ id: sessionID, directory, model: { providerID: "agy-client" } }),
        wait: async () => {},
        synthetic: async (input: any) => {
          synthetic.push(input);
        },
      };
      const bridge = createReloadTestBridge({ directory, storage, session });
      try {
        await bridge.resumeInterruptedTurns({ jitterMaxMs: 0 });
        expect(synthetic.map((input) => input.sessionID)).toEqual(["ses_legacy_directory"]);
        expect(storage.data.has(legacyKey)).toBe(false);
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });
});

describe("scoped permission save patterns", () => {
  test("deriveSafeShellSavePattern scopes clean single commands and fails closed on unsafe, compound, or sensitive commands", () => {
    const cwd = process.cwd();
    const insideFile = path.join(cwd, "test", "guardrails.test.ts");
    const outsideFile = path.resolve(cwd, "..", "outside.txt");

    // Clean 1-, 2-, and 3-token commands
    expect(deriveSafeShellSavePattern("git status", cwd)).toBe("git status *");
    expect(deriveSafeShellSavePattern("git status --short", cwd)).toBe("git status *");
    expect(deriveSafeShellSavePattern("git diff HEAD~1..HEAD", cwd)).toBe("git diff *");
    expect(deriveSafeShellSavePattern('git commit -m "fix: handle scoped save"', cwd)).toBe("git commit *");
    expect(deriveSafeShellSavePattern('git log --format="%H%n%s" -n 5', cwd)).toBe("git log *");
    expect(deriveSafeShellSavePattern("git worktree list", cwd)).toBe("git worktree list *");
    expect(deriveSafeShellSavePattern("npm test", cwd)).toBe("npm test *");
    expect(deriveSafeShellSavePattern("npm run typecheck", cwd)).toBe("npm run typecheck *");
    expect(deriveSafeShellSavePattern("npm run build -- --watch", cwd)).toBe("npm run build *");
    expect(deriveSafeShellSavePattern("bun test test/guardrails.test.ts", cwd)).toBe("bun test *");
    expect(deriveSafeShellSavePattern(`bun test "${insideFile}"`, cwd)).toBe("bun test *");
    expect(deriveSafeShellSavePattern("bun run typecheck", cwd)).toBe("bun run typecheck *");
    expect(deriveSafeShellSavePattern("pnpm run lint", cwd)).toBe("pnpm run lint *");
    expect(deriveSafeShellSavePattern("docker compose ps", cwd)).toBe("docker compose ps *");
    expect(deriveSafeShellSavePattern("cargo nextest run", cwd)).toBe("cargo nextest run *");
    expect(deriveSafeShellSavePattern("go test ./...", cwd)).toBe("go test *");
    expect(deriveSafeShellSavePattern("tsc --noEmit", cwd)).toBe("tsc *");
    expect(deriveSafeShellSavePattern('rg "handlePermissionRequest" src', cwd)).toBe("rg *");
    expect(deriveSafeShellSavePattern('rg "foo$" src', cwd)).toBe("rg *");
    expect(deriveSafeShellSavePattern('rg "foo\\$bar" src', cwd)).toBe("rg *");
    expect(deriveSafeShellSavePattern("Get-ChildItem src", cwd)).toBe("Get-ChildItem *");

    // Compound, piped, chained, redirected, subshell, expansion, multiline, and malformed commands
    for (const compound of [
      "git status && git diff",
      "git status || true",
      "git status; ls",
      "git log | head -n 5",
      "git status > status.txt",
      "cat < README.md",
      'git commit -m "$(whoami)"',
      'git commit -m "`whoami`"',
      "echo $HOME",
      'echo "${SECRET}"',
      'cat "$HOME/notes.txt"',
      'Get-Content "$env:APPDATA/file"',
      "echo %APPDATA%",
      "git status\ngit diff",
      "(git status)",
      "git status # trailing comment",
      'git commit -m "unclosed',
      "",
      "   ",
    ]) {
      expect(deriveSafeShellSavePattern(compound, cwd)).toBeUndefined();
    }

    // Sensitive paths, parent traversal, external paths, and embedded secrets
    for (const sensitive of [
      "cat .env",
      "rg token ~/.ssh/id_rsa",
      "ls /etc/passwd",
      "cat /etc/hosts",
      "rg foo ../other-repo",
      `bun test "${outsideFile}"`,
      "bun test --config=/etc/hosts",
      "git log --author=sk-ant-api03-1234567890abcdef1234",
    ]) {
      expect(deriveSafeShellSavePattern(sensitive, cwd)).toBeUndefined();
    }

    // Unsafe executables, destructive/exec subcommands, ambiguous flags, and incomplete arity
    for (const unsafe of [
      "rm -rf tmp",
      "Remove-Item -Recurse tmp",
      'bash -c "git status"',
      'sh -c "ls"',
      'pwsh -Command "git status"',
      "powershell -EncodedCommand AAA",
      "cmd /c dir",
      "sudo git status",
      "env FOO=1 git status",
      "FOO=1 git status",
      'node -e "process.exit(0)"',
      'python -c "print(1)"',
      "curl https://example.com",
      "npx some-tool",
      "agy usage",
      "./scripts/run.sh",
      "git push origin main",
      "git reset --hard HEAD",
      "git clean -fd",
      "git config user.name test",
      "git worktree remove wt-1",
      "git -C sub status",
      "git --no-pager status",
      "git",
      "npm run",
      "npm exec foo",
      'bun -e "1+1"',
      'bun eval "1+1"',
      "bun x cowsay hi",
      "docker exec -it app sh",
      "rg --pre evil foo",
    ]) {
      expect(deriveSafeShellSavePattern(unsafe, cwd)).toBeUndefined();
    }
  });

  test("fails closed on ACP native delete and move callbacks before host permission or interaction forms", async () => {
    const asserted: any[] = [];
    const directory = process.cwd();
    const bridge = new AgySessionBridge(
      {
        location: { directory, project: { id: "proj_acp_mutation_permission" } },
        storage: createReloadTestStorage(),
        permission: {
          assert: async (req: any) => {
            asserted.push(req);
          },
        },
        provider: { reload: async () => {} },
        session: { get: async () => ({ data: { id: "ses_acp_mutation_permission" } }) },
      } as any,
      directory,
      { disableHandover: true, codeMode: { enabled: false }, skills: false, worktrees: false },
    );

    try {
      const s = (bridge as any).getOrCreateSession("ses_acp_mutation_permission");
      s.cwd = directory;
      s.agent = "build";
      s.acpSessionId = "acp-mutation";
      const options = [
        { optionId: "allow_once", kind: "allow_once", name: "Allow once" },
        { optionId: "reject_once", kind: "reject_once", name: "Reject" },
      ];

      for (const [kind, target] of [
        ["delete", path.join(directory, "remove-me.txt")],
        ["move", path.join(directory, "renamed.txt")],
      ]) {
        const outcome = await (bridge as any).handlePermissionRequest(s, {
          sessionId: "acp-mutation",
          options,
          toolCall: {
            toolCallId: `call-${kind}`,
            kind,
            name: kind,
            locations: [{ path: target }],
            rawInput: { path: target },
          },
        });
        expect(outcome).toEqual({ outcome: "selected", optionId: "reject_once" });
        expect(asserted).toHaveLength(0);
      }

      const denied = await (bridge as any).handlePermissionRequest(s, {
        sessionId: "acp-mutation",
        options,
        toolCall: {
          toolCallId: "call-delete-denied",
          kind: "delete",
          name: "delete",
          locations: [{ path: path.join(directory, "remove-me.txt") }],
          rawInput: { path: path.join(directory, "remove-me.txt") },
        },
      });
      expect(denied).toEqual({ outcome: "selected", optionId: "reject_once" });
      expect(asserted).toHaveLength(0);
    } finally {
      await bridge.disposeAll({ allowHandover: false });
    }
  });

  test("handlePermissionRequest passes scoped save, omits save on security warnings/destructive/unsafe ops, and always replies allow_once", async () => {
    const asserted: any[] = [];
    const directory = process.cwd();
    const bridge = new AgySessionBridge(
      {
        location: { directory, project: { id: "proj_save" } },
        storage: createReloadTestStorage(),
        permission: {
          assert: async (req: any) => {
            asserted.push(req);
          },
        },
        provider: { reload: async () => {} },
        session: { get: async () => ({ data: { id: "ses_save" } }) },
      } as any,
      directory,
      { disableHandover: true, codeMode: { enabled: false }, skills: false, worktrees: false },
    );

    try {
      const s = (bridge as any).getOrCreateSession("ses_save");
      s.cwd = directory;
      s.agent = "build";
      s.acpSessionId = "acp-1";
      s.resolvedOpenCodeSkills = [{ id: "commit", name: "Git Commit", description: "Commit helper", content: "body" }];

      // Note allow_always listed BEFORE allow_once to verify allow_once is always preferred
      const allowBothOpts = [
        { optionId: "allow_always", kind: "allow_always", name: "Allow always" },
        { optionId: "allow_once", kind: "allow_once", name: "Allow once" },
        { optionId: "reject_once", kind: "reject_once", name: "Reject" },
      ];
      const warningOpts = [
        {
          optionId: "allow_once",
          kind: "allow_once",
          name: "Allow once",
          _meta: { "agy.security.warning": "Suspicious command flagged by Antigravity" },
        },
      ];
      const boolWarningOpts = [
        {
          optionId: "allow_once",
          kind: "allow_once",
          name: "Allow once",
          _meta: { "agy.security.warning": true },
        },
      ];

      const assertionCountBeforePersistentOnly = asserted.length;
      const persistentOnly = await (bridge as any).handlePermissionRequest(s, {
        sessionId: "acp-1",
        options: [{ optionId: "allow_always", kind: "allow_always", name: "Always allow" }],
        toolCall: { toolCallId: "persistent-only", kind: "edit", name: "edit", rawInput: { path: "src/app.ts" } },
      });
      expect(persistentOnly).toEqual({ outcome: "cancelled" });
      expect(asserted).toHaveLength(assertionCountBeforePersistentOnly);

      const unknownOptionKinds = await (bridge as any).handlePermissionRequest(s, {
        sessionId: "acp-1",
        options: [{ optionId: "allow-ish", kind: "unknown", name: "Allow-ish" }],
        toolCall: { toolCallId: "unknown-option", kind: "edit", name: "edit", rawInput: { path: "src/app.ts" } },
      });
      expect(unknownOptionKinds).toEqual({ outcome: "cancelled" });
      expect(asserted).toHaveLength(assertionCountBeforePersistentOnly);

      // 1. Clean ACP shell command (CommandLine + in-workspace Cwd) -> safe command-prefix save + allow_once outcome
      const shellOutcome = await (bridge as any).handlePermissionRequest(s, {
        sessionId: "acp-1",
        options: allowBothOpts,
        toolCall: {
          toolCallId: "sh-1",
          kind: "execute",
          name: "run_command",
          title: "Run git status",
          rawInput: { CommandLine: "git status --short", Cwd: directory },
        },
      });
      expect(shellOutcome).toEqual({ outcome: "selected", optionId: "allow_once" });
      expect(asserted.at(-1)).toMatchObject({
        action: "shell",
        resources: ["git status --short"],
        save: ["git status *"],
      });

      // 2. Clean ACP shell command using `command` property (arity 3)
      await (bridge as any).handlePermissionRequest(s, {
        sessionId: "acp-1",
        options: allowBothOpts,
        toolCall: {
          toolCallId: "sh-2",
          kind: "execute",
          name: "run_command",
          rawInput: { command: "npm run typecheck" },
        },
      });
      expect(asserted.at(-1).save).toEqual(["npm run typecheck *"]);

      // 3. Compound shell command -> save omitted
      await (bridge as any).handlePermissionRequest(s, {
        sessionId: "acp-1",
        options: allowBothOpts,
        toolCall: {
          toolCallId: "sh-3",
          kind: "execute",
          name: "run_command",
          rawInput: { CommandLine: "git status && rm -rf tmp" },
        },
      });
      expect("save" in asserted.at(-1)).toBe(false);

      // 4. Clean shell command with agy.security.warning -> save omitted
      await (bridge as any).handlePermissionRequest(s, {
        sessionId: "acp-1",
        options: warningOpts,
        toolCall: {
          toolCallId: "sh-4",
          kind: "execute",
          name: "run_command",
          rawInput: { CommandLine: "git status" },
        },
      });
      expect("save" in asserted.at(-1)).toBe(false);
      expect(asserted.at(-1).metadata.securityWarning).toContain("Suspicious command");

      // 5. Clean shell command with outside-workspace Cwd -> save omitted
      await (bridge as any).handlePermissionRequest(s, {
        sessionId: "acp-1",
        options: allowBothOpts,
        toolCall: {
          toolCallId: "sh-5",
          kind: "execute",
          name: "run_command",
          rawInput: { CommandLine: "git status", Cwd: path.resolve(directory, "..") },
        },
      });
      expect("save" in asserted.at(-1)).toBe(false);

      // 6. Clean shell command with sensitive location -> save omitted
      await (bridge as any).handlePermissionRequest(s, {
        sessionId: "acp-1",
        options: allowBothOpts,
        toolCall: {
          toolCallId: "sh-6",
          kind: "execute",
          name: "run_command",
          locations: [{ path: path.join(directory, ".env") }],
          rawInput: { CommandLine: "git status" },
        },
      });
      expect("save" in asserted.at(-1)).toBe(false);

      // 7. Code Mode execute without warning -> workspace-scoped save; with warning -> save omitted
      const cmOutcome = await (bridge as any).handlePermissionRequest(s, {
        sessionId: "acp-1",
        options: allowBothOpts,
        toolCall: {
          toolCallId: "cm-1",
          name: "call_mcp_tool",
          rawInput: { ServerName: "code", ToolName: "execute", Arguments: { code: "return 1;" } },
        },
      });
      expect(cmOutcome).toEqual({ outcome: "selected", optionId: "allow_once" });
      expect(asserted.at(-1).action).toBe("antigravity.opencode_execute");
      expect(asserted.at(-1).save).toEqual([directory]);

      await (bridge as any).handlePermissionRequest(s, {
        sessionId: "acp-1",
        options: boolWarningOpts,
        toolCall: {
          toolCallId: "cm-2",
          name: "call_mcp_tool",
          rawInput: { ServerName: "code", ToolName: "execute", Arguments: { code: "return 1;" } },
        },
      });
      expect("save" in asserted.at(-1)).toBe(false);

      // 8. Skill load -> canonical skill ID save; wildcard/sensitive skill or warning -> save omitted
      await (bridge as any).handlePermissionRequest(s, {
        sessionId: "acp-1",
        options: allowBothOpts,
        toolCall: {
          toolCallId: "sk-1",
          name: "call_mcp_tool",
          rawInput: { ServerName: "opencode-skill", ToolName: "load", Arguments: { id: "Git Commit" } },
        },
      });
      expect(asserted.at(-1).action).toBe("skill");
      expect(asserted.at(-1).resources).toEqual(["commit"]);
      expect(asserted.at(-1).save).toEqual(["commit"]);

      await (bridge as any).handlePermissionRequest(s, {
        sessionId: "acp-1",
        options: allowBothOpts,
        toolCall: {
          toolCallId: "sk-2",
          name: "call_mcp_tool",
          rawInput: { ServerName: "opencode-skill", ToolName: "load", Arguments: { id: "*" } },
        },
      });
      expect("save" in asserted.at(-1)).toBe(false);

      await (bridge as any).handlePermissionRequest(s, {
        sessionId: "acp-1",
        options: allowBothOpts,
        toolCall: {
          toolCallId: "sk-3",
          name: "call_mcp_tool",
          rawInput: { ServerName: "opencode-skill", ToolName: "load", Arguments: { id: "commit", file: "../.env" } },
        },
      });
      expect("save" in asserted.at(-1)).toBe(false);

      await (bridge as any).handlePermissionRequest(s, {
        sessionId: "acp-1",
        options: warningOpts,
        toolCall: {
          toolCallId: "sk-4",
          name: "call_mcp_tool",
          rawInput: { ServerName: "opencode-skill", ToolName: "load", Arguments: { id: "commit" } },
        },
      });
      expect("save" in asserted.at(-1)).toBe(false);

      // 9. Destructive worktree_remove -> save omitted
      await (bridge as any).handlePermissionRequest(s, {
        sessionId: "acp-1",
        options: allowBothOpts,
        toolCall: {
          toolCallId: "wt-1",
          name: "mcp_opencode-worktree_worktree_remove",
          rawInput: { directory: path.resolve(directory, "..", "wt-old") },
        },
      });
      expect(asserted.at(-1).action).toBe("edit");
      expect("save" in asserted.at(-1)).toBe(false);
    } finally {
      await bridge.disposeAll({ allowHandover: false });
    }
  });

  test("expires a permission decision on policy change and rejects only its bound host request", async () => {
    const asserted: any[] = [], replied: any[] = [];
    let resolveAssert!: () => void;
    const assertWait = new Promise<void>((resolve) => { resolveAssert = resolve; });
    const directory = process.cwd();
    const bridge = new AgySessionBridge(
      {
        location: { directory, project: { id: "proj_permission_expiry" } },
        storage: createReloadTestStorage(),
        permission: {
          assert: async (req: any) => { asserted.push(req); await assertWait; },
          reply: async (req: any) => { replied.push(req); },
        },
        provider: { reload: async () => {} },
        session: { get: async () => ({ data: { id: "ses_permission_expiry" } }) },
      } as any,
      directory,
      { disableHandover: true, codeMode: { enabled: false }, skills: false, worktrees: false },
    );

    try {
      const s = (bridge as any).getOrCreateSession("ses_permission_expiry");
      s.cwd = directory;
      s.agent = "build";
      s.acpSessionId = "acp-expiry";
      const request = {
        sessionId: "acp-expiry",
        options: [
          { optionId: "once", kind: "allow_once", name: "Allow once" },
          { optionId: "reject", kind: "reject_once", name: "Reject" },
        ],
        toolCall: { toolCallId: "call-expiry-1", kind: "edit", name: "edit", rawInput: { path: "src/app.ts" } },
      };
      const pending = (bridge as any).handlePermissionRequest(s, request);
      await Promise.resolve();
      expect(asserted).toHaveLength(1);
      const binding = asserted[0].metadata.opencodeAgyClientPermission;
      expect(binding).toMatchObject({ acpSessionId: "acp-expiry", toolCallId: "call-expiry-1" });
      expect(binding.requestDigest).toMatch(/^[a-f0-9]{64}$/);
      expect(binding.bindingNonce).toMatch(/^[0-9a-f-]{36}$/);
      expect(await (bridge as any).handlePermissionRequest(s, request)).toEqual({ outcome: "cancelled" });
      expect(asserted).toHaveLength(1);

      (bridge as any).handlePermissionAsked({
        type: "permission.asked",
        data: { id: "perm-forged-1", sessionID: "ses_permission_expiry", action: asserted[0].action, resources: ["forged-resource"], metadata: asserted[0].metadata },
      });
      expect(replied).toEqual([{
        sessionID: "ses_permission_expiry",
        requestID: "perm-forged-1",
        decision: "reject",
        message: "This Antigravity ACP permission request is not bound to an active operation.",
      }]);
      (bridge as any).handlePermissionAsked({
        type: "permission.asked",
        data: { id: "perm-bound-1", sessionID: "ses_permission_expiry", action: asserted[0].action, resources: asserted[0].resources, metadata: asserted[0].metadata },
      });
      (bridge as any).invalidatePendingPermissionApprovals("ses_permission_expiry");
      expect(await pending).toEqual({ outcome: "cancelled" });
      expect(replied).toEqual([
        {
          sessionID: "ses_permission_expiry",
          requestID: "perm-forged-1",
          decision: "reject",
          message: "This Antigravity ACP permission request is not bound to an active operation.",
        },
        {
          sessionID: "ses_permission_expiry",
          requestID: "perm-bound-1",
          decision: "reject",
          message: "ACP permission approval expired or was cancelled.",
        },
      ]);
      expect(await (bridge as any).handlePermissionRequest(s, request)).toEqual({ outcome: "cancelled" });
      expect(asserted).toHaveLength(1);

      resolveAssert();
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(replied).toHaveLength(2);
    } finally {
      resolveAssert();
      await bridge.disposeAll({ allowHandover: false });
    }
  });

  test("validates ACP permission outcomes against exact one-shot option IDs", () => {
    const params = {
      sessionId: "acp-validation",
      toolCall: { toolCallId: "call-validation", kind: "edit" },
      options: [
        { optionId: "allow-once", kind: "allow_once" },
        { optionId: "reject-once", kind: "reject_once" },
        { optionId: "allow-always", kind: "allow_always" },
      ],
    };
    expect(readAcpPermissionOptions(params)).toHaveLength(3);
    expect(validateAcpPermissionOutcome(params, { outcome: "selected", optionId: "allow-once" })).toEqual({
      outcome: "selected",
      optionId: "allow-once",
    });
    expect(validateAcpPermissionOutcome(params, { outcome: "selected", optionId: "reject-once" })).toEqual({
      outcome: "selected",
      optionId: "reject-once",
    });
    expect(validateAcpPermissionOutcome(params, { outcome: "selected", optionId: "allow-always" })).toEqual({ outcome: "cancelled" });
    expect(validateAcpPermissionOutcome(params, { outcome: "selected", optionId: "allow" })).toEqual({ outcome: "cancelled" });
    expect(validateAcpPermissionOutcome({ ...params, options: [{ optionId: "same", kind: "allow_once" }, { optionId: "same", kind: "reject_once" }] }, {
      outcome: "selected",
      optionId: "same",
    })).toEqual({ outcome: "cancelled" });
    expect(validateAcpPermissionOutcome(params, { outcome: "selected", optionId: "allow-once", _meta: { persistent: true } })).toEqual({
      outcome: "selected",
      optionId: "allow-once",
    });
    expect(validateAcpPermissionOutcome(params, { outcome: "selected", optionId: "allow-always" })).toEqual({ outcome: "cancelled" });
    expect(validateAcpPermissionOutcome(params, { outcome: "selected", optionId: "allow-once" })).not.toEqual({
      outcome: "selected",
      optionId: "allow-always",
    });
  });
});

describe("subagent batch suppression deduplication", () => {
  test("deduplicates buffered background results when OpenCode omits empty assistant messages and recognizes trailing batch-flush markers", async () => {
    const sentPrompts: any[][] = [];
    const activeChildren = new Set<string>(["ses_child_1", "ses_child_2", "ses_child_3"]);
    const ownedChildren = new Set<string>(["ses_child_1", "ses_child_2", "ses_child_3"]);
    const fakeBroker: any = {
      ownsChildSession: (_parent: string, childId: string) => ownedChildren.has(childId),
      hasOtherActiveRuns: (_parent: string, exclude: readonly string[]) => {
        const excluded = new Set(exclude);
        for (const id of activeChildren) {
          if (!excluded.has(id)) return true;
        }
        return false;
      },
      consumeSettledChildIds: () => new Set<string>(),
      shouldSuppressCancelledNotice: () => false,
      revokeSession: async () => {},
    };

    const directory = process.cwd();
    const bridge = new AgySessionBridge(
      {
        location: { directory, project: { id: "proj_batch_dedup" } },
        storage: createReloadTestStorage(),
      } as any,
      directory,
      {
        disableHandover: true,
        codeMode: { enabled: false },
        skills: false,
        worktrees: false,
        subagentBroker: fakeBroker,
      },
    );
    try {
      const fakeProc: any = {
        alive: true,
        supportsCloseSession: () => false,
        stop: async () => {},
        prompt: async (_acpId: string, blocks: any[]) => {
          sentPrompts.push(blocks);
          return { stopReason: "end_turn" };
        },
      };
      const sessionID = "ses_parent_batch_dedup";
      (bridge as any).ensureAcpSession = async (s: any, modelId: string) => {
        s.proc = fakeProc;
        s.acpSessionId = "acp-batch-1";
        s.lastModelId = modelId;
        return { proc: fakeProc, acpSessionId: "acp-batch-1", sessionState: "live" as const };
      };
      (bridge as any).inspectExternalHistory = async () => ({ contextList: [] });

      const model = bridge.createLanguageModel("gemini-4-neon");
      const headers = { "x-opencode-request-kind": "primary", "x-opencode-session-id": sessionID };
      const bg1 = `<background-result kind="subagent" sessionID="ses_child_1" state="completed">Result one</background-result>`;
      const bg2 = `<background-result kind="subagent" sessionID="ses_child_2" state="completed">Result two</background-result>`;
      const bg3 = `<background-result kind="subagent" sessionID="ses_child_3" state="completed">Result three</background-result>`;
      const userMsg = (text: string) => ({ role: "user", content: [{ type: "text", text }] });

      // 1. child_1 completes while child_2 and child_3 are still active -> suppressed & buffered
      activeChildren.delete("ses_child_1");
      const r1 = await drainStream((await model.doStream({ prompt: [userMsg(bg1)], headers } as any)).stream);
      expect(r1.rawFinish).toBe("subagent_batch_waiting");

      // 2. child_2 completes while child_3 is still active; OpenCode omitted empty assistant message so trailing has [bg1, bg2]
      activeChildren.delete("ses_child_2");
      const r2 = await drainStream((await model.doStream({ prompt: [userMsg(bg1), userMsg(bg2)], headers } as any)).stream);
      expect(r2.rawFinish).toBe("subagent_batch_waiting");

      // 3. child_3 completes (all active runs done); OpenCode omitted empty assistant messages so trailing has [bg1, bg2, bg3]
      activeChildren.delete("ses_child_3");
      const r3 = await drainStream((await model.doStream({ prompt: [userMsg(bg1), userMsg(bg2), userMsg(bg3)], headers } as any)).stream);
      expect(r3.rawFinish).toBe("end_turn");
      expect(sentPrompts.length).toBe(1);

      const combined = sentPrompts[0]
        .filter((b: any) => b?.type === "text" && typeof b.text === "string")
        .map((b: any) => b.text)
        .join("\n");
      expect(combined.split("Result one").length - 1).toBe(1);
      expect(combined.split("Result two").length - 1).toBe(1);
      expect(combined.split("Result three").length - 1).toBe(1);

      // 4. Timer batch-flush marker after suppressed bg1 when OpenCode omitted empty assistant message
      const flushSessionID = "ses_parent_batch_flush";
      const flushHeaders = { "x-opencode-request-kind": "primary", "x-opencode-session-id": flushSessionID };
      activeChildren.add("ses_child_2");
      const r4 = await drainStream((await model.doStream({ prompt: [userMsg(bg1)], headers: flushHeaders } as any)).stream);
      expect(r4.rawFinish).toBe("subagent_batch_waiting");
      activeChildren.delete("ses_child_2");
      const s = (bridge as any).sessions.get(flushSessionID);
      s.pendingBatchFlush = true;

      const r5 = await drainStream(
        (await model.doStream({ prompt: [userMsg(bg1), userMsg("[opencode-agy-client:batch-flush]")], headers: flushHeaders } as any)).stream,
      );
      expect(r5.rawFinish).toBe("end_turn");
      expect(sentPrompts.length).toBe(2);
      const flushedText = sentPrompts[1]
        .filter((b: any) => b?.type === "text" && typeof b.text === "string")
        .map((b: any) => b.text)
        .join("\n");
      expect(flushedText.split("Result one").length - 1).toBe(1);
      expect(flushedText).not.toContain("[opencode-agy-client:batch-flush]");
    } finally {
      await bridge.disposeAll({ allowHandover: false });
    }
  });
});

// ---------------------------------------------------------------------------
// Tear Property-Based Tests — Tool Canonicalization, Forms, Code Mode Config & Instructions
// ---------------------------------------------------------------------------

const hex8Gen = gen
  .array(gen.constantFrom(..."0123456789abcdefABCDEF"), { minLength: 8, maxLength: 8 })
  .map((chars) => chars.join(""));

const pluginMcpServerGen = gen.constantFrom(
  "code",
  "opencode-code-mode",
  "opencode_code_mode",
  "opencode-skill",
  "opencode_skill",
  "opencode-worktree",
  "opencode_worktree",
  "opencode-subagent",
  "opencode_subagent",
  "opencode-delegate",
  "opencode_delegate",
);

const thirdPartyMcpServerGen = gen.constantFrom("custom", "github", "postgres", "my-mcp");

propTest(
  "canonicalizePluginMcpToolName, unwrapLazyMcpToolCall, and isBlockedSubagentName strip 8-hex suffixes idempotently",
  property(
    gen.record({
      pluginServer: pluginMcpServerGen,
      thirdPartyServer: thirdPartyMcpServerGen,
      hex8: hex8Gen,
      mcpPrefix: gen.constantFrom("", "mcp_"),
      tool: gen.constantFrom("execute", "run", "load", "worktree_create", "query"),
      badSuffix: gen.constantFrom("1234567", "123456789", "zzzzzzzz"),
      args: gen.oneOf(
        gen.constant(undefined),
        gen.constant(null),
        gen.record({ key: gen.constantFrom("a", "b") }),
      ),
    }),
    ({ pluginServer, thirdPartyServer, hex8, mcpPrefix, tool, badSuffix, args }) => {
      const hashedPlugin = `${mcpPrefix}${pluginServer}_${hex8}_${tool}`;
      const expectedPlugin = `${mcpPrefix}${pluginServer}_${tool}`;
      const canonical = canonicalizePluginMcpToolName(hashedPlugin);
      expect(canonical).toBe(expectedPlugin);
      expect(canonicalizePluginMcpToolName(canonical)).toBe(canonical);

      // Bare server name with 8-hex suffix (end-of-string boundary)
      const bareHashed = `${mcpPrefix}${pluginServer}_${hex8}`;
      expect(canonicalizePluginMcpToolName(bareHashed)).toBe(`${mcpPrefix}${pluginServer}`);

      // Non-8-hex suffixes and third-party servers are preserved unchanged
      const badHashed = `${mcpPrefix}${pluginServer}_${badSuffix}_${tool}`;
      expect(canonicalizePluginMcpToolName(badHashed)).toBe(badHashed);
      const thirdPartyHashed = `${mcpPrefix}${thirdPartyServer}_${hex8}_${tool}`;
      expect(canonicalizePluginMcpToolName(thirdPartyHashed)).toBe(thirdPartyHashed);

      // unwrapLazyMcpToolCall strips 8-hex suffixes on plugin servers and preserves third-party names
      const unwrappedPlugin = unwrapLazyMcpToolCall("call_mcp_tool", {
        ServerName: `${pluginServer}_${hex8}`,
        ToolName: tool,
        Arguments: args,
      });
      expect(unwrappedPlugin).toEqual({
        effectiveName: `mcp_${pluginServer}_${tool}`,
        effectiveInput: args ?? {},
        unwrapped: true,
      });

      const unwrappedThirdParty = unwrapLazyMcpToolCall("call_mcp_tool", {
        ServerName: `${thirdPartyServer}_${hex8}`,
        ToolName: tool,
        Arguments: args,
      });
      expect(unwrappedThirdParty).toEqual({
        effectiveName: `mcp_${thirdPartyServer}_${hex8}_${tool}`,
        effectiveInput: args ?? {},
        unwrapped: true,
      });

      const nonWrapper = unwrapLazyMcpToolCall("read_file", { Path: "README.md" });
      expect(nonWrapper).toEqual({
        effectiveName: "read_file",
        effectiveInput: { Path: "README.md" },
        unwrapped: false,
      });

      // isBlockedSubagentName blocks subagent/delegate/worktree servers with arbitrary 8-hex suffixes
      const blockedServer =
        pluginServer.includes("subagent") || pluginServer.includes("delegate") || pluginServer.includes("worktree");
      if (blockedServer) {
        expect(isBlockedSubagentName(`${pluginServer}_${hex8}`)).toBe(true);
        expect(isBlockedSubagentName("any_tool", `${pluginServer}_${hex8}`)).toBe(true);
        if (pluginServer.includes("-")) {
          expect(isBlockedSubagentName(`mcp_${pluginServer}_${hex8}_${tool}`)).toBe(true);
        }
      }
      expect(isBlockedSubagentName(`${thirdPartyServer}_${hex8}_${tool}`, thirdPartyServer)).toBe(false);
    },
  )
    .example([
      {
        pluginServer: "code",
        thirdPartyServer: "custom",
        hex8: "f5437ac6",
        mcpPrefix: "mcp_",
        tool: "execute",
        badSuffix: "1234567",
        args: { key: "a" },
      },
    ])
    .example([
      {
        pluginServer: "opencode-subagent",
        thirdPartyServer: "custom",
        hex8: "ddd60268",
        mcpPrefix: "mcp_",
        tool: "run",
        badSuffix: "123456789",
        args: undefined,
      },
    ])
    .example([
      {
        pluginServer: "opencode-worktree",
        thirdPartyServer: "github",
        hex8: "31d11329",
        mcpPrefix: "",
        tool: "worktree_create",
        badSuffix: "zzzzzzzz",
        args: null,
      },
    ]),
);

propTest(
  "isCodeModeToolName, resolveWorktreeToolKind, and normalizeToolDisplayName enforce anchored matching and display mappings",
  property(
    gen.record({
      hex8: hex8Gen,
      validCodeMode: gen.constantFrom(
        "code_execute",
        "mcp_code_execute",
        "opencode-code-mode",
        "mcp_opencode-code-mode_execute",
        "opencode_code_mode_execute",
        "antigravity.opencode_execute",
        "opencode_execute",
      ),
      hashedCodeMode: gen.constantFrom("code", "mcp_code", "opencode-code-mode", "mcp_opencode-code-mode"),
      nonCodeMode: gen.constantFrom(
        "my_code_execute",
        "code_execute_extra",
        "prefix_opencode-code-mode",
        "opencode_execute_v2",
        "mcp_custom_code_execute",
        "execute",
      ),
      worktreePair: gen.constantFrom(
        { suffix: "worktree_list", expected: "list" as const },
        { suffix: "worktree_create", expected: "create" as const },
        { suffix: "worktree_remove", expected: "remove" as const },
        { suffix: "session_move", expected: "session_move" as const },
      ),
      builtinPair: gen.constantFrom(
        { raw: "ask_question", expected: "ask question" },
        { raw: "ASK_QUESTION", expected: "ask question" },
        { raw: "run_command", expected: "shell" },
        { raw: "read_file", expected: "read" },
        { raw: "edit_file", expected: "edit" },
        { raw: "update_steps", expected: "steps" },
        { raw: "exit_plan_mode", expected: "plan handoff" },
      ),
    }),
    ({ hex8, validCodeMode, hashedCodeMode, nonCodeMode, worktreePair, builtinPair }) => {
      expect(isCodeModeToolName(validCodeMode)).toBe(true);
      expect(normalizeToolDisplayName(validCodeMode)).toBe("code mode");

      const hashedCm = `${hashedCodeMode}_${hex8}_execute`;
      expect(isCodeModeToolName(hashedCm)).toBe(true);
      expect(normalizeToolDisplayName(hashedCm)).toBe("code mode");

      expect(isCodeModeToolName(nonCodeMode)).toBe(false);

      const wtName = `mcp_opencode-worktree_${hex8}_${worktreePair.suffix}`;
      expect(resolveWorktreeToolKind(wtName)).toBe(worktreePair.expected);
      expect(resolveWorktreeToolKind(`mcp_opencode-worktree_${hex8}_other`)).toBeUndefined();

      expect(normalizeToolDisplayName(builtinPair.raw)).toBe(builtinPair.expected);
      expect(normalizeToolDisplayName(`mcp_opencode-skill_${hex8}_load`)).toBe("skill");
      expect(normalizeToolDisplayName(`mcp_opencode-subagent_${hex8}_run`)).toBe("subagent");
    },
  ).example([
    {
      hex8: "f5437ac6",
      validCodeMode: "mcp_code_execute",
      hashedCodeMode: "mcp_code",
      nonCodeMode: "my_code_execute",
      worktreePair: { suffix: "session_move", expected: "session_move" },
      builtinPair: { raw: "ask_question", expected: "ask question" },
    },
  ]),
);

propTest(
  "normalizeToolInput and deriveToolTitle preserve toolSummary without overwriting existing description",
  property(
    gen.record({
      displayName: gen.constantFrom("shell", "read", "grep", "glob", "edit", "write", "webfetch", "websearch", "custom"),
      summary: gen.constantFrom("Run unit tests", "Inspect config file", "Search workspace symbols"),
      pad: gen.constantFrom("", "  "),
      existingDesc: gen.option(gen.constantFrom("Existing description", "Keep me", "")),
      startLine: gen.int({ min: 1, max: 20 }),
      lineSpan: gen.int({ min: 0, max: 20 }),
      genericTitle: gen.constantFrom(true, false),
    }),
    ({ displayName, summary, pad, existingDesc, startLine, lineSpan, genericTitle }) => {
      const paddedSummary = `${pad}${summary}${pad}`;
      const raw: Record<string, unknown> = {
        toolSummary: paddedSummary,
        ...(existingDesc !== undefined ? { description: existingDesc } : {}),
        ...(displayName === "shell" ? { CommandLine: "bun test", WaitMsBeforeAsync: 5000 } : {}),
        ...(displayName === "read" ? { Path: "src/index.ts", StartLine: startLine, EndLine: startLine + lineSpan } : {}),
      };

      const normalized = normalizeToolInput(raw, displayName) as Record<string, unknown>;
      expect("toolSummary" in normalized).toBe(false);
      if (existingDesc === undefined) {
        expect(normalized.description).toBe(summary);
      } else {
        expect(normalized.description).toBe(existingDesc);
      }
      if (displayName === "shell") {
        expect(normalized.command).toBe("bun test");
        expect("CommandLine" in normalized).toBe(false);
        expect("WaitMsBeforeAsync" in normalized).toBe(false);
      }
      if (displayName === "read") {
        expect(normalized.path).toBe("src/index.ts");
        expect(normalized.offset).toBe(startLine);
        expect(normalized.limit).toBe(lineSpan + 1);
        expect("StartLine" in normalized).toBe(false);
        expect("EndLine" in normalized).toBe(false);
      }

      const explicitTitle = "Explicit custom title";
      const title = deriveToolTitle(
        {
          sessionUpdate: "tool_call",
          toolCallId: "tc-1",
          name: "run_command",
          title: genericTitle ? "Run run_command" : explicitTitle,
          rawInput: { toolSummary: paddedSummary },
        },
        displayName,
      );
      expect(title.length).toBeGreaterThan(0);
      expect(title.length).toBeLessThanOrEqual(120);
      expect(title).toBe(genericTitle ? summary : explicitTitle);
    },
  )
    .example([
      {
        displayName: "shell",
        summary: "Run unit tests",
        pad: "  ",
        existingDesc: undefined,
        startLine: 1,
        lineSpan: 5,
        genericTitle: true,
      },
    ])
    .example([
      {
        displayName: "read",
        summary: "Inspect config file",
        pad: "",
        existingDesc: "Keep me",
        startLine: 10,
        lineSpan: 0,
        genericTitle: false,
      },
    ]),
);

const formFieldSpecGen = gen.record({
  key: gen.constantFrom("choice", "targets", "confirm", "count", "note"),
  kind: gen.constantFrom("single_enum", "multi_enum", "boolean", "integer", "string"),
  withOther: gen.constantFrom(true, false),
  pickCustom: gen.constantFrom(true, false),
  customText: gen.constantFrom("custom-entry", "other option"),
});

propTest(
  "elicitation form mapping, answer round-tripping, and question formatters satisfy full contract",
  property(
    gen.record({
      message: gen.constantFrom("", "   ", "Pick your setup", "Confirm deployment"),
      specs: gen.array(formFieldSpecGen, { minLength: 0, maxLength: 4 }),
    }),
    ({ message, specs }) => {
      const properties: Record<string, any> = {};
      const seenKeys = new Set<string>();
      const uniqueSpecs: typeof specs = [];
      for (const spec of specs) {
        if (seenKeys.has(spec.key)) continue;
        seenKeys.add(spec.key);
        uniqueSpecs.push(spec);
        if (spec.kind === "single_enum") {
          properties[spec.key] = {
            type: "string",
            title: `Select ${spec.key}`,
            oneOf: [
              { const: "opt_a", title: "Option A" },
              { const: "opt_b", title: "Option B" },
            ],
          };
          if (spec.withOther) properties[`${spec.key}_other`] = { type: "string", title: "Other" };
        } else if (spec.kind === "multi_enum") {
          properties[spec.key] = {
            type: "array",
            title: `Choose ${spec.key}`,
            items: {
              oneOf: [
                { const: "m1", title: "Multi One" },
                { const: "m2", title: "Multi Two" },
              ],
            },
          };
          if (spec.withOther) properties[`${spec.key}_other`] = { type: "string", title: "Other" };
        } else if (spec.kind === "boolean") {
          properties[spec.key] = { type: "boolean", title: `Enable ${spec.key}` };
        } else if (spec.kind === "integer") {
          properties[spec.key] = { type: "integer", title: `Count ${spec.key}`, minimum: 0, maximum: 10 };
        } else {
          properties[spec.key] = { type: "string", title: `Enter ${spec.key}` };
        }
      }

      const mapped = mapElicitationToOpenCodeForm({
        message,
        requestedSchema: { type: "object", properties },
      });

      expect(mapped.title.length).toBeGreaterThan(0);
      expect(mapped.fields.length).toBeGreaterThanOrEqual(1);

      const allowedTypes = new Set(["string", "multiselect", "boolean", "integer", "number"]);
      for (const field of mapped.fields) {
        expect(allowedTypes.has(field.type)).toBe(true);
      }

      // metadata.kind partition matches session-bridge handleElicitationRequest
      const isQuestionForm = mapped.fields.every((f) => f.type === "string" || f.type === "multiselect");
      const kind: "question" | "mcp-elicitation" = isQuestionForm ? "question" : "mcp-elicitation";
      const hasNonQuestionSpec = uniqueSpecs.some((s) => s.kind === "boolean" || s.kind === "integer");
      expect(kind).toBe(hasNonQuestionSpec ? "mcp-elicitation" : "question");

      // Folded _other keys are excluded from fields and marked custom: true on parent field
      for (const [parentKey, meta] of mapped.foldedOtherKeys) {
        expect(mapped.fields.some((f) => f.key === meta.otherKey)).toBe(false);
        const parentField = mapped.fields.find((f) => f.key === parentKey);
        expect(parentField?.custom).toBe(true);
      }

      // Build form answers and verify mapFormAnswerToElicitationContent + extractQuestionAnswersFromForm
      const answer: Record<string, unknown> = {};
      for (const spec of uniqueSpecs) {
        if (spec.kind === "single_enum") {
          answer[spec.key] = spec.withOther && spec.pickCustom ? spec.customText : "opt_a";
        } else if (spec.kind === "multi_enum") {
          answer[spec.key] = spec.withOther && spec.pickCustom ? ["m1", spec.customText] : ["m1", "m2"];
        } else if (spec.kind === "boolean") {
          answer[spec.key] = true;
        } else if (spec.kind === "integer") {
          answer[spec.key] = 3;
        } else {
          answer[spec.key] = "plain value";
        }
      }

      const content = mapFormAnswerToElicitationContent(answer, mapped.foldedOtherKeys);
      for (const spec of uniqueSpecs) {
        if (spec.kind === "single_enum" && spec.withOther) {
          if (spec.pickCustom) {
            expect(content[`${spec.key}_other`]).toBe(spec.customText);
            expect(content[spec.key]).toBeUndefined();
          } else {
            expect(content[spec.key]).toBe("opt_a");
            expect(content[`${spec.key}_other`]).toBeUndefined();
          }
        } else if (spec.kind === "multi_enum" && spec.withOther) {
          expect(content[spec.key]).toEqual(spec.pickCustom ? ["m1"] : ["m1", "m2"]);
          if (spec.pickCustom) expect(content[`${spec.key}_other`]).toBe(spec.customText);
          else expect(content[`${spec.key}_other`]).toBeUndefined();
        }
      }

      const extracted = extractQuestionAnswersFromForm(mapped.fields, answer);
      expect(extracted).toHaveLength(mapped.fields.length);
      for (const spec of uniqueSpecs) {
        const idx = mapped.fields.findIndex((f) => f.key === spec.key);
        if (spec.kind === "single_enum" && !(spec.withOther && spec.pickCustom)) {
          expect(extracted[idx]?.answers).toEqual(["Option A"]);
        } else if (spec.kind === "multi_enum" && spec.withOther && spec.pickCustom) {
          expect(extracted[idx]?.answers).toEqual(["Multi One", spec.customText]);
        }
      }

      const toolOutput = formatQuestionToolOutput(extracted);
      expect(toolOutput.startsWith("User has answered your questions: ")).toBe(true);
      expect(toolOutput.endsWith(".")).toBe(true);

      const md = formatQuestionAnswersMarkdown(extracted);
      expect(md.length).toBeGreaterThan(0);
      for (const line of md.split("\n")) {
        expect(line.startsWith(">")).toBe(true);
      }
    },
  )
    .example([
      {
        message: "Pick your setup",
        specs: [
          { key: "choice", kind: "single_enum", withOther: true, pickCustom: true, customText: "custom-entry" },
          { key: "targets", kind: "multi_enum", withOther: true, pickCustom: true, customText: "other option" },
        ],
      },
    ])
    .example([
      {
        message: "Confirm deployment",
        specs: [{ key: "confirm", kind: "boolean", withOther: false, pickCustom: false, customText: "" }],
      },
    ]),
);

propTest(
  "formatQuestionToolOutput and formatQuestionAnswersMarkdown scrub secrets, escape asterisks, and never throw",
  property(
    gen.array(
      gen.record({
        question: gen.constantFrom("API key?", "Line 1\nLine 2", "Choose *option*"),
        answers: gen.array(
          gen.constantFrom("yes", "a*b*c", "token=ghp_1234567890abcdef1234567890abcdef", "line1\nline2"),
          { minLength: 0, maxLength: 2 },
        ),
      }),
      { minLength: 0, maxLength: 3 },
    ),
    (items) => {
      const output = formatQuestionToolOutput(items);
      expect(output.startsWith("User has answered your questions: ")).toBe(true);
      expect(output).not.toContain("ghp_1234567890abcdef1234567890abcdef");
      if (items.some((item) => item.answers.length === 0)) {
        expect(output).toContain("Unanswered");
      }

      const md = formatQuestionAnswersMarkdown(items);
      expect(md).not.toContain("ghp_1234567890abcdef1234567890abcdef");
      if (items.length === 0) {
        expect(md).toBe("");
      } else {
        for (const line of md.split("\n")) {
          expect(line.startsWith(">")).toBe(true);
        }
        if (items.some((item) => item.answers.includes("a*b*c"))) {
          expect(md).toContain("a\\*b\\*c");
        }
      }
    },
  ).example([
    [
      { question: "API key?", answers: ["token=ghp_1234567890abcdef1234567890abcdef", "a*b*c"] },
      { question: "Optional?", answers: [] },
    ],
  ]),
);

propTest(
  "parseClampedTimeoutMs returns undefined for invalid values and clamps positive numbers to [1000, CODE_MODE_TIMEOUT_MS]",
  property(
    gen.oneOf(
      gen.int({ min: -50, max: 200_000 }),
      gen.constantFrom(0, 0.5, 999, 1_000, 1_000.9, CODE_MODE_TIMEOUT_MS, CODE_MODE_TIMEOUT_MS + 1, NaN, Infinity, -Infinity, null, undefined, "5000", {}),
    ),
    (raw) => {
      const result = parseClampedTimeoutMs(raw);
      if (typeof raw !== "number" || !Number.isFinite(raw) || raw <= 0) {
        expect(result).toBeUndefined();
      } else {
        expect(result).toBe(Math.min(CODE_MODE_TIMEOUT_MS, Math.max(1_000, Math.floor(raw))));
        expect(result!).toBeGreaterThanOrEqual(1_000);
        expect(result!).toBeLessThanOrEqual(CODE_MODE_TIMEOUT_MS);
        expect(Number.isInteger(result!)).toBe(true);
      }
    },
  )
    .example([0])
    .example([-1])
    .example([500])
    .example([CODE_MODE_TIMEOUT_MS + 5000])
    .example([NaN])
    .example(["5000"]),
);

const RESERVED_MCP_NAMES_LOWER = new Set([
  "code",
  "opencode",
  "opencode-code-mode",
  "opencode-skill",
  "opencode-subagent",
  "opencode-delegate",
  "opencode-worktree",
]);

const mcpNamePoolGen = gen.constantFrom(
  "alpha",
  "beta",
  "gamma",
  "code",
  "CODE",
  "opencode",
  "OpenCode-Skill",
  "OPENCODE-WORKTREE",
  "opencode-subagent",
  "opencode-delegate",
  "opencode-code-mode",
);

const mcpConfigSpecGen = gen.record({
  name: mcpNamePoolGen,
  kind: gen.constantFrom("local", "local_invalid", "remote_https", "remote_http", "remote_file", "remote_ftp", "remote_bad_url"),
  disabled: gen.constantFrom(true, false),
  codemodeFalse: gen.constantFrom(true, false),
  oauth: gen.constantFrom(true, false),
  startupTimeout: gen.oneOf(gen.constant(undefined), gen.constantFrom(-1, 500, 5_000, 300_000)),
});

propTest(
  "resolveCodeModeMcpTargets and buildForwardedMcpServers enforce reserved names, codemode:false, URL protocols, and deny-overrides-allow",
  property(
    gen.record({
      specs: gen.array(mcpConfigSpecGen, { minLength: 0, maxLength: 6 }),
      allow: gen.array(mcpNamePoolGen, { minLength: 0, maxLength: 5 }),
      deny: gen.array(mcpNamePoolGen, { minLength: 0, maxLength: 3 }),
      enabled: gen.constantFrom(true, false),
    }),
    ({ specs, allow, deny, enabled }) => {
      const entries: Array<readonly [string, any]> = specs.map((spec) => {
        if (spec.kind === "local") {
          return [
            spec.name,
            {
              type: "local",
              command: ["node", `${spec.name}.js`],
              ...(spec.disabled ? { disabled: true } : {}),
              ...(spec.codemodeFalse ? { codemode: false } : {}),
              ...(spec.startupTimeout !== undefined ? { timeout: { startup: spec.startupTimeout } } : {}),
            },
          ];
        }
        if (spec.kind === "local_invalid") {
          return [spec.name, { type: "local", command: [] }];
        }
        const urlMap = {
          remote_https: "https://mcp.example.com/rpc",
          remote_http: "http://127.0.0.1:8787/mcp",
          remote_file: "file:///etc/passwd",
          remote_ftp: "ftp://example.com/mcp",
          remote_bad_url: "not a valid url",
        } as const;
        return [
          spec.name,
          {
            type: "remote",
            url: urlMap[spec.kind],
            ...(spec.disabled ? { disabled: true } : {}),
            ...(spec.codemodeFalse ? { codemode: false } : {}),
            ...(spec.oauth ? { oauth: true } : {}),
          },
        ];
      });

      const allowSet = new Set(allow);
      const denySet = new Set(deny);

      const proxied = resolveCodeModeMcpTargets(entries, { enabled, mcpAllow: allow, mcpDeny: deny });
      if (!enabled || allow.length === 0) {
        expect(proxied).toEqual([]);
      } else {
        for (const target of proxied) {
          expect(RESERVED_MCP_NAMES_LOWER.has(target.name.toLowerCase())).toBe(false);
          expect(allowSet.has(target.name)).toBe(true);
          expect(denySet.has(target.name)).toBe(false);
          if (target.type === "stdio") {
            if (target.startupTimeoutMs !== undefined) {
              expect(target.startupTimeoutMs).toBeGreaterThanOrEqual(1_000);
              expect(target.startupTimeoutMs).toBeLessThanOrEqual(CODE_MODE_TIMEOUT_MS);
            }
          } else {
            const proto = new URL(target.url).protocol;
            expect(proto === "http:" || proto === "https:").toBe(true);
          }
        }
        const expectedProxiedSpecs = specs.filter(
          (s) =>
            (s.kind === "local" || s.kind === "remote_https" || s.kind === "remote_http") &&
            !s.disabled &&
            !s.codemodeFalse &&
            !RESERVED_MCP_NAMES_LOWER.has(s.name.toLowerCase()) &&
            allowSet.has(s.name) &&
            !denySet.has(s.name),
        );
        expect(proxied.map((t) => t.name)).toEqual(expectedProxiedSpecs.map((s) => s.name));
        expectedProxiedSpecs.forEach((spec, index) => {
          const target = proxied[index];
          if (spec.kind === "local") {
            expect(target.type).toBe("stdio");
          } else {
            expect(target.type).toBe("remote");
            if (target.type === "remote") expect(target.oauth).toBe(spec.oauth);
          }
        });
      }

      const forwarded = buildForwardedMcpServers(entries, { enabled, allow, deny });
      expect(forwarded.servers.map((s) => s.name)).toEqual(forwarded.names);
      if (!enabled || allow.length === 0) {
        expect(forwarded.servers).toEqual([]);
      } else {
        for (const server of forwarded.servers) {
          expect(RESERVED_MCP_NAMES_LOWER.has(server.name.toLowerCase())).toBe(false);
          expect(allowSet.has(server.name)).toBe(true);
          expect(denySet.has(server.name)).toBe(false);
          if (server.type === "http") {
            const proto = new URL(server.url).protocol;
            expect(proto === "http:" || proto === "https:").toBe(true);
          }
        }
        const expectedForwardedNames = specs
          .filter(
            (s) =>
              !s.disabled &&
              !RESERVED_MCP_NAMES_LOWER.has(s.name.toLowerCase()) &&
              allowSet.has(s.name) &&
              !denySet.has(s.name) &&
              (s.kind === "local" || ((s.kind === "remote_https" || s.kind === "remote_http") && !s.oauth)),
          )
          .map((s) => s.name);
        expect(forwarded.names).toEqual(expectedForwardedNames);
      }
    },
  ).example([
    {
      specs: [
        { name: "OpenCode-Skill", kind: "local", disabled: false, codemodeFalse: false, oauth: false, startupTimeout: 500 },
        { name: "alpha", kind: "local", disabled: false, codemodeFalse: true, oauth: false, startupTimeout: 5000 },
        { name: "beta", kind: "local", disabled: false, codemodeFalse: false, oauth: false, startupTimeout: 300_000 },
        { name: "gamma", kind: "remote_file", disabled: false, codemodeFalse: false, oauth: false, startupTimeout: undefined },
      ],
      allow: ["OpenCode-Skill", "alpha", "beta", "gamma"],
      deny: ["beta"],
      enabled: true,
    },
  ]),
);

const instructionEntrySpecGen = gen.record({
  key: gen.constantFrom(
    "core/codemode-agents",
    "core/secrets",
    "core/date",
    "core/environment",
    "core/instructions",
    "core/cwd-instructions",
    "plugin/custom",
    "workflow/extra",
  ),
  fileTarget: gen.constantFrom("native", "non_native", "plain"),
  oversized: gen.constantFrom(true, false),
});

propTest(
  "extractOpenCodeInstructions drops skipped core keys, deduplicates native rule paths, and enforces 32,000-char cap",
  property(
    gen.array(instructionEntrySpecGen, { minLength: 0, maxLength: 6 }),
    (specs) => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agy-instr-pbt-"));
      try {
        const cwd = path.join(dir, "ws");
        const homeDir = path.join(dir, "home");
        fs.mkdirSync(path.join(cwd, ".git"), { recursive: true });
        fs.mkdirSync(homeDir, { recursive: true });
        const nativeAgents = path.join(cwd, "AGENTS.md");
        const nonNativeRules = path.join(cwd, "EXTRA_RULES.md");
        fs.writeFileSync(nativeAgents, "# Native AGENTS\n", "utf8");
        fs.writeFileSync(nonNativeRules, "# Extra rules\n", "utf8");

        const skippedMarkers: string[] = [];
        const nativeMarkers: string[] = [];
        const expectedDynamicMarkers: string[] = [];
        const expectedCoreMarkers: string[] = [];

        const instructions = specs.map((spec, idx) => {
          const marker = `MARKER_${idx}_${spec.key.replace(/[^a-z0-9]/gi, "_")}`;
          const pad = spec.oversized ? "x".repeat(12_000) : "";
          const isSkipped =
            spec.key === "core/codemode-agents" ||
            spec.key === "core/secrets" ||
            spec.key === "core/date" ||
            spec.key === "core/environment";
          const isFileBacked = spec.key === "core/instructions" || spec.key === "core/cwd-instructions";

          let text = `${marker}${pad}`;
          if (isFileBacked && spec.fileTarget === "native") {
            text = `Instructions from: ${nativeAgents}\n${marker}${pad}`;
            nativeMarkers.push(marker);
          } else if (isFileBacked && spec.fileTarget === "non_native") {
            text = `Instructions from: ${nonNativeRules}\n${marker}${pad}`;
            expectedCoreMarkers.push(marker);
          } else if (isSkipped) {
            skippedMarkers.push(marker);
          } else if (spec.key.startsWith("core/")) {
            expectedCoreMarkers.push(marker);
          } else {
            expectedDynamicMarkers.push(marker);
          }
          return { key: spec.key, text };
        });

        const system = [
          { text: "base-system" },
          { metadata: { experimental: { instructions } } },
        ];
        const result = extractOpenCodeInstructions(system, { cwd, homeDir });

        expect(extractOpenCodeInstructions([{ text: "only-base" }], { cwd, homeDir })).toBeUndefined();

        if (result === undefined) {
          expect(expectedDynamicMarkers).toHaveLength(0);
          expect(expectedCoreMarkers).toHaveLength(0);
        } else {
          expect(result.length).toBeLessThanOrEqual(32_000);
          for (const marker of skippedMarkers) {
            expect(result).not.toContain(marker);
          }
          for (const marker of nativeMarkers) {
            expect(result).not.toContain(marker);
          }
          if (!specs.some((s) => s.oversized)) {
            for (const marker of [...expectedDynamicMarkers, ...expectedCoreMarkers]) {
              expect(result).toContain(marker);
            }
            if (expectedDynamicMarkers.length > 0 && expectedCoreMarkers.length > 0) {
              expect(result.indexOf(expectedDynamicMarkers[0]!)).toBeLessThan(result.indexOf(expectedCoreMarkers[0]!));
            }
          }
        }
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    },
  )
    .example([
      [
        { key: "core/codemode-agents", fileTarget: "plain", oversized: false },
        { key: "core/secrets", fileTarget: "plain", oversized: false },
        { key: "core/instructions", fileTarget: "native", oversized: false },
        { key: "core/instructions", fileTarget: "non_native", oversized: false },
        { key: "plugin/custom", fileTarget: "plain", oversized: false },
      ],
    ])
    .example([
      [
        { key: "plugin/custom", fileTarget: "plain", oversized: true },
        { key: "workflow/extra", fileTarget: "plain", oversized: true },
        { key: "core/instructions", fileTarget: "non_native", oversized: true },
      ],
    ]),
);

describe("OpenCode v2 permission rejection continuation", () => {
  function createPermissionBridge(options: {
    readonly directory: string;
    readonly rejection: unknown;
    readonly syntheticCalls: any[];
    readonly syntheticError?: Error;
  }): AgySessionBridge {
    const ctx = {
      location: { directory: options.directory, project: { id: "proj_permission" } },
      storage: createReloadTestStorage(),
      permission: {
        assert: async () => {
          throw options.rejection;
        },
      },
      provider: { reload: async () => {} },
      session: {
        get: async () => ({}),
        synthetic: async (input: any) => {
          options.syntheticCalls.push(input);
          if (options.syntheticError) throw options.syntheticError;
        },
      },
    } as any;
    return new AgySessionBridge(ctx, options.directory, {
      disableHandover: true,
      codeMode: { enabled: false },
      skills: false,
      worktrees: false,
    } as any);
  }

  function installFakeAcpSession(
    bridge: AgySessionBridge,
    sessionID: string,
    options: { readonly permissionRequest: boolean; readonly directory: string },
  ) {
    const state = { requests: 0, assistantText: undefined as string | undefined };
    const fakeProc: any = {
      alive: true,
      isClosed: false,
      supportsCloseSession: () => false,
      stop: async () => {},
      dispose: async () => {},
      notifyCancel: () => {},
      setModel: async () => ({}),
      setConfigOption: async () => ({}),
      prompt: async (_acpSessionId: string, _promptBlocks: any[]) => {
        state.requests += 1;
        const session = (bridge as any).getOrCreateSession(sessionID);
        if (options.permissionRequest) {
          await (bridge as any).handlePermissionRequest(session, {
            sessionId: "acp_permission_1",
            toolCall: {
              toolCallId: "call_permission_1",
              name: "edit",
              kind: "edit",
              title: "Edit src/app.ts",
              locations: [{ path: path.join(options.directory, "src", "app.ts") }],
              rawInput: {},
            },
            options: [
              { optionId: "allow-once", name: "Allow", kind: "allow_once" },
              { optionId: "reject-once", name: "Deny", kind: "reject_once" },
            ],
          });
        }
        if (state.assistantText) {
          (bridge as any).handleAcpUpdate(session, {
            sessionUpdate: "agent_message_chunk",
            content: { type: "text", text: state.assistantText },
          });
        }
        return { stopReason: "end_turn" };
      },
    };
    (bridge as any).ensureAcpSession = async (s: any) => {
      s.proc = fakeProc;
      s.acpSessionId = "acp_permission_1";
      return { proc: fakeProc, acpSessionId: "acp_permission_1", sessionState: "live" as const };
    };
    (bridge as any).inspectExternalHistory = async () => ({ contextList: [] });
    return {
      requests: () => state.requests,
      setAssistantText: (text: string | undefined) => {
        state.assistantText = text;
      },
    };
  }

  const userMsg = (text: string) => ({ role: "user", content: [{ type: "text", text }] });

  test("classifies Tool.Error wrapping Permission.BlockedError as blocked with the policy reason", () => {
    const classified = classifyPermissionAssertError({
      _tag: "Tool.Error",
      message: "Permission denied: edit",
      error: { _tag: "Permission.BlockedError", message: "Permission denied: edit" },
    });
    expect(classified.kind).toBe("blocked");
    expect(classified.message).toBe("Permission denied: edit");
  });

  test("classifies Tool.Error wrapping Permission.CorrectedError as corrected with the feedback", () => {
    const classified = classifyPermissionAssertError({
      _tag: "Tool.Error",
      message: "Use staging",
      error: { _tag: "Permission.CorrectedError", feedback: "Use staging" },
    });
    expect(classified.kind).toBe("corrected");
    expect(classified.message).toBe("Use staging");
  });

  test("classifies a direct Permission.DeclinedError as declined", () => {
    expect(classifyPermissionAssertError({ _tag: "Permission.DeclinedError" })).toEqual({ kind: "declined" });
  });

  test("fails closed to unknown for untagged or unexpected errors", () => {
    expect(classifyPermissionAssertError(new Error("boom"))).toEqual({ kind: "unknown" });
    expect(classifyPermissionAssertError(undefined)).toEqual({ kind: "unknown" });
  });

  test("auto-continues once after a silent policy denial, stops with a notice at the per-turn cap, and resets for a new user turn", async () => {
    await withTempDir("agy-perm-blocked-", async (root) => {
      const syntheticCalls: any[] = [];
      const bridge = createPermissionBridge({
        directory: root,
        syntheticCalls,
        rejection: {
          _tag: "Tool.Error",
          message: "Permission denied: edit",
          error: { _tag: "Permission.BlockedError", message: "Permission denied: edit" },
        },
      });
      try {
        const sessionID = "ses_permission_blocked";
        const harness = installFakeAcpSession(bridge, sessionID, { permissionRequest: true, directory: root });
        const model = bridge.createLanguageModel("gemini-4-neon");
        const headers = { "x-opencode-request-kind": "primary", "x-opencode-session-id": sessionID };
        const firstPrompt = "Fix the failing test";

        const r1 = await drainStream((await model.doStream({ prompt: [userMsg(firstPrompt)], headers } as any)).stream);
        expect(harness.requests()).toBe(1);
        expect(r1.rawFinish).toBe("end_turn");
        expect(r1.text).toBe("");
        expect(syntheticCalls).toHaveLength(1);
        expect(syntheticCalls[0].sessionID).toBe(sessionID);
        expect(syntheticCalls[0].delivery).toBe("queue");
        expect(syntheticCalls[0].resume).toBe(true);
        expect(syntheticCalls[0].description).toBe("opencode-agy-client permission policy recovery");
        expect(syntheticCalls[0].text).toContain("[OpenCode permission notice]");
        expect(syntheticCalls[0].text).toContain("denied edit");
        expect(syntheticCalls[0].text).toContain("Permission denied: edit");

        const r2 = await drainStream(
          (await model.doStream({ prompt: [userMsg(firstPrompt), userMsg(syntheticCalls[0].text)], headers } as any)).stream,
        );
        expect(harness.requests()).toBe(2);
        expect(syntheticCalls).toHaveLength(1);
        expect(r2.rawFinish).toBe("end_turn");
        expect(r2.text).toContain("OpenCode's permission policy denied edit");
        expect(r2.text).toContain("Send a follow-up message to continue or switch agents.");

        const r3 = await drainStream(
          (await model.doStream({
            prompt: [userMsg(firstPrompt), userMsg(syntheticCalls[0].text), userMsg("Read the file instead")],
            headers,
          } as any)).stream,
        );
        expect(harness.requests()).toBe(3);
        expect(syntheticCalls).toHaveLength(2);
        expect(syntheticCalls[1].text).toContain("denied edit");
        expect(r3.rawFinish).toBe("end_turn");
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("auto-continues with the corrected feedback after a silent user correction", async () => {
    await withTempDir("agy-perm-corrected-", async (root) => {
      const syntheticCalls: any[] = [];
      const bridge = createPermissionBridge({
        directory: root,
        syntheticCalls,
        rejection: {
          _tag: "Tool.Error",
          message: "Use staging",
          error: { _tag: "Permission.CorrectedError", feedback: "Use staging" },
        },
      });
      try {
        const sessionID = "ses_permission_corrected";
        installFakeAcpSession(bridge, sessionID, { permissionRequest: true, directory: root });
        const model = bridge.createLanguageModel("gemini-4-neon");
        const headers = { "x-opencode-request-kind": "primary", "x-opencode-session-id": sessionID };
        const r1 = await drainStream((await model.doStream({ prompt: [userMsg("Deploy the change")], headers } as any)).stream);
        expect(r1.rawFinish).toBe("end_turn");
        expect(r1.text).toBe("");
        expect(syntheticCalls).toHaveLength(1);
        expect(syntheticCalls[0].description).toBe("opencode-agy-client permission feedback");
        expect(syntheticCalls[0].text).toContain("The user rejected permission for action edit");
        expect(syntheticCalls[0].text).toContain("Use staging");
        expect(syntheticCalls[0].text).toContain("without performing the rejected action");
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  // Safety contract update (owner ruling B1, 2026-12-20):
  // An explicit structured Permission.DeclinedError represents declining a single
  // operation (not cancelling the whole task). Independent permitted work may
  // continue while the declined operation remains blocked. Unknown/untagged errors
  // remain strictly fail-closed and stop silently with zero continuations.
  test("explicit structured DeclinedError continues independent work while keeping declined action blocked", async () => {
    await withTempDir("agy-perm-declined-", async (root) => {
      const syntheticCalls: any[] = [];
      const bridge = createPermissionBridge({
        directory: root,
        syntheticCalls,
        rejection: { _tag: "Permission.DeclinedError" },
      });
      try {
        const sessionID = "ses_permission_declined";
        installFakeAcpSession(bridge, sessionID, { permissionRequest: true, directory: root });
        const model = bridge.createLanguageModel("gemini-4-neon");
        const headers = { "x-opencode-request-kind": "primary", "x-opencode-session-id": sessionID };
        const r1 = await drainStream((await model.doStream({ prompt: [userMsg("Deploy the change")], headers } as any)).stream);
        expect(r1.rawFinish).toBe("end_turn");
        expect(r1.text).toBe("");
        expect(syntheticCalls).toHaveLength(1);
        expect(syntheticCalls[0].description).toBe("opencode-agy-client permission decline recovery");
        expect(syntheticCalls[0].text).toContain("declined permission");
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("unknown untagged permission errors stop silently fail-closed without synthetic continuation", async () => {
    await withTempDir("agy-perm-unknown-", async (root) => {
      const syntheticCalls: any[] = [];
      const bridge = createPermissionBridge({
        directory: root,
        syntheticCalls,
        rejection: new Error("unexpected permission bridge failure"),
      });
      try {
        const sessionID = "ses_permission_unknown";
        installFakeAcpSession(bridge, sessionID, { permissionRequest: true, directory: root });
        const model = bridge.createLanguageModel("gemini-4-neon");
        const headers = { "x-opencode-request-kind": "primary", "x-opencode-session-id": sessionID };
        const r1 = await drainStream((await model.doStream({ prompt: [userMsg("Deploy the change")], headers } as any)).stream);
        expect(r1.rawFinish).toBe("end_turn");
        expect(r1.text).toBe("");
        expect(syntheticCalls).toHaveLength(0);
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("skips the synthetic continuation when the assistant emitted text after the denial", async () => {
    await withTempDir("agy-perm-text-", async (root) => {
      const syntheticCalls: any[] = [];
      const bridge = createPermissionBridge({
        directory: root,
        syntheticCalls,
        rejection: {
          _tag: "Tool.Error",
          message: "Permission denied: edit",
          error: { _tag: "Permission.BlockedError", message: "Permission denied: edit" },
        },
      });
      try {
        const sessionID = "ses_permission_text";
        const harness = installFakeAcpSession(bridge, sessionID, { permissionRequest: true, directory: root });
        harness.setAssistantText("Proceeding with a read-only check.");
        const model = bridge.createLanguageModel("gemini-4-neon");
        const headers = { "x-opencode-request-kind": "primary", "x-opencode-session-id": sessionID };
        const r1 = await drainStream((await model.doStream({ prompt: [userMsg("Fix the failing test")], headers } as any)).stream);
        expect(r1.rawFinish).toBe("end_turn");
        expect(r1.text).toContain("Proceeding with a read-only check.");
        expect(syntheticCalls).toHaveLength(0);
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("swallows a failing synthetic continuation without crashing the turn or retrying it", async () => {
    await withTempDir("agy-perm-synthetic-fail-", async (root) => {
      const syntheticCalls: any[] = [];
      const bridge = createPermissionBridge({
        directory: root,
        syntheticCalls,
        syntheticError: new Error("synthetic unavailable"),
        rejection: {
          _tag: "Tool.Error",
          message: "Permission denied: edit",
          error: { _tag: "Permission.BlockedError", message: "Permission denied: edit" },
        },
      });
      try {
        const sessionID = "ses_permission_synthetic_fail";
        installFakeAcpSession(bridge, sessionID, { permissionRequest: true, directory: root });
        const model = bridge.createLanguageModel("gemini-4-neon");
        const headers = { "x-opencode-request-kind": "primary", "x-opencode-session-id": sessionID };
        const r1 = await drainStream((await model.doStream({ prompt: [userMsg("Fix the failing test")], headers } as any)).stream);
        await new Promise((resolve) => setTimeout(resolve, 10));
        expect(r1.rawFinish).toBe("end_turn");
        expect(syntheticCalls).toHaveLength(1);
        expect(bridge.hasSession(sessionID)).toBe(true);
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("compactSession clears injected agent instructions and their storage keys", async () => {
    await withTempDir("agy-perm-compact-", async (root) => {
      const storage = createReloadTestStorage();
      const bridge = new AgySessionBridge(
        {
          location: { directory: root, project: { id: "proj_permission_compact" } },
          storage,
          permission: { assert: async () => {} },
          provider: { reload: async () => {} },
          session: { get: async () => ({}) },
        } as any,
        root,
        { disableHandover: true, codeMode: { enabled: false }, skills: false, worktrees: false } as any,
      );
      try {
        const sessionID = "ses_permission_compact";
        installFakeAcpSession(bridge, sessionID, { permissionRequest: false, directory: root });
        const s = (bridge as any).getOrCreateSession(sessionID);
        s.acpSessionId = "acp_compact_1";
        s.lastModelId = "gemini-4-neon";
        s.availableCommands = new Set<string>(["compact"]);
        s.injectedAgentInstructions = "build";
        s.injectedOpenCodeInstructionsHash = "hash-before-compact";
        await storage.set(`opencode-agy-client:agent:${sessionID}`, "build");
        await storage.set(`opencode-agy-client:instructions:${sessionID}`, "hash-before-compact");

        const result = await bridge.compactSession(sessionID);
        expect(result.compacted).toBe(true);
        expect(s.injectedAgentInstructions).toBeUndefined();
        expect(s.injectedOpenCodeInstructionsHash).toBeUndefined();
        expect(storage.data.has(`opencode-agy-client:agent:${sessionID}`)).toBe(false);
        expect(storage.data.has(`opencode-agy-client:instructions:${sessionID}`)).toBe(false);
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });
});

// ---------------------------------------------------------------------------
// Tear Property-Based Tests — Track C Round 1 Pure Functions
// ---------------------------------------------------------------------------

const pbtSemverValidGen = gen
  .tuple(
    gen.int({ min: 0, max: 50 }),
    gen.int({ min: 0, max: 50 }),
    gen.int({ min: 0, max: 50 }),
    gen.constantFrom("", "v", "V"),
    gen.constantFrom("", "-beta.1", "+build.7"),
    gen.constantFrom("", " ", "\t"),
    gen.constantFrom("", " ", "\n"),
  )
  .map(([major, minor, patch, prefix, suffix, lead, trail]) => ({
    raw: `${lead}${prefix}${major}.${minor}.${patch}${suffix}${trail}`,
    parts: [major, minor, patch] as readonly [number, number, number],
  }));

const pbtSemverInvalidGen = gen.constantFrom(
  undefined as string | undefined,
  "",
  "   ",
  "1",
  "1.2",
  "1.2.",
  ".1.2.3",
  "1 .2.3",
  "abc",
  "version 1.2.3",
  "1.2.x",
  "-1.2.3",
);

propTest(
  "parseSemver and isVersionAtLeast implement prefix semver parsing and total-order comparison",
  property(
    gen.record({ valid: pbtSemverValidGen, other: pbtSemverValidGen, invalid: pbtSemverInvalidGen }),
    ({ valid, other, invalid }) => {
      expect(parseSemver(valid.raw)).toEqual(valid.parts);
      expect(parseSemver(invalid)).toBeUndefined();
      expect(isVersionAtLeast(valid.raw, valid.parts)).toBe(true);
      expect(isVersionAtLeast(invalid, [0, 0, 0])).toBe(false);
      expect(parseSemver(other.raw)).toEqual(other.parts);
      const a = valid.parts;
      const b = other.parts;
      const cmp = a[0] !== b[0] ? a[0] - b[0] : a[1] !== b[1] ? a[1] - b[1] : a[2] - b[2];
      expect(isVersionAtLeast(valid.raw, other.parts)).toBe(cmp >= 0);
      expect(isVersionAtLeast(other.raw, valid.parts)).toBe(cmp <= 0);
    },
  )
    .example([
      {
        valid: { raw: " v1.5.22-beta.1 ", parts: [1, 5, 22] },
        other: { raw: "1.5.22", parts: [1, 5, 22] },
        invalid: "1.2.x",
      },
    ])
    .example([
      {
        valid: { raw: "2.0.0", parts: [2, 0, 0] },
        other: { raw: "1.99.99", parts: [1, 99, 99] },
        invalid: undefined,
      },
    ]),
);

const pbtAuthKnownSet = new Set(["oauth-personal", "oauth-business", "gemini-api-key", "agent-platform"]);

const pbtAuthMethodInputGen = gen.oneOf(
  gen.constant(undefined as string | undefined),
  gen.constantFrom("", "   ", "oauth-personal ", " gemini-api-key ", "unknown-method", "OAUTH-PERSONAL"),
  gen.constantFrom("oauth-personal", "oauth-business", "gemini-api-key", "agent-platform"),
);

propTest(
  "resolveAuthMethodDetailed resolves configured options, platform-aware environment values, and warnings",
  property(
    gen.record({
      configuredMethod: pbtAuthMethodInputGen,
      envKeyMode: gen.constantFrom("none", "exact", "lower"),
      envKnown: gen.bool(),
      envKnownValue: gen.constantFrom("oauth-personal", "oauth-business", "gemini-api-key", "agent-platform"),
      envUnknownValue: gen.constantFrom("bogus", "oauth-unknown"),
      envValuePadding: gen.constantFrom("", "  "),
      platform: gen.constantFrom("win32", "linux", "darwin"),
    }),
    ({ configuredMethod, envKeyMode, envKnown, envKnownValue, envUnknownValue, envValuePadding, platform }) => {
      const env: NodeJS.ProcessEnv = {};
      if (envKeyMode !== "none") {
        const key = envKeyMode === "exact" ? "ANTIGRAVITY_ACP_AUTH_METHOD" : "antigravity_acp_auth_method";
        env[key] = `${envValuePadding}${envKnown ? envKnownValue : envUnknownValue}${envValuePadding}`;
      }
      const configuredTrim = typeof configuredMethod === "string" ? configuredMethod.trim() : "";
      const envRaw =
        envKeyMode === "none"
          ? undefined
          : envKeyMode === "exact"
            ? env.ANTIGRAVITY_ACP_AUTH_METHOD
            : platform === "win32"
              ? env.antigravity_acp_auth_method
              : undefined;
      const envVal = (envRaw ?? "").trim();
      let warning: string | undefined;
      let expected: { method?: string; source: string; warning?: string };
      if (configuredTrim && pbtAuthKnownSet.has(configuredTrim)) {
        expected = { method: configuredTrim, source: "option" };
      } else {
        if (configuredTrim) warning = `Unknown authMethod "${configuredTrim}" ignored; using cached agy login.`;
        if (envVal && pbtAuthKnownSet.has(envVal)) {
          expected = { method: envVal, source: "environment", ...(warning ? { warning } : {}) };
        } else {
          if (envVal) warning ??= `Unknown authMethod "${envVal}" ignored; using cached agy login.`;
          expected = { source: "cached-login", ...(warning ? { warning } : {}) };
        }
      }
      expect(resolveAuthMethodDetailed(configuredMethod, env, platform as NodeJS.Platform)).toEqual(expected);
    },
  ),
);

propTest(
  "buildAgySpawnEnv scrubs credentials by platform and auth method and always strips the quota bridge token",
  property(
    gen.record({
      platform: gen.constantFrom("win32", "linux", "darwin"),
      configuredMethod: pbtAuthMethodInputGen,
      envMethod: pbtAuthMethodInputGen,
      envMethodKey: gen.constantFrom("exact", "lower"),
      apiKey: gen.constantFrom(undefined as string | undefined, "", "   ", "fake-key", "  fake-key  ", "key;with=chars"),
    }),
    ({ platform, configuredMethod, envMethod, envMethodKey, apiKey }) => {
      const source: Record<string, string | undefined> = {
        PATH: "C:\\bin",
        SAFE: "keep",
        GEMINI_API_KEY: "src-gemini",
        GOOGLE_API_KEY: "src-google",
        GOOGLE_APPLICATION_CREDENTIALS: "src-creds",
        OPENCODE_AGY_QUOTA_BRIDGE_TOKEN: "src-quota-token",
      };
      if (platform === "win32") {
        source.gemini_api_key = "lower-gemini";
        source.google_api_key = "lower-google";
        source.google_application_credentials = "lower-creds";
        source.OpenCode_Agy_Quota_Bridge_Token = "mixed-quota-token";
      }
      const envKey = envMethodKey === "lower" ? "antigravity_acp_auth_method" : "ANTIGRAVITY_ACP_AUTH_METHOD";
      if (envMethod !== undefined) source[envKey] = envMethod;
      const snapshot = { ...source };

      const configuredTrim = typeof configuredMethod === "string" ? configuredMethod.trim() : "";
      const envRaw =
        envMethod === undefined
          ? undefined
          : envMethodKey === "exact" || platform === "win32"
            ? source[envKey]
            : undefined;
      const envVal = (envRaw ?? "").trim();
      const method =
        (configuredTrim && pbtAuthKnownSet.has(configuredTrim) ? configuredTrim : undefined) ??
        (envVal && pbtAuthKnownSet.has(envVal) ? envVal : undefined);

      const expected: Record<string, string | undefined> = { ...source };
      const remove = (name: string) => {
        for (const key of Object.keys(expected)) {
          if ((platform === "win32" ? key.toUpperCase() : key) === name) delete expected[key];
        }
      };
      remove("OPENCODE_AGY_QUOTA_BRIDGE_TOKEN");
      if (method !== "gemini-api-key") {
        remove("GEMINI_API_KEY");
        remove("GOOGLE_API_KEY");
        if (method !== "agent-platform") remove("GOOGLE_APPLICATION_CREDENTIALS");
      }
      if (method === "gemini-api-key" && typeof apiKey === "string" && apiKey.trim()) {
        remove("GEMINI_API_KEY");
        expected.GEMINI_API_KEY = apiKey.trim();
      }

      const actual = buildAgySpawnEnv(source, platform as NodeJS.Platform, configuredMethod, apiKey);
      expect(actual).toEqual(expected);
      expect(source).toEqual(snapshot);
      expect(
        Object.keys(actual).some(
          (key) => (platform === "win32" ? key.toUpperCase() : key) === "OPENCODE_AGY_QUOTA_BRIDGE_TOKEN",
        ),
      ).toBe(false);
      expect(actual.PATH).toBe("C:\\bin");
      expect(actual.SAFE).toBe("keep");
      if (method === "gemini-api-key" && typeof apiKey === "string" && apiKey.trim()) {
        expect(actual.GEMINI_API_KEY).toBe(apiKey.trim());
        if (platform === "win32") {
          expect(Object.keys(actual).filter((key) => key.toUpperCase() === "GEMINI_API_KEY")).toEqual(["GEMINI_API_KEY"]);
        }
      } else if (method !== "gemini-api-key") {
        expect(
          Object.keys(actual).some((key) => (platform === "win32" ? key.toUpperCase() : key) === "GEMINI_API_KEY"),
        ).toBe(false);
      }
    },
  ),
);

const pbtFallbackMessageGen = gen.constantFrom(
  { message: "unknown flag: --json", expected: true },
  { message: "unknown option --json", expected: true },
  { message: "unknown argument --json", expected: true },
  { message: "unrecognized flag --json", expected: true },
  { message: "unrecognized option --json", expected: true },
  { message: "unrecognized argument --json", expected: true },
  { message: "flag provided but not defined: -json", expected: true },
  { message: "invalid flag --json", expected: true },
  { message: "invalid option --json", expected: true },
  { message: "--json is not supported", expected: true },
  { message: "--json not supported", expected: true },
  { message: "--json flag unsupported", expected: true },
  { message: "--json is unknown", expected: true },
  { message: "--json is not recognized", expected: true },
  { message: "", expected: false },
  { message: "hello world", expected: false },
  { message: "RESOURCE_EXHAUSTED (code 429)", expected: false },
  { message: "Permission denied (code 403)", expected: false },
  { message: "unauthenticated: sign in", expected: false },
  { message: "agy usage --json timed out after 30000ms", expected: false },
  { message: "agy usage --json terminated by signal SIGTERM", expected: false },
  { message: "agy usage --json stdout exceeded 1048576 bytes", expected: false },
  { message: "unknown model key", expected: false },
  { message: "invalid argument --json", expected: false },
  { message: "unknown flags: --json", expected: false },
  { message: "JSON parse error", expected: false },
  { message: "flag", expected: false },
  { message: "provided but not defined", expected: false },
);

propTest(
  "shouldFallbackToPlainAgyUsage matches unsupported flag errors only and never for AgyNotFoundError",
  property(
    gen.record({
      kind: gen.constantFrom("error", "string", "undefined", "null", "object", "agynotfound"),
      pair: pbtFallbackMessageGen,
    }),
    ({ kind, pair }) => {
      let input: unknown;
      let expected = pair.expected;
      if (kind === "error") input = new Error(pair.message);
      else if (kind === "string") input = pair.message;
      else if (kind === "undefined") {
        input = undefined;
        expected = false;
      } else if (kind === "null") {
        input = null;
        expected = false;
      } else if (kind === "object") {
        input = { message: pair.message };
        expected = false;
      } else {
        input = new AgyNotFoundError(pair.message);
        expected = false;
      }
      expect(shouldFallbackToPlainAgyUsage(input)).toBe(expected);
    },
  ),
);

const pbtQuotaV1BucketSpecGen = gen.record({
  group: gen.constantFrom("Gemini 3 Pro", "GEMINI", "claude", "Claude / GPT", "Custom", "Custom (2)", "  Custom  ", "   ", ""),
  window: gen.constantFrom("5 Hour Remaining", "Five Hour", "5h", "Weekly Remaining", "Weekly limit", "Custom", "", "  "),
  percent: gen.oneOf(
    gen.int({ min: -50, max: 150 }),
    gen.constantFrom(NaN, Infinity, -Infinity, 0, 0.4, 49.5, 50.5, 100),
  ),
  resetTimeIso: gen.constantFrom(null as string | null, "", "2026-12-12T05:00:00.000Z", "not-a-date"),
});

propTest(
  "toQuotaV1Payload caps at 100 entries, clamps percents, deduplicates names, and passes reset timestamps through",
  property(
    gen.record({
      mode: gen.constantFrom("random", "bulk", "collision-duplicates", "collision-squat", "collision-fallback"),
      buckets: gen.array(pbtQuotaV1BucketSpecGen, { minLength: 0, maxLength: 7 }),
      bulkCount: gen.constantFrom(99, 100, 101, 120),
    }),
    ({ mode, buckets: specs, bulkCount }) => {
      let buckets: AgyQuotaBucket[];
      let expectedNames: string[] | undefined;
      if (mode === "bulk") {
        buckets = Array.from({ length: bulkCount }, (_, index) => ({
          group: "Custom",
          window: `w${index}`,
          percentRemaining: (index * 7) % 140,
          ...(index === 0 ? { resetTimeIso: "2026-12-12T05:00:00.000Z" } : {}),
        }));
      } else if (mode === "collision-duplicates") {
        buckets = [
          { group: "Custom", window: "", percentRemaining: 10 },
          { group: "Custom", window: "", percentRemaining: 20 },
          { group: "Custom", window: "", percentRemaining: 30 },
        ];
        expectedNames = ["Custom", "Custom (2)", "Custom (3)"];
      } else if (mode === "collision-squat") {
        buckets = [
          { group: "Custom", window: "", percentRemaining: 10 },
          { group: "Custom (2)", window: "", percentRemaining: 20 },
          { group: "Custom", window: "", percentRemaining: 30 },
        ];
        expectedNames = ["Custom", "Custom (2)", "Custom (3)"];
      } else if (mode === "collision-fallback") {
        buckets = [
          { group: "   ", window: "   ", percentRemaining: 10 },
          { group: "", window: "", percentRemaining: 20 },
        ];
        expectedNames = ["Quota", "Quota (2)"];
      } else {
        buckets = specs.map((spec) => ({
          group: spec.group,
          window: spec.window,
          percentRemaining: spec.percent,
          ...(spec.resetTimeIso !== null ? { resetTimeIso: spec.resetTimeIso } : {}),
        }));
      }
      const payload = toQuotaV1Payload(buckets);
      expect(payload.version).toBe("quota-v1");
      const limited = buckets.slice(0, 100);
      expect(payload.entries.length).toBe(limited.length);
      const names = payload.entries.map((entry) => entry.name);
      expect(new Set(names).size).toBe(names.length);
      if (expectedNames) expect(names).toEqual(expectedNames);
      limited.forEach((bucket, index) => {
        const entry = payload.entries[index];
        expect(entry.kind).toBe("percent");
        expect(entry.resultType).toBe("quota");
        expect(entry.label).toBe(entry.name);
        expect(entry.name.length).toBeGreaterThan(0);
        const expectedPct = Number.isFinite(bucket.percentRemaining)
          ? Math.min(100, Math.max(0, bucket.percentRemaining))
          : 0;
        expect(entry.percentRemaining).toBe(expectedPct);
        expect(entry.percentRemaining).toBeGreaterThanOrEqual(0);
        expect(entry.percentRemaining).toBeLessThanOrEqual(100);
        if (bucket.resetTimeIso !== undefined) {
          expect("resetTimeIso" in entry).toBe(true);
          expect(entry.resetTimeIso).toBe(bucket.resetTimeIso);
        } else {
          expect("resetTimeIso" in entry).toBe(false);
        }
      });
    },
  ),
);

const pbtCmOutputCaseGen = gen.record({
  variant: gen.constantFrom(
    "error",
    "resultString",
    "resultObject",
    "resultNull",
    "fallbackString",
    "fallbackObject",
    "hugeResult",
  ),
  isError: gen.bool(),
  kind: gen.constantFrom("", "CodeModeError"),
  lines: gen.constantFrom(0, 1, 3),
  withLogs: gen.bool(),
  logsTruncated: gen.bool(),
  withLocation: gen.bool(),
  withSuggestions: gen.bool(),
  secret: gen
    .string({ charset: "alphanumeric", minLength: 12, maxLength: 16 })
    .map((token) => ({ token, raw: `ghp_${token}` })),
});

propTest(
  "formatCodeModeToolOutput formats structured results/errors, scrubs secrets, and caps output length",
  property(pbtCmOutputCaseGen, (c) => {
    const logsField = c.withLogs
      ? { logs: [`log ${c.secret.raw}`, "second"], ...(c.logsTruncated ? { logsTruncated: true } : {}) }
      : {};
    let raw: unknown;
    let isError = c.isError;
    if (c.variant === "error") {
      raw = {
        error: `boom ${c.secret.raw}`,
        kind: c.kind,
        ...(c.withLocation ? { location: { line: 3, column: 4 } } : {}),
        ...(c.withSuggestions ? { suggestions: ["read", "  ", "grep"] } : {}),
        ...(c.lines > 0
          ? { completedCalls: Array.from({ length: c.lines }, () => ({ tool: "read", status: "completed", durationMs: 12 })) }
          : {}),
        ...logsField,
      };
    } else if (c.variant === "resultString") {
      raw = { result: `value ${c.secret.raw}`, ...logsField };
      isError = false;
    } else if (c.variant === "resultObject") {
      raw = { result: { nested: `obj ${c.secret.raw}`, n: 42 }, ...logsField };
      isError = false;
    } else if (c.variant === "resultNull") {
      raw = { result: null, ...logsField };
      isError = false;
    } else if (c.variant === "fallbackString") {
      raw = `raw ${c.secret.raw}`;
      isError = false;
    } else if (c.variant === "fallbackObject") {
      raw = { other: `val ${c.secret.raw}` };
      isError = false;
    } else {
      raw = { result: `value ${c.secret.raw} ${"x".repeat(70_000)}` };
      isError = false;
    }

    const out = formatCodeModeToolOutput(raw, isError);
    expect(typeof out).toBe("string");
    expect(out.length).toBeLessThanOrEqual(65_536);
    expect(out).not.toContain(c.secret.token);
    expect(out).not.toContain(c.secret.raw);
    if (!(c.variant === "resultNull" && !c.withLogs)) expect(out).toContain("[REDACTED]");

    const logVariants = ["error", "resultString", "resultObject", "resultNull"];
    if (logVariants.includes(c.variant)) {
      if (c.withLogs) {
        expect(out).toContain("Logs:\n");
        if (c.logsTruncated) expect(out).toContain("...[logs truncated]");
        else expect(out).not.toContain("...[logs truncated]");
      } else {
        expect(out).not.toContain("Logs:\n");
      }
    }

    if (c.variant === "error") {
      if (c.kind) expect(out.startsWith(`[${c.kind}] boom`)).toBe(true);
      else expect(out.startsWith("boom")).toBe(true);
      if (c.withLocation) expect(out).toContain("(line 3, col 4)");
      else expect(out).not.toContain("(line ");
      if (c.withSuggestions) expect(out).toContain("Suggestions: read, grep");
      else expect(out).not.toContain("Suggestions:");
      if (c.lines > 0) {
        expect(out).toContain("Completed calls:\n- read (completed, 12ms)");
      } else {
        expect(out).not.toContain("Completed calls:");
      }
    } else if (c.variant === "resultString") {
      expect(out).toContain("value");
    } else if (c.variant === "resultObject") {
      expect(out).toContain('"nested"');
      expect(out).toContain("42");
    } else if (c.variant === "resultNull") {
      if (!c.withLogs) expect(out).toBe("null");
    } else if (c.variant === "fallbackString") {
      expect(out.startsWith("raw ")).toBe(true);
    } else if (c.variant === "fallbackObject") {
      expect(out).toContain('"other"');
      expect(out).toContain("val");
    } else {
      expect(out.length).toBe(65_536);
      expect(out.endsWith("\n...[truncated by agy-client at 65536 chars]")).toBe(true);
    }
  }),
);

propTest(
  "truncateToolOutput preserves short text and truncates longer text to exactly the output cap with suffix",
  property(
    gen.record({
      len: gen.oneOf(
        gen.constantFrom(0, 1, 10, 5, 65_535, 65_536, 65_537, 70_000, 131_072),
        gen.int({ min: 0, max: 70_000 }),
      ),
      unit: gen.constantFrom("a", "é", "🚀"),
    }),
    ({ len, unit }) => {
      const text = unit.repeat(Math.ceil(len / unit.length)).slice(0, len);
      expect(text.length).toBe(len);
      const out = truncateToolOutput(text);
      if (len <= 65_536) {
        expect(out).toBe(text);
      } else {
        const suffix = "\n...[truncated by agy-client at 65536 chars]";
        expect(out.length).toBe(65_536);
        expect(out.endsWith(suffix)).toBe(true);
        expect(out.startsWith(text.slice(0, 65_536 - suffix.length))).toBe(true);
        expect(out).toBe(`${text.slice(0, 65_536 - suffix.length)}${suffix}`);
      }
    },
  ),
);

const pbtCappedStringGen = gen.oneOf(
  gen.constantFrom(
    "plain",
    'quote"back\\slash',
    "ghp_1234567890abcdef123456",
    "line1\nline2",
    "😀".repeat(2_000),
    "x".repeat(6_000),
  ),
  gen
    .tuple(gen.constantFrom("a", '"', "\\", "é", "🚀"), gen.int({ min: 1, max: 600 }))
    .map(([ch, count]) => ch.repeat(count)),
);

const pbtCappedPayloadGen = gen.oneOf(
  pbtCappedStringGen,
  gen.record({ text: pbtCappedStringGen, nested: gen.record({ value: pbtCappedStringGen }) }),
  gen.array(pbtCappedStringGen, { minLength: 0, maxLength: 4 }),
  gen.record({ a: pbtCappedStringGen, b: pbtCappedStringGen }),
);

propTest(
  "serializeCappedToolInput honors maxChars, yields valid JSON when maxChars >= 2, and scrubs secrets by default",
  property(
    gen.record({
      payload: pbtCappedPayloadGen,
      maxChars: gen.oneOf(
        gen.constantFrom(0, 1, 2, 8, 17, 18, 19, 31, 32, 33, 64, 100, 128, 255, 256, 512, 1024, 2048, 8192, 65_536),
        gen.int({ min: 0, max: 4_096 }),
      ),
      scrubMode: gen.constantFrom("default", "true", "false"),
    }),
    ({ payload, maxChars, scrubMode }) => {
      const max = Math.max(0, Math.trunc(maxChars));
      const options = { maxChars, ...(scrubMode === "default" ? {} : { scrub: scrubMode === "true" }) };
      const out = serializeCappedToolInput(payload, options);
      expect(typeof out).toBe("string");
      expect(out.length).toBeLessThanOrEqual(max);
      if (max >= 2) expect(() => JSON.parse(out)).not.toThrow();
      else expect(out).toBe("");
      const scrubEffective = scrubMode !== "false";
      if (scrubEffective) expect(out).not.toContain("ghp_1234567890abcdef123456");
      if (!scrubEffective && JSON.stringify(payload).length <= max) {
        expect(out).toBe(JSON.stringify(payload));
      }
      expect(serializeCappedToolInput(payload, options)).toBe(out);
    },
  ),
);
const jsonUsage = (group: string) =>
  JSON.stringify({
    command: {
      data: {
        groups: [
          {
            name: group,
            buckets: [{ name: "5 Hour Remaining", remaining_fraction: 0.75, reset_time: "2026-12-12T05:00:00Z" }],
          },
        ],
      },
    },
  });

describe("binary quota cache", () => {
  const safeQuotaEnv = { AGY_BIN: process.execPath };
  let prevAgyBin: string | undefined;
  beforeEach(() => {
    prevAgyBin = process.env.AGY_BIN;
    process.env.AGY_BIN = process.execPath;
    clearAgyQuotaCache();
  });
  afterEach(() => {
    clearAgyQuotaCache();
    if (prevAgyBin === undefined) delete process.env.AGY_BIN;
    else process.env.AGY_BIN = prevAgyBin;
  });

  test("caches successes and failures until TTL expiry and never caches AgyNotFoundError", async () => {
    let now = 1_000_000;
    let calls = 0;
    const base = { authMethod: "gemini-api-key", apiKey: "alpha-key", env: safeQuotaEnv, agyVersion: "1.6.0", cacheTtlMs: 1000, failureCacheTtlMs: 500, nowMs: () => now };
    const runner = async () => {
      calls += 1;
      return jsonUsage("Gemini");
    };
    const first = await fetchAgyQuotaStructured({ ...base, usageRunner: runner });
    expect(first.buckets).toEqual([{ group: "Gemini", window: "5 Hour", percentRemaining: 75, resetTimeIso: "2026-12-12T05:00:00.000Z" }]);
    expect(await fetchAgyQuotaStructured({ ...base, usageRunner: runner })).toBe(first);
    expect(calls).toBe(1);
    now += 1000;
    await fetchAgyQuotaStructured({ ...base, usageRunner: runner });
    expect(calls).toBe(2);

    clearAgyQuotaCache();
    let failCalls = 0;
    const failingRunner = async () => {
      failCalls += 1;
      throw new Error("RESOURCE_EXHAUSTED (code 429)");
    };
    const failBase = { ...base, apiKey: "beta-key", usageRunner: failingRunner };
    await expect(fetchAgyQuotaStructured(failBase)).rejects.toThrow("RESOURCE_EXHAUSTED (code 429)");
    await expect(fetchAgyQuotaStructured(failBase)).rejects.toThrow("RESOURCE_EXHAUSTED (code 429)");
    expect(failCalls).toBe(1);
    now += 500;
    await expect(fetchAgyQuotaStructured(failBase)).rejects.toThrow("RESOURCE_EXHAUSTED (code 429)");
    expect(failCalls).toBe(2);

    clearAgyQuotaCache();
    let notFoundCalls = 0;
    const notFoundRunner = async () => {
      notFoundCalls += 1;
      throw new AgyNotFoundError("agy");
    };
    const notFoundBase = { ...base, apiKey: "gamma-key", usageRunner: notFoundRunner };
    await expect(fetchAgyQuotaStructured(notFoundBase)).rejects.toBeInstanceOf(AgyNotFoundError);
    await expect(fetchAgyQuotaStructured(notFoundBase)).rejects.toBeInstanceOf(AgyNotFoundError);
    expect(notFoundCalls).toBe(2);
  });

  test("coalesces only requests with the same effective explicit API-key credential", async () => {
    let now = 2_000_000;
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    let coalescedCalls = 0;
    const coalescedRunner = async () => {
      coalescedCalls += 1;
      await gate;
      return jsonUsage("Gemini");
    };
    const coalescedBase = { authMethod: "gemini-api-key", apiKey: "alpha-key", env: safeQuotaEnv, agyVersion: "1.6.0", cacheTtlMs: 5000, nowMs: () => now, usageRunner: coalescedRunner };
    const p1 = fetchAgyQuotaStructured(coalescedBase);
    const p2 = fetchAgyQuotaStructured(coalescedBase);
    release();
    const [r1, r2] = await Promise.all([p1, p2]);
    expect(coalescedCalls).toBe(1);
    expect(r2).toBe(r1);

    clearAgyQuotaCache();
    let seq = 0;
    const isolatedRunner = async () => jsonUsage(`Gemini #${++seq}`);
    const isolatedBase = { ...coalescedBase, usageRunner: isolatedRunner };
    const authA = await fetchAgyQuotaStructured({ ...isolatedBase, apiKey: "alpha-key" });
    expect(await fetchAgyQuotaStructured({ ...isolatedBase, apiKey: "alpha-key" })).toBe(authA);
    const keyB = await fetchAgyQuotaStructured({ ...isolatedBase, apiKey: "beta-key" });
    expect(seq).toBe(2);
    expect(authA.buckets[0].group).toBe("Gemini #1");
    expect(keyB.buckets[0].group).toBe("Gemini #2");
    const lastSeen = (authMethod: string, apiKey: string) =>
      getLastSeenAgyQuota({ authMethod, apiKey, env: safeQuotaEnv, nowMs: now, maxAgeMs: 1000 })?.snapshot;
    expect(lastSeen("gemini-api-key", "alpha-key")).toBe(authA);
    expect(lastSeen("gemini-api-key", "beta-key")).toBe(keyB);
    expect(getLastSeenAgyQuota({ authMethod: "gemini-api-key", apiKeyFingerprint: "other-fp", env: safeQuotaEnv, nowMs: now, maxAgeMs: 1000 })).toBeUndefined();
    expect(getLastSeenAgyQuota({ authMethod: "gemini-api-key", env: safeQuotaEnv, nowMs: now, maxAgeMs: 1000 })).toBeUndefined();
  });

  test("does not cache, coalesce, or retain last-seen quota without an explicit API key", async () => {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => { release = resolve; });
    let calls = 0;
    const options: any = {
      authMethod: "oauth-personal",
      authIdentity: "connection-id-is-not-a-principal",
      cacheEnabled: true,
      cacheTtlMs: 5000,
      agyVersion: "1.6.0",
      usageRunner: async () => { calls += 1; await gate; return jsonUsage(`OAuth #${calls}`); },
    };
    const first = fetchAgyQuotaStructured(options);
    const second = fetchAgyQuotaStructured(options);
    expect(calls).toBe(2);
    release();
    const [firstResult, secondResult] = await Promise.all([first, second]);
    expect(firstResult).not.toBe(secondResult);
    expect(calls).toBe(2);
    await fetchAgyQuotaStructured(options);
    expect(calls).toBe(3);
    expect(getLastSeenAgyQuota({ authMethod: "oauth-personal" })).toBeUndefined();
    expect(getLastSeenAgyQuota({ authMethod: "oauth-personal", authIdentity: "connection-id-is-not-a-principal" } as any)).toBeUndefined();
  });

  test("does not key quota cache by an API key that the selected auth method does not inject", async () => {
    let calls = 0;
    const options = {
      authMethod: "oauth-personal",
      apiKey: "unused-by-oauth-method",
      cacheEnabled: true,
      env: safeQuotaEnv,
      agyVersion: "1.6.0",
      usageRunner: async () => jsonUsage(`OAuth method #${++calls}`),
    };
    const first = await fetchAgyQuotaStructured(options);
    const second = await fetchAgyQuotaStructured(options);
    expect(calls).toBe(2);
    expect(first).not.toBe(second);
    expect(getLastSeenAgyQuota({ authMethod: options.authMethod, apiKey: options.apiKey, env: safeQuotaEnv })).toBeUndefined();
  });

  test("refuses explicit-key quota fetches with conflicting Google credentials but preserves OAuth and Vertex paths", async () => {
    let calls = 0;
    const cleanEnv = { AGY_BIN: process.execPath };
    const keyOptions = {
      authMethod: "gemini-api-key",
      apiKey: "connected-test-credential",
      agyVersion: "1.6.0",
      env: cleanEnv,
      usageRunner: async () => jsonUsage(`Credential poll #${++calls}`),
    };
    for (const [name, fakeValue] of [
      ["GOOGLE_API_KEY", "mock-ambient-google-key"],
      ["GOOGLE_APPLICATION_CREDENTIALS", "C:\\mock\\credential-file.json"],
    ] as const) {
      const error = await fetchAgyQuotaStructured({ ...keyOptions, env: { ...cleanEnv, [name]: fakeValue } }).then(
        () => undefined,
        (err: unknown) => err,
      );
      expect(error).toBeInstanceOf(AgyQuotaCredentialConflictError);
      expect(error instanceof Error ? error.message : "").not.toContain(fakeValue);
      expect(calls).toBe(0);
      expect(getLastSeenAgyQuota({ authMethod: keyOptions.authMethod, apiKey: keyOptions.apiKey, env: { ...cleanEnv, [name]: fakeValue } })).toBeUndefined();
    }

    const keyPath = await fetchAgyQuotaStructured(keyOptions);
    expect(keyPath.buckets[0]?.group).toBe("Credential poll #1");
    expect(calls).toBe(1);

    const ambientKeyEnv = {
      ...cleanEnv,
      GEMINI_API_KEY: "mock-gemini-environment-key",
    };
    let ambientCalls = 0;
    for (const [name, fakeValue] of [
      ["GOOGLE_API_KEY", "mock-ambient-google-key"],
      ["GOOGLE_APPLICATION_CREDENTIALS", "C:\\mock\\credential-file.json"],
    ] as const) {
      const ambientConflict = await fetchAgyQuotaStructured({
        authMethod: "gemini-api-key",
        env: { ...ambientKeyEnv, [name]: fakeValue },
        agyVersion: "1.6.0",
        usageRunner: async () => { ambientCalls += 1; return jsonUsage("must not be fetched"); },
      }).then(
        () => undefined,
        (err: unknown) => err,
      );
      expect(ambientConflict).toBeInstanceOf(AgyQuotaCredentialConflictError);
      expect(ambientConflict instanceof Error ? ambientConflict.message : "").not.toContain("mock-gemini-environment-key");
      expect(ambientConflict instanceof Error ? ambientConflict.message : "").not.toContain(fakeValue);
      expect(ambientCalls).toBe(0);
    }

    const ambiguousEnv = {
      ...ambientKeyEnv,
      GOOGLE_API_KEY: "mock-ambient-google-key",
      GOOGLE_APPLICATION_CREDENTIALS: "C:\\mock\\credential-file.json",
    };

    const geminiEnvironmentOnly = await fetchAgyQuotaStructured({
      authMethod: "gemini-api-key",
      env: { ...cleanEnv, GEMINI_API_KEY: "mock-gemini-environment-key" },
      agyVersion: "1.6.0",
      usageRunner: async () => { ambientCalls += 1; return jsonUsage("Gemini environment path"); },
    });
    expect(geminiEnvironmentOnly.buckets[0]?.group).toBe("Gemini environment path");
    expect(ambientCalls).toBe(1);

    const oauth = await fetchAgyQuotaStructured({
      authMethod: "oauth-personal",
      env: ambiguousEnv,
      agyVersion: "1.6.0",
      usageRunner: async () => jsonUsage("OAuth path"),
    });
    const vertex = await fetchAgyQuotaStructured({
      authMethod: "agent-platform",
      env: ambiguousEnv,
      agyVersion: "1.6.0",
      usageRunner: async () => jsonUsage("Vertex path"),
    });
    expect(oauth.buckets[0]?.group).toBe("OAuth path");
    expect(vertex.buckets[0]?.group).toBe("Vertex path");
    expect(calls).toBe(1);
    expect(ambientCalls).toBe(1);
    clearAgyQuotaCache();
  });

  test("clearing quota caches prevents an older in-flight result from repopulating last-seen data", async () => {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => { release = resolve; });
    let calls = 0;
    const options = {
      authMethod: "gemini-api-key",
      apiKey: "key-that-is-being-switched",
      env: safeQuotaEnv,
      agyVersion: "1.6.0",
      usageRunner: async () => { calls += 1; await gate; return jsonUsage("Old credential"); },
    };
    const pending = fetchAgyQuotaStructured(options);
    expect(calls).toBe(1);
    clearAgyQuotaCache();
    release();
    await pending;
    expect(getLastSeenAgyQuota({ authMethod: options.authMethod, apiKey: options.apiKey, env: safeQuotaEnv })).toBeUndefined();
    await fetchAgyQuotaStructured({ ...options, usageRunner: async () => { calls += 1; return jsonUsage("Current credential"); } });
    expect(calls).toBe(2);
  });

  test("falls back from --json to plain TSV on unsupported flag errors", async () => {
    const calls: string[][] = [];
    const usageRunner = async (args: readonly string[]) => {
      calls.push([...args]);
      if (args.includes("--json")) throw new Error("unknown flag: --json");
      return "Gemini\t5 Hour Remaining\t42\t2026-12-12T05:00:00Z\n";
    };
    const snapshot = await fetchAgyQuotaStructured({ authMethod: "oauth-personal", agyVersion: "1.6.0", cacheTtlMs: 0, nowMs: () => 1_000, usageRunner });
    expect(calls).toEqual([["usage", "--json"], ["usage"]]);
    expect(snapshot.buckets).toEqual([{ group: "Gemini", window: "5 Hour", percentRemaining: 42, resetTimeIso: "2026-12-12T05:00:00.000Z" }]);
  });

  test("getLastSeenAgyQuota honors maxAgeMs and evicts stale entries", async () => {
    const now = 3_000_000;
    await fetchAgyQuotaStructured({ authMethod: "gemini-api-key", apiKey: "alpha-key", env: safeQuotaEnv, agyVersion: "1.6.0", usageRunner: async () => jsonUsage("Gemini"), nowMs: () => now });
    const fresh = getLastSeenAgyQuota({ authMethod: "gemini-api-key", apiKey: "alpha-key", env: safeQuotaEnv, nowMs: now + 1000, maxAgeMs: 1000 });
    expect(fresh?.fetchedAtMs).toBe(now);
    expect(fresh?.ageMs).toBe(1000);
    expect(getLastSeenAgyQuota({ authMethod: "gemini-api-key", apiKey: "alpha-key", env: safeQuotaEnv, nowMs: now + 1001, maxAgeMs: 1000 })).toBeUndefined();
    expect(getLastSeenAgyQuota({ authMethod: "gemini-api-key", apiKey: "alpha-key", env: safeQuotaEnv, nowMs: now + 500, maxAgeMs: 1000 })).toBeUndefined();
  });
});

describe("quota bridge standalone scenarios", () => {
  const TOKEN = "q".repeat(40);

  test("fixed port fallback reports the requested port and binds an ephemeral port", async () => {
    const blocker = net.createServer();
    await new Promise<void>((resolve, reject) => {
      blocker.once("error", reject);
      blocker.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = blocker.address();
    const blockedPort = typeof addr === "object" && addr ? addr.port : 0;
    let handle: AgyQuotaBridgeHandle | undefined;
    try {
      handle = await startAgyQuotaBridge({
        getAgyVersion: () => "1.6.0",
        getQuotaPauseReason: () => undefined,
        token: TOKEN,
        port: blockedPort,
        cwd: path.join(os.tmpdir(), "__agy_quota_bridge_fixed_fallback_missing__"),
        timeoutMs: 200,
      });
      expect(handle.requestedPort).toBe(blockedPort);
      expect(handle.port).not.toBe(blockedPort);
      expect(handle.port).toBeGreaterThan(0);
      expect(handle.active).toBe(true);
      expect(handle.url).toBe(`http://127.0.0.1:${handle.port}/quota`);
    } finally {
      if (handle) await handle.close().catch(() => {});
      await new Promise<void>((resolve) => blocker.close(() => resolve()));
    }
  });

  test("success path returns quota-v1 and suppresses onQuotaFetched after close", async () => {
    await withTempDir("agy-quota-bridge-success-", async (tempDir) => {
      const markerPath = path.join(tempDir, "started");
      const delayPath = path.join(tempDir, "delay");
      const usageScript = [
        'const fs = require("node:fs");',
        'const path = require("node:path");',
        'const dir = process.cwd();',
        'fs.writeFileSync(path.join(dir, "started"), "1");',
        'let delay = 0;',
        'try { delay = Number(fs.readFileSync(path.join(dir, "delay"), "utf8").trim() || "0"); } catch {}',
        'const payload = JSON.stringify({ command: { data: { groups: [{ name: "Gemini", buckets: [{ name: "5 Hour Remaining", remaining_fraction: 0.75, reset_time: "2026-12-12T05:00:00Z" }] }] } } });',
        'setTimeout(() => { process.stdout.write(payload); process.exit(0); }, Number.isFinite(delay) ? delay : 0);',
      ].join("\n");
      fs.writeFileSync(path.join(tempDir, "usage"), usageScript, "utf8");
      fs.writeFileSync(delayPath, "0", "utf8");
      const prevAgyBin = process.env.AGY_BIN;
      let successHandle: AgyQuotaBridgeHandle | undefined;
      let activeCallbacks = 0;
      let afterCloseCallbacks = 0;
      let totalCallbacks = 0;
      let lastEntries: readonly unknown[] = [];
      try {
        clearAgyQuotaCache();
        process.env.AGY_BIN = process.execPath;
        successHandle = await startAgyQuotaBridge({
          getAgyVersion: () => "1.6.0",
          getAuthMethod: () => "gemini-api-key",
          resolveAuth: async () => ({ authMethod: "gemini-api-key", apiKey: "tear-success-key" }),
          getQuotaPauseReason: () => undefined,
          onQuotaFetched: (payload) => {
            totalCallbacks += 1;
            if (successHandle?.active) {
              activeCallbacks += 1;
              lastEntries = payload.entries;
            } else {
              afterCloseCallbacks += 1;
            }
          },
          cwd: tempDir,
          token: TOKEN,
          port: 0,
          timeoutMs: 1500,
          cacheTtlMs: 0,
        });
        const res = await fetch(successHandle.url, { headers: { Authorization: `Bearer ${TOKEN}` } });
        const body = (await res.json().catch(() => undefined)) as any;
        await new Promise<void>((resolve) => setImmediate(resolve));
        expect(res.status).toBe(200);
        expect(body?.version).toBe("quota-v1");
        expect(body?.entries).toHaveLength(1);
        expect(body.entries[0]?.percentRemaining).toBe(75);
        expect({ activeCallbacks, totalCallbacks, lastEntries: lastEntries.length, afterCloseCallbacks }).toEqual({
          activeCallbacks: 1,
          totalCallbacks: 1,
          lastEntries: 1,
          afterCloseCallbacks: 0,
        });

        fs.writeFileSync(delayPath, "180", "utf8");
        fs.rmSync(markerPath, { force: true });
        const lateFetch = fetch(successHandle.url, { headers: { Authorization: `Bearer ${TOKEN}` } }).catch(() => undefined);
        const deadline = Date.now() + 2000;
        let started = false;
        while (Date.now() < deadline) {
          if (fs.existsSync(markerPath)) {
            started = true;
            break;
          }
          await new Promise<void>((resolve) => setTimeout(resolve, 5));
        }
        expect(started).toBe(true);
        await successHandle.close();
        await lateFetch;
        await new Promise<void>((resolve) => setTimeout(resolve, 260));
        expect({ activeCallbacks, totalCallbacks, afterCloseCallbacks }).toEqual({
          activeCallbacks: 1,
          totalCallbacks: 1,
          afterCloseCallbacks: 0,
        });
        expect(successHandle.active).toBe(false);
      } finally {
        if (successHandle) await successHandle.close().catch(() => {});
        if (prevAgyBin === undefined) delete process.env.AGY_BIN;
        else process.env.AGY_BIN = prevAgyBin;
        clearAgyQuotaCache();
      }
    });
  });
});
