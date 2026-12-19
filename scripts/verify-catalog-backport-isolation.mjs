// Windows-only synthetic rollout test. The caller supplies an already unpacked
// test bundle, a copy of the baseline package, and the fake ACP executable.
// It never sends a model prompt and only terminates the server PIDs it starts.
import fs from "node:fs";
import path from "node:path";
import net from "node:net";
import crypto from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { pathToFileURL } from "node:url";
import { DatabaseSync } from "node:sqlite";

const [rootArg, cliArg] = process.argv.slice(2);
if (process.platform !== "win32" || !rootArg || !cliArg) throw new Error("Usage on Windows: node verify-catalog-backport-isolation.mjs <new-test-root> <opencode-cli>");
const root = path.resolve(rootArg), cli = path.resolve(cliArg), profile = path.join(root, "profile"), workspace = path.join(root, "workspace");
const baseline = path.join(root, "baseline/node_modules/opencode-agy-client"), candidate = path.join(root, "node_modules/opencode-agy-client"), fake = path.join(root, "fake-agy.exe");
if (fs.existsSync(profile) || fs.existsSync(workspace) || !fs.existsSync(path.join(root, "manifest.json")) ||
    !fs.existsSync(path.join(baseline, "package.json")) || !fs.existsSync(path.join(candidate, "package.json")) || !fs.existsSync(fake)) {
  throw new Error("Expected an unpacked synthetic bundle, baseline and fake ACP in a root without an existing profile/workspace.");
}
for (const dir of ["config/opencode", "data", "cache", "state", "home", "appdata", "localappdata", "temp"]) fs.mkdirSync(path.join(profile, dir), { recursive: true });
fs.mkdirSync(workspace);
const config = path.join(profile, "config/opencode/opencode.json");
const envFor = (password) => ({
  SystemRoot: process.env.SystemRoot, WINDIR: process.env.WINDIR, PATH: process.env.PATH,
  PATHEXT: process.env.PATHEXT, COMSPEC: process.env.COMSPEC,
  HOME: path.join(profile, "home"), USERPROFILE: path.join(profile, "home"),
  APPDATA: path.join(profile, "appdata"), LOCALAPPDATA: path.join(profile, "localappdata"),
  TEMP: path.join(profile, "temp"), TMP: path.join(profile, "temp"),
  XDG_CONFIG_HOME: path.join(profile, "config"), XDG_DATA_HOME: path.join(profile, "data"),
  XDG_CACHE_HOME: path.join(profile, "cache"), XDG_STATE_HOME: path.join(profile, "state"),
  DO_NOT_TRACK: "1", OPENCODE_DISABLE_AUTOUPDATE: "true", OPENCODE_PASSWORD: password,
  AGY_BIN: fake, ANTIGRAVITY_ACP_AUTH_METHOD: "oauth-personal",
});
const debug = spawnSync(cli, ["debug", "paths"], { cwd: workspace, env: envFor("isolated"), encoding: "utf8", timeout: 20_000 });
fs.writeFileSync(path.join(root, "debug-paths.log"), debug.stdout ?? "");
if (debug.status !== 0 || !(debug.stdout ?? "").trim().split(/\r?\n/).every((line) => line.toLowerCase().includes(root.toLowerCase()))) {
  throw new Error("OpenCode paths did not all resolve inside the test root.");
}
const evidence = { synthetic: true, modelPromptSent: false, pathsAllIsolated: true, phases: {} };
let sessionID;
const freePort = () => new Promise((resolve, reject) => {
  const server = net.createServer();
  server.on("error", reject);
  server.listen(0, "127.0.0.1", () => { const port = server.address().port; server.close(() => resolve(port)); });
});
async function run(label, packageDir, requireHelium) {
  fs.writeFileSync(config, JSON.stringify({ plugins: [{ package: pathToFileURL(packageDir).href, options: {
    authMethod: "oauth-personal", mcpForward: { enabled: false }, codeMode: { enabled: false },
    skills: false, worktrees: false, quotaBridge: { enabled: false },
  } }] }, null, 2));
  const password = crypto.randomBytes(24).toString("hex"), port = await freePort();
  const child = spawn(cli, ["serve", "--hostname", "127.0.0.1", "--port", String(port)], {
    cwd: workspace, env: envFor(password), stdio: ["ignore", "pipe", "pipe"], windowsHide: true,
  });
  const state = { pid: child.pid, loaded: false, models: [] };
  let logs = "";
  child.stdout.on("data", (x) => { logs += x; });
  child.stderr.on("data", (x) => { logs += x; });
  const authorization = `Basic ${Buffer.from(`opencode:${password}`).toString("base64")}`;
  async function request(route, method = "GET", body) {
    const url = new URL(route, `http://127.0.0.1:${port}`);
    url.searchParams.set("location[directory]", workspace);
    const response = await fetch(url, { method, headers: { Authorization: authorization, "Content-Type": "application/json", Connection: "close" },
      ...(body ? { body: JSON.stringify(body) } : {}), signal: AbortSignal.timeout(3000) });
    const text = await response.text();
    let json;
    try { json = JSON.parse(text); } catch {}
    return { status: response.status, json };
  }
  try {
    for (let attempt = 0; attempt < 120; attempt++) {
      if (child.exitCode !== null) break;
      try {
        const plugins = await request("/api/plugin");
        const plugin = plugins.json?.data?.find((x) => x.id === "opencode-agy-client");
        if (plugin) { state.loaded = plugin.state?.status === "active"; state.pluginPath = plugin.source?.path; }
        const models = await request("/api/model");
        state.models = (models.json?.data ?? []).filter((x) => x.providerID === "agy-client")
          .map((x) => ({ id: x.id, variants: (x.variants ?? []).map((v) => v.id) }));
        if (state.loaded && state.models.length && (!requireHelium || state.models.some((m) => m.id === "gemini-helium"))) break;
      } catch {}
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
    if (!state.loaded || !state.models.length) throw new Error(`Plugin or models unavailable in ${label}.`);
    if (label === "bootstrap") {
      const created = await request("/api/session", "POST", { title: "synthetic-bundle-rollback" });
      sessionID = created.json?.data?.id;
      state.sessionCreated = created.status === 200 && Boolean(sessionID);
      if (!state.sessionCreated) throw new Error("Synthetic session creation failed.");
    } else {
      const session = await request(`/api/session/${encodeURIComponent(sessionID)}`);
      state.sessionGetStatus = session.status;
      state.sessionTitle = session.json?.data?.title;
      state.sessionModel = session.json?.data?.model;
      if (session.status !== 200 || state.sessionTitle !== "synthetic-bundle-rollback") throw new Error(`Synthetic session missing in ${label}.`);
      if (label === "bundle") {
        const selection = await request(`/api/session/${encodeURIComponent(sessionID)}/model`, "POST",
          { model: { providerID: "agy-client", id: "gemini-helium", variant: "low" } });
        state.selectStatus = selection.status;
        const after = await request(`/api/session/${encodeURIComponent(sessionID)}`);
        state.sessionModel = after.json?.data?.model;
        if (selection.status !== 204 || state.sessionModel?.id !== "gemini-helium" || state.sessionModel?.variant !== "low") throw new Error("Synthetic model selection failed.");
      }
    }
    return state;
  } finally {
    if (child.pid && child.exitCode === null) spawnSync("taskkill", ["/PID", String(child.pid), "/T", "/F"], { windowsHide: true });
    child.stdout?.destroy();
    child.stderr?.destroy();
    child.unref?.();
    fs.writeFileSync(path.join(root, `rollout-${label}.log`), logs);
  }
}

evidence.phases.bootstrap = await run("bootstrap", baseline, true);
const db = new DatabaseSync(path.join(profile, "data/opencode/opencode.db"));
const key = "plugin:006f00700065006e0063006f00640065002d006100670079002d0063006c00690065006e0074:opencode-agy-client:catalog:v1";
const row = db.prepare("select value from kv where key=?").get(key);
if (!row) throw new Error("Synthetic catalog is missing.");
const neon = JSON.parse(row.value).models.find((x) => x.id === "gemini-4-neon");
if (!neon) throw new Error("Synthetic baseline model is missing.");
db.prepare("update kv set value=?,time_updated=? where key=?")
  .run(JSON.stringify({ version: 1, models: [neon], probed: {}, contextLimits: {} }), Date.now(), key);
db.close();
evidence.phases.baseline = await run("baseline", baseline, false);
evidence.phases.bundle = await run("bundle", candidate, true);
evidence.phases.rollback = await run("rollback", baseline, true);
if (evidence.phases.baseline.models.some((m) => m.id === "gemini-helium") ||
    evidence.phases.bundle.models.find((m) => m.id === "gemini-helium")?.variants.join(",") !== "low,medium,high,xhigh" ||
    evidence.phases.rollback.sessionModel?.id !== "gemini-helium") throw new Error("Rollout or rollback assertion failed.");
fs.writeFileSync(path.join(root, "rollout-evidence.json"), JSON.stringify(evidence, null, 2));
console.log(JSON.stringify(evidence, null, 2));
