import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scrubSecrets } from "./binary.js";
import { isPathInsideRoot, isSensitiveRelativePath, isSensitiveResource } from "./security.mjs";
import { WORKTREE_TOOL_CREATE, WORKTREE_TOOL_LIST, WORKTREE_TOOL_REMOVE, WORKTREE_TOOL_SESSION_MOVE } from "./worktree-bridge.js";

const PLUGIN_MCP_HASH_SUFFIX_RE =
  /^((?:mcp_)?(?:code|opencode[-_]code[-_]mode|opencode[-_]skill|opencode[-_]worktree|opencode[-_]subagent|opencode[-_]delegate))_[0-9a-f]{8}(?=$|[_:/])/i;

/** Strips Antigravity's `_<8-hex>` disambiguation suffix from plugin-owned MCP server/tool names. */
export function canonicalizePluginMcpToolName(name: string): string {
  const trimmed = name.trim();
  return trimmed ? trimmed.replace(PLUGIN_MCP_HASH_SUFFIX_RE, "$1") : "";
}

export const isCodeModeToolName = (name: string): boolean =>
  /^(?:(?:mcp_)?code_execute|(?:mcp_)?opencode[-_]code[-_]mode(?:[_-]execute)?|(?:antigravity\.)?opencode[_-]execute)$/i.test(
    canonicalizePluginMcpToolName(name),
  );

type WorktreeToolKind = "list" | "create" | "remove" | "session_move";

const WORKTREE_KIND_SUFFIXES: ReadonlyArray<readonly [string, WorktreeToolKind]> = [
  [`_${WORKTREE_TOOL_SESSION_MOVE}`, "session_move"],
  [`_${WORKTREE_TOOL_LIST}`, "list"],
  [`_${WORKTREE_TOOL_CREATE}`, "create"],
  [`_${WORKTREE_TOOL_REMOVE}`, "remove"],
];

/** Resolves the `opencode-worktree` tool behind an ACP or MCP tool name. */
export function resolveWorktreeToolKind(name: string): WorktreeToolKind | undefined {
  const lower = name.trim().toLowerCase();
  return WORKTREE_KIND_SUFFIXES.find(([suffix]) => lower.endsWith(suffix))?.[1];
}

/** Resolves a permission resource path against a session directory, expanding `~`. */
export function resolvePermissionDirectory(raw: string, cwd: string): string {
  if (raw === "~") return os.homedir();
  if (raw.startsWith("~/") || raw.startsWith("~\\")) return path.join(os.homedir(), raw.slice(2));
  return path.isAbsolute(raw) ? path.resolve(raw) : path.resolve(cwd, raw);
}

const SHELL_COMMAND_ARITY: Readonly<Record<string, number>> = Object.fromEntries([
  ...[
    "git", "npm", "pnpm", "yarn", "bun", "cargo", "rustup", "go", "deno", "uv", "pip", "pip3", "poetry", "pdm", "rye",
    "conda", "docker", "podman", "kubectl", "helm", "gh", "glab", "dotnet", "terraform", "tofu", "aws", "gcloud", "az",
    "fly", "flyctl", "wrangler", "supabase", "vercel", "prisma", "nx", "turbo", "brew", "winget", "scoop", "choco",
    "composer", "bundle", "mix", "swift", "gradle", "mvn", "opencode", "tear",
  ].map((k) => [k, 2] as const),
  ...[
    "npm run", "pnpm run", "yarn run", "bun run", "docker compose", "podman compose", "git worktree", "git stash",
    "git submodule", "git remote", "cargo nextest", "go tool", "uv pip", "uv tool", "gh pr", "gh issue", "gh run",
    "gh workflow", "gh repo", "gh release", "kubectl config", "terraform state", "terraform workspace", "aws s3", "gcloud config",
  ].map((k) => [k, 3] as const),
]);

const UNSAFE_SHELL_SAVE_COMMANDS = new Set([
  "sh", "bash", "zsh", "fish", "dash", "ksh", "csh", "tcsh", "ash", "cmd", "powershell", "pwsh", "wsl",
  "env", "sudo", "su", "doas", "runas", "exec", "eval", "source", "xargs", "nohup", "timeout", "watch", "time", "nice", "ionice", "chroot", "strace", "ltrace",
  "node", "python", "python3", "py", "ruby", "perl", "php", "lua", "awk", "gawk", "sed", "npx", "pnpx", "bunx", "uvx", "pipx", "agy", "antigravity",
  "rm", "rmdir", "rd", "del", "erase", "mv", "move", "dd", "mkfs", "fdisk", "parted", "mount", "umount", "chmod", "chown", "chgrp", "icacls", "takeown", "attrib",
  "kill", "pkill", "killall", "taskkill", "shutdown", "reboot", "halt", "poweroff", "reg", "regedit", "setx", "net", "netsh", "sc", "schtasks", "crontab", "at",
  "systemctl", "service", "launchctl", "diskpart", "format", "cipher", "find", "tar", "zip", "unzip", "7z",
  "remove-item", "ri", "move-item", "mi", "invoke-expression", "iex", "invoke-command", "icm", "invoke-webrequest", "iwr", "invoke-restmethod", "irm",
  "start-process", "saps", "stop-process", "spps", "set-content", "clear-content", "clc", "set-executionpolicy", "new-service", "remove-service",
  "curl", "wget", "ssh", "scp", "sftp", "rsync", "nc", "ncat", "netcat", "telnet", "ftp", "socat", "openssl", "gpg", "ssh-keygen", "ssh-add",
]);

const UNSAFE_SHELL_SAVE_SUBCOMMANDS = new Set([
  "git push", "git reset", "git clean", "git config", "git rm", "git filter-branch", "git filter-repo",
  "git worktree remove", "git worktree prune", "git remote add", "git remote set-url", "git remote remove",
  "npm exec", "npm publish", "npm unpublish", "npm login", "npm adduser", "npm token", "npm config",
  "pnpm dlx", "pnpm exec", "pnpm publish", "pnpm config", "yarn dlx", "yarn exec", "yarn publish", "yarn config",
  "bun x", "bun exec", "bun eval", "bun publish", "deno eval", "deno run", "uv run", "uv tool run",
  "docker run", "docker exec", "docker rm", "docker rmi", "docker system", "docker login", "docker push",
  "podman run", "podman exec", "podman rm", "podman rmi", "podman system", "podman login", "podman push",
  "kubectl exec", "kubectl delete", "kubectl apply", "kubectl edit", "kubectl patch", "kubectl cp", "kubectl auth",
  "terraform apply", "terraform destroy", "tofu apply", "tofu destroy",
  "gh auth", "gh secret", "gh api", "gh repo delete", "cargo publish", "cargo login",
]);

const SHELL_COMMAND_NAME_RE = /^[A-Za-z][A-Za-z0-9._-]*$/;
const SHELL_SUBCOMMAND_TOKEN_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]*$/;
const SHELL_DANGEROUS_FLAG_RE = /^(?:--exec(?:=|$)|--upload-pack(?:=|$)|--receive-pack(?:=|$)|--pre(?:=|$)|--checkpoint-action(?:=|$)|--config(?:=|$))/i;
export const PARENT_TRAVERSAL_RE = /(?:^|[\\/])\.\.(?:$|[\\/])/;
const WIN_ENV_EXPANSION_RE = /%[A-Za-z_][A-Za-z0-9_]+%/;
const UNIX_ABS_ROOT_RE = /^\/(?:etc|tmp|var|usr|home|root|proc|sys|opt|dev|users|library|system)(?:\/|$)/i;

function isOutsideOrSensitiveRoot(resolvedRoot: string, resolvedCandidate: string): boolean {
  if (!isPathInsideRoot(resolvedRoot, resolvedCandidate)) return true;
  const rel = path.relative(resolvedRoot, resolvedCandidate);
  return Boolean(rel) && isSensitiveRelativePath(rel, { blockGitDir: true });
}

export function isUnsafeWorkspacePath(rawPath: string, resolvedSessionCwd: string): boolean {
  return isOutsideOrSensitiveRoot(resolvedSessionCwd, resolvePermissionDirectory(rawPath, resolvedSessionCwd));
}

function isExternalOrUnsafeShellPathToken(raw: string, cwd?: string): boolean {
  const cleaned = raw.replace(/^["']+|[",;']+$/g, "");
  if (!cleaned) return false;
  if (PARENT_TRAVERSAL_RE.test(cleaned) || cleaned === "~" || cleaned.startsWith("~/") || cleaned.startsWith("~\\") || /^\\\\/.test(cleaned)) return true;
  const isWinDrive = /^[A-Za-z]:[\\/]/.test(cleaned);
  const isPosixAbs = cleaned.startsWith("/") && (process.platform !== "win32" || cleaned.indexOf("/", 1) !== -1 || UNIX_ABS_ROOT_RE.test(cleaned));
  if (isWinDrive || isPosixAbs) {
    return !cwd || isOutsideOrSensitiveRoot(path.resolve(cwd), isWinDrive ? path.win32.resolve(cleaned) : path.resolve(cleaned));
  }
  return isSensitiveResource(cleaned);
}

function tokenizeCleanShellCommand(trimmed: string): string[] | undefined {
  const tokens: string[] = [];
  let current = "", inToken = false, quote: '"' | "'" | undefined;
  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    if (ch === "`") return undefined;
    if (quote === "'") { if (ch === "'") quote = undefined; else current += ch; continue; }
    if (quote === '"') {
      if (ch === "\\" && i + 1 < trimmed.length && ['"', "\\", "$", "`"].includes(trimmed[i + 1])) { current += trimmed[++i]; continue; }
      if (ch === "$" && /[({A-Za-z_@*#!?$0-9-]/.test(trimmed[i + 1] ?? "")) return undefined;
      if (ch === '"') quote = undefined; else current += ch;
      continue;
    }
    if (/[;&|<>(){}$]/.test(ch) || (ch === "#" && !inToken)) return undefined;
    if (ch === '"' || ch === "'") { quote = ch; inToken = true; }
    else if (ch === " " || ch === "\t") { if (inToken) { tokens.push(current); current = ""; inToken = false; } }
    else { current += ch; inToken = true; }
  }
  if (quote !== undefined) return undefined;
  if (inToken) tokens.push(current);
  return tokens.length > 0 ? tokens : undefined;
}

/** Derives an OpenCode `save` command-prefix pattern (e.g. `"git status *"`) for a single, clean ACP `shell` command. */
export function deriveSafeShellSavePattern(command: string, cwd?: string): string | undefined {
  const trimmed = command.trim();
  if (!trimmed || trimmed.length > 4096 || /[\x00-\x08\x0a-\x1f\x7f]/.test(trimmed) || scrubSecrets(trimmed) !== trimmed || WIN_ENV_EXPANSION_RE.test(trimmed)) return undefined;
  const tokens = tokenizeCleanShellCommand(trimmed);
  if (!tokens) return undefined;
  for (const token of tokens) {
    if (SHELL_DANGEROUS_FLAG_RE.test(token) || isExternalOrUnsafeShellPathToken(token, cwd)) return undefined;
    const eq = token.indexOf("=");
    if (eq > 0 && eq < token.length - 1 && isExternalOrUnsafeShellPathToken(token.slice(eq + 1), cwd)) return undefined;
  }
  const cmd0 = tokens[0];
  if (!SHELL_COMMAND_NAME_RE.test(cmd0)) return undefined;
  const cmd0Key = cmd0.toLowerCase().replace(/\.(?:exe|cmd|bat)$/i, "");
  const cmd0Base = cmd0Key.replace(/\d+(?:\.\d+)*$/, "");
  if (UNSAFE_SHELL_SAVE_COMMANDS.has(cmd0Key) || (cmd0Base && cmd0Base !== cmd0Key && UNSAFE_SHELL_SAVE_COMMANDS.has(cmd0Base))) return undefined;

  const lowerTokens = [cmd0Key, ...tokens.slice(1).map((t) => t.toLowerCase())];
  const arity = (lowerTokens.length >= 2 ? SHELL_COMMAND_ARITY[lowerTokens.slice(0, 2).join(" ")] : undefined) ?? SHELL_COMMAND_ARITY[cmd0Key] ?? 1;
  if (tokens.length < arity) return undefined;
  for (let i = 1; i < arity; i += 1) if (!SHELL_SUBCOMMAND_TOKEN_RE.test(tokens[i])) return undefined;
  for (let len = 2; len <= Math.min(3, tokens.length); len += 1) {
    if (UNSAFE_SHELL_SAVE_SUBCOMMANDS.has(lowerTokens.slice(0, len).join(" "))) return undefined;
  }
  const prefix = tokens.slice(0, arity).join(" ");
  return !prefix || /[*?[\]]/.test(prefix) ? undefined : `${prefix} *`;
}

export type PermissionRejectionKind = "blocked" | "corrected" | "declined" | "unknown";
export interface ClassifiedPermissionRejection { readonly kind: PermissionRejectionKind; readonly message?: string; }
export interface RecordedPermissionDenial {
  readonly kind: PermissionRejectionKind;
  readonly action: string;
  readonly tool: string;
  readonly resource?: string;
  readonly agent?: string;
  readonly message?: string;
  readonly fingerprint?: string;
}

export const MAX_DISTINCT_PERMISSION_CONTINUES_PER_TURN = 3;
export const MAX_TOTAL_PERMISSION_CONTINUES_PER_TURN = 6;
export const PERMISSION_CONTINUE_PREFIX = "[OpenCode permission notice]";

export interface DeniedTargetEntry {
  readonly canonicalTarget: string;
  readonly action: string;
  readonly tool: string;
  readonly summary: string;
  readonly isMutating: boolean;
}

const MUTATING_FILE_ACTIONS = new Set(["edit", "write", "delete", "move"]);
const READ_ACTIONS = new Set(["read", "list", "search", "grep", "glob"]);
const DIRECTORY_SEARCH_ACTIONS = new Set(["list", "search", "grep", "glob"]);
// Intentionally excludes execution-context fields ("Cwd", "cwd") so denying a shell
// command does not poison the entire workspace directory for unrelated edits.
const PATH_INPUT_KEYS = ["path", "filePath", "file_path", "targetPath", "target_path", "source", "destination", "dest", "src", "file", "dir", "directory"] as const;
const SHELL_STOP_WORDS = new Set(["echo", "printf", "true", "false", "cd", "pushd", "popd", "set-location", "sl", "export", "set", "env"]);
const DENIAL_STOP_TEXT_RE = /(?:cannot|can't|unable to|won't|will not|stopped|stopping|halted|aborting)\s+(?:proceed|continue|complete|finish|go on|read|write|edit|run)|(?:permission|access|read|write|edit|command|tool).{0,40}(?:denied|rejected|refused|blocked)|(?:拒否|不許可|ブロック).{0,24}(?:ため|ので|により|され)|(?:続行|継続|実行|完了)(?:できません|できない|不可|を停止|を中止)|作業を停止/i;

export function isMutatingPermissionAction(action: string): boolean {
  const norm = action.trim().toLowerCase();
  return MUTATING_FILE_ACTIONS.has(norm) || norm === "shell" || norm === "execute";
}

export function isDenialStopText(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed) return false;
  return DENIAL_STOP_TEXT_RE.test(trimmed);
}

function isSameOrChildPathKey(candidate: string, denied: string): boolean {
  if (candidate === denied) return true;
  if (!candidate.startsWith("path:") || !denied.startsWith("path:")) return false;
  const prefix = denied.endsWith("/") ? denied : `${denied}/`;
  return candidate.startsWith(prefix);
}

function realpathNearestExistingAncestor(resolved: string): string {
  const tail: string[] = [];
  let current = resolved;
  for (;;) {
    try {
      if (fs.existsSync(current)) {
        const real = fs.realpathSync(current);
        return tail.length > 0 ? path.join(real, ...tail.reverse()) : real;
      }
    } catch {
      // Stop walking if realpath fails due to permission or OS error.
      return resolved;
    }
    const parent = path.dirname(current);
    if (parent === current) return resolved;
    tail.push(path.basename(current));
    current = parent;
  }
}

/** Normalizes a file path or URL into a canonical comparison key for cross-tool denial dedup. */
export function canonicalizeTargetForDenial(raw: string, cwd: string): string | undefined {
  const trimmed = raw.trim().replace(/^["']+|["']+$/g, "");
  if (!trimmed || trimmed.length > 1024 || /[*?[\]\x00-\x1f\x7f]/.test(trimmed)) return undefined;
  if (/^https?:\/\//i.test(trimmed) || /^ftp:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      const pathname = parsed.pathname.length > 1 ? parsed.pathname.replace(/\/+$/, "") : parsed.pathname;
      return `url:${parsed.protocol.toLowerCase()}//${parsed.host.toLowerCase()}${pathname}${parsed.search}`;
    } catch {
      return undefined;
    }
  }
  if (/^[A-Za-z]:[\\/]/.test(trimmed) || trimmed.startsWith("/") || trimmed.startsWith("./") || trimmed.startsWith(".\\") || trimmed.startsWith("~/") || trimmed.startsWith("~\\") || trimmed.includes("/") || trimmed.includes("\\")) {
    const resolved = realpathNearestExistingAncestor(resolvePermissionDirectory(trimmed, cwd));
    const normalized = resolved.replace(/\\/g, "/");
    return `path:${process.platform === "win32" ? normalized.toLowerCase() : normalized}`;
  }
  if (/^[A-Za-z0-9._-]+\.[A-Za-z0-9_-]+$/.test(trimmed)) {
    const resolved = realpathNearestExistingAncestor(resolvePermissionDirectory(trimmed, cwd));
    const normalized = resolved.replace(/\\/g, "/");
    return `path:${process.platform === "win32" ? normalized.toLowerCase() : normalized}`;
  }
  return undefined;
}

function stripShellTokenPunctuation(rawToken: string): string[] {
  const out: string[] = [];
  const trimmed = rawToken.trim();
  if (!trimmed) return out;
  // Handle no-space redirections like `echo x>secret/key.txt`, `cat<secret.txt`, `cmd 2>>err.log`.
  const redirParts = trimmed.split(/(?:2>>|2>|>>|>|<)/);
  const candidates = redirParts.length > 1 ? redirParts.slice(1) : [trimmed];
  for (const part of candidates) {
    const unquoted = part.replace(/^["'(]+|["',;)]+$/g, "");
    if (!unquoted) continue;
    // Handle `--file=path`, `--path=path`, `-o=path` style flags.
    const eqIdx = unquoted.indexOf("=");
    if (eqIdx > 0 && unquoted.startsWith("-") && eqIdx < unquoted.length - 1) {
      out.push(unquoted.slice(eqIdx + 1).replace(/^["']+|["']+$/g, ""));
    } else {
      out.push(unquoted);
    }
  }
  return out;
}

function extractShellTargetPaths(command: string, baseCwd: string): string[] {
  const results = new Set<string>();
  let activeCwd = path.resolve(baseCwd);
  const segments = command.split(/(?:&&|\|\||[;|\r\n]+)/);
  for (const seg of segments) {
    const tokens = seg.match(/(?:"[^"]*"|'[^']*'|\S+)/g) ?? [];
    if (tokens.length === 0) continue;
    const cmdName = tokens[0].replace(/^["']+|["']+$/g, "").toLowerCase().replace(/\.(?:exe|cmd|bat)$/i, "");
    if ((cmdName === "cd" || cmdName === "pushd" || cmdName === "set-location" || cmdName === "sl") && tokens[1]) {
      const targetDir = tokens[1].replace(/^["']+|["']+$/g, "");
      if (targetDir && targetDir !== "-" && !targetDir.startsWith("-")) {
        activeCwd = resolvePermissionDirectory(targetDir, activeCwd);
      }
      continue;
    }
    const startIdx = SHELL_STOP_WORDS.has(cmdName) ? 1 : 0;
    for (let i = startIdx; i < tokens.length; i += 1) {
      const rawToken = tokens[i];
      // Skip command verb unless it itself contains a redirection like `echo>file`.
      if (i === 0 && !/[<>]/.test(rawToken) && !rawToken.includes("=") && !rawToken.includes("/") && !rawToken.includes("\\")) {
        continue;
      }
      // Skip plain flags without `=`.
      if (/^-[A-Za-z0-9-]+$/.test(rawToken) && !/[<>]/.test(rawToken)) continue;
      for (const candidate of stripShellTokenPunctuation(rawToken)) {
        const key = canonicalizeTargetForDenial(candidate, activeCwd);
        if (key) results.add(key);
      }
    }
  }
  return [...results];
}

function resolveCommandBaseCwd(input: unknown, fallbackCwd: string): string {
  if (input && typeof input === "object" && !Array.isArray(input)) {
    const rec = input as Record<string, unknown>;
    const rawCwd = typeof rec.Cwd === "string" && rec.Cwd.trim()
      ? rec.Cwd.trim()
      : typeof rec.cwd === "string" && rec.cwd.trim()
        ? rec.cwd.trim()
        : undefined;
    if (rawCwd) return resolvePermissionDirectory(rawCwd, fallbackCwd);
  }
  return fallbackCwd;
}

/**
 * Extracts canonical target keys from permission resources and structured input fields.
 * For shell/execute actions, parses command segments best-effort rather than treating the
 * entire command line string as a single file path. Does not claim to detect arbitrary
 * obfuscated or dynamically constructed shell scripts.
 */
export function extractCanonicalDenialTargets(
  resources: readonly string[],
  cwd: string,
  input?: unknown,
  action?: string,
): string[] {
  const out = new Set<string>();
  const normAction = action?.trim().toLowerCase() ?? "";
  const rec = input && typeof input === "object" && !Array.isArray(input) ? (input as Record<string, unknown>) : undefined;
  const cmdFromInput = typeof rec?.CommandLine === "string"
    ? rec.CommandLine
    : typeof rec?.command === "string"
      ? rec.command
      : "";
  const isShellLike = normAction === "shell" || normAction === "execute" || Boolean(cmdFromInput.trim());
  const baseCwd = isShellLike ? resolveCommandBaseCwd(input, cwd) : cwd;

  if (isShellLike) {
    if (cmdFromInput.trim()) {
      for (const key of extractShellTargetPaths(cmdFromInput, baseCwd)) out.add(key);
    }
    for (const res of resources) {
      if (cmdFromInput && res.trim() === cmdFromInput.trim()) continue;
      // Avoid interpreting multi-word command lines passed as resources as literal file paths.
      if (/\s/.test(res.trim()) && !fs.existsSync(resolvePermissionDirectory(res.trim(), baseCwd))) {
        for (const key of extractShellTargetPaths(res, baseCwd)) out.add(key);
        continue;
      }
      const key = canonicalizeTargetForDenial(res, baseCwd);
      if (key) out.add(key);
    }
    return [...out];
  }

  for (const res of resources) {
    const key = canonicalizeTargetForDenial(res, baseCwd);
    if (key) out.add(key);
  }
  if (rec) {
    for (const field of PATH_INPUT_KEYS) {
      const val = rec[field];
      if (typeof val === "string") {
        const key = canonicalizeTargetForDenial(val, baseCwd);
        if (key) out.add(key);
      }
    }
  }
  return [...out];
}

/**
 * Checks whether a permission request targets the same canonical resource as a
 * prior denial in this turn via a different tool, path spelling, parent-dir search,
 * or best-effort shell command parsing.
 * Does not claim to detect arbitrary obfuscated or dynamically constructed shell scripts.
 */
export function findCrossToolDeniedTargetMatch(
  action: string,
  resources: readonly string[],
  cwd: string,
  input: unknown,
  deniedTargets: ReadonlyMap<string, DeniedTargetEntry> | undefined,
): DeniedTargetEntry | undefined {
  if (!deniedTargets || deniedTargets.size === 0) return undefined;
  const normAction = action.trim().toLowerCase();
  const requestMutating = isMutatingPermissionAction(normAction);
  const requestRead = READ_ACTIONS.has(normAction);
  const requestDirSearch = DIRECTORY_SEARCH_ACTIONS.has(normAction);
  const requestTargets = extractCanonicalDenialTargets(resources, cwd, input, normAction);

  const matchesEntry = (candidateTarget: string): DeniedTargetEntry | undefined => {
    for (const [deniedKey, hit] of deniedTargets) {
      const sameOrChild = isSameOrChildPathKey(candidateTarget, deniedKey);
      const ancestorOfDeniedRead =
        requestDirSearch && READ_ACTIONS.has(hit.action) && isSameOrChildPathKey(deniedKey, candidateTarget);
      if (!sameOrChild && !ancestorOfDeniedRead) continue;
      // Searching/listing a parent directory containing a denied read target could expose it.
      if (ancestorOfDeniedRead) return hit;
      // Exact same action class
      if (hit.action === normAction) return hit;
      // Denied mutating op blocks any subsequent mutating op (incl. shell) on same/child path.
      // Read stays allowed when only mutating was denied.
      if (hit.isMutating && requestMutating) return hit;
      // Denied read/list/search op blocks any other read/list/search or shell op on same/child path.
      if (READ_ACTIONS.has(hit.action) && (requestRead || normAction === "shell" || normAction === "execute")) return hit;
    }
    return undefined;
  };

  for (const target of requestTargets) {
    const hit = matchesEntry(target);
    if (hit) return hit;
  }
  return undefined;
}

function canonicalizeForDigest(value: unknown, depth = 0): string {
  if (depth > 4) return "\"[max-depth]\"";
  if (value === null || value === undefined) return "null";
  if (typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.slice(0, 32).map((item) => canonicalizeForDigest(item, depth + 1)).join(",")}]`;
  const rec = value as Record<string, unknown>;
  const keys = Object.keys(rec).sort().slice(0, 64);
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeForDigest(rec[k], depth + 1)}`).join(",")}}`;
}

/** Deterministic fingerprint of an individual denied operation for per-turn dedup and repeat detection. */
export function permissionDenialFingerprint(
  action: string,
  tool: string,
  resources: readonly string[],
  input?: unknown,
): string {
  const payload = JSON.stringify({
    action: action.trim().toLowerCase(),
    tool: tool.trim().toLowerCase(),
    resources: resources.map((r) => r.trim()),
    input: input === undefined ? null : canonicalizeForDigest(input),
  });
  return createHash("sha256").update(payload).digest("hex").slice(0, 24);
}
const PERMISSION_REJECTION_MAX_DEPTH = 3;
const PERMISSION_REJECTION_MESSAGE_MAX = 500;
const TAG_KIND_MAP: Record<string, PermissionRejectionKind> = { BlockedError: "blocked", CorrectedError: "corrected", DeclinedError: "declined" };

function collectPermissionErrorNodes(error: unknown, depth = 0, nodes: Array<Record<string, unknown>> = []): Array<Record<string, unknown>> {
  if (depth >= PERMISSION_REJECTION_MAX_DEPTH || !error || typeof error !== "object") return nodes;
  const record = error as Record<string, unknown>;
  if (nodes.includes(record)) return nodes;
  nodes.push(record);
  for (const key of ["error", "cause"] as const) {
    if (record[key] && typeof record[key] === "object") collectPermissionErrorNodes(record[key], depth + 1, nodes);
  }
  return nodes;
}

function readPermissionErrorText(value: unknown): string {
  if (typeof value !== "string") return "";
  const scrubbed = scrubSecrets(value).trim();
  return scrubbed.length > PERMISSION_REJECTION_MESSAGE_MAX ? scrubbed.slice(0, PERMISSION_REJECTION_MESSAGE_MAX) : scrubbed;
}

/**
 * Classifies a rejected `permission.assert()` outcome into:
 * - `"blocked"`: policy denial (eligible to continue other permitted work)
 * - `"corrected"`: user rejection with feedback (eligible to continue following feedback)
 * - `"declined"`: explicit structured `Permission.DeclinedError` for a single operation
 *   (eligible to continue independent permitted work; denied op remains blocked)
 * - `"unknown"`: untagged / unexpected errors (strictly fail-closed; never auto-continues)
 */
export function classifyPermissionAssertError(error: unknown): ClassifiedPermissionRejection {
  const root = error && typeof error === "object" ? (error as Record<string, unknown>) : undefined;
  const outer = readPermissionErrorText(root?.message);
  for (const rec of collectPermissionErrorNodes(error)) {
    const kind = [rec._tag, rec.name].map((r) => (typeof r === "string" ? TAG_KIND_MAP[r.trim().replace(/^.*\./, "")] : undefined)).find(Boolean);
    if (!kind) continue;
    if (kind === "declined") {
      const message = [rec.reason, rec.message, outer].map(readPermissionErrorText).find(Boolean);
      return message ? { kind: "declined", message } : { kind: "declined" };
    }
    const message = [rec[kind === "blocked" ? "reason" : "feedback"], rec.message, outer].map(readPermissionErrorText).find(Boolean);
    return message ? { kind, message } : { kind };
  }
  return { kind: "unknown" };
}

function permissionDenialFields(denial: RecordedPermissionDenial) {
  return {
    action: readPermissionErrorText(denial.action) || "the requested action",
    tool: readPermissionErrorText(denial.tool) || "unknown",
    target: denial.resource ? readPermissionErrorText(denial.resource) : "",
    agent: denial.agent ? readPermissionErrorText(denial.agent) : "",
    message: denial.message ? readPermissionErrorText(denial.message) : "",
  };
}

/** Builds the synthetic continuation prompt that tells the model how to proceed after a rejection. */
export function buildPermissionContinuationPrompt(
  denial: RecordedPermissionDenial,
  previouslyDenied?: readonly string[],
): string {
  const { action, tool, target, agent, message } = permissionDenialFields(denial);
  const targetText = target ? `, target ${target}` : "";
  const extraDenied = (previouslyDenied ?? []).filter(Boolean).slice(-6);
  const historyNote = extraDenied.length > 1
    ? ` Previously denied in this turn (do not retry or circumvent): ${extraDenied.join("; ")}.`
    : "";
  if (denial.kind === "corrected") {
    return `${PERMISSION_CONTINUE_PREFIX} The user rejected permission for action ${action} (tool ${tool}${targetText})${message ? ` with feedback: ${message}` : " without feedback"}. Follow the user's feedback and continue the task without performing the rejected action.${historyNote}`;
  }
  if (denial.kind === "declined") {
    return `${PERMISSION_CONTINUE_PREFIX} The user declined permission for action ${action} (tool ${tool}${targetText})${message ? ` (${message})` : ""}. This denies only that specific operation, not the whole task. Do not repeat or circumvent the declined action. Continue with the independent, permitted remaining work and report what could not be done without that permission.${historyNote}`;
  }
  const agentText = agent ? `, active agent ${agent}` : "";
  const reasonText = message ? ` with reason: ${message}` : "";
  return `${PERMISSION_CONTINUE_PREFIX} OpenCode's permission policy denied ${action} (tool ${tool}${targetText}${agentText})${reasonText}. Do not repeat or circumvent the denied action. Continue with the permitted actions and workflows available to you, and report what cannot be done without that permission.${historyNote}`;
}

/** Builds the user-facing notice used when a silent rejection cannot auto-continue. */
export function buildPermissionStopNotice(denial: RecordedPermissionDenial): string {
  const { action, target, agent, message } = permissionDenialFields(denial);
  const targetText = target ? ` (${target})` : "";
  const headline =
    denial.kind === "corrected"
      ? `The user rejected permission for ${action}${targetText}.`
      : denial.kind === "declined"
        ? `The user declined permission for ${action}${targetText}.`
        : `OpenCode's permission policy denied ${action}${targetText}.`;
  return `${headline}${message ? ` Reason: ${message}` : ""} Antigravity stopped this turn.${agent ? ` Active agent: ${agent}.` : ""} Send a follow-up message to continue or switch agents.`;
}
