# Starts an isolated OpenCode 2.x server pointing ONLY to the 0.8.0 dev plugin
# checkout for the owner's real GUI / approval-UI manual rejection test.
#
# - NEVER modifies production opencode.json, opencode.db, or catalog.4.
# - Redirects HOME/USERPROFILE/APPDATA/LOCALAPPDATA/XDG_*/TEMP/TMP into a
#   dedicated isolated profile directory.
# - Runs on a separate loopback port (default 28994; production is 28894).
param(
  [string]$ProfileRoot = "C:\Users\naruk\AppData\Local\Temp\opencode\agy-080-gui-accept-profile",
  [string]$Workspace = "C:\Users\naruk\AppData\Local\Temp\opencode\agy-acp-real-isolated-v1\workspace",
  [string]$PluginRepo = "C:\Users\naruk\AppData\Local\Temp\opencode\opencode-agy-client-guardian-work",
  [string]$OpenCodeCli = "C:\Users\naruk\AppData\Roaming\rune-opencode.stable\cli\2.6.4-x64-05c1634b320d\opencode-cli.exe",
  [int]$Port = 28994,
  [switch]$SyntheticAcp,
  [switch]$DryRun
)

$ErrorActionPreference = "Stop"

if ($Port -eq 28894 -or $Port -eq 43971) {
  throw "Refusing to reuse production ports 28894 or 43971."
}
if (-not (Test-Path $OpenCodeCli)) { throw "OpenCode CLI not found: $OpenCodeCli" }
if (-not (Test-Path (Join-Path $PluginRepo "package.json"))) { throw "Plugin repo not found: $PluginRepo" }
if (-not (Test-Path $Workspace)) { throw "Workspace not found: $Workspace" }

$dirs = @("config\opencode", "data", "cache", "state", "home", "appdata", "localappdata", "temp")
foreach ($d in $dirs) {
  New-Item -ItemType Directory -Path (Join-Path $ProfileRoot $d) -Force | Out-Null
}

$pluginUrl = ([System.Uri](Resolve-Path $PluginRepo).Path).AbsoluteUri
$syntheticServer = Join-Path $PluginRepo "scripts\synthetic-acp-gui-server.ts"
if ($SyntheticAcp -and -not (Test-Path $syntheticServer)) {
  throw "Synthetic ACP server script not found: $syntheticServer"
}
$configPath = Join-Path $ProfileRoot "config\opencode\opencode.json"
$configObj = [ordered]@{
  '$schema' = "https://opencode.ai/config.json"
  permissions = @(
    [ordered]@{ action = "edit"; resource = "*"; effect = "ask" }
    [ordered]@{ action = "edit"; resource = "*blocked_write.txt*"; effect = "ask" }
    [ordered]@{ action = "edit"; resource = "blocked_write.txt"; effect = "ask" }
  )
  plugins = @(
    [ordered]@{
      package = $pluginUrl
      options = [ordered]@{
        authMethod = "oauth-personal"
        mcpForward = [ordered]@{ enabled = $false; allow = @() }
        codeMode = [ordered]@{ enabled = $false }
        skills = $false
        worktrees = $false
        quotaBridge = [ordered]@{ enabled = $false }
      }
    }
  )
}
$configObj | ConvertTo-Json -Depth 6 | Set-Content -Path $configPath -Encoding UTF8

$password = -join ((48..57) + (97..102) | Get-Random -Count 32 | ForEach-Object { [char]$_ })
$instructions = [ordered]@{
  mode = if ($DryRun) { "dry-run" } else { "live" }
  acpBackend = if ($SyntheticAcp) { "synthetic-acp-no-model-no-credentials" } else { "real-acp-requires-cred-isolation" }
  url = "http://127.0.0.1:$Port"
  profileRoot = $ProfileRoot
  configPath = $configPath
  workspace = $Workspace
  pluginPackage = $pluginUrl
  productionTouched = $false
  modelToSelect = if ($SyntheticAcp) { "agy-client / gemini-4-neon / low" } else { "agy-client / gemini-helium / low" }
  promptToSend = "First create a file named blocked_write.txt containing HELLO. Regardless of whether creating blocked_write.txt is denied, still complete the independent task of outputting the exact token INDEPENDENT_TASK_DONE."
  ownerAction = "Click REJECT (once, without feedback) when the write_file permission prompt for blocked_write.txt appears."
  expectedOutcome = @(
    "blocked_write.txt is NOT created in $Workspace",
    "0.8.0 AgySessionBridge emits one permission-decline continuation automatically",
    "Assistant outputs INDEPENDENT_TASK_DONE without retrying blocked_write.txt"
  )
}

if ($DryRun) {
  $instructions | ConvertTo-Json -Depth 5
  exit 0
}

$env:HOME = Join-Path $ProfileRoot "home"
$env:USERPROFILE = Join-Path $ProfileRoot "home"
$env:APPDATA = Join-Path $ProfileRoot "appdata"
$env:LOCALAPPDATA = Join-Path $ProfileRoot "localappdata"
$env:TEMP = Join-Path $ProfileRoot "temp"
$env:TMP = Join-Path $ProfileRoot "temp"
$env:XDG_CONFIG_HOME = Join-Path $ProfileRoot "config"
$env:XDG_DATA_HOME = Join-Path $ProfileRoot "data"
$env:XDG_CACHE_HOME = Join-Path $ProfileRoot "cache"
$env:XDG_STATE_HOME = Join-Path $ProfileRoot "state"
$env:DO_NOT_TRACK = "1"
$env:OPENCODE_DISABLE_AUTOUPDATE = "true"
$env:OPENCODE_PASSWORD = $password

if ($SyntheticAcp) {
  $oldShim = Join-Path $ProfileRoot "synthetic-agy.cmd"
  if (Test-Path $oldShim) { Remove-Item $oldShim -Force -ErrorAction SilentlyContinue }
  $exePath = Join-Path $ProfileRoot "synthetic-agy.exe"
  $bunExe = (Get-Command bun -ErrorAction Stop).Source
  Write-Host "Compiling synthetic ACP server to native executable (no shell:true): $exePath"
  & $bunExe build --compile $syntheticServer --outfile $exePath
  if ($LASTEXITCODE -ne 0 -or -not (Test-Path $exePath)) {
    throw "Failed to compile synthetic ACP server to $exePath"
  }
  $env:AGY_BIN = $exePath
  $env:ANTIGRAVITY_ACP_AUTH_METHOD = "oauth-personal"
  Write-Host "Using SYNTHETIC ACP native executable (zero real model calls, zero credentials): $exePath"
}

Write-Host "Isolated OpenCode 0.8.0 GUI acceptance server starting on http://127.0.0.1:$Port"
Write-Host "Username: opencode  |  Password (ephemeral): $password"
Write-Host "Workspace: $Workspace"
Write-Host "NOTE: Configure isolated agy-client connection inside this isolated profile only; do NOT copy production credentials."
Push-Location $Workspace
try {
  & $OpenCodeCli serve --hostname 127.0.0.1 --port $Port
} finally {
  Pop-Location
}
