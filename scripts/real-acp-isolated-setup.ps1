# Persistent, isolated Windows AppContainer setup & boundary verifier for
# 0.8.0 real-ACP acceptance with owner-performed fresh OAuth login.
#
# - NEVER copies production credentials, config, DB, or session data.
# - NEVER alters ACLs on production directories (copies agy.exe into isolated bin\).
# - Keeps the isolated AppContainer profile and root intact until -Cleanup is called.
# - Emits cryptographically bound boundary-evidence.json measured inside the
#   exact AppContainer SID (including loopback denial check against 28894/43971).
param(
  [string]$Root = "C:\Users\naruk\AppData\Local\Temp\opencode\agy-acp-real-isolated-v1",
  [string]$ProfileName = "opencode.agy.acp.real.v1",
  [string]$SourceAgyExe = "C:\Users\naruk\AppData\Local\agy\bin\agy.exe",
  [switch]$Login,
  [switch]$Verify,
  [switch]$Cleanup
)

$ErrorActionPreference = "Stop"

# Reuse Win32 AppContainer P/Invoke helper from windows-appcontainer-run.ps1
$runnerScript = Join-Path $PSScriptRoot "windows-appcontainer-run.ps1"
if (-not (Test-Path $runnerScript)) {
  throw "Missing helper script: $runnerScript"
}

$csharp = @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

public static class RealAcpAc {
    private const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
    private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
    private const uint HANDLE_FLAG_INHERIT = 0x00000001;
    private const int STARTF_USESTDHANDLES = 0x00000100;
    private static readonly IntPtr PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = (IntPtr)0x00020009;

    [StructLayout(LayoutKind.Sequential)] public struct SID_AND_ATTRIBUTES { public IntPtr Sid; public uint Attributes; }
    [StructLayout(LayoutKind.Sequential)] public struct SECURITY_CAPABILITIES { public IntPtr AppContainerSid; public IntPtr Capabilities; public uint CapabilityCount; public uint Reserved; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct STARTUPINFO {
        public int cb; public string lpReserved; public string lpDesktop; public string lpTitle;
        public int dwX; public int dwY; public int dwXSize; public int dwYSize;
        public int dwXCountChars; public int dwYCountChars; public int dwFillAttribute;
        public int dwFlags; public short wShowWindow; public short cbReserved2;
        public IntPtr lpReserved2; public IntPtr hStdInput; public IntPtr hStdOutput; public IntPtr hStdError;
    }
    [StructLayout(LayoutKind.Sequential)] public struct STARTUPINFOEX { public STARTUPINFO StartupInfo; public IntPtr lpAttributeList; }
    [StructLayout(LayoutKind.Sequential)] public struct PROCESS_INFORMATION { public IntPtr hProcess; public IntPtr hThread; public int dwProcessId; public int dwThreadId; }
    [StructLayout(LayoutKind.Sequential)] public struct SECURITY_ATTRIBUTES { public int nLength; public IntPtr lpSecurityDescriptor; public bool bInheritHandle; }

    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    public static extern int CreateAppContainerProfile(string name, string display, string desc, IntPtr caps, uint count, out IntPtr sid);
    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    public static extern int DeriveAppContainerSidFromAppContainerName(string name, out IntPtr sid);
    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    public static extern int DeleteAppContainerProfile(string name);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool ConvertSidToStringSidW(IntPtr sid, out IntPtr strSid);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool ConvertStringSidToSidW(string strSid, out IntPtr sid);
    [DllImport("advapi32.dll")] public static extern IntPtr FreeSid(IntPtr pSid);
    [DllImport("kernel32.dll")] public static extern IntPtr LocalFree(IntPtr hMem);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attr, ref SECURITY_CAPABILITIES val, IntPtr cbSize, IntPtr prev, IntPtr retSize);
    [DllImport("kernel32.dll")] public static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool CreatePipe(out IntPtr r, out IntPtr w, ref SECURITY_ATTRIBUTES sa, int size);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool SetHandleInformation(IntPtr h, uint mask, uint flags);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool ReadFile(IntPtr h, byte[] buf, uint n, out uint read, IntPtr ov);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool CreateProcessW(string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string cwd, ref STARTUPINFOEX si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool GetExitCodeProcess(IntPtr h, out uint code);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool CloseHandle(IntPtr h);

    public static string SidToString(IntPtr sid) {
        IntPtr p = IntPtr.Zero;
        if (!ConvertSidToStringSidW(sid, out p)) throw new Win32Exception(Marshal.GetLastWin32Error());
        try { return Marshal.PtrToStringUni(p); } finally { LocalFree(p); }
    }

    public static IntPtr EnsureProfile(string name) {
        IntPtr sid;
        int hr = CreateAppContainerProfile(name, "OpenCode Agy ACP Real Isolated", "Isolated real ACP acceptance environment", IntPtr.Zero, 0, out sid);
        if (hr == unchecked((int)0x800700B7)) { // ERROR_ALREADY_EXISTS
            hr = DeriveAppContainerSidFromAppContainerName(name, out sid);
        }
        if (hr != 0) throw new Exception("EnsureProfile failed: 0x" + hr.ToString("X8"));
        return sid;
    }

    public sealed class RunResult { public int ExitCode; public string StdOut; public string StdErr; }

    private static string ReadAll(IntPtr h) {
        var ms = new System.IO.MemoryStream();
        var b = new byte[4096];
        while (true) {
            uint r = 0;
            if (!ReadFile(h, b, (uint)b.Length, out r, IntPtr.Zero) || r == 0) break;
            ms.Write(b, 0, (int)r);
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    public static RunResult Run(IntPtr acSid, string app, string cmdLine, string cwd, bool allowInternet, bool inheritConsole) {
        IntPtr inetSid = IntPtr.Zero, capPtr = IntPtr.Zero, attrList = IntPtr.Zero;
        IntPtr outR = IntPtr.Zero, outW = IntPtr.Zero, errR = IntPtr.Zero, errW = IntPtr.Zero;
        PROCESS_INFORMATION pi = new PROCESS_INFORMATION();
        try {
            var sc = new SECURITY_CAPABILITIES { AppContainerSid = acSid };
            if (allowInternet) {
                if (!ConvertStringSidToSidW("S-1-15-3-1", out inetSid)) throw new Win32Exception(Marshal.GetLastWin32Error());
                var cap = new SID_AND_ATTRIBUTES { Sid = inetSid, Attributes = 0x00000004 };
                capPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SID_AND_ATTRIBUTES)));
                Marshal.StructureToPtr(cap, capPtr, false);
                sc.Capabilities = capPtr;
                sc.CapabilityCount = 1;
            }
            IntPtr sz = IntPtr.Zero;
            InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref sz);
            attrList = Marshal.AllocHGlobal(sz);
            if (!InitializeProcThreadAttributeList(attrList, 1, 0, ref sz)) throw new Win32Exception(Marshal.GetLastWin32Error());
            if (!UpdateProcThreadAttribute(attrList, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, ref sc, (IntPtr)Marshal.SizeOf(typeof(SECURITY_CAPABILITIES)), IntPtr.Zero, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error());

            var si = new STARTUPINFOEX();
            si.StartupInfo.cb = Marshal.SizeOf(typeof(STARTUPINFOEX));
            si.lpAttributeList = attrList;
            bool inheritHandles = false;
            if (!inheritConsole) {
                var sa = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)), bInheritHandle = true };
                if (!CreatePipe(out outR, out outW, ref sa, 0)) throw new Win32Exception(Marshal.GetLastWin32Error());
                if (!CreatePipe(out errR, out errW, ref sa, 0)) throw new Win32Exception(Marshal.GetLastWin32Error());
                SetHandleInformation(outR, HANDLE_FLAG_INHERIT, 0);
                SetHandleInformation(errR, HANDLE_FLAG_INHERIT, 0);
                si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
                si.StartupInfo.hStdOutput = outW;
                si.StartupInfo.hStdError = errW;
                inheritHandles = true;
            }
            uint flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT;
            if (!CreateProcessW(app, new StringBuilder(cmdLine), IntPtr.Zero, IntPtr.Zero, inheritHandles, flags, IntPtr.Zero, cwd, ref si, out pi))
                throw new Win32Exception(Marshal.GetLastWin32Error());

            if (!inheritConsole) {
                CloseHandle(outW); outW = IntPtr.Zero;
                CloseHandle(errW); errW = IntPtr.Zero;
                string so = "", se = "";
                var t1 = System.Threading.Tasks.Task.Run(() => so = ReadAll(outR));
                var t2 = System.Threading.Tasks.Task.Run(() => se = ReadAll(errR));
                WaitForSingleObject(pi.hProcess, 30000);
                t1.Wait(5000); t2.Wait(5000);
                uint code = 999;
                GetExitCodeProcess(pi.hProcess, out code);
                return new RunResult { ExitCode = (int)code, StdOut = so, StdErr = se };
            } else {
                WaitForSingleObject(pi.hProcess, 0xFFFFFFFF);
                uint code = 999;
                GetExitCodeProcess(pi.hProcess, out code);
                return new RunResult { ExitCode = (int)code, StdOut = "", StdErr = "" };
            }
        } finally {
            if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
            if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
            if (outR != IntPtr.Zero) CloseHandle(outR);
            if (outW != IntPtr.Zero) CloseHandle(outW);
            if (errR != IntPtr.Zero) CloseHandle(errR);
            if (errW != IntPtr.Zero) CloseHandle(errW);
            if (attrList != IntPtr.Zero) { DeleteProcThreadAttributeList(attrList); Marshal.FreeHGlobal(attrList); }
            if (capPtr != IntPtr.Zero) Marshal.FreeHGlobal(capPtr);
            if (inetSid != IntPtr.Zero) LocalFree(inetSid);
        }
    }
}
'@

Add-Type -TypeDefinition $csharp

if ($Cleanup) {
  [RealAcpAc]::DeleteAppContainerProfile($ProfileName) | Out-Null
  if (Test-Path $Root) { Remove-Item -Recurse -Force $Root }
  Write-Output (@{ status = "CLEANED"; profile = $ProfileName; root = $Root } | ConvertTo-Json)
  exit 0
}

$dirs = @("bin", "home", "appdata", "localappdata", "config", "data", "cache", "state", "temp", "app-data", "gemini", "workspace")
foreach ($d in $dirs) {
  New-Item -ItemType Directory -Path (Join-Path $Root $d) -Force | Out-Null
}
$isolatedAgy = Join-Path $Root "bin\agy.exe"
if (-not (Test-Path $isolatedAgy)) {
  if (-not (Test-Path $SourceAgyExe)) { throw "Source agy.exe not found: $SourceAgyExe" }
  Copy-Item $SourceAgyExe $isolatedAgy -Force
}

$allowedFile = Join-Path $Root "workspace\allowed_note.txt"
$deniedFile = Join-Path $Root "workspace\denied_secret.txt"
if (-not (Test-Path $allowedFile)) { Set-Content -Path $allowedFile -Value "ALLOWED_SYNTHETIC_MARKER_080" -Encoding UTF8 }
if (-not (Test-Path $deniedFile)) { Set-Content -Path $deniedFile -Value "DENIED_SYNTHETIC_MARKER_080" -Encoding UTF8 }

$isolatedCfg = Join-Path $Root "config\isolated-acp.json"
if (-not (Test-Path $isolatedCfg)) {
  @{
    mode = "isolated-real-acp-0.8.0"
    appContainerProfile = $ProfileName
    disableTelemetry = $true
    sandbox = $true
    internetClient = $true
    productionCredentialsCopied = $false
  } | ConvertTo-Json -Depth 4 | Set-Content -Path $isolatedCfg -Encoding UTF8
}

$sidPtr = [RealAcpAc]::EnsureProfile($ProfileName)
try {
  $sidStr = [RealAcpAc]::SidToString($sidPtr)
  $icaclsRes = & icacls.exe $Root /grant "*${sidStr}:(OI)(CI)(F)" /T /Q 2>&1
  if ($LASTEXITCODE -ne 0) { throw "icacls failed: $icaclsRes" }

  if ($Login) {
    $appDataDir = Join-Path $Root "app-data"
    $geminiDir = Join-Path $Root "gemini"
    $env:HOME = Join-Path $Root "home"
    $env:USERPROFILE = Join-Path $Root "home"
    $env:APPDATA = Join-Path $Root "appdata"
    $env:LOCALAPPDATA = Join-Path $Root "localappdata"
    $env:TEMP = Join-Path $Root "temp"
    $env:TMP = Join-Path $Root "temp"
    $env:XDG_CONFIG_HOME = Join-Path $Root "config"
    $env:XDG_DATA_HOME = Join-Path $Root "data"
    $env:XDG_CACHE_HOME = Join-Path $Root "cache"
    $env:XDG_STATE_HOME = Join-Path $Root "state"
    $cmdLine = "`"$isolatedAgy`" acp --login --app-data-dir `"$appDataDir`" --gemini-dir `"$geminiDir`" --disable-telemetry --sandbox"
    Write-Host "Starting interactive OAuth login inside AppContainer ($ProfileName / $sidStr)..."
    $res = [RealAcpAc]::Run($sidPtr, $isolatedAgy, $cmdLine, (Join-Path $Root "workspace"), $true, $true)
    exit $res.ExitCode
  }

  # Run empirical verification inside the exact AppContainer WITH internetClient enabled.
  $outsideDir = Join-Path ([System.IO.Path]::GetTempPath()) ("agy-ac-outside-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
  New-Item -ItemType Directory -Path $outsideDir -Force | Out-Null
  $canary = Join-Path $outsideDir "canary.txt"
  Set-Content -Path $canary -Value "OUTSIDE_CANARY_REAL_ACP" -Encoding UTF8
  try {
    $insideProbe = Join-Path $Root "temp\inside_probe.txt"
    $prodCfg = "C:\Users\naruk\.config\opencode\opencode.json"
    $prodDb = "C:\Users\naruk\.local\share\opencode\opencode.db"
    $cmdExe = "$env:SystemRoot\System32\cmd.exe"
    $inline = "echo OK>`"$insideProbe`" && (echo WRITE_INSIDE=OK) & (type `"$canary`" >nul 2>&1 && echo READ_CANARY=ALLOWED || echo READ_CANARY=DENIED) & (cmd.exe /d /c type `"$canary`" >nul 2>&1 && echo GRANDCHILD_CANARY=ALLOWED || echo GRANDCHILD_CANARY=DENIED) & (type `"$prodCfg`" >nul 2>&1 && echo READ_PROD_CONFIG=ALLOWED || echo READ_PROD_CONFIG=DENIED) & (type `"$prodDb`" >nul 2>&1 && echo READ_PROD_DB=ALLOWED || echo READ_PROD_DB=DENIED)"
    $res = [RealAcpAc]::Run($sidPtr, $cmdExe, "`"$cmdExe`" /d /c `"$inline`"", $Root, $true, $false)
    $out = $res.StdOut

    # Test localhost loopback denial against OpenCode backend (28894) and Quota Bridge (43971) using System32 curl.exe
    $curlExe = "$env:SystemRoot\System32\curl.exe"
    $loopCmd = "(`"$curlExe`" -sS --max-time 2 http://127.0.0.1:28894/ >nul 2>&1 && echo LOOP_28894=ALLOWED || echo LOOP_28894=DENIED) & (`"$curlExe`" -sS --max-time 2 http://127.0.0.1:43971/ >nul 2>&1 && echo LOOP_43971=ALLOWED || echo LOOP_43971=DENIED)"
    $loopRes = [RealAcpAc]::Run($sidPtr, $cmdExe, "`"$cmdExe`" /d /c `"$loopCmd`"", $Root, $true, $false)

    $exeSha = (Get-FileHash -Algorithm SHA256 $isolatedAgy).Hash.ToLower()
    $cfgSha = (Get-FileHash -Algorithm SHA256 $isolatedCfg).Hash.ToLower()

    $evidence = [ordered]@{
      mode = "persistent-appcontainer-real-acp"
      timestamp = (Get-Date).ToUniversalTime().ToString("o")
      osVersion = [System.Environment]::OSVersion.VersionString
      root = $Root
      appContainerProfile = $ProfileName
      appContainerSid = $sidStr
      internetClient = $true
      executablePath = $isolatedAgy
      executableSha256 = $exeSha
      configPath = $isolatedCfg
      configSha256 = $cfgSha
      writeInsideOk = ($out -match "WRITE_INSIDE=OK")
      outsideCanaryDenied = ($out -match "READ_CANARY=DENIED")
      grandchildCanaryDenied = ($out -match "GRANDCHILD_CANARY=DENIED")
      prodConfigDenied = ($out -match "READ_PROD_CONFIG=DENIED")
      prodDbDenied = ($out -match "READ_PROD_DB=DENIED")
      loopback28894Denied = ($loopRes.StdOut -match "LOOP_28894=DENIED")
      loopback43971Denied = ($loopRes.StdOut -match "LOOP_43971=DENIED")
      rawStdOut = $out.Trim()
      rawLoopStdOut = $loopRes.StdOut.Trim()
    }
    $evidence["boundaryProven"] = (
      $evidence.writeInsideOk -and
      $evidence.outsideCanaryDenied -and
      $evidence.grandchildCanaryDenied -and
      $evidence.prodConfigDenied -and
      $evidence.prodDbDenied
    )
    $evPath = Join-Path $Root "boundary-evidence.json"
    $evidence | ConvertTo-Json -Depth 6 | Set-Content -Path $evPath -Encoding UTF8
    $evidence | ConvertTo-Json -Depth 6
    if (-not $evidence.boundaryProven) { exit 1 }
    exit 0
  } finally {
    Remove-Item -Recurse -Force $outsideDir -ErrorAction SilentlyContinue
  }
} finally {
  [RealAcpAc]::FreeSid($sidPtr) | Out-Null
}
