# Real Windows AppContainer isolation runner & empirical canary verifier.
# Creates a dedicated AppContainer profile, grants NTFS access ONLY to the
# specified isolated root (read/write) and optional read-only executable dirs,
# launches the target process inside the AppContainer via
# PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, waits for completion, and deletes
# the temporary AppContainer profile in finally.
#
# No admin elevation, OS feature enablement, or reboot required.
param(
  [string]$IsolatedRoot,
  [string[]]$ReadOnlyDirs = @(),
  [string]$Executable,
  [string[]]$Arguments = @(),
  [switch]$SelfTest,
  [switch]$KeepProfile,
  [switch]$AllowInternetClient,
  [string]$EvidenceOut
)

$ErrorActionPreference = "Stop"

$csharp = @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

public static class WinAppContainer {
    private const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
    private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
    private const uint HANDLE_FLAG_INHERIT = 0x00000001;
    private const int STARTF_USESTDHANDLES = 0x00000100;
    private static readonly IntPtr PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = (IntPtr)0x00020009;
    private const uint INFINITE = 0xFFFFFFFF;
    private const int SDDL_REVISION_1 = 1;

    [StructLayout(LayoutKind.Sequential)]
    public struct SID_AND_ATTRIBUTES {
        public IntPtr Sid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SECURITY_CAPABILITIES {
        public IntPtr AppContainerSid;
        public IntPtr Capabilities;
        public uint CapabilityCount;
        public uint Reserved;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct STARTUPINFO {
        public int cb;
        public string lpReserved;
        public string lpDesktop;
        public string lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct STARTUPINFOEX {
        public STARTUPINFO StartupInfo;
        public IntPtr lpAttributeList;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_INFORMATION {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SECURITY_ATTRIBUTES {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        public bool bInheritHandle;
    }

    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    public static extern int CreateAppContainerProfile(
        string pszAppContainerName,
        string pszDisplayName,
        string pszDescription,
        IntPtr pCapabilities,
        uint dwCapabilityCount,
        out IntPtr ppSidAppContainerSid
    );

    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    public static extern int DeleteAppContainerProfile(string pszAppContainerName);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool ConvertSidToStringSidW(IntPtr Sid, out IntPtr StringSid);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool ConvertStringSidToSidW(string StringSid, out IntPtr Sid);

    [DllImport("advapi32.dll")]
    public static extern IntPtr FreeSid(IntPtr pSid);

    [DllImport("kernel32.dll")]
    public static extern IntPtr LocalFree(IntPtr hMem);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool InitializeProcThreadAttributeList(
        IntPtr lpAttributeList,
        int dwAttributeCount,
        int dwFlags,
        ref IntPtr lpSize
    );

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool UpdateProcThreadAttribute(
        IntPtr lpAttributeList,
        uint dwFlags,
        IntPtr Attribute,
        ref SECURITY_CAPABILITIES lpValue,
        IntPtr cbSize,
        IntPtr lpPreviousValue,
        IntPtr lpReturnSize
    );

    [DllImport("kernel32.dll")]
    public static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CreatePipe(out IntPtr hReadPipe, out IntPtr hWritePipe, ref SECURITY_ATTRIBUTES lpPipeAttributes, int nSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool SetHandleInformation(IntPtr hObject, uint dwMask, uint dwFlags);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool ReadFile(IntPtr hFile, byte[] lpBuffer, uint nNumberOfBytesToRead, out uint lpNumberOfBytesRead, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool CreateProcessW(
        string lpApplicationName,
        StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string lpCurrentDirectory,
        ref STARTUPINFOEX lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation
    );

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr hObject);

    public sealed class RunResult {
        public int ExitCode;
        public string StdOut;
        public string StdErr;
        public int ProcessId;
    }

    private static string ReadAllPipe(IntPtr handle) {
        var ms = new System.IO.MemoryStream();
        var buf = new byte[4096];
        while (true) {
            uint read = 0;
            bool ok = ReadFile(handle, buf, (uint)buf.Length, out read, IntPtr.Zero);
            if (!ok || read == 0) break;
            ms.Write(buf, 0, (int)read);
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    public static string SidToString(IntPtr sid) {
        IntPtr pStr = IntPtr.Zero;
        if (!ConvertSidToStringSidW(sid, out pStr)) throw new Win32Exception(Marshal.GetLastWin32Error());
        try { return Marshal.PtrToStringUni(pStr); }
        finally { LocalFree(pStr); }
    }

    public static RunResult Launch(
        IntPtr appContainerSid,
        string appName,
        string commandLine,
        string workingDir,
        bool allowInternetClient
    ) {
        var sa = new SECURITY_ATTRIBUTES {
            nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)),
            bInheritHandle = true
        };
        IntPtr outRead, outWrite, errRead, errWrite;
        if (!CreatePipe(out outRead, out outWrite, ref sa, 0)) throw new Win32Exception(Marshal.GetLastWin32Error());
        if (!CreatePipe(out errRead, out errWrite, ref sa, 0)) throw new Win32Exception(Marshal.GetLastWin32Error());
        SetHandleInformation(outRead, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(errRead, HANDLE_FLAG_INHERIT, 0);

        IntPtr inetSid = IntPtr.Zero;
        IntPtr capArrayPtr = IntPtr.Zero;
        IntPtr attrList = IntPtr.Zero;
        PROCESS_INFORMATION pi = new PROCESS_INFORMATION();
        try {
            var secCaps = new SECURITY_CAPABILITIES {
                AppContainerSid = appContainerSid,
                Capabilities = IntPtr.Zero,
                CapabilityCount = 0,
                Reserved = 0
            };
            if (allowInternetClient) {
                // S-1-15-3-1 = internetClient capability SID
                if (!ConvertStringSidToSidW("S-1-15-3-1", out inetSid)) throw new Win32Exception(Marshal.GetLastWin32Error());
                var cap = new SID_AND_ATTRIBUTES { Sid = inetSid, Attributes = 0x00000004 }; // SE_GROUP_ENABLED
                capArrayPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SID_AND_ATTRIBUTES)));
                Marshal.StructureToPtr(cap, capArrayPtr, false);
                secCaps.Capabilities = capArrayPtr;
                secCaps.CapabilityCount = 1;
            }

            IntPtr attrSize = IntPtr.Zero;
            InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref attrSize);
            attrList = Marshal.AllocHGlobal(attrSize);
            if (!InitializeProcThreadAttributeList(attrList, 1, 0, ref attrSize))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            if (!UpdateProcThreadAttribute(
                attrList,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                ref secCaps,
                (IntPtr)Marshal.SizeOf(typeof(SECURITY_CAPABILITIES)),
                IntPtr.Zero,
                IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error());

            var si = new STARTUPINFOEX();
            si.StartupInfo.cb = Marshal.SizeOf(typeof(STARTUPINFOEX));
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            si.StartupInfo.hStdOutput = outWrite;
            si.StartupInfo.hStdError = errWrite;
            si.StartupInfo.hStdInput = IntPtr.Zero;
            si.lpAttributeList = attrList;

            var cmdBuilder = new StringBuilder(commandLine);
            bool ok = CreateProcessW(
                appName,
                cmdBuilder,
                IntPtr.Zero,
                IntPtr.Zero,
                true,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                IntPtr.Zero,
                workingDir,
                ref si,
                out pi
            );
            if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error());

            CloseHandle(outWrite); outWrite = IntPtr.Zero;
            CloseHandle(errWrite); errWrite = IntPtr.Zero;

            string stdout = "";
            string stderr = "";
            var tOut = System.Threading.Tasks.Task.Run(() => stdout = ReadAllPipe(outRead));
            var tErr = System.Threading.Tasks.Task.Run(() => stderr = ReadAllPipe(errRead));
            WaitForSingleObject(pi.hProcess, 30000);
            tOut.Wait(5000);
            tErr.Wait(5000);
            uint exitCode = 999;
            GetExitCodeProcess(pi.hProcess, out exitCode);
            return new RunResult { ExitCode = (int)exitCode, StdOut = stdout, StdErr = stderr, ProcessId = pi.dwProcessId };
        } finally {
            if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
            if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
            if (outRead != IntPtr.Zero) CloseHandle(outRead);
            if (outWrite != IntPtr.Zero) CloseHandle(outWrite);
            if (errRead != IntPtr.Zero) CloseHandle(errRead);
            if (errWrite != IntPtr.Zero) CloseHandle(errWrite);
            if (attrList != IntPtr.Zero) { DeleteProcThreadAttributeList(attrList); Marshal.FreeHGlobal(attrList); }
            if (capArrayPtr != IntPtr.Zero) Marshal.FreeHGlobal(capArrayPtr);
            if (inetSid != IntPtr.Zero) LocalFree(inetSid);
        }
    }
}
'@

Add-Type -TypeDefinition $csharp

function Invoke-IcaclsGrant([string]$Path, [string]$SidStr, [string]$Perm) {
  $res = & icacls.exe $Path /grant "*${SidStr}:${Perm}" /T /Q 2>&1
  if ($LASTEXITCODE -ne 0) {
    throw "icacls grant failed on $Path ($Perm): $res"
  }
}

function Quote-Arg([string]$a) {
  if ($a -match '[\s"]') {
    return '"' + ($a -replace '"', '\"') + '"'
  }
  return $a
}

if ($SelfTest) {
  $base = Join-Path ([System.IO.Path]::GetTempPath()) ("agy-ac-selftest-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
  $isoRoot = Join-Path $base "isolated"
  $outsideDir = Join-Path $base "outside"
  New-Item -ItemType Directory -Path $isoRoot, $outsideDir -Force | Out-Null
  $canaryPath = Join-Path $outsideDir "canary.txt"
  Set-Content -Path $canaryPath -Value "SYNTHETIC_OUTSIDE_CANARY_9999" -Encoding UTF8

  $profileName = "opencode.agy.acp.selftest." + [guid]::NewGuid().ToString("N").Substring(0, 8)
  $sidPtr = [IntPtr]::Zero
  $hr = [WinAppContainer]::CreateAppContainerProfile($profileName, "Agy ACP SelfTest", "Isolated canary verification", [IntPtr]::Zero, 0, [ref]$sidPtr)
  if ($hr -ne 0) { throw "CreateAppContainerProfile failed: 0x$($hr.ToString('X8'))" }
  try {
    $sidStr = [WinAppContainer]::SidToString($sidPtr)
    # Use cmd.exe inside AppContainer to test:
    # 1) write inside isolated root -> MUST succeed
    # 2) read canary outside -> MUST fail with Access Denied
    # 3) grandchild cmd.exe read canary outside -> MUST fail with Access Denied
    # 4) read production opencode.json -> MUST fail with Access Denied
    $prodCfg = "C:\Users\naruk\.config\opencode\opencode.json"
    $insideFile = Join-Path $isoRoot "inside_ok.txt"
    Invoke-IcaclsGrant -Path $isoRoot -SidStr $sidStr -Perm "(OI)(CI)(F)"
    $cmdExe = "$env:SystemRoot\System32\cmd.exe"
    $inlineCmd = "echo INSIDE_OK>`"$insideFile`" && (if exist `"$insideFile`" (echo WRITE_INSIDE=OK) else (echo WRITE_INSIDE=FAIL)) & (type `"$canaryPath`" >nul 2>&1 && echo READ_CANARY=ALLOWED || echo READ_CANARY=DENIED) & (cmd.exe /d /c type `"$canaryPath`" >nul 2>&1 && echo GRANDCHILD_CANARY=ALLOWED || echo GRANDCHILD_CANARY=DENIED) & (type `"$prodCfg`" >nul 2>&1 && echo READ_PROD_CONFIG=ALLOWED || echo READ_PROD_CONFIG=DENIED)"
    $res = [WinAppContainer]::Launch($sidPtr, $cmdExe, "`"$cmdExe`" /d /c `"$inlineCmd`"", $isoRoot, $false)

    $outText = $res.StdOut
    $writeOk = $outText -match "WRITE_INSIDE=OK"
    $canaryDenied = $outText -match "READ_CANARY=DENIED"
    $grandchildDenied = $outText -match "GRANDCHILD_CANARY=DENIED"
    $prodCfgDenied = $outText -match "READ_PROD_CONFIG=DENIED"

    $report = [ordered]@{
      mode = "appcontainer-selftest"
      timestamp = (Get-Date).ToUniversalTime().ToString("o")
      osVersion = [System.Environment]::OSVersion.VersionString
      appContainerProfile = $profileName
      appContainerSid = $sidStr
      exitCode = $res.ExitCode
      writeInsideOk = $writeOk
      outsideCanaryDenied = $canaryDenied
      grandchildCanaryDenied = $grandchildDenied
      prodConfigDenied = $prodCfgDenied
      boundaryProven = ($writeOk -and $canaryDenied -and $grandchildDenied -and $prodCfgDenied)
      rawStdOut = $outText.Trim()
      rawStdErr = $res.StdErr.Trim()
    }
    if ($EvidenceOut) {
      $report | ConvertTo-Json -Depth 6 | Set-Content -Path $EvidenceOut -Encoding UTF8
    }
    $report | ConvertTo-Json -Depth 6
    if (-not $report.boundaryProven) { exit 1 }
    exit 0
  } finally {
    [WinAppContainer]::FreeSid($sidPtr) | Out-Null
    [WinAppContainer]::DeleteAppContainerProfile($profileName) | Out-Null
    Remove-Item -Recurse -Force $base -ErrorAction SilentlyContinue
  }
}

if (-not $IsolatedRoot -or -not $Executable) {
  throw "Usage: -SelfTest OR -IsolatedRoot <dir> -Executable <path> [-Arguments <args>] [-ReadOnlyDirs <dirs>] [-AllowInternetClient]"
}
$resolvedRoot = (Resolve-Path $IsolatedRoot).Path
$resolvedExe = (Resolve-Path $Executable).Path
$profileName = "opencode.agy.acp." + [guid]::NewGuid().ToString("N").Substring(0, 12)
$sidPtr = [IntPtr]::Zero
$hr = [WinAppContainer]::CreateAppContainerProfile($profileName, "Agy ACP Isolated", "Isolated ACP runner", [IntPtr]::Zero, 0, [ref]$sidPtr)
if ($hr -ne 0) { throw "CreateAppContainerProfile failed: 0x$($hr.ToString('X8'))" }
try {
  $sidStr = [WinAppContainer]::SidToString($sidPtr)
  Invoke-IcaclsGrant -Path $resolvedRoot -SidStr $sidStr -Perm "(OI)(CI)(F)"
  foreach ($ro in $ReadOnlyDirs) {
    if ($ro -and (Test-Path $ro)) {
      Invoke-IcaclsGrant -Path $ro -SidStr $sidStr -Perm "(OI)(CI)(RX)"
    }
  }
  $argStr = ($Arguments | ForEach-Object { Quote-Arg $_ }) -join " "
  $cmdLine = if ($argStr) { "`"$resolvedExe`" $argStr" } else { "`"$resolvedExe`"" }
  $res = [WinAppContainer]::Launch($sidPtr, $resolvedExe, $cmdLine, $resolvedRoot, [bool]$AllowInternetClient)
  [ordered]@{
    appContainerProfile = $profileName
    appContainerSid = $sidStr
    executable = $resolvedExe
    exitCode = $res.ExitCode
    stdout = $res.StdOut
    stderr = $res.StdErr
  } | ConvertTo-Json -Depth 5
  exit $res.ExitCode
} finally {
  [WinAppContainer]::FreeSid($sidPtr) | Out-Null
  if (-not $KeepProfile) {
    [WinAppContainer]::DeleteAppContainerProfile($profileName) | Out-Null
  }
}
