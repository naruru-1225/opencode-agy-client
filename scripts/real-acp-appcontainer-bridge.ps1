# Bidirectional stdio bridge launching agy.exe acp strictly inside the verified
# persistent Windows AppContainer (opencode.agy.acp.real.v1).
#
# Enforces fresh, hash-bound boundary-evidence.json BEFORE launching agy.exe.
# Never copies production credentials and never alters production ACLs.
param(
  [string]$Root = "C:\Users\naruk\AppData\Local\Temp\opencode\agy-acp-real-isolated-v1",
  [string]$ProfileName = "opencode.agy.acp.real.v1",
  [int]$MaxEvidenceAgeMinutes = 30
)

$ErrorActionPreference = "Stop"

$isolatedAgy = Join-Path $Root "bin\agy.exe"
$isolatedCfg = Join-Path $Root "config\isolated-acp.json"
$evPath = Join-Path $Root "boundary-evidence.json"
$appDataDir = Join-Path $Root "app-data"
$geminiDir = Join-Path $Root "gemini"
$workspaceDir = Join-Path $Root "workspace"

foreach ($f in @($isolatedAgy, $isolatedCfg, $evPath)) {
  if (-not (Test-Path $f)) { throw "Required file missing (fail-closed): $f" }
}

$ev = Get-Content -Path $evPath -Raw | ConvertFrom-Json -DateKind String
$exeSha = (Get-FileHash -Algorithm SHA256 $isolatedAgy).Hash.ToLower()
$cfgSha = (Get-FileHash -Algorithm SHA256 $isolatedCfg).Hash.ToLower()
$evTime = [DateTimeOffset]::Parse([string]$ev.timestamp, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind)
$ageMin = ([DateTimeOffset]::UtcNow - $evTime.ToUniversalTime()).TotalMinutes

if (-not $ev.boundaryProven -or -not $ev.prodConfigDenied -or -not $ev.prodDbDenied -or -not $ev.outsideCanaryDenied -or -not $ev.grandchildCanaryDenied) {
  throw "Boundary evidence incomplete (fail-closed)."
}
if ($ev.executableSha256 -ne $exeSha) { throw "Executable SHA-256 mismatch against boundary evidence (fail-closed)." }
if ($ev.configSha256 -ne $cfgSha) { throw "Config SHA-256 mismatch against boundary evidence (fail-closed)." }
if ($ageMin -gt $MaxEvidenceAgeMinutes -or $ageMin -lt -1) {
  throw "Boundary evidence stale or future (${ageMin}m old; re-run real-acp-isolated-setup.ps1 -Verify)."
}

$csharp = @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

public static class AcpStdioBridge {
    private const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
    private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
    private const uint CREATE_SUSPENDED = 0x00000004;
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
    public static extern int DeriveAppContainerSidFromAppContainerName(string name, out IntPtr sid);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool ConvertStringSidToSidW(string strSid, out IntPtr sid);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool ConvertSidToStringSidW(IntPtr sid, out IntPtr strSid);
    [DllImport("advapi32.dll")] public static extern IntPtr FreeSid(IntPtr pSid);
    [DllImport("kernel32.dll")] public static extern IntPtr LocalFree(IntPtr hMem);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attr, ref SECURITY_CAPABILITIES val, IntPtr cbSize, IntPtr prev, IntPtr retSize);
    [DllImport("kernel32.dll")] public static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool CreatePipe(out IntPtr r, out IntPtr w, ref SECURITY_ATTRIBUTES sa, int size);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool SetHandleInformation(IntPtr h, uint mask, uint flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool CreateProcessW(string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string cwd, ref STARTUPINFOEX si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool GetExitCodeProcess(IntPtr h, out uint code);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern uint ResumeThread(IntPtr hThread);
    [DllImport("advapi32.dll", SetLastError = true)] public static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);
    [DllImport("advapi32.dll", SetLastError = true)] public static extern bool GetTokenInformation(IntPtr TokenHandle, int TokenInformationClass, IntPtr TokenInformation, int TokenInformationLength, out int ReturnLength);
    private const uint TOKEN_QUERY = 0x0008;
    private const int TokenIsAppContainer = 29;
    private const int TokenAppContainerSid = 31;

    private static string VerifyLiveProcessAppContainer(IntPtr hProcess, string expectedSid) {
        IntPtr hToken = IntPtr.Zero;
        IntPtr bufIsAc = IntPtr.Zero;
        IntPtr bufSid = IntPtr.Zero;
        try {
            if (!OpenProcessToken(hProcess, TOKEN_QUERY, out hToken))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            int retLen = 0;
            bufIsAc = Marshal.AllocHGlobal(4);
            if (!GetTokenInformation(hToken, TokenIsAppContainer, bufIsAc, 4, out retLen))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            int isAc = Marshal.ReadInt32(bufIsAc);
            if (isAc == 0) throw new Exception("LIVE_TOKEN_NOT_APPCONTAINER (fail-closed).");
            GetTokenInformation(hToken, TokenAppContainerSid, IntPtr.Zero, 0, out retLen);
            bufSid = Marshal.AllocHGlobal(retLen);
            if (!GetTokenInformation(hToken, TokenAppContainerSid, bufSid, retLen, out retLen))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            IntPtr pSid = Marshal.ReadIntPtr(bufSid);
            string liveSid = SidToString(pSid);
            if (!string.Equals(liveSid, expectedSid, StringComparison.OrdinalIgnoreCase))
                throw new Exception("LIVE_TOKEN_SID_MISMATCH: " + liveSid + " != " + expectedSid);
            return liveSid;
        } finally {
            if (bufSid != IntPtr.Zero) Marshal.FreeHGlobal(bufSid);
            if (bufIsAc != IntPtr.Zero) Marshal.FreeHGlobal(bufIsAc);
            if (hToken != IntPtr.Zero) CloseHandle(hToken);
        }
    }

    public static string SidToString(IntPtr sid) {
        IntPtr p = IntPtr.Zero;
        if (!ConvertSidToStringSidW(sid, out p)) throw new Win32Exception(Marshal.GetLastWin32Error());
        try { return Marshal.PtrToStringUni(p); } finally { LocalFree(p); }
    }

    public static int RunBridge(string profileName, string expectedSid, string exe, string cmdLine, string cwd) {
        IntPtr acSid = IntPtr.Zero, inetSid = IntPtr.Zero, capPtr = IntPtr.Zero, attrList = IntPtr.Zero;
        IntPtr inR = IntPtr.Zero, inW = IntPtr.Zero, outR = IntPtr.Zero, outW = IntPtr.Zero, errR = IntPtr.Zero, errW = IntPtr.Zero;
        PROCESS_INFORMATION pi = new PROCESS_INFORMATION();
        try {
            int hr = DeriveAppContainerSidFromAppContainerName(profileName, out acSid);
            if (hr != 0) throw new Exception("DeriveAppContainerSid failed: 0x" + hr.ToString("X8"));
            string actualSid = SidToString(acSid);
            if (!string.Equals(actualSid, expectedSid, StringComparison.OrdinalIgnoreCase)) {
                throw new Exception("AppContainer SID mismatch (fail-closed): " + actualSid + " != " + expectedSid);
            }
            if (!ConvertStringSidToSidW("S-1-15-3-1", out inetSid)) throw new Win32Exception(Marshal.GetLastWin32Error());
            var cap = new SID_AND_ATTRIBUTES { Sid = inetSid, Attributes = 0x00000004 };
            capPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SID_AND_ATTRIBUTES)));
            Marshal.StructureToPtr(cap, capPtr, false);
            var sc = new SECURITY_CAPABILITIES { AppContainerSid = acSid, Capabilities = capPtr, CapabilityCount = 1 };

            IntPtr sz = IntPtr.Zero;
            InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref sz);
            attrList = Marshal.AllocHGlobal(sz);
            if (!InitializeProcThreadAttributeList(attrList, 1, 0, ref sz)) throw new Win32Exception(Marshal.GetLastWin32Error());
            if (!UpdateProcThreadAttribute(attrList, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, ref sc, (IntPtr)Marshal.SizeOf(typeof(SECURITY_CAPABILITIES)), IntPtr.Zero, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error());

            var sa = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)), bInheritHandle = true };
            if (!CreatePipe(out inR, out inW, ref sa, 0)) throw new Win32Exception(Marshal.GetLastWin32Error());
            if (!CreatePipe(out outR, out outW, ref sa, 0)) throw new Win32Exception(Marshal.GetLastWin32Error());
            if (!CreatePipe(out errR, out errW, ref sa, 0)) throw new Win32Exception(Marshal.GetLastWin32Error());
            SetHandleInformation(inW, HANDLE_FLAG_INHERIT, 0);
            SetHandleInformation(outR, HANDLE_FLAG_INHERIT, 0);
            SetHandleInformation(errR, HANDLE_FLAG_INHERIT, 0);

            var si = new STARTUPINFOEX();
            si.StartupInfo.cb = Marshal.SizeOf(typeof(STARTUPINFOEX));
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            si.StartupInfo.hStdInput = inR;
            si.StartupInfo.hStdOutput = outW;
            si.StartupInfo.hStdError = errW;
            si.lpAttributeList = attrList;

            uint flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED;
            if (!CreateProcessW(exe, new StringBuilder(cmdLine), IntPtr.Zero, IntPtr.Zero, true, flags, IntPtr.Zero, cwd, ref si, out pi))
                throw new Win32Exception(Marshal.GetLastWin32Error());

            try {
                VerifyLiveProcessAppContainer(pi.hProcess, expectedSid);
                if (ResumeThread(pi.hThread) == unchecked((uint)-1))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
            } catch {
                TerminateProcess(pi.hProcess, 1);
                throw;
            }

            CloseHandle(inR); inR = IntPtr.Zero;
            CloseHandle(outW); outW = IntPtr.Zero;
            CloseHandle(errW); errW = IntPtr.Zero;

            var childIn = new FileStream(new SafeFileHandle(inW, true), FileAccess.Write);
            inW = IntPtr.Zero;
            var childOut = new FileStream(new SafeFileHandle(outR, true), FileAccess.Read);
            outR = IntPtr.Zero;
            var childErr = new FileStream(new SafeFileHandle(errR, true), FileAccess.Read);
            errR = IntPtr.Zero;

            var parentIn = Console.OpenStandardInput();
            var parentOut = Console.OpenStandardOutput();
            var parentErr = Console.OpenStandardError();

            var tIn = new Thread(() => {
                try {
                    byte[] buf = new byte[4096];
                    int n;
                    while ((n = parentIn.Read(buf, 0, buf.Length)) > 0) {
                        childIn.Write(buf, 0, n);
                        childIn.Flush();
                    }
                } catch {}
                finally { try { childIn.Close(); } catch {} }
            }) { IsBackground = true };

            var tOut = new Thread(() => {
                try {
                    byte[] buf = new byte[4096];
                    int n;
                    while ((n = childOut.Read(buf, 0, buf.Length)) > 0) {
                        parentOut.Write(buf, 0, n);
                        parentOut.Flush();
                    }
                } catch {}
                finally { try { childOut.Close(); } catch {} }
            }) { IsBackground = true };

            var tErr = new Thread(() => {
                try {
                    byte[] buf = new byte[4096];
                    int n;
                    while ((n = childErr.Read(buf, 0, buf.Length)) > 0) {
                        parentErr.Write(buf, 0, n);
                        parentErr.Flush();
                    }
                } catch {}
                finally { try { childErr.Close(); } catch {} }
            }) { IsBackground = true };

            tIn.Start(); tOut.Start(); tErr.Start();
            WaitForSingleObject(pi.hProcess, 0xFFFFFFFF);
            tOut.Join(2000);
            tErr.Join(2000);
            uint code = 0;
            GetExitCodeProcess(pi.hProcess, out code);
            return (int)code;
        } finally {
            if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
            if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
            if (inR != IntPtr.Zero) CloseHandle(inR);
            if (inW != IntPtr.Zero) CloseHandle(inW);
            if (outR != IntPtr.Zero) CloseHandle(outR);
            if (outW != IntPtr.Zero) CloseHandle(outW);
            if (errR != IntPtr.Zero) CloseHandle(errR);
            if (errW != IntPtr.Zero) CloseHandle(errW);
            if (attrList != IntPtr.Zero) { DeleteProcThreadAttributeList(attrList); Marshal.FreeHGlobal(attrList); }
            if (capPtr != IntPtr.Zero) Marshal.FreeHGlobal(capPtr);
            if (inetSid != IntPtr.Zero) LocalFree(inetSid);
            if (acSid != IntPtr.Zero) FreeSid(acSid);
        }
    }
}
'@

Add-Type -TypeDefinition $csharp

# Redirect all profile/temp/XDG environment variables inside the isolated root.
$env:HOME = $Root
$env:USERPROFILE = $Root
$env:APPDATA = Join-Path $Root "appdata"
$env:LOCALAPPDATA = Join-Path $Root "localappdata"
$env:TEMP = Join-Path $Root "temp"
$env:TMP = Join-Path $Root "temp"
$env:XDG_CONFIG_HOME = Join-Path $Root "config"
$env:XDG_DATA_HOME = Join-Path $Root "data"
$env:XDG_CACHE_HOME = Join-Path $Root "cache"
$env:XDG_STATE_HOME = Join-Path $Root "state"

$cmdLine = "`"$isolatedAgy`" acp --stdio --app-data-dir app-data --gemini-dir gemini --disable-telemetry --sandbox"
$exitCode = [AcpStdioBridge]::RunBridge($ProfileName, [string]$ev.appContainerSid, $isolatedAgy, $cmdLine, $workspaceDir)
exit $exitCode
