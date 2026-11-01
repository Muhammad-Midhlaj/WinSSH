// Installing and removing the WrapClient module: layouts of the two scopes, detection of what
// is installed, Apps & Features registration, Start menu shortcuts, the Windows PowerShell
// execution policy, and the install / uninstall steps the wizard and the command line share.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace WrapSetup
{
    enum InstallScope { CurrentUser, AllUsers }

    static class Product
    {
        public const string Name = "WRAP Client";
        public const string ModuleName = "WrapClient";
        public const string UninstallKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\WrapClient";
        public const string ExeName = "wrap-client-setup.exe";
        public const string ShellScriptName = "WrapShell.ps1";
        public const string StartMenuFolderName = "WRAP Client";
        public const string ShellShortcutName = "WRAP Shell.lnk";
        public const string SetupShortcutName = "WRAP Client Setup.lnk";
        public const string MachineProgramFolderName = "WRAP Client";

        public static string Version { get { return BuildInfo.ModuleVersion; } }
        public static string Publisher { get { return BuildInfo.Publisher; } }

        public static Version ParsedVersion
        {
            get
            {
                Version v;
                return System.Version.TryParse(Version, out v) ? v : new Version(0, 0);
            }
        }

        public static string ExePath
        {
            get { return Assembly.GetEntryAssembly().Location; }
        }
    }

    // The per-user data every scope shares: the saved connection and the copied trust files.
    static class UserData
    {
        public static string Dir
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WRAP"); }
        }
        public static string ConnectionFile { get { return Path.Combine(Dir, "connection.json"); } }
        public static string TrustDir { get { return Path.Combine(Dir, "trust"); } }
        public static string DesktopShortcut
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "WRAP Shell.lnk"); }
        }
    }

    sealed class InstallLayout
    {
        public InstallScope Scope;
        public string WindowsPowerShellModuleRoot;   // ...\WindowsPowerShell\Modules\WrapClient
        public string PowerShellModuleRoot;          // ...\PowerShell\Modules\WrapClient; null when the first serves both
        public string ProgramDir;
        public string StartMenuDir;
        public RegistryKey Hive;

        public string SetupCopy { get { return Path.Combine(ProgramDir, Product.ExeName); } }
        public string ShellScript { get { return Path.Combine(ProgramDir, Product.ShellScriptName); } }
        public string ShellShortcut { get { return Path.Combine(StartMenuDir, Product.ShellShortcutName); } }
        public string SetupShortcut { get { return Path.Combine(StartMenuDir, Product.SetupShortcutName); } }

        public string[] ModuleRoots
        {
            get
            {
                return PowerShellModuleRoot == null
                    ? new string[] { WindowsPowerShellModuleRoot }
                    : new string[] { WindowsPowerShellModuleRoot, PowerShellModuleRoot };
            }
        }

        public static InstallLayout For(InstallScope scope)
        {
            InstallLayout l = new InstallLayout();
            l.Scope = scope;
            if (scope == InstallScope.CurrentUser)
            {
                // The folder PowerShell itself uses for the personal module path: it follows
                // OneDrive known-folder moves and folder redirection.
                string docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
                if (string.IsNullOrEmpty(docs)) throw new SetupException("Windows did not report a Documents folder for your account, so setup cannot install the module just for you.");
                l.WindowsPowerShellModuleRoot = Path.Combine(docs, @"WindowsPowerShell\Modules\" + Product.ModuleName);
                l.PowerShellModuleRoot = Path.Combine(docs, @"PowerShell\Modules\" + Product.ModuleName);
                l.ProgramDir = UserData.Dir;
                l.StartMenuDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), Product.StartMenuFolderName);
                l.Hive = Registry.CurrentUser;
            }
            else
            {
                // Found by both Windows PowerShell 5.1 and PowerShell 7.
                string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                l.WindowsPowerShellModuleRoot = Path.Combine(pf, @"WindowsPowerShell\Modules\" + Product.ModuleName);
                l.PowerShellModuleRoot = null;
                l.ProgramDir = Path.Combine(pf, Product.MachineProgramFolderName);
                l.StartMenuDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), Product.StartMenuFolderName);
                l.Hive = Registry.LocalMachine;
            }
            return l;
        }

        // The scope whose program folder holds `path`, or null.
        public static InstallScope? ScopeOfProgramPath(string path)
        {
            if (FileUtil.IsUnder(path, UserData.Dir)) return InstallScope.CurrentUser;
            string machine = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Product.MachineProgramFolderName);
            if (FileUtil.IsUnder(path, machine)) return InstallScope.AllUsers;
            return null;
        }
    }

    // What is installed in one scope, found from the module folders (an older console installer
    // left all-users copies without an Apps & Features entry) and from the registry.
    sealed class ScopeState
    {
        public InstallScope Scope;
        public List<Version> WindowsPowerShellVersions = new List<Version>();
        public List<Version> PowerShellVersions = new List<Version>();
        public string RegisteredVersion;
        public bool HasShell;            // WRAP Shell and its Start menu shortcut are there

        public bool HasModule { get { return WindowsPowerShellVersions.Count > 0 || PowerShellVersions.Count > 0; } }
        public bool Installed { get { return HasModule || RegisteredVersion != null; } }
        public bool Registered { get { return RegisteredVersion != null; } }

        // Installed by this setup with everything it adds. The old console installer left only
        // the module (no WRAP Shell, shortcuts or Apps & Features entry).
        public bool Complete { get { return HasModule && HasShell && Registered; } }

        public int CompareToSetup()
        {
            Version v = Highest;
            return v == null ? -1 : v.CompareTo(Product.ParsedVersion);
        }

        public Version Highest
        {
            get
            {
                Version best = null;
                foreach (Version v in WindowsPowerShellVersions) if (best == null || v > best) best = v;
                foreach (Version v in PowerShellVersions) if (best == null || v > best) best = v;
                Version reg;
                if (best == null && RegisteredVersion != null && System.Version.TryParse(RegisteredVersion, out reg)) best = reg;
                return best;
            }
        }

        public string VersionText
        {
            get
            {
                Version v = Highest;
                if (v != null) return FormatVersion(v);
                return RegisteredVersion ?? "unknown";
            }
        }

        public static string FormatVersion(Version v)
        {
            return v.Build >= 0 ? v.ToString(3) : v.ToString(2);
        }

        public static ScopeState Detect(InstallScope scope)
        {
            ScopeState s = new ScopeState();
            s.Scope = scope;
            InstallLayout l;
            try { l = InstallLayout.For(scope); }
            catch (SetupException) { return s; }
            s.WindowsPowerShellVersions = ModuleVersions(l.WindowsPowerShellModuleRoot);
            if (l.PowerShellModuleRoot != null) s.PowerShellVersions = ModuleVersions(l.PowerShellModuleRoot);
            s.HasShell = Shortcuts.ShellReady(l);
            try
            {
                using (RegistryKey k = l.Hive.OpenSubKey(Product.UninstallKeyPath))
                {
                    if (k != null)
                    {
                        object v = k.GetValue("DisplayVersion");
                        s.RegisteredVersion = v == null ? "" : v.ToString();
                    }
                }
            }
            catch (Exception) { }
            return s;
        }

        static readonly Regex ManifestVersion = new Regex(@"ModuleVersion\s*=\s*['""]([0-9.]+)['""]", RegexOptions.IgnoreCase);

        static List<Version> ModuleVersions(string root)
        {
            List<Version> list = new List<Version>();
            if (!Directory.Exists(root)) return list;
            try
            {
                foreach (string d in Directory.GetDirectories(root))
                {
                    Version v;
                    if (System.Version.TryParse(Path.GetFileName(d), out v) &&
                        File.Exists(Path.Combine(d, Product.ModuleName + ".psd1")))
                    {
                        list.Add(v);
                    }
                }
                // An unversioned copy directly in the module folder.
                string flat = Path.Combine(root, Product.ModuleName + ".psd1");
                if (File.Exists(flat))
                {
                    Match m = ManifestVersion.Match(File.ReadAllText(flat));
                    Version v;
                    if (m.Success && System.Version.TryParse(m.Groups[1].Value, out v)) list.Add(v);
                    else list.Add(new Version(0, 0));
                }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            return list;
        }
    }

    sealed class InstalledState
    {
        public ScopeState User;
        public ScopeState Machine;

        public bool Any { get { return User.Installed || Machine.Installed; } }

        public ScopeState Get(InstallScope scope) { return scope == InstallScope.CurrentUser ? User : Machine; }

        public static InstalledState Detect()
        {
            InstalledState s = new InstalledState();
            s.User = ScopeState.Detect(InstallScope.CurrentUser);
            s.Machine = ScopeState.Detect(InstallScope.AllUsers);
            return s;
        }
    }

    // The files compiled into the executable by Build-Setup.ps1.
    static class Embedded
    {
        const string ModulePrefix = "module/";

        public static List<string> ModuleResourceNames()
        {
            List<string> names = new List<string>();
            foreach (string n in Assembly.GetExecutingAssembly().GetManifestResourceNames())
            {
                if (n.StartsWith(ModulePrefix, StringComparison.Ordinal)) names.Add(n);
            }
            names.Sort(StringComparer.Ordinal);
            return names;
        }

        public static string ModuleRelativePath(string resourceName)
        {
            return resourceName.Substring(ModulePrefix.Length).Replace('/', '\\');
        }

        public static byte[] Read(string name)
        {
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
            {
                if (s == null) throw new InvalidOperationException("missing embedded resource " + name);
                using (MemoryStream m = new MemoryStream())
                {
                    s.CopyTo(m);
                    return m.ToArray();
                }
            }
        }

        public static string ReadText(string name)
        {
            return Encoding.UTF8.GetString(Read(name)).TrimStart('﻿');
        }

        // A script to pass with -EncodedCommand, without its leading <# ... #> comment: the
        // command line has room for about 32,000 characters.
        public static string ReadScriptForCommandLine(string name)
        {
            string s = ReadText(name);
            if (s.StartsWith("<#", StringComparison.Ordinal))
            {
                int end = s.IndexOf("#>", StringComparison.Ordinal);
                if (end > 0) s = s.Substring(end + 2).TrimStart('\r', '\n');
            }
            return s;
        }

        public static Stream Open(string name)
        {
            return Assembly.GetExecutingAssembly().GetManifestResourceStream(name);
        }

        // Writes the module into `dir` (which must not exist yet or be empty).
        public static void ExtractModule(string dir)
        {
            Directory.CreateDirectory(dir);
            foreach (string n in ModuleResourceNames())
            {
                string path = Path.Combine(dir, ModuleRelativePath(n));
                string parent = Path.GetDirectoryName(path);
                if (!Directory.Exists(parent)) Directory.CreateDirectory(parent);
                File.WriteAllBytes(path, Read(n));
            }
        }
    }

    static class PowerShellLocator
    {
        public static string WindowsPowerShell
        {
            get { return Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"); }
        }

        // PowerShell 7. The machine-wide MSI/zip install first; with `includePerUser`, also any
        // pwsh.exe on PATH, which includes the Store/winget app-execution alias.
        public static string FindPwsh(bool includePerUser)
        {
            string pf = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"PowerShell\7\pwsh.exe");
            if (File.Exists(pf)) return pf;
            if (!includePerUser) return null;
            string path = Environment.GetEnvironmentVariable("PATH") ?? "";
            foreach (string part in path.Split(';'))
            {
                string dir = part.Trim().Trim('"');
                if (dir.Length == 0) continue;
                try
                {
                    string candidate = Path.Combine(Environment.ExpandEnvironmentVariables(dir), "pwsh.exe");
                    if (File.Exists(candidate)) return candidate;
                }
                catch (ArgumentException) { }
            }
            string alias = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Microsoft\WindowsApps\pwsh.exe");
            if (File.Exists(alias)) return alias;
            return null;
        }

        // The environment a freshly started PowerShell gets from Explorer: the registry's module
        // path (not one inherited from a PowerShell 7 parent) and no process execution policy.
        public static Dictionary<string, string> CleanEnvironment()
        {
            Dictionary<string, string> env = new Dictionary<string, string>();
            env["PSExecutionPolicyPreference"] = null;
            // Like any variable but PATH, a user-level value replaces the machine-level one.
            string machine = Environment.GetEnvironmentVariable("PSModulePath", EnvironmentVariableTarget.Machine) ?? "";
            string user = Environment.GetEnvironmentVariable("PSModulePath", EnvironmentVariableTarget.User) ?? "";
            string value = user.Length > 0 ? user : machine;
            env["PSModulePath"] = value.Length > 0 ? value : null;
            return env;
        }

        public static string EncodedCommandArgs(string script, bool bypass)
        {
            return EncodedCommandArgs(script, bypass ? "Bypass" : null);
        }

        // `processPolicy`: the -ExecutionPolicy for this process only (it never changes a
        // stored policy), or null for none.
        public static string EncodedCommandArgs(string script, string processPolicy)
        {
            string b64 = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
            string args = "-NoLogo -NoProfile -NonInteractive " + (processPolicy != null ? "-ExecutionPolicy " + processPolicy + " " : "") +
                "-EncodedCommand " + b64;
            if (args.Length > 31000) throw new InvalidOperationException("internal: the script is too long for a command line (" + args.Length + " characters)");
            return args;
        }

        public static bool IsWindowsPowerShell(string exe)
        {
            return FileUtil.SamePath(exe, WindowsPowerShell);
        }

        // The process policy a script that loads the module runs with: Bypass. Group Policy
        // outranks it (and --diag-simulate-group-policy imitates that for Windows PowerShell).
        static string ModulePolicyFor(string exe)
        {
            if (TestHooks.SimulatedGroupPolicy != null && IsWindowsPowerShell(exe)) return TestHooks.SimulatedGroupPolicy;
            return "Bypass";
        }

        // Runs a fixed script (never built from user input) and returns its output.
        public static ProcessResult RunScript(string exe, string script, bool bypass, string stdin, int timeoutMs, Func<bool> cancelled)
        {
            return ProcessRunner.Run(exe, EncodedCommandArgs(script, bypass ? ModulePolicyFor(exe) : null), stdin, timeoutMs,
                CleanEnvironment(), cancelled);
        }

        // The same with a polite stop: see ProcessRunner.Run.
        public static ProcessResult RunScript(string exe, string script, string stdin, int timeoutMs, Func<bool> cancelled,
            Action requestStop, int graceMs)
        {
            return RunScript(exe, script, stdin, timeoutMs, cancelled, requestStop, graceMs, null);
        }

        // The same, reporting each line of the script's output as it arrives.
        public static ProcessResult RunScript(string exe, string script, string stdin, int timeoutMs, Func<bool> cancelled,
            Action requestStop, int graceMs, Action<string> onLine)
        {
            return ProcessRunner.Run(exe, EncodedCommandArgs(script, ModulePolicyFor(exe)), stdin, timeoutMs,
                CleanEnvironment(), cancelled, requestStop, graceMs, onLine);
        }

        // The script's single result line is the base64 of UTF-8 JSON, so a module folder with
        // any characters survives whatever code page the child's console has.
        const string VerifyScript =
            "$ErrorActionPreference = 'Stop'\n" +
            "function Out-WrapResult($o) { [Console]::Out.WriteLine('WRAPIMPORT=' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($o | ConvertTo-Json -Compress)))) }\n" +
            "try {\n" +
            "    Import-Module " + Product.ModuleName + " -RequiredVersion " + "@VERSION@" + "\n" +
            "    $m = Get-Module " + Product.ModuleName + "\n" +
            "    Out-WrapResult @{ ok = $true; version = $m.Version.ToString(); moduleBase = $m.ModuleBase; psVersion = $PSVersionTable.PSVersion.ToString() }\n" +
            "} catch {\n" +
            "    Out-WrapResult @{ ok = $false; errorType = $_.Exception.GetType().FullName; errorId = [string]$_.FullyQualifiedErrorId; message = $_.Exception.Message; psVersion = $PSVersionTable.PSVersion.ToString() }\n" +
            "}\n";

        // Imports the installed module by name, exactly as a user's shell would. Never throws:
        // a PowerShell that cannot even be started is reported as such.
        public static ImportCheck VerifyImport(string exe)
        {
            ImportCheck c = new ImportCheck();
            c.Exe = exe;
            ProcessResult r;
            try
            {
                r = RunScript(exe, VerifyScript.Replace("@VERSION@", Product.Version), true, null, 120000, null);
            }
            catch (Exception e)
            {
                c.LaunchFailed = true;
                c.Error = e.Message;
                return c;
            }
            Dictionary<string, object> d = ProcessRunner.LastTaggedJson(r.StdOut, "WRAPIMPORT=");
            if (d == null)
            {
                c.Error = (r.TimedOut ? "timed out" : "exit code " + r.ExitCode) + "\r\n" + (r.StdErr + r.StdOut).Trim();
                return c;
            }
            c.PSVersion = Json.Str(d, "psVersion");
            if (Json.Bool(d, "ok"))
            {
                c.Ok = true;
                c.Version = Json.Str(d, "version");
                c.ModuleBase = Json.Str(d, "moduleBase");
                return c;
            }
            string type = Json.Str(d, "errorType");
            string id = Json.Str(d, "errorId");
            c.Error = Json.Str(d, "message") + "\r\n" + type + " (" + id + ")";
            // An execution policy that refuses the module: with -ExecutionPolicy Bypass only
            // Group Policy (MachinePolicy / UserPolicy) can still do that.
            c.PolicyBlocked = type.EndsWith("PSSecurityException", StringComparison.Ordinal) ||
                id.StartsWith("UnauthorizedAccess", StringComparison.Ordinal);
            return c;
        }
    }

    sealed class ImportCheck
    {
        public string Exe;
        public bool Ok;
        public string Version;
        public string ModuleBase;
        public string PSVersion;
        public string Error;
        public bool LaunchFailed;     // the program could not be started at all
        public bool PolicyBlocked;    // an execution policy refused the module

        public string FirstErrorLine
        {
            get
            {
                if (Error == null) return "";
                foreach (string line in Error.Replace("\r", "").Split('\n'))
                {
                    string t = line.Trim();
                    if (t.Length > 0 && !t.StartsWith("exit code", StringComparison.Ordinal)) return t;
                }
                return Error.Trim();
            }
        }
    }

    // Hidden switches for automated tests (see Diagnostics.cs); never set in normal use.
    static class TestHooks
    {
        // --diag-simulate-group-policy <AllSigned|Restricted>: setup behaves as if Group Policy
        // set Windows PowerShell's execution policy to this value. Windows PowerShell children
        // that load the module then run with that process policy instead of Bypass, which
        // refuses the unsigned module exactly as the Group Policy would. Nothing is stored.
        public static string SimulatedGroupPolicy;
    }

    sealed class PolicyInfo
    {
        public bool Known;
        public string Error;
        public string Effective = "Restricted";
        public string MachinePolicy = "Undefined";
        public string UserPolicy = "Undefined";
        public string CurrentUser = "Undefined";
        public string LocalMachine = "Undefined";

        public bool ControlledByGroupPolicy
        {
            get { return MachinePolicy != "Undefined" || UserPolicy != "Undefined"; }
        }

        public string GroupPolicyValue
        {
            get { return MachinePolicy != "Undefined" ? MachinePolicy : UserPolicy; }
        }

        // Restricted (the Windows client default) and AllSigned refuse the module's .psm1/.ps1.
        public bool BlocksModules
        {
            get { return Effective == "Restricted" || Effective == "AllSigned" || Effective == "Undefined"; }
        }

        public bool CanFix { get { return Known && BlocksModules && !ControlledByGroupPolicy; } }

        // Group Policy refuses the module in Windows PowerShell 5.1; -ExecutionPolicy Bypass does
        // not help (it only sets the Process scope, which Group Policy outranks). PowerShell 7
        // has its own policy settings and is not affected.
        public bool GroupPolicyBlocks { get { return Known && ControlledByGroupPolicy && BlocksModules; } }

        public string Describe()
        {
            if (!Known) return "unknown";
            if (ControlledByGroupPolicy) return GroupPolicyValue + ", set by Group Policy";
            if (CurrentUser != "Undefined") return CurrentUser + " for your account";
            if (LocalMachine != "Undefined") return LocalMachine + " for this computer";
            return Effective + ", the Windows default";
        }
    }

    // Windows PowerShell 5.1's execution policy. PowerShell 7 keeps its own (RemoteSigned by
    // default) and is never touched.
    static class ExecutionPolicy
    {
        const string DetectScript =
            "$ErrorActionPreference = 'Stop'\n" +
            "'EFFECTIVE=' + [string](Get-ExecutionPolicy)\n" +
            "foreach ($e in Get-ExecutionPolicy -List) { [string]$e.Scope + '=' + [string]$e.ExecutionPolicy }\n";

        public static PolicyInfo Detect()
        {
            PolicyInfo p = new PolicyInfo();
            try
            {
                // The child gets no PSExecutionPolicyPreference, so its Process scope is what a
                // newly opened Windows PowerShell window would have.
                ProcessResult r = PowerShellLocator.RunScript(PowerShellLocator.WindowsPowerShell, DetectScript, false, null, 60000, null);
                string effective = null, process = "Undefined";
                foreach (string raw in r.StdOut.Split('\n'))
                {
                    string line = raw.Trim();
                    int eq = line.IndexOf('=');
                    if (eq <= 0) continue;
                    string key = line.Substring(0, eq);
                    string value = line.Substring(eq + 1);
                    switch (key)
                    {
                        case "EFFECTIVE": effective = value; break;
                        case "MachinePolicy": p.MachinePolicy = value; break;
                        case "UserPolicy": p.UserPolicy = value; break;
                        case "Process": process = value; break;
                        case "CurrentUser": p.CurrentUser = value; break;
                        case "LocalMachine": p.LocalMachine = value; break;
                    }
                }
                if (effective == null)
                {
                    p.Error = "Windows PowerShell did not report its execution policy (exit code " + r.ExitCode + "): " + (r.StdErr + r.StdOut).Trim();
                    return p;
                }
                if (TestHooks.SimulatedGroupPolicy != null)
                {
                    p.MachinePolicy = TestHooks.SimulatedGroupPolicy;
                    p.Effective = TestHooks.SimulatedGroupPolicy;
                }
                else if (process == "Undefined")
                {
                    p.Effective = effective;
                }
                else
                {
                    // Precedence without the Process scope; the Windows client default is Restricted.
                    string[] order = { p.MachinePolicy, p.UserPolicy, p.CurrentUser, p.LocalMachine };
                    p.Effective = "Restricted";
                    foreach (string v in order) if (v != "Undefined") { p.Effective = v; break; }
                }
                p.Known = true;
            }
            catch (Exception e)
            {
                p.Error = e.Message;
            }
            return p;
        }

        public static string ScopeName(InstallScope scope)
        {
            return scope == InstallScope.CurrentUser ? "CurrentUser" : "LocalMachine";
        }

        // The fixed script that sets RemoteSigned for `scope`. Set-ExecutionPolicy reports an
        // "overridden by a more specific scope" error because this very process runs with
        // -ExecutionPolicy Bypass; the value is stored anyway, and the script reads it back.
        public static string SetScript(InstallScope scope)
        {
            string s = ScopeName(scope);
            return
                "$ErrorActionPreference = 'Stop'\n" +
                "try { Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope " + s + " -Force }\n" +
                "catch { if ($_.FullyQualifiedErrorId -notlike 'ExecutionPolicyOverride*') { throw } }\n" +
                "'RESULT=' + [string](Get-ExecutionPolicy -Scope " + s + ")\n";
        }

        public static string SetCommandLine(InstallScope scope)
        {
            return ProcessRunner.Quote(PowerShellLocator.WindowsPowerShell) + " " +
                PowerShellLocator.EncodedCommandArgs(SetScript(scope), true);
        }

        public static void Set(InstallScope scope)
        {
            ProcessResult r = PowerShellLocator.RunScript(PowerShellLocator.WindowsPowerShell, SetScript(scope), true, null, 60000, null);
            foreach (string raw in r.StdOut.Split('\n'))
            {
                string line = raw.Trim();
                if (line == "RESULT=RemoteSigned") return;
            }
            throw new SetupException("Windows PowerShell's execution policy could not be set to RemoteSigned.",
                new InvalidOperationException((r.StdErr + r.StdOut).Trim()));
        }
    }

    static class Shortcuts
    {
        // Creates a .lnk through the WScript.Shell COM object (late bound: no interop assembly).
        public static void Create(string lnkPath, string target, string arguments, string iconLocation, string description)
        {
            Type t = Type.GetTypeFromProgID("WScript.Shell");
            if (t == null) throw new SetupException("Windows Script Host is not available, so setup cannot create shortcuts.");
            object shell = Activator.CreateInstance(t);
            try
            {
                object lnk = t.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { lnkPath });
                try
                {
                    Type lt = lnk.GetType();
                    lt.InvokeMember("TargetPath", BindingFlags.SetProperty, null, lnk, new object[] { target });
                    lt.InvokeMember("Arguments", BindingFlags.SetProperty, null, lnk, new object[] { arguments ?? "" });
                    lt.InvokeMember("IconLocation", BindingFlags.SetProperty, null, lnk, new object[] { iconLocation });
                    lt.InvokeMember("Description", BindingFlags.SetProperty, null, lnk, new object[] { description });
                    lt.InvokeMember("Save", BindingFlags.InvokeMethod, null, lnk, null);
                }
                finally { Marshal.FinalReleaseComObject(lnk); }
            }
            finally { Marshal.FinalReleaseComObject(shell); }
        }

        // "<target> <arguments>" of an existing shortcut, or null.
        public static string Describe(string lnkPath)
        {
            if (!File.Exists(lnkPath)) return null;
            Type t = Type.GetTypeFromProgID("WScript.Shell");
            if (t == null) return null;
            object shell = Activator.CreateInstance(t);
            try
            {
                object lnk = t.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { lnkPath });
                try
                {
                    Type lt = lnk.GetType();
                    string target = (string)lt.InvokeMember("TargetPath", BindingFlags.GetProperty, null, lnk, null);
                    string args = (string)lt.InvokeMember("Arguments", BindingFlags.GetProperty, null, lnk, null);
                    return target + " " + args;
                }
                finally { Marshal.FinalReleaseComObject(lnk); }
            }
            catch (Exception) { return null; }
            finally { Marshal.FinalReleaseComObject(shell); }
        }

        // True when WRAP Shell can be opened in this scope: its script and its Start menu
        // shortcut exist (the old console installer added neither).
        public static bool ShellReady(InstallLayout l)
        {
            try { return File.Exists(l.ShellScript) && File.Exists(l.ShellShortcut); }
            catch (Exception) { return false; }
        }

        public static bool ShellReady(InstallScope scope)
        {
            try { return ShellReady(InstallLayout.For(scope)); }
            catch (SetupException) { return false; }
        }

        // What "WRAP Shell" starts: `pwsh` (a PowerShell 7 that was seen loading the module) or,
        // without it, Windows PowerShell.
        public static void ShellCommand(InstallLayout l, string pwsh, out string exe, out string arguments)
        {
            exe = pwsh ?? PowerShellLocator.WindowsPowerShell;
            arguments = "-NoExit -NoProfile -ExecutionPolicy Bypass -File " + ProcessRunner.Quote(l.ShellScript);
        }

        public static void CreateStartMenu(InstallLayout l, string pwsh)
        {
            Directory.CreateDirectory(l.StartMenuDir);
            string exe, args;
            ShellCommand(l, pwsh, out exe, out args);
            Create(l.ShellShortcut, exe, args, l.SetupCopy + ",0", "PowerShell connected to your WRAP host");
            Create(l.SetupShortcut, l.SetupCopy, "", l.SetupCopy + ",0", "Set up the WRAP connection, update or uninstall WRAP Client");
        }

        // The desktop shortcut is a copy of the Start menu one, so both start the PowerShell the
        // installation checked.
        public static void CreateDesktop(InstallLayout l)
        {
            if (!ShellReady(l)) throw new SetupException("WRAP Shell is not installed " + (l.Scope == InstallScope.CurrentUser ? "for you" : "for all users") + ".");
            FileUtil.CopyContent(l.ShellShortcut, UserData.DesktopShortcut);
        }

        // Opens WRAP Shell through its Start menu shortcut.
        public static void OpenShell(InstallLayout l)
        {
            if (!ShellReady(l)) throw new SetupException("WRAP Shell is not installed " + (l.Scope == InstallScope.CurrentUser ? "for you" : "for all users") + ".");
            System.Diagnostics.ProcessStartInfo psi = new System.Diagnostics.ProcessStartInfo(l.ShellShortcut);
            psi.UseShellExecute = true;
            psi.WorkingDirectory = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            using (System.Diagnostics.Process.Start(psi)) { }
        }

        // Re-creates the user's desktop shortcut after a repair when it opens this scope's WRAP Shell.
        public static void RefreshDesktopIfFor(InstallLayout l)
        {
            string d = Describe(UserData.DesktopShortcut);
            if (d == null || d.IndexOf(l.ProgramDir, StringComparison.OrdinalIgnoreCase) < 0) return;
            CreateDesktop(l);
        }

        // Removes the user's desktop shortcut when it starts a WrapShell.ps1 below `programDir`.
        public static bool RemoveDesktopIfFor(string programDir)
        {
            string d = Describe(UserData.DesktopShortcut);
            if (d == null || d.IndexOf(programDir, StringComparison.OrdinalIgnoreCase) < 0) return false;
            FileUtil.DeleteFile(UserData.DesktopShortcut);
            return true;
        }
    }

    interface IProgressSink
    {
        void Step(int percent, string text);
        bool Cancelled { get; }
    }

    sealed class NullSink : IProgressSink
    {
        public void Step(int percent, string text) { }
        public bool Cancelled { get { return false; } }
    }

    enum ItemState { Done, Info, Warning, Failed }

    sealed class ResultItem
    {
        public ItemState State;
        public string Text;
        public ResultItem(ItemState state, string text) { State = state; Text = text; }
    }

    sealed class OperationReport
    {
        public bool Success;
        public bool Cancelled;
        public string Error;
        public string Details;
        public List<ResultItem> Items = new List<ResultItem>();

        public void Add(ItemState state, string text) { Items.Add(new ResultItem(state, text)); }

        public void Fail(Exception e)
        {
            Success = false;
            SetupException se = e as SetupException;
            Error = se != null ? se.Message : "Setup stopped because of an unexpected error: " + e.Message;
            Details = se != null && se.InnerException != null ? se.InnerException.ToString() : e.ToString();
        }

        public Dictionary<string, object> ToJson()
        {
            Dictionary<string, object> d = new Dictionary<string, object>();
            d["success"] = Success;
            d["cancelled"] = Cancelled;
            d["error"] = Error ?? "";
            d["details"] = Details ?? "";
            List<object> items = new List<object>();
            foreach (ResultItem i in Items)
            {
                Dictionary<string, object> x = new Dictionary<string, object>();
                x["state"] = i.State.ToString();
                x["text"] = i.Text;
                items.Add(x);
            }
            d["items"] = items;
            return d;
        }

        public static OperationReport FromJson(Dictionary<string, object> d)
        {
            OperationReport r = new OperationReport();
            r.Success = Json.Bool(d, "success");
            r.Cancelled = Json.Bool(d, "cancelled");
            r.Error = Json.Str(d, "error");
            r.Details = Json.Str(d, "details");
            if (r.Error.Length == 0) r.Error = null;
            if (r.Details.Length == 0) r.Details = null;
            foreach (Dictionary<string, object> x in Json.ObjList(d, "items"))
            {
                ItemState s;
                try { s = (ItemState)Enum.Parse(typeof(ItemState), Json.Str(x, "state")); }
                catch (ArgumentException) { s = ItemState.Info; }
                r.Add(s, Json.Str(x, "text"));
            }
            return r;
        }

        public void Merge(OperationReport other)
        {
            Items.AddRange(other.Items);
            if (!other.Success)
            {
                Success = false;
                Cancelled = other.Cancelled;
                Error = other.Error;
                Details = other.Details;
            }
        }
    }

    sealed class InstallOptions
    {
        public InstallScope Scope;
        public bool SetExecutionPolicy;
    }

    sealed class UninstallOptions
    {
        public bool RemoveUserScope;
        public bool RemoveMachineScope;
        public bool RemoveUserData;      // connection.json, trust\ and the desktop shortcut
        public bool RemoveCertificate;
        public bool ReportPolicy;        // add a note with the (unchanged) execution policy
    }

    static class InstallEngine
    {
        static void Check(IProgressSink sink)
        {
            if (sink.Cancelled) throw new OperationCanceledException();
        }

        public static OperationReport Install(InstallOptions o, IProgressSink sink)
        {
            OperationReport r = new OperationReport();
            try
            {
                DoInstall(o, sink, r);
                r.Success = true;
            }
            catch (OperationCanceledException)
            {
                r.Success = false;
                r.Cancelled = true;
                r.Error = "Setup was stopped before it finished. WRAP Client may be partly installed: run setup again to repair or remove it.";
            }
            catch (Exception e)
            {
                r.Fail(e);
            }
            return r;
        }

        // The PowerShell 7 a WRAP Shell shortcut of this scope may start: for all users only a
        // machine-wide one (the Store alias lives in one user's profile).
        public static string PwshForScope(InstallScope scope)
        {
            return PowerShellLocator.FindPwsh(scope == InstallScope.CurrentUser);
        }

        // Why an install cannot work at all, before anything is changed; null when it can.
        public static string Blocker(InstallScope scope, PolicyInfo policy, string pwsh)
        {
            if (policy == null || !policy.GroupPolicyBlocks || pwsh != null) return null;
            return "Group Policy on this computer sets Windows PowerShell's execution policy to " + policy.GroupPolicyValue +
                ", which stops Windows PowerShell 5.1 from loading WrapClient, and PowerShell 7 is not installed" +
                (scope == InstallScope.CurrentUser
                    ? ". Install PowerShell 7 (for example: winget install Microsoft.PowerShell) and run setup again."
                    : " for all users. Install it for all users (for example: winget install --id Microsoft.PowerShell --scope machine) and run setup again, or install just for you.");
        }

        static void DoInstall(InstallOptions o, IProgressSink sink, OperationReport r)
        {
            bool user = o.Scope == InstallScope.CurrentUser;
            if (!user && !Elevation.IsElevated)
                throw new SetupException("Installing for all users needs administrator rights.");
            InstallLayout l = InstallLayout.For(o.Scope);
            ScopeState before = ScopeState.Detect(o.Scope);

            sink.Step(3, "Checking Windows PowerShell");
            PolicyInfo policy = ExecutionPolicy.Detect();
            string blocker = Blocker(o.Scope, policy, PwshForScope(o.Scope));
            if (blocker != null) throw new SetupException(blocker + " Nothing was changed.");
            Check(sink);

            sink.Step(8, user ? "Copying the module for Windows PowerShell 5.1" : "Copying the module for Windows PowerShell 5.1 and PowerShell 7");
            List<string> unlinked = new List<string>();
            if (ReplaceModule(l.WindowsPowerShellModuleRoot)) unlinked.Add(l.WindowsPowerShellModuleRoot);
            Check(sink);
            if (l.PowerShellModuleRoot != null)
            {
                sink.Step(20, "Copying the module for PowerShell 7");
                if (ReplaceModule(l.PowerShellModuleRoot)) unlinked.Add(l.PowerShellModuleRoot);
                Check(sink);
            }
            r.Add(ItemState.Done, "WrapClient " + Product.Version + " installed for Windows PowerShell 5.1 and PowerShell 7, " +
                (user ? "just for you" : "for all users of this computer"));
            Version old = before.Highest;
            if (old != null && old < Product.ParsedVersion)
                r.Add(ItemState.Done, "Replaced the earlier version " + ScopeState.FormatVersion(old));
            else if (old != null && old > Product.ParsedVersion)
                r.Add(ItemState.Warning, "Replaced the newer version " + ScopeState.FormatVersion(old) + " with the older version " + Product.Version);
            foreach (string link in unlinked)
                r.Add(ItemState.Info, link + " was a link to another folder: setup removed the link and installed a copy there; the folder it pointed to was not changed");

            sink.Step(30, "Installing WRAP Shell and the setup program");
            Directory.CreateDirectory(l.ProgramDir);
            // With a BOM: Windows PowerShell 5.1 reads BOM-less scripts in the ANSI code page.
            byte[] bom = new UTF8Encoding(true).GetPreamble();
            byte[] body = Encoding.UTF8.GetBytes(Embedded.ReadText("scripts/WrapShell.ps1"));
            byte[] all = new byte[bom.Length + body.Length];
            Buffer.BlockCopy(bom, 0, all, 0, bom.Length);
            Buffer.BlockCopy(body, 0, all, bom.Length, body.Length);
            FileUtil.WriteAllBytesAtomic(l.ShellScript, all);
            if (!FileUtil.SamePath(Product.ExePath, l.SetupCopy)) FileUtil.CopyContent(Product.ExePath, l.SetupCopy);
            Check(sink);

            sink.Step(40, "Adding WRAP Client to Apps & Features");
            Register(l);
            Check(sink);

            if (o.SetExecutionPolicy)
            {
                PolicyInfo p = policy;
                if (p.CanFix) sink.Step(50, "Allowing Windows PowerShell to load the module");
                if (!p.Known)
                {
                    r.Add(ItemState.Warning, "Could not read Windows PowerShell's execution policy, so it was left as it is: " + p.Error);
                }
                else if (p.ControlledByGroupPolicy)
                {
                    // Reported with the Windows PowerShell check below when it blocks the module.
                    if (!p.BlocksModules)
                        r.Add(ItemState.Done, "Windows PowerShell already loads installed modules (" + p.Describe() + ")");
                }
                else if (p.BlocksModules)
                {
                    ExecutionPolicy.Set(o.Scope);
                    PolicyInfo after = ExecutionPolicy.Detect();
                    if (after.Known && after.BlocksModules)
                        r.Add(ItemState.Warning, "Set the execution policy to RemoteSigned " + (user ? "for your account" : "for this computer") +
                            ", but Windows PowerShell still uses " + after.Describe() + ".");
                    else
                        r.Add(ItemState.Done, "Windows PowerShell may now load installed modules (execution policy RemoteSigned " +
                            (user ? "for your account" : "for this computer") + ")");
                }
                else
                {
                    r.Add(ItemState.Done, "Windows PowerShell already loads installed modules (" + p.Describe() + ")");
                }
                Check(sink);
            }

            sink.Step(60, "Checking that Windows PowerShell 5.1 loads the module");
            ImportCheck c51 = PowerShellLocator.VerifyImport(PowerShellLocator.WindowsPowerShell);
            if (c51.Ok)
            {
                r.Add(ItemState.Done, "Windows PowerShell 5.1 loads the module" + WhereFrom(c51, l));
            }
            else if (c51.PolicyBlocked)
            {
                // Only Group Policy outranks the check's -ExecutionPolicy Bypass. PowerShell 7
                // (checked next) must then load the module, or the install fails.
                r.Add(ItemState.Warning, "Group Policy" + (policy.ControlledByGroupPolicy ? " (execution policy " + policy.GroupPolicyValue + ")" : "") +
                    " stops Windows PowerShell 5.1 from loading the module, and setup cannot change that. Use PowerShell 7: WRAP Shell opens it.");
            }
            else
            {
                throw new SetupException(c51.LaunchFailed
                        ? "The module was copied, but Windows PowerShell could not be started to check it."
                        : "The module was copied, but Windows PowerShell could not load it.",
                    new InvalidOperationException(c51.Error));
            }
            Check(sink);

            // Any PowerShell 7 will do for the check; only a shortcut every user sees needs a
            // machine-wide one.
            string pwsh = PowerShellLocator.FindPwsh(true);
            ImportCheck c7 = null;
            if (pwsh == null)
            {
                r.Add(ItemState.Info, "PowerShell 7 is not installed; the module is ready for it if you install it later");
            }
            else
            {
                sink.Step(75, "Checking that PowerShell 7 loads the module");
                c7 = PowerShellLocator.VerifyImport(pwsh);
                if (c7.Ok) r.Add(ItemState.Done, "PowerShell " + c7.PSVersion + " loads the module" + WhereFrom(c7, l));
                else if (c7.LaunchFailed) r.Add(ItemState.Warning, "PowerShell 7 (" + pwsh + ") could not be started: " + c7.FirstErrorLine);
                else r.Add(ItemState.Warning, "PowerShell 7 could not load the module: " + c7.FirstErrorLine);
            }
            if (!c51.Ok && (c7 == null || !c7.Ok))
            {
                throw new SetupException("Group Policy stops Windows PowerShell 5.1 from loading WrapClient, and PowerShell 7 " +
                    (c7 == null ? "is not installed" : "could not load it either") +
                    ". Install or repair PowerShell 7 (for example: winget install Microsoft.PowerShell) and run setup again.",
                    new InvalidOperationException("Windows PowerShell 5.1: " + c51.Error + (c7 != null ? "\r\n\r\nPowerShell 7: " + c7.Error : "")));
            }
            Check(sink);

            // WRAP Shell starts a PowerShell 7 that was just seen loading the module (for all
            // users: a machine-wide one), else Windows PowerShell.
            string shellPwsh = null;
            if (c7 != null && c7.Ok && (user || FileUtil.SamePath(pwsh, PowerShellLocator.FindPwsh(false)))) shellPwsh = pwsh;
            if (shellPwsh == null && !c51.Ok)
            {
                r.Add(ItemState.Warning, "WRAP Shell for all users opens Windows PowerShell, which Group Policy keeps from loading the module. " +
                    "Install PowerShell 7 for all users (winget install --id Microsoft.PowerShell --scope machine) and repair WRAP Client.");
            }
            sink.Step(90, "Creating Start menu shortcuts");
            Shortcuts.CreateStartMenu(l, shellPwsh);
            try { Shortcuts.RefreshDesktopIfFor(l); } catch (Exception) { }
            r.Add(ItemState.Done, "WRAP Shell (" + (shellPwsh != null ? "PowerShell 7" : "Windows PowerShell") +
                ") and WRAP Client Setup added to the Start menu");
            sink.Step(100, "Done");
        }

        // Notes when PowerShell loaded the module from somewhere other than this install.
        static string WhereFrom(ImportCheck c, InstallLayout l)
        {
            string dir = c.ModuleBase ?? "";
            foreach (string root in l.ModuleRoots) if (FileUtil.IsUnder(dir, root)) return "";
            return dir.Length > 0 ? " (from " + dir + ")" : "";
        }

        // Writes this version next to whatever is there, then removes every other version, then
        // moves the new copy into place: an error leaves the old version usable. A link (a
        // developer's junction to a source tree, say) is removed as a link, never followed:
        // the files it points to are not touched. Returns true when `root` itself was a link.
        static bool ReplaceModule(string root)
        {
            bool wasLink = false;
            if (Directory.Exists(root) && FileUtil.IsReparsePoint(root))
            {
                try { FileUtil.Unlink(root); }
                catch (Exception e) { throw new SetupException("Could not remove the link " + root + ".", e); }
                wasLink = true;
            }
            Directory.CreateDirectory(root);
            string staging = Path.Combine(root, ".staging-" + Guid.NewGuid().ToString("N").Substring(0, 8));
            try
            {
                Embedded.ExtractModule(staging);
                foreach (string d in Directory.GetDirectories(root))
                {
                    if (FileUtil.SamePath(d, staging)) continue;
                    try { FileUtil.DeleteDirectory(d); }   // a link is unlinked, not entered
                    catch (Exception e)
                    {
                        throw new SetupException("Could not remove the installed copy in " + d +
                            ". Close PowerShell windows that use WrapClient and try again.", e);
                    }
                }
                foreach (string f in Directory.GetFiles(root)) FileUtil.DeleteFile(f);
                Directory.Move(staging, Path.Combine(root, Product.Version));
            }
            finally
            {
                try { FileUtil.DeleteDirectory(staging); } catch (Exception) { }
            }
            return wasLink;
        }

        static void Register(InstallLayout l)
        {
            long bytes = FileUtil.DirectorySize(l.WindowsPowerShellModuleRoot) +
                (l.PowerShellModuleRoot == null ? 0 : FileUtil.DirectorySize(l.PowerShellModuleRoot));
            foreach (string f in new string[] { l.SetupCopy, l.ShellScript })
            {
                if (File.Exists(f)) bytes += new FileInfo(f).Length;
            }
            string scopeArg = l.Scope == InstallScope.AllUsers ? " --all-users" : "";
            string exe = ProcessRunner.Quote(l.SetupCopy);
            if (!exe.StartsWith("\"")) exe = "\"" + exe + "\"";
            using (RegistryKey k = l.Hive.CreateSubKey(Product.UninstallKeyPath))
            {
                k.SetValue("DisplayName", Product.Name);
                k.SetValue("DisplayVersion", Product.Version);
                k.SetValue("Publisher", Product.Publisher);
                k.SetValue("DisplayIcon", l.SetupCopy + ",0");
                k.SetValue("InstallLocation", l.ProgramDir);
                k.SetValue("UninstallString", exe + " --uninstall" + scopeArg);
                k.SetValue("QuietUninstallString", exe + " --uninstall --quiet" + scopeArg);
                k.SetValue("ModifyPath", exe);
                k.SetValue("EstimatedSize", (int)Math.Max(1, (bytes + 1023) / 1024), RegistryValueKind.DWord);
                k.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                k.SetValue("InstallDate", DateTime.Now.ToString("yyyyMMdd", CultureInfo.InvariantCulture));
                k.SetValue("Comments", "PowerShell client for WRAP, the Windows Remote Agent Protocol");
            }
        }

        public static OperationReport Uninstall(UninstallOptions o, IProgressSink sink)
        {
            OperationReport r = new OperationReport();
            try
            {
                DoUninstall(o, sink, r);
                r.Success = true;
            }
            catch (OperationCanceledException)
            {
                r.Success = false;
                r.Cancelled = true;
                r.Error = "The uninstall was stopped before it finished; the steps listed here were done. Run setup again to finish removing WRAP Client or to repair it.";
            }
            catch (Exception e)
            {
                r.Fail(e);
            }
            return r;
        }

        static void DoUninstall(UninstallOptions o, IProgressSink sink, OperationReport r)
        {
            if (o.RemoveMachineScope && !Elevation.IsElevated)
                throw new SetupException("Removing the all-users installation needs administrator rights.");
            // Read before %LOCALAPPDATA%\WRAP goes away.
            ConnectionProfile saved = (o.RemoveCertificate || o.RemoveUserData || o.RemoveUserScope) ? ConnectionProfile.LoadSaved() : null;

            // A stop takes effect between the steps (never halfway through removing one scope);
            // the irreversible ones, the saved connection and the certificate, come last.
            int step = 0;
            Check(sink);
            if (o.RemoveMachineScope)
            {
                sink.Step(10, "Removing WRAP Client for all users");
                RemoveScope(InstallLayout.For(InstallScope.AllUsers), r, false);
                step++;
                Check(sink);
            }
            if (o.RemoveUserScope)
            {
                sink.Step(step > 0 ? 50 : 10, "Removing WRAP Client for you");
                // %LOCALAPPDATA%\WRAP also holds the saved connection: keep it for an installation that stays.
                RemoveScope(InstallLayout.For(InstallScope.CurrentUser), r, !o.RemoveUserData);
                Check(sink);
            }
            if (o.RemoveUserData)
            {
                // Only asked for when nothing stays installed for this user.
                if (!o.RemoveUserScope && Directory.Exists(UserData.Dir))
                {
                    sink.Step(70, "Removing your saved connection");
                    SelfLocation.MoveOutIfInside(UserData.Dir);
                    FileUtil.DeleteDirectory(UserData.Dir);
                    r.Add(ItemState.Done, "Removed your saved connection and trust files");
                }
                if (Shortcuts.RemoveDesktopIfFor(InstallLayout.For(InstallScope.AllUsers).ProgramDir) ||
                    Shortcuts.RemoveDesktopIfFor(UserData.Dir))
                {
                    r.Add(ItemState.Done, "Removed the WRAP Shell desktop shortcut");
                }
                Check(sink);
            }
            if (o.RemoveCertificate)
            {
                sink.Step(85, "Removing your WRAP certificate");
                List<string> removed = Credentials.RemoveWrapCertificates(saved == null ? null : saved.CertificateThumbprint);
                if (removed.Count == 0) r.Add(ItemState.Info, "No WRAP certificate was found in your certificate store");
                foreach (string uri in removed) r.Add(ItemState.Done, "Removed your certificate " + uri + " from your certificate store");
            }
            if (o.ReportPolicy)
            {
                sink.Step(95, "Reading the execution policy");
                PolicyInfo p = ExecutionPolicy.Detect();
                r.Add(ItemState.Info, "The Windows PowerShell execution policy was left as it is (" + p.Describe() + ")");
            }
            sink.Step(100, "Done");
        }

        static void RemoveScope(InstallLayout l, OperationReport r, bool keepUserData)
        {
            bool user = l.Scope == InstallScope.CurrentUser;
            foreach (string root in l.ModuleRoots)
            {
                if (!Directory.Exists(root)) continue;
                try { FileUtil.DeleteDirectory(root); }
                catch (Exception e)
                {
                    throw new SetupException("Could not remove " + root + ". Close PowerShell windows that use WrapClient and try again.", e);
                }
                if (user)
                {
                    // Documents\WindowsPowerShell\Modules and its parent, when the install made
                    // them and nothing else uses them.
                    string modules = Path.GetDirectoryName(root);
                    FileUtil.DeleteIfEmpty(modules);
                    FileUtil.DeleteIfEmpty(Path.GetDirectoryName(modules));
                }
            }
            r.Add(ItemState.Done, "Removed the WrapClient module " + (user ? "installed for you" : "installed for all users"));

            FileUtil.DeleteFile(l.ShellShortcut);
            FileUtil.DeleteFile(l.SetupShortcut);
            FileUtil.DeleteIfEmpty(l.StartMenuDir);
            bool desktop = Shortcuts.RemoveDesktopIfFor(l.ProgramDir);
            r.Add(ItemState.Done, desktop ? "Removed the Start menu and desktop shortcuts" : "Removed the Start menu shortcuts");

            try { l.Hive.DeleteSubKeyTree(Product.UninstallKeyPath, false); }
            catch (Exception e) { throw new SetupException("Could not remove WRAP Client from Apps & Features.", e); }

            if (Directory.Exists(l.ProgramDir) && user && keepUserData)
            {
                SelfLocation.MoveOutIfInside(l.ProgramDir);
                try
                {
                    FileUtil.DeleteFile(l.SetupCopy);
                    FileUtil.DeleteFile(l.ShellScript);
                }
                catch (Exception e) { throw new SetupException("Could not remove WRAP Shell from " + l.ProgramDir + ".", e); }
                r.Add(ItemState.Done, "Removed WRAP Shell and the setup program; your saved connection stays for the all-users installation");
            }
            else if (Directory.Exists(l.ProgramDir))
            {
                SelfLocation.MoveOutIfInside(l.ProgramDir);
                try { FileUtil.DeleteDirectory(l.ProgramDir); }
                catch (Exception e) { throw new SetupException("Could not remove " + l.ProgramDir + ".", e); }
                r.Add(ItemState.Done, user ? "Removed WRAP Shell, the setup program and your saved connection" : "Removed " + l.ProgramDir);
            }
        }
    }
}
