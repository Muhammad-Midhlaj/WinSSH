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

        public bool HasModule { get { return WindowsPowerShellVersions.Count > 0 || PowerShellVersions.Count > 0; } }
        public bool Installed { get { return HasModule || RegisteredVersion != null; } }
        public bool Registered { get { return RegisteredVersion != null; } }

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
            string b64 = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
            return "-NoLogo -NoProfile -NonInteractive " + (bypass ? "-ExecutionPolicy Bypass " : "") + "-EncodedCommand " + b64;
        }

        // Runs a fixed script (never built from user input) and returns its output.
        public static ProcessResult RunScript(string exe, string script, bool bypass, string stdin, int timeoutMs, Func<bool> cancelled)
        {
            return ProcessRunner.Run(exe, EncodedCommandArgs(script, bypass), stdin, timeoutMs, CleanEnvironment(), cancelled);
        }

        // Imports the installed module by name, exactly as a user's shell would, and returns
        // "<version>|<module folder>|<PowerShell version>".
        public static string VerifyImport(string exe, out string error)
        {
            string script =
                "$ErrorActionPreference = 'Stop'\n" +
                "Import-Module " + Product.ModuleName + " -RequiredVersion " + Product.Version + "\n" +
                "$m = Get-Module " + Product.ModuleName + "\n" +
                "'WRAPIMPORT=' + $m.Version.ToString() + '|' + $m.ModuleBase + '|' + $PSVersionTable.PSVersion.ToString()\n";
            ProcessResult r = RunScript(exe, script, true, null, 120000, null);
            foreach (string line in r.StdOut.Split('\n'))
            {
                string t = line.Trim();
                if (t.StartsWith("WRAPIMPORT=", StringComparison.Ordinal))
                {
                    error = null;
                    return t.Substring("WRAPIMPORT=".Length);
                }
            }
            error = (r.TimedOut ? "timed out" : "exit code " + r.ExitCode) + "\r\n" + (r.StdErr + r.StdOut).Trim();
            return null;
        }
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
                if (process == "Undefined")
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

        // What "WRAP Shell" starts: PowerShell 7 when the user has it, else Windows PowerShell.
        // A shortcut every account uses only takes a machine-wide pwsh.exe: the Store alias
        // lives in one user's profile.
        public static void ShellCommand(InstallLayout l, bool forThisUserOnly, out string exe, out string arguments)
        {
            string pwsh = PowerShellLocator.FindPwsh(forThisUserOnly);
            exe = pwsh ?? PowerShellLocator.WindowsPowerShell;
            arguments = "-NoExit -NoProfile -ExecutionPolicy Bypass -File " + ProcessRunner.Quote(l.ShellScript);
        }

        public static void CreateStartMenu(InstallLayout l)
        {
            Directory.CreateDirectory(l.StartMenuDir);
            string exe, args;
            ShellCommand(l, l.Scope == InstallScope.CurrentUser, out exe, out args);
            Create(l.ShellShortcut, exe, args, l.SetupCopy + ",0", "PowerShell connected to your WRAP host");
            Create(l.SetupShortcut, l.SetupCopy, "", l.SetupCopy + ",0", "Set up the WRAP connection, update or uninstall WRAP Client");
        }

        public static void CreateDesktop(InstallLayout l)
        {
            string exe, args;
            ShellCommand(l, true, out exe, out args);
            Create(UserData.DesktopShortcut, exe, args, l.SetupCopy + ",0", "PowerShell connected to your WRAP host");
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

        static void DoInstall(InstallOptions o, IProgressSink sink, OperationReport r)
        {
            bool user = o.Scope == InstallScope.CurrentUser;
            if (!user && !Elevation.IsElevated)
                throw new SetupException("Installing for all users needs administrator rights.");
            InstallLayout l = InstallLayout.For(o.Scope);
            ScopeState before = ScopeState.Detect(o.Scope);

            sink.Step(5, "Preparing");
            Check(sink);
            sink.Step(10, user ? "Copying the module for Windows PowerShell 5.1" : "Copying the module for Windows PowerShell 5.1 and PowerShell 7");
            ReplaceModule(l.WindowsPowerShellModuleRoot);
            Check(sink);
            if (l.PowerShellModuleRoot != null)
            {
                sink.Step(25, "Copying the module for PowerShell 7");
                ReplaceModule(l.PowerShellModuleRoot);
                Check(sink);
            }
            r.Add(ItemState.Done, "WrapClient " + Product.Version + " installed for Windows PowerShell 5.1 and PowerShell 7, " +
                (user ? "just for you" : "for all users of this computer"));
            Version old = before.Highest;
            if (old != null && old < Product.ParsedVersion)
                r.Add(ItemState.Done, "Replaced the earlier version " + ScopeState.FormatVersion(old));

            sink.Step(40, "Installing WRAP Shell and the setup program");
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

            sink.Step(55, "Adding WRAP Client to Apps & Features");
            Register(l);
            Check(sink);

            sink.Step(65, "Creating Start menu shortcuts");
            Shortcuts.CreateStartMenu(l);
            r.Add(ItemState.Done, "WRAP Shell and WRAP Client Setup added to the Start menu");
            Check(sink);

            if (o.SetExecutionPolicy)
            {
                sink.Step(75, "Allowing Windows PowerShell to load the module");
                PolicyInfo p = ExecutionPolicy.Detect();
                if (!p.Known)
                {
                    r.Add(ItemState.Warning, "Could not read Windows PowerShell's execution policy, so it was left as it is: " + p.Error);
                }
                else if (p.ControlledByGroupPolicy)
                {
                    r.Add(ItemState.Warning, "Group Policy sets Windows PowerShell's execution policy to " + p.GroupPolicyValue +
                        ", so setup left it alone. Use WRAP Shell or PowerShell 7.");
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

            sink.Step(85, "Checking that Windows PowerShell 5.1 loads the module");
            string err;
            string ok = PowerShellLocator.VerifyImport(PowerShellLocator.WindowsPowerShell, out err);
            if (ok == null)
                throw new SetupException("The module was copied, but Windows PowerShell could not load it.", new InvalidOperationException(err));
            r.Add(ItemState.Done, "Windows PowerShell 5.1 loads the module" + WhereFrom(ok, l));
            Check(sink);

            // Any PowerShell 7 will do for the check; only a shortcut every user sees needs a
            // machine-wide one.
            string pwsh = PowerShellLocator.FindPwsh(true);
            if (pwsh == null)
            {
                r.Add(ItemState.Info, "PowerShell 7 is not installed; the module is ready for it if you install it later");
            }
            else
            {
                sink.Step(93, "Checking that PowerShell 7 loads the module");
                string ok7 = PowerShellLocator.VerifyImport(pwsh, out err);
                if (ok7 == null) r.Add(ItemState.Warning, "PowerShell 7 could not load the module: " + FirstLine(err));
                else r.Add(ItemState.Done, "PowerShell " + Field(ok7, 2) + " loads the module" + WhereFrom(ok7, l));
            }
            sink.Step(100, "Done");
        }

        static string Field(string verify, int index)
        {
            string[] parts = verify.Split('|');
            return parts.Length > index ? parts[index] : "";
        }

        // Notes when PowerShell loaded the module from somewhere other than this install.
        static string WhereFrom(string verify, InstallLayout l)
        {
            string dir = Field(verify, 1);
            foreach (string root in l.ModuleRoots) if (FileUtil.IsUnder(dir, root)) return "";
            return " (from " + dir + ")";
        }

        static string FirstLine(string s)
        {
            if (s == null) return "";
            string[] lines = s.Replace("\r", "").Split('\n');
            foreach (string line in lines) if (line.Trim().Length > 0 && !line.StartsWith("exit code")) return line.Trim();
            return lines[0];
        }

        // Writes this version next to whatever is there, then removes every other version, then
        // moves the new copy into place: an error leaves the old version usable.
        static void ReplaceModule(string root)
        {
            Directory.CreateDirectory(root);
            string staging = Path.Combine(root, ".staging-" + Guid.NewGuid().ToString("N").Substring(0, 8));
            try
            {
                Embedded.ExtractModule(staging);
                foreach (string d in Directory.GetDirectories(root))
                {
                    if (FileUtil.SamePath(d, staging)) continue;
                    try { FileUtil.DeleteDirectory(d); }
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

            int step = 0;
            if (o.RemoveMachineScope)
            {
                sink.Step(10, "Removing WRAP Client for all users");
                RemoveScope(InstallLayout.For(InstallScope.AllUsers), r, false);
                step++;
            }
            if (o.RemoveUserScope)
            {
                sink.Step(step > 0 ? 50 : 10, "Removing WRAP Client for you");
                // %LOCALAPPDATA%\WRAP also holds the saved connection: keep it for an installation that stays.
                RemoveScope(InstallLayout.For(InstallScope.CurrentUser), r, !o.RemoveUserData);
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
