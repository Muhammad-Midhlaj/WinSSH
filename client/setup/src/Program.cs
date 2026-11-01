// wrap-client-setup.exe: the WRAP Client setup wizard and its command line.
//
//   wrap-client-setup.exe                         the wizard
//   wrap-client-setup.exe --quiet [--all-users]   unattended install
//   wrap-client-setup.exe --uninstall [--quiet] [--all-users] [--keep-certificate]
//
// Internal arguments: --elevated-child --result-pipe <name> (the elevated relaunch), --temp-copy
// (the wizard restarted from a temporary copy), --machine-only. Hidden diagnostics for automated
// tests: --render-pages <dir>, --diag-test-connection <connection.json> [--pfx <file>]
// [--diag-cancel-after <s>] [--diag-grace-ms <ms>], --diag-policy, --diag-state,
// --diag-gui-install <connection.json> --pfx <file>, --diag-gui-uninstall,
// --diag-elevation-channel, and --diag-simulate-group-policy <AllSigned|Restricted> (with a
// per-user --quiet install or a diagnostic: behave as if Group Policy set that policy).
using System;
using System.Collections.Generic;
using System.Text;
using System.Windows.Forms;

namespace WrapSetup
{
    sealed class CommandLine
    {
        public bool Help;
        public bool Quiet;
        public bool AllUsers;
        public bool Uninstall;
        public bool KeepCertificate;
        public bool SetExecutionPolicy;
        public string LogFile;

        public bool ElevatedChild;
        public string ResultPipe;
        public bool TempCopy;
        public bool MachineOnly;

        public string RenderPages;
        public string DiagTestConnection;
        public string DiagPair;
        public string Name;
        public string Pfx;
        public bool DiagPolicy;
        public bool DiagState;
        public string DiagGuiInstall;
        public bool DiagGuiUninstall;
        public bool DiagElevationChannel;
        public string DiagSimulateGroupPolicy;
        public int DiagCancelAfter;
        public int DiagGraceMs = -1;

        public static CommandLine Parse(string[] args)
        {
            CommandLine c = new CommandLine();
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i];
                switch (a.ToLowerInvariant())
                {
                    case "--help": case "-h": case "/?": case "-?": c.Help = true; break;
                    case "--quiet": case "/quiet": c.Quiet = true; break;
                    case "--all-users": c.AllUsers = true; break;
                    case "--uninstall": case "/uninstall": c.Uninstall = true; break;
                    case "--keep-certificate": c.KeepCertificate = true; break;
                    case "--set-execution-policy": c.SetExecutionPolicy = true; break;
                    case "--log": c.LogFile = Value(args, ref i, a); break;
                    case "--elevated-child": c.ElevatedChild = true; break;
                    case "--result-pipe": c.ResultPipe = Value(args, ref i, a); break;
                    case "--temp-copy": c.TempCopy = true; break;
                    case "--machine-only": c.MachineOnly = true; break;
                    case "--render-pages": c.RenderPages = Value(args, ref i, a); break;
                    case "--diag-test-connection": c.DiagTestConnection = Value(args, ref i, a); break;
                    case "--pfx": c.Pfx = Value(args, ref i, a); break;
                    case "--diag-pair": c.DiagPair = Value(args, ref i, a); break;
                    case "--name": c.Name = Value(args, ref i, a); break;
                    case "--diag-policy": c.DiagPolicy = true; break;
                    case "--diag-state": c.DiagState = true; break;
                    case "--diag-gui-install": c.DiagGuiInstall = Value(args, ref i, a); break;
                    case "--diag-gui-uninstall": c.DiagGuiUninstall = true; break;
                    case "--diag-elevation-channel": c.DiagElevationChannel = true; break;
                    case "--diag-simulate-group-policy": c.DiagSimulateGroupPolicy = Value(args, ref i, a); break;
                    case "--diag-cancel-after": c.DiagCancelAfter = Number(args, ref i, a); break;
                    case "--diag-grace-ms": c.DiagGraceMs = Number(args, ref i, a); break;
                    default: throw new ArgumentException("unknown argument " + a);
                }
            }
            if (c.DiagSimulateGroupPolicy != null && c.DiagSimulateGroupPolicy != "AllSigned" && c.DiagSimulateGroupPolicy != "Restricted")
                throw new ArgumentException("--diag-simulate-group-policy takes AllSigned or Restricted");
            if (c.DiagSimulateGroupPolicy != null && (c.ElevatedChild || c.AllUsers))
                throw new ArgumentException("--diag-simulate-group-policy is for per-user tests only");
            if ((c.DiagCancelAfter > 0 || c.DiagGraceMs >= 0) && c.DiagTestConnection == null)
                throw new ArgumentException("--diag-cancel-after and --diag-grace-ms are for --diag-test-connection");
            if (c.ElevatedChild && !c.Quiet) throw new ArgumentException("--elevated-child needs --quiet");
            if (c.SetExecutionPolicy && c.Uninstall) throw new ArgumentException("--set-execution-policy is for installing");
            if (c.KeepCertificate && !c.Uninstall && c.DiagPair == null) throw new ArgumentException("--keep-certificate is for --uninstall");
            if (c.Name != null && c.DiagPair == null) throw new ArgumentException("--name is for --diag-pair");
            return c;
        }

        static string Value(string[] args, ref int i, string name)
        {
            if (i + 1 >= args.Length || args[i + 1].StartsWith("--")) throw new ArgumentException(name + " needs a value");
            return args[++i];
        }

        static int Number(string[] args, ref int i, string name)
        {
            int n;
            if (!int.TryParse(Value(args, ref i, name), out n) || n < 0) throw new ArgumentException(name + " needs a number");
            return n;
        }
    }

    static class Program
    {
        public const int ExitOk = 0;
        public const int ExitFailed = 1;
        public const int ExitUsage = 2;
        public const int ExitNeedsAdmin = 3;

        [STAThread]
        static int Main(string[] args)
        {
            CommandLine cl;
            try
            {
                cl = CommandLine.Parse(args);
            }
            catch (ArgumentException e)
            {
                Log.Init(null, true);
                string text = "wrap-client-setup: " + e.Message + ". Run wrap-client-setup.exe --help for the options.";
                if (Log.HasConsole) Log.Line(text);
                else MessageBox.Show(text, Product.Name + " Setup", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return ExitUsage;
            }

            if (cl.Help) return Usage();
            TestHooks.SimulatedGroupPolicy = cl.DiagSimulateGroupPolicy;
            if (cl.RenderPages != null) return Diagnostics.RenderPages(cl.RenderPages);
            if (cl.DiagTestConnection != null) return Diagnostics.TestConnection(cl.DiagTestConnection, cl.Pfx, cl.DiagCancelAfter, cl.DiagGraceMs);
            if (cl.DiagPair != null) return Diagnostics.Pair(cl.DiagPair, cl.Name, cl.KeepCertificate);
            if (cl.DiagPolicy) return Diagnostics.Policy();
            if (cl.DiagState) return Diagnostics.State();
            if (cl.DiagGuiInstall != null) return Diagnostics.GuiInstall(cl.DiagGuiInstall, cl.Pfx);
            if (cl.DiagGuiUninstall) return Diagnostics.GuiUninstall(cl);
            if (cl.DiagElevationChannel) return Diagnostics.ElevationChannel();

            if (cl.ElevatedChild)
            {
                int rc = RunElevatedChild(cl);
                SelfLocation.RunCleanupAtExit();
                return rc;
            }
            if (cl.Quiet)
            {
                int rc = cl.Uninstall ? Unattended.Uninstall(cl) : Unattended.Install(cl);
                SelfLocation.RunCleanupAtExit();
                return rc;
            }

            // The wizard. Started from an installed copy (Start menu, Apps & Features), it moves
            // to a temporary copy first, so an uninstall can remove the program folder.
            if (cl.TempCopy) SelfLocation.ScheduleCleanupOfSelf();
            else if (InstallLayout.ScopeOfProgramPath(Product.ExePath) != null && SelfLocation.RelaunchFromTemp(args)) return ExitOk;

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            int code = Wizard.Run(cl);
            SelfLocation.RunCleanupAtExit();
            return code;
        }

        public static string UsageText()
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("WRAP Client Setup " + Product.Version + " - installs the WrapClient PowerShell module and sets up");
            sb.AppendLine("the connection to a WRAP host.");
            sb.AppendLine();
            sb.AppendLine("  wrap-client-setup.exe");
            sb.AppendLine("      Opens the setup wizard.");
            sb.AppendLine("  wrap-client-setup.exe --quiet [--all-users] [--set-execution-policy] [--log <file>]");
            sb.AppendLine("      Installs without asking.");
            sb.AppendLine("  wrap-client-setup.exe --uninstall [--quiet] [--all-users] [--keep-certificate] [--log <file>]");
            sb.AppendLine("      Removes WRAP Client (the wizard asks first unless --quiet is given).");
            sb.AppendLine();
            sb.AppendLine("  --all-users             all users of this computer (with --quiet: from an elevated prompt);");
            sb.AppendLine("                          without it, just for you (no administrator rights needed)");
            sb.AppendLine("  --set-execution-policy  let Windows PowerShell 5.1 load the module: RemoteSigned for your");
            sb.AppendLine("                          account (with --all-users: for this computer), unless Group Policy");
            sb.AppendLine("                          sets it. PowerShell 7 needs nothing.");
            sb.AppendLine("  --keep-certificate      keep your WRAP agent certificate in your certificate store");
            sb.AppendLine("  --log <file>            append what happens to <file>");
            sb.AppendLine();
            sb.AppendLine("Exit codes: 0 done, 1 failed, 2 wrong arguments, 3 administrator rights needed.");
            sb.AppendLine("From PowerShell: Start-Process wrap-client-setup.exe '--quiet' -Wait -PassThru | Select-Object ExitCode");
            return sb.ToString();
        }

        static int Usage()
        {
            Log.Init(null, true);
            if (Log.HasConsole)
            {
                Console.Out.WriteLine();
                Console.Out.Write(UsageText());
            }
            else
            {
                MessageBox.Show(UsageText(), Product.Name + " Setup", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            return ExitOk;
        }

        static int RunElevatedChild(CommandLine cl)
        {
            using (Elevation.PipeReporter reporter = Elevation.PipeReporter.Connect(cl.ResultPipe))
            {
                OperationReport r;
                if (!Elevation.IsElevated)
                {
                    r = new OperationReport();
                    r.Error = "The administrator part of setup did not get administrator rights.";
                    reporter.Result(r);
                    return ExitNeedsAdmin;
                }
                if (cl.Uninstall)
                {
                    UninstallOptions o = new UninstallOptions();
                    o.RemoveMachineScope = true;
                    r = InstallEngine.Uninstall(o, reporter);
                }
                else
                {
                    InstallOptions o = new InstallOptions();
                    o.Scope = InstallScope.AllUsers;
                    o.SetExecutionPolicy = cl.SetExecutionPolicy;
                    r = InstallEngine.Install(o, reporter);
                }
                reporter.Result(r);
                return r.Success ? ExitOk : ExitFailed;
            }
        }
    }

    // --quiet: no window; messages go to the calling console (if any) and to --log.
    static class Unattended
    {
        sealed class LogSink : IProgressSink
        {
            public void Step(int percent, string text) { if (percent < 100) Log.Line("  " + text); }
            public bool Cancelled { get { return false; } }
        }

        static void Write(OperationReport r)
        {
            foreach (ResultItem i in r.Items)
            {
                string tag = i.State == ItemState.Done ? "[ok]  " : i.State == ItemState.Info ? "[--]  " : i.State == ItemState.Warning ? "[!]   " : "[x]   ";
                Log.Line(tag + i.Text);
            }
            if (!r.Success)
            {
                Log.Line("error: " + r.Error);
                if (!string.IsNullOrEmpty(r.Details)) Log.Line(r.Details);
            }
        }

        public static int Install(CommandLine cl)
        {
            Log.Init(cl.LogFile, true);
            InstallScope scope = cl.AllUsers ? InstallScope.AllUsers : InstallScope.CurrentUser;
            Log.Line("WRAP Client Setup " + Product.Version + ": installing " + (cl.AllUsers ? "for all users" : "for the current user"));
            if (cl.AllUsers && !Elevation.IsElevated)
            {
                Log.Line("error: --all-users needs administrator rights; run it from an elevated prompt (Run as administrator).");
                return Program.ExitNeedsAdmin;
            }
            InstallOptions o = new InstallOptions();
            o.Scope = scope;
            o.SetExecutionPolicy = cl.SetExecutionPolicy;
            OperationReport r = InstallEngine.Install(o, new LogSink());
            if (r.Success && !cl.SetExecutionPolicy)
            {
                // (When Group Policy blocks it, the report already says so: nothing to change.)
                PolicyInfo p = ExecutionPolicy.Detect();
                if (p.Known && p.BlocksModules && !p.ControlledByGroupPolicy)
                    r.Add(ItemState.Warning, "Windows PowerShell 5.1's execution policy (" + p.Describe() + ") blocks the module outside WRAP Shell; " +
                        "--set-execution-policy changes it to RemoteSigned. PowerShell 7 is not affected.");
            }
            Write(r);
            Log.Line(r.Success ? "done" : "failed");
            return r.Success ? Program.ExitOk : Program.ExitFailed;
        }

        public static int Uninstall(CommandLine cl)
        {
            Log.Init(cl.LogFile, true);
            InstalledState s = InstalledState.Detect();
            UninstallOptions o = new UninstallOptions();
            if (cl.AllUsers)
            {
                Log.Line("WRAP Client Setup " + Product.Version + ": removing WRAP Client for all users");
                if (!Elevation.IsElevated)
                {
                    Log.Line("error: --all-users needs administrator rights; run it from an elevated prompt (Run as administrator).");
                    return Program.ExitNeedsAdmin;
                }
                if (!s.Machine.Installed) { Log.Line("WRAP Client is not installed for all users."); return Program.ExitOk; }
                o.RemoveMachineScope = true;
                if (!cl.MachineOnly)
                {
                    o.RemoveUserData = !s.User.Installed;
                    o.RemoveCertificate = !cl.KeepCertificate && !s.User.Installed;
                    o.ReportPolicy = true;
                }
            }
            else
            {
                Log.Line("WRAP Client Setup " + Product.Version + ": removing WRAP Client for the current user");
                if (!s.User.Installed) { Log.Line("WRAP Client is not installed for the current user."); return Program.ExitOk; }
                o.RemoveUserScope = true;
                // While an all-users installation stays, it keeps using the saved connection.
                o.RemoveUserData = !s.Machine.Installed;
                o.RemoveCertificate = !cl.KeepCertificate && !s.Machine.Installed;
                o.ReportPolicy = true;
            }
            OperationReport r = InstallEngine.Uninstall(o, new LogSink());
            Write(r);
            Log.Line(r.Success ? "done" : "failed");
            return r.Success ? Program.ExitOk : Program.ExitFailed;
        }
    }
}
