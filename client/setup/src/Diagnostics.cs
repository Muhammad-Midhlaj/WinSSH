// Hidden command-line modes for automated testing (not in the usage text):
//   --render-pages <dir>                       every page state as PNG, at 96 and 144 DPI
//   --diag-test-connection <connection.json> [--pfx <file>]
//                                              the validation, import and connection test the
//                                              wizard uses (PFX password: WRAP_SETUP_PFX_PASSWORD)
//   --diag-pair <connection.json> [--name <agent>] [--keep-certificate]
//                                              the pairing the connection page runs: prints the
//                                              token, waits for `wrapd pair approve` on the host,
//                                              tests the connection with the new certificate
//   --diag-policy                             the execution policy and what setup would run
//   --diag-state                               what is installed and saved
//   --diag-gui-install <connection.json> --pfx <file>
//   --diag-gui-uninstall                       the real wizard window, off-screen, clicked through
//                                              (never changes the execution policy)
//   --diag-elevation-channel                   the elevated relaunch's pipe, without a UAC prompt
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Windows.Forms;

namespace WrapSetup
{
    static class Diagnostics
    {
        // ---- --diag-test-connection ------------------------------------------------------------

        // The files of the user's key stores (CNG and CAPI), to show that a test leaves no key.
        static List<string> KeyFiles()
        {
            List<string> files = new List<string>();
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string sid;
            using (System.Security.Principal.WindowsIdentity id = System.Security.Principal.WindowsIdentity.GetCurrent()) sid = id.User.Value;
            foreach (string dir in new string[] { Path.Combine(appData, @"Microsoft\Crypto\Keys"), Path.Combine(appData, @"Microsoft\Crypto\RSA\" + sid) })
            {
                try { if (Directory.Exists(dir)) files.AddRange(Directory.GetFiles(dir)); }
                catch (Exception) { }
            }
            return files;
        }

        static int NewKeyFiles(List<string> before)
        {
            int n = 0;
            foreach (string f in KeyFiles()) if (!before.Contains(f)) { n++; Log.Line("  key file left behind: " + f); }
            return n;
        }

        static void LogRun(string what, ConnectionTester.TestRun run)
        {
            ConnectionTestResult r = run.Result;
            Log.Line(what + ": " + (r.Success ? "success" : r.Cancelled ? "stopped" : "failure") + " [" + r.Kind + "] " + r.Summary.Replace("\r\n", " | "));
            Log.Line("  process " + (run.Killed ? "was killed after the grace period" : "ended by itself") +
                (run.KeyReported == null ? "; no temporary key" :
                 "; temporary " + run.KeyReported + (run.KeyDeletedBySetup ? " was still there and was deleted by setup" : " was deleted by the script")));
        }

        public static int TestConnection(string jsonPath, string pfxPath, int cancelAfterSec, int graceMs)
        {
            Log.Init(null, true);
            ConnectionProfile p;
            try { p = ConnectionProfile.Load(jsonPath); }
            catch (Exception e) { Log.Line("cannot read " + jsonPath + ": " + e.Message); return Program.ExitUsage; }
            Log.Line("connection: " + p.HostUri + " " + p.Where + "; trust folder " + p.TrustDir);
            PolicyInfo policy = ExecutionPolicy.Detect();
            Log.Line("test runs with: " + ConnectionTester.ChooseExe(policy) + " (execution policy " + policy.Describe() + ")");
            string cert = p.CertificateThumbprint;

            if (cancelAfterSec > 0)
            {
                // Stops the test after `cancelAfterSec` seconds, as Cancel / Esc does, and checks
                // that nothing is left in the user's key store.
                string password = Environment.GetEnvironmentVariable("WRAP_SETUP_PFX_PASSWORD") ?? "";
                string what = string.IsNullOrEmpty(pfxPath) ? cert : pfxPath;
                if (!string.IsNullOrEmpty(pfxPath)) p.AgentUri = PfxCheck.Validate(pfxPath, password).AgentUri ?? "";
                List<string> keysBefore = KeyFiles();
                DateTime stopAt = DateTime.UtcNow.AddSeconds(cancelAfterSec);
                DateTime started = DateTime.UtcNow;
                ConnectionTester.TestRun run = ConnectionTester.RunDetailed(p, what, password,
                    delegate { return DateTime.UtcNow >= stopAt; }, policy, graceMs >= 0 ? graceMs : ConnectionTester.GraceMs);
                Log.Line("stopped after " + cancelAfterSec + " s (grace " + (graceMs >= 0 ? graceMs : ConnectionTester.GraceMs) + " ms); ended after " +
                    (int)(DateTime.UtcNow - started).TotalSeconds + " s");
                LogRun("stopped test", run);
                int left = NewKeyFiles(keysBefore);
                Log.Line("key files left behind: " + left);
                return run.Result.Cancelled && left == 0 ? Program.ExitOk : Program.ExitFailed;
            }

            if (!string.IsNullOrEmpty(pfxPath))
            {
                string password = Environment.GetEnvironmentVariable("WRAP_SETUP_PFX_PASSWORD") ?? "";
                PfxCheck c = PfxCheck.Validate(pfxPath, password);
                Log.Line("certificate check: " + c.State + ": " + c.Message);
                if (c.State == CheckState.Error || c.State == CheckState.Empty) return Program.ExitFailed;
                TrustCheck t0 = TrustCheck.Validate(p.TrustDir, p.Mode == ConnectionMode.Relay);
                if (t0.State == CheckState.Ok && p.Problems().Count == 0)
                {
                    // What "Test connection" does before Next: the .pfx file itself.
                    p.AgentUri = c.AgentUri;
                    List<string> keysBefore = KeyFiles();
                    ConnectionTester.TestRun before = ConnectionTester.RunDetailed(p, pfxPath, password, null, policy, ConnectionTester.GraceMs);
                    LogRun("test with the .pfx file (before import)", before);
                    Log.Line("  key files left behind: " + NewKeyFiles(keysBefore));
                }
                string thumb = Credentials.Import(pfxPath, password, p.CertificateThumbprint);
                Log.Line("imported into Cert:\\CurrentUser\\My: " + thumb + " (" + c.AgentUri + ")");
                cert = thumb;
                p.CertificateThumbprint = thumb;
                p.AgentUri = c.AgentUri;
            }
            else
            {
                X509Certificate2 c = Credentials.FindInStore(cert);
                if (c == null) { Log.Line("certificate " + cert + " is not in Cert:\\CurrentUser\\My"); return Program.ExitFailed; }
                PfxCheck pc = PfxCheck.Describe(c);
                Log.Line("certificate in store: " + pc.State + ": " + pc.Message);
                p.AgentUri = pc.AgentUri;
            }
            TrustCheck t = TrustCheck.Validate(p.TrustDir, p.Mode == ConnectionMode.Relay);
            Log.Line("trust check: " + t.State + ": " + t.Message);
            if (t.State != CheckState.Ok) return Program.ExitFailed;
            List<FieldProblem> problems = p.Problems();
            foreach (FieldProblem s in problems) Log.Line("host field " + s.Field + ": " + s.Message);
            if (problems.Count > 0) return Program.ExitFailed;

            ConnectionTestResult r = ConnectionTester.Run(p, cert, null, null, policy);
            Log.Line("result (certificate " + cert + " from Cert:\\CurrentUser\\My): " + (r.Success ? "success" : "failure") + " [" + r.Kind + "]");
            Log.Line("summary: " + r.Summary);
            if (!string.IsNullOrEmpty(r.Allowed)) Log.Line("allowed: " + r.Allowed.Replace("\r\n", "\n").Replace("\n", "\n         "));
            if (r.Success) Log.Line("checklist: " + r.ChecklistText().Replace("\r\n", "\n").Replace("\n", "\n           "));
            Log.Line("details: " + (r.Details ?? "").Replace("\r\n", "\n").Replace("\n", "\n         "));
            return r.Success ? Program.ExitOk : Program.ExitFailed;
        }

        // ---- --diag-pair ------------------------------------------------------------------------
        // The pairing the connection page runs (PairingRunner over scripts/Pair.ps1), from the
        // console: the line "pairing token: <token>" appears as soon as the host accepted the
        // request, so a driver can run `wrapd pair approve <token>` on the host; then the
        // result. On success the connection test runs with the new certificate (what Next does),
        // and the certificate and its key are removed again unless --keep-certificate is given.

        public static int Pair(string jsonPath, string name, bool keep)
        {
            Log.Init(null, true);
            ConnectionProfile p;
            try { p = ConnectionProfile.Load(jsonPath); }
            catch (Exception e) { Log.Line("cannot read " + jsonPath + ": " + e.Message); return Program.ExitUsage; }
            if (string.IsNullOrEmpty(name)) name = Names.DefaultAgentName();
            Log.Line("connection: " + p.HostUri + " " + p.Where + "; trust folder " + p.TrustDir);
            Log.Line("agent name: " + name + " (wrap://agent/" + name + ")");
            PolicyInfo policy = ExecutionPolicy.Detect();
            Log.Line("pairing runs with: " + ConnectionTester.ChooseExe(policy) + " (execution policy " + policy.Describe() + ")");
            TrustCheck t = TrustCheck.Validate(p.TrustDir, p.Mode == ConnectionMode.Relay);
            Log.Line("trust check: " + t.State + ": " + t.Message);
            if (t.State != CheckState.Ok) return Program.ExitFailed;
            List<FieldProblem> problems = p.Problems();
            foreach (FieldProblem s in problems) Log.Line("host field " + s.Field + ": " + s.Message);
            if (problems.Count > 0) return Program.ExitFailed;

            List<string> keysBefore = KeyFiles();
            DateTime started = DateTime.UtcNow;
            PairingResult r = PairingRunner.Run(p, name, null, policy, delegate(string token)
            {
                Log.Line("pairing token: " + token);
                Log.Line("waiting for the approval (wrapd pair approve on the host) ...");
            });
            Log.Line("pairing: " + (r.Success ? "success" : r.Cancelled ? "stopped" : "failure") + " [" + r.Kind + "] after " +
                (int)(DateTime.UtcNow - started).TotalSeconds + " s");
            Log.Line("summary: " + r.Summary);
            Log.Line("details: " + (r.Details ?? "").Replace("\r\n", "\n").Replace("\n", "\n         "));
            if (!r.Success)
            {
                Log.Line("key files left behind: " + NewKeyFiles(keysBefore));
                return Program.ExitFailed;
            }

            // What the wizard does with the result: the certificate becomes the connection's.
            X509Certificate2 c = Credentials.FindInStore(r.Thumbprint);
            if (c == null) { Log.Line("certificate " + r.Thumbprint + " is not in Cert:\\CurrentUser\\My"); return Program.ExitFailed; }
            PfxCheck pc = PfxCheck.Describe(c);
            Log.Line("certificate in store: " + pc.State + ": " + pc.Message + (c.HasPrivateKey ? "; private key attached" : "; NO private key"));
            Log.Line("principal: " + r.Principal + "; valid until " + Names.FormatDate(r.NotAfter) + " (" + Names.TimeLeft(r.NotAfter) + ")");
            p.CertificateThumbprint = r.Thumbprint;
            p.AgentUri = r.Principal;
            ConnectionTestResult tr = ConnectionTester.Run(p, r.Thumbprint, null, null, policy);
            Log.Line("connection test (certificate " + r.Thumbprint + " from Cert:\\CurrentUser\\My): " + (tr.Success ? "success" : "failure") + " [" + tr.Kind + "]");
            Log.Line("summary: " + tr.Summary);
            if (!string.IsNullOrEmpty(tr.Allowed)) Log.Line("allowed: " + tr.Allowed.Replace("\r\n", "\n").Replace("\n", "\n         "));
            if (tr.Success) Log.Line("checklist: " + tr.ChecklistText().Replace("\r\n", "\n").Replace("\n", "\n           "));
            Log.Line("details: " + (tr.Details ?? "").Replace("\r\n", "\n").Replace("\n", "\n         "));

            if (keep)
            {
                Log.Line("certificate kept in Cert:\\CurrentUser\\My: " + r.Thumbprint);
            }
            else
            {
                Credentials.RemoveByThumbprint(r.Thumbprint);
                bool gone = Credentials.FindInStore(r.Thumbprint) == null;
                Log.Line("certificate " + r.Thumbprint + (gone ? " and its key removed from Cert:\\CurrentUser\\My" : " is STILL in Cert:\\CurrentUser\\My"));
                int left = NewKeyFiles(keysBefore);
                Log.Line("key files left behind: " + left);
                if (!gone || left != 0) return Program.ExitFailed;
            }
            return tr.Success ? Program.ExitOk : Program.ExitFailed;
        }

        // ---- --diag-gui-install / --diag-gui-uninstall: the real wizard, driven off-screen ----------
        // The window is placed off-screen and never activated; the steps click the same buttons
        // a person would. The execution-policy check box is always cleared.

        static bool Pump(Func<bool> done, int timeoutMs)
        {
            DateTime end = DateTime.UtcNow.AddMilliseconds(timeoutMs);
            while (!done())
            {
                Application.DoEvents();
                System.Threading.Thread.Sleep(20);
                if (DateTime.UtcNow > end) return false;
            }
            Application.DoEvents();
            return true;
        }

        static Control Find(WizardForm f, string name)
        {
            Control[] found = f.Controls.Find(name, true);
            return found.Length > 0 ? found[0] : null;
        }

        static bool Click(WizardForm f, string name)
        {
            Button b = Find(f, name) as Button;
            if (b == null || !b.Enabled || !b.Visible)
            {
                Log.Line("  cannot click " + name + " on the " + f.Current + " page");
                return false;
            }
            Log.Line("  click \"" + UiKit.Plain(b.Text) + "\" on the " + f.Current + " page");
            b.PerformClick();
            Application.DoEvents();
            return true;
        }

        static void Type(WizardForm f, string name, string text)
        {
            TextBox t = Find(f, name) as TextBox;
            if (t == null) throw new InvalidOperationException("no text box " + name);
            t.Text = text;
            Application.DoEvents();
        }

        static WizardForm OffScreen(WizardModel m)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            WizardForm f = new WizardForm(m, 96);
            f.ShowInTaskbar = false;
            f.Location = new Point(-32000, -32000);
            f.Show();
            Application.DoEvents();
            return f;
        }

        static void LogItems(string title, List<ResultItem> items)
        {
            Log.Line(title);
            foreach (ResultItem i in items) Log.Line("    [" + i.State + "] " + i.Text.Replace("\r\n", "\n").Replace("\n", "\n            "));
        }

        static string ScopeWordsFor(InstallScope s)
        {
            return s == InstallScope.CurrentUser ? "for you" : "for all users";
        }

        public static int GuiInstall(string jsonPath, string pfxPath)
        {
            Log.Init(null, true);
            ConnectionProfile p = ConnectionProfile.Load(jsonPath);
            WizardModel m = WizardModel.Detect(new CommandLine());
            WizardForm f = OffScreen(m);
            try
            {
                Log.Line("start page: " + f.Current);
                if (f.Current == PageId.Maintenance)
                {
                    // Something is installed already (an earlier installer's copy, say): set up
                    // the connection from the maintenance page, as a person would.
                    foreach (string name in new string[] { "cmd-update", "cmd-install-me", "cmd-connect", "cmd-uninstall" })
                    {
                        Control choice = Find(f, name);
                        if (choice != null) Log.Line("  choice: " + UiKit.Plain(choice.Text) + " - " + choice.AccessibleDescription);
                    }
                    if (!Click(f, "cmd-connect")) return Program.ExitFailed;
                }
                else if (f.Current == PageId.Welcome)
                {
                    f.StartPolicyDetection();
                    if (!Pump(delegate { return m.Policy != null; }, 60000)) { Log.Line("policy detection timed out"); return Program.ExitFailed; }
                    f.Rebuild();
                    CheckBox policy = Find(f, "policy") as CheckBox;
                    Log.Line("execution policy: " + m.Policy.Describe() + "; check box shown: " + (policy != null) + (policy != null ? ", checked by default: " + policy.Checked : ""));
                    if (policy != null) policy.Checked = false;   // a test never changes the policy
                    m.SetPolicy = false;
                    if (!Click(f, "button:Install")) return Program.ExitFailed;
                    if (!Pump(delegate { return !m.Running; }, 180000)) { Log.Line("install timed out"); return Program.ExitFailed; }
                    Log.Line("after install: " + f.Current + " page; success " + (m.Report != null && m.Report.Success));
                    LogItems("  install report:", m.Report != null ? m.Report.Items : new List<ResultItem>());
                }
                if (f.Current != PageId.Connection) return Program.ExitFailed;

                string password = Environment.GetEnvironmentVariable("WRAP_SETUP_PFX_PASSWORD") ?? "";
                Type(f, "pfx", pfxPath);
                Type(f, "password", password);
                Type(f, "trust", p.TrustDir);
                if (p.Mode == ConnectionMode.Relay)
                {
                    ((RadioButton)Find(f, "mode-relay")).Checked = true;
                    Type(f, "relay-address", p.RelayAddress);
                    Type(f, "relay-port", p.RelayPort.ToString());
                }
                else
                {
                    Type(f, "address", p.Address);
                    Type(f, "port", p.Port.ToString());
                }
                Log.Line("  host name suggested from the address: \"" + ((TextBox)Find(f, "host-name")).Text + "\"");
                Type(f, "host-name", p.HostName);
                if (!Click(f, "test")) return Program.ExitFailed;
                if (!m.Testing && m.Test == null)
                {
                    Log.Line("  the page refused to test: " + (m.Pfx != null ? m.Pfx.Message : "no certificate") + " / " + (m.Trust != null ? m.Trust.Message : "no trust folder"));
                    return Program.ExitFailed;
                }
                if (!Pump(delegate { return !m.Testing; }, 120000)) { Log.Line("test timed out"); return Program.ExitFailed; }
                Log.Line("  test result shown: " + (m.Test.Success ? "success: " : "failure: ") + m.Test.Summary + (m.Test.Success ? " " + m.Test.Allowed : ""));
                if (!m.Test.Success) return Program.ExitFailed;
                if (!Click(f, "button:Next")) return Program.ExitFailed;
                if (!Pump(delegate { return f.Current == PageId.Finished; }, 30000)) { Log.Line("  did not reach the Finished page: " + m.SaveError); return Program.ExitFailed; }
                LogItems("  finished page checklist:", m.Summary);
                CheckBox desktop = Find(f, "desktop") as CheckBox;
                CheckBox open = Find(f, "open") as CheckBox;
                Log.Line("  finished page: \"" + f.Page.Title + "\" / \"" + f.Page.Subtitle + "\"; WRAP Shell " + ScopeWordsFor(m.ShellScope) +
                    (m.ShellAvailable ? " is there" : " is missing") + "; offers \"Open WRAP Shell now\": " + (open != null) +
                    ", \"Create a desktop shortcut\": " + (desktop != null));
                if (desktop != null) desktop.Checked = true;
                if (open != null) open.Checked = false;   // no window on the screen
                if (!Click(f, "button:Finish")) return Program.ExitFailed;
                Pump(delegate { return f.IsDisposed; }, 10000);
                Log.Line("desktop shortcut: " + (Shortcuts.Describe(UserData.DesktopShortcut) ?? "none"));
                return Program.ExitOk;
            }
            finally
            {
                if (!f.IsDisposed) { m.Running = false; m.Testing = false; f.Dispose(); }
            }
        }

        // `cl`: the real command line, so --uninstall --keep-certificate reaches the wizard as it
        // would from Apps & Features or a script.
        public static int GuiUninstall(CommandLine cl)
        {
            Log.Init(null, true);
            cl.Uninstall = true;
            WizardModel m = WizardModel.Detect(cl);
            WizardForm f = OffScreen(m);
            try
            {
                f.StartPolicyDetection();
                Pump(delegate { return m.Policy != null; }, 60000);
                f.Rebuild();
                CheckBox cert = Find(f, "remove-cert") as CheckBox;
                Log.Line("start page: " + f.Current + "; remove for me: " + m.RemoveUser + "; certificate check box: " +
                    (cert == null ? "not shown" : (cert.Checked ? "checked" : "cleared") + " (" + string.Join(", ", m.WrapCertificates.ToArray()) + ")"));
                if (!Click(f, "button:Uninstall")) return Program.ExitFailed;
                if (!Pump(delegate { return !m.Running; }, 120000)) { Log.Line("uninstall timed out"); return Program.ExitFailed; }
                Log.Line("after uninstall: " + f.Current + " page; success " + (m.Report != null && m.Report.Success));
                LogItems("  finished page checklist:", m.Summary);
                List<string> left = Credentials.ListWrapCertificates(null);
                Log.Line("  WRAP certificates in Cert:\\CurrentUser\\My afterwards: " + (left.Count == 0 ? "none" : string.Join(", ", left.ToArray())));
                if (m.Report == null || !m.Report.Success) return Program.ExitFailed;
                Click(f, "button:Close");
                Pump(delegate { return f.IsDisposed; }, 10000);
                return Program.ExitOk;
            }
            finally
            {
                if (!f.IsDisposed) { m.Running = false; f.Dispose(); }
            }
        }

        // ---- --diag-elevation-channel: the elevated relaunch's result channel, without UAC --------
        // Starts the "elevated" child exactly as the wizard does but without the runas verb; the
        // child then reports over the named pipe that it lacks administrator rights and exits 3.

        public static int ElevationChannel()
        {
            Log.Init(null, true);
            string copy = SelfLocation.MakeTempCopy();
            try
            {
                ElevatedOutcome oc = Elevation.Run(copy, "--quiet --all-users", IntPtr.Zero,
                    delegate(int pct, string text) { Log.Line("progress " + pct + "%: " + text); }, null);
                Log.Line("uac cancelled: " + oc.UacCancelled + "; launch error: " + (oc.LaunchError ?? "none") + "; exit code: " + oc.ExitCode);
                if (oc.Report == null) { Log.Line("no report arrived on the pipe"); return Program.ExitFailed; }
                Log.Line("report over the pipe: success " + oc.Report.Success + "; error: " + oc.Report.Error);
                bool expected = !oc.Report.Success && oc.ExitCode == Program.ExitNeedsAdmin;
                Log.Line(expected ? "channel works (the unelevated child said so and exited 3)" : "unexpected outcome");
                return expected ? Program.ExitOk : Program.ExitFailed;
            }
            finally
            {
                try { FileUtil.DeleteDirectory(Path.GetDirectoryName(copy)); } catch (Exception) { }
            }
        }

        // ---- --diag-policy: reports, never changes ----------------------------------------------

        public static int Policy()
        {
            Log.Init(null, true);
            PolicyInfo p = ExecutionPolicy.Detect();
            Log.Line("known:          " + p.Known + (p.Error != null ? " (" + p.Error + ")" : ""));
            Log.Line("MachinePolicy:  " + p.MachinePolicy);
            Log.Line("UserPolicy:     " + p.UserPolicy);
            Log.Line("CurrentUser:    " + p.CurrentUser);
            Log.Line("LocalMachine:   " + p.LocalMachine);
            Log.Line("effective:      " + p.Effective + " (for a new Windows PowerShell window: " + p.Describe() + ")");
            Log.Line("blocks modules: " + p.BlocksModules);
            Log.Line("group policy:   " + p.ControlledByGroupPolicy);
            Log.Line("setup can fix:  " + p.CanFix);
            Log.Line("group policy blocks 5.1: " + p.GroupPolicyBlocks + (TestHooks.SimulatedGroupPolicy != null ? " (simulated)" : ""));
            foreach (InstallScope s in new InstallScope[] { InstallScope.CurrentUser, InstallScope.AllUsers })
            {
                string pwsh = InstallEngine.PwshForScope(s);
                string blocker = InstallEngine.Blocker(s, p, pwsh);
                Log.Line("install " + (s == InstallScope.CurrentUser ? "just for me" : "for all users") + ": PowerShell 7 " + (pwsh ?? "not found") +
                    "; " + (blocker == null ? "possible" : "refused: " + blocker));
            }
            foreach (InstallScope s in new InstallScope[] { InstallScope.CurrentUser, InstallScope.AllUsers })
            {
                Log.Line("");
                Log.Line("would run for " + (s == InstallScope.CurrentUser ? "a per-user install" : "an all-users install") +
                    (p.CanFix ? "" : " (not run: nothing to fix)") + ":");
                Log.Line("  " + ExecutionPolicy.SetCommandLine(s));
                Log.Line("  decoded script:");
                foreach (string line in ExecutionPolicy.SetScript(s).TrimEnd('\n').Split('\n')) Log.Line("    " + line);
            }
            return Program.ExitOk;
        }

        // ---- --diag-state ------------------------------------------------------------------------

        public static int State()
        {
            Log.Init(null, true);
            InstalledState s = InstalledState.Detect();
            foreach (ScopeState x in new ScopeState[] { s.User, s.Machine })
            {
                InstallLayout l = InstallLayout.For(x.Scope);
                Log.Line(x.Scope + ": installed=" + x.Installed + " version=" + (x.Installed ? x.VersionText : "-") +
                    " registered=" + (x.RegisteredVersion ?? "-") + " wrap-shell=" + x.HasShell + " complete=" + x.Complete);
                foreach (string root in l.ModuleRoots) Log.Line("  module root " + root + (Directory.Exists(root) ? "" : " (absent)"));
                Log.Line("  program dir " + l.ProgramDir + (Directory.Exists(l.ProgramDir) ? "" : " (absent)"));
                Log.Line("  start menu  " + l.StartMenuDir + (Directory.Exists(l.StartMenuDir) ? "" : " (absent)"));
            }
            ConnectionProfile p = ConnectionProfile.LoadSaved();
            Log.Line("saved connection: " + (p == null ? "none" : p.HostUri + " " + p.Where + " cert " + p.CertificateThumbprint));
            foreach (string uri in Credentials.ListWrapCertificates(p == null ? null : p.CertificateThumbprint)) Log.Line("wrap certificate in store: " + uri);
            Log.Line("pwsh: " + (PowerShellLocator.FindPwsh(true) ?? "not found"));
            return Program.ExitOk;
        }

        // ---- --render-pages ------------------------------------------------------------------------

        sealed class Fixtures
        {
            public string Dir;
            public string Pfx;
            public string Password = "render-test";
            public string TrustOk;
            public string TrustBroken;

            static string Pem(X509Certificate2 c)
            {
                return "-----BEGIN CERTIFICATE-----\n" + Convert.ToBase64String(c.RawData, Base64FormattingOptions.InsertLineBreaks) +
                    "\n-----END CERTIFICATE-----\n";
            }

            static X509BasicConstraintsExtension Ca() { return new X509BasicConstraintsExtension(true, true, 1, true); }

            // A throwaway PKI shaped like PROTOCOL.md 5.1, so the real validators run on it.
            public static Fixtures Create(string dir)
            {
                Fixtures f = new Fixtures();
                f.Dir = dir;
                DateTimeOffset now = DateTimeOffset.Now;
                using (RSACryptoServiceProvider rootKey = new RSACryptoServiceProvider(2048))
                using (RSACryptoServiceProvider hostsKey = new RSACryptoServiceProvider(2048))
                using (RSACryptoServiceProvider agentsKey = new RSACryptoServiceProvider(2048))
                using (RSACryptoServiceProvider agentKey = new RSACryptoServiceProvider(2048))
                {
                    CertificateRequest rootReq = new CertificateRequest("CN=WRAP Render Root", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                    rootReq.CertificateExtensions.Add(Ca());
                    X509Certificate2 root = rootReq.CreateSelfSigned(now.AddDays(-1), now.AddDays(60));

                    CertificateRequest hostsReq = new CertificateRequest("CN=WRAP Render Hosts-CA", hostsKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                    hostsReq.CertificateExtensions.Add(Ca());
                    X509Certificate2 hosts = hostsReq.Create(root, now.AddDays(-1), now.AddDays(59), new byte[] { 2 });

                    CertificateRequest agentsReq = new CertificateRequest("CN=WRAP Render Agents-CA", agentsKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                    agentsReq.CertificateExtensions.Add(Ca());
                    X509Certificate2 agents = agentsReq.Create(root, now.AddDays(-1), now.AddDays(59), new byte[] { 3 }).CopyWithPrivateKey(agentsKey);

                    CertificateRequest agentReq = new CertificateRequest("CN=ci-07", agentKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                    SubjectAlternativeNameBuilder san = new SubjectAlternativeNameBuilder();
                    san.AddUri(new Uri("wrap://agent/ci-07"));
                    agentReq.CertificateExtensions.Add(san.Build(true));
                    OidCollection eku = new OidCollection();
                    eku.Add(new Oid("1.3.6.1.5.5.7.3.2"));
                    agentReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(eku, false));
                    X509Certificate2 agent = agentReq.Create(agents, now.AddHours(-1), now.AddDays(6).AddHours(5), new byte[] { 4 }).CopyWithPrivateKey(agentKey);

                    f.Pfx = Path.Combine(dir, "ci-07.pfx");
                    File.WriteAllBytes(f.Pfx, agent.Export(X509ContentType.Pfx, f.Password));
                    f.TrustOk = Path.Combine(dir, "trust");
                    Directory.CreateDirectory(f.TrustOk);
                    File.WriteAllText(Path.Combine(f.TrustOk, "root.crt"), Pem(root));
                    File.WriteAllText(Path.Combine(f.TrustOk, "hosts-ca.crt"), Pem(hosts));
                    f.TrustBroken = Path.Combine(dir, "downloads");
                    Directory.CreateDirectory(f.TrustBroken);
                    File.WriteAllText(Path.Combine(f.TrustBroken, "root.crt"), Pem(root));
                }
                return f;
            }
        }

        delegate WizardModel ModelMaker();

        sealed class RenderCase
        {
            public string Name;
            public ModelMaker Make;
            public RenderCase(string name, ModelMaker make) { Name = name; Make = make; }
        }

        static ScopeState Scope(InstallScope s, string version, bool both, bool registered)
        {
            ScopeState x = new ScopeState();
            x.Scope = s;
            if (version != null)
            {
                x.WindowsPowerShellVersions.Add(new Version(version));
                if (both) x.PowerShellVersions.Add(new Version(version));
                if (registered) x.RegisteredVersion = version;
                // Not registered: the old console installer's copy, the module only.
                x.HasShell = registered;
            }
            return x;
        }

        static InstalledState Installed(string user, string machine, bool machineRegistered)
        {
            InstalledState s = new InstalledState();
            s.User = Scope(InstallScope.CurrentUser, user, true, true);
            s.Machine = Scope(InstallScope.AllUsers, machine, false, machineRegistered);
            return s;
        }

        static PolicyInfo Policy(string currentUser, string machinePolicy)
        {
            PolicyInfo p = new PolicyInfo();
            p.Known = true;
            p.CurrentUser = currentUser;
            p.MachinePolicy = machinePolicy;
            p.Effective = machinePolicy != "Undefined" ? machinePolicy : (currentUser != "Undefined" ? currentUser : "Restricted");
            return p;
        }

        const string SamplePwsh = @"C:\Program Files\PowerShell\7\pwsh.exe";

        static WizardModel Base()
        {
            WizardModel m = new WizardModel();
            m.Installed = Installed(null, null, false);
            m.Policy = Policy("RemoteSigned", "Undefined");
            m.PwshForUser = SamplePwsh;
            m.PwshForMachine = SamplePwsh;
            return m;
        }

        static ConnectionProfile SampleProfile()
        {
            ConnectionProfile p = new ConnectionProfile();
            p.Address = "10.20.0.5";
            p.Port = 9727;
            p.HostName = "build-07";
            p.CertificateThumbprint = "0000";
            p.AgentUri = "wrap://agent/ci-07";
            p.TrustDir = @"C:\Users\you\AppData\Local\WRAP\trust";
            return p;
        }

        static PfxCheck SampleCert(Fixtures fx)
        {
            return PfxCheck.Validate(fx.Pfx, fx.Password);
        }

        static ConnectionDraft FilledDraft(Fixtures fx)
        {
            ConnectionDraft d = new ConnectionDraft();
            d.PfxPath = fx.Pfx;
            d.Password = fx.Password;
            d.TrustDir = fx.TrustOk;
            d.Address = "10.20.0.5";
            d.HostName = "build-07";
            d.HostNameTouched = true;
            return d;
        }

        static WizardModel Connection(Fixtures fx, bool filled)
        {
            WizardModel m = Base();
            m.Installed = Installed("1.0.0", null, false);
            m.StartPage = PageId.Connection;
            m.Finished = FinishedKind.Installed;
            if (filled)
            {
                m.Draft = FilledDraft(fx);
                m.Pfx = PfxCheck.Validate(m.Draft.PfxPath, m.Draft.Password);
                m.Trust = TrustCheck.Validate(m.Draft.TrustDir, false);
            }
            return m;
        }

        static Dictionary<string, object> RawOk()
        {
            Dictionary<string, object> raw = new Dictionary<string, object>();
            raw["ok"] = true;
            raw["host"] = "wrap://host/build-07";
            raw["agent"] = "wrap://agent/ci-07";
            raw["verbs"] = new object[] { "hello", "execute", "stream_output", "write_stdin", "read_file", "write_file", "list_processes", "kill_process", "heartbeat", "goodbye" };
            raw["programs"] = new object[] { @"C:\Windows\System32\cmd.exe", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" };
            raw["readRoots"] = new object[] { @"C:\ci" };
            raw["writeRoots"] = new object[] { @"C:\ci\out" };
            raw["psVersion"] = "5.1.26100.1";
            return raw;
        }

        static Dictionary<string, object> RawNameMismatch()
        {
            Dictionary<string, object> raw = new Dictionary<string, object>();
            raw["ok"] = false;
            raw["stage"] = "connect";
            raw["errorType"] = "WrapClient.WrapAuthException";
            raw["code"] = "auth_failed";
            raw["message"] = "wrap: TLS handshake with build-7 rejected: the peer certificate names wrap://host/build-07, expected wrap://host/build-7";
            raw["details"] = "WrapClient.WrapAuthException: " + raw["message"] + "\r\nAt line:1 char:1\r\n+ Connect-WrapSession @p";
            raw["psVersion"] = "5.1.26100.1";
            return raw;
        }

        // The connection page with "Pair with the host" chosen, trust folder and host filled in.
        static WizardModel PairingBase(Fixtures fx)
        {
            WizardModel m = Connection(fx, false);
            m.Draft.UsePairing = true;
            m.Draft.PairName = "ci-07";
            m.Draft.TrustDir = fx.TrustOk;
            m.Trust = TrustCheck.Validate(fx.TrustOk, false);
            m.Draft.Address = "10.20.0.5";
            m.Draft.HostName = "build-07";
            m.Draft.HostNameTouched = true;
            return m;
        }

        static Dictionary<string, object> RawPairFailure(string code, string message)
        {
            Dictionary<string, object> raw = new Dictionary<string, object>();
            raw["ok"] = false;
            raw["stage"] = "waiting";
            raw["errorType"] = "WrapClient.WrapPolicyException";
            raw["code"] = code;
            raw["message"] = message;
            raw["details"] = "WrapClient.WrapException: " + message + "\r\nAt line:1 char:1\r\n+ Request-WrapEnrollment @p";
            raw["psVersion"] = "5.1.26100.1";
            return raw;
        }

        const string SampleToken = "KQ7V-3M2B-XZ6A-PD4H-7RWN-E2CJ-UG5T-YB3F-M5QS-LA6D-VHRK-ZT2W-NC4P";

        static WizardModel Progress(OperationKind op, OperationReport r)
        {
            WizardModel m = Base();
            m.StartPage = PageId.Progress;
            m.Operation = op;
            m.Report = r;
            return m;
        }

        static List<RenderCase> Cases(Fixtures fx)
        {
            List<RenderCase> c = new List<RenderCase>();
            c.Add(new RenderCase("01-welcome-fresh", delegate { return Base(); }));
            c.Add(new RenderCase("02-welcome-checking", delegate { WizardModel m = Base(); m.Policy = null; return m; }));
            c.Add(new RenderCase("03-welcome-policy", delegate { WizardModel m = Base(); m.Policy = Policy("Undefined", "Undefined"); return m; }));
            c.Add(new RenderCase("04-welcome-all-users", delegate
            {
                WizardModel m = Base();
                m.Policy = Policy("Undefined", "Undefined");
                m.Scope = InstallScope.AllUsers;
                return m;
            }));
            // Group Policy blocks Windows PowerShell 5.1: with PowerShell 7, and without it.
            c.Add(new RenderCase("05-welcome-group-policy", delegate { WizardModel m = Base(); m.Policy = Policy("Undefined", "AllSigned"); return m; }));
            c.Add(new RenderCase("05b-welcome-group-policy-no-pwsh", delegate
            {
                WizardModel m = Base();
                m.Policy = Policy("Undefined", "AllSigned");
                m.PwshForUser = null;
                m.PwshForMachine = null;
                return m;
            }));
            c.Add(new RenderCase("06-maintenance", delegate
            {
                WizardModel m = Base();
                m.Installed = Installed("1.0.0", "1.0.0", true);
                m.StartPage = PageId.Maintenance;
                m.Saved = SampleProfile();
                m.SavedCert = SampleCert(fx);
                return m;
            }));
            // What the old console installer left: the module for all users, nothing else.
            c.Add(new RenderCase("06b-maintenance-earlier-installer", delegate
            {
                WizardModel m = Base();
                m.Installed = Installed(null, "1.0.0", false);
                m.StartPage = PageId.Maintenance;
                return m;
            }));
            c.Add(new RenderCase("06c-maintenance-newer-installed", delegate
            {
                WizardModel m = Base();
                m.Installed = Installed("1.1.0", null, false);
                m.StartPage = PageId.Maintenance;
                m.Saved = SampleProfile();
                m.SavedCert = SampleCert(fx);
                return m;
            }));
            c.Add(new RenderCase("07-update", delegate
            {
                WizardModel m = Base();
                m.Installed = Installed(null, "0.9.0", true);
                m.Scope = InstallScope.AllUsers;
                m.UpdateMode = true;
                m.Policy = Policy("Undefined", "Undefined");
                return m;
            }));
            c.Add(new RenderCase("07b-finish-installing-earlier", delegate
            {
                WizardModel m = Base();
                m.Installed = Installed(null, "1.0.0", false);
                m.Scope = InstallScope.AllUsers;
                m.UpdateMode = true;
                return m;
            }));
            c.Add(new RenderCase("07c-replace-newer", delegate
            {
                WizardModel m = Base();
                m.Installed = Installed("1.1.0", null, false);
                m.UpdateMode = true;
                return m;
            }));
            c.Add(new RenderCase("08-installing", delegate
            {
                WizardModel m = Base();
                m.StartPage = PageId.Progress;
                m.Operation = OperationKind.Install;
                m.Running = true;
                m.Percent = 45;
                m.StepText = "Copying the module for PowerShell 7";
                return m;
            }));
            c.Add(new RenderCase("09-install-error", delegate
            {
                OperationReport r = new OperationReport();
                r.Fail(new SetupException(@"Could not remove the installed copy in C:\Users\you\Documents\WindowsPowerShell\Modules\WrapClient\0.9.0. Close PowerShell windows that use WrapClient and try again.",
                    new IOException(@"The process cannot access the file 'C:\Users\you\Documents\WindowsPowerShell\Modules\WrapClient\0.9.0\Private\WrapClient.cs' because it is being used by another process.")));
                return Progress(OperationKind.Install, r);
            }));
            c.Add(new RenderCase("09b-install-group-policy-no-pwsh", delegate
            {
                OperationReport r = new OperationReport();
                r.Fail(new SetupException(InstallEngine.Blocker(InstallScope.CurrentUser, Policy("Undefined", "AllSigned"), null) + " Nothing was changed."));
                return Progress(OperationKind.Install, r);
            }));
            c.Add(new RenderCase("10-install-uac-cancelled", delegate
            {
                OperationReport r = new OperationReport();
                r.Error = WizardForm.UacDeclinedText(OperationKind.Install, false);
                WizardModel m = Progress(OperationKind.Install, r);
                m.UacCancelled = true;
                return m;
            }));
            c.Add(new RenderCase("10b-uninstall-uac-cancelled", delegate
            {
                OperationReport r = new OperationReport();
                r.Error = WizardForm.UacDeclinedText(OperationKind.Uninstall, true);
                WizardModel m = Progress(OperationKind.Uninstall, r);
                m.Installed = Installed("1.0.0", "1.0.0", false);
                m.UacCancelled = true;
                return m;
            }));
            c.Add(new RenderCase("10c-uninstall-stopped", delegate
            {
                OperationReport r = new OperationReport();
                r.Cancelled = true;
                r.Error = "The uninstall was stopped before it finished; the steps listed here were done. Run setup again to finish removing WRAP Client or to repair it.";
                r.Add(ItemState.Done, "Removed the WrapClient module installed for you");
                r.Add(ItemState.Done, "Removed the Start menu shortcuts");
                r.Add(ItemState.Done, "Removed WRAP Shell, the setup program and your saved connection");
                return Progress(OperationKind.Uninstall, r);
            }));
            c.Add(new RenderCase("11-connection-empty", delegate { return Connection(fx, false); }));
            c.Add(new RenderCase("11b-connection-needs-password", delegate
            {
                WizardModel m = Connection(fx, true);
                m.Draft.Password = "";
                m.Pfx = PfxCheck.Validate(m.Draft.PfxPath, m.Draft.Password);
                return m;
            }));
            c.Add(new RenderCase("12-connection-valid", delegate { return Connection(fx, true); }));
            c.Add(new RenderCase("13-connection-errors", delegate
            {
                WizardModel m = Connection(fx, true);
                m.Draft.Password = "wrong";
                m.Draft.TrustDir = fx.TrustBroken;
                m.Draft.Address = "build 07!";
                m.Draft.HostName = "";
                m.Pfx = PfxCheck.Validate(m.Draft.PfxPath, m.Draft.Password);
                m.Trust = TrustCheck.Validate(m.Draft.TrustDir, false);
                m.ShowHostProblems = true;
                m.ShowPasswordError = true;
                return m;
            }));
            // A wrong (partial) password while the user is still typing: no error yet.
            c.Add(new RenderCase("13b-connection-password-typing", delegate
            {
                WizardModel m = Connection(fx, true);
                m.Draft.Password = "rend";
                m.Pfx = PfxCheck.Validate(m.Draft.PfxPath, m.Draft.Password);
                return m;
            }));
            c.Add(new RenderCase("14-connection-relay", delegate
            {
                WizardModel m = Connection(fx, true);
                m.Draft.Mode = ConnectionMode.Relay;
                m.Draft.RelayAddress = "relay.example.net";
                m.Draft.RelayName = "edge-01";
                m.Trust = TrustCheck.Validate(m.Draft.TrustDir, true);
                return m;
            }));
            c.Add(new RenderCase("14b-connection-relay-errors", delegate
            {
                WizardModel m = Connection(fx, true);
                m.Draft.Mode = ConnectionMode.Relay;
                m.Draft.RelayAddress = "relay host!";
                m.Draft.RelayPort = "70000";
                m.Draft.RelayName = "";
                m.Draft.RelayNameTouched = false;
                m.Trust = TrustCheck.Validate(m.Draft.TrustDir, true);
                m.ShowHostProblems = true;
                return m;
            }));
            c.Add(new RenderCase("15-connection-testing", delegate { WizardModel m = Connection(fx, true); m.Testing = true; return m; }));
            c.Add(new RenderCase("15b-connection-stopping", delegate { WizardModel m = Connection(fx, true); m.Testing = true; m.CancelTest = true; return m; }));
            c.Add(new RenderCase("16-connection-test-ok", delegate
            {
                WizardModel m = Connection(fx, true);
                m.Test = ConnectionTestResult.FromRaw(RawOk(), m.Draft.ToProfile(), ConnectionTester.TimeoutSec);
                return m;
            }));
            c.Add(new RenderCase("17-connection-test-failed", delegate
            {
                WizardModel m = Connection(fx, true);
                m.Draft.HostName = "build-7";
                m.Test = ConnectionTestResult.FromRaw(RawNameMismatch(), m.Draft.ToProfile(), ConnectionTester.TimeoutSec);
                m.ShowTestDetails = true;
                return m;
            }));
            c.Add(new RenderCase("17b-connection-test-stopped", delegate
            {
                WizardModel m = Connection(fx, true);
                m.Test = ConnectionTestResult.Cancel();
                return m;
            }));
            c.Add(new RenderCase("18-connection-maintenance", delegate
            {
                WizardModel m = Connection(fx, false);
                m.Saved = SampleProfile();
                m.SavedCert = SampleCert(fx);
                m.Draft = ConnectionDraft.From(m.Saved, m.SavedCert);
                m.Draft.TrustDir = fx.TrustOk;
                m.Trust = TrustCheck.Validate(fx.TrustOk, false);
                m.ConnectionHasBack = true;
                return m;
            }));
            // Pairing (5.10): idle, waiting with the token shown, paired, denied, not enabled on the host.
            c.Add(new RenderCase("22-pairing-idle", delegate { return PairingBase(fx); }));
            c.Add(new RenderCase("22b-pairing-waiting", delegate
            {
                WizardModel m = PairingBase(fx);
                m.Pairing = true;
                m.PairToken = SampleToken;
                return m;
            }));
            c.Add(new RenderCase("22c-pairing-paired", delegate
            {
                WizardModel m = PairingBase(fx);
                PfxCheck cert = SampleCert(fx);
                Dictionary<string, object> raw = new Dictionary<string, object>();
                raw["ok"] = true;
                raw["thumbprint"] = cert.Thumbprint;
                raw["principal"] = cert.AgentUri;
                raw["notAfter"] = cert.NotAfter.ToUniversalTime().ToString("o");
                raw["psVersion"] = "5.1.26100.1";
                m.Pair = PairingResult.FromRaw(raw, m.Draft.ToProfile(), "ci-07", PairingRunner.TimeoutSec);
                m.Draft.KeepThumbprint = cert.Thumbprint;
                m.Draft.KeepAgentUri = cert.AgentUri;
                m.SavedCert = cert;
                m.JustPaired = true;
                return m;
            }));
            c.Add(new RenderCase("22d-pairing-denied", delegate
            {
                WizardModel m = PairingBase(fx);
                m.Pair = PairingResult.FromRaw(RawPairFailure("policy_denied", "wrap: the administrator of wrap://host/build-07 denied the enrollment of wrap://agent/ci-07 (request 01a197295e65982327b6d6539e97c75a)"),
                    m.Draft.ToProfile(), "ci-07", PairingRunner.TimeoutSec);
                m.ShowPairDetails = true;
                return m;
            }));
            // What a host without [enroll] really produces: the TLS 1.3 handshake completes and
            // the host drops the connection on the first frame; the module names [enroll].
            c.Add(new RenderCase("22e-pairing-not-enabled", delegate
            {
                WizardModel m = PairingBase(fx);
                Dictionary<string, object> raw = RawPairFailure("auth_failed", "wrap: build-07 closed the connection without a certificate before answering: it does not have enrollment enabled ([enroll] enabled = true in wrapd.toml), or it is not a listen-mode host");
                raw["stage"] = "pair";
                raw["errorType"] = "WrapClient.WrapAuthException";
                raw["details"] = "WrapClient.WrapAuthException: " + raw["message"] + "\r\nAt line:1 char:1\r\n+ Request-WrapEnrollment @p";
                m.Pair = PairingResult.FromRaw(raw, m.Draft.ToProfile(), "ci-07", PairingRunner.TimeoutSec);
                m.ShowPairDetails = true;
                return m;
            }));
            // Relay mode: pairing cannot be chosen (5.10: listen port only).
            c.Add(new RenderCase("22g-pairing-relay", delegate
            {
                WizardModel m = PairingBase(fx);
                m.Draft.Mode = ConnectionMode.Relay;
                m.Draft.RelayAddress = "relay.example.net";
                m.Draft.RelayName = "edge-01";
                m.Draft.RelayNameTouched = true;
                return m;
            }));
            c.Add(new RenderCase("22f-pairing-name-missing", delegate
            {
                WizardModel m = PairingBase(fx);
                m.Draft.PairName = "";
                m.ShowHostProblems = true;
                return m;
            }));
            c.Add(new RenderCase("19-finished", delegate
            {
                WizardModel m = Base();
                m.Installed = Installed("1.0.0", null, false);
                m.StartPage = PageId.Finished;
                m.Finished = FinishedKind.Installed;
                m.ShellAvailable = true;
                PfxCheck cert = SampleCert(fx);
                m.Summary.Add(new ResultItem(ItemState.Done, "WrapClient 1.0.0 installed for Windows PowerShell 5.1 and PowerShell 7, just for you"));
                m.Summary.Add(new ResultItem(ItemState.Done, "Windows PowerShell may now load installed modules (execution policy RemoteSigned for your account)"));
                m.Summary.Add(new ResultItem(ItemState.Done, "Windows PowerShell 5.1 loads the module"));
                m.Summary.Add(new ResultItem(ItemState.Done, "PowerShell 7.6.0 loads the module"));
                m.Summary.Add(new ResultItem(ItemState.Done, "WRAP Shell (PowerShell 7) and WRAP Client Setup added to the Start menu"));
                m.Summary.Add(new ResultItem(ItemState.Done, "Imported your certificate " + cert.AgentUri + " into your certificate store (valid until " +
                    Names.FormatDate(cert.NotAfter) + ", " + Names.TimeLeft(cert.NotAfter) + "). The .pfx file is no longer needed by WRAP."));
                m.Summary.Add(new ResultItem(ItemState.Done, @"Saved the connection to wrap://host/build-07 at 10.20.0.5:9727 (trust files in C:\Users\you\AppData\Local\WRAP\trust)"));
                ConnectionTestResult t = ConnectionTestResult.FromRaw(RawOk(), SampleProfile(), ConnectionTester.TimeoutSec);
                m.Summary.Add(new ResultItem(ItemState.Done, t.ChecklistText()));
                m.OpenShellNow = true;
                return m;
            }));
            // A connection saved while only the old installer's module is there.
            c.Add(new RenderCase("19b-finished-no-wrap-shell", delegate
            {
                WizardModel m = Base();
                m.Installed = Installed(null, "1.0.0", false);
                m.StartPage = PageId.Finished;
                m.Finished = FinishedKind.Connection;
                m.ShellScope = InstallScope.AllUsers;
                m.ShellAvailable = false;
                PfxCheck cert = SampleCert(fx);
                m.Summary.Add(new ResultItem(ItemState.Done, "Imported your certificate " + cert.AgentUri + " into your certificate store (valid until " +
                    Names.FormatDate(cert.NotAfter) + ", " + Names.TimeLeft(cert.NotAfter) + "). The .pfx file is no longer needed by WRAP."));
                m.Summary.Add(new ResultItem(ItemState.Done, @"Saved the connection to wrap://host/build-07 at 10.20.0.5:9727 (trust files in C:\Users\you\AppData\Local\WRAP\trust)"));
                m.Summary.Add(new ResultItem(ItemState.Info, "The connection was not tested; WRAP Shell will show any problem when it connects"));
                return m;
            }));
            // A connection set up by pairing instead of a .pfx file.
            c.Add(new RenderCase("19c-finished-paired", delegate
            {
                WizardModel m = Base();
                m.Installed = Installed("1.0.0", null, false);
                m.StartPage = PageId.Finished;
                m.Finished = FinishedKind.Connection;
                m.ShellAvailable = true;
                PfxCheck cert = SampleCert(fx);
                m.Summary.Add(new ResultItem(ItemState.Done, "Paired with the host as " + cert.AgentUri + ": the certificate is in your certificate store (valid until " +
                    Names.FormatDate(cert.NotAfter) + ", " + Names.TimeLeft(cert.NotAfter) + "). Its key never leaves this computer."));
                m.Summary.Add(new ResultItem(ItemState.Done, @"Saved the connection to wrap://host/build-07 at 10.20.0.5:9727 (trust files in C:\Users\you\AppData\Local\WRAP\trust)"));
                ConnectionTestResult t = ConnectionTestResult.FromRaw(RawOk(), SampleProfile(), ConnectionTester.TimeoutSec);
                m.Summary.Add(new ResultItem(ItemState.Done, t.ChecklistText()));
                m.OpenShellNow = true;
                return m;
            }));
            c.Add(new RenderCase("20-uninstall", delegate
            {
                WizardModel m = Base();
                m.Installed = Installed("1.0.0", "0.9.0", true);
                m.StartPage = PageId.Uninstall;
                m.RemoveUser = true;
                m.RemoveMachine = false;
                m.UninstallHasBack = true;
                m.WrapCertificates.Add("wrap://agent/ci-07");
                m.Policy = Policy("RemoteSigned", "Undefined");
                return m;
            }));
            c.Add(new RenderCase("21-finished-uninstall", delegate
            {
                WizardModel m = Base();
                m.StartPage = PageId.Finished;
                m.Finished = FinishedKind.Uninstalled;
                m.Summary.Add(new ResultItem(ItemState.Done, "Removed the WrapClient module installed for all users"));
                m.Summary.Add(new ResultItem(ItemState.Done, "Removed the Start menu shortcuts"));
                m.Summary.Add(new ResultItem(ItemState.Done, @"Removed C:\Program Files\WRAP Client"));
                m.Summary.Add(new ResultItem(ItemState.Done, "Removed the WrapClient module installed for you"));
                m.Summary.Add(new ResultItem(ItemState.Done, "Removed WRAP Shell, the setup program and your saved connection"));
                m.Summary.Add(new ResultItem(ItemState.Done, "Removed your certificate wrap://agent/ci-07 from your certificate store"));
                m.Summary.Add(new ResultItem(ItemState.Info, "The Windows PowerShell execution policy was left as it is (RemoteSigned for your account)"));
                return m;
            }));
            return c;
        }

        public static int RenderPages(string dir)
        {
            Log.Init(null, true);
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Directory.CreateDirectory(dir);
            string temp = FileUtil.NewTempDir();
            int count = 0;
            try
            {
                Fixtures fx = Fixtures.Create(temp);
                foreach (int dpi in new int[] { 96, 144 })
                {
                    foreach (RenderCase rc in Cases(fx))
                    {
                        WizardModel m = rc.Make();
                        WizardForm f = new WizardForm(m, dpi);
                        try
                        {
                            f.ShowInTaskbar = false;
                            f.Location = new Point(-32000, -32000);
                            f.Show();
                            Application.DoEvents();
                            string file = Path.Combine(dir, rc.Name + "-" + dpi + ".png");
                            using (Bitmap b = f.Render()) b.Save(file, ImageFormat.Png);
                            count++;
                            if (f.BodyOverflows) Log.Line("scrolls: " + rc.Name + " at " + dpi + " dpi (the page is taller than the window)");
                            // What a screen reader hears on the boxes of the page with errors.
                            if (dpi == 96 && (rc.Name.StartsWith("13-") || rc.Name.StartsWith("14b-") || rc.Name.StartsWith("22")))
                            {
                                foreach (string name in new string[] { "pfx", "password", "browse-pfx", "trust", "browse-trust", "address", "relay-address", "relay-port", "relay-name", "host-name",
                                    "cred-pfx", "cred-pair", "pair-name", "pair", "pair-details", "pair-token", "copy-token" })
                                {
                                    Control ctl = Find(f, name);
                                    if (ctl == null || !ctl.Visible) continue;
                                    Log.Line("  " + rc.Name + " accessible: " + name + " = \"" + (ctl.AccessibleName ?? ctl.Text) + "\"" +
                                        (string.IsNullOrEmpty(ctl.AccessibleDescription) ? "" : ", description \"" + ctl.AccessibleDescription.Replace("\r\n", " / ") + "\""));
                                }
                            }
                        }
                        finally
                        {
                            m.Running = false;
                            m.Testing = false;
                            m.Pairing = false;
                            f.Dispose();
                        }
                    }
                }
                Log.Line("rendered " + count + " page states to " + dir);
                return Program.ExitOk;
            }
            catch (Exception e)
            {
                Log.Line("render failed after " + count + " pages: " + e);
                return Program.ExitFailed;
            }
            finally
            {
                try { FileUtil.DeleteDirectory(temp); } catch (Exception) { }
            }
        }
    }
}
