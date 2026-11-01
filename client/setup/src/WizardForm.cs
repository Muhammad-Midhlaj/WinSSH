// The wizard window: one form whose header, body and buttons are rebuilt for each page from the
// WizardModel (so a DPI change can rebuild everything without losing what was typed), plus the
// operations the pages start. All real work is done by the classes in Installer.cs,
// Credentials.cs and ConnectionProfile.cs.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

namespace WrapSetup
{
    enum PageId { Welcome, Maintenance, Progress, Connection, Finished, Uninstall }
    enum OperationKind { None, Install, Uninstall }
    enum FinishedKind { Installed, Uninstalled, Connection }

    // What the connection page holds while the user types.
    sealed class ConnectionDraft
    {
        public bool UsePairing;             // "Pair with the host" rather than a .pfx file
        public string PairName = Names.DefaultAgentName();
        public string PfxPath = "";
        public string Password = "";
        public string TrustDir = "";
        public ConnectionMode Mode = ConnectionMode.Direct;
        public string Address = "";
        public string Port = "9727";
        public string HostName = "";
        public string RelayAddress = "";
        public string RelayPort = "9728";
        public string RelayName = "";
        public bool HostNameTouched;
        public bool RelayNameTouched;
        public string KeepThumbprint;   // the saved certificate, kept unless a file is chosen
        public string KeepAgentUri;

        static int ParsePort(string s)
        {
            int n;
            return int.TryParse((s ?? "").Trim(), out n) ? n : -1;
        }

        public ConnectionProfile ToProfile()
        {
            ConnectionProfile p = new ConnectionProfile();
            p.Mode = Mode;
            p.Address = Address.Trim();
            p.Port = ParsePort(Port);
            p.HostName = HostName.Trim();
            p.RelayAddress = RelayAddress.Trim();
            p.RelayPort = ParsePort(RelayPort);
            p.RelayName = RelayName.Trim();
            p.TrustDir = TrustDir.Trim().Trim('"');
            p.AgentUri = KeepAgentUri ?? "";
            p.CertificateThumbprint = KeepThumbprint ?? "";
            return p;
        }

        public static ConnectionDraft From(ConnectionProfile p, PfxCheck savedCert)
        {
            ConnectionDraft d = new ConnectionDraft();
            if (p == null) return d;
            d.Mode = p.Mode;
            d.Address = p.Address;
            d.Port = p.Port.ToString();
            d.HostName = p.HostName;
            d.RelayAddress = p.RelayAddress;
            d.RelayPort = p.RelayPort.ToString();
            d.RelayName = p.RelayName;
            d.HostNameTouched = true;
            d.RelayNameTouched = true;
            d.TrustDir = p.TrustDir;
            if (savedCert != null)
            {
                d.KeepThumbprint = p.CertificateThumbprint;
                d.KeepAgentUri = savedCert.AgentUri;
            }
            return d;
        }
    }

    sealed class WizardModel
    {
        public PageId StartPage = PageId.Welcome;
        public InstalledState Installed;
        public PolicyInfo Policy;                  // null while it is being read
        public string PwshForUser;                 // PowerShell 7 for this user (Store alias included), or null
        public string PwshForMachine;              // a machine-wide PowerShell 7, or null
        public ConnectionProfile Saved;
        public PfxCheck SavedCert;                 // the saved certificate as found in the store
        public List<string> WrapCertificates = new List<string>();

        // Welcome
        public InstallScope Scope = InstallScope.CurrentUser;
        public bool SetPolicy = true;
        public bool UpdateMode;

        // Progress
        public OperationKind Operation;
        public volatile bool Running;
        public bool Elevating;
        public volatile bool CancelRequested;
        public int Percent;
        public string StepText = "";
        public OperationReport Report;
        public bool UacCancelled;

        // Uninstall
        public bool RemoveUser;
        public bool RemoveMachine;
        public bool RemoveCertificate = true;
        public bool UninstallHasBack;

        // Connection
        public ConnectionDraft Draft = new ConnectionDraft();
        public PfxCheck Pfx;
        public TrustCheck Trust;
        public bool ShowHostProblems;
        public ConnectionTestResult Test;
        public volatile bool Testing;
        public volatile bool CancelTest;
        public bool ShowTestDetails;
        public bool ShowPasswordError;             // the user is done typing the password
        public bool ConnectionHasBack;
        public string SaveError;

        // Pairing (5.10)
        public volatile bool Pairing;
        public volatile bool CancelPair;
        public string PairToken;                   // shown while waiting for the approval; never saved
        public PairingResult Pair;                 // the last outcome
        public bool ShowPairDetails;               // its details box, under the pairing status
        public bool JustPaired;                    // Draft.KeepThumbprint came from a pairing in this run

        // Finished
        public FinishedKind Finished;
        public List<ResultItem> Summary = new List<ResultItem>();
        public bool CreateDesktopShortcut;
        public bool OpenShellNow;
        public InstallScope ShellScope = InstallScope.CurrentUser;
        public bool ShellAvailable;                // WRAP Shell exists in ShellScope

        public static WizardModel Detect(CommandLine cl)
        {
            WizardModel m = new WizardModel();
            m.Installed = InstalledState.Detect();
            m.PwshForUser = PowerShellLocator.FindPwsh(true);
            m.PwshForMachine = PowerShellLocator.FindPwsh(false);
            m.ReloadConnection();
            if (cl.Uninstall)
            {
                m.StartPage = PageId.Uninstall;
                bool wantMachine = cl.AllUsers;
                m.RemoveMachine = m.Installed.Machine.Installed && (wantMachine || !m.Installed.User.Installed);
                m.RemoveUser = m.Installed.User.Installed && (!wantMachine || !m.Installed.Machine.Installed);
                m.RemoveCertificate = !cl.KeepCertificate;
            }
            else if (m.Installed.Any)
            {
                m.StartPage = PageId.Maintenance;
            }
            m.Scope = m.Installed.Any
                ? (m.Installed.User.Installed || !m.Installed.Machine.Installed ? InstallScope.CurrentUser : InstallScope.AllUsers)
                : (cl.AllUsers ? InstallScope.AllUsers : InstallScope.CurrentUser);
            return m;
        }

        public void ReloadConnection()
        {
            Saved = ConnectionProfile.LoadSaved();
            SavedCert = null;
            if (Saved != null)
            {
                try
                {
                    System.Security.Cryptography.X509Certificates.X509Certificate2 c = Credentials.FindInStore(Saved.CertificateThumbprint);
                    if (c != null) SavedCert = PfxCheck.Describe(c);
                }
                catch (Exception) { }
            }
            try { WrapCertificates = Credentials.ListWrapCertificates(Saved == null ? null : Saved.CertificateThumbprint); }
            catch (Exception) { WrapCertificates = new List<string>(); }
        }

        // The scope the maintenance page works on first: the user's own installation when there
        // is one, else the one for all users.
        public InstallScope PrimaryScope()
        {
            return Installed.User.Installed || !Installed.Machine.Installed ? InstallScope.CurrentUser : InstallScope.AllUsers;
        }

        // The scope whose WRAP Shell to offer: one that has it, the user's own first.
        public InstallScope InstalledScopeForShell()
        {
            if (Installed.User.HasShell) return InstallScope.CurrentUser;
            if (Installed.Machine.HasShell) return InstallScope.AllUsers;
            return PrimaryScope();
        }

        public string PwshForScope(InstallScope s)
        {
            return s == InstallScope.CurrentUser ? PwshForUser : PwshForMachine;
        }
    }

    static class Wizard
    {
        public static int Run(CommandLine cl)
        {
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
            Application.ThreadException += delegate(object sender, ThreadExceptionEventArgs e)
            {
                MessageBox.Show("Setup ran into an unexpected problem and may not have finished what it was doing:\n\n" +
                    e.Exception.Message + "\n\nRun setup again to repair or remove WRAP Client.\n\nDetails:\n" + e.Exception,
                    "WRAP Client Setup", MessageBoxButtons.OK, MessageBoxIcon.Error);
            };
            WizardModel m = WizardModel.Detect(cl);
            using (WizardForm f = new WizardForm(m, 0))
            {
                Application.Run(f);
            }
            return Program.ExitOk;
        }
    }

    sealed class WizardForm : Form
    {
        public const int LogicalWidth = 640;
        public const int LogicalHeight = 580;

        public readonly WizardModel Model;
        public UiScale Ui;
        readonly int forcedDpi;
        PageId current;
        WizardPage page;
        PageId previous = PageId.Welcome;

        TableLayoutPanel root;
        Label titleLabel;
        Label subtitleLabel;
        Panel bodyHost;
        FlowLayoutPanel buttonBar;
        bool closeWhenDone;
        bool policyStarted;

        public WizardForm(WizardModel model, int forcedDpi)
        {
            Model = model;
            this.forcedDpi = forcedDpi;
            Text = "WRAP Client Setup";
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = true;
            AutoScaleMode = AutoScaleMode.None;
            StartPosition = FormStartPosition.Manual;
            BackColor = SystemColors.Window;
            try
            {
                using (Stream s = Embedded.Open("wrap.ico")) { if (s != null) Icon = new Icon(s); }
            }
            catch (Exception) { }
            int dpi = forcedDpi > 0 ? forcedDpi : MonitorDpiAtCursor();
            Ui = new UiScale(dpi);
            Font = Ui.Base;
            BuildChrome();
            ClientSize = new Size(Ui.Px(LogicalWidth), Ui.Px(LogicalHeight));
            if (forcedDpi == 0) CenterOnCursorMonitor();
            current = model.StartPage;
            ShowPage(current);
        }

        public PageId Current { get { return current; } }
        public WizardPage Page { get { return page; } }

        // ---- DPI --------------------------------------------------------------------------

        static int MonitorDpiAtCursor()
        {
            try
            {
                Native.POINT pt;
                pt.x = Cursor.Position.X;
                pt.y = Cursor.Position.Y;
                IntPtr mon = Native.MonitorFromPoint(pt, 2);
                uint x, y;
                if (Native.GetDpiForMonitor(mon, 0, out x, out y) == 0 && x > 0) return (int)x;
            }
            catch (Exception) { }
            return (int)Math.Round(UiScale.SystemDpi());
        }

        void CenterOnCursorMonitor()
        {
            Rectangle wa = Screen.FromPoint(Cursor.Position).WorkingArea;
            Location = new Point(wa.Left + Math.Max(0, (wa.Width - Width) / 2), wa.Top + Math.Max(0, (wa.Height - Height) / 2));
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            if (forcedDpi != 0) return;
            try
            {
                int dpi = (int)Native.GetDpiForWindow(Handle);
                if (dpi > 0 && dpi != Ui.Dpi) ApplyDpi(dpi);
            }
            catch (EntryPointNotFoundException) { }
        }

        protected override void OnLoad(EventArgs e)
        {
            base.OnLoad(e);
            FitClientSize();
            if (forcedDpi == 0)
            {
                CenterOnCursorMonitor();
                StartPolicyDetection();
            }
        }

        // WinForms sizes the frame with system-DPI metrics; correct it with the real frame.
        void FitClientSize()
        {
            Size want = new Size(Ui.Px(LogicalWidth), Ui.Px(LogicalHeight));
            Size frame = Size - ClientSize;
            Rectangle wa = Screen.FromControl(this).WorkingArea;
            Size = new Size(Math.Min(want.Width + frame.Width, wa.Width), Math.Min(want.Height + frame.Height, wa.Height));
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == Native.WM_DPICHANGED && forcedDpi == 0)
            {
                int dpi = (int)((long)m.WParam & 0xFFFF);
                Native.RECT r = (Native.RECT)Marshal.PtrToStructure(m.LParam, typeof(Native.RECT));
                if (dpi > 0 && dpi != Ui.Dpi) ApplyDpi(dpi);
                Native.SetWindowPos(Handle, IntPtr.Zero, r.left, r.top, r.right - r.left, r.bottom - r.top,
                    Native.SWP_NOZORDER | Native.SWP_NOACTIVATE);
                m.Result = IntPtr.Zero;
                return;
            }
            base.WndProc(ref m);
        }

        void ApplyDpi(int dpi)
        {
            SuspendLayout();
            UiScale old = Ui;
            Ui = new UiScale(dpi);
            Font = Ui.Base;
            BuildChrome();
            ShowPage(current);
            ResumeLayout(true);
            old.Dispose();
        }

        // ---- Chrome -----------------------------------------------------------------------

        void BuildChrome()
        {
            if (root != null)
            {
                Controls.Remove(root);
                root.Dispose();
            }
            root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.ColumnCount = 1;
            root.RowCount = 5;
            root.Margin = Padding.Empty;
            root.Padding = Padding.Empty;
            root.BackColor = SystemColors.Window;
            root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, Math.Max(1, Ui.Px(1))));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, Math.Max(1, Ui.Px(1))));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));

            TableLayoutPanel header = new TableLayoutPanel();
            header.ColumnCount = 2;
            header.RowCount = 2;
            header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            header.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            header.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            header.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            header.Dock = DockStyle.Fill;
            header.AutoSize = true;
            header.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            header.Margin = Padding.Empty;
            header.Padding = Ui.Pad(24, 14, 20, 12);
            header.BackColor = SystemColors.Window;

            titleLabel = new Label();
            titleLabel.AutoSize = true;
            titleLabel.UseMnemonic = false;
            titleLabel.Font = Ui.Title;
            titleLabel.ForeColor = SystemColors.HotTrack;
            titleLabel.Dock = DockStyle.Fill;
            titleLabel.Margin = Padding.Empty;
            subtitleLabel = new Label();
            subtitleLabel.AutoSize = true;
            subtitleLabel.UseMnemonic = false;
            subtitleLabel.Dock = DockStyle.Fill;
            subtitleLabel.Margin = Ui.Pad(1, 6, 0, 0);
            subtitleLabel.ForeColor = SystemColors.WindowText;
            PictureBox mark = new PictureBox();
            mark.Size = new Size(Ui.Px(44), Ui.Px(44));
            mark.Image = MarkImage(Ui.Px(44));
            mark.Margin = Ui.Pad(16, 0, 0, 0);
            mark.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            mark.AccessibleRole = AccessibleRole.Graphic;
            mark.AccessibleName = "WRAP Client";
            header.Controls.Add(titleLabel, 0, 0);
            header.Controls.Add(subtitleLabel, 0, 1);
            header.Controls.Add(mark, 1, 0);
            header.SetRowSpan(mark, 2);

            Panel line1 = new Panel();
            line1.Dock = DockStyle.Fill;
            line1.Margin = Padding.Empty;
            line1.BackColor = SystemColors.ControlDark;
            Panel line2 = new Panel();
            line2.Dock = DockStyle.Fill;
            line2.Margin = Padding.Empty;
            line2.BackColor = SystemColors.ControlDark;

            bodyHost = new Panel();
            bodyHost.Dock = DockStyle.Fill;
            bodyHost.Margin = Padding.Empty;
            bodyHost.Padding = Ui.Pad(24, 14, 24, 8);
            bodyHost.AutoScroll = true;
            bodyHost.BackColor = SystemColors.Window;

            TableLayoutPanel footer = new TableLayoutPanel();
            footer.ColumnCount = 2;
            footer.RowCount = 1;
            footer.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            footer.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            footer.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            footer.Dock = DockStyle.Fill;
            footer.AutoSize = true;
            footer.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            footer.Margin = Padding.Empty;
            footer.Padding = Ui.Pad(16, 12, 14, 12);
            footer.BackColor = SystemColors.Control;
            Label version = new Label();
            version.AutoSize = true;
            version.UseMnemonic = false;
            version.Text = "WRAP Client " + Product.Version;
            version.ForeColor = SystemColors.GrayText;
            version.Anchor = AnchorStyles.Left;
            version.Margin = Padding.Empty;
            buttonBar = new FlowLayoutPanel();
            buttonBar.FlowDirection = FlowDirection.LeftToRight;
            buttonBar.WrapContents = false;
            buttonBar.AutoSize = true;
            buttonBar.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            buttonBar.Margin = Padding.Empty;
            buttonBar.Padding = Padding.Empty;
            buttonBar.Anchor = AnchorStyles.Right;
            footer.Controls.Add(version, 0, 0);
            footer.Controls.Add(buttonBar, 1, 0);

            root.Controls.Add(header, 0, 0);
            root.Controls.Add(line1, 0, 1);
            root.Controls.Add(bodyHost, 0, 2);
            root.Controls.Add(line2, 0, 3);
            root.Controls.Add(footer, 0, 4);
            Controls.Add(root);
        }

        static Image MarkImage(int size)
        {
            try
            {
                using (Stream s = Embedded.Open("wrap-256.png"))
                using (Image src = Image.FromStream(s))
                {
                    Bitmap b = new Bitmap(size, size);
                    using (Graphics g = Graphics.FromImage(b))
                    {
                        g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                        g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                        g.SmoothingMode = SmoothingMode.HighQuality;
                        g.DrawImage(src, new Rectangle(0, 0, size, size));
                    }
                    return b;
                }
            }
            catch (Exception)
            {
                return null;
            }
        }

        // ---- Pages ------------------------------------------------------------------------

        static WizardPage CreatePage(PageId id)
        {
            switch (id)
            {
                case PageId.Welcome: return new WelcomePage();
                case PageId.Maintenance: return new MaintenancePage();
                case PageId.Progress: return new ProgressPage();
                case PageId.Connection: return new ConnectionPage();
                case PageId.Finished: return new FinishedPage();
                default: return new UninstallPage();
            }
        }

        public void Go(PageId id)
        {
            if (id != current) previous = current;
            current = id;
            ShowPage(id);
        }

        public PageId Previous { get { return previous; } }

        // Rebuilds the current page from the model (after the model changed underneath it).
        public void Rebuild()
        {
            string focus = ActiveControl != null ? FocusedName(ActiveControl) : null;
            ShowPage(current);
            if (focus != null)
            {
                Control[] found = Controls.Find(focus, true);
                if (found.Length > 0 && found[0].CanFocus) found[0].Focus();
            }
        }

        static string FocusedName(Control c)
        {
            ContainerControl cc = c as ContainerControl;
            while (cc != null && cc.ActiveControl != null)
            {
                c = cc.ActiveControl;
                cc = c as ContainerControl;
            }
            return string.IsNullOrEmpty(c.Name) ? null : c.Name;
        }

        void ShowPage(PageId id)
        {
            SuspendLayout();
            bodyHost.SuspendLayout();
            WizardPage p = CreatePage(id);
            p.Init(this);
            page = p;
            titleLabel.Text = p.Title;
            subtitleLabel.Text = p.Subtitle;
            List<Control> old = new List<Control>();
            foreach (Control c in bodyHost.Controls) old.Add(c);
            foreach (Control c in buttonBar.Controls) old.Add(c);
            bodyHost.Controls.Clear();
            buttonBar.Controls.Clear();
            foreach (Control c in old) c.Dispose();
            AcceptButton = null;
            Control body = p.Build();
            bodyHost.Controls.Add(body);
            p.AddButtons();
            bodyHost.ResumeLayout(true);
            ResumeLayout(true);
            p.Shown();
        }

        public SystemButton AddButton(string text, EventHandler click, bool primary)
        {
            SystemButton b = new SystemButton(Ui, text);
            b.Name = "button:" + UiKit.Plain(text);
            b.Click += click;
            buttonBar.Controls.Add(b);
            if (primary) AcceptButton = b;
            return b;
        }

        protected override bool ProcessDialogKey(Keys keyData)
        {
            if (keyData == Keys.Escape && page != null)
            {
                page.Escape();
                return true;
            }
            return base.ProcessDialogKey(keyData);
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (Model.Running && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                if (Model.Elevating)
                {
                    // The administrator part cannot be stopped from here; close when it is done.
                    closeWhenDone = true;
                    MessageBox.Show(this, "Setup will close as soon as its administrator part has finished, usually within a few seconds. " +
                        "If Windows is still asking for administrator permission, answer that prompt first.",
                        Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }
                if (ConfirmStop())
                {
                    Model.CancelRequested = true;
                    closeWhenDone = true;
                }
                return;
            }
            if (Model.Testing) Model.CancelTest = true;
            if (Model.Pairing) Model.CancelPair = true;
            base.OnFormClosing(e);
        }

        public bool ConfirmStop()
        {
            string what = Model.Operation == OperationKind.Uninstall ? "uninstall" : "installation";
            return MessageBox.Show(this, "Stop the " + what + "? WRAP Client may be left partly installed; you can run setup again to repair or remove it.",
                Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
        }

        // ---- Background work ----------------------------------------------------------------

        public void PostUi(MethodInvoker action)
        {
            try
            {
                if (!IsDisposed && IsHandleCreated) BeginInvoke(action);
            }
            catch (InvalidOperationException) { }
        }

        void RunInBackground(MethodInvoker work, MethodInvoker done)
        {
            Thread t = new Thread(delegate()
            {
                try { work(); }
                catch (Exception e) { lastBackgroundError = e; }
                PostUi(done);
            });
            t.IsBackground = true;
            t.SetApartmentState(ApartmentState.STA);   // WScript.Shell and ShellExecute
            t.Start();
        }

        Exception lastBackgroundError;

        sealed class UiSink : IProgressSink
        {
            readonly WizardForm form;
            public UiSink(WizardForm f) { form = f; }
            public void Step(int percent, string text)
            {
                form.PostUi(delegate { form.OnProgress(percent, text); });
            }
            public bool Cancelled { get { return form.Model.CancelRequested; } }
        }

        void OnProgress(int percent, string text)
        {
            Model.Percent = Math.Max(0, Math.Min(100, percent));
            Model.StepText = text;
            if (current == PageId.Progress && page != null) page.Refresh();
        }

        public void StartPolicyDetection()
        {
            if (policyStarted) return;
            policyStarted = true;
            PolicyInfo result = null;
            RunInBackground(delegate { result = ExecutionPolicy.Detect(); }, delegate
            {
                Model.Policy = result ?? new PolicyInfo();
                if (current == PageId.Welcome || current == PageId.Uninstall) Rebuild();
            });
        }

        OperationReport RunElevated(string arguments, IntPtr owner)
        {
            string exe = Product.ExePath;
            string ownCopy = null;
            if (!SelfLocation.IsTempCopy(exe))
            {
                ownCopy = SelfLocation.MakeTempCopy();
                exe = ownCopy;
            }
            try
            {
                PostUi(delegate { OnProgress(0, "Waiting for administrator permission"); });
                ElevatedOutcome oc = Elevation.Run(exe, arguments, owner, delegate(int pct, string text)
                {
                    PostUi(delegate { OnProgress(pct, text); });
                });
                OperationReport r = oc.Report;
                if (oc.UacCancelled)
                {
                    r = new OperationReport();
                    r.Error = UacDeclinedText(Model.Operation, Model.Installed.User.Installed);
                    Model.UacCancelled = true;
                }
                else if (oc.LaunchError != null)
                {
                    r = new OperationReport();
                    r.Error = "Setup could not start its administrator part: " + oc.LaunchError;
                }
                else if (r == null)
                {
                    r = new OperationReport();
                    r.Success = oc.ExitCode == 0;
                    if (!r.Success) r.Error = "The administrator part of setup ended without a result (exit code " + oc.ExitCode + ").";
                }
                return r;
            }
            finally
            {
                if (ownCopy != null)
                {
                    try { FileUtil.DeleteDirectory(Path.GetDirectoryName(ownCopy)); } catch (Exception) { }
                }
            }
        }

        // What to say when the UAC prompt was declined, with the way forward that needs no
        // administrator rights.
        public static string UacDeclinedText(OperationKind op, bool userCopyInstalled)
        {
            string s = "Administrator permission was not given, so nothing was changed.";
            if (op == OperationKind.Install) s += " To install without administrator rights, go back and choose \"Just for me\".";
            else if (op == OperationKind.Uninstall && userCopyInstalled) s += " To remove only your own copy, go back and clear \"For all users\".";
            return s;
        }

        public void StartInstall()
        {
            WizardModel m = Model;
            m.Operation = OperationKind.Install;
            m.Running = true;
            m.CancelRequested = false;
            m.UacCancelled = false;
            m.Report = null;
            m.Percent = 0;
            m.StepText = "Starting";
            m.Elevating = m.Scope == InstallScope.AllUsers;
            InstallOptions o = new InstallOptions();
            o.Scope = m.Scope;
            o.SetExecutionPolicy = m.SetPolicy && m.Policy != null && m.Policy.CanFix;
            IntPtr owner = Handle;
            Go(PageId.Progress);
            OperationReport report = null;
            lastBackgroundError = null;
            RunInBackground(delegate
            {
                if (o.Scope == InstallScope.CurrentUser) report = InstallEngine.Install(o, new UiSink(this));
                else report = RunElevated("--quiet --all-users" + (o.SetExecutionPolicy ? " --set-execution-policy" : ""), owner);
            }, delegate { OnInstallDone(report, o); });
        }

        void OnInstallDone(OperationReport report, InstallOptions o)
        {
            WizardModel m = Model;
            if (report == null)
            {
                report = new OperationReport();
                report.Fail(lastBackgroundError ?? new InvalidOperationException("no result"));
            }
            m.Running = false;
            m.Elevating = false;
            m.Report = report;
            m.Installed = InstalledState.Detect();
            if (closeWhenDone) { Close(); return; }
            if (!report.Success)
            {
                Go(PageId.Progress);
                return;
            }
            m.Summary = new List<ResultItem>(report.Items);
            PolicyInfo p = m.Policy;
            // (The install report itself says when Group Policy blocks Windows PowerShell 5.1.)
            if (p != null && p.Known && p.BlocksModules && !p.ControlledByGroupPolicy && !o.SetExecutionPolicy)
            {
                m.Summary.Add(new ResultItem(ItemState.Warning,
                    "Windows PowerShell 5.1's execution policy (" + p.Effective + ") still blocks the module outside WRAP Shell. PowerShell 7 is not affected."));
            }
            m.ShellScope = o.Scope;
            m.Finished = FinishedKind.Installed;
            m.ReloadConnection();
            if (m.Saved != null && m.SavedCert != null && m.SavedCert.State != CheckState.Error)
            {
                m.Summary.Add(new ResultItem(ItemState.Done, "Your saved connection to " + m.Saved.HostUri + " is unchanged"));
                m.OpenShellNow = true;
                GoFinished();
            }
            else
            {
                PrepareConnection(false);
                Go(PageId.Connection);
            }
        }

        public void StartUninstall()
        {
            WizardModel m = Model;
            bool removeUser = m.RemoveUser && m.Installed.User.Installed;
            bool removeMachine = m.RemoveMachine && m.Installed.Machine.Installed;
            bool userRemains = m.Installed.User.Installed && !removeUser;
            bool machineRemains = m.Installed.Machine.Installed && !removeMachine;
            bool nothingRemains = !userRemains && !machineRemains;
            m.Operation = OperationKind.Uninstall;
            m.Running = true;
            m.CancelRequested = false;
            m.UacCancelled = false;
            m.Report = null;
            m.Percent = 0;
            m.StepText = "Starting";
            m.Elevating = removeMachine;
            UninstallOptions o = new UninstallOptions();
            o.RemoveUserScope = removeUser;
            o.RemoveUserData = nothingRemains;
            o.RemoveCertificate = m.RemoveCertificate && nothingRemains;
            o.ReportPolicy = true;
            IntPtr owner = Handle;
            Go(PageId.Progress);
            OperationReport total = new OperationReport();
            total.Success = true;
            lastBackgroundError = null;
            RunInBackground(delegate
            {
                if (removeMachine)
                {
                    OperationReport mr = RunElevated("--uninstall --quiet --all-users --machine-only", owner);
                    total.Merge(mr);
                    if (!mr.Success) return;
                }
                PostUi(delegate { Model.Elevating = false; });
                total.Merge(InstallEngine.Uninstall(o, new UiSink(this)));
            }, delegate { OnUninstallDone(total); });
        }

        void OnUninstallDone(OperationReport report)
        {
            WizardModel m = Model;
            if (lastBackgroundError != null) report.Fail(lastBackgroundError);
            m.Running = false;
            m.Elevating = false;
            m.Report = report;
            m.Installed = InstalledState.Detect();
            m.ReloadConnection();
            if (closeWhenDone) { Close(); return; }
            if (!report.Success)
            {
                Go(PageId.Progress);
                return;
            }
            m.Summary = new List<ResultItem>(report.Items);
            m.Finished = FinishedKind.Uninstalled;
            GoFinished();
        }

        // The Finished page, offering WRAP Shell only when it is really there.
        void GoFinished()
        {
            WizardModel m = Model;
            m.ShellAvailable = m.Finished != FinishedKind.Uninstalled && Shortcuts.ShellReady(m.ShellScope);
            if (!m.ShellAvailable) { m.OpenShellNow = false; m.CreateDesktopShortcut = false; }
            Go(PageId.Finished);
        }

        // Fills the connection page from the saved connection, or empty.
        public void PrepareConnection(bool hasBack)
        {
            WizardModel m = Model;
            m.ReloadConnection();
            m.Draft = ConnectionDraft.From(m.Saved, m.SavedCert);
            m.Pfx = null;
            m.Trust = m.Draft.TrustDir.Length > 0 ? TrustCheck.Validate(m.Draft.TrustDir, m.Draft.Mode == ConnectionMode.Relay) : null;
            m.Test = null;
            m.ShowHostProblems = false;
            m.ShowTestDetails = false;
            m.SaveError = null;
            m.ConnectionHasBack = hasBack;
            m.Pair = null;
            m.PairToken = null;
            m.ShowPairDetails = false;
            m.JustPaired = false;
        }

        // Pairs with the host (5.10): the module creates the key and the request, shows the
        // token through PairToken while the administrator approves it, and puts the issued
        // certificate in the store. On success it becomes the connection's certificate.
        public void StartPairing()
        {
            WizardModel m = Model;
            ConnectionProfile p = m.Draft.ToProfile();
            string name = m.Draft.PairName.Trim();
            m.Pairing = true;
            m.CancelPair = false;
            m.PairToken = null;
            m.Pair = null;
            m.ShowPairDetails = false;
            m.Test = null;
            page.Refresh();
            PairingResult result = null;
            PolicyInfo policy = m.Policy;
            lastBackgroundError = null;
            RunInBackground(delegate
            {
                result = PairingRunner.Run(p, name, delegate { return Model.CancelPair; }, policy, delegate(string token)
                {
                    PostUi(delegate
                    {
                        if (!Model.Pairing) return;
                        Model.PairToken = token;
                        if (current == PageId.Connection) page.Refresh();
                    });
                });
            }, delegate
            {
                m.Pairing = false;
                m.PairToken = null;
                if (result == null)
                {
                    result = new PairingResult();
                    result.Kind = "internal";
                    result.Summary = "Pairing could not run: " + (lastBackgroundError != null ? lastBackgroundError.Message : "unknown error");
                    result.Details = lastBackgroundError != null ? lastBackgroundError.ToString() : "";
                }
                else if (m.CancelPair && !result.Success)
                {
                    result = PairingResult.Cancel();
                }
                m.CancelPair = false;
                m.Pair = result;
                if (result.Success)
                {
                    // The new certificate takes the place a chosen .pfx or the saved one had.
                    System.Security.Cryptography.X509Certificates.X509Certificate2 c = null;
                    try { c = Credentials.FindInStore(result.Thumbprint); } catch (Exception) { }
                    m.Draft.KeepThumbprint = result.Thumbprint;
                    m.Draft.KeepAgentUri = result.Principal;
                    m.Draft.PfxPath = "";
                    m.Draft.Password = "";
                    m.Pfx = null;
                    m.SavedCert = c != null ? PfxCheck.Describe(c) : null;
                    m.JustPaired = true;
                }
                if (current == PageId.Connection) page.Refresh();
            });
        }

        public void StartTest()
        {
            WizardModel m = Model;
            ConnectionProfile p = m.Draft.ToProfile();
            string cert = m.Draft.UsePairing ? "" : m.Draft.PfxPath.Trim().Trim('"');
            string password = m.Draft.Password;
            if (cert.Length == 0) { cert = m.Draft.KeepThumbprint ?? ""; password = null; }
            if (m.Pfx != null && m.Pfx.AgentUri != null) p.AgentUri = m.Pfx.AgentUri;
            m.Testing = true;
            m.CancelTest = false;
            m.Test = null;
            page.Refresh();
            ConnectionTestResult result = null;
            PolicyInfo policy = m.Policy;
            lastBackgroundError = null;
            RunInBackground(delegate { result = ConnectionTester.Run(p, cert, password, delegate { return Model.CancelTest; }, policy); }, delegate
            {
                m.Testing = false;
                if (result == null)
                {
                    result = new ConnectionTestResult();
                    result.Kind = "internal";
                    result.Summary = "The test could not run: " + (lastBackgroundError != null ? lastBackgroundError.Message : "unknown error");
                    result.Details = lastBackgroundError != null ? lastBackgroundError.ToString() : "";
                }
                else if (m.CancelTest && !result.Success)
                {
                    result = ConnectionTestResult.Cancel();
                }
                m.CancelTest = false;
                m.Test = result;
                if (current == PageId.Connection) page.Refresh();
            });
        }

        // Imports the certificate, copies the trust files and saves connection.json.
        public void SaveConnection()
        {
            WizardModel m = Model;
            ConnectionDraft d = m.Draft;
            ConnectionProfile p = d.ToProfile();
            List<ResultItem> items = new List<ResultItem>();
            string thumb;
            PfxCheck certInfo;
            try
            {
                if (!d.UsePairing && d.PfxPath.Trim().Length > 0)
                {
                    thumb = Credentials.Import(d.PfxPath, d.Password, m.Saved != null ? m.Saved.CertificateThumbprint : null);
                    certInfo = m.Pfx;
                    items.Add(new ResultItem(ItemState.Done, "Imported your certificate " + certInfo.AgentUri + " into your certificate store (valid until " +
                        Names.FormatDate(certInfo.NotAfter) + ", " + Names.TimeLeft(certInfo.NotAfter) + "). The .pfx file is no longer needed by WRAP."));
                }
                else if (m.JustPaired)
                {
                    thumb = d.KeepThumbprint;
                    certInfo = m.SavedCert;
                    // The certificate this pairing replaces (a renewal from the maintenance page).
                    if (m.Saved != null && !string.Equals(m.Saved.CertificateThumbprint, thumb, StringComparison.OrdinalIgnoreCase))
                        Credentials.RemoveByThumbprint(m.Saved.CertificateThumbprint);
                    items.Add(new ResultItem(ItemState.Done, "Paired with the host as " + certInfo.AgentUri + ": the certificate is in your certificate store (valid until " +
                        Names.FormatDate(certInfo.NotAfter) + ", " + Names.TimeLeft(certInfo.NotAfter) + "). Its key never leaves this computer."));
                }
                else
                {
                    thumb = d.KeepThumbprint;
                    certInfo = m.SavedCert;
                    items.Add(new ResultItem(ItemState.Done, "Kept your certificate " + certInfo.AgentUri + " (valid until " +
                        Names.FormatDate(certInfo.NotAfter) + ", " + Names.TimeLeft(certInfo.NotAfter) + ")"));
                }
                TrustCheck.CopyTo(p.TrustDir, UserData.TrustDir);
                p.TrustDir = UserData.TrustDir;
                p.CertificateThumbprint = thumb;
                p.AgentUri = certInfo.AgentUri;
                p.Save(UserData.ConnectionFile);
            }
            catch (Exception e)
            {
                m.SaveError = "The connection could not be saved: " + e.Message;
                page.Refresh();
                return;
            }
            d.Password = "";
            items.Add(new ResultItem(ItemState.Done, "Saved the connection to " + p.HostUri + " " + p.Where + " (trust files in " + UserData.TrustDir + ")"));
            if (m.Test == null || m.Test.Cancelled) items.Add(new ResultItem(ItemState.Info, "The connection was not tested; WRAP Shell will show any problem when it connects"));
            else if (m.Test.Success) items.Add(new ResultItem(ItemState.Done, m.Test.ChecklistText()));
            else items.Add(new ResultItem(ItemState.Warning, "The connection test failed: " + m.Test.Summary));
            if (m.Finished == FinishedKind.Installed && current == PageId.Connection && !m.ConnectionHasBack)
            {
                m.Summary.AddRange(items);
            }
            else
            {
                m.Summary = items;
                m.Finished = FinishedKind.Connection;
                m.ShellScope = m.InstalledScopeForShell();
            }
            m.ReloadConnection();
            m.OpenShellNow = true;
            GoFinished();
        }

        public void SkipConnection()
        {
            WizardModel m = Model;
            if (m.ConnectionHasBack)
            {
                Go(PageId.Maintenance);
                return;
            }
            m.Summary.Add(new ResultItem(ItemState.Info, "No connection was set up. Open \"WRAP Client Setup\" from the Start menu when you have your certificate and trust files."));
            m.OpenShellNow = false;
            GoFinished();
        }

        public void Finish()
        {
            WizardModel m = Model;
            if (m.Finished != FinishedKind.Uninstalled && m.ShellAvailable && (m.CreateDesktopShortcut || m.OpenShellNow))
            {
                InstallLayout l = null;
                try { l = InstallLayout.For(m.ShellScope); }
                catch (SetupException e) { MessageBox.Show(this, e.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning); }
                if (l != null && !Shortcuts.ShellReady(l))
                {
                    MessageBox.Show(this, "WRAP Shell is no longer installed " + (m.ShellScope == InstallScope.CurrentUser ? "for you" : "for all users") +
                        ". Run setup again and choose Repair.", Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    l = null;
                }
                if (l != null && m.CreateDesktopShortcut)
                {
                    try { Shortcuts.CreateDesktop(l); }
                    catch (Exception e)
                    {
                        MessageBox.Show(this, "The desktop shortcut could not be created: " + e.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    }
                }
                if (l != null && m.OpenShellNow)
                {
                    try { Shortcuts.OpenShell(l); }
                    catch (Exception e)
                    {
                        MessageBox.Show(this, "WRAP Shell could not be started: " + e.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    }
                }
            }
            Close();
        }

        // ---- Rendering for --render-pages -----------------------------------------------------

        protected override CreateParams CreateParams
        {
            get
            {
                CreateParams cp = base.CreateParams;
                if (forcedDpi != 0)
                {
                    cp.ExStyle |= 0x00000080 | 0x08000000;   // WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE
                }
                return cp;
            }
        }

        protected override bool ShowWithoutActivation { get { return forcedDpi != 0; } }

        public void ScrollIntoView(Control c)
        {
            if (c != null && c.Visible) bodyHost.ScrollControlIntoView(c);
        }

        // True when the page body is taller than the space it has (it then scrolls).
        public bool BodyOverflows
        {
            get
            {
                if (bodyHost.Controls.Count == 0) return false;
                Control body = bodyHost.Controls[0];
                int need = body.GetPreferredSize(new Size(bodyHost.ClientSize.Width - bodyHost.Padding.Horizontal, 0)).Height;
                return need > bodyHost.ClientSize.Height - bodyHost.Padding.Vertical || bodyHost.VerticalScroll.Visible;
            }
        }

        // Draws the client area into a bitmap while the window sits off-screen.
        public Bitmap Render()
        {
            Size s = ClientSize;
            Bitmap b = new Bitmap(s.Width, s.Height);
            root.DrawToBitmap(b, new Rectangle(0, 0, s.Width, s.Height));
            return b;
        }
    }
}
