// The wizard's pages. Each page builds its body and buttons from the WizardModel and writes what
// the user changes back into it; the form does the work (WizardForm.Start*, Save*, Finish).
using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

namespace WrapSetup
{
    abstract class WizardPage
    {
        protected WizardForm F;
        protected WizardModel M;
        protected UiScale Ui;

        public void Init(WizardForm form)
        {
            F = form;
            M = form.Model;
            Ui = form.Ui;
        }

        public abstract string Title { get; }
        public abstract string Subtitle { get; }
        public abstract Control Build();
        public abstract void AddButtons();
        public virtual void Shown() { }
        public virtual void Escape() { F.Close(); }
        public virtual void Refresh() { }

        protected StatusLine Status(TableLayoutPanel col, ItemState state, string text)
        {
            StatusLine s = new StatusLine(Ui);
            s.Set(state, text);
            UiKit.AddRow(col, s);
            return s;
        }

        protected void Gap(TableLayoutPanel col, int logical)
        {
            Panel gap = new Panel();
            gap.Height = Ui.Px(logical);
            gap.Margin = Padding.Empty;
            UiKit.AddRow(col, gap);
        }

        protected static string ScopeWords(InstallScope s)
        {
            return s == InstallScope.CurrentUser ? "for you" : "for all users";
        }

        protected string PolicyNote()
        {
            if (M.Policy == null || !M.Policy.Known) return null;
            return "The Windows PowerShell execution policy is left as it is (" + M.Policy.Describe() + ").";
        }
    }

    // ---- Welcome (also "Update / Repair" from the maintenance page) ----------------------------

    sealed class WelcomePage : WizardPage
    {
        RadioButton me;
        RadioButton all;
        CheckBox policy;
        SystemButton install;

        ScopeState Chosen { get { return M.Installed.Get(M.Scope); } }

        // Below zero: nothing or an older version in the chosen scope; zero: this version;
        // above zero: a newer version (installing goes back to this one).
        int Compare { get { return Chosen.Installed ? Chosen.CompareToSetup() : -1; } }

        bool Incomplete { get { return Chosen.Installed && !Chosen.Complete; } }

        // Why installing cannot work here (Group Policy and no PowerShell 7), or null.
        string Blocker { get { return InstallEngine.Blocker(M.Scope, M.Policy, M.PwshForScope(M.Scope)); } }

        public override string Title
        {
            get
            {
                if (!M.UpdateMode || !Chosen.Installed) return "Install WRAP Client " + Product.Version;
                if (Compare > 0) return "Replace WRAP Client " + Chosen.VersionText + " with version " + Product.Version;
                if (Incomplete) return "Finish installing WRAP Client " + Product.Version;
                return Compare == 0 ? "Repair WRAP Client " + Product.Version : "Update WRAP Client to " + Product.Version;
            }
        }

        public override string Subtitle
        {
            get { return "The PowerShell client for WRAP, the Windows Remote Agent Protocol"; }
        }

        public override Control Build()
        {
            TableLayoutPanel col = UiKit.Column(Ui);
            UiKit.AddRow(col, UiKit.Text(Ui,
                "WRAP Client lets this computer work on Windows hosts that run WRAP: run programs, copy files and " +
                "manage processes there, from PowerShell. Setup installs the WrapClient module for Windows PowerShell 5.1 " +
                "and PowerShell 7 with a WRAP Shell shortcut, then helps you connect with your agent certificate."));
            if (M.UpdateMode)
            {
                foreach (ScopeState s in new ScopeState[] { M.Installed.User, M.Installed.Machine })
                {
                    if (!s.Installed) continue;
                    if (s.Complete) Status(col, ItemState.Info, "Installed now: version " + s.VersionText + " " + ScopeWords(s.Scope) + ".");
                    else Status(col, ItemState.Info, "Installed now: version " + s.VersionText + " " + ScopeWords(s.Scope) +
                        ", the module only (no WRAP Shell or Start menu shortcuts).");
                }
                if (Compare > 0)
                {
                    Status(col, ItemState.Warning, "The installed version " + Chosen.VersionText + " is newer than this setup (" + Product.Version +
                        "). Continuing replaces it with the older version.");
                }
            }

            UiKit.AddRow(col, UiKit.Heading(Ui, "Install for"));
            me = UiKit.Radio(Ui, "&Just for me (recommended)", M.Scope == InstallScope.CurrentUser);
            me.Name = "scope-me";
            UiKit.AddRow(col, me);
            UiKit.AddRow(col, UiKit.Note(Ui, "No administrator rights needed. Installs into your Documents and AppData folders."));
            all = UiKit.Radio(Ui, "&All users of this computer", M.Scope == InstallScope.AllUsers);
            all.Name = "scope-all";
            UiKit.AddRow(col, all);
            UiKit.AddRow(col, UiKit.Note(Ui, "Needs administrator rights (Windows asks for permission). Installs into Program Files."));
            me.CheckedChanged += delegate { if (me.Checked) SetScope(InstallScope.CurrentUser); };
            all.CheckedChanged += delegate { if (all.Checked) SetScope(InstallScope.AllUsers); };

            PolicyInfo p = M.Policy;
            if (p == null)
            {
                UiKit.AddRow(col, UiKit.Heading(Ui, "Windows PowerShell 5.1"));
                StatusLine busy = new StatusLine(Ui);
                busy.SetBusy("Checking whether Windows PowerShell 5.1 may load modules...");
                UiKit.AddRow(col, busy);
            }
            else if (p.CanFix)
            {
                UiKit.AddRow(col, UiKit.Heading(Ui, "Windows PowerShell 5.1"));
                policy = UiKit.Check(Ui, PolicyText(), M.SetPolicy);
                policy.Name = "policy";
                policy.CheckedChanged += delegate { M.SetPolicy = policy.Checked; };
                UiKit.AddRow(col, policy);
                UiKit.AddRow(col, UiKit.Note(Ui, "It blocks script modules now (execution policy " + p.Effective +
                    "). PowerShell 7 needs no change, and WRAP Shell works either way."));
            }
            else if (p.GroupPolicyBlocks)
            {
                UiKit.AddRow(col, UiKit.Heading(Ui, "Windows PowerShell 5.1"));
                string blocker = Blocker;
                if (blocker != null) Status(col, ItemState.Failed, blocker);
                else Status(col, ItemState.Warning, "Group Policy sets Windows PowerShell's execution policy to " + p.GroupPolicyValue +
                    ", so Windows PowerShell 5.1 cannot load WrapClient, and setup cannot change that. PowerShell 7 is not affected: " +
                    "WRAP Shell and the connection test will use it.");
            }
            return col;
        }

        string PolicyText()
        {
            return "Allow &Windows PowerShell to load installed modules for " +
                (M.Scope == InstallScope.CurrentUser ? "my account" : "all users of this computer") +
                " (sets the execution policy to RemoteSigned)";
        }

        void SetScope(InstallScope s)
        {
            if (M.Scope == s) return;
            M.Scope = s;
            F.PostUi(F.Rebuild);
        }

        string InstallText()
        {
            if (!M.UpdateMode || !Chosen.Installed) return "&Install";
            if (Compare > 0) return "&Replace";
            if (Incomplete) return "&Install";
            return Compare == 0 ? "&Repair" : "&Update";
        }

        // Going back to an older version needs a clear yes.
        bool ConfirmDowngrade()
        {
            if (!Chosen.Installed || Compare <= 0) return true;
            return MessageBox.Show(F, "WRAP Client " + Chosen.VersionText + " is installed " + ScopeWords(M.Scope) +
                ", and this setup has the older version " + Product.Version + ".\n\nReplace it with the older version?",
                F.Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
        }

        public override void AddButtons()
        {
            if (M.UpdateMode)
            {
                F.AddButton("&Back", delegate { M.UpdateMode = false; F.Go(PageId.Maintenance); }, false);
            }
            install = F.AddButton(InstallText(), delegate { if (ConfirmDowngrade()) F.StartInstall(); }, true);
            install.Shield = M.Scope == InstallScope.AllUsers;
            // The policy choice shows once it is known; Group Policy without PowerShell 7 leaves
            // nothing that could load the module.
            install.Enabled = M.Policy != null && Blocker == null;
            F.AddButton("Cancel", delegate { F.Close(); }, false);
        }

        public override void Shown()
        {
            if (install.Enabled) install.Focus();
            else if (M.Scope == InstallScope.CurrentUser) me.Focus();
            else all.Focus();
        }
    }

    // ---- Maintenance ------------------------------------------------------------------------

    sealed class MaintenancePage : WizardPage
    {
        ChoiceButton first;

        public override string Title { get { return "WRAP Client is installed"; } }

        public override string Subtitle
        {
            get
            {
                InstalledState s = M.Installed;
                if (s.User.Installed && s.Machine.Installed) return "Installed for you and for all users. Choose what to do.";
                ScopeState one = s.User.Installed ? s.User : s.Machine;
                return "Version " + one.VersionText + " " + ScopeWords(one.Scope) + ". Choose what to do.";
            }
        }

        void ScopeStatus(TableLayoutPanel col, ScopeState s)
        {
            string who = s.Scope == InstallScope.CurrentUser ? "Installed for you" : "Installed for all users";
            if (s.Complete)
            {
                Status(col, ItemState.Info, who + ": version " + s.VersionText + ", for Windows PowerShell 5.1" +
                    (s.Scope == InstallScope.AllUsers || s.PowerShellVersions.Count > 0 ? " and PowerShell 7." : " (not yet for PowerShell 7)."));
            }
            else if (!s.Registered && !s.HasShell)
            {
                Status(col, ItemState.Warning, who + ": version " + s.VersionText + " by an earlier installer, which added only the module: " +
                    "no WRAP Shell, Start menu shortcuts or Apps & Features entry.");
            }
            else
            {
                Status(col, ItemState.Warning, who + ": version " + s.VersionText + ", but " +
                    (!s.HasModule ? "the module is missing" : !s.HasShell ? "WRAP Shell or its Start menu shortcut is missing" : "it is not listed in Apps & Features") +
                    ". Repair puts it right.");
            }
        }

        public override Control Build()
        {
            TableLayoutPanel col = UiKit.Column(Ui);
            InstalledState s = M.Installed;
            if (s.User.Installed) ScopeStatus(col, s.User);
            if (s.Machine.Installed) ScopeStatus(col, s.Machine);
            if (M.Saved == null)
            {
                Status(col, ItemState.Info, "No connection is set up yet.");
            }
            else if (M.SavedCert == null)
            {
                Status(col, ItemState.Warning, "Connection to " + M.Saved.HostUri + " " + M.Saved.Where +
                    ", but its certificate is no longer in your certificate store. Set up the connection again.");
            }
            else if (M.SavedCert.State == CheckState.Error)
            {
                Status(col, ItemState.Warning, "Connection to " + M.Saved.HostUri + " " + M.Saved.Where + ". " + M.SavedCert.Message);
            }
            else
            {
                Status(col, M.SavedCert.State == CheckState.Warning ? ItemState.Warning : ItemState.Done,
                    "Connection to " + M.Saved.HostUri + " " + M.Saved.Where + " as " + M.SavedCert.AgentUri +
                    "; certificate valid until " + Names.FormatDate(M.SavedCert.NotAfter) + " (" + Names.TimeLeft(M.SavedCert.NotAfter) + ").");
            }
            Gap(col, 6);

            InstallScope scope = M.PrimaryScope();
            ScopeState st = M.Installed.Get(scope);
            int cmp = st.CompareToSetup();
            string kept = M.Saved != null ? " Your connection is kept." : "";
            string title, note;
            if (cmp > 0)
            {
                title = "&Replace with the older version " + Product.Version;
                note = "Version " + st.VersionText + " is installed " + ScopeWords(scope) + ", which is newer than this setup. " +
                    "This puts version " + Product.Version + " in its place." + kept;
            }
            else if (!st.Complete)
            {
                title = "&Finish installing " + ScopeWords(scope);
                note = "Installs version " + Product.Version + " with WRAP Shell, the Start menu shortcuts and the Apps & Features entry." + kept +
                    (scope == InstallScope.AllUsers ? " Needs administrator rights." : "");
            }
            else if (cmp < 0)
            {
                title = "&Update to version " + Product.Version;
                note = "Replace version " + st.VersionText + " " + ScopeWords(scope) + "." + kept;
            }
            else
            {
                title = "&Repair version " + Product.Version;
                note = "Install this version again " + ScopeWords(scope) + ", replacing the installed files." + kept;
            }
            first = new ChoiceButton(Ui, title, note);
            first.Name = "cmd-update";
            first.Shield = scope == InstallScope.AllUsers;
            first.Click += delegate
            {
                M.UpdateMode = true;
                M.Scope = scope;
                F.Go(PageId.Welcome);
            };
            UiKit.AddRow(col, first);

            // Only an incomplete copy for all users, from the old console installer: offer the
            // way that needs no administrator rights too.
            if (scope == InstallScope.AllUsers && !st.Complete && !M.Installed.User.Installed)
            {
                ChoiceButton mine = new ChoiceButton(Ui, "Install &just for me",
                    "No administrator rights needed. Installs version " + Product.Version + " and WRAP Shell into your own folders; the copy for all users stays as it is.");
                mine.Name = "cmd-install-me";
                mine.Click += delegate
                {
                    M.UpdateMode = true;
                    M.Scope = InstallScope.CurrentUser;
                    F.Go(PageId.Welcome);
                };
                UiKit.AddRow(col, mine);
            }

            bool shell = M.Installed.User.HasShell || M.Installed.Machine.HasShell;
            ChoiceButton connect = new ChoiceButton(Ui, "&Set up the connection",
                "Choose your agent certificate, trust files and host, and test the connection." +
                (shell ? "" : " WRAP Shell uses it once it is installed."));
            connect.Name = "cmd-connect";
            connect.Click += delegate
            {
                F.PrepareConnection(true);
                F.Go(PageId.Connection);
            };
            UiKit.AddRow(col, connect);

            ChoiceButton remove = new ChoiceButton(Ui, "U&ninstall", "Remove WRAP Client, its shortcuts and your saved connection.");
            remove.Name = "cmd-uninstall";
            remove.Click += delegate
            {
                M.RemoveUser = M.Installed.User.Installed;
                // Removing the all-users copy needs administrator rights: preselected only when
                // it is the only one, or setup already has those rights.
                M.RemoveMachine = M.Installed.Machine.Installed && (!M.Installed.User.Installed || Elevation.IsElevated);
                M.UninstallHasBack = true;
                F.Go(PageId.Uninstall);
            };
            UiKit.AddRow(col, remove);
            return col;
        }

        public override void AddButtons()
        {
            F.AddButton("&Close", delegate { F.Close(); }, false);
        }

        public override void Shown()
        {
            first.Focus();
        }
    }

    // ---- Progress (install / uninstall, and their errors) --------------------------------------

    sealed class ProgressPage : WizardPage
    {
        Label step;
        ProgressBar bar;
        SystemButton cancel;

        bool Install { get { return M.Operation == OperationKind.Install; } }

        public override string Title
        {
            get
            {
                if (M.Running) return Install ? "Installing WRAP Client" : "Removing WRAP Client";
                if (M.Report != null && M.Report.Cancelled) return "Setup was stopped";
                if (M.UacCancelled) return "Administrator permission needed";
                return Install ? "Installation failed" : "Uninstall failed";
            }
        }

        public override string Subtitle
        {
            get
            {
                if (M.Running) return M.Elevating ? "Windows asks for administrator permission for this part." : "This takes a few seconds.";
                return "Nothing else will change until you choose what to do.";
            }
        }

        public override Control Build()
        {
            TableLayoutPanel col = UiKit.Column(Ui);
            if (M.Running)
            {
                step = UiKit.Text(Ui, M.StepText);
                step.Margin = Ui.Pad(0, 4, 0, 8);
                UiKit.AddRow(col, step);
                bar = new ProgressBar();
                bar.Style = ProgressBarStyle.Continuous;
                bar.Minimum = 0;
                bar.Maximum = 100;
                bar.Value = M.Percent;
                // Windows animates a growing bar; jump straight to the value instead.
                bar.HandleCreated += delegate { SetBar(M.Percent); };
                bar.Height = Ui.Px(18);
                bar.Dock = DockStyle.Fill;
                bar.Margin = Ui.Pad(0, 0, 0, 8);
                bar.AccessibleName = "Progress";
                UiKit.AddRow(col, bar);
                return col;
            }
            OperationReport r = M.Report ?? new OperationReport();
            Status(col, r.Cancelled ? ItemState.Warning : ItemState.Failed, r.Error ?? "Setup did not finish.");
            foreach (ResultItem i in r.Items) Status(col, i.State, i.Text);
            if (!string.IsNullOrEmpty(r.Details))
            {
                UiKit.AddRow(col, UiKit.Heading(Ui, "Details"));
                TextBox details = new TextBox();
                details.Multiline = true;
                details.ReadOnly = true;
                details.WordWrap = true;
                details.ScrollBars = ScrollBars.Vertical;
                details.Text = r.Details.Replace("\r\n", "\n").Replace("\n", "\r\n");
                details.Height = Ui.Px(150);
                details.Dock = DockStyle.Fill;
                details.Margin = Padding.Empty;
                details.Name = "details";
                details.AccessibleName = "Details";
                UiKit.AddRow(col, details);
            }
            return col;
        }

        public override void AddButtons()
        {
            if (M.Running)
            {
                cancel = F.AddButton("Cancel", delegate { Escape(); }, false);
                cancel.Enabled = !M.Elevating;
                return;
            }
            OperationReport r = M.Report ?? new OperationReport();
            if (r.Cancelled)
            {
                F.AddButton("&Close", delegate { F.Close(); }, true);
                return;
            }
            F.AddButton("&Back", delegate { F.Go(Install ? PageId.Welcome : PageId.Uninstall); }, false);
            F.AddButton("&Retry", delegate { if (Install) F.StartInstall(); else F.StartUninstall(); }, true);
            F.AddButton("&Close", delegate { F.Close(); }, false);
        }

        void SetBar(int value)
        {
            value = Math.Max(0, Math.Min(100, value));
            bar.Maximum = 101;
            bar.Value = value + 1;
            bar.Value = value;
            bar.Maximum = 100;
        }

        public override void Refresh()
        {
            if (!M.Running || step == null) { F.Rebuild(); return; }
            step.Text = M.StepText;
            SetBar(M.Percent);
            if (cancel != null) cancel.Enabled = !M.Elevating;
        }

        public override void Escape()
        {
            if (M.Running)
            {
                // Takes effect at the next step boundary (install and uninstall both check).
                if (!M.Elevating && !M.CancelRequested && F.ConfirmStop())
                {
                    M.CancelRequested = true;
                    step.Text = "Stopping after the current step...";
                    if (cancel != null) cancel.Enabled = false;
                }
                return;
            }
            F.Close();
        }
    }

    // ---- Connection ---------------------------------------------------------------------------

    sealed class ConnectionPage : WizardPage
    {
        TextBox pfx, password, trust, address, port, hostName, relayAddress, relayPort, relayName, details, pairName, pairToken, pairDetails;
        StatusLine pfxStatus, trustStatus, addressStatus, relayAddressStatus, relayNameStatus, hostStatus, testStatus, saveStatus, pairNameStatus, pairStatus;
        RadioButton direct, relay, credPfx, credPair;
        SystemButton test, next, back, skip, browsePfx, browseTrust, pair, copyToken;
        LinkLabel detailsLink, pairDetailsLink;
        Label pairNote;
        readonly List<Control> directRow = new List<Control>();
        readonly List<Control> relayRows = new List<Control>();
        readonly List<Control> pfxRows = new List<Control>();
        readonly List<Control> pairRows = new List<Control>();
        readonly List<Control> tokenRows = new List<Control>();
        Timer debounce;
        Timer passwordPause;
        bool loading;

        // A typing pause long enough to check a password without interrupting it.
        const int PasswordPauseMs = 1500;

        // The pairing button names its action, unlike the radio button that chooses pairing;
        // Q is the one access key free on this page in every state.
        const string PairIdleText = "Re&quest certificate";
        const string PairStopText = "Stop re&quest";

        public override string Title { get { return "Connect to your WRAP host"; } }

        public override string Subtitle
        {
            get { return "Optional: you can skip this and do it later with WRAP Client Setup in the Start menu."; }
        }

        TableLayoutPanel grid;
        int row;

        Control Cell(Control c, int column, int span)
        {
            grid.Controls.Add(c, column, row);
            if (span > 1) grid.SetColumnSpan(c, span);
            return c;
        }

        void NextRow()
        {
            row++;
            grid.RowCount = row + 1;
            grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        }

        // A status line under the field(s) of the current row.
        StatusLine FieldStatus()
        {
            NextRow();
            StatusLine s = new StatusLine(Ui);
            s.Clear();
            Cell(s, 1, 2);
            return s;
        }

        // A text box with a fixed leading text (wrap://host/) or a trailing port box.
        TableLayoutPanel Inline(params Control[] parts)
        {
            TableLayoutPanel t = new TableLayoutPanel();
            t.ColumnCount = parts.Length;
            t.RowCount = 1;
            t.AutoSize = true;
            t.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            t.Dock = DockStyle.Fill;
            t.Margin = Padding.Empty;
            t.Padding = Padding.Empty;
            for (int i = 0; i < parts.Length; i++)
            {
                bool fill = parts[i] is TextBox && parts[i].Width == 0;
                t.ColumnStyles.Add(fill ? new ColumnStyle(SizeType.Percent, 100f) : new ColumnStyle(SizeType.AutoSize));
                if (parts[i].Width == 0) parts[i].Width = Ui.Px(10);
                t.Controls.Add(parts[i], i, 0);
            }
            return t;
        }

        Label Prefix(string text)
        {
            Label l = new Label();
            l.AutoSize = true;
            l.Text = text;
            l.UseMnemonic = false;
            l.Anchor = AnchorStyles.Left;
            l.Margin = new Padding(0, Ui.Px(3), 0, Ui.Px(3));
            return l;
        }

        TextBox PortBox(string name, string value)
        {
            TextBox t = UiKit.Input(Ui, name, value);
            t.Dock = DockStyle.None;
            t.Anchor = AnchorStyles.Left;
            t.Width = Ui.Px(64);
            t.MaxLength = 5;
            t.KeyPress += delegate(object s, KeyPressEventArgs e) { if (!char.IsControl(e.KeyChar) && !char.IsDigit(e.KeyChar)) e.Handled = true; };
            return t;
        }

        // Shows the end of a long path (the file or folder name) rather than its beginning.
        static void ShowEnd(TextBox t)
        {
            if (!t.IsHandleCreated || t.TextLength == 0) return;
            t.Select(t.TextLength, 0);
            t.ScrollToCaret();
        }

        public override Control Build()
        {
            loading = true;
            ConnectionDraft d = M.Draft;
            grid = new TableLayoutPanel();
            grid.ColumnCount = 3;
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            grid.AutoSize = true;
            grid.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            grid.Dock = DockStyle.Top;
            grid.Margin = Padding.Empty;
            grid.Padding = Padding.Empty;
            row = -1;

            NextRow();
            Label h1 = UiKit.Heading(Ui, "Your agent certificate");
            h1.Margin = Ui.Pad(0, 0, 0, 4);
            Cell(h1, 0, 3);
            NextRow();
            FlowLayoutPanel creds = new FlowLayoutPanel();
            creds.AutoSize = true;
            creds.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            creds.WrapContents = true;
            creds.Margin = Ui.Pad(0, 0, 0, 2);
            creds.Dock = DockStyle.Fill;
            credPfx = UiKit.Radio(Ui, "I have a certificate &file (.pfx)", !d.UsePairing);
            credPfx.Margin = Ui.Pad(0, 3, 16, 3);
            credPfx.Name = "cred-pfx";
            // Pairing is listen-mode only (5.10): never chosen together with a relay.
            if (d.Mode == ConnectionMode.Relay) d.UsePairing = false;
            credPair = UiKit.Radio(Ui, "Pai&r with the host (no certificate file yet)", d.UsePairing);
            credPair.Margin = Ui.Pad(0, 3, 0, 3);
            credPair.Name = "cred-pair";
            creds.Controls.Add(credPfx);
            creds.Controls.Add(credPair);
            Cell(creds, 0, 3);

            NextRow();
            Label pfxLabel = UiKit.FieldLabel(Ui, "&Certificate file:");
            Cell(pfxLabel, 0, 1);
            pfx = UiKit.Input(Ui, "Certificate file", d.PfxPath);
            pfx.Name = "pfx";
            pfx.HandleCreated += delegate { ShowEnd(pfx); };
            Cell(pfx, 1, 1);
            browsePfx = new SystemButton(Ui, "Br&owse...");
            browsePfx.Name = "browse-pfx";
            browsePfx.AccessibleName = "Browse for the certificate file";
            browsePfx.Margin = Ui.Pad(8, 2, 0, 2);
            browsePfx.MinimumSize = new Size(Ui.Px(80), Ui.Px(25));
            browsePfx.Click += delegate { BrowsePfx(); };
            Cell(browsePfx, 2, 1);
            pfxRows.Add(pfxLabel); pfxRows.Add(pfx); pfxRows.Add(browsePfx);
            NextRow();
            Label pwLabel = UiKit.FieldLabel(Ui, "Pass&word:");
            Cell(pwLabel, 0, 1);
            password = UiKit.Input(Ui, "Password", d.Password);
            password.UseSystemPasswordChar = true;
            password.Name = "password";
            Cell(password, 1, 1);
            pfxRows.Add(pwLabel); pfxRows.Add(password);

            // Pairing (PROTOCOL.md 5.10): a name, the Request certificate button with its status
            // (and its own details box), then the token to hand to the host's administrator while
            // setup waits for the approval.
            NextRow();
            Label pnLabel = UiKit.FieldLabel(Ui, "A&gent name:");
            pairName = UiKit.Input(Ui, "Agent name", d.PairName);
            pairName.Name = "pair-name";
            pairName.Width = 0;
            pairName.MaxLength = 64;
            Cell(pnLabel, 0, 1);
            Control pnRow = Cell(Inline(Prefix("wrap://agent/"), pairName), 1, 2);
            pairRows.Add(pnLabel); pairRows.Add(pnRow);
            pairNameStatus = FieldStatus();
            pairRows.Add(pairNameStatus);
            NextRow();
            TableLayoutPanel pairRow = new TableLayoutPanel();
            pairRow.ColumnCount = 2;
            pairRow.RowCount = 1;
            pairRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            pairRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            pairRow.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            pairRow.AutoSize = true;
            pairRow.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            pairRow.Dock = DockStyle.Fill;
            pairRow.Margin = Ui.Pad(0, 4, 0, 2);
            pairRow.Padding = Padding.Empty;
            pair = new SystemButton(Ui, PairIdleText);
            pair.Name = "pair";
            pair.Margin = Ui.Pad(0, 0, 12, 0);
            pair.Anchor = AnchorStyles.Left | AnchorStyles.Top;
            pair.Click += delegate { Pair(); };
            pairRow.Controls.Add(pair, 0, 0);
            pairStatus = new StatusLine(Ui);
            pairStatus.Margin = Ui.Pad(0, 4, 0, 0);
            pairRow.Controls.Add(pairStatus, 1, 0);
            pairDetailsLink = new LinkLabel();
            pairDetailsLink.AutoSize = true;
            pairDetailsLink.Margin = Ui.Pad(0, 2, 0, 0);
            pairDetailsLink.LinkColor = SystemColors.HotTrack;
            pairDetailsLink.ActiveLinkColor = SystemColors.HotTrack;
            pairDetailsLink.VisitedLinkColor = SystemColors.HotTrack;
            pairDetailsLink.Name = "pair-details-link";
            pairDetailsLink.LinkClicked += delegate
            {
                M.ShowPairDetails = !M.ShowPairDetails;
                Refresh();
                if (M.ShowPairDetails) F.ScrollIntoView(pairDetails);
            };
            pairStatus.AddLink(pairDetailsLink);
            Control pairRowCell = Cell(pairRow, 1, 2);
            pairRows.Add(pairRowCell);
            // The details of a failed pairing open right under its status and link.
            NextRow();
            pairDetails = new TextBox();
            pairDetails.Multiline = true;
            pairDetails.ReadOnly = true;
            pairDetails.WordWrap = true;
            pairDetails.ScrollBars = ScrollBars.Vertical;
            pairDetails.Height = Ui.Px(84);
            pairDetails.Dock = DockStyle.Fill;
            pairDetails.Margin = Ui.Pad(0, 4, 0, 4);
            pairDetails.Name = "pair-details";
            pairDetails.AccessibleName = "Pairing details";
            pairDetails.Visible = false;
            Cell(pairDetails, 1, 2);
            NextRow();
            TableLayoutPanel tokenRow = new TableLayoutPanel();
            tokenRow.ColumnCount = 2;
            tokenRow.RowCount = 1;
            tokenRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            tokenRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            tokenRow.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            tokenRow.AutoSize = true;
            tokenRow.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            tokenRow.Dock = DockStyle.Fill;
            tokenRow.Margin = Ui.Pad(0, 6, 0, 0);
            tokenRow.Padding = Padding.Empty;
            pairToken = new TextBox();
            pairToken.ReadOnly = true;
            pairToken.Font = Ui.Token;
            pairToken.TextAlign = HorizontalAlignment.Center;
            pairToken.BackColor = SystemColors.Window;
            pairToken.Dock = DockStyle.Fill;
            pairToken.Margin = Ui.Pad(0, 0, 8, 0);
            pairToken.Name = "pair-token";
            pairToken.AccessibleName = "Pairing token";
            tokenRow.Controls.Add(pairToken, 0, 0);
            copyToken = new SystemButton(Ui, "Cop&y");
            copyToken.Name = "copy-token";
            copyToken.AccessibleName = "Copy the pairing token";
            copyToken.Anchor = AnchorStyles.Right | AnchorStyles.Top;
            copyToken.Margin = Ui.Pad(0, 2, 0, 0);
            copyToken.MinimumSize = new Size(Ui.Px(80), Ui.Px(25));
            copyToken.Click += delegate
            {
                try { if (!string.IsNullOrEmpty(M.PairToken)) Clipboard.SetText(M.PairToken); }
                catch (Exception) { }
            };
            tokenRow.Controls.Add(copyToken, 1, 0);
            // The full width: 13 groups of four must stay on one line to be read out loud.
            Control tokenRowCell = Cell(tokenRow, 0, 3);
            tokenRows.Add(tokenRowCell);
            NextRow();
            pairNote = UiKit.Text(Ui, "");
            pairNote.Margin = Ui.Pad(0, 4, 0, 2);
            pairNote.Name = "pair-note";
            Cell(pairNote, 0, 3);
            tokenRows.Add(pairNote);

            NextRow();
            pfxStatus = new StatusLine(Ui);
            Cell(pfxStatus, 1, 2);

            NextRow();
            Cell(UiKit.Heading(Ui, "Trust files"), 0, 3);
            NextRow();
            Cell(UiKit.FieldLabel(Ui, "&Trust folder:"), 0, 1);
            trust = UiKit.Input(Ui, "Trust folder", d.TrustDir);
            trust.Name = "trust";
            trust.HandleCreated += delegate { ShowEnd(trust); };
            Cell(trust, 1, 1);
            browseTrust = new SystemButton(Ui, "Brow&se...");
            browseTrust.Name = "browse-trust";
            browseTrust.AccessibleName = "Browse for the trust folder";
            browseTrust.Margin = Ui.Pad(8, 2, 0, 2);
            browseTrust.MinimumSize = new Size(Ui.Px(80), Ui.Px(25));
            browseTrust.Click += delegate { BrowseTrust(); };
            Cell(browseTrust, 2, 1);
            NextRow();
            trustStatus = new StatusLine(Ui);
            Cell(trustStatus, 1, 2);

            NextRow();
            Cell(UiKit.Heading(Ui, "Host"), 0, 3);
            NextRow();
            Label how = UiKit.FieldLabel(Ui, "Connect:");
            how.UseMnemonic = false;
            Cell(how, 0, 1);
            FlowLayoutPanel modes = new FlowLayoutPanel();
            modes.AutoSize = true;
            modes.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            modes.WrapContents = true;
            modes.Margin = Padding.Empty;
            modes.Dock = DockStyle.Fill;
            direct = UiKit.Radio(Ui, "&Directly (the host listens)", d.Mode == ConnectionMode.Direct);
            direct.Margin = Ui.Pad(0, 3, 16, 3);
            direct.Name = "mode-direct";
            relay = UiKit.Radio(Ui, "Through a re&lay", d.Mode == ConnectionMode.Relay);
            relay.Margin = Ui.Pad(0, 3, 0, 3);
            relay.Name = "mode-relay";
            modes.Controls.Add(direct);
            modes.Controls.Add(relay);
            Cell(modes, 1, 2);

            NextRow();
            Label addrLabel = UiKit.FieldLabel(Ui, "&Address:");
            address = UiKit.Input(Ui, "Address", d.Address);
            address.Name = "address";
            address.Width = 0;
            Label portLabel = UiKit.FieldLabel(Ui, "&Port:");
            portLabel.Margin = Ui.Pad(10, 3, 6, 3);
            port = PortBox("Port", d.Port);
            port.Name = "port";
            Cell(addrLabel, 0, 1);
            Control addrRow = Cell(Inline(address, portLabel, port), 1, 2);
            directRow.Add(addrLabel);
            directRow.Add(addrRow);
            addressStatus = FieldStatus();

            NextRow();
            Label raLabel = UiKit.FieldLabel(Ui, "R&elay address:");
            relayAddress = UiKit.Input(Ui, "Relay address", d.RelayAddress);
            relayAddress.Name = "relay-address";
            relayAddress.Width = 0;
            Label rpLabel = UiKit.FieldLabel(Ui, "&Port:");
            rpLabel.Margin = Ui.Pad(10, 3, 6, 3);
            relayPort = PortBox("Relay port", d.RelayPort);
            relayPort.Name = "relay-port";
            Cell(raLabel, 0, 1);
            Control raRow = Cell(Inline(relayAddress, rpLabel, relayPort), 1, 2);
            relayRows.Add(raLabel);
            relayRows.Add(raRow);
            relayAddressStatus = FieldStatus();

            NextRow();
            Label rnLabel = UiKit.FieldLabel(Ui, "Relay na&me:");
            relayName = UiKit.Input(Ui, "Relay name", d.RelayName);
            relayName.Name = "relay-name";
            relayName.Width = 0;
            Cell(rnLabel, 0, 1);
            Control rnRow = Cell(Inline(Prefix("wrap://relay/"), relayName), 1, 2);
            relayRows.Add(rnLabel);
            relayRows.Add(rnRow);
            relayNameStatus = FieldStatus();

            NextRow();
            Cell(UiKit.FieldLabel(Ui, "&Host name:"), 0, 1);
            hostName = UiKit.Input(Ui, "Host name", d.HostName);
            hostName.Name = "host-name";
            hostName.Width = 0;
            Cell(Inline(Prefix("wrap://host/"), hostName), 1, 2);
            hostStatus = FieldStatus();

            // The test button with its result; the details link sits under the result's text.
            NextRow();
            TableLayoutPanel testRow = new TableLayoutPanel();
            testRow.ColumnCount = 2;
            testRow.RowCount = 1;
            testRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            testRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            testRow.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            testRow.AutoSize = true;
            testRow.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            testRow.Dock = DockStyle.Fill;
            testRow.Margin = Ui.Pad(0, 6, 0, 2);
            testRow.Padding = Padding.Empty;
            test = new SystemButton(Ui, "Test connect&ion");
            test.Name = "test";
            test.Margin = Ui.Pad(0, 0, 12, 0);
            test.Anchor = AnchorStyles.Left | AnchorStyles.Top;
            test.Click += delegate { Test(); };
            testRow.Controls.Add(test, 0, 0);
            testStatus = new StatusLine(Ui);
            testStatus.Margin = Ui.Pad(0, 4, 0, 0);
            testRow.Controls.Add(testStatus, 1, 0);
            detailsLink = new LinkLabel();
            detailsLink.AutoSize = true;
            detailsLink.Margin = Ui.Pad(0, 2, 0, 0);
            detailsLink.LinkColor = SystemColors.HotTrack;
            detailsLink.ActiveLinkColor = SystemColors.HotTrack;
            detailsLink.VisitedLinkColor = SystemColors.HotTrack;
            detailsLink.Name = "details-link";
            detailsLink.LinkClicked += delegate
            {
                M.ShowTestDetails = !M.ShowTestDetails;
                Refresh();
                if (M.ShowTestDetails) F.ScrollIntoView(details);
            };
            testStatus.AddLink(detailsLink);
            Cell(testRow, 1, 2);
            NextRow();
            details = new TextBox();
            details.Multiline = true;
            details.ReadOnly = true;
            details.WordWrap = true;
            details.ScrollBars = ScrollBars.Vertical;
            details.Height = Ui.Px(84);
            details.Dock = DockStyle.Fill;
            details.Margin = Ui.Pad(0, 4, 0, 4);
            details.Name = "details";
            details.AccessibleName = "Connection test details";
            Cell(details, 1, 2);
            NextRow();
            saveStatus = new StatusLine(Ui);
            Cell(saveStatus, 0, 3);

            pfx.TextChanged += delegate { if (loading) return; d.PfxPath = pfx.Text; Debounce(); };
            // The password is checked when the user pauses for a while or leaves the box, and a
            // wrong one is called wrong only then: not after every few letters.
            password.TextChanged += delegate
            {
                if (loading) return;
                d.Password = password.Text;
                M.ShowPasswordError = false;
                M.Test = null;
                debounce.Stop();
                passwordPause.Stop();
                passwordPause.Start();
            };
            password.Leave += delegate
            {
                // (Also raised while a rebuild takes the page down: ignore that.)
                if (loading || M.Testing || grid.Parent == null || grid.IsDisposed) return;
                M.ShowPasswordError = true;
                passwordPause.Stop();
                if (d.PfxPath.Trim().Length > 0) Validate();
            };
            trust.TextChanged += delegate { if (loading) return; d.TrustDir = trust.Text; Debounce(); };
            credPfx.CheckedChanged += delegate { if (loading || !credPfx.Checked) return; d.UsePairing = false; CredentialChanged(); };
            credPair.CheckedChanged += delegate { if (loading || !credPair.Checked) return; d.UsePairing = true; CredentialChanged(); };
            pairName.TextChanged += delegate { if (loading) return; d.PairName = pairName.Text; M.Test = null; if (M.ShowHostProblems) ShowState(); };
            direct.CheckedChanged += delegate { if (loading || !direct.Checked) return; d.Mode = ConnectionMode.Direct; ModeChanged(); };
            relay.CheckedChanged += delegate { if (loading || !relay.Checked) return; d.Mode = ConnectionMode.Relay; ModeChanged(); };
            address.TextChanged += delegate
            {
                if (loading) return;
                d.Address = address.Text;
                if (!d.HostNameTouched) SetQuietly(hostName, ConnectionProfile.SuggestName(address.Text));
                HostChanged();
            };
            port.TextChanged += delegate { if (loading) return; d.Port = port.Text; HostChanged(); };
            relayAddress.TextChanged += delegate
            {
                if (loading) return;
                d.RelayAddress = relayAddress.Text;
                if (!d.RelayNameTouched) SetQuietly(relayName, ConnectionProfile.SuggestName(relayAddress.Text));
                HostChanged();
            };
            relayPort.TextChanged += delegate { if (loading) return; d.RelayPort = relayPort.Text; HostChanged(); };
            relayName.TextChanged += delegate { if (loading) return; d.RelayName = relayName.Text; d.RelayNameTouched = relayName.Text.Length > 0; HostChanged(); };
            hostName.TextChanged += delegate { if (loading) return; d.HostName = hostName.Text; d.HostNameTouched = hostName.Text.Length > 0; HostChanged(); };

            debounce = new Timer();
            debounce.Interval = 400;
            debounce.Tick += delegate { debounce.Stop(); Validate(); };
            passwordPause = new Timer();
            passwordPause.Interval = PasswordPauseMs;
            passwordPause.Tick += delegate { passwordPause.Stop(); Validate(); };
            grid.Disposed += delegate { debounce.Dispose(); passwordPause.Dispose(); };

            loading = false;
            ApplyMode();
            ShowState();
            return grid;
        }

        void SetQuietly(TextBox t, string value)
        {
            loading = true;
            t.Text = value;
            loading = false;
            if (t == hostName) M.Draft.HostName = value;
            else if (t == relayName) M.Draft.RelayName = value;
        }

        void Debounce()
        {
            M.Test = null;
            debounce.Stop();
            debounce.Start();
        }

        void HostChanged()
        {
            M.Test = null;
            if (M.ShowHostProblems) ShowState();
            else { testStatus.Clear(); details.Visible = false; }
        }

        void ModeChanged()
        {
            M.Test = null;
            if (M.Draft.Mode == ConnectionMode.Relay && M.Draft.UsePairing)
            {
                // Pairing needs the host's own listen address (5.10): back to the .pfx choice.
                M.Draft.UsePairing = false;
                M.Pair = null;
                loading = true;
                credPfx.Checked = true;
                loading = false;
            }
            ApplyMode();
            Validate();
        }

        void CredentialChanged()
        {
            M.Test = null;
            M.ShowPasswordError = false;
            debounce.Stop();
            passwordPause.Stop();
            Validate();
            if (M.Draft.UsePairing) pairName.Focus();
            else pfx.Focus();
        }

        void ApplyMode()
        {
            bool isRelay = M.Draft.Mode == ConnectionMode.Relay;
            foreach (Control c in directRow) c.Visible = !isRelay;
            foreach (Control c in relayRows) c.Visible = isRelay;
            bool isPair = M.Draft.UsePairing && !isRelay;
            foreach (Control c in pfxRows) c.Visible = !isPair;
            foreach (Control c in pairRows) c.Visible = isPair;
            bool token = isPair && M.Pairing && !string.IsNullOrEmpty(M.PairToken);
            foreach (Control c in tokenRows) c.Visible = token;
        }

        // Re-checks the certificate and the trust folder (fast: no network).
        void Validate()
        {
            ConnectionDraft d = M.Draft;
            M.Pfx = !d.UsePairing && d.PfxPath.Trim().Length > 0 ? PfxCheck.Validate(d.PfxPath, d.Password) : null;
            M.Trust = TrustCheck.Validate(d.TrustDir, d.Mode == ConnectionMode.Relay);
            ShowState();
        }

        static void SetField(StatusLine s, List<FieldProblem> problems, params HostField[] fields)
        {
            List<string> mine = new List<string>();
            foreach (FieldProblem p in problems)
            {
                if (Array.IndexOf(fields, p.Field) >= 0) mine.Add(p.Message);
            }
            if (mine.Count == 0) s.Clear();
            else s.Set(ItemState.Failed, string.Join("\r\n", mine.ToArray()));
        }

        // A screen reader reads a box's description when the focus lands on it: that carries
        // the message about the box.
        static void Describe(StatusLine s, params Control[] boxes)
        {
            string spoken = s.Spoken;
            foreach (Control c in boxes) c.AccessibleDescription = spoken;
        }

        // The certificate status is about the chosen option: only that radio button (and the
        // file and password boxes) carry it, so the other option is not read out with its error.
        void DescribeCertificate()
        {
            bool pairingChosen = M.Draft.UsePairing;
            Describe(pfxStatus, pfx, password, pairingChosen ? (Control)credPair : credPfx);
            (pairingChosen ? (Control)credPfx : credPair).AccessibleDescription = null;
        }

        void ShowState()
        {
            ConnectionDraft d = M.Draft;
            ApplyMode();
            bool pairing = M.Pairing;
            // Certificate
            if (d.UsePairing)
            {
                if (pairing || (M.Pair != null && !M.Pair.Success && d.KeepThumbprint == null))
                    pfxStatus.Clear();   // the pair button's own status line says what happened
                else if (d.KeepThumbprint != null && M.SavedCert != null && M.JustPaired)
                    pfxStatus.Set(M.SavedCert.State == CheckState.Ok ? ItemState.Done : UiKit.FromCheck(M.SavedCert.State),
                        "Paired: " + M.SavedCert.Message + ". The key stays in your key store; nothing needs to be copied.");
                else if (d.KeepThumbprint != null && M.SavedCert != null)
                    pfxStatus.Set(M.SavedCert.State == CheckState.Ok ? ItemState.Done : UiKit.FromCheck(M.SavedCert.State),
                        "Using your current certificate " + M.SavedCert.Message + ". Pair to replace it with a new one.");
                else
                    pfxStatus.Set(ItemState.Info, "Pairing makes a key on this computer and asks the host for a certificate for it; " +
                        "the host's administrator approves it with a token setup shows you. Fill in the trust folder and the host first.");
            }
            else if (M.Pfx != null)
            {
                if (M.Pfx.WrongPassword && !M.ShowPasswordError && !M.Pfx.NeedsPassword)
                    pfxStatus.Set(ItemState.Info, "Type the password for this file.");   // still typing
                else
                    pfxStatus.Set(UiKit.FromCheck(M.Pfx.State), M.Pfx.Message);
            }
            else if (d.KeepThumbprint != null && M.SavedCert != null)
            {
                pfxStatus.Set(M.SavedCert.State == CheckState.Ok ? ItemState.Done : UiKit.FromCheck(M.SavedCert.State),
                    "Using your current certificate " + M.SavedCert.Message + ". Choose a .pfx file to replace it.");
            }
            else if (d.Mode == ConnectionMode.Relay)
            {
                pfxStatus.Set(ItemState.Info, "Choose the .pfx file you received from your WRAP administrator. " + PairingResult.RelaySummary);
            }
            else
            {
                pfxStatus.Set(ItemState.Info, "Choose the .pfx file you received from your WRAP administrator.");
            }
            // Pairing: the name, the button's status and the token while waiting.
            if (d.UsePairing && M.ShowHostProblems && !Names.IsValid(d.PairName.Trim()))
                pairNameStatus.Set(ItemState.Failed, "Enter a name for this agent: letters, digits, dot, dash and underscore (1 to 64 characters).");
            else
                pairNameStatus.Clear();
            ConnectionProfile pp = d.ToProfile();
            if (pairing)
            {
                if (M.CancelPair) pairStatus.SetBusy("Stopping...");
                else if (string.IsNullOrEmpty(M.PairToken)) pairStatus.SetBusy("Asking " + pp.HostUri + " " + pp.Where + " for a certificate...");
                else pairStatus.SetBusy("Waiting for the administrator of " + pp.HostUri + " to approve the token (up to " + (PairingRunner.TimeoutSec / 60) + " minutes)...");
            }
            else if (M.Pair != null && !M.Pair.Success)
            {
                pairStatus.Set(M.Pair.Cancelled ? ItemState.Info : ItemState.Failed, M.Pair.Summary);
            }
            else
            {
                pairStatus.Clear();
            }
            pairToken.Text = M.PairToken ?? "";
            pairNote.Text = "Give this token to the administrator of " + pp.HostUri + ": they approve it on the host with \"wrapd pair approve\" " +
                "and the token. Setup finishes by itself once they have. The token works once, for this request only.";
            // Trust files
            TrustCheck t = M.Trust;
            if (t == null || t.State == CheckState.Empty)
                trustStatus.Set(ItemState.Info, "Choose the folder with root.crt and hosts-ca.crt from your WRAP administrator.");
            else
                trustStatus.Set(UiKit.FromCheck(t.State), t.Message);
            // Host fields: each problem under its own box.
            List<FieldProblem> problems = M.ShowHostProblems ? d.ToProfile().Problems() : new List<FieldProblem>();
            SetField(addressStatus, problems, HostField.Address, HostField.Port);
            SetField(relayAddressStatus, problems, HostField.RelayAddress, HostField.RelayPort);
            SetField(relayNameStatus, problems, HostField.RelayName);
            SetField(hostStatus, problems, HostField.HostName);
            // Test
            bool busy = M.Testing;
            if (busy)
            {
                ConnectionProfile p = d.ToProfile();
                testStatus.SetBusy(M.CancelTest ? "Stopping the test..." : "Connecting to " + p.HostUri + " " + p.Where + "...");
            }
            else if (M.Test != null)
            {
                testStatus.Set(M.Test.Success ? ItemState.Done : M.Test.Cancelled ? ItemState.Info : ItemState.Failed, M.Test.StatusText());
            }
            else
            {
                testStatus.Clear();
            }
            // (A local, not detailsLink.Visible: that reads false until the page is on screen.)
            bool hasDetails = !busy && M.Test != null && !M.Test.Cancelled && !string.IsNullOrEmpty(M.Test.Details);
            bool hasPairDetails = !pairing && d.UsePairing && d.Mode != ConnectionMode.Relay && M.Pair != null && !M.Pair.Success && !M.Pair.Cancelled && !string.IsNullOrEmpty(M.Pair.Details);
            detailsLink.Visible = hasDetails;
            detailsLink.Text = M.ShowTestDetails ? "Hide details" : "Show details";
            details.Visible = hasDetails && M.ShowTestDetails;
            details.Text = (hasDetails ? M.Test.Details ?? "" : "").Replace("\r\n", "\n").Replace("\n", "\r\n");
            pairDetailsLink.Visible = hasPairDetails;
            pairDetailsLink.Text = M.ShowPairDetails ? "Hide details" : "Show details";
            pairDetails.Visible = hasPairDetails && M.ShowPairDetails;
            pairDetails.Text = (hasPairDetails ? M.Pair.Details ?? "" : "").Replace("\r\n", "\n").Replace("\n", "\r\n");
            if (string.IsNullOrEmpty(M.SaveError)) saveStatus.Clear();
            else saveStatus.Set(ItemState.Failed, M.SaveError);

            DescribeCertificate();
            Describe(pairNameStatus, pairName);
            Describe(pairStatus, pair);
            Describe(trustStatus, trust);
            Describe(addressStatus, address, port);
            Describe(relayAddressStatus, relayAddress, relayPort);
            Describe(relayNameStatus, relayName);
            Describe(hostStatus, hostName);
            Describe(testStatus, test);

            bool anyBusy = busy || pairing;
            foreach (Control c in new Control[] { pfx, password, trust, browsePfx, browseTrust, direct, relay, address, port, hostName, relayAddress, relayPort, relayName, credPfx, credPair, pairName })
                c.Enabled = !anyBusy;
            // Pairing runs over the host's own listen address only (5.10).
            if (d.Mode == ConnectionMode.Relay) credPair.Enabled = false;
            // While testing, the test button stops the test (so does Esc); while pairing, the
            // pair button stops the pairing.
            test.Enabled = !pairing && (!busy || !M.CancelTest);
            test.Text = busy ? (M.CancelTest ? "Stopping..." : "S&top test") : "Test connect&ion";
            pair.Enabled = !busy && (!pairing || !M.CancelPair);
            pair.Text = pairing ? (M.CancelPair ? "Stopping..." : PairStopText) : PairIdleText;
            copyToken.Enabled = !string.IsNullOrEmpty(M.PairToken);
            if (next != null) next.Enabled = !anyBusy;
            if (skip != null) skip.Enabled = !anyBusy;
            if (back != null) back.Enabled = !anyBusy;
        }

        public override void Refresh()
        {
            ShowState();
        }

        void BrowsePfx()
        {
            using (OpenFileDialog dlg = new OpenFileDialog())
            {
                dlg.Title = "Choose your agent certificate (.pfx)";
                dlg.Filter = "Certificate with key (*.pfx;*.p12)|*.pfx;*.p12|All files (*.*)|*.*";
                dlg.CheckFileExists = true;
                string current = M.Draft.PfxPath.Trim().Trim('"');
                if (current.Length > 0 && File.Exists(current)) dlg.InitialDirectory = Path.GetDirectoryName(current);
                if (dlg.ShowDialog(F) != DialogResult.OK) return;
                pfx.Text = dlg.FileName;
                ShowEnd(pfx);
                // Administrators often hand out the .pfx together with the trust files.
                if (M.Draft.TrustDir.Trim().Length == 0)
                {
                    string dir = Path.GetDirectoryName(dlg.FileName);
                    foreach (string candidate in new string[] { dir, Path.Combine(dir, "trust") })
                    {
                        if (File.Exists(Path.Combine(candidate, "root.crt")) && File.Exists(Path.Combine(candidate, "hosts-ca.crt")))
                        {
                            trust.Text = candidate;
                            ShowEnd(trust);
                            break;
                        }
                    }
                }
                M.ShowPasswordError = false;
                password.Focus();
                debounce.Stop();
                Validate();
            }
        }

        void BrowseTrust()
        {
            using (OpenFileDialog dlg = new OpenFileDialog())
            {
                dlg.Title = "Choose root.crt in the folder with your trust files";
                dlg.Filter = "WRAP trust files (root.crt)|root.crt;hosts-ca.crt;relays-ca.crt|Certificates (*.crt)|*.crt|All files (*.*)|*.*";
                dlg.CheckFileExists = true;
                string current = M.Draft.TrustDir.Trim().Trim('"');
                if (current.Length > 0 && Directory.Exists(current)) dlg.InitialDirectory = current;
                else if (M.Draft.PfxPath.Trim().Length > 0 && File.Exists(M.Draft.PfxPath.Trim().Trim('"')))
                    dlg.InitialDirectory = Path.GetDirectoryName(M.Draft.PfxPath.Trim().Trim('"'));
                if (dlg.ShowDialog(F) != DialogResult.OK) return;
                trust.Text = Path.GetDirectoryName(dlg.FileName);
                ShowEnd(trust);
                debounce.Stop();
                Validate();
            }
        }

        Control BoxFor(HostField f)
        {
            switch (f)
            {
                case HostField.Address: return address;
                case HostField.Port: return port;
                case HostField.RelayAddress: return relayAddress;
                case HostField.RelayPort: return relayPort;
                case HostField.RelayName: return relayName;
                default: return hostName;
            }
        }

        // Everything the test and Next need; shows the problems and focuses the first one.
        bool Ready()
        {
            debounce.Stop();
            passwordPause.Stop();
            M.ShowPasswordError = true;
            Validate();
            M.ShowHostProblems = true;
            ShowState();
            ConnectionDraft d = M.Draft;
            bool certOk = M.Pfx != null ? (M.Pfx.State == CheckState.Ok || M.Pfx.State == CheckState.Warning)
                : (d.KeepThumbprint != null && M.SavedCert != null && M.SavedCert.State != CheckState.Error);
            if (!certOk)
            {
                if (d.UsePairing)
                {
                    pfxStatus.Set(ItemState.Failed, "Click Request certificate to pair with the host first, or choose \"I have a certificate file\" and pick your .pfx.");
                    DescribeCertificate();
                    pair.Focus();
                    return false;
                }
                if (M.Pfx == null) pfxStatus.Set(ItemState.Failed, "Choose your agent certificate (.pfx file) first.");
                else if (M.Pfx.NeedsPassword) pfxStatus.Set(ItemState.Failed, "Enter the password for this certificate file in the Password box.");
                DescribeCertificate();
                (M.Pfx != null && M.Pfx.WrongPassword ? password : pfx).Focus();
                return false;
            }
            return TrustAndHostReady();
        }

        // The trust folder and the host fields, which both the connection test and pairing need.
        bool TrustAndHostReady()
        {
            ConnectionDraft d = M.Draft;
            if (M.Trust == null || M.Trust.State != CheckState.Ok)
            {
                if (M.Trust == null || M.Trust.State == CheckState.Empty) trustStatus.Set(ItemState.Failed, "Choose the folder with your trust files first.");
                Describe(trustStatus, trust);
                trust.Focus();
                return false;
            }
            List<FieldProblem> problems = d.ToProfile().Problems();
            if (problems.Count > 0)
            {
                BoxFor(problems[0].Field).Focus();
                return false;
            }
            return true;
        }

        void Test()
        {
            if (M.Testing)
            {
                M.CancelTest = true;
                ShowState();
                return;
            }
            if (!Ready()) return;
            M.SaveError = null;
            F.StartTest();
        }

        // Everything pairing needs: a valid name, the trust folder and the host fields.
        bool ReadyForPairing()
        {
            debounce.Stop();
            passwordPause.Stop();
            Validate();
            M.ShowHostProblems = true;
            ShowState();
            if (!Names.IsValid(M.Draft.PairName.Trim()))
            {
                pairName.Focus();
                return false;
            }
            return TrustAndHostReady();
        }

        void Pair()
        {
            if (M.Pairing)
            {
                M.CancelPair = true;
                ShowState();
                return;
            }
            if (!ReadyForPairing()) return;
            M.SaveError = null;
            F.StartPairing();
        }

        void Next()
        {
            if (!Ready()) return;
            if (M.Test != null && !M.Test.Success && !M.Test.Cancelled)
            {
                if (MessageBox.Show(F, "The connection test failed:\n\n" + M.Test.Summary + "\n\nSave these settings anyway?", F.Text,
                    MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
            }
            M.SaveError = null;
            F.SaveConnection();
        }

        public override void AddButtons()
        {
            if (M.ConnectionHasBack) back = F.AddButton("&Back", delegate { F.Go(PageId.Maintenance); }, false);
            skip = F.AddButton(M.ConnectionHasBack ? "Cancel" : "S&kip", delegate { Escape(); }, false);
            next = F.AddButton("&Next", delegate { Next(); }, true);
            ShowState();
        }

        public override void Shown()
        {
            if (M.Pairing) pair.Focus();
            else if (M.Draft.UsePairing && M.Draft.KeepThumbprint == null) pairName.Focus();
            else if (M.Draft.PfxPath.Length == 0 && M.Draft.KeepThumbprint == null) pfx.Focus();
            else address.Focus();
        }

        public override void Escape()
        {
            if (M.Testing) { M.CancelTest = true; ShowState(); return; }
            if (M.Pairing) { M.CancelPair = true; ShowState(); return; }
            if (M.ConnectionHasBack) F.Close();   // from the maintenance page: Cancel
            else F.SkipConnection();
        }
    }

    // ---- Finished -------------------------------------------------------------------------------

    sealed class FinishedPage : WizardPage
    {
        SystemButton finish;

        public override string Title
        {
            get
            {
                switch (M.Finished)
                {
                    case FinishedKind.Uninstalled: return "WRAP Client was removed";
                    case FinishedKind.Connection: return "Connection saved";
                    default: return "WRAP Client is ready";
                }
            }
        }

        public override string Subtitle
        {
            get
            {
                if (M.Finished == FinishedKind.Uninstalled)
                    return M.Installed.Any ? "The parts you kept are still installed." : "WRAP Client is no longer on this computer.";
                if (!M.ShellAvailable)
                    return "WRAP Shell is not installed yet, so there is nothing to open from the Start menu.";
                return "Open WRAP Shell from the Start menu whenever you want to work on your host.";
            }
        }

        public override Control Build()
        {
            TableLayoutPanel col = UiKit.Column(Ui);
            foreach (ResultItem i in M.Summary) Status(col, i.State, i.Text);
            if (M.Finished == FinishedKind.Uninstalled || !M.Installed.Any) return col;
            if (!M.ShellAvailable)
            {
                // The old console installer left only the module: say how to get WRAP Shell.
                Status(col, ItemState.Warning, "WRAP Shell is not installed " + ScopeWords(M.ShellScope) +
                    ": the earlier installer added only the module. Run this setup again and choose \"Finish installing\"" +
                    (M.ShellScope == InstallScope.AllUsers && !M.Installed.User.Installed ? " (or \"Install just for me\")" : "") +
                    " to add WRAP Shell and its Start menu shortcuts; it will use this connection.");
                return col;
            }
            Gap(col, 8);
            if (!File.Exists(UserData.DesktopShortcut))
            {
                CheckBox desktop = UiKit.Check(Ui, "Create a &desktop shortcut for WRAP Shell", M.CreateDesktopShortcut);
                desktop.Name = "desktop";
                desktop.CheckedChanged += delegate { M.CreateDesktopShortcut = desktop.Checked; };
                UiKit.AddRow(col, desktop);
            }
            CheckBox open = UiKit.Check(Ui, "&Open WRAP Shell now", M.OpenShellNow);
            open.Name = "open";
            open.CheckedChanged += delegate { M.OpenShellNow = open.Checked; };
            UiKit.AddRow(col, open);
            return col;
        }

        public override void AddButtons()
        {
            finish = F.AddButton(M.Finished == FinishedKind.Uninstalled ? "&Close" : "&Finish", delegate { F.Finish(); }, true);
        }

        public override void Shown()
        {
            finish.Focus();
        }
    }

    // ---- Uninstall --------------------------------------------------------------------------------

    sealed class UninstallPage : WizardPage
    {
        CheckBox user, machine, cert;
        Label certNote;
        SystemButton go;

        public override string Title { get { return "Uninstall WRAP Client"; } }

        public override string Subtitle
        {
            get { return M.Installed.Any ? "Choose what to remove." : "There is nothing to remove."; }
        }

        bool NothingRemains
        {
            get
            {
                bool userRemains = M.Installed.User.Installed && !M.RemoveUser;
                bool machineRemains = M.Installed.Machine.Installed && !M.RemoveMachine;
                return !userRemains && !machineRemains;
            }
        }

        public override Control Build()
        {
            TableLayoutPanel col = UiKit.Column(Ui);
            if (!M.Installed.Any)
            {
                Status(col, ItemState.Info, "WRAP Client is not installed on this computer.");
                return col;
            }
            if (M.Installed.User.Installed)
            {
                user = UiKit.Check(Ui, "&For me: version " + M.Installed.User.VersionText, M.RemoveUser);
                user.Name = "remove-user";
                user.CheckedChanged += delegate { M.RemoveUser = user.Checked; Changed(); };
                UiKit.AddRow(col, user);
                UiKit.AddRow(col, UiKit.Note(Ui, "The module in your Documents folder, WRAP Shell and its shortcuts. Your saved connection goes too, unless WRAP Client stays installed for all users."));
            }
            if (M.Installed.Machine.Installed)
            {
                machine = UiKit.Check(Ui, "For &all users: version " + M.Installed.Machine.VersionText, M.RemoveMachine);
                machine.Name = "remove-machine";
                machine.CheckedChanged += delegate { M.RemoveMachine = machine.Checked; Changed(); };
                UiKit.AddRow(col, machine);
                UiKit.AddRow(col, UiKit.Note(Ui, "The module in Program Files and the shortcuts every user sees. Needs administrator rights."));
            }
            if (M.WrapCertificates.Count > 0)
            {
                cert = UiKit.Check(Ui, "Also remove my WRAP &certificate (" + string.Join(", ", M.WrapCertificates.ToArray()) + ") from my certificate store", M.RemoveCertificate);
                cert.Name = "remove-cert";
                cert.CheckedChanged += delegate { M.RemoveCertificate = cert.Checked; };
                UiKit.AddRow(col, cert);
                certNote = UiKit.Note(Ui, "Your certificate stays while WRAP Client remains installed in any form.");
                UiKit.AddRow(col, certNote);
            }
            string note = PolicyNote();
            if (note != null)
            {
                Gap(col, 6);
                Status(col, ItemState.Info, note);
            }
            return col;
        }

        void Changed()
        {
            if (cert != null) cert.Enabled = NothingRemains;
            if (certNote != null) certNote.Visible = !NothingRemains;
            if (go != null)
            {
                go.Enabled = (M.RemoveUser && M.Installed.User.Installed) || (M.RemoveMachine && M.Installed.Machine.Installed);
                go.Shield = M.RemoveMachine && M.Installed.Machine.Installed;
            }
        }

        public override void AddButtons()
        {
            if (!M.Installed.Any)
            {
                go = F.AddButton("&Close", delegate { F.Close(); }, true);
                return;
            }
            if (M.UninstallHasBack) F.AddButton("&Back", delegate { F.Go(PageId.Maintenance); }, false);
            go = F.AddButton("&Uninstall", delegate { F.StartUninstall(); }, true);
            F.AddButton("Cancel", delegate { F.Close(); }, false);
            Changed();
        }

        public override void Shown()
        {
            if (go.Enabled) go.Focus();
        }
    }
}
