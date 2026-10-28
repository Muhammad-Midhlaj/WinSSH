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

        bool InstalledSameOrNewer
        {
            get
            {
                ScopeState s = M.Installed.Get(M.Scope);
                return s.Installed && s.Highest != null && s.Highest >= Product.ParsedVersion;
            }
        }

        public override string Title
        {
            get
            {
                if (!M.UpdateMode) return "Install WRAP Client " + Product.Version;
                if (!M.Installed.Get(M.Scope).Installed) return "Install WRAP Client " + Product.Version;
                return InstalledSameOrNewer ? "Repair WRAP Client " + Product.Version : "Update WRAP Client to " + Product.Version;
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
                    if (s.Installed) Status(col, ItemState.Info, "Installed now: version " + s.VersionText + " " + ScopeWords(s.Scope) + ".");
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
            else if (p.Known && p.BlocksModules)
            {
                UiKit.AddRow(col, UiKit.Heading(Ui, "Windows PowerShell 5.1"));
                Status(col, ItemState.Warning, "Group Policy sets Windows PowerShell's execution policy to " + p.GroupPolicyValue +
                    ", which blocks the module there, and setup cannot change it. Use PowerShell 7: WRAP Shell starts it when it is installed.");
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
            if (!M.UpdateMode || !M.Installed.Get(M.Scope).Installed) return "&Install";
            return InstalledSameOrNewer ? "&Repair" : "&Update";
        }

        public override void AddButtons()
        {
            if (M.UpdateMode)
            {
                F.AddButton("&Back", delegate { M.UpdateMode = false; F.Go(PageId.Maintenance); }, false);
            }
            install = F.AddButton(InstallText(), delegate { F.StartInstall(); }, true);
            install.Shield = M.Scope == InstallScope.AllUsers;
            install.Enabled = M.Policy != null;   // the policy choice shows once it is known
            F.AddButton("Cancel", delegate { F.Close(); }, false);
        }

        public override void Shown()
        {
            install.Focus();
        }
    }

    // ---- Maintenance ------------------------------------------------------------------------

    sealed class MaintenancePage : WizardPage
    {
        ChoiceButton update;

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

        public override Control Build()
        {
            TableLayoutPanel col = UiKit.Column(Ui);
            InstalledState s = M.Installed;
            if (s.User.Installed)
            {
                Status(col, ItemState.Info, "Installed for you: version " + s.User.VersionText + ", for Windows PowerShell 5.1" +
                    (s.User.PowerShellVersions.Count > 0 ? " and PowerShell 7." : " (not yet for PowerShell 7)."));
            }
            if (s.Machine.Installed)
            {
                Status(col, ItemState.Info, "Installed for all users: version " + s.Machine.VersionText +
                    (s.Machine.Registered ? "." : ", by an earlier installer (not listed in Apps & Features)."));
            }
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

            Panel gap = new Panel();
            gap.Height = Ui.Px(6);
            gap.Margin = Padding.Empty;
            UiKit.AddRow(col, gap);

            InstallScope scope = M.InstalledScopeForShell();
            ScopeState st = M.Installed.Get(scope);
            Version have = st.Highest;
            string title, note;
            if (have != null && have < Product.ParsedVersion)
            {
                title = "&Update to version " + Product.Version;
                note = "Replace version " + st.VersionText + " " + ScopeWords(scope) + ". Your connection is kept.";
            }
            else
            {
                title = "&Repair version " + Product.Version;
                note = "Install this version again " + ScopeWords(scope) + ", replacing the installed files. Your connection is kept.";
            }
            update = new ChoiceButton(Ui, title, note);
            update.Name = "cmd-update";
            update.Shield = scope == InstallScope.AllUsers;
            update.Click += delegate
            {
                M.UpdateMode = true;
                M.Scope = scope;
                F.Go(PageId.Welcome);
            };
            UiKit.AddRow(col, update);

            ChoiceButton connect = new ChoiceButton(Ui, "&Set up the connection",
                "Choose your agent certificate, trust files and host, and test the connection.");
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
                M.RemoveMachine = M.Installed.Machine.Installed;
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
            update.Focus();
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
                if (!M.Elevating && F.ConfirmStop()) M.CancelRequested = true;
                return;
            }
            F.Close();
        }
    }

    // ---- Connection ---------------------------------------------------------------------------

    sealed class ConnectionPage : WizardPage
    {
        TextBox pfx, password, trust, address, port, hostName, relayAddress, relayPort, relayName, details;
        StatusLine pfxStatus, trustStatus, hostStatus, testStatus, saveStatus;
        RadioButton direct, relay;
        SystemButton test, next, back, skip, browsePfx, browseTrust;
        LinkLabel detailsLink;
        readonly List<Control> directRow = new List<Control>();
        readonly List<Control> relayRows = new List<Control>();
        Timer debounce;
        bool loading;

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
            Cell(UiKit.FieldLabel(Ui, "&Certificate file:"), 0, 1);
            pfx = UiKit.Input(Ui, "Certificate file", d.PfxPath);
            pfx.Name = "pfx";
            Cell(pfx, 1, 1);
            browsePfx = new SystemButton(Ui, "Br&owse...");
            browsePfx.Margin = Ui.Pad(8, 2, 0, 2);
            browsePfx.MinimumSize = new Size(Ui.Px(80), Ui.Px(25));
            browsePfx.Click += delegate { BrowsePfx(); };
            Cell(browsePfx, 2, 1);
            NextRow();
            Cell(UiKit.FieldLabel(Ui, "Pass&word:"), 0, 1);
            password = UiKit.Input(Ui, "Password", d.Password);
            password.UseSystemPasswordChar = true;
            password.Name = "password";
            Cell(password, 1, 1);
            NextRow();
            pfxStatus = new StatusLine(Ui);
            Cell(pfxStatus, 1, 2);

            NextRow();
            Cell(UiKit.Heading(Ui, "Trust files"), 0, 3);
            NextRow();
            Cell(UiKit.FieldLabel(Ui, "&Trust folder:"), 0, 1);
            trust = UiKit.Input(Ui, "Trust folder", d.TrustDir);
            trust.Name = "trust";
            Cell(trust, 1, 1);
            browseTrust = new SystemButton(Ui, "Brow&se...");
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

            NextRow();
            Label rnLabel = UiKit.FieldLabel(Ui, "Relay na&me:");
            relayName = UiKit.Input(Ui, "Relay name", d.RelayName);
            relayName.Name = "relay-name";
            relayName.Width = 0;
            Cell(rnLabel, 0, 1);
            Control rnRow = Cell(Inline(Prefix("wrap://relay/"), relayName), 1, 2);
            relayRows.Add(rnLabel);
            relayRows.Add(rnRow);

            NextRow();
            Cell(UiKit.FieldLabel(Ui, "&Host name:"), 0, 1);
            hostName = UiKit.Input(Ui, "Host name", d.HostName);
            hostName.Name = "host-name";
            hostName.Width = 0;
            Cell(Inline(Prefix("wrap://host/"), hostName), 1, 2);
            NextRow();
            hostStatus = new StatusLine(Ui);
            Cell(hostStatus, 1, 2);

            // The test button with its result and the details link beside it.
            NextRow();
            TableLayoutPanel testRow = new TableLayoutPanel();
            testRow.ColumnCount = 2;
            testRow.RowCount = 2;
            testRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            testRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            testRow.RowStyles.Add(new RowStyle(SizeType.AutoSize));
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
            testRow.SetRowSpan(test, 2);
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
            testRow.Controls.Add(detailsLink, 1, 1);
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
            password.TextChanged += delegate { if (loading) return; d.Password = password.Text; Debounce(); };
            trust.TextChanged += delegate { if (loading) return; d.TrustDir = trust.Text; Debounce(); };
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
            grid.Disposed += delegate { debounce.Dispose(); };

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
            else { testStatus.Clear(); detailsLink.Visible = false; details.Visible = false; }
        }

        void ModeChanged()
        {
            M.Test = null;
            ApplyMode();
            Validate();
        }

        void ApplyMode()
        {
            bool isRelay = M.Draft.Mode == ConnectionMode.Relay;
            foreach (Control c in directRow) c.Visible = !isRelay;
            foreach (Control c in relayRows) c.Visible = isRelay;
        }

        // Re-checks the certificate and the trust folder (fast: no network).
        void Validate()
        {
            ConnectionDraft d = M.Draft;
            M.Pfx = d.PfxPath.Trim().Length > 0 ? PfxCheck.Validate(d.PfxPath, d.Password) : null;
            M.Trust = TrustCheck.Validate(d.TrustDir, d.Mode == ConnectionMode.Relay);
            ShowState();
        }

        void ShowState()
        {
            ConnectionDraft d = M.Draft;
            // Certificate
            if (M.Pfx != null)
            {
                pfxStatus.Set(UiKit.FromCheck(M.Pfx.State), M.Pfx.Message);
            }
            else if (d.KeepThumbprint != null && M.SavedCert != null)
            {
                pfxStatus.Set(M.SavedCert.State == CheckState.Ok ? ItemState.Done : UiKit.FromCheck(M.SavedCert.State),
                    "Using your current certificate " + M.SavedCert.Message + ". Choose a .pfx file to replace it.");
            }
            else
            {
                pfxStatus.Set(ItemState.Info, "Choose the .pfx file you received from your WRAP administrator.");
            }
            // Trust files
            TrustCheck t = M.Trust;
            if (t == null || t.State == CheckState.Empty)
                trustStatus.Set(ItemState.Info, "Choose the folder with root.crt and hosts-ca.crt from your WRAP administrator.");
            else
                trustStatus.Set(UiKit.FromCheck(t.State), t.Message);
            // Host fields
            List<string> problems = M.ShowHostProblems ? d.ToProfile().Problems() : new List<string>();
            if (problems.Count > 0) hostStatus.Set(ItemState.Failed, string.Join(" ", problems.ToArray()));
            else hostStatus.Clear();
            // Test
            bool busy = M.Testing;
            if (busy)
            {
                ConnectionProfile p = d.ToProfile();
                testStatus.SetBusy("Connecting to " + p.HostUri + " " + p.Where + "...");
            }
            else if (M.Test != null)
            {
                testStatus.Set(M.Test.Success ? ItemState.Done : ItemState.Failed,
                    M.Test.Success ? M.Test.Summary + " " + M.Test.Allowed : M.Test.Summary);
            }
            else
            {
                testStatus.Clear();
            }
            detailsLink.Visible = !busy && M.Test != null && !string.IsNullOrEmpty(M.Test.Details);
            detailsLink.Text = M.ShowTestDetails ? "Hide details" : "Show details";
            details.Visible = detailsLink.Visible && M.ShowTestDetails;
            details.Text = M.Test != null ? (M.Test.Details ?? "").Replace("\r\n", "\n").Replace("\n", "\r\n") : "";
            if (string.IsNullOrEmpty(M.SaveError)) saveStatus.Clear();
            else saveStatus.Set(ItemState.Failed, M.SaveError);

            foreach (Control c in new Control[] { pfx, password, trust, browsePfx, browseTrust, direct, relay, address, port, hostName, relayAddress, relayPort, relayName })
                c.Enabled = !busy;
            test.Enabled = !busy;
            test.Text = busy ? "Testing..." : "Test connect&ion";
            if (next != null) next.Enabled = !busy;
            if (skip != null) skip.Enabled = !busy;
            if (back != null) back.Enabled = !busy;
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
                // Administrators often hand out the .pfx together with the trust files.
                if (M.Draft.TrustDir.Trim().Length == 0)
                {
                    string dir = Path.GetDirectoryName(dlg.FileName);
                    foreach (string candidate in new string[] { dir, Path.Combine(dir, "trust") })
                    {
                        if (File.Exists(Path.Combine(candidate, "root.crt")) && File.Exists(Path.Combine(candidate, "hosts-ca.crt")))
                        {
                            trust.Text = candidate;
                            break;
                        }
                    }
                }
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
                debounce.Stop();
                Validate();
            }
        }

        // Everything the test and Next need; shows the problems and focuses the first one.
        bool Ready()
        {
            debounce.Stop();
            Validate();
            M.ShowHostProblems = true;
            ShowState();
            ConnectionDraft d = M.Draft;
            bool certOk = M.Pfx != null ? (M.Pfx.State == CheckState.Ok || M.Pfx.State == CheckState.Warning)
                : (d.KeepThumbprint != null && M.SavedCert != null && M.SavedCert.State != CheckState.Error);
            if (!certOk)
            {
                if (M.Pfx == null) pfxStatus.Set(ItemState.Failed, "Choose your agent certificate (.pfx file) first.");
                (M.Pfx != null && M.Pfx.WrongPassword ? password : pfx).Focus();
                return false;
            }
            if (M.Trust == null || M.Trust.State != CheckState.Ok)
            {
                if (M.Trust == null || M.Trust.State == CheckState.Empty) trustStatus.Set(ItemState.Failed, "Choose the folder with your trust files first.");
                trust.Focus();
                return false;
            }
            if (d.ToProfile().Problems().Count > 0)
            {
                ConnectionProfile p = d.ToProfile();
                if (d.Mode == ConnectionMode.Direct && p.Problems()[0].Contains("address")) address.Focus();
                else if (d.Mode == ConnectionMode.Direct && p.Problems()[0].Contains("port")) port.Focus();
                else if (d.Mode == ConnectionMode.Relay && p.Problems()[0].Contains("relay's address")) relayAddress.Focus();
                else if (d.Mode == ConnectionMode.Relay && p.Problems()[0].Contains("relay port")) relayPort.Focus();
                else if (p.Problems()[0].Contains("relay's WRAP name")) relayName.Focus();
                else hostName.Focus();
                return false;
            }
            return true;
        }

        void Test()
        {
            if (!Ready()) return;
            M.SaveError = null;
            F.StartTest();
        }

        void Next()
        {
            if (!Ready()) return;
            if (M.Test != null && !M.Test.Success)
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
            if (M.Draft.PfxPath.Length == 0 && M.Draft.KeepThumbprint == null) pfx.Focus();
            else address.Focus();
        }

        public override void Escape()
        {
            if (M.Testing) { M.CancelTest = true; return; }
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
                return "Open WRAP Shell from the Start menu whenever you want to work on your host.";
            }
        }

        public override Control Build()
        {
            TableLayoutPanel col = UiKit.Column(Ui);
            foreach (ResultItem i in M.Summary) Status(col, i.State, i.Text);
            if (M.Finished != FinishedKind.Uninstalled && M.Installed.Any)
            {
                Panel gap = new Panel();
                gap.Height = Ui.Px(8);
                gap.Margin = Padding.Empty;
                UiKit.AddRow(col, gap);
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
            }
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
                Panel gap = new Panel();
                gap.Height = Ui.Px(6);
                gap.Margin = Padding.Empty;
                UiKit.AddRow(col, gap);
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
