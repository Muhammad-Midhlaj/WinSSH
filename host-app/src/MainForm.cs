// The WRAP Host window: set the machine up, choose who may connect, manage access keys.
using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace WrapHost
{
    static class Ui
    {
        static readonly float Scale = Measure();

        static float Measure()
        {
            using (Graphics g = Graphics.FromHwnd(IntPtr.Zero)) return g.DpiX / 96f;
        }

        public static int Px(int logical) { return (int)Math.Round(logical * Scale); }

        public static Label Note(string text, int width = 0)
        {
            Label l = new Label();
            l.Text = text;
            l.AutoSize = true;
            l.UseMnemonic = false;
            if (width > 0) l.MaximumSize = new Size(width, 0);
            l.Margin = new Padding(0, Px(3), 0, Px(3));
            return l;
        }

        public static Label Caption(string text)
        {
            Label l = Note(text);
            l.UseMnemonic = true;
            l.Margin = new Padding(0, Px(10), 0, Px(3));
            return l;
        }

        public static void Style(Button b, string text)
        {
            b.Text = text;
            b.AutoSize = true;
            b.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            b.Padding = new Padding(Px(8), Px(2), Px(8), Px(2));
            b.Margin = new Padding(0, Px(6), Px(8), 0);
            b.UseVisualStyleBackColor = true;
        }

        public static Button Button(string text)
        {
            Button b = new Button();
            Style(b, text);
            return b;
        }

        public static TableLayoutPanel Column()
        {
            TableLayoutPanel t = new TableLayoutPanel();
            t.ColumnCount = 1;
            t.AutoSize = true;
            t.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            return t;
        }

        public static FlowLayoutPanel Row()
        {
            FlowLayoutPanel f = new FlowLayoutPanel();
            f.AutoSize = true;
            f.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            f.WrapContents = false;
            f.Margin = Padding.Empty;
            return f;
        }

        public static void Error(IWin32Window owner, string text)
        {
            MessageBox.Show(owner, text, "WRAP Host", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    sealed class MainForm : Form
    {
        readonly Wrapd wrapd;
        readonly Label title = Ui.Note("");
        readonly Label detail = Ui.Note("");
        readonly RadioButton tailnet = new RadioButton();
        readonly RadioButton direct = new RadioButton();
        readonly Label tailnetNote = Ui.Note("");
        readonly ListBox allow = new ListBox();
        readonly TextBox address = new TextBox();
        readonly Button addAddress = Ui.Button("A&dd");
        readonly Button removeAddress = Ui.Button("Re&move address");
        readonly Button apply = Ui.Button("");
        readonly Label applyNote = Ui.Note("");
        readonly GroupBox keysBox = new GroupBox();
        readonly ListView keys = new ListView();
        readonly Button create = Ui.Button("&Create a key and download it...");
        readonly Button upload = Ui.Button("Add a &public key...");
        readonly Button remove = Ui.Button("&Remove key");
        readonly Button client = Ui.Button("&Save the agent program...");
        HostStatus status = new HostStatus();
        bool busy, filling;

        public Task Loaded { get; private set; }

        public MainForm(Wrapd wrapd)
        {
            this.wrapd = wrapd;
            Text = "WRAP Host";
            Font = SystemFonts.MessageBoxFont;
            Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(Ui.Px(700), Ui.Px(690));
            MinimumSize = new Size(Ui.Px(620), Ui.Px(640));
            Padding = new Padding(Ui.Px(16));

            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.ColumnCount = 1;
            root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            title.Font = new Font(Font.FontFamily, Font.SizeInPoints * 1.4f);
            root.Controls.Add(title);
            root.Controls.Add(detail);
            root.Controls.Add(NetworkBox());
            root.Controls.Add(KeysBox());
            Controls.Add(root);
            Enable();
            title.Text = "Looking at this machine...";
            Load += delegate { Loaded = Refresh(true); };
        }

        static GroupBox Box(GroupBox b, string text)
        {
            b.Text = text;
            b.Dock = DockStyle.Fill;
            b.Padding = new Padding(Ui.Px(12), Ui.Px(8), Ui.Px(12), Ui.Px(12));
            b.Margin = new Padding(0, Ui.Px(12), 0, 0);
            return b;
        }

        Control NetworkBox()
        {
            GroupBox b = Box(new GroupBox(), "Who may connect");
            b.AutoSize = true;
            b.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            TableLayoutPanel t = Ui.Column();
            t.Dock = DockStyle.Top;
            tailnet.Text = "Every machine on my &Tailscale network, and any address below";
            direct.Text = "&Only the addresses below";
            foreach (RadioButton r in new RadioButton[] { tailnet, direct })
            {
                r.AutoSize = true;
                r.Margin = new Padding(0, Ui.Px(4), 0, 0);
                r.CheckedChanged += delegate { Changed(); };
            }
            tailnetNote.Margin = new Padding(Ui.Px(20), 0, 0, Ui.Px(4));
            tailnetNote.ForeColor = SystemColors.GrayText;
            t.Controls.Add(tailnet);
            t.Controls.Add(tailnetNote);
            t.Controls.Add(direct);
            t.Controls.Add(Ui.Caption("Agent addresses (for example 192.168.1.20 or 192.168.1.0/24)"));
            allow.Height = Ui.Px(62);
            allow.IntegralHeight = false;
            allow.Dock = DockStyle.Fill;
            allow.SelectedIndexChanged += delegate { Enable(); };
            t.Controls.Add(allow);
            FlowLayoutPanel row = Ui.Row();
            address.Width = Ui.Px(220);
            address.Margin = new Padding(0, Ui.Px(8), Ui.Px(8), 0);
            address.AccessibleName = "Agent address";
            address.TextChanged += delegate { Enable(); };
            address.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.KeyCode != Keys.Enter) return;
                e.SuppressKeyPress = true;
                AddAddress();
            };
            addAddress.Click += delegate { AddAddress(); };
            removeAddress.Click += delegate
            {
                if (allow.SelectedIndex >= 0) allow.Items.RemoveAt(allow.SelectedIndex);
                Changed();
            };
            row.Controls.Add(address);
            row.Controls.Add(addAddress);
            row.Controls.Add(removeAddress);
            t.Controls.Add(row);
            FlowLayoutPanel bottom = Ui.Row();
            bottom.Margin = new Padding(0, Ui.Px(6), 0, 0);
            apply.Click += async delegate { await Apply(); };
            applyNote.Margin = new Padding(0, Ui.Px(12), 0, 0);
            bottom.Controls.Add(apply);
            bottom.Controls.Add(applyNote);
            t.Controls.Add(bottom);
            b.Controls.Add(t);
            return b;
        }

        Control KeysBox()
        {
            Box(keysBox, "Access keys");
            keys.Dock = DockStyle.Fill;
            keys.View = View.Details;
            keys.FullRowSelect = true;
            keys.MultiSelect = false;
            keys.HideSelection = false;
            keys.Columns.Add("Agent", Ui.Px(150));
            keys.Columns.Add("Key", Ui.Px(190));
            keys.Columns.Add("May do", Ui.Px(90));
            keys.Columns.Add("Since", Ui.Px(90));
            keys.Columns.Add("Valid until", Ui.Px(110));
            keys.SelectedIndexChanged += delegate { Enable(); };
            FlowLayoutPanel row = Ui.Row();
            row.Dock = DockStyle.Bottom;
            row.WrapContents = true;
            create.Click += async delegate { await NewKey(false); };
            upload.Click += async delegate { await NewKey(true); };
            remove.Click += async delegate { await RemoveKey(); };
            client.Click += delegate { SaveClient(); };
            row.Controls.AddRange(new Control[] { create, upload, remove, client });
            keysBox.Controls.Add(keys);
            keysBox.Controls.Add(row);
            return keysBox;
        }

        List<string> AllowList()
        {
            List<string> r = new List<string>();
            foreach (object o in allow.Items) r.Add((string)o);
            return r;
        }

        bool NetworkEdited()
        {
            return tailnet.Checked != status.Tailscale || string.Join(",", AllowList()) != string.Join(",", status.Allow);
        }

        void Changed()
        {
            if (!filling) applyNote.Text = "";
            Enable();
        }

        void Enable()
        {
            bool ready = status.Ready && !busy;
            bool setup = !status.Ready || !status.Installed;
            apply.Text = setup ? "Set up this machine" : status.Running ? "Apply" : "Start the service";
            apply.Enabled = !busy && (tailnet.Checked || allow.Items.Count > 0) && (setup || !status.Running || NetworkEdited());
            foreach (Control c in new Control[] { tailnet, direct, allow, address }) c.Enabled = !busy;
            addAddress.Enabled = !busy && address.Text.Trim().Length > 0;
            removeAddress.Enabled = !busy && allow.SelectedIndex >= 0;
            keysBox.Enabled = ready;
            remove.Enabled = ready && keys.SelectedItems.Count == 1;
        }

        async Task Refresh(bool fillNetwork)
        {
            try { status = await wrapd.StatusAsync(); }
            catch (Exception e)
            {
                title.Text = "WRAP is not available";
                detail.Text = e.Message;
                Enable();
                return;
            }
            string ts = status.TailscaleAddresses.Count > 0 ? status.TailscaleAddresses[0] : null;
            tailnetNote.Text = ts != null ? "Connected: this machine is " + ts + "." : "Tailscale is not connected on this machine.";
            if (status.Ready && status.Installed)
            {
                string name = status.Host.Substring(status.Host.LastIndexOf('/') + 1);
                title.Text = name + (status.Running ? " is ready for agents" : ": the service is stopped");
                detail.Text = "Agents connect to " + (status.Addresses.Count > 0 ? string.Join(" or ", status.Addresses) : "(no address yet)")
                    + "\r\nHost key " + status.HostKey.Substring(0, 16) + "...";
            }
            else
            {
                title.Text = "Set up this machine";
                detail.Text = "Choose who may connect, then set it up. After that you can give agents their keys.";
            }
            if (fillNetwork)
            {
                filling = true;
                bool fresh = !status.Ready;
                tailnet.Checked = fresh ? ts != null : status.Tailscale;
                direct.Checked = !tailnet.Checked;
                allow.Items.Clear();
                allow.Items.AddRange(status.Allow.ToArray());
                filling = false;
            }
            keys.BeginUpdate();
            keys.Items.Clear();
            foreach (Dictionary<string, object> k in status.Keys)
            {
                bool own = Wrapd.Str(k, "source") == "uploaded";
                string until = Wrapd.Str(k, "expires");
                ListViewItem i = new ListViewItem(Wrapd.Str(k, "name"));
                i.SubItems.Add(Wrapd.Str(k, "algorithm") + (own ? ", uploaded" : ", downloaded"));
                i.SubItems.Add(Wrapd.Str(k, "role") == "full" ? "Everything" : Wrapd.Str(k, "role") == "existing" ? "Own rule" : "Commands");
                i.SubItems.Add(Wrapd.Str(k, "created"));
                i.SubItems.Add(until.Length == 0 ? "No end date" : until + (Wrapd.Str(k, "expired") == "True" ? " (expired)" : ""));
                i.ToolTipText = Wrapd.Str(k, "fp");
                keys.Items.Add(i);
            }
            keys.ShowItemToolTips = true;
            keys.EndUpdate();
            Enable();
        }

        // Runs one change with the window locked; shows why when it fails.
        async Task<bool> Work(string what, Func<Task> action)
        {
            busy = true;
            applyNote.Text = what;
            UseWaitCursor = true;
            Enable();
            bool ok = false;
            string error = null;
            try { await action(); ok = true; }
            catch (Exception e) { error = e.Message; }
            UseWaitCursor = false;
            busy = false;
            applyNote.Text = "";
            await Refresh(ok);
            if (error != null) Ui.Error(this, error);
            return ok;
        }

        void AddAddress()
        {
            string a = address.Text.Trim();
            if (a.Length == 0) return;
            System.Net.IPAddress ip;
            int bits;
            string[] parts = a.Split('/');
            if (parts.Length > 2 || !System.Net.IPAddress.TryParse(parts[0], out ip) || (parts.Length == 2 && !int.TryParse(parts[1], out bits)))
            {
                Ui.Error(this, "Enter an IP address such as 192.168.1.20, or a range such as 192.168.1.0/24.");
                return;
            }
            if (!allow.Items.Contains(a)) allow.Items.Add(a);
            address.Clear();
            Changed();
        }

        async Task Apply()
        {
            bool setup = !status.Ready || !status.Installed;
            List<string> args = new List<string>();
            if (setup || !status.Running) args.AddRange(new string[] { "setup", "--network", tailnet.Checked ? "tailscale" : "direct" });
            else args.AddRange(new string[] { "network", "set", "--mode", tailnet.Checked ? "tailscale" : "direct" });
            foreach (string a in AllowList()) { args.Add("--allow"); args.Add(a); }
            if (await Work(setup ? "Setting up, this takes up to a minute..." : "Applying...", () => wrapd.RunAsync(args.ToArray())))
                applyNote.Text = setup ? "Done. Give an agent its key below." : "Done.";
        }

        async Task NewKey(bool own)
        {
            using (KeyDialog d = new KeyDialog(own))
            {
                if (d.ShowDialog(this) != DialogResult.OK) return;
                string file;
                using (SaveFileDialog s = new SaveFileDialog())
                {
                    s.Title = own ? "Save the host's connection file" : "Save the private key file";
                    s.FileName = d.KeyName + (own ? ".wraphost" : ".wrapkey");
                    s.Filter = own ? "WRAP connection file (*.wraphost)|*.wraphost" : "WRAP key file (*.wrapkey)|*.wrapkey";
                    s.OverwritePrompt = false;
                    if (s.ShowDialog(this) != DialogResult.OK) return;
                    file = s.FileName;
                }
                List<string> args = new List<string>(new string[] { "key", own ? "add" : "new", d.KeyName, "--role", d.Role, "--out", file, "--json" });
                if (d.ExpireDays > 0) { args.Add("--days"); args.Add(d.ExpireDays.ToString()); }
                string pub = null;
                if (own)
                {
                    pub = Path.Combine(wrapd.WorkDir, "upload-" + Guid.NewGuid().ToString("N") + ".pub");
                    args.Add("--public-key");
                    args.Add(pub);
                }
                bool ok = await Work("Working...", async () =>
                {
                    try
                    {
                        if (pub != null) File.WriteAllText(pub, d.PublicKey);
                        await wrapd.JsonAsync(args.ToArray());
                    }
                    finally { if (pub != null) File.Delete(pub); }
                });
                if (!ok) return;
                string use = "wrap-client --access \"" + Path.GetFileName(file) + "\"" + (own ? " --identity <private key>" : "") + " hello";
                MessageBox.Show(this, (own
                    ? "The key is accepted. Give the agent this file, which says where the host is and holds no secret:"
                    : "The key is ready. Give the agent this file and nobody else; it cannot be made again:")
                    + "\r\n\r\n" + file + "\r\n\r\nThe agent connects with:\r\n" + use, "WRAP Host", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }

        async Task RemoveKey()
        {
            if (keys.SelectedItems.Count != 1) return;
            string name = keys.SelectedItems[0].Text;
            if (MessageBox.Show(this, "Remove the key of " + name + "?\r\n\r\nIt stops working at once and its open sessions end. This cannot be undone.",
                "WRAP Host", MessageBoxButtons.OKCancel, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.OK) return;
            await Work("Removing...", () => wrapd.RunAsync("key", "remove", name));
        }

        void SaveClient()
        {
            using (SaveFileDialog s = new SaveFileDialog())
            {
                s.Title = "Save the program agents connect with";
                s.FileName = "wrap-client.exe";
                s.Filter = "Programs (*.exe)|*.exe";
                if (s.ShowDialog(this) != DialogResult.OK) return;
                try { Wrapd.Extract("wrap-client.exe", s.FileName); }
                catch (Exception e) { Ui.Error(this, e.Message); }
            }
        }
    }

    static class Program
    {
        // --wrapd <exe> and --data-dir <dir>: drive a `wrapd run --dev` instance (development).
        // --render <png>: draw the window to a file and exit (used to check the layout).
        [STAThread]
        static int Main(string[] argv)
        {
            string exe = null, data = null, render = null;
            for (int i = 0; i + 1 < argv.Length; i += 2)
            {
                if (argv[i] == "--wrapd") exe = argv[i + 1];
                else if (argv[i] == "--data-dir") data = argv[i + 1];
                else if (argv[i] == "--render") render = argv[i + 1];
            }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            try
            {
                MainForm f = new MainForm(new Wrapd(exe, data));
                if (render != null)
                {
                    f.Shown += async delegate
                    {
                        await f.Loaded;
                        await Task.Delay(300);
                        Draw(f, render);
                        foreach (bool own in new bool[] { false, true })
                            using (KeyDialog d = new KeyDialog(own))
                            {
                                d.Show(f);
                                await Task.Delay(200);
                                Draw(d, Path.ChangeExtension(render, own ? "add.png" : "new.png"));
                            }
                        f.Close();
                    };
                }
                Application.Run(f);
                return 0;
            }
            catch (Exception e)
            {
                MessageBox.Show(e.Message, "WRAP Host", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }
        }

        static void Draw(Form f, string path)
        {
            using (Bitmap b = new Bitmap(f.Width, f.Height))
            {
                f.DrawToBitmap(b, new Rectangle(0, 0, f.Width, f.Height));
                b.Save(path, System.Drawing.Imaging.ImageFormat.Png);
            }
        }
    }
}
