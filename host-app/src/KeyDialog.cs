// The two ways to give an agent access: make a key and download it, or accept a public key.
using System;
using System.Drawing;
using System.IO;
using System.Text.RegularExpressions;
using System.Windows.Forms;

namespace WrapHost
{
    sealed class KeyDialog : Form
    {
        static readonly string[] Roles = { "standard", "full" };
        static readonly int[] Days = { 0, 7, 30, 90, 365 };

        readonly bool upload;
        readonly TextBox name = new TextBox();
        readonly TextBox key = new TextBox();
        readonly ComboBox role = new ComboBox();
        readonly ComboBox expires = new ComboBox();
        readonly Label roleNote = Ui.Note("");
        readonly Button ok = new Button();

        public string KeyName { get { return name.Text.Trim(); } }
        public string PublicKey { get { return key.Text.Trim(); } }
        public string Role { get { return Roles[role.SelectedIndex]; } }
        public int ExpireDays { get { return Days[expires.SelectedIndex]; } }

        public KeyDialog(bool upload)
        {
            this.upload = upload;
            Text = upload ? "Add a public key" : "Create a key";
            Font = SystemFonts.MessageBoxFont;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = MinimizeBox = ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;
            AutoScaleMode = AutoScaleMode.Font;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Padding = new Padding(Ui.Px(16));

            TableLayoutPanel t = Ui.Column();
            t.Dock = DockStyle.Fill;
            int w = Ui.Px(430);
            t.Controls.Add(Ui.Note(upload
                ? "The agent keeps its private key. Paste the public half here, or open the .pub file."
                : "The host makes a key pair and gives you the private half as one file, once. Anyone who has the file can connect.", w));
            t.Controls.Add(Ui.Caption("&Agent name"));
            name.Width = w;
            t.Controls.Add(name);
            if (upload)
            {
                t.Controls.Add(Ui.Caption("&Public key (ssh-ed25519 AAAA..., or PEM)"));
                key.Multiline = true;
                key.Size = new Size(w, Ui.Px(84));
                key.Font = new Font("Consolas", Font.SizeInPoints);
                key.ScrollBars = ScrollBars.Vertical;
                t.Controls.Add(key);
                Button open = Ui.Button("&Open file...");
                open.Click += delegate { OpenFile(); };
                t.Controls.Add(open);
            }
            t.Controls.Add(Ui.Caption("What the agent may &do"));
            Combo(role, w, "Run commands as a low-privilege account", "Everything the host allows (administration)");
            role.SelectedIndexChanged += delegate { ShowRole(); };
            t.Controls.Add(role);
            roleNote.MaximumSize = new Size(w, 0);
            t.Controls.Add(roleNote);
            t.Controls.Add(Ui.Caption("&Valid"));
            Combo(expires, w, "Until I remove it", "7 days", "30 days", "90 days", "1 year");
            t.Controls.Add(expires);

            FlowLayoutPanel buttons = Ui.Row();
            buttons.FlowDirection = FlowDirection.RightToLeft;
            buttons.Dock = DockStyle.Fill;
            buttons.Margin = new Padding(0, Ui.Px(16), 0, 0);
            Button cancel = Ui.Button("Cancel");
            cancel.DialogResult = DialogResult.Cancel;
            Ui.Style(ok, upload ? "Add key..." : "Create and download...");
            ok.Click += delegate { if (Valid()) DialogResult = DialogResult.OK; };
            buttons.Controls.Add(cancel);
            buttons.Controls.Add(ok);
            t.Controls.Add(buttons);
            Controls.Add(t);
            AcceptButton = upload ? null : ok;
            CancelButton = cancel;
            ShowRole();
        }

        static void Combo(ComboBox c, int width, params string[] items)
        {
            c.DropDownStyle = ComboBoxStyle.DropDownList;
            c.Width = width;
            c.Items.AddRange(items);
            c.SelectedIndex = 0;
        }

        void ShowRole()
        {
            roleNote.Text = role.SelectedIndex == 0
                ? "Any command, as the WrapRunner account: it is no administrator and cannot open your user folder."
                : "Every command, and files on every drive that WrapRunner can reach. Give this only to an agent you trust with the machine.";
        }

        void OpenFile()
        {
            using (OpenFileDialog d = new OpenFileDialog())
            {
                d.Title = "Open a public key";
                d.Filter = "Public keys (*.pub;*.pem)|*.pub;*.pem|All files|*.*";
                if (d.ShowDialog(this) != DialogResult.OK) return;
                try
                {
                    if (new FileInfo(d.FileName).Length > 65536) throw new IOException("The file is too large to be a public key.");
                    key.Text = File.ReadAllText(d.FileName).Replace("\r\n", "\n").Replace("\n", "\r\n").Trim();
                    if (name.Text.Length == 0) name.Text = Regex.Replace(Path.GetFileNameWithoutExtension(d.FileName), "[^A-Za-z0-9._-]", "-");
                }
                catch (Exception e) { Ui.Error(this, e.Message); }
            }
        }

        bool Valid()
        {
            string why = null;
            Control at = name;
            if (!Regex.IsMatch(KeyName, "^[A-Za-z0-9._-]{1,64}$")) why = "Give the agent a name of letters, digits, dots, dashes or underscores.";
            else if (upload && PublicKey.Length == 0) { why = "Paste the agent's public key, or open its .pub file."; at = key; }
            else if (upload && PublicKey.Contains("PRIVATE KEY"))
            {
                why = "That is a private key. It should stay on the agent's machine: paste the public half (the .pub file).";
                key.Clear();
                at = key;
            }
            if (why == null) return true;
            Ui.Error(this, why);
            at.Focus();
            return false;
        }
    }
}
