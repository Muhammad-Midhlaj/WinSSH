// UI building blocks of the wizard: DPI scaling, fonts, status lines with system glyphs,
// choice buttons and the shield button. Colors are SystemColors only, so the wizard follows
// high-contrast and custom themes; sizes come from the font and the DPI, never fixed pixels.
using System;
using System.Drawing;
using System.Drawing.Text;
using System.Windows.Forms;

namespace WrapSetup
{
    sealed class UiScale : IDisposable
    {
        public readonly int Dpi;
        public readonly Font Base;
        public readonly Font Bold;
        public readonly Font Title;
        public readonly Font Glyph;     // null without an icon font
        public readonly Font Large;     // choice titles
        public readonly Font Token;     // the pairing token: large, fixed pitch

        static string glyphFamily;
        static bool glyphChecked;

        public UiScale(int dpi)
        {
            Dpi = dpi;
            float system = SystemDpi();
            Font msg = SystemFonts.MessageBoxFont;
            // GDI+ turns points into pixels at the system DPI; this window may be on a monitor
            // with another DPI (or rendered at a chosen one), so scale the point size.
            float pt = msg.SizeInPoints * dpi / system;
            Base = new Font(msg.FontFamily, pt, FontStyle.Regular, GraphicsUnit.Point);
            Bold = new Font(msg.FontFamily, pt, FontStyle.Bold, GraphicsUnit.Point);
            Title = new Font(msg.FontFamily, pt * 1.45f, FontStyle.Regular, GraphicsUnit.Point);
            Large = new Font(msg.FontFamily, pt * 1.2f, FontStyle.Regular, GraphicsUnit.Point);
            Token = new Font("Consolas", pt, FontStyle.Bold, GraphicsUnit.Point);
            string g = GlyphFamily();
            if (g != null) Glyph = new Font(g, pt * 1.2f, FontStyle.Regular, GraphicsUnit.Point);
        }

        public static float SystemDpi()
        {
            using (Graphics g = Graphics.FromHwnd(IntPtr.Zero)) return g.DpiY;
        }

        // Segoe Fluent Icons (Windows 11) or Segoe MDL2 Assets (Windows 10).
        static string GlyphFamily()
        {
            if (glyphChecked) return glyphFamily;
            glyphChecked = true;
            using (InstalledFontCollection fonts = new InstalledFontCollection())
            {
                foreach (string want in new string[] { "Segoe Fluent Icons", "Segoe MDL2 Assets" })
                {
                    foreach (FontFamily f in fonts.Families)
                    {
                        if (f.Name == want) { glyphFamily = want; return want; }
                    }
                }
            }
            return null;
        }

        public int Px(double logical)
        {
            return (int)Math.Round(logical * Dpi / 96.0);
        }

        public Padding Pad(int left, int top, int right, int bottom)
        {
            return new Padding(Px(left), Px(top), Px(right), Px(bottom));
        }

        public void Dispose()
        {
            Base.Dispose();
            Bold.Dispose();
            Title.Dispose();
            Large.Dispose();
            Token.Dispose();
            if (Glyph != null) Glyph.Dispose();
        }
    }

    static class UiKit
    {
        // Glyphs shared by Segoe Fluent Icons and Segoe MDL2 Assets.
        public const string GlyphDone = "";      // Completed
        public const string GlyphInfo = "";      // Info
        public const string GlyphWarning = "";   // Warning
        public const string GlyphError = "";     // ErrorBadge
        public const string GlyphBusy = "";      // Stopwatch

        public static string GlyphFor(ItemState s)
        {
            switch (s)
            {
                case ItemState.Done: return GlyphDone;
                case ItemState.Warning: return GlyphWarning;
                case ItemState.Failed: return GlyphError;
                default: return GlyphInfo;
            }
        }

        public static string FallbackFor(ItemState s)
        {
            switch (s)
            {
                case ItemState.Done: return "OK";
                case ItemState.Warning: return "!";
                case ItemState.Failed: return "X";
                default: return "i";
            }
        }

        public static ItemState FromCheck(CheckState c)
        {
            switch (c)
            {
                case CheckState.Ok: return ItemState.Done;
                case CheckState.Warning: return ItemState.Warning;
                case CheckState.Error: return ItemState.Failed;
                default: return ItemState.Info;
            }
        }

        // A label that wraps to the width its layout cell gives it.
        public static Label Text(UiScale ui, string text)
        {
            Label l = new Label();
            l.AutoSize = true;
            l.Text = text;
            l.UseMnemonic = false;
            l.Dock = DockStyle.Fill;
            l.Margin = ui.Pad(0, 0, 0, 8);
            return l;
        }

        public static Label Heading(UiScale ui, string text)
        {
            Label l = Text(ui, text);
            l.Font = ui.Bold;
            l.Margin = ui.Pad(0, 8, 0, 3);
            return l;
        }

        // A field label whose mnemonic moves the focus to the next control in tab order.
        public static Label FieldLabel(UiScale ui, string text)
        {
            Label l = new Label();
            l.AutoSize = true;
            l.Text = text;
            l.UseMnemonic = true;
            l.Anchor = AnchorStyles.Left;
            l.Margin = ui.Pad(0, 3, 10, 3);
            return l;
        }

        public static string Plain(string mnemonicText)
        {
            return mnemonicText.Replace("&&", "\u0001").Replace("&", "").Replace("\u0001", "&").TrimEnd(':');
        }

        public static TextBox Input(UiScale ui, string accessibleName, string value)
        {
            TextBox t = new TextBox();
            t.Text = value ?? "";
            t.AccessibleName = Plain(accessibleName);
            t.Dock = DockStyle.Fill;
            t.Margin = ui.Pad(0, 3, 0, 3);
            return t;
        }

        // One column that grows downwards; the page bodies are built from these.
        public static TableLayoutPanel Column(UiScale ui)
        {
            TableLayoutPanel t = new TableLayoutPanel();
            t.ColumnCount = 1;
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            t.AutoSize = true;
            t.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            t.Dock = DockStyle.Top;
            t.Margin = Padding.Empty;
            t.Padding = Padding.Empty;
            return t;
        }

        public static void AddRow(TableLayoutPanel t, Control c)
        {
            t.RowCount = t.RowCount + 1;
            t.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            t.Controls.Add(c, 0, t.RowCount - 1);
        }

        public static CheckBox Check(UiScale ui, string text, bool value)
        {
            WrapCheckBox c = new WrapCheckBox(ui);
            c.Text = text;
            c.Checked = value;
            c.AutoSize = true;
            c.UseMnemonic = true;
            c.Margin = ui.Pad(0, 4, 0, 4);
            c.Dock = DockStyle.Fill;
            return c;
        }

        public static RadioButton Radio(UiScale ui, string text, bool value)
        {
            RadioButton r = new RadioButton();
            r.Text = text;
            r.Checked = value;
            r.AutoSize = true;
            r.UseMnemonic = true;
            r.Margin = ui.Pad(0, 4, 0, 0);
            r.Anchor = AnchorStyles.Left;
            return r;
        }

        // A smaller explanatory line under a radio button or check box, aligned with its text.
        public static Label Note(UiScale ui, string text)
        {
            Label l = Text(ui, text);
            l.Margin = new Padding(ui.Px(18), 0, 0, ui.Px(6));
            return l;
        }
    }

    // A glyph and a wrapping message, for validation results and the checklists.
    sealed class StatusLine : TableLayoutPanel
    {
        readonly Label glyph;
        readonly Label text;
        readonly UiScale ui;

        public StatusLine(UiScale ui)
        {
            this.ui = ui;
            ColumnCount = 2;
            RowCount = 1;
            ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            RowStyles.Add(new RowStyle(SizeType.AutoSize));
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Dock = DockStyle.Fill;
            Margin = ui.Pad(0, 2, 0, 4);
            Padding = Padding.Empty;

            glyph = new Label();
            glyph.AutoSize = true;
            glyph.UseMnemonic = false;
            glyph.Margin = new Padding(0, ui.Px(1), ui.Px(6), 0);
            glyph.AccessibleRole = AccessibleRole.Graphic;
            if (ui.Glyph != null) glyph.Font = ui.Glyph;

            text = new Label();
            text.AutoSize = true;
            text.UseMnemonic = false;
            text.Dock = DockStyle.Fill;
            text.Margin = Padding.Empty;

            Controls.Add(glyph, 0, 0);
            Controls.Add(text, 1, 0);
        }

        // Whether the line has something to show (Visible reads false until it is on screen).
        bool shown;

        public string Message { get { return shown ? text.Text : ""; } }

        // What a screen reader should hear for this line: "Error: ...", or null when hidden.
        public string Spoken { get { return shown && text.Text.Length > 0 ? AccessibleName : null; } }

        // A link under the message, aligned with its text (not with the glyph).
        public void AddLink(LinkLabel link)
        {
            RowCount = 2;
            RowStyles.Add(new RowStyle(SizeType.AutoSize));
            Controls.Add(link, 1, 1);
        }

        public void Set(ItemState state, string message)
        {
            glyph.Text = ui.Glyph != null ? UiKit.GlyphFor(state) : UiKit.FallbackFor(state);
            glyph.ForeColor = state == ItemState.Done || state == ItemState.Info ? SystemColors.HotTrack : SystemColors.WindowText;
            glyph.AccessibleName = state == ItemState.Done ? "OK" : state == ItemState.Failed ? "Error" : state.ToString();
            string spoken = (state == ItemState.Done ? "OK" : state == ItemState.Failed ? "Error" : state.ToString()) + ": " + message;
            bool changed = text.Text != message || AccessibleName != spoken;
            text.Text = message;
            AccessibleName = spoken;
            shown = !string.IsNullOrEmpty(message);
            Visible = shown;
            if (changed) Announce();
        }

        public void SetBusy(string message)
        {
            glyph.Text = ui.Glyph != null ? UiKit.GlyphBusy : "...";
            glyph.ForeColor = SystemColors.HotTrack;
            bool changed = text.Text != message;
            text.Text = message;
            AccessibleName = message;
            shown = true;
            Visible = true;
            if (changed) Announce();
        }

        public void Clear()
        {
            text.Text = "";
            shown = false;
            Visible = false;
        }

        // Tells accessibility clients that the line changed (screen readers that follow the
        // focus also get it through the AccessibleDescription of the box it belongs to).
        void Announce()
        {
            if (IsHandleCreated && shown) AccessibilityNotifyClients(AccessibleEvents.NameChange, -1);
        }
    }

    // A push button in the native style; Shield shows the UAC shield (BCM_SETSHIELD).
    class SystemButton : Button
    {
        bool shield;
        readonly UiScale ui;

        public SystemButton(UiScale ui, string text)
        {
            this.ui = ui;
            Text = text;
            FlatStyle = FlatStyle.System;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            UseMnemonic = true;
            MinimumSize = new Size(ui.Px(88), ui.Px(26));
            Padding = ui.Pad(10, 0, 10, 0);
            Margin = ui.Pad(8, 0, 0, 0);
        }

        public bool Shield
        {
            get { return shield; }
            set
            {
                shield = value;
                if (IsHandleCreated) Native.SendMessage(Handle, Native.BCM_SETSHIELD, IntPtr.Zero, new IntPtr(shield ? 1 : 0));
                if (Parent != null) Parent.PerformLayout();
            }
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            if (shield) Native.SendMessage(Handle, Native.BCM_SETSHIELD, IntPtr.Zero, new IntPtr(1));
        }

        public override Size GetPreferredSize(Size proposedSize)
        {
            Size s = base.GetPreferredSize(proposedSize);
            if (shield) s.Width += ui.Px(22);
            return s;
        }
    }

    // A large choice on the maintenance page: an arrow, a title and a note, drawn here with
    // system colors (the native command link does not print reliably and cannot be measured
    // before its window exists).
    sealed class ChoiceButton : Button
    {
        readonly UiScale ui;
        readonly string note;
        bool hover;
        bool shield;

        public ChoiceButton(UiScale ui, string title, string note)
        {
            this.ui = ui;
            this.note = note;
            Text = title;
            UseMnemonic = true;
            Dock = DockStyle.Fill;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Margin = ui.Pad(0, 3, 0, 3);
            AccessibleDescription = note;
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer |
                ControlStyles.ResizeRedraw, true);
        }

        public bool Shield
        {
            get { return shield; }
            set { shield = value; Invalidate(); }
        }

        int Lead { get { return ui.Px(44); } }
        int Trail { get { return ui.Px(14) + (shield ? ui.Px(24) : 0); } }
        int VPad { get { return ui.Px(9); } }

        static TextFormatFlags Flags(bool cues)
        {
            return TextFormatFlags.WordBreak | TextFormatFlags.NoPadding | TextFormatFlags.Left | TextFormatFlags.Top |
                (cues ? 0 : TextFormatFlags.HidePrefix);
        }

        public override Size GetPreferredSize(Size proposedSize)
        {
            int width = proposedSize.Width > 0 && proposedSize.Width < 100000 ? proposedSize.Width : ui.Px(480);
            int textWidth = Math.Max(ui.Px(80), width - Lead - Trail);
            Size t = TextRenderer.MeasureText(Text, ui.Large, new Size(textWidth, int.MaxValue), Flags(true));
            Size n = TextRenderer.MeasureText(note ?? "", Font, new Size(textWidth, int.MaxValue), Flags(true) | TextFormatFlags.NoPrefix);
            return new Size(width, VPad + t.Height + ui.Px(3) + n.Height + VPad);
        }

        protected override void OnMouseEnter(EventArgs e) { hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { hover = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnGotFocus(EventArgs e) { Invalidate(); base.OnGotFocus(e); }
        protected override void OnLostFocus(EventArgs e) { Invalidate(); base.OnLostFocus(e); }

        protected override void OnPaintBackground(PaintEventArgs e) { }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            Rectangle r = ClientRectangle;
            bool focused = Focused && ShowFocusCues;
            g.Clear(hover ? SystemColors.Control : SystemColors.Window);
            using (Pen border = new Pen(hover || focused ? SystemColors.HotTrack : SystemColors.ControlDark, focused ? ui.Px(2) : 1))
            {
                int inset = focused ? ui.Px(1) : 0;
                g.DrawRectangle(border, inset, inset, r.Width - 1 - 2 * inset, r.Height - 1 - 2 * inset);
            }
            int textWidth = Math.Max(ui.Px(80), r.Width - Lead - Trail);
            Size t = TextRenderer.MeasureText(Text, ui.Large, new Size(textWidth, int.MaxValue), Flags(true));
            if (ui.Glyph != null)
            {
                TextRenderer.DrawText(g, "", ui.Glyph, new Rectangle(ui.Px(14), VPad + Math.Max(0, (t.Height - ui.Glyph.Height) / 2), ui.Px(28), t.Height + ui.Px(4)),
                    SystemColors.HotTrack, TextFormatFlags.NoPadding | TextFormatFlags.Left | TextFormatFlags.Top);
            }
            Color title = Enabled ? SystemColors.HotTrack : SystemColors.GrayText;
            TextRenderer.DrawText(g, Text, ui.Large, new Rectangle(Lead, VPad, textWidth, t.Height), title, Flags(ShowKeyboardCues));
            TextRenderer.DrawText(g, note ?? "", Font, new Rectangle(Lead, VPad + t.Height + ui.Px(3), textWidth, r.Height - VPad - t.Height),
                Enabled ? SystemColors.WindowText : SystemColors.GrayText, Flags(true) | TextFormatFlags.NoPrefix);
            if (shield)
            {
                int s = ui.Px(16);
                using (Icon icon = new Icon(SystemIcons.Shield, s, s))
                {
                    g.DrawIcon(icon, new Rectangle(r.Width - ui.Px(12) - s, VPad + Math.Max(0, (t.Height - s) / 2), s, s));
                }
            }
        }
    }

    // A check box whose text wraps to the width its layout cell gives it (BS_MULTILINE).
    sealed class WrapCheckBox : CheckBox
    {
        readonly UiScale ui;

        public WrapCheckBox(UiScale ui)
        {
            this.ui = ui;
            FlatStyle = FlatStyle.System;
            AutoSize = false;
            TextAlign = ContentAlignment.TopLeft;
            CheckAlign = ContentAlignment.TopLeft;
        }

        protected override CreateParams CreateParams
        {
            get
            {
                CreateParams cp = base.CreateParams;
                cp.Style = (cp.Style & ~0x00000C00) | 0x00000400 | 0x00002000;   // BS_TOP | BS_MULTILINE
                return cp;
            }
        }

        // The box and its gap, as comctl32 draws them at this DPI.
        int GlyphWidth { get { return ui.Px(13) + ui.Px(7); } }

        public override Size GetPreferredSize(Size proposedSize)
        {
            int width = proposedSize.Width > 0 && proposedSize.Width < 100000 ? proposedSize.Width : ui.Px(480);
            Size t = TextRenderer.MeasureText(Text, Font, new Size(Math.Max(ui.Px(40), width - GlyphWidth - ui.Px(6)), int.MaxValue),
                TextFormatFlags.WordBreak | TextFormatFlags.NoPadding);
            int full = TextRenderer.MeasureText(Text, Font, new Size(int.MaxValue, int.MaxValue), TextFormatFlags.NoPadding | TextFormatFlags.SingleLine).Width;
            int w = Math.Min(width, GlyphWidth + full + ui.Px(8));
            return new Size(w, Math.Max(t.Height, ui.Px(16)) + ui.Px(3));
        }
    }
}
