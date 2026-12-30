// Runs the embedded wrapd.exe and reads its --json answers. The app holds no logic of its own
// about keys or addresses: everything it does is a `wrapd` command someone could type.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace WrapHost
{
    sealed class WrapdException : Exception
    {
        public WrapdException(string message) : base(message) { }
    }

    sealed class HostStatus
    {
        public bool Installed, Running, Ready, Tailscale;
        public string Problem = "", Host = "", HostKey = "", Summary = "";
        public List<string> Addresses = new List<string>();
        public List<string> TailscaleAddresses = new List<string>();
        public List<string> Allow = new List<string>();
        public List<Dictionary<string, object>> Keys = new List<Dictionary<string, object>>();
    }

    sealed class Wrapd
    {
        readonly string exe;
        readonly string dataDir;    // null: the installed service's
        public readonly string WorkDir;

        // The embedded programs go under %ProgramFiles%, which only administrators can write: this
        // process is elevated, and must never run or read something another program could swap.
        public Wrapd(string exeOverride, string dataDir)
        {
            this.dataDir = dataDir;
            if (exeOverride != null)
            {
                exe = Path.GetFullPath(exeOverride);
                WorkDir = Path.GetTempPath();
                return;
            }
            WorkDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WRAP", "host-app");
            Directory.CreateDirectory(WorkDir);
            exe = Path.Combine(WorkDir, "wrapd.exe");
            Extract("wrapd.exe", exe);
        }

        public static void Extract(string resource, string target)
        {
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(resource))
            {
                if (s == null) throw new WrapdException("This copy of WRAP Host is incomplete (" + resource + " is missing). Download it again.");
                using (FileStream f = new FileStream(target, FileMode.Create, FileAccess.Write))
                    s.CopyTo(f);
            }
        }

        // Quotes one argument for CommandLineToArgvW.
        static string Quote(string a)
        {
            if (a.Length > 0 && a.IndexOfAny(new char[] { ' ', '\t', '"' }) < 0) return a;
            StringBuilder sb = new StringBuilder("\"");
            int slashes = 0;
            foreach (char c in a)
            {
                if (c == '\\') { slashes++; continue; }
                if (c == '"') sb.Append('\\', slashes * 2 + 1);
                else sb.Append('\\', slashes);
                slashes = 0;
                sb.Append(c);
            }
            return sb.Append('\\', slashes * 2).Append('"').ToString();
        }

        string Run(IEnumerable<string> args)
        {
            StringBuilder line = new StringBuilder();
            foreach (string a in args) line.Append(line.Length > 0 ? " " : "").Append(Quote(a));
            if (dataDir != null) line.Append(" --data-dir ").Append(Quote(dataDir));
            ProcessStartInfo si = new ProcessStartInfo(exe, line.ToString());
            si.UseShellExecute = false;
            si.CreateNoWindow = true;
            si.RedirectStandardOutput = true;
            si.RedirectStandardError = true;
            si.StandardOutputEncoding = Encoding.UTF8;
            si.StandardErrorEncoding = Encoding.UTF8;
            si.WorkingDirectory = WorkDir;
            using (Process p = Process.Start(si))
            {
                Task<string> err = p.StandardError.ReadToEndAsync();
                string output = p.StandardOutput.ReadToEnd();
                p.WaitForExit();
                if (p.ExitCode != 0) throw new WrapdException(Explain(err.Result, output));
                return output;
            }
        }

        // anyhow prints "Error: what" and then the causes; clap prints "error: what" and usage.
        static string Explain(string err, string output)
        {
            string text = err.Trim();
            int usage = text.IndexOf("Usage:", StringComparison.Ordinal);
            if (usage > 0) text = text.Substring(0, usage).Trim();
            foreach (string p in new string[] { "Error: ", "error: " })
                if (text.StartsWith(p, StringComparison.Ordinal)) text = text.Substring(p.Length);
            if (text.Length == 0) text = output.Trim();
            return text.Length == 0 ? "wrapd failed without saying why." : text;
        }

        public Task<string> RunAsync(params string[] args)
        {
            return Task.Run(() => Run(args));
        }

        public async Task<Dictionary<string, object>> JsonAsync(params string[] args)
        {
            string text = await RunAsync(args);
            Dictionary<string, object> d = new JavaScriptSerializer().DeserializeObject(text) as Dictionary<string, object>;
            if (d == null) throw new WrapdException("Unexpected answer from wrapd.");
            return d;
        }

        public static string Str(Dictionary<string, object> d, string key)
        {
            object v;
            return d != null && d.TryGetValue(key, out v) && v != null ? Convert.ToString(v) : "";
        }

        static bool Bool(Dictionary<string, object> d, string key)
        {
            object v;
            return d != null && d.TryGetValue(key, out v) && v is bool && (bool)v;
        }

        static List<string> Strings(Dictionary<string, object> d, string key)
        {
            List<string> r = new List<string>();
            object v;
            if (d != null && d.TryGetValue(key, out v) && v is object[])
                foreach (object o in (object[])v) r.Add(Convert.ToString(o));
            return r;
        }

        public async Task<HostStatus> StatusAsync()
        {
            Dictionary<string, object> d = await JsonAsync("status", "--json");
            HostStatus s = new HostStatus();
            s.Installed = Bool(d, "installed");
            s.Running = Bool(d, "running");
            s.Ready = Bool(d, "ready");
            s.Problem = Str(d, "problem");
            s.TailscaleAddresses = Strings(d, "tailscale_addresses");
            if (!s.Ready) return s;
            s.Host = Str(d, "host");
            s.HostKey = Str(d, "host_key");
            s.Addresses = Strings(d, "addresses");
            object v;
            Dictionary<string, object> net = d.TryGetValue("network", out v) ? v as Dictionary<string, object> : null;
            s.Tailscale = Bool(net, "tailscale");
            s.Allow = Strings(net, "allow");
            s.Summary = Str(net, "summary");
            if (d.TryGetValue("keys", out v) && v is object[])
                foreach (object o in (object[])v)
                    if (o is Dictionary<string, object>) s.Keys.Add((Dictionary<string, object>)o);
            return s;
        }
    }
}
