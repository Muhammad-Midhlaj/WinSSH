// The saved connection (%LOCALAPPDATA%\WRAP\connection.json, no secrets in it) and the
// connection test: a fixed script (scripts/TestConnection.ps1) run by Windows PowerShell 5.1,
// which imports the installed module, connects, reads the policy and disconnects. Values reach
// the script on its standard input, never on a command line.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace WrapSetup
{
    enum ConnectionMode { Direct, Relay }

    sealed class ConnectionProfile
    {
        public ConnectionMode Mode = ConnectionMode.Direct;
        public string Address = "";
        public int Port = 9727;
        public string HostName = "";
        public string RelayAddress = "";
        public int RelayPort = 9728;
        public string RelayName = "";
        public string CertificateThumbprint = "";
        public string AgentUri = "";
        public string TrustDir = "";

        public string HostUri { get { return "wrap://host/" + HostName; } }
        public string RelayUri { get { return "wrap://relay/" + RelayName; } }

        public string Where
        {
            get
            {
                return Mode == ConnectionMode.Relay
                    ? "through the relay " + Endpoint(RelayAddress, RelayPort)
                    : "at " + Endpoint(Address, Port);
            }
        }

        // host:port, with IPv6 addresses in brackets (the module splits on the last colon).
        public static string Endpoint(string address, int port)
        {
            IPAddress ip;
            string a = address;
            if (IPAddress.TryParse(a, out ip) && ip.AddressFamily == AddressFamily.InterNetworkV6 && !a.StartsWith("["))
                a = "[" + a + "]";
            return a + ":" + port.ToString(CultureInfo.InvariantCulture);
        }

        public Dictionary<string, object> ToJson()
        {
            Dictionary<string, object> d = new Dictionary<string, object>();
            d["version"] = 1;
            d["mode"] = Mode == ConnectionMode.Relay ? "relay" : "direct";
            d["address"] = Address;
            d["port"] = Port;
            d["hostName"] = HostName;
            d["relayAddress"] = RelayAddress;
            d["relayPort"] = RelayPort;
            d["relayName"] = RelayName;
            d["certificateThumbprint"] = CertificateThumbprint;
            d["agentUri"] = AgentUri;
            d["trustDir"] = TrustDir;
            return d;
        }

        public static ConnectionProfile FromJson(Dictionary<string, object> d)
        {
            ConnectionProfile p = new ConnectionProfile();
            p.Mode = Json.Str(d, "mode") == "relay" ? ConnectionMode.Relay : ConnectionMode.Direct;
            p.Address = Json.Str(d, "address");
            p.Port = Json.Int(d, "port", 9727);
            p.HostName = Json.Str(d, "hostName");
            p.RelayAddress = Json.Str(d, "relayAddress");
            p.RelayPort = Json.Int(d, "relayPort", 9728);
            p.RelayName = Json.Str(d, "relayName");
            p.CertificateThumbprint = Json.Str(d, "certificateThumbprint");
            p.AgentUri = Json.Str(d, "agentUri");
            p.TrustDir = Json.Str(d, "trustDir");
            return p;
        }

        public static ConnectionProfile Load(string path)
        {
            Dictionary<string, object> d = Json.Parse(File.ReadAllText(path));
            if (d == null) throw new SetupException(path + " is not a connection file (JSON object expected).");
            return FromJson(d);
        }

        // The saved connection, or null when there is none or it cannot be read.
        public static ConnectionProfile LoadSaved()
        {
            try
            {
                if (!File.Exists(UserData.ConnectionFile)) return null;
                return Load(UserData.ConnectionFile);
            }
            catch (Exception)
            {
                return null;
            }
        }

        public void Save(string path)
        {
            string dir = Path.GetDirectoryName(path);
            if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
            FileUtil.WriteAllBytesAtomic(path, new UTF8Encoding(false).GetBytes(Json.WriteIndented(ToJson())));
        }

        // Problems with the host fields, in the order the page shows them; empty when valid.
        public List<string> Problems()
        {
            List<string> p = new List<string>();
            if (Mode == ConnectionMode.Direct)
            {
                if (Address.Trim().Length == 0) p.Add("Enter the host's address (a DNS name or an IP address).");
                else if (Uri.CheckHostName(Address.Trim().Trim('[', ']')) == UriHostNameType.Unknown) p.Add("\"" + Address + "\" is not a valid DNS name or IP address.");
                if (Port < 1 || Port > 65535) p.Add("The port must be a number from 1 to 65535.");
            }
            else
            {
                if (RelayAddress.Trim().Length == 0) p.Add("Enter the relay's address (a DNS name or an IP address).");
                else if (Uri.CheckHostName(RelayAddress.Trim().Trim('[', ']')) == UriHostNameType.Unknown) p.Add("\"" + RelayAddress + "\" is not a valid DNS name or IP address.");
                if (RelayPort < 1 || RelayPort > 65535) p.Add("The relay port must be a number from 1 to 65535.");
                if (!Names.IsValid(RelayName)) p.Add("Enter the relay's WRAP name (letters, digits, dot, dash and underscore), as in wrap://relay/<name>.");
            }
            if (!Names.IsValid(HostName)) p.Add("Enter the host's WRAP name (letters, digits, dot, dash and underscore), as in wrap://host/<name>.");
            return p;
        }

        // A WRAP name suggested by an address: the address itself when it is a plain DNS name.
        public static string SuggestName(string address)
        {
            string a = (address ?? "").Trim();
            IPAddress ip;
            if (a.Length == 0 || IPAddress.TryParse(a.Trim('[', ']'), out ip)) return "";
            return Names.IsValid(a) ? a : "";
        }
    }

    // Where the module the test imports comes from.
    static class ModuleLocator
    {
        // The installed copy Windows PowerShell 5.1 would load (per-user first, as in
        // PSModulePath), or the embedded module extracted to a temporary folder.
        public static string ManifestFor51(out string tempDir)
        {
            tempDir = null;
            foreach (InstallScope scope in new InstallScope[] { InstallScope.CurrentUser, InstallScope.AllUsers })
            {
                try
                {
                    InstallLayout l = InstallLayout.For(scope);
                    string psd1 = Path.Combine(Path.Combine(l.WindowsPowerShellModuleRoot, Product.Version), Product.ModuleName + ".psd1");
                    if (File.Exists(psd1)) return psd1;
                }
                catch (SetupException) { }
            }
            tempDir = FileUtil.NewTempDir();
            string dir = Path.Combine(tempDir, Product.ModuleName);
            Embedded.ExtractModule(dir);
            return Path.Combine(dir, Product.ModuleName + ".psd1");
        }
    }

    sealed class ConnectionTestResult
    {
        public bool Success;
        public string Summary;        // one or two plain sentences
        public string Allowed;        // success: what the policy allows
        public string Details;        // raw messages for the Details box
        public string Kind;           // short machine-readable category, for diagnostics

        static readonly Dictionary<string, string> VerbWords = new Dictionary<string, string>
        {
            { "execute", "run programs" },
            { "write_stdin", "send input to programs" },
            { "read_file", "read files" },
            { "write_file", "write files" },
            { "list_processes", "list processes" },
            { "kill_process", "stop processes" }
        };

        // Builds the friendly result from the script's raw JSON. Public so the diagnostics can
        // check the wording of every case.
        public static ConnectionTestResult FromRaw(Dictionary<string, object> raw, ConnectionProfile p, int timeoutSec)
        {
            ConnectionTestResult r = new ConnectionTestResult();
            string message = Json.Str(raw, "message");
            r.Details = Json.Str(raw, "details");
            if (r.Details.Length == 0) r.Details = message;
            string psv = Json.Str(raw, "psVersion");
            if (psv.Length > 0) r.Details = "Windows PowerShell " + psv + "\r\n" + r.Details;

            if (Json.Bool(raw, "ok"))
            {
                r.Success = true;
                r.Kind = "ok";
                string host = Json.Str(raw, "host");
                string agent = Json.Str(raw, "agent");
                r.Summary = "Connected to " + (host.Length > 0 ? host : p.HostUri) + (agent.Length > 0 ? " as " + agent : "") + ".";
                List<string> words = new List<string>();
                foreach (string v in Json.StrList(raw, "verbs"))
                {
                    string w;
                    if (VerbWords.TryGetValue(v, out w)) words.Add(w);
                }
                StringBuilder sb = new StringBuilder();
                sb.Append(words.Count == 0 ? "The host's policy allows nothing beyond connecting." : "Allowed: " + string.Join(", ", words.ToArray()) + ".");
                List<string> programs = new List<string>();
                foreach (string prog in Json.StrList(raw, "programs")) programs.Add(Path.GetFileName(prog));
                if (programs.Count > 0) sb.Append(" Programs: " + string.Join(", ", programs.ToArray()) + ".");
                List<string> read = Json.StrList(raw, "readRoots");
                List<string> write = Json.StrList(raw, "writeRoots");
                if (read.Count > 0) sb.Append(" Read: " + string.Join(", ", read.ToArray()) + ".");
                if (write.Count > 0) sb.Append(" Write: " + string.Join(", ", write.ToArray()) + ".");
                r.Allowed = sb.ToString();
                r.Details = "Connected" + (psv.Length > 0 ? " with Windows PowerShell " + psv : "") + ".\r\n" + r.Allowed;
                return r;
            }

            string stage = Json.Str(raw, "stage");
            string code = Json.Str(raw, "code");
            string type = Json.Str(raw, "errorType");
            string socket = Json.Str(raw, "socketError");
            string where = p.Mode == ConnectionMode.Relay ? ConnectionProfile.Endpoint(p.RelayAddress, p.RelayPort) : ConnectionProfile.Endpoint(p.Address, p.Port);
            string what = p.Mode == ConnectionMode.Relay ? "the relay" : "the host";

            if (Json.Bool(raw, "timedOut"))
            {
                r.Kind = "timeout";
                r.Summary = "No answer from " + where + " within " + timeoutSec + " seconds. Check the address, your network or VPN, and the firewall on " + what + ".";
                return r;
            }
            if (stage == "input" || stage == "import")
            {
                r.Kind = "module";
                r.Summary = "Setup could not load the WrapClient module for the test. Repair WRAP Client and try again.";
                return r;
            }
            if (socket.Length > 0)
            {
                r.Kind = "network";
                switch (socket)
                {
                    case "ConnectionRefused":
                        r.Summary = "Nothing accepted the connection at " + where + ". Check the address and port, and that " +
                            (p.Mode == ConnectionMode.Relay ? "the relay" : "the WRAP host service") + " is running and its firewall allows port " +
                            (p.Mode == ConnectionMode.Relay ? p.RelayPort : p.Port) + ".";
                        break;
                    case "HostNotFound":
                    case "NoData":
                    case "TryAgain":
                        r.Summary = "The address \"" + (p.Mode == ConnectionMode.Relay ? p.RelayAddress : p.Address) +
                            "\" could not be found. Check the spelling and your DNS or VPN connection.";
                        break;
                    case "TimedOut":
                    case "HostUnreachable":
                    case "NetworkUnreachable":
                    case "HostDown":
                        r.Summary = "No answer from " + where + ". Check the address, your network or VPN, and the firewall on " + what + ".";
                        break;
                    default:
                        r.Summary = "The network connection to " + where + " failed (" + socket + ").";
                        break;
                }
                return r;
            }
            Match names = Regex.Match(message, @"the peer certificate names (\S+), expected (\S+)");
            if (names.Success)
            {
                r.Kind = "name";
                string actual = names.Groups[1].Value.TrimEnd(',');
                string expected = names.Groups[2].Value;
                bool relay = expected.StartsWith("wrap://relay/", StringComparison.Ordinal);
                r.Summary = actual.StartsWith("wrap://")
                    ? "This " + (relay ? "relay" : "host") + " is " + actual + ", not " + expected + ". Correct the " + (relay ? "relay" : "host") + " name and test again."
                    : "The " + (relay ? "relay" : "host") + " presented a certificate without the expected name " + expected + ".";
                return r;
            }
            if (message.IndexOf("does not chain to the configured root", StringComparison.Ordinal) >= 0 ||
                message.IndexOf("wrong class intermediate", StringComparison.Ordinal) >= 0)
            {
                r.Kind = "trust";
                r.Summary = "The " + (message.IndexOf("relay", StringComparison.OrdinalIgnoreCase) >= 0 && p.Mode == ConnectionMode.Relay ? "relay's" : "host's") +
                    " certificate is not trusted by your trust files, or it has expired. Check that root.crt and hosts-ca.crt come from the administrator of this host.";
                return r;
            }
            if (message.IndexOf("lacks the serverAuth", StringComparison.Ordinal) >= 0)
            {
                r.Kind = "trust";
                r.Summary = "The other side's certificate is not a WRAP host or relay certificate.";
                return r;
            }
            switch (code)
            {
                case "auth_clock":
                case "id_in_future":
                    r.Kind = "clock";
                    r.Summary = "The clocks of this computer and the host differ too much. Check the date, time and time zone on both.";
                    return r;
                case "revoked":
                    r.Kind = "revoked";
                    r.Summary = "The host says your agent certificate has been revoked. Ask your WRAP administrator for a new one.";
                    return r;
                case "unsupported_version":
                    r.Kind = "version";
                    r.Summary = "The host speaks a different version of WRAP. Update WRAP Client or the host.";
                    return r;
                case "policy_denied":
                case "path_denied":
                    r.Kind = "policy";
                    r.Summary = "The host does not allow this agent" + (p.AgentUri.Length > 0 ? " (" + p.AgentUri + ")" : "") +
                        ". Ask the host's administrator to add a policy rule for it.";
                    return r;
                case "auth_failed":
                    r.Kind = "auth";
                    if (message.IndexOf("expired", StringComparison.OrdinalIgnoreCase) >= 0)
                        r.Summary = "The host refused your agent certificate because it has expired. Ask your WRAP administrator for a new one.";
                    else
                        r.Summary = "The secure connection with the host failed. The host may not accept your agent certificate (expired, revoked, or from another WRAP installation), or this is not a WRAP " +
                            (p.Mode == ConnectionMode.Relay ? "relay." : "host.");
                    return r;
                case "timeout":
                    r.Kind = "timeout";
                    r.Summary = "The host did not answer in time.";
                    return r;
            }
            if (type.IndexOf("IOException", StringComparison.Ordinal) >= 0 || type.IndexOf("AuthenticationException", StringComparison.Ordinal) >= 0)
            {
                r.Kind = "auth";
                r.Summary = "The host closed the connection while signing in. It probably does not accept your agent certificate (expired, revoked, or from another WRAP installation).";
                return r;
            }
            if (type.IndexOf("WrapSessionClosedException", StringComparison.Ordinal) >= 0)
            {
                r.Kind = "closed";
                r.Summary = "The host closed the session (" + (code.Length > 0 ? code : "no reason given") + ").";
                return r;
            }
            if (message.StartsWith("wrap: ", StringComparison.Ordinal) && (message.IndexOf("trust", StringComparison.Ordinal) >= 0 || message.IndexOf(".crt", StringComparison.Ordinal) >= 0))
            {
                r.Kind = "trustfiles";
                r.Summary = "The trust files cannot be used: " + message.Substring(6);
                return r;
            }
            if (message.IndexOf("password", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                r.Kind = "password";
                r.Summary = "The certificate password is not correct.";
                return r;
            }
            r.Kind = "other";
            string first = message.Replace("\r", "").Split('\n')[0];
            r.Summary = "The connection test failed: " + (first.StartsWith("wrap: ") ? first.Substring(6) : first);
            return r;
        }
    }

    static class ConnectionTester
    {
        public const int TimeoutSec = 45;

        // Runs the test with Windows PowerShell 5.1 (the edition every agent machine has).
        // `certificate` is a PFX path (with `password`) or a store thumbprint.
        public static ConnectionTestResult Run(ConnectionProfile p, string certificate, string password, Func<bool> cancelled)
        {
            string tempDir;
            string module = ModuleLocator.ManifestFor51(out tempDir);
            try
            {
                Dictionary<string, object> input = new Dictionary<string, object>();
                input["module"] = module;
                input["mode"] = p.Mode == ConnectionMode.Relay ? "relay" : "direct";
                input["target"] = p.Mode == ConnectionMode.Relay ? p.HostUri : ConnectionProfile.Endpoint(p.Address, p.Port);
                input["hostUri"] = p.HostUri;
                input["relay"] = ConnectionProfile.Endpoint(p.RelayAddress, p.RelayPort);
                input["relayUri"] = p.RelayUri;
                input["certificate"] = certificate;
                input["password"] = password;
                input["trustDir"] = p.TrustDir;
                input["timeoutSec"] = TimeoutSec;
                string line = Convert.ToBase64String(Encoding.UTF8.GetBytes(Json.Write(input)));
                string script = Embedded.ReadText("scripts/TestConnection.ps1");
                ProcessResult pr = PowerShellLocator.RunScript(PowerShellLocator.WindowsPowerShell, script, true, line,
                    (TimeoutSec + 15) * 1000, cancelled);
                Dictionary<string, object> raw = null;
                foreach (string l in pr.StdOut.Split('\n'))
                {
                    string t = l.Trim();
                    if (!t.StartsWith("WRAPRESULT:", StringComparison.Ordinal)) continue;
                    try { raw = Json.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(t.Substring(11)))); }
                    catch (FormatException) { }
                }
                if (raw == null)
                {
                    raw = new Dictionary<string, object>();
                    raw["ok"] = false;
                    raw["timedOut"] = pr.TimedOut;
                    raw["stage"] = pr.TimedOut ? "connect" : "input";
                    raw["message"] = pr.Cancelled ? "cancelled" : "Windows PowerShell ended without a result (exit code " + pr.ExitCode + ").";
                    raw["details"] = (pr.StdErr + "\r\n" + pr.StdOut).Trim();
                }
                return ConnectionTestResult.FromRaw(raw, p, TimeoutSec);
            }
            finally
            {
                if (tempDir != null)
                {
                    try { FileUtil.DeleteDirectory(tempDir); } catch (Exception) { }
                }
            }
        }
    }
}
