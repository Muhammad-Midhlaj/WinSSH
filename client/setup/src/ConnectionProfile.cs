// The saved connection (%LOCALAPPDATA%\WRAP\connection.json, no secrets in it) and the
// connection test: a fixed script (scripts/TestConnection.ps1) run by Windows PowerShell 5.1 (or
// by PowerShell 7 when Group Policy keeps 5.1 from loading the module), which imports the
// installed module, connects, reads the policy and disconnects. Values reach the script on its
// standard input, never on a command line.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace WrapSetup
{
    enum ConnectionMode { Direct, Relay }

    // The host fields of the connection page, for placing each problem under its own box.
    enum HostField { Address, Port, RelayAddress, RelayPort, RelayName, HostName }

    sealed class FieldProblem
    {
        public HostField Field;
        public string Message;
        public FieldProblem(HostField field, string message) { Field = field; Message = message; }
    }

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

        // UTF-8 with a BOM: Windows PowerShell 5.1 reads a file without one in the ANSI code
        // page, which would garble a trust folder under a profile like C:\Users\Jörg.
        public void Save(string path)
        {
            string dir = Path.GetDirectoryName(path);
            if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
            UTF8Encoding utf8 = new UTF8Encoding(true);
            byte[] bom = utf8.GetPreamble();
            byte[] body = utf8.GetBytes(Json.WriteIndented(ToJson()));
            byte[] all = new byte[bom.Length + body.Length];
            Buffer.BlockCopy(bom, 0, all, 0, bom.Length);
            Buffer.BlockCopy(body, 0, all, bom.Length, body.Length);
            FileUtil.WriteAllBytesAtomic(path, all);
        }

        static bool IsHostOrIp(string address)
        {
            return Uri.CheckHostName(address.Trim().Trim('[', ']')) != UriHostNameType.Unknown;
        }

        // Problems with the host fields, each with the field it belongs to, in the order the
        // page shows the fields; empty when valid.
        public List<FieldProblem> Problems()
        {
            List<FieldProblem> p = new List<FieldProblem>();
            if (Mode == ConnectionMode.Direct)
            {
                if (Address.Trim().Length == 0) p.Add(new FieldProblem(HostField.Address, "Enter the host's computer name or IP address."));
                else if (!IsHostOrIp(Address)) p.Add(new FieldProblem(HostField.Address, "\"" + Address.Trim() + "\" is not a valid computer name or IP address."));
                if (Port < 1 || Port > 65535) p.Add(new FieldProblem(HostField.Port, "The port must be a number from 1 to 65535."));
            }
            else
            {
                if (RelayAddress.Trim().Length == 0) p.Add(new FieldProblem(HostField.RelayAddress, "Enter the relay's computer name or IP address."));
                else if (!IsHostOrIp(RelayAddress)) p.Add(new FieldProblem(HostField.RelayAddress, "\"" + RelayAddress.Trim() + "\" is not a valid computer name or IP address."));
                if (RelayPort < 1 || RelayPort > 65535) p.Add(new FieldProblem(HostField.RelayPort, "The relay port must be a number from 1 to 65535."));
                if (!Names.IsValid(RelayName)) p.Add(new FieldProblem(HostField.RelayName, "Enter the relay's WRAP name (letters, digits, dot, dash and underscore), as in wrap://relay/<name>."));
            }
            if (!Names.IsValid(HostName)) p.Add(new FieldProblem(HostField.HostName, "Enter the host's WRAP name (letters, digits, dot, dash and underscore), as in wrap://host/<name>."));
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
        // An installed copy (per-user first, as in PSModulePath; both editions load the same
        // files), or the embedded module extracted to a temporary folder.
        public static string ManifestForTest(out string tempDir)
        {
            tempDir = null;
            foreach (InstallScope scope in new InstallScope[] { InstallScope.CurrentUser, InstallScope.AllUsers })
            {
                try
                {
                    InstallLayout l = InstallLayout.For(scope);
                    foreach (string root in l.ModuleRoots)
                    {
                        string psd1 = Path.Combine(Path.Combine(root, Product.Version), Product.ModuleName + ".psd1");
                        if (File.Exists(psd1)) return psd1;
                    }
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
        public string Allowed;        // success: what the policy allows, one item per line
        public string Details;        // raw messages for the Details box
        public string Kind;           // short machine-readable category, for diagnostics
        public string Host = "";
        public string Agent = "";

        // Stopped by the user: neither a success nor a failure.
        public bool Cancelled { get { return Kind == "cancelled"; } }

        static readonly Dictionary<string, string> VerbWords = new Dictionary<string, string>
        {
            { "execute", "run programs" },
            { "write_stdin", "send input to programs" },
            { "read_file", "read files" },
            { "write_file", "write files" },
            { "list_processes", "list processes" },
            { "kill_process", "stop processes" }
        };

        // The line the Finished page's checklist shows for a successful test.
        public string ChecklistText()
        {
            string who = Host.Length > 0 ? "connected to " + Host + (Agent.Length > 0 ? " as " + Agent : "") : Summary;
            return "Connection test passed: " + who + (string.IsNullOrEmpty(Allowed) ? "" : "\r\n" + Allowed);
        }

        // What the status line under "Test connection" shows.
        public string StatusText()
        {
            return Success && !string.IsNullOrEmpty(Allowed) ? Summary + "\r\n" + Allowed : Summary;
        }

        static string EditionName(Dictionary<string, object> raw)
        {
            return Json.Str(raw, "edition") == "Core" ? "PowerShell" : "Windows PowerShell";
        }

        public static ConnectionTestResult Cancel()
        {
            ConnectionTestResult r = new ConnectionTestResult();
            r.Kind = "cancelled";
            r.Summary = "The test was stopped.";
            r.Details = "";
            return r;
        }

        // Builds the friendly result from the script's raw JSON. Public so the diagnostics can
        // check the wording of every case.
        public static ConnectionTestResult FromRaw(Dictionary<string, object> raw, ConnectionProfile p, int timeoutSec)
        {
            if (Json.Bool(raw, "cancelled")) return Cancel();
            ConnectionTestResult r = new ConnectionTestResult();
            string message = Json.Str(raw, "message");
            r.Details = Json.Str(raw, "details");
            if (r.Details.Length == 0) r.Details = message;
            string psv = Json.Str(raw, "psVersion");
            string edition = EditionName(raw);
            if (psv.Length > 0) r.Details = edition + " " + psv + "\r\n" + r.Details;

            if (Json.Bool(raw, "ok"))
            {
                r.Success = true;
                r.Kind = "ok";
                r.Host = Json.Str(raw, "host");
                r.Agent = Json.Str(raw, "agent");
                if (r.Host.Length == 0) r.Host = p.HostUri;
                r.Summary = "Connected to " + r.Host + (r.Agent.Length > 0 ? " as " + r.Agent : "") + ".";
                List<string> words = new List<string>();
                foreach (string v in Json.StrList(raw, "verbs"))
                {
                    string w;
                    if (VerbWords.TryGetValue(v, out w)) words.Add(w);
                }
                // One line each and no full stop after a path, which would read as part of it.
                List<string> lines = new List<string>();
                lines.Add(words.Count == 0 ? "The host's policy allows nothing beyond connecting" : "Allowed: " + string.Join(", ", words.ToArray()));
                List<string> programs = new List<string>();
                foreach (string prog in Json.StrList(raw, "programs")) programs.Add(Path.GetFileName(prog));
                if (programs.Count > 0) lines.Add("Programs it may start: " + string.Join(", ", programs.ToArray()));
                List<string> read = Json.StrList(raw, "readRoots");
                List<string> write = Json.StrList(raw, "writeRoots");
                if (read.Count > 0) lines.Add("Folders it may read: " + string.Join("; ", read.ToArray()));
                if (write.Count > 0) lines.Add("Folders it may write to: " + string.Join("; ", write.ToArray()));
                r.Allowed = string.Join("\r\n", lines.ToArray());
                r.Details = "Connected" + (psv.Length > 0 ? " with " + edition + " " + psv : "") + ".\r\n" + r.Allowed;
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
                r.Details = (psv.Length > 0 ? edition + " " + psv + "\r\n" : "") + "The test stopped waiting after " + timeoutSec + " seconds at the " +
                    (stage.Length > 0 ? stage : "connect") + " step: the other side accepted no connection, or accepted it and never answered.";
                return r;
            }
            if (Json.Bool(raw, "noResult"))
            {
                r.Kind = "crash";
                r.Summary = edition + " stopped before the test finished" + (message.Length > 0 ? " (" + message + ")" : "") + ". Try the test again; Show details has what it printed.";
                return r;
            }
            if (stage == "import")
            {
                bool policy = type.IndexOf("PSSecurityException", StringComparison.Ordinal) >= 0 ||
                    Json.Str(raw, "errorId").StartsWith("UnauthorizedAccess", StringComparison.Ordinal);
                if (policy)
                {
                    r.Kind = "policy-blocked";
                    r.Summary = "Group Policy on this computer stops " + edition + " from loading WrapClient, so the connection cannot be tested with it. " +
                        "Install PowerShell 7 (for example: winget install Microsoft.PowerShell) and test again.";
                }
                else
                {
                    r.Kind = "module";
                    r.Summary = "Setup could not load the WrapClient module for the test. Repair WRAP Client and try again.";
                }
                return r;
            }
            if (stage == "input")
            {
                r.Kind = "internal";
                r.Summary = "The test could not start: " + (message.Length > 0 ? message : "no input") + ".";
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

    // A private key the test loaded from the .pfx into the user's key store, as the test script
    // reported it. The script deletes it itself; when it had to be killed, setup deletes it.
    static class TestKey
    {
        public static bool Delete(Dictionary<string, object> k, out string what)
        {
            what = null;
            if (k == null) return false;
            string kind = Json.Str(k, "kind");
            string provider = Json.Str(k, "provider");
            string name = Json.Str(k, "name");
            if (name.Length == 0 || provider.Length == 0) return false;
            what = kind + " key " + name;
            try
            {
                if (kind == "cng")
                {
                    CngProvider prov = new CngProvider(provider);
                    if (!CngKey.Exists(name, prov)) return false;
                    using (CngKey key = CngKey.Open(name, prov)) key.Delete();
                    return true;
                }
                if (kind == "capi")
                {
                    CspParameters cp = new CspParameters(Json.Int(k, "providerType", 24), provider, name);
                    cp.Flags = CspProviderFlags.UseExistingKey;
                    using (RSACryptoServiceProvider rsa = new RSACryptoServiceProvider(cp))
                    {
                        rsa.PersistKeyInCsp = false;
                        rsa.Clear();
                    }
                    return true;
                }
            }
            catch (CryptographicException) { }
            return false;
        }
    }

    static class ConnectionTester
    {
        // How long the script gives the connection, from the moment it starts connecting; it
        // stops itself then (so its clean-up runs) and reports a timeout.
        public const int TimeoutSec = 30;
        // Time for PowerShell to start and import the module, on top of TimeoutSec.
        const int StartupSec = 60;
        // How long a stopped test may take to end by itself before it is killed.
        public const int GraceMs = 10000;

        // The PowerShell that runs the test: Windows PowerShell 5.1 (every agent machine has
        // it), or PowerShell 7 when Group Policy keeps 5.1 from loading the module.
        public static string ChooseExe(PolicyInfo policy)
        {
            if (policy != null && policy.GroupPolicyBlocks)
            {
                string pwsh = PowerShellLocator.FindPwsh(true);
                if (pwsh != null) return pwsh;
            }
            return PowerShellLocator.WindowsPowerShell;
        }

        // `certificate` is a PFX path (with `password`) or a store thumbprint. `policy` may be
        // null (it is then read here).
        public static ConnectionTestResult Run(ConnectionProfile p, string certificate, string password, Func<bool> cancelled, PolicyInfo policy)
        {
            TestRun run = RunDetailed(p, certificate, password, cancelled, policy, GraceMs);
            return run.Result;
        }

        public sealed class TestRun
        {
            public ConnectionTestResult Result;
            public bool Killed;
            public string KeyReported;      // the temporary key the script loaded, if any
            public bool KeyDeletedBySetup;  // it was still there after the script ended
        }

        public static TestRun RunDetailed(ConnectionProfile p, string certificate, string password, Func<bool> cancelled,
            PolicyInfo policy, int graceMs)
        {
            TestRun run = new TestRun();
            if (policy == null) policy = ExecutionPolicy.Detect();
            string exe = ChooseExe(policy);
            string tempDir;
            string module = ModuleLocator.ManifestForTest(out tempDir);
            string eventName = @"Local\wrap-setup-test-" + Guid.NewGuid().ToString("N");
            try
            {
                using (EventWaitHandle stop = new EventWaitHandle(false, EventResetMode.ManualReset, eventName))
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
                    input["stopEvent"] = eventName;
                    string line = Convert.ToBase64String(Encoding.UTF8.GetBytes(Json.Write(input)));
                    string script = Embedded.ReadScriptForCommandLine("scripts/TestConnection.ps1");
                    ProcessResult pr = PowerShellLocator.RunScript(exe, script, line, (TimeoutSec + StartupSec) * 1000, cancelled,
                        delegate { stop.Set(); }, graceMs);
                    run.Killed = pr.Killed;

                    // The safety net for a killed script: its temporary key would stay in the
                    // user's key store with no certificate pointing to it.
                    Dictionary<string, object> key = ProcessRunner.LastTaggedJson(pr.StdOut, "WRAPKEY:");
                    if (key != null)
                    {
                        string what;
                        run.KeyDeletedBySetup = TestKey.Delete(key, out what);
                        run.KeyReported = what;
                    }

                    Dictionary<string, object> raw = ProcessRunner.LastTaggedJson(pr.StdOut, "WRAPRESULT:");
                    if (raw == null)
                    {
                        if (pr.Cancelled)
                        {
                            run.Result = ConnectionTestResult.Cancel();
                            return run;
                        }
                        // Ended (or was stopped) without a result: not a module problem.
                        raw = new Dictionary<string, object>();
                        raw["ok"] = false;
                        raw["noResult"] = true;
                        raw["edition"] = PowerShellLocator.IsWindowsPowerShell(exe) ? "Desktop" : "Core";
                        raw["message"] = pr.TimedOut
                            ? "it did not finish within " + (TimeoutSec + StartupSec) + " seconds"
                            : "exit code " + pr.ExitCode;
                        raw["details"] = (pr.StdErr + "\r\n" + pr.StdOut).Trim();
                    }
                    run.Result = ConnectionTestResult.FromRaw(raw, p, TimeoutSec);
                    return run;
                }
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
