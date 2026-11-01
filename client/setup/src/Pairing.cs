// Pairing with the host (PROTOCOL.md 5.10) from the connection page: a fixed script
// (scripts/Pair.ps1) runs Request-WrapEnrollment with the installed module, reports the pairing
// token on a tagged line while it waits for the administrator's approval, and ends with the
// thumbprint of the certificate it put in Cert:\CurrentUser\My. Values reach the script on its
// standard input, never on a command line; the token is shown and never written anywhere.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace WrapSetup
{
    sealed class PairingResult
    {
        public bool Success;
        public string Summary;        // one or two plain sentences
        public string Details;        // raw messages for the Details box
        public string Kind;           // short machine-readable category, for diagnostics
        public string Thumbprint = "";
        public string Principal = "";
        public DateTime NotAfter;     // local time

        public bool Cancelled { get { return Kind == "cancelled"; } }

        // Pairing runs over the host's own listen port only (PROTOCOL.md 5.10).
        public const string RelaySummary = "Pairing needs the host's own address: it does not work through a relay. " +
            "Agents that reach the host through a relay get a .pfx file from the administrator.";

        public static PairingResult Relay()
        {
            PairingResult r = new PairingResult();
            r.Kind = "relay";
            r.Summary = RelaySummary;
            r.Details = "";
            return r;
        }

        public static PairingResult Cancel()
        {
            PairingResult r = new PairingResult();
            r.Kind = "cancelled";
            r.Summary = "Pairing was stopped. Nothing was changed; the request on the host expires by itself.";
            r.Details = "";
            return r;
        }

        // Builds the friendly result from the script's raw JSON. `p` and `name` give the words
        // for the host and the agent.
        public static PairingResult FromRaw(Dictionary<string, object> raw, ConnectionProfile p, string name, int timeoutSec)
        {
            if (Json.Bool(raw, "cancelled")) return Cancel();
            PairingResult r = new PairingResult();
            string message = Json.Str(raw, "message");
            string code = Json.Str(raw, "code");
            string psv = Json.Str(raw, "psVersion");
            string edition = Json.Str(raw, "edition") == "Core" ? "PowerShell" : "Windows PowerShell";
            r.Details = Json.Str(raw, "details");
            if (r.Details.Length == 0) r.Details = message;
            if (psv.Length > 0) r.Details = edition + " " + psv + "\r\n" + r.Details;
            string agent = "wrap://agent/" + name;
            int minutes = Math.Max(1, timeoutSec / 60);

            if (Json.Bool(raw, "ok"))
            {
                r.Success = true;
                r.Kind = "ok";
                r.Thumbprint = Json.Str(raw, "thumbprint");
                r.Principal = Json.Str(raw, "principal");
                if (r.Principal.Length == 0) r.Principal = agent;
                DateTime utc;
                if (DateTime.TryParse(Json.Str(raw, "notAfter"), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out utc))
                    r.NotAfter = utc.ToLocalTime();
                r.Summary = "Paired as " + r.Principal + ". The certificate is in your certificate store" +
                    (r.NotAfter != DateTime.MinValue ? ", valid until " + Names.FormatDate(r.NotAfter) + " (" + Names.TimeLeft(r.NotAfter) + ")" : "") + ".";
                r.Details = "Paired" + (psv.Length > 0 ? " with " + edition + " " + psv : "") + " as " + r.Principal + "; certificate " + r.Thumbprint + ".";
                return r;
            }

            string stage = Json.Str(raw, "stage");
            if (Json.Bool(raw, "timedOut") || code == "timeout")
            {
                r.Kind = "timeout";
                r.Summary = "Nobody approved the pairing within " + minutes + " minutes, so the request was dropped. " +
                    "Pair again when the administrator of " + p.HostUri + " is ready to run wrapd pair approve.";
                return r;
            }
            if (Json.Bool(raw, "noResult"))
            {
                r.Kind = "crash";
                r.Summary = edition + " stopped before pairing finished" + (message.Length > 0 ? " (" + message + ")" : "") + ". Try again; Show details has what it printed.";
                return r;
            }
            switch (code)
            {
                case "policy_denied":
                    r.Kind = "denied";
                    r.Summary = "The administrator of " + p.HostUri + " denied this pairing request. Ask them about it, then pair again.";
                    return r;
                case "not_found":
                    r.Kind = "expired";
                    r.Summary = "The host no longer has this pairing request: it expired or was removed before it was approved. Pair again.";
                    return r;
                case "limit_exceeded":
                    r.Kind = "busy";
                    r.Summary = "The host has as many pairing requests waiting as it allows. Ask its administrator to approve or deny them, then pair again.";
                    return r;
                case "bad_request":
                    r.Kind = "rejected";
                    r.Summary = "The host rejected the pairing request" + (message.StartsWith("wrap: ") ? ": " + message.Substring(6) : ".") +
                        " Check the agent name (letters, digits, dot, dash and underscore).";
                    return r;
            }
            // The module names [enroll] when the host drops the certificate-less connection; an
            // aborted or reset connection before the token came back means the same.
            string socketError = Json.Str(raw, "socketError");
            bool droppedBeforeToken = code.Length == 0 && stage == "pair" && (socketError == "ConnectionAborted" || socketError == "ConnectionReset");
            if ((code == "auth_failed" && message.IndexOf("enrollment enabled", StringComparison.OrdinalIgnoreCase) >= 0) || droppedBeforeToken)
            {
                r.Kind = "disabled";
                r.Summary = "The host refused a connection without a certificate, so pairing is not enabled on it (its administrator turns it on with " +
                    "[enroll] enabled = true in wrapd.toml). If you have a .pfx file, choose that instead.";
                return r;
            }
            // Everything else (no answer, unknown address, wrong host name, untrusted host
            // certificate, module problems) reads as in the connection test.
            ConnectionTestResult t = ConnectionTestResult.FromRaw(raw, p, ConnectionTester.TimeoutSec);
            r.Kind = t.Kind;
            r.Summary = t.Summary.Replace("The connection test failed:", "Pairing failed:").Replace("the connection cannot be tested", "pairing cannot run")
                .Replace("The test could not start", "Pairing could not start").Replace("so the connection cannot be tested with it", "so pairing cannot run with it");
            if (stage == "waiting" && r.Kind == "network")
                r.Summary = "The connection to " + p.HostUri + " was lost while waiting for the approval. Check the network and pair again.";
            return r;
        }
    }

    static class PairingRunner
    {
        // How long the script waits for the approval: the host's default pending lifetime.
        public const int TimeoutSec = 900;
        // Time for PowerShell to start and import the module, on top of TimeoutSec.
        const int StartupSec = 60;
        // How long a stopped pairing may take to end by itself before it is killed.
        public const int GraceMs = 10000;
        public const int PollSeconds = 3;

        static readonly Regex TokenLine = new Regex(@"^\s*WRAPTOKEN:([A-Za-z0-9+/=]+)\s*$");

        // Runs the pairing; `onToken` receives the token to show as soon as the host accepted
        // the request (from a background thread).
        public static PairingResult Run(ConnectionProfile p, string name, Func<bool> cancelled, PolicyInfo policy, Action<string> onToken)
        {
            // Enrollment is listen-mode only: the relay path would dial the (hidden, possibly
            // stale) direct address instead of the way the connection really goes.
            if (p.Mode == ConnectionMode.Relay) return PairingResult.Relay();
            if (policy == null) policy = ExecutionPolicy.Detect();
            string exe = ConnectionTester.ChooseExe(policy);
            string tempDir;
            string module = ModuleLocator.ManifestForTest(out tempDir);
            string eventName = @"Local\wrap-setup-pair-" + Guid.NewGuid().ToString("N");
            try
            {
                using (EventWaitHandle stop = new EventWaitHandle(false, EventResetMode.ManualReset, eventName))
                {
                    Dictionary<string, object> input = new Dictionary<string, object>();
                    input["module"] = module;
                    input["target"] = ConnectionProfile.Endpoint(p.Address, p.Port);
                    input["hostUri"] = p.HostUri;
                    input["trustDir"] = p.TrustDir;
                    input["name"] = name;
                    input["timeoutSec"] = TimeoutSec;
                    input["pollSeconds"] = PollSeconds;
                    input["stopEvent"] = eventName;
                    string line = Convert.ToBase64String(Encoding.UTF8.GetBytes(Json.Write(input)));
                    string script = Embedded.ReadScriptForCommandLine("scripts/Pair.ps1");
                    ProcessResult pr = PowerShellLocator.RunScript(exe, script, line, (TimeoutSec + StartupSec) * 1000, cancelled,
                        delegate { stop.Set(); }, GraceMs, delegate(string l)
                        {
                            if (onToken == null) return;
                            Match m = TokenLine.Match(l);
                            if (!m.Success) return;
                            try
                            {
                                Dictionary<string, object> d = Json.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(m.Groups[1].Value)));
                                string token = Json.Str(d, "token");
                                if (token.Length > 0) onToken(token);
                            }
                            catch (Exception) { }
                        });

                    Dictionary<string, object> raw = ProcessRunner.LastTaggedJson(pr.StdOut, "WRAPRESULT:");
                    bool ok = raw != null && Json.Bool(raw, "ok");
                    if (!ok)
                    {
                        // A killed script leaves the key it created; the certificate never came.
                        Dictionary<string, object> key = ProcessRunner.LastTaggedJson(pr.StdOut, "WRAPKEY:");
                        if (key != null)
                        {
                            string what;
                            TestKey.Delete(key, out what);
                        }
                    }
                    if (raw == null)
                    {
                        if (pr.Cancelled) return PairingResult.Cancel();
                        raw = new Dictionary<string, object>();
                        raw["ok"] = false;
                        raw["noResult"] = true;
                        raw["edition"] = PowerShellLocator.IsWindowsPowerShell(exe) ? "Desktop" : "Core";
                        raw["message"] = pr.TimedOut
                            ? "it did not finish within " + (TimeoutSec + StartupSec) + " seconds"
                            : "exit code " + pr.ExitCode;
                        raw["details"] = (pr.StdErr + "\r\n" + pr.StdOut).Trim();
                    }
                    return PairingResult.FromRaw(raw, p, name, TimeoutSec);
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
