// The agent certificate (PFX) and the trust files (root.crt, hosts-ca.crt, relays-ca.crt):
// the same checks the WrapClient module makes before it opens a socket (PROTOCOL.md 5.9, 17.6),
// reusing the module's own compiled certificate code (WrapClient.Pki), plus importing the agent
// certificate into Cert:\CurrentUser\My and removing it again.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;

namespace WrapSetup
{
    enum CheckState { Empty, Ok, Warning, Error }

    static class Names
    {
        // PROTOCOL.md 5.2: the <name> of wrap://host|agent|relay/<name>.
        public static readonly Regex Name = new Regex(@"^[A-Za-z0-9._-]+$");

        public static bool IsValid(string name)
        {
            return !string.IsNullOrEmpty(name) && Name.IsMatch(name);
        }

        // The agent name pairing suggests: this computer's name in lower case, every run of
        // other characters a dash (as the module's Request-WrapEnrollment does by default).
        public static string DefaultAgentName()
        {
            string n;
            try { n = (Environment.MachineName ?? "").Trim().ToLowerInvariant(); }
            catch (Exception) { n = ""; }
            n = Regex.Replace(n, "[^a-z0-9._-]+", "-").Trim('-');
            if (n.Length > 64) n = n.Substring(0, 64);
            return n.Length > 0 ? n : "agent";
        }

        public static string FormatDate(DateTime local)
        {
            return local.ToString("d MMM yyyy, HH:mm", CultureInfo.CurrentCulture);
        }

        public static string TimeLeft(DateTime notAfterLocal)
        {
            TimeSpan left = notAfterLocal - DateTime.Now;
            if (left.TotalDays >= 2) return ((int)Math.Floor(left.TotalDays)).ToString(CultureInfo.CurrentCulture) + " days left";
            if (left.TotalDays >= 1) return "1 day left";
            if (left.TotalHours >= 1) return ((int)Math.Floor(left.TotalHours)).ToString(CultureInfo.CurrentCulture) + " hours left";
            return "less than an hour left";
        }
    }

    sealed class PfxCheck
    {
        public CheckState State;
        public string Message;
        public string AgentUri;
        public string Thumbprint;
        public DateTime NotAfter;      // local time
        public bool WrongPassword;     // the password box needs (another) password
        public bool NeedsPassword;     // no password typed yet for a protected file

        static PfxCheck Make(CheckState s, string message)
        {
            PfxCheck c = new PfxCheck();
            c.State = s;
            c.Message = message;
            return c;
        }

        public static PfxCheck Validate(string path, string password)
        {
            if (string.IsNullOrEmpty(path) || path.Trim().Length == 0)
                return Make(CheckState.Empty, "Choose the .pfx file you received from your WRAP administrator.");
            path = path.Trim().Trim('"');
            if (!File.Exists(path)) return Make(CheckState.Error, "This file does not exist.");

            X509Certificate2Collection all;
            try
            {
                // Ephemeral: checking a file must leave no key behind.
                all = Credentials.LoadPfx(path, password, X509KeyStorageFlags.EphemeralKeySet);
            }
            catch (CryptographicException e)
            {
                if (Credentials.IsWrongPassword(e))
                {
                    // No password yet is the normal next step, not a mistake.
                    bool none = string.IsNullOrEmpty(password);
                    PfxCheck c = none
                        ? Make(CheckState.Empty, "This file is protected by a password: type it in the Password box.")
                        : Make(CheckState.Error, "The password is not correct for this file.");
                    c.WrongPassword = true;
                    c.NeedsPassword = none;
                    return c;
                }
                return Make(CheckState.Error, "This is not a certificate file setup can read (.pfx or .p12): " + e.Message.Trim());
            }
            try
            {
                return Inspect(all);
            }
            finally
            {
                foreach (X509Certificate2 c in all) c.Reset();
            }
        }

        static PfxCheck Inspect(X509Certificate2Collection all)
        {
            X509Certificate2 leaf = Credentials.PickAgent(all);
            if (leaf == null)
            {
                bool anyKey = false;
                foreach (X509Certificate2 c in all) if (c.HasPrivateKey) anyKey = true;
                if (!anyKey) return Make(CheckState.Error, "This file holds no private key. You need the .pfx that includes the key, not only the certificate.");
                string uri = null;
                foreach (X509Certificate2 c in all) if (c.HasPrivateKey) uri = WrapClient.Pki.SanUri(c);
                if (uri == null) return Make(CheckState.Error, "This is not a WRAP agent certificate: it has no single wrap:// name.");
                return Make(CheckState.Error, "This certificate is for " + uri + ", not for an agent (wrap://agent/<name>).");
            }
            return Describe(leaf);
        }

        // The status shown for an agent certificate, from a file or from the store.
        public static PfxCheck Describe(X509Certificate2 leaf)
        {
            PfxCheck r = new PfxCheck();
            r.AgentUri = WrapClient.Pki.SanUri(leaf);
            r.Thumbprint = leaf.Thumbprint;
            r.NotAfter = leaf.NotAfter;
            DateTime now = DateTime.Now;
            if (now < leaf.NotBefore)
            {
                r.State = CheckState.Error;
                r.Message = r.AgentUri + " is not valid until " + Names.FormatDate(leaf.NotBefore) + ". Check this computer's date and time.";
                return r;
            }
            if (now > leaf.NotAfter)
            {
                r.State = CheckState.Error;
                r.Message = r.AgentUri + " expired on " + Names.FormatDate(leaf.NotAfter) + ". Ask your WRAP administrator for a new certificate.";
                return r;
            }
            if (!Credentials.AllowsClientAuth(leaf))
            {
                r.State = CheckState.Error;
                r.Message = r.AgentUri + " is not issued for client authentication, so hosts will refuse it.";
                return r;
            }
            r.State = (leaf.NotAfter - now).TotalHours < 24 ? CheckState.Warning : CheckState.Ok;
            r.Message = r.AgentUri + " - valid until " + Names.FormatDate(leaf.NotAfter) + " (" + Names.TimeLeft(leaf.NotAfter) + ")";
            return r;
        }
    }

    sealed class TrustCheck
    {
        public CheckState State;
        public string Message;
        public bool HasRelays;

        static TrustCheck Make(CheckState s, string message)
        {
            TrustCheck t = new TrustCheck();
            t.State = s;
            t.Message = message;
            return t;
        }

        static readonly Regex PemBlock = new Regex("-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", RegexOptions.Singleline);

        // Exactly one PEM certificate per file, like the module (17.6).
        static X509Certificate2 LoadSingle(string path, out string problem)
        {
            problem = null;
            string text;
            try { text = File.ReadAllText(path); }
            catch (Exception e) { problem = Path.GetFileName(path) + " cannot be read: " + e.Message; return null; }
            MatchCollection m = PemBlock.Matches(text);
            if (m.Count != 1)
            {
                problem = m.Count == 0
                    ? Path.GetFileName(path) + " holds no PEM certificate (-----BEGIN CERTIFICATE-----)."
                    : Path.GetFileName(path) + " holds " + m.Count + " certificates; it must hold exactly one.";
                return null;
            }
            try
            {
                byte[] der = Convert.FromBase64String(Regex.Replace(m[0].Groups[1].Value, @"\s", ""));
                return new X509Certificate2(der);
            }
            catch (Exception)
            {
                problem = Path.GetFileName(path) + " is not a valid PEM certificate.";
                return null;
            }
        }

        public static TrustCheck Validate(string dir, bool requireRelay)
        {
            if (string.IsNullOrEmpty(dir) || dir.Trim().Length == 0)
                return Make(CheckState.Empty, "Choose the folder with root.crt and hosts-ca.crt from your WRAP administrator.");
            dir = dir.Trim().Trim('"');
            if (!Directory.Exists(dir)) return Make(CheckState.Error, "This folder does not exist.");
            string root = Path.Combine(dir, "root.crt");
            string hosts = Path.Combine(dir, "hosts-ca.crt");
            string relays = Path.Combine(dir, "relays-ca.crt");
            if (!File.Exists(root) || !File.Exists(hosts))
            {
                string missing = !File.Exists(root) && !File.Exists(hosts) ? "root.crt and hosts-ca.crt are" : (!File.Exists(root) ? "root.crt is" : "hosts-ca.crt is");
                string hint = File.Exists(Path.Combine(Path.Combine(dir, "trust"), "root.crt")) ? " Choose the \"trust\" folder inside it." : "";
                return Make(CheckState.Error, missing + " missing from this folder." + hint);
            }
            bool hasRelays = File.Exists(relays);
            if (requireRelay && !hasRelays)
                return Make(CheckState.Error, "relays-ca.crt is missing from this folder; it is needed to connect through a relay.");

            string problem;
            X509Certificate2 rootCert = LoadSingle(root, out problem);
            if (rootCert == null) return Make(CheckState.Error, problem);
            X509Certificate2 hostsCert = LoadSingle(hosts, out problem);
            if (hostsCert == null) return Make(CheckState.Error, problem);
            X509Certificate2 relaysCert = null;
            if (hasRelays)
            {
                relaysCert = LoadSingle(relays, out problem);
                if (relaysCert == null) return Make(CheckState.Error, problem);
            }
            DateTime now = DateTime.Now;
            foreach (KeyValuePair<string, X509Certificate2> kv in new KeyValuePair<string, X509Certificate2>[] {
                new KeyValuePair<string, X509Certificate2>("root.crt", rootCert),
                new KeyValuePair<string, X509Certificate2>("hosts-ca.crt", hostsCert),
                new KeyValuePair<string, X509Certificate2>("relays-ca.crt", relaysCert) })
            {
                if (kv.Value == null) continue;
                if (now > kv.Value.NotAfter) return Make(CheckState.Error, kv.Key + " expired on " + Names.FormatDate(kv.Value.NotAfter) + ".");
                if (now < kv.Value.NotBefore) return Make(CheckState.Error, kv.Key + " is not valid until " + Names.FormatDate(kv.Value.NotBefore) + ".");
            }
            // The module's own chain check: the intermediate must chain to this root (17.6).
            if (!WrapClient.Pki.IssuedBy(hostsCert, rootCert))
                return Make(CheckState.Error, "hosts-ca.crt was not issued by root.crt. The files probably come from different WRAP installations.");
            if (relaysCert != null && !WrapClient.Pki.IssuedBy(relaysCert, rootCert))
                return Make(CheckState.Error, "relays-ca.crt was not issued by root.crt. The files probably come from different WRAP installations.");

            TrustCheck ok = Make(CheckState.Ok, "root.crt (" + rootCert.GetNameInfo(X509NameType.SimpleName, false) + "), hosts-ca.crt" +
                (hasRelays ? " and relays-ca.crt are valid" : " are valid"));
            ok.HasRelays = hasRelays;
            if (File.Exists(Path.Combine(dir, "agents-ca.crt")))
                ok.Message += ". agents-ca.crt is not needed here and will not be copied";
            return ok;
        }

        // Copies the trust files into `target` (the per-user trust folder).
        public static void CopyTo(string source, string target)
        {
            if (FileUtil.SamePath(source, target)) return;
            Directory.CreateDirectory(target);
            foreach (string f in new string[] { "root.crt", "hosts-ca.crt", "relays-ca.crt" })
            {
                string from = Path.Combine(source, f);
                string to = Path.Combine(target, f);
                if (File.Exists(from)) FileUtil.CopyContent(from, to);
                else FileUtil.DeleteFile(to);
            }
        }
    }

    static class Credentials
    {
        public const string FriendlyNamePrefix = "WRAP agent ";
        const string ClientAuth = "1.3.6.1.5.5.7.3.2";

        public static bool IsWrongPassword(CryptographicException e)
        {
            // ERROR_INVALID_PASSWORD (0x80070056)
            return (Marshal.GetHRForException(e) & 0xFFFF) == 0x56 || e.HResult == unchecked((int)0x80070056);
        }

        public static X509Certificate2Collection LoadPfx(string path, string password, X509KeyStorageFlags flags)
        {
            X509Certificate2Collection all = new X509Certificate2Collection();
            try
            {
                all.Import(path, password ?? "", flags);
            }
            catch (CryptographicException)
            {
                // A PFX made without a password may be encrypted with an empty or a NULL one.
                if (!string.IsNullOrEmpty(password)) throw;
                all = new X509Certificate2Collection();
                all.Import(path, null, flags);
            }
            return all;
        }

        public static bool IsAgent(X509Certificate2 c)
        {
            string uri = WrapClient.Pki.SanUri(c);
            return uri != null && uri.StartsWith("wrap://agent/", StringComparison.Ordinal) &&
                Names.IsValid(uri.Substring("wrap://agent/".Length));
        }

        public static X509Certificate2 PickAgent(X509Certificate2Collection all)
        {
            foreach (X509Certificate2 c in all) if (c.HasPrivateKey && IsAgent(c)) return c;
            return null;
        }

        public static bool AllowsClientAuth(X509Certificate2 c)
        {
            foreach (X509Extension ext in c.Extensions)
            {
                X509EnhancedKeyUsageExtension eku = ext as X509EnhancedKeyUsageExtension;
                if (eku == null) continue;
                foreach (Oid o in eku.EnhancedKeyUsages) if (o.Value == ClientAuth) return true;
                return false;
            }
            return true;   // no EKU extension: any use
        }

        // Imports the agent certificate into Cert:\CurrentUser\My with a persisted, non-exportable
        // key, and removes the WRAP certificate it replaces. Returns the new thumbprint.
        public static string Import(string path, string password, string replaceThumbprint)
        {
            X509Certificate2Collection all = LoadPfx(path.Trim().Trim('"'), password,
                X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.PersistKeySet);
            X509Certificate2 leaf = PickAgent(all);
            // Keys of anything else in the file were persisted by the import: drop them.
            foreach (X509Certificate2 c in all)
            {
                if (!ReferenceEquals(c, leaf) && c.HasPrivateKey) DeletePrivateKey(c);
            }
            if (leaf == null) throw new SetupException("The file holds no WRAP agent certificate with its key.");
            string uri = WrapClient.Pki.SanUri(leaf);
            X509Store store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadWrite);
            try
            {
                // The same certificate imported before: replace it, key included.
                foreach (X509Certificate2 old in store.Certificates.Find(X509FindType.FindByThumbprint, leaf.Thumbprint, false))
                {
                    DeletePrivateKey(old);
                    store.Remove(old);
                }
                leaf.FriendlyName = FriendlyNamePrefix + uri;
                store.Add(leaf);
                // The certificate this one replaces, and older imports of the same agent.
                foreach (X509Certificate2 c in store.Certificates)
                {
                    if (string.Equals(c.Thumbprint, leaf.Thumbprint, StringComparison.OrdinalIgnoreCase)) continue;
                    if (!IsAgent(c)) continue;
                    bool replaced = !string.IsNullOrEmpty(replaceThumbprint) &&
                        string.Equals(c.Thumbprint, replaceThumbprint, StringComparison.OrdinalIgnoreCase);
                    bool sameAgent = (c.FriendlyName ?? "").StartsWith(FriendlyNamePrefix, StringComparison.Ordinal) &&
                        WrapClient.Pki.SanUri(c) == uri;
                    if (replaced || sameAgent)
                    {
                        DeletePrivateKey(c);
                        store.Remove(c);
                    }
                }
            }
            finally
            {
                store.Close();
            }
            return leaf.Thumbprint;
        }

        // The WRAP agent certificate with this thumbprint in Cert:\CurrentUser\My, or null.
        public static X509Certificate2 FindInStore(string thumbprint)
        {
            if (string.IsNullOrEmpty(thumbprint)) return null;
            X509Store store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadOnly);
            try
            {
                foreach (X509Certificate2 c in store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false))
                {
                    if (IsAgent(c)) return c;
                }
            }
            finally
            {
                store.Close();
            }
            return null;
        }

        // The wrap:// names of the WRAP agent certificates an uninstall would remove.
        public static List<string> ListWrapCertificates(string savedThumbprint)
        {
            List<string> found = new List<string>();
            X509Store store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadOnly);
            try
            {
                foreach (X509Certificate2 c in store.Certificates)
                {
                    if (!IsAgent(c)) continue;
                    bool ours = (c.FriendlyName ?? "").StartsWith(FriendlyNamePrefix, StringComparison.Ordinal);
                    bool saved = !string.IsNullOrEmpty(savedThumbprint) &&
                        string.Equals(c.Thumbprint, savedThumbprint, StringComparison.OrdinalIgnoreCase);
                    if (ours || saved) found.Add(WrapClient.Pki.SanUri(c));
                }
            }
            finally
            {
                store.Close();
            }
            return found;
        }

        // Removes one WRAP agent certificate (and its key) a new one replaces; anything that is
        // not an agent certificate is left alone.
        public static void RemoveByThumbprint(string thumbprint)
        {
            if (string.IsNullOrEmpty(thumbprint)) return;
            X509Store store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadWrite);
            try
            {
                foreach (X509Certificate2 c in store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false))
                {
                    if (!IsAgent(c)) continue;
                    DeletePrivateKey(c);
                    store.Remove(c);
                }
            }
            catch (Exception) { }
            finally
            {
                store.Close();
            }
        }

        // Removes every WRAP agent certificate setup imported (by friendly name) and the one the
        // saved connection names; returns their wrap:// names.
        public static List<string> RemoveWrapCertificates(string savedThumbprint)
        {
            List<string> removed = new List<string>();
            X509Store store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadWrite);
            try
            {
                foreach (X509Certificate2 c in store.Certificates)
                {
                    if (!IsAgent(c)) continue;
                    bool ours = (c.FriendlyName ?? "").StartsWith(FriendlyNamePrefix, StringComparison.Ordinal);
                    bool saved = !string.IsNullOrEmpty(savedThumbprint) &&
                        string.Equals(c.Thumbprint, savedThumbprint, StringComparison.OrdinalIgnoreCase);
                    if (!ours && !saved) continue;
                    DeletePrivateKey(c);
                    store.Remove(c);
                    removed.Add(WrapClient.Pki.SanUri(c));
                }
            }
            finally
            {
                store.Close();
            }
            return removed;
        }

        // Deletes the persisted private key (CNG or CAPI) so no orphaned key file stays behind.
        public static void DeletePrivateKey(X509Certificate2 c)
        {
            if (!c.HasPrivateKey) return;
            try
            {
                ECDsa ec = c.GetECDsaPrivateKey();
                ECDsaCng ecng = ec as ECDsaCng;
                if (ecng != null) { ecng.Key.Delete(); return; }
            }
            catch (Exception) { }
            try
            {
                RSA rsa = c.GetRSAPrivateKey();
                RSACng rcng = rsa as RSACng;
                if (rcng != null) { rcng.Key.Delete(); return; }
                RSACryptoServiceProvider csp = rsa as RSACryptoServiceProvider;
                if (csp != null)
                {
                    csp.PersistKeyInCsp = false;
                    csp.Clear();
                }
            }
            catch (Exception) { }
        }
    }
}
