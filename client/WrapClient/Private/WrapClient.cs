// Compiled helpers of the WrapClient module (PROTOCOL.md 5.6, 17.2, 17.4), loaded once per
// process with Add-Type. Written in C# 5 so Windows PowerShell 5.1's compiler accepts it.
//
// The TLS callbacks live here rather than in scriptblocks: a scriptblock delegate needs a
// PowerShell runspace on the calling thread, and a GetNewClosure() scriptblock runs in a
// dynamic module that cannot see the module's private functions. A compiled callback works on
// any thread and holds its own immutable copy of the per-connection configuration (5.6).
using System;
using System.Collections.Generic;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;

namespace WrapClient
{
    // --- Typed exceptions (17.4) -----------------------------------------------------------
    public class WrapException : Exception
    {
        public string Code { get; private set; }
        public bool Retryable { get; private set; }
        public long PartialLength { get; set; }
        public WrapException(string message, string code) : this(message, code, false) { }
        public WrapException(string message, string code, bool retryable) : base(message)
        {
            Code = code; Retryable = retryable; PartialLength = -1;
        }
    }
    // busy, limit_exceeded, timeout, shutting_down, resume_failed (and a lost connection)
    public class WrapRetryableException : WrapException
    {
        public WrapRetryableException(string message, string code) : base(message, code, true) { }
    }
    // unknown_outcome, id_too_old: never auto-retried
    public class WrapOutcomeUnknownException : WrapException
    {
        public WrapOutcomeUnknownException(string message, string code) : base(message, code, false) { }
    }
    // id_conflict: one catch of WrapOutcomeUnknownException covers all three
    public class WrapIdConflictException : WrapOutcomeUnknownException
    {
        public WrapIdConflictException(string message, string code) : base(message, code) { }
    }
    // id_in_future
    public class WrapClockException : WrapException
    {
        public WrapClockException(string message, string code) : base(message, code, false) { }
    }
    // policy_denied, path_denied
    public class WrapPolicyException : WrapException
    {
        public WrapPolicyException(string message, string code) : base(message, code, false) { }
    }
    public class WrapNotFoundException : WrapException
    {
        public WrapNotFoundException(string message, string code) : base(message, code, false) { }
    }
    public class WrapExistsException : WrapException
    {
        public WrapExistsException(string message, string code) : base(message, code, false) { }
    }
    // auth_failed, auth_clock, revoked, unsupported_version
    public class WrapAuthException : WrapException
    {
        public WrapAuthException(string message, string code) : base(message, code, false) { }
    }
    // elevation_required, elevation_unavailable
    public class WrapElevationException : WrapException
    {
        public WrapElevationException(string message, string code) : base(message, code, false) { }
    }
    // quota_exceeded, out_of_order, stale_target, cancelled, bad_request, frame_error, internal,
    // superseded, hash_mismatch and any code this version does not know
    public class WrapProtocolException : WrapException
    {
        public WrapProtocolException(string message, string code) : base(message, code, false) { }
    }
    // evt goodbye superseded on a connection this client did not itself replace
    public class WrapTakeoverException : WrapException
    {
        public WrapTakeoverException(string message, string code) : base(message, code, false) { }
    }
    // evt goodbye policy / revoked / limit: the session is unusable
    public class WrapSessionClosedException : WrapException
    {
        public WrapSessionClosedException(string message, string code) : base(message, code, false) { }
    }

    // --- Reader thread (17.8) --------------------------------------------------------------
    // Runs the reader pipeline on a background thread, so a reader never keeps the process
    // alive by itself (the runspace must be opened with PSThreadOptions.UseCurrentThread).
    //
    // It also remembers each reader's socket and the runspace that opened it. Exiting
    // PowerShell closes the reader runspaces and waits for their pipelines, and a reader blocked
    // in Read only returns when the read times out (3 heartbeat intervals, a minute by default),
    // so a script that ended without Disconnect-WrapSession took a minute to exit. The module's
    // PowerShell.Exiting handler calls CloseAll for its own runspace, which ends those reads at
    // once and leaves other runspaces' sessions alone.
    //
    // The setup wizard (client\setup) compiles this file for its certificate checks without
    // System.Management.Automation; it defines WRAPCLIENT_SETUP to leave this class out.
#if !WRAPCLIENT_SETUP
    public static class ReaderThread
    {
        static readonly object Gate = new object();
        static readonly Dictionary<System.Net.Sockets.Socket, Guid> Open = new Dictionary<System.Net.Sockets.Socket, Guid>();

        public static Thread Start(System.Management.Automation.PowerShell ps)
        {
            Thread t = new Thread(delegate ()
            {
                try { ps.Invoke(); }
                catch (Exception) { }  // the loop reports its own end through the queue
            });
            t.IsBackground = true;
            t.Name = "WrapClient reader";
            t.Start();
            return t;
        }

        public static void Track(System.Net.Sockets.Socket socket, Guid runspace)
        {
            if (socket == null) return;
            lock (Gate) { Open[socket] = runspace; }
        }

        public static void Untrack(System.Net.Sockets.Socket socket)
        {
            if (socket == null) return;
            lock (Gate) { Open.Remove(socket); }
        }

        public static int CloseAll(Guid runspace)
        {
            List<System.Net.Sockets.Socket> mine = new List<System.Net.Sockets.Socket>();
            lock (Gate)
            {
                foreach (KeyValuePair<System.Net.Sockets.Socket, Guid> kv in Open)
                    if (kv.Value == runspace) mine.Add(kv.Key);
                foreach (System.Net.Sockets.Socket s in mine) Open.Remove(s);
            }
            foreach (System.Net.Sockets.Socket s in mine)
            {
                try { s.Close(); } catch (Exception) { }
            }
            return mine.Count;
        }
    }
#endif

    // --- Certificates (5.4, 5.6) -----------------------------------------------------------
    public static class Pki
    {
        public const string ServerAuth = "1.3.6.1.5.5.7.3.1";

        // Lowercase hex SHA-256 of the DER encoding (5.4); not the SHA-1 thumbprint.
        public static string Fingerprint(X509Certificate2 cert)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] h = sha.ComputeHash(cert.RawData);
                StringBuilder sb = new StringBuilder(64);
                foreach (byte b in h) sb.Append(b.ToString("x2"));
                return sb.ToString();
            }
        }

        // Lowercase hex SHA-256 of the certificate's SubjectPublicKeyInfo (5.12): the fingerprint
        // of the key, whatever certificate carries it. Null when the DER cannot be walked.
        public static string KeyFingerprint(X509Certificate2 cert)
        {
            byte[] der = cert.RawData;
            int p = 0;
            // Certificate ::= SEQUENCE { tbsCertificate ::= SEQUENCE { [0] version, serial,
            // signature, issuer, validity, subject, subjectPublicKeyInfo, ... } ... }
            for (int depth = 0; depth < 2; depth++)
            {
                if (p >= der.Length || der[p++] != 0x30) return null;
                if (DerLength(der, ref p) < 0) return null;
            }
            int skip = p < der.Length && der[p] == 0xA0 ? 6 : 5;
            for (int i = 0; ; i++)
            {
                int start = p;
                if (p >= der.Length) return null;
                byte tag = der[p++];
                int len = DerLength(der, ref p);
                if (len < 0 || p + len > der.Length) return null;
                p += len;
                if (i < skip) continue;
                if (tag != 0x30) return null;
                using (SHA256 sha = SHA256.Create())
                {
                    StringBuilder sb = new StringBuilder(64);
                    foreach (byte b in sha.ComputeHash(der, start, p - start)) sb.Append(b.ToString("x2"));
                    return sb.ToString();
                }
            }
        }

        public static bool HasEku(X509Certificate2 cert, string oid)
        {
            foreach (X509Extension ext in cert.Extensions)
            {
                X509EnhancedKeyUsageExtension eku = ext as X509EnhancedKeyUsageExtension;
                if (eku == null) continue;
                foreach (Oid o in eku.EnhancedKeyUsages) if (o.Value == oid) return true;
            }
            return false;
        }

        // The single wrap:// URI of the subjectAltName, or null when there is none or more than
        // one. .NET Framework has no typed URI-SAN accessor and Format() is locale-dependent, so
        // the DER is parsed: SEQUENCE OF GeneralName, uniformResourceIdentifier = [6] (0x86).
        public static string SanUri(X509Certificate2 cert)
        {
            foreach (X509Extension ext in cert.Extensions)
            {
                if (ext.Oid == null || ext.Oid.Value != "2.5.29.17") continue;
                byte[] der = ext.RawData;
                int p = 0;
                if (der.Length < 2 || der[p++] != 0x30) return null;
                int len = DerLength(der, ref p);
                int end = Math.Min(der.Length, p + len);
                List<string> found = new List<string>();
                while (p < end)
                {
                    byte tag = der[p++];
                    int l = DerLength(der, ref p);
                    if (l < 0 || p + l > end) return null;
                    if (tag == 0x86)
                    {
                        string uri = Encoding.ASCII.GetString(der, p, l);
                        if (uri.StartsWith("wrap://", StringComparison.Ordinal)) found.Add(uri);
                    }
                    p += l;
                }
                return found.Count == 1 ? found[0] : null;
            }
            return null;
        }

        static int DerLength(byte[] der, ref int p)
        {
            if (p >= der.Length) return -1;
            int b = der[p++];
            if (b < 0x80) return b;
            int n = b & 0x7f;
            if (n > 3) return -1;
            int v = 0;
            for (int i = 0; i < n; i++)
            {
                if (p >= der.Length) return -1;
                v = (v << 8) | der[p++];
            }
            return v;
        }

        // The chain build of 5.6: Root supplied in the ExtraStore, no revocation fetch, statuses
        // NoError/UntrustedRoot only, exactly `elements` elements, the last one being RootFp.
        public static X509ChainElementCollection BuildChain(X509Certificate2 cert,
            X509Certificate2[] extra, string rootFp, int elements)
        {
            X509Chain c = new X509Chain();
            c.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            c.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
            c.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromMilliseconds(1);
            foreach (X509Certificate2 x in extra) c.ChainPolicy.ExtraStore.Add(x);
            c.Build(cert);   // the return value is ignored: the status list decides
            foreach (X509ChainStatus s in c.ChainStatus)
            {
                if (s.Status != X509ChainStatusFlags.NoError && s.Status != X509ChainStatusFlags.UntrustedRoot)
                    return null;
            }
            if (c.ChainElements.Count != elements) return null;
            if (Fingerprint(c.ChainElements[elements - 1].Certificate) != rootFp) return null;
            return c.ChainElements;
        }

        // 17.6: an intermediate is accepted only if it is issued by the Root.
        public static bool IssuedBy(X509Certificate2 intermediate, X509Certificate2 root)
        {
            return BuildChain(intermediate, new X509Certificate2[] { root }, Fingerprint(root), 2) != null;
        }
    }

    // The per-connection RemoteCertificateValidationCallback of 5.6. One instance per
    // connection; its configuration is copied at construction and never changes.
    public sealed class PeerValidator
    {
        readonly X509Certificate2[] trustChain;
        readonly string rootFp;
        readonly string issuerFp;
        readonly string expectedUri;
        readonly string[] pins;

        // 5.12: with an access file the host is recognised by its key alone, and the chain, its
        // issuer and its dates do not count. Null: the certificate recipe of 5.6.
        public string HostKey { get; set; }

        // The reason of the last rejection, for the caller's error message.
        public string LastFailure { get; private set; }

        public PeerValidator(X509Certificate2[] trustChain, string rootFp, string issuerFp,
            string expectedUri, string[] pins)
        {
            this.trustChain = (X509Certificate2[])trustChain.Clone();
            this.rootFp = rootFp;
            this.issuerFp = issuerFp;
            this.expectedUri = expectedUri;
            this.pins = pins == null ? new string[0] : (string[])pins.Clone();
        }

        public RemoteCertificateValidationCallback Callback
        {
            get { return new RemoteCertificateValidationCallback(Validate); }
        }

        bool Fail(string why) { LastFailure = why; return false; }

        // The agent has no DNS name to check, so the name-mismatch and chain-error flags .NET
        // reports are expected; everything that matters is checked here instead.
        public bool Validate(object sender, X509Certificate certificate, X509Chain chain,
            SslPolicyErrors errors)
        {
            try
            {
                if (certificate == null || (errors & SslPolicyErrors.RemoteCertificateNotAvailable) != 0)
                    return Fail("no peer certificate");
                X509Certificate2 leaf = new X509Certificate2(certificate);
                if (HostKey != null)
                {
                    string key = Pki.KeyFingerprint(leaf);
                    if (key == null || !string.Equals(key, HostKey, StringComparison.Ordinal))
                        return Fail("the host's key is " + (key ?? "unreadable") + ", not " + HostKey
                            + ": this is another machine, or the host was set up again with a new key");
                    if (!string.Equals(Pki.SanUri(leaf), expectedUri, StringComparison.Ordinal))
                        return Fail("the host does not name itself " + expectedUri);
                    LastFailure = null;
                    return true;
                }
                X509ChainElementCollection el = Pki.BuildChain(leaf, trustChain, rootFp, 3);
                if (el == null) return Fail("the peer certificate does not chain to the configured root through exactly one class intermediate");
                if (Pki.Fingerprint(el[1].Certificate) != issuerFp)
                    return Fail("the peer certificate was issued by the wrong class intermediate");
                if (!Pki.HasEku(leaf, Pki.ServerAuth)) return Fail("the peer certificate lacks the serverAuth EKU");
                string uri = Pki.SanUri(leaf);
                if (uri == null || !string.Equals(uri, expectedUri, StringComparison.Ordinal))
                    return Fail("the peer certificate names " + (uri ?? "no wrap:// URI") + ", expected " + expectedUri);
                if (pins.Length > 0 && Array.IndexOf(pins, Pki.Fingerprint(leaf)) < 0)
                    return Fail("the peer certificate fingerprint is not pinned");
                LastFailure = null;
                return true;
            }
            catch (Exception e)
            {
                return Fail("validation failed: " + e.Message);
            }
        }
    }

    // --- JSON (7.5, 17.1 rule 6) ----------------------------------------------------------
    // The envelope parser. ConvertFrom-Json differs between the editions in exactly the ways
    // 7.5 lists: numbers come back as Int32/Int64/Decimal on 5.1 and Int64/BigInteger on 7, and
    // PowerShell 7 before 7.5 (no -DateKind) turns any string that looks like a timestamp into
    // a [datetime], whose original text cannot be recovered. This parser gives both editions the
    // same result: objects as ordinal Hashtables, arrays as object[], strings as strings,
    // integers as Int64 (UInt64 above Int64.MaxValue), other numbers as Double.
    public static class Json
    {
        public const int MaxDepth = 64;

        public static object Parse(string text)
        {
            int p = 0;
            object v = Value(text, ref p, 0);
            Ws(text, ref p);
            if (p != text.Length) throw Error(text, p, "trailing characters");
            return v;
        }

        static FormatException Error(string s, int p, string what)
        {
            return new FormatException("wrap: malformed JSON at offset " + p + ": " + what);
        }

        static void Ws(string s, ref int p)
        {
            while (p < s.Length && (s[p] == ' ' || s[p] == '\t' || s[p] == '\r' || s[p] == '\n')) p++;
        }

        static object Value(string s, ref int p, int depth)
        {
            if (depth > MaxDepth) throw Error(s, p, "nesting too deep");
            Ws(s, ref p);
            if (p >= s.Length) throw Error(s, p, "unexpected end");
            char c = s[p];
            if (c == '{')
            {
                System.Collections.Hashtable h = new System.Collections.Hashtable(StringComparer.Ordinal);
                p++; Ws(s, ref p);
                if (p < s.Length && s[p] == '}') { p++; return h; }
                while (true)
                {
                    Ws(s, ref p);
                    if (p >= s.Length || s[p] != '"') throw Error(s, p, "expected a key");
                    string key = Str(s, ref p);
                    Ws(s, ref p);
                    if (p >= s.Length || s[p] != ':') throw Error(s, p, "expected ':'");
                    p++;
                    h[key] = Value(s, ref p, depth + 1);
                    Ws(s, ref p);
                    if (p < s.Length && s[p] == ',') { p++; continue; }
                    if (p < s.Length && s[p] == '}') { p++; return h; }
                    throw Error(s, p, "expected ',' or '}'");
                }
            }
            if (c == '[')
            {
                List<object> a = new List<object>();
                p++; Ws(s, ref p);
                if (p < s.Length && s[p] == ']') { p++; return a.ToArray(); }
                while (true)
                {
                    a.Add(Value(s, ref p, depth + 1));
                    Ws(s, ref p);
                    if (p < s.Length && s[p] == ',') { p++; continue; }
                    if (p < s.Length && s[p] == ']') { p++; return a.ToArray(); }
                    throw Error(s, p, "expected ',' or ']'");
                }
            }
            if (c == '"') return Str(s, ref p);
            if (Lit(s, ref p, "true")) return true;
            if (Lit(s, ref p, "false")) return false;
            if (Lit(s, ref p, "null")) return null;
            return Num(s, ref p);
        }

        static bool Lit(string s, ref int p, string lit)
        {
            if (string.CompareOrdinal(s, p, lit, 0, lit.Length) != 0) return false;
            p += lit.Length;
            return true;
        }

        static string Str(string s, ref int p)
        {
            p++;   // opening quote
            StringBuilder sb = new StringBuilder();
            while (true)
            {
                if (p >= s.Length) throw Error(s, p, "unterminated string");
                char c = s[p++];
                if (c == '"') return sb.ToString();
                if (c < 0x20) throw Error(s, p - 1, "control character in a string");
                if (c != '\\') { sb.Append(c); continue; }
                if (p >= s.Length) throw Error(s, p, "unterminated escape");
                char e = s[p++];
                switch (e)
                {
                    case '"': sb.Append('"'); break;
                    case '\\': sb.Append('\\'); break;
                    case '/': sb.Append('/'); break;
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'n': sb.Append('\n'); break;
                    case 'r': sb.Append('\r'); break;
                    case 't': sb.Append('\t'); break;
                    case 'u':
                        if (p + 4 > s.Length) throw Error(s, p, "short \\u escape");
                        sb.Append((char)Convert.ToInt32(s.Substring(p, 4), 16));
                        p += 4;
                        break;
                    default: throw Error(s, p - 1, "bad escape");
                }
            }
        }

        static object Num(string s, ref int p)
        {
            int start = p;
            if (p < s.Length && s[p] == '-') p++;
            bool frac = false;
            while (p < s.Length)
            {
                char c = s[p];
                if (c >= '0' && c <= '9') { p++; continue; }
                if (c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') { frac = true; p++; continue; }
                break;
            }
            string t = s.Substring(start, p - start);
            if (t.Length == 0 || t == "-") throw Error(s, start, "unexpected character");
            System.Globalization.CultureInfo inv = System.Globalization.CultureInfo.InvariantCulture;
            if (!frac)
            {
                long l;
                if (long.TryParse(t, System.Globalization.NumberStyles.AllowLeadingSign, inv, out l)) return l;
                ulong u;
                if (ulong.TryParse(t, System.Globalization.NumberStyles.None, inv, out u)) return u;
            }
            double d;
            if (double.TryParse(t, System.Globalization.NumberStyles.Float, inv, out d)) return d;
            throw Error(s, start, "bad number");
        }
    }

    // --- Enrollment (5.10) -----------------------------------------------------------------
    // The pairing token: 32 random bytes as RFC 4648 base32 without padding (52 characters),
    // shown in groups of four. Both sides normalise (dashes and whitespace removed, upper case)
    // before use; the host keeps only SHA-256(normalised token). Nothing here touches a key.
    public static class Enroll
    {
        const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        public const int TokenBytes = 32;
        public const int TokenChars = 52;

        public static string Base32(byte[] data)
        {
            StringBuilder sb = new StringBuilder((data.Length * 8 + 4) / 5);
            int buffer = 0, bits = 0;
            foreach (byte b in data)
            {
                buffer = (buffer << 8) | b;
                bits += 8;
                while (bits >= 5)
                {
                    sb.Append(Alphabet[(buffer >> (bits - 5)) & 31]);
                    bits -= 5;
                }
            }
            if (bits > 0) sb.Append(Alphabet[(buffer << (5 - bits)) & 31]);
            return sb.ToString();
        }

        // Dashes and whitespace removed, upper case: what is hashed and compared.
        public static string Normalize(string token)
        {
            if (token == null) return "";
            StringBuilder sb = new StringBuilder(token.Length);
            foreach (char c in token)
            {
                if (c == '-' || char.IsWhiteSpace(c)) continue;
                sb.Append(char.ToUpperInvariant(c));
            }
            return sb.ToString();
        }

        public static bool IsValid(string normalized)
        {
            if (normalized == null || normalized.Length != TokenChars) return false;
            foreach (char c in normalized) if (Alphabet.IndexOf(c) < 0) return false;
            return true;
        }

        // Groups of four separated by dashes, for the person who types it on the host.
        public static string Format(string normalized)
        {
            StringBuilder sb = new StringBuilder(normalized.Length + normalized.Length / 4);
            for (int i = 0; i < normalized.Length; i++)
            {
                if (i > 0 && i % 4 == 0) sb.Append('-');
                sb.Append(normalized[i]);
            }
            return sb.ToString();
        }

        // Lowercase hex SHA-256 of the normalised token: the host's stored form (tests only).
        public static string Sha256Hex(string normalized)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] h = sha.ComputeHash(Encoding.ASCII.GetBytes(normalized));
                StringBuilder sb = new StringBuilder(64);
                foreach (byte b in h) sb.Append(b.ToString("x2"));
                return sb.ToString();
            }
        }
    }

    // LocalCertificateSelectionCallback that always returns the configured leaf (17.2), or
    // null for an enrollment connection, which presents no client certificate (5.10).
    public sealed class ClientCertificateSelector
    {
        readonly X509Certificate2 cert;
        public ClientCertificateSelector(X509Certificate2 cert) { this.cert = cert; }
        public LocalCertificateSelectionCallback Callback
        {
            get { return new LocalCertificateSelectionCallback(Select); }
        }
        public X509Certificate Select(object sender, string targetHost,
            X509CertificateCollection localCertificates, X509Certificate remoteCertificate,
            string[] acceptableIssuers)
        {
            return cert;
        }
    }
}
