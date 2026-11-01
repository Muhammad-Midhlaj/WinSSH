// Shared helpers: JSON, child processes, files, the friendly exception type.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace WrapSetup
{
    // An error whose Message is written for the person using setup; InnerException keeps the
    // technical cause for the Details box.
    sealed class SetupException : Exception
    {
        public SetupException(string message) : base(message) { }
        public SetupException(string message, Exception inner) : base(message, inner) { }
    }

    static class Json
    {
        public static Dictionary<string, object> Parse(string text)
        {
            JavaScriptSerializer s = new JavaScriptSerializer();
            s.MaxJsonLength = 16 * 1024 * 1024;
            return s.DeserializeObject(text) as Dictionary<string, object>;
        }

        public static string Write(object value)
        {
            JavaScriptSerializer s = new JavaScriptSerializer();
            s.MaxJsonLength = 16 * 1024 * 1024;
            return s.Serialize(value);
        }

        // Indented output for files people may open (connection.json).
        public static string WriteIndented(Dictionary<string, object> value)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append("{\r\n");
            int i = 0;
            foreach (KeyValuePair<string, object> kv in value)
            {
                sb.Append("  ").Append(Write(kv.Key)).Append(": ").Append(Write(kv.Value));
                sb.Append(++i < value.Count ? ",\r\n" : "\r\n");
            }
            sb.Append("}\r\n");
            return sb.ToString();
        }

        public static string Str(Dictionary<string, object> d, string key)
        {
            object v;
            if (d == null || !d.TryGetValue(key, out v) || v == null) return "";
            return Convert.ToString(v, CultureInfo.InvariantCulture);
        }

        public static int Int(Dictionary<string, object> d, string key, int fallback)
        {
            object v;
            if (d == null || !d.TryGetValue(key, out v) || v == null) return fallback;
            int n;
            if (v is int) return (int)v;
            if (int.TryParse(Convert.ToString(v, CultureInfo.InvariantCulture), NumberStyles.Integer, CultureInfo.InvariantCulture, out n)) return n;
            return fallback;
        }

        public static bool Bool(Dictionary<string, object> d, string key)
        {
            object v;
            if (d == null || !d.TryGetValue(key, out v) || v == null) return false;
            if (v is bool) return (bool)v;
            return string.Equals(Convert.ToString(v, CultureInfo.InvariantCulture), "true", StringComparison.OrdinalIgnoreCase);
        }

        public static List<string> StrList(Dictionary<string, object> d, string key)
        {
            List<string> list = new List<string>();
            object v;
            if (d == null || !d.TryGetValue(key, out v) || v == null) return list;
            IEnumerable e = v as IEnumerable;
            if (v is string || e == null)
            {
                string s = Convert.ToString(v, CultureInfo.InvariantCulture);
                if (s.Length > 0) list.Add(s);
                return list;
            }
            foreach (object o in e) if (o != null) list.Add(Convert.ToString(o, CultureInfo.InvariantCulture));
            return list;
        }

        public static Dictionary<string, object> Obj(Dictionary<string, object> d, string key)
        {
            object v;
            if (d == null || !d.TryGetValue(key, out v)) return null;
            return v as Dictionary<string, object>;
        }

        public static List<Dictionary<string, object>> ObjList(Dictionary<string, object> d, string key)
        {
            List<Dictionary<string, object>> list = new List<Dictionary<string, object>>();
            object v;
            if (d == null || !d.TryGetValue(key, out v) || v == null) return list;
            IEnumerable e = v as IEnumerable;
            if (e == null) return list;
            foreach (object o in e)
            {
                Dictionary<string, object> x = o as Dictionary<string, object>;
                if (x != null) list.Add(x);
            }
            return list;
        }
    }

    sealed class ProcessResult
    {
        public int ExitCode;
        public string StdOut = "";
        public string StdErr = "";
        public bool TimedOut;
        public bool Cancelled;
        public bool Killed;      // it did not end by itself and was terminated
    }

    static class ProcessRunner
    {
        // Runs a console program hidden, feeds `stdin` (one line, may be null), collects output,
        // and kills it after `timeoutMs` or when `cancelled` turns true. `env` entries with a
        // null value are removed from the child's environment.
        public static ProcessResult Run(string exe, string arguments, string stdin, int timeoutMs,
            IDictionary<string, string> env, Func<bool> cancelled)
        {
            return Run(exe, arguments, stdin, timeoutMs, env, cancelled, null, 0);
        }

        // As above, but on a timeout or a cancel it first calls `requestStop` (which asks the
        // child to finish by itself, so its own clean-up runs) and kills it only when it has not
        // ended `graceMs` later (with `graceMs` 0 or less it kills at once).
        public static ProcessResult Run(string exe, string arguments, string stdin, int timeoutMs,
            IDictionary<string, string> env, Func<bool> cancelled, Action requestStop, int graceMs)
        {
            return Run(exe, arguments, stdin, timeoutMs, env, cancelled, requestStop, graceMs, null);
        }

        // As above; `onLine` sees every line of standard output as it arrives (on a thread pool
        // thread, while the child still runs), for a script that reports before it finishes.
        public static ProcessResult Run(string exe, string arguments, string stdin, int timeoutMs,
            IDictionary<string, string> env, Func<bool> cancelled, Action requestStop, int graceMs, Action<string> onLine)
        {
            ProcessStartInfo psi = new ProcessStartInfo(exe, arguments);
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.WindowStyle = ProcessWindowStyle.Hidden;
            psi.RedirectStandardInput = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            Encoding oem = ConsoleEncoding();
            psi.StandardOutputEncoding = oem;
            psi.StandardErrorEncoding = oem;
            // Never the setup program's own folder: an uninstall may be removing it.
            psi.WorkingDirectory = Environment.SystemDirectory;
            if (env != null)
            {
                foreach (KeyValuePair<string, string> kv in env)
                {
                    if (kv.Value == null) psi.EnvironmentVariables.Remove(kv.Key);
                    else psi.EnvironmentVariables[kv.Key] = kv.Value;
                }
            }
            ProcessResult r = new ProcessResult();
            StringBuilder outText = new StringBuilder();
            StringBuilder errText = new StringBuilder();
            using (Process p = new Process())
            {
                p.StartInfo = psi;
                p.OutputDataReceived += delegate(object s, DataReceivedEventArgs a)
                {
                    if (a.Data == null) return;
                    lock (outText) outText.AppendLine(a.Data);
                    if (onLine != null)
                    {
                        try { onLine(a.Data); } catch (Exception) { }
                    }
                };
                p.ErrorDataReceived += delegate(object s, DataReceivedEventArgs a)
                {
                    if (a.Data != null) lock (errText) errText.AppendLine(a.Data);
                };
                p.Start();
                p.BeginOutputReadLine();
                p.BeginErrorReadLine();
                try
                {
                    if (stdin != null) p.StandardInput.WriteLine(stdin);
                    p.StandardInput.Close();
                }
                catch (IOException) { }
                DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
                DateTime graceEnd = DateTime.MaxValue;
                bool exited = false;
                bool stopping = false;
                while (true)
                {
                    if (p.WaitForExit(150)) { exited = true; break; }
                    if (!stopping)
                    {
                        bool c = cancelled != null && cancelled();
                        bool t = !c && DateTime.UtcNow >= deadline;
                        if (!c && !t) continue;
                        if (c) r.Cancelled = true; else r.TimedOut = true;
                        if (requestStop == null || graceMs <= 0) break;   // no grace: kill right away
                        try { requestStop(); } catch (Exception) { }
                        stopping = true;
                        graceEnd = DateTime.UtcNow.AddMilliseconds(Math.Max(0, graceMs));
                    }
                    else if (DateTime.UtcNow >= graceEnd)
                    {
                        break;
                    }
                }
                if (!exited)
                {
                    r.Killed = true;
                    try { p.Kill(); } catch (Exception) { }
                    p.WaitForExit(5000);
                }
                else
                {
                    p.WaitForExit();   // drains the asynchronous readers
                }
                r.ExitCode = exited ? p.ExitCode : -1;
            }
            lock (outText) r.StdOut = outText.ToString();
            lock (errText) r.StdErr = errText.ToString();
            return r;
        }

        // The code page of the console a hidden child gets: the system's OEM code page (not the
        // user's format locale). Structured results never depend on it: the scripts send them
        // as base64 of UTF-8.
        static Encoding ConsoleEncoding()
        {
            try { return Encoding.GetEncoding((int)Native.GetOEMCP()); }
            catch (Exception) { return Encoding.Default; }
        }

        // The decoded UTF-8 JSON object of the last "<prefix>" + base64 line in `output`, or null.
        public static Dictionary<string, object> LastTaggedJson(string output, string prefix)
        {
            Dictionary<string, object> found = null;
            foreach (string l in (output ?? "").Split('\n'))
            {
                string t = l.Trim();
                if (!t.StartsWith(prefix, StringComparison.Ordinal)) continue;
                try
                {
                    Dictionary<string, object> d = Json.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(t.Substring(prefix.Length))));
                    if (d != null) found = d;
                }
                catch (FormatException) { }
                catch (ArgumentException) { }
                catch (InvalidOperationException) { }
            }
            return found;
        }

        // Quotes one argument for CreateProcess / CommandLineToArgvW.
        public static string Quote(string arg)
        {
            if (arg.Length > 0 && arg.IndexOfAny(new char[] { ' ', '\t', '"' }) < 0) return arg;
            StringBuilder sb = new StringBuilder("\"");
            int backslashes = 0;
            foreach (char c in arg)
            {
                if (c == '\\') { backslashes++; continue; }
                if (c == '"') sb.Append('\\', backslashes * 2 + 1);
                else sb.Append('\\', backslashes);
                backslashes = 0;
                sb.Append(c);
            }
            sb.Append('\\', backslashes * 2);
            sb.Append('"');
            return sb.ToString();
        }
    }

    static class FileUtil
    {
        public static string Full(string path)
        {
            return Path.GetFullPath(path).TrimEnd('\\');
        }

        // The full form of `path`, or null when it is not a usable path (illegal characters,
        // an unsupported format, too long).
        static string TryFull(string path)
        {
            if (string.IsNullOrEmpty(path)) return null;
            try { return Full(path); }
            catch (ArgumentException) { return null; }
            catch (NotSupportedException) { return null; }
            catch (PathTooLongException) { return null; }
            catch (System.Security.SecurityException) { return null; }
        }

        public static bool SamePath(string a, string b)
        {
            string fa = TryFull(a), fb = TryFull(b);
            if (fa == null || fb == null) return false;
            return string.Equals(fa, fb, StringComparison.OrdinalIgnoreCase);
        }

        // True when `path` is `dir` or lies below it; false when either is not a usable path.
        public static bool IsUnder(string path, string dir)
        {
            string p = TryFull(path), d = TryFull(dir);
            if (p == null || d == null) return false;
            return string.Equals(p, d, StringComparison.OrdinalIgnoreCase) ||
                p.StartsWith(d + "\\", StringComparison.OrdinalIgnoreCase);
        }

        // A junction, symbolic link or other reparse point: removing it must never touch
        // what it points to.
        public static bool IsReparsePoint(string path)
        {
            try { return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0; }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
        }

        // Removes the link `dir` itself (not its target's contents).
        public static void Unlink(string dir)
        {
            Directory.Delete(dir, false);
        }

        // Writes through a temporary file in the same folder and then replaces the target, so a
        // reader never sees half a file.
        public static void WriteAllBytesAtomic(string path, byte[] data)
        {
            string tmp = path + ".tmp-" + Guid.NewGuid().ToString("N").Substring(0, 8);
            File.WriteAllBytes(tmp, data);
            try
            {
                if (File.Exists(path))
                {
                    File.SetAttributes(path, FileAttributes.Normal);
                    File.Delete(path);
                }
                File.Move(tmp, path);
            }
            catch
            {
                try { File.Delete(tmp); } catch (Exception) { }
                throw;
            }
        }

        // Copies by content only: no alternate data streams, so a downloaded file's
        // Zone.Identifier (mark of the web) does not travel with the copy.
        public static void CopyContent(string source, string target)
        {
            byte[] data = File.ReadAllBytes(source);
            Exception last = null;
            for (int i = 0; i < 10; i++)
            {
                try
                {
                    WriteAllBytesAtomic(target, data);
                    return;
                }
                catch (IOException e) { last = e; }
                catch (UnauthorizedAccessException e) { last = e; }
                Thread.Sleep(300);
            }
            throw last;
        }

        // Deletes `dir` and everything in it. A link (junction, symbolic link) is removed as a
        // link, here and anywhere below: the files it points to stay untouched.
        public static void DeleteDirectory(string dir)
        {
            if (!Directory.Exists(dir)) return;
            Exception last = null;
            for (int i = 0; i < 6; i++)
            {
                try
                {
                    if (IsReparsePoint(dir)) { Unlink(dir); return; }
                    DeleteTree(dir);
                    return;
                }
                catch (DirectoryNotFoundException) { return; }
                catch (IOException e) { last = e; }
                catch (UnauthorizedAccessException e) { last = e; }
                Thread.Sleep(250 * (i + 1));
            }
            if (Directory.Exists(dir)) throw last;
        }

        // Depth first; never enters a reparse point.
        static void DeleteTree(string dir)
        {
            foreach (string d in Directory.GetDirectories(dir))
            {
                if (IsReparsePoint(d)) Unlink(d);
                else DeleteTree(d);
            }
            foreach (string f in Directory.GetFiles(dir))
            {
                FileAttributes a = File.GetAttributes(f);
                if ((a & FileAttributes.ReadOnly) != 0 && (a & FileAttributes.ReparsePoint) == 0)
                    File.SetAttributes(f, a & ~FileAttributes.ReadOnly);
                File.Delete(f);
            }
            FileAttributes self = File.GetAttributes(dir);
            if ((self & FileAttributes.ReadOnly) != 0) File.SetAttributes(dir, self & ~FileAttributes.ReadOnly);
            Directory.Delete(dir, false);
        }

        public static void DeleteFile(string path)
        {
            if (!File.Exists(path)) return;
            // A link is deleted as it is: changing its attributes could reach the target.
            if (!IsReparsePoint(path)) File.SetAttributes(path, FileAttributes.Normal);
            File.Delete(path);
        }

        // Removes `dir` when it is empty (used for the Start menu folder).
        public static void DeleteIfEmpty(string dir)
        {
            try
            {
                if (Directory.Exists(dir) && Directory.GetFileSystemEntries(dir).Length == 0) Directory.Delete(dir);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        // The size of the files below `dir`, not counting what links point to.
        public static long DirectorySize(string dir)
        {
            if (!Directory.Exists(dir) || IsReparsePoint(dir)) return 0;
            long total = 0;
            try
            {
                foreach (string f in Directory.GetFiles(dir))
                {
                    try { total += new FileInfo(f).Length; } catch (IOException) { }
                }
                foreach (string d in Directory.GetDirectories(dir)) total += DirectorySize(d);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            return total;
        }

        // A new, empty folder with an unguessable name under the user's temporary folder.
        public static string NewTempDir()
        {
            string dir = Path.Combine(Path.GetTempPath(), "wrap-setup-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            return dir;
        }
    }

    // Quiet mode output: the parent console (when started from one) and an optional --log file.
    static class Log
    {
        static string file;
        static bool console;

        public static void Init(string logFile, bool attachConsole)
        {
            file = logFile;
            if (!attachConsole) return;
            try
            {
                // Redirected output (a pipe or file handed down by the caller) wins; otherwise
                // the console of the shell that started this GUI program.
                IntPtr h = Native.GetStdHandle(Native.STD_OUTPUT_HANDLE);
                if (h != IntPtr.Zero && h != new IntPtr(-1) && Native.GetFileType(h) != Native.FILE_TYPE_UNKNOWN) console = true;
                else console = Native.AttachConsole(Native.ATTACH_PARENT_PROCESS);
            }
            catch (Exception) { console = false; }
        }

        public static bool HasConsole { get { return console; } }

        public static void Line(string text)
        {
            if (console)
            {
                try { Console.Out.WriteLine(text); } catch (Exception) { }
            }
            if (!string.IsNullOrEmpty(file))
            {
                try
                {
                    File.AppendAllText(file, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + "  " + text + "\r\n", new UTF8Encoding(false));
                }
                catch (Exception) { }
            }
        }
    }
}
