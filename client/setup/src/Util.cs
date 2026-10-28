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
    }

    static class ProcessRunner
    {
        // Runs a console program hidden, feeds `stdin` (one line, may be null), collects output,
        // and kills it after `timeoutMs` or when `cancelled` turns true. `env` entries with a
        // null value are removed from the child's environment.
        public static ProcessResult Run(string exe, string arguments, string stdin, int timeoutMs,
            IDictionary<string, string> env, Func<bool> cancelled)
        {
            ProcessStartInfo psi = new ProcessStartInfo(exe, arguments);
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.WindowStyle = ProcessWindowStyle.Hidden;
            psi.RedirectStandardInput = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            Encoding oem = OemEncoding();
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
                    if (a.Data != null) lock (outText) outText.AppendLine(a.Data);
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
                bool exited = false;
                while (true)
                {
                    if (p.WaitForExit(150)) { exited = true; break; }
                    if (cancelled != null && cancelled()) { r.Cancelled = true; break; }
                    if (DateTime.UtcNow >= deadline) { r.TimedOut = true; break; }
                }
                if (!exited)
                {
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

        static Encoding OemEncoding()
        {
            try { return Encoding.GetEncoding(CultureInfo.CurrentCulture.TextInfo.OEMCodePage); }
            catch (Exception) { return Encoding.Default; }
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

        public static bool SamePath(string a, string b)
        {
            if (string.IsNullOrEmpty(a) || string.IsNullOrEmpty(b)) return false;
            return string.Equals(Full(a), Full(b), StringComparison.OrdinalIgnoreCase);
        }

        // True when `path` is `dir` or lies below it.
        public static bool IsUnder(string path, string dir)
        {
            if (string.IsNullOrEmpty(path) || string.IsNullOrEmpty(dir)) return false;
            string p = Full(path);
            string d = Full(dir);
            return string.Equals(p, d, StringComparison.OrdinalIgnoreCase) ||
                p.StartsWith(d + "\\", StringComparison.OrdinalIgnoreCase);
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

        public static void DeleteDirectory(string dir)
        {
            if (!Directory.Exists(dir)) return;
            Exception last = null;
            for (int i = 0; i < 6; i++)
            {
                try
                {
                    ClearReadOnly(dir);
                    Directory.Delete(dir, true);
                    return;
                }
                catch (DirectoryNotFoundException) { return; }
                catch (IOException e) { last = e; }
                catch (UnauthorizedAccessException e) { last = e; }
                Thread.Sleep(250 * (i + 1));
            }
            if (Directory.Exists(dir)) throw last;
        }

        static void ClearReadOnly(string dir)
        {
            foreach (string f in Directory.GetFiles(dir, "*", SearchOption.AllDirectories))
            {
                FileAttributes a = File.GetAttributes(f);
                if ((a & FileAttributes.ReadOnly) != 0) File.SetAttributes(f, a & ~FileAttributes.ReadOnly);
            }
        }

        public static void DeleteFile(string path)
        {
            if (!File.Exists(path)) return;
            File.SetAttributes(path, FileAttributes.Normal);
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

        public static long DirectorySize(string dir)
        {
            if (!Directory.Exists(dir)) return 0;
            long total = 0;
            foreach (string f in Directory.GetFiles(dir, "*", SearchOption.AllDirectories))
            {
                try { total += new FileInfo(f).Length; } catch (IOException) { }
            }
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
