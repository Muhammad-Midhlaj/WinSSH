// Running the all-users part elevated, and keeping the setup program out of the folders an
// uninstall removes.
//
// The wizard never runs elevated itself. For an all-users install or uninstall it starts a
// copy of itself with the "runas" verb (one UAC prompt) and the internal arguments
// --elevated-child --result-pipe <name>. The elevated child reports progress and its result as
// JSON lines on a named pipe the wizard created, with an ACL for this user and Administrators;
// the child opens it with an identification-level token, so the wizard cannot impersonate it,
// and it only ever writes. The process exit code is the fallback when no result arrives.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace WrapSetup
{
    sealed class ElevatedOutcome
    {
        public bool UacCancelled;
        public string LaunchError;
        public int ExitCode = -1;
        public OperationReport Report;   // null when the child sent none
    }

    // Signalled when the process behind `handle` exits (the handle stays owned by Process).
    sealed class ProcessWaitHandle : WaitHandle
    {
        public ProcessWaitHandle(IntPtr handle)
        {
            SafeWaitHandle = new Microsoft.Win32.SafeHandles.SafeWaitHandle(handle, false);
        }
    }

    static class Elevation
    {
        public static bool IsElevated
        {
            get
            {
                using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                {
                    return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
        }

        static readonly Regex PipeName = new Regex("^wrap-setup-[0-9a-f]{32}$");

        // Blocks until the elevated child has finished; call it from a worker thread.
        // `exe` is the copy to run elevated, `arguments` the operation's own arguments.
        public static ElevatedOutcome Run(string exe, string arguments, IntPtr owner, Action<int, string> progress)
        {
            return Run(exe, arguments, owner, progress, "runas");
        }

        // `verb` null starts the child without elevation: only the diagnostics do that, to
        // test the result channel without a UAC prompt.
        public static ElevatedOutcome Run(string exe, string arguments, IntPtr owner, Action<int, string> progress, string verb)
        {
            ElevatedOutcome outcome = new ElevatedOutcome();
            string pipeName = "wrap-setup-" + Guid.NewGuid().ToString("N");
            PipeSecurity security = new PipeSecurity();
            using (WindowsIdentity me = WindowsIdentity.GetCurrent())
            {
                security.AddAccessRule(new PipeAccessRule(me.User, PipeAccessRights.FullControl, AccessControlType.Allow));
            }
            security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                PipeAccessRights.ReadWrite, AccessControlType.Allow));

            using (NamedPipeServerStream server = new NamedPipeServerStream(pipeName, PipeDirection.In, 1,
                PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 4096, 4096, security))
            {
                ProcessStartInfo psi = new ProcessStartInfo(exe, arguments + " --elevated-child --result-pipe " + pipeName);
                psi.UseShellExecute = true;
                if (verb != null) psi.Verb = verb;
                psi.WorkingDirectory = Environment.SystemDirectory;
                psi.ErrorDialog = owner != IntPtr.Zero;
                psi.ErrorDialogParentHandle = owner;
                Process child;
                try
                {
                    child = Process.Start(psi);
                }
                catch (Win32Exception e)
                {
                    if (e.NativeErrorCode == Native.ERROR_CANCELLED) outcome.UacCancelled = true;
                    else outcome.LaunchError = e.Message;
                    return outcome;
                }
                if (child == null)
                {
                    outcome.LaunchError = "Windows did not start the administrator part of setup.";
                    return outcome;
                }
                using (child)
                using (ProcessWaitHandle exited = new ProcessWaitHandle(child.Handle))
                {
                    IAsyncResult connect = server.BeginWaitForConnection(null, null);
                    int which = WaitHandle.WaitAny(new WaitHandle[] { connect.AsyncWaitHandle, exited });
                    if (which == 0)
                    {
                        server.EndWaitForConnection(connect);
                        using (StreamReader reader = new StreamReader(server, new UTF8Encoding(false)))
                        {
                            string line;
                            while ((line = reader.ReadLine()) != null)
                            {
                                Dictionary<string, object> msg;
                                try { msg = Json.Parse(line); }
                                catch (ArgumentException) { continue; }
                                if (msg == null) continue;
                                string type = Json.Str(msg, "type");
                                if (type == "progress" && progress != null)
                                    progress(Json.Int(msg, "percent", 0), Json.Str(msg, "text"));
                                else if (type == "result")
                                    outcome.Report = OperationReport.FromJson(Json.Obj(msg, "report"));
                            }
                        }
                    }
                    child.WaitForExit();
                    outcome.ExitCode = child.ExitCode;
                }
            }
            return outcome;
        }

        // The elevated child's end of the pipe.
        public sealed class PipeReporter : IProgressSink, IDisposable
        {
            NamedPipeClientStream client;
            StreamWriter writer;

            public static PipeReporter Connect(string name)
            {
                PipeReporter r = new PipeReporter();
                if (name == null || !PipeName.IsMatch(name)) return r;
                try
                {
                    r.client = new NamedPipeClientStream(".", name, PipeDirection.Out, PipeOptions.None, TokenImpersonationLevel.Identification);
                    r.client.Connect(10000);
                    r.writer = new StreamWriter(r.client, new UTF8Encoding(false));
                    r.writer.AutoFlush = true;
                }
                catch (Exception)
                {
                    r.Dispose();
                }
                return r;
            }

            void Send(Dictionary<string, object> msg)
            {
                if (writer == null) return;
                try { writer.WriteLine(Json.Write(msg)); }
                catch (IOException) { writer = null; }
            }

            public void Step(int percent, string text)
            {
                Dictionary<string, object> m = new Dictionary<string, object>();
                m["type"] = "progress";
                m["percent"] = percent;
                m["text"] = text;
                Send(m);
            }

            public bool Cancelled { get { return false; } }

            public void Result(OperationReport report)
            {
                Dictionary<string, object> m = new Dictionary<string, object>();
                m["type"] = "result";
                m["report"] = report.ToJson();
                Send(m);
            }

            public void Dispose()
            {
                try { if (writer != null) writer.Dispose(); } catch (Exception) { }
                try { if (client != null) client.Dispose(); } catch (Exception) { }
                writer = null;
                client = null;
            }
        }
    }

    // The running setup program must not sit in a folder an uninstall removes: Windows cannot
    // delete a running executable. The wizard restarts from a temporary copy; the quiet
    // uninstall moves its own file out of the way (a rename, which Windows allows for a running
    // program). Either way the temporary copy is deleted once the process has ended.
    static class SelfLocation
    {
        static string cleanupFile;

        // A fresh temporary copy of this program (content only: no mark of the web).
        public static string MakeTempCopy()
        {
            string dir = FileUtil.NewTempDir();
            string copy = Path.Combine(dir, Product.ExeName);
            FileUtil.CopyContent(Product.ExePath, copy);
            return copy;
        }

        public static bool IsTempCopy(string path)
        {
            string dir = Path.GetDirectoryName(path) ?? "";
            return FileUtil.IsUnder(path, Path.GetTempPath()) &&
                Path.GetFileName(dir).StartsWith("wrap-setup-", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(Path.GetFileName(path), Product.ExeName, StringComparison.OrdinalIgnoreCase);
        }

        // Restarts the wizard from a temporary copy; returns false when that fails.
        public static bool RelaunchFromTemp(string[] args)
        {
            try
            {
                string copy = MakeTempCopy();
                StringBuilder sb = new StringBuilder();
                foreach (string a in args) sb.Append(ProcessRunner.Quote(a)).Append(' ');
                sb.Append("--temp-copy");
                ProcessStartInfo psi = new ProcessStartInfo(copy, sb.ToString());
                psi.UseShellExecute = false;
                psi.WorkingDirectory = Environment.SystemDirectory;
                using (Process.Start(psi)) { }
                return true;
            }
            catch (Exception)
            {
                return false;
            }
        }

        // Called by the uninstall before it deletes `dir`.
        public static void MoveOutIfInside(string dir)
        {
            string exe = Product.ExePath;
            if (!FileUtil.IsUnder(exe, dir)) return;
            string target = Path.Combine(FileUtil.NewTempDir(), Product.ExeName);
            try
            {
                File.Move(exe, target);
                cleanupFile = target;
            }
            catch (IOException)
            {
                // Another volume: the folder stays until the next uninstall or a manual delete.
                throw new SetupException("Setup cannot remove " + dir + " while it runs from there. Run the uninstall from Apps & Features instead.");
            }
        }

        // Deletes this temporary copy after the process has exited.
        public static void ScheduleCleanupOfSelf()
        {
            if (IsTempCopy(Product.ExePath)) cleanupFile = Product.ExePath;
        }

        public static void ScheduleCleanup(string file)
        {
            cleanupFile = file;
        }

        public static void RunCleanupAtExit()
        {
            if (cleanupFile == null) return;
            string file = cleanupFile;
            string dir = Path.GetDirectoryName(file);
            // Deletes exactly this file and then its (now empty) folder; never a recursive
            // delete, so a folder swapped for a link cannot widen what is removed.
            string cmd = "/d /q /c for /l %i in (1,1,20) do @(ping -n 2 127.0.0.1 >nul & del /f /q \"" + file +
                "\" >nul 2>&1 & if not exist \"" + file + "\" (rmdir \"" + dir + "\" >nul 2>&1 & exit /b 0))";
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), cmd);
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.WindowStyle = ProcessWindowStyle.Hidden;
                psi.WorkingDirectory = Environment.SystemDirectory;
                using (Process.Start(psi)) { }
            }
            catch (Exception) { }
        }
    }
}
