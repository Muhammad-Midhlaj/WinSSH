// Win32 declarations used by the setup wizard. C# 5 (the in-box csc of .NET Framework 4.8).
using System;
using System.Runtime.InteropServices;

namespace WrapSetup
{
    static class Native
    {
        public const int ATTACH_PARENT_PROCESS = -1;

        public const int WM_DPICHANGED = 0x02E0;
        public const int BS_COMMANDLINK = 0x0000000E;
        public const int BCM_GETIDEALSIZE = 0x1601;
        public const int BCM_SETNOTE = 0x1609;
        public const int BCM_SETSHIELD = 0x160C;
        public const int EM_SETCUEBANNER = 0x1501;

        public const uint SWP_NOZORDER = 0x0004;
        public const uint SWP_NOACTIVATE = 0x0010;

        public const int ERROR_CANCELLED = 1223;

        [StructLayout(LayoutKind.Sequential)]
        public struct SIZE
        {
            public int cx;
            public int cy;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct RECT
        {
            public int left;
            public int top;
            public int right;
            public int bottom;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct POINT
        {
            public int x;
            public int y;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool AttachConsole(int processId);

        public const int STD_OUTPUT_HANDLE = -11;
        public const uint FILE_TYPE_UNKNOWN = 0;

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr GetStdHandle(int which);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint GetFileType(IntPtr handle);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        public static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        public static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, string lParam);

        [DllImport("user32.dll")]
        public static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, ref SIZE lParam);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int x, int y, int cx, int cy, uint flags);

        // Windows 10 1607 and later; callers catch EntryPointNotFoundException.
        [DllImport("user32.dll")]
        public static extern uint GetDpiForWindow(IntPtr hWnd);

        [DllImport("user32.dll")]
        public static extern IntPtr MonitorFromPoint(POINT pt, uint flags);

        // Windows 8.1 and later.
        [DllImport("shcore.dll")]
        public static extern int GetDpiForMonitor(IntPtr monitor, int dpiType, out uint dpiX, out uint dpiY);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool DeleteFile(string path);

        // The system's OEM code page: what a new console (also a hidden one) starts with.
        [DllImport("kernel32.dll")]
        public static extern uint GetOEMCP();
    }
}
