using System;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace VpnOtpAssistant;

internal static class TrustedClient
{
    private static readonly object Gate = new();
    private static SafeProcessHandle? verified;
    private static int verifiedPid;
    private static ClientInstallation? verifiedFiles;
    private static int rejectedPid;
    private static long retryAfter;
    private static ClientProblem rejection;

    internal static bool CheckFiles() => ClientInstallation.Verify(out _) == ClientProblem.None;

    // If the client is already running, move initial signature verification
    // off the connection path. Do not touch its UI or initiate a connection.
    internal static void WarmUp()
    {
        try
        {
            foreach (var client in System.Diagnostics.Process.GetProcessesByName("OpenVPNConnect"))
            using (client)
            {
                try
                {
                    var hwnd = client.MainWindowHandle;
                    if (hwnd != IntPtr.Zero) _ = IsOriginal(hwnd, client.Id);
                }
                catch { /* A client may exit while the installer replaces it. */ }
            }
        }
        catch { /* TryGet always authenticates the actual foreground window. */ }
    }

    internal static bool TryGet(out IntPtr hwnd, out int pid, out ClientProblem problem)
    {
        problem = ClientProblem.None;
        hwnd = GetForegroundWindow();
        pid = 0;
        if (hwnd != IntPtr.Zero && GetWindowThreadProcessId(hwnd, out pid) != 0
            && StillActive(hwnd, pid, out problem)) return true;
        hwnd = IntPtr.Zero;
        pid = 0;
        return false;
    }

    internal static bool StillActive(IntPtr hwnd, int pid) =>
        StillActive(hwnd, pid, out _);

    private static bool StillActive(IntPtr hwnd, int pid, out ClientProblem problem)
    {
        problem = ClientProblem.None;
        return GetForegroundWindow() == hwnd && IsOriginal(hwnd, pid, out problem) && IsWindowVisible(hwnd) && !IsIconic(hwnd)
        && DwmGetWindowAttribute(hwnd, 14 /* DWMWA_CLOAKED */, out uint cloaked, 4) == 0
        && cloaked == 0 && GetForegroundWindow() == hwnd;
    }

    internal static bool IsOriginal(IntPtr hwnd, int pid) => IsOriginal(hwnd, pid, out _);

    private static bool IsOriginal(IntPtr hwnd, int pid, out ClientProblem problem)
    {
        problem = ClientProblem.None;
        if (hwnd == IntPtr.Zero || pid <= 0) return false;
        lock (Gate)
        {
            try
            {
                // Recheck the owning PID after authenticating the installation.
                return GetWindowThreadProcessId(hwnd, out int owner) != 0 && owner == pid
                    && TrustedProcess(pid, out problem) && GetWindowThreadProcessId(hwnd, out owner) != 0 && owner == pid
                    && WaitForSingleObject(verified!, 0) == WaitTimeout;
            }
            catch (Exception) { return false; }
        }
    }

    // Only return from our own foreground consent window to the exact client
    // that requested consent. Never take focus away from another application.
    internal static async Task ReturnFromHello(IntPtr prompt, IntPtr hwnd, int pid, CancellationToken stop)
    {
        if (prompt == IntPtr.Zero || !IsOriginal(hwnd, pid)) return;
        var until = Environment.TickCount64 + 1400;
        while (GetForegroundWindow() != prompt)
        {
            if (StillActive(hwnd, pid) || Environment.TickCount64 >= until) return;
            await Task.Delay(50, stop);
        }
        stop.ThrowIfCancellationRequested();
        if (!IsOriginal(hwnd, pid) || GetForegroundWindow() != prompt) return;
        if (IsIconic(hwnd)) ShowWindowAsync(hwnd, 9 /* SW_RESTORE */);
        else if (!IsWindowVisible(hwnd)) ShowWindowAsync(hwnd, 8 /* SW_SHOWNA */);
        for (int i = 0; i < 10 && (!IsWindowVisible(hwnd) || IsIconic(hwnd)); i++)
            await Task.Delay(40, stop);
        if (!IsOriginal(hwnd, pid) || GetForegroundWindow() != prompt || stop.IsCancellationRequested) return;
        SetForegroundWindow(hwnd);
        // Allow time for the other process to service WM_ACTIVATE before WPF
        // destroys its temporary window and Windows chooses a new foreground.
        for (int i = 0; i < 10 && GetForegroundWindow() == prompt; i++)
            await Task.Delay(40, stop);
    }

    private static bool TrustedProcess(int pid, out ClientProblem problem)
    {
        problem = ClientProblem.None;
        // A live process handle, rather than the PID alone, protects the cache
        // from PID reuse. Do not keep the application files locked between calls.
        if (verified != null && verifiedPid == pid)
        {
            if (WaitForSingleObject(verified, 0) == WaitTimeout)
            {
                if (verifiedFiles?.Current() == true) return true;
                // An installation changed under a still-running process.
                // Never combine the old in-memory image with a new disk image.
                problem = ClientProblem.Restart;
                return false;
            }
            verified.Dispose();
            verified = null;
            verifiedFiles = null;
        }
        if (pid == rejectedPid && Environment.TickCount64 < retryAfter)
        {
            problem = rejection;
            return false;
        }
        const uint queryLimitedInformation = 0x1000, synchronize = 0x100000;
        var process = OpenProcess(queryLimitedInformation | synchronize, false, pid);
        try
        {
            int length = 512;
            var path = new StringBuilder(length);
            if (process.IsInvalid || !QueryFullProcessImageNameW(process, 0, path, ref length)
                || !string.Equals(path.ToString(), ClientInstallation.Exe, StringComparison.OrdinalIgnoreCase)) return false;
            problem = ClientInstallation.Verify(out var installation);
            if (problem != ClientProblem.None || WaitForSingleObject(process, 0) != WaitTimeout) return false;
            verified?.Dispose();
            verified = process;
            verifiedPid = pid;
            verifiedFiles = installation;
            return true;
        }
        finally
        {
            if (!ReferenceEquals(process, verified))
            {
                process.Dispose();
                rejectedPid = pid;
                rejection = problem;
                retryAfter = Environment.TickCount64 + 2000;
            }
        }
    }

    private const uint WaitTimeout = 258;
    [DllImport("kernel32.dll")]
    private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern bool QueryFullProcessImageNameW(SafeProcessHandle process, int flags, StringBuilder path, ref int length);
    [DllImport("kernel32.dll")]
    private static extern uint WaitForSingleObject(SafeProcessHandle process, uint milliseconds);
    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hwnd);
    [DllImport("user32.dll")]
    private static extern bool ShowWindowAsync(IntPtr hwnd, int command);
    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out int pid);
    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")]
    private static extern bool IsIconic(IntPtr hwnd);
    [DllImport("dwmapi.dll")]
    private static extern int DwmGetWindowAttribute(IntPtr hwnd, uint attribute, out uint value, int size);
}
