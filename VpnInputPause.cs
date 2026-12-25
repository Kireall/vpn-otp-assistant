using System;
using System.Runtime.InteropServices;
using System.Threading;

namespace VpnOtpAssistant;

// Temporarily disable only the verified VPN window. Never block system input,
// observe keystrokes or disable a window that was already disabled.
internal sealed class VpnInputPause : IDisposable
{
    private readonly IntPtr hwnd;
    private readonly int pid;
    private bool armed;
    private readonly object gate = new();

    [DllImport("user32.dll")] private static extern bool IsWindowEnabled(IntPtr hwnd);
    [DllImport("user32.dll")] private static extern bool EnableWindow(IntPtr hwnd, bool enable);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out int processId);
    [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();

    private VpnInputPause(IntPtr hwnd, int pid) { this.hwnd = hwnd; this.pid = pid; }

    private bool SameWindow() => GetWindowThreadProcessId(hwnd, out var owner) != 0 && owner == pid;
    internal static bool InFront(IntPtr prompt) => prompt != IntPtr.Zero && GetForegroundWindow() == prompt
        && GetWindowThreadProcessId(prompt, out var owner) != 0 && owner == Environment.ProcessId;

    internal bool Paused => armed && SameWindow() && !IsWindowEnabled(hwnd);
    internal bool Restored => !SameWindow() || IsWindowEnabled(hwnd);

    internal static VpnInputPause? TryEnter(IntPtr hwnd, int pid, IntPtr prompt)
    {
        if (!TrustedClient.IsOriginal(hwnd, pid)) return null;
        return Enter(hwnd, pid, prompt);
    }

#if DEBUG
    // The fixture can only exercise the guard on its own test-process window.
    internal static VpnInputPause? TestEnter(IntPtr hwnd, IntPtr prompt) => Enter(hwnd, Environment.ProcessId, prompt);
#endif

    private static VpnInputPause? Enter(IntPtr hwnd, int pid, IntPtr prompt)
    {
        var guard = new VpnInputPause(hwnd, pid);
        if (hwnd == IntPtr.Zero || hwnd == prompt || !guard.SameWindow()
            || !IsWindowEnabled(hwnd) || !InFront(prompt)) return null;
        // EnableWindow returns the PREVIOUS disabled state, not success.
        if (EnableWindow(hwnd, false)) return null;
        guard.armed = true;
        AppDomain.CurrentDomain.ProcessExit += guard.OnExit;
        if (guard.Paused && InFront(prompt)) return guard;
        guard.Dispose();
        return null;
    }

    private void OnExit(object? sender, EventArgs args) => Dispose();

    public void Dispose()
    {
        lock (gate)
        {
            if (!armed) return;
            // Undo our change even if OpenVPN's files were updated in-place.
            // Never re-enable a different process that reused the HWND.
            if (!Restored) EnableWindow(hwnd, true);
            if (!Restored) return;
            armed = false;
            AppDomain.CurrentDomain.ProcessExit -= OnExit;
        }
    }
}
