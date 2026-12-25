using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace VpnOtpAssistant;

// The regular app is only responsible for launching a copy of its own trusted
// single-file image. The worker has no access to the vault or GitHub credentials.
internal static class UpdateInstaller
{
    private const string UpdateMutex = @"Local\VpnOtpAssistant.Install.v1";
    private const string ReadyVariable = "VPNOTP_RESTART_NONCE";
    private const string ReadyPrefix = @"Local\VpnOtpAssistant.Ready.";
    private const string PipePrefix = "VpnOtpAssistant.Install.";
    private const string AppName = "VpnOtpAssistant.exe";
    private static string Root => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "VpnOtpAssistant");
    private static string AppDirectory => Path.Combine(Root, "app");
    private static string Updates => Path.Combine(Root, "updates");
    private static string Installed => Path.Combine(AppDirectory, AppName);
    private static string Worker => Path.Combine(Updates, "apply.exe");
    private static string Backup => Path.Combine(Updates, "previous.bak");
    private static string Failed => Path.Combine(Updates, "failed-version.txt");
    internal static string CandidatePath => Path.Combine(Updates, "candidate.exe");

    private static bool SamePath(string? first, string second) =>
        string.Equals(first, second, StringComparison.OrdinalIgnoreCase);

    // Location is intentionally empty for a bundled assembly. Never replace a
    // framework-dependent apphost, a developer build, or a download in place.
#pragma warning disable IL3000
    private static bool Bundled => typeof(UpdateInstaller).Assembly.Location.Length == 0;
#pragma warning restore IL3000

    internal static bool IsInstalled
    {
        get
        {
            try
            {
                if (!Bundled || !SamePath(Environment.ProcessPath, Installed)) return false;
                using var directory = new DirectoryLock(AppDirectory);
                using var executable = OpenFile(Installed);
                return true;
            }
            catch { return false; }
        }
    }

    internal static bool AnotherUpdateInProgress
    {
        get
        {
            if (Guid.TryParseExact(Environment.GetEnvironmentVariable(ReadyVariable), "N", out _))
                return false;
            if (!Mutex.TryOpenExisting(UpdateMutex, out var handle)) return false;
            handle.Dispose();
            return true;
        }
    }

    internal static IDisposable LockUpdateFolder() => new DirectoryLock(Updates, createLast: true);

    internal static void SignalReady()
    {
        string? nonce = Environment.GetEnvironmentVariable(ReadyVariable);
        if (nonce == null) return;
        Environment.SetEnvironmentVariable(ReadyVariable, null);
        if (!Guid.TryParseExact(nonce, "N", out _) || !IsInstalled) return;
        if (EventWaitHandle.TryOpenExisting(ReadyPrefix + nonce, out var signal))
            using (signal) signal.Set();
    }

    private static bool VersionMatches(string path, Version desired)
    {
        var info = FileVersionInfo.GetVersionInfo(path);
        return info.ProductName == "VpnOtpAssistant" && info.OriginalFilename == "VpnOtpAssistant.dll"
            && info.ProductVersion?.Split('+')[0] == desired.ToString(3);
    }

    private static bool Newer(Version target)
    {
        var running = typeof(UpdateInstaller).Assembly.GetName().Version!;
        return target.Build >= 0 && target.Revision < 1 &&
            new Version(target.Major, target.Minor, target.Build) >
            new Version(running.Major, running.Minor, running.Build);
    }

    private static bool Matches(Stream file, byte[] expected) =>
        CryptographicOperations.FixedTimeEquals(SHA256.HashData(file), expected);

    // Call from a background task with the UI's update reservation held. The
    // parent stays alive unless its exact worker acknowledges the staged EXE.
    internal static bool StartWorker(Version target, string exeSha256)
    {
        try
        {
            if (!IsInstalled || !Newer(target) || exeSha256.Length != 64 || AnotherUpdateInProgress) return false;
            byte[] digest = Convert.FromHexString(exeSha256);
            using var app = new DirectoryLock(AppDirectory);
            using var updates = new DirectoryLock(Updates);
            using var candidate = OpenFile(CandidatePath);
            if (!Matches(candidate, digest) || !VersionMatches(CandidatePath, target)) return false;

            using var source = OpenFile(Installed);
            WriteAtomic(Worker, output => source.CopyTo(output));
            source.Position = 0;
            using var workerFile = OpenFile(Worker);
            if (!Matches(workerFile, SHA256.HashData(source))) return false;

            string nonce = Guid.NewGuid().ToString("N");
            using var pipe = new NamedPipeServerStream(PipePrefix + nonce, PipeDirection.InOut,
                1, PipeTransmissionMode.Byte, PipeOptions.CurrentUserOnly | PipeOptions.Asynchronous);
            using var parent = Process.GetCurrentProcess();
            var command = new ProcessStartInfo(Worker) { UseShellExecute = false, WorkingDirectory = Updates };
            command.ArgumentList.Add("--apply-update");
            command.ArgumentList.Add(nonce);
            command.ArgumentList.Add(parent.StartTime.ToUniversalTime().Ticks.ToString(CultureInfo.InvariantCulture));
            command.ArgumentList.Add(target.ToString(3));
            command.ArgumentList.Add(exeSha256);
            using var child = Process.Start(command);
            if (child == null) return false;
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            pipe.WaitForConnectionAsync(deadline.Token).GetAwaiter().GetResult();
            if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out int clientPid) ||
                clientPid != child.Id || child.HasExited) return false;
            var ack = new byte[1];
            if (pipe.ReadAsync(ack.AsMemory(), deadline.Token).AsTask().GetAwaiter().GetResult() != 1 ||
                ack[0] != 1 || child.HasExited) return false;
            pipe.WriteByte(2);
            pipe.Flush();
            return true;
        }
        catch { return false; }
    }

    // Filenames are never supplied by a caller. Pair the worker with the
    // installed parent by a private pipe, live process handle, path, start time
    // and equality of the currently running and installed executable bytes.
    internal static int RunWorker(string[] args)
    {
        try
        {
            if (args.Length != 5 || args[0] != "--apply-update" || !Bundled ||
                !SamePath(Environment.ProcessPath, Worker) || !Guid.TryParseExact(args[1], "N", out _) ||
                !long.TryParse(args[2], NumberStyles.None, CultureInfo.InvariantCulture, out long started) ||
                !Version.TryParse(args[3], out var target) || !Newer(target) ||
                target.ToString(3) != args[3] || args[4].Length != 64) return 2;
            byte[] digest = Convert.FromHexString(args[4]);
            using var pipe = new NamedPipeClientStream(".", PipePrefix + args[1], PipeDirection.InOut,
                PipeOptions.CurrentUserOnly | PipeOptions.Asynchronous);
            pipe.Connect(5000);
            if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out int serverPid)) return 2;
            using var parent = Process.GetProcessById(serverPid);
            _ = parent.Handle;
            if (parent.HasExited || !SamePath(parent.MainModule?.FileName, Installed) ||
                parent.StartTime.ToUniversalTime().Ticks != started) return 2;

            using var update = new Mutex(true, UpdateMutex, out bool first);
            if (!first) return 2;
            using var app = new DirectoryLock(AppDirectory);
            using var updates = new DirectoryLock(Updates);
            using var workerFile = OpenFile(Worker);
            byte[] original = SHA256.HashData(workerFile);
            using (var current = OpenFile(Installed))
            using (var next = OpenFile(CandidatePath))
            {
                if (!Matches(current, original) || !Matches(next, digest) ||
                    !VersionMatches(CandidatePath, target)) return 2;
            }
            pipe.WriteByte(1);
            pipe.Flush();
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var ack = new byte[1];
            if (pipe.ReadAsync(ack.AsMemory(), deadline.Token).AsTask().GetAwaiter().GetResult() != 1 ||
                ack[0] != 2 || !parent.WaitForExit(30000)) return 2;
            return Apply(Installed, CandidatePath, Backup, Failed, target, original, digest,
                newFile => Launch(newFile ? digest : original, newFile)) ? 0 : 1;
        }
        catch { return 1; }
    }

    private static bool Launch(byte[] expected, bool fresh)
    {
        using var exe = OpenFile(Installed);
        if (!Matches(exe, expected)) return false;
        string nonce = Guid.NewGuid().ToString("N");
        using var ready = new EventWaitHandle(false, EventResetMode.ManualReset,
            ReadyPrefix + nonce, out bool first);
        if (!first) return false;
        var start = new ProcessStartInfo(Installed) { UseShellExecute = false, WorkingDirectory = AppDirectory };
        start.ArgumentList.Add("--tray");
        start.Environment[ReadyVariable] = nonce;
        using var child = Process.Start(start);
        if (child == null) return false;
        var watch = Stopwatch.StartNew();
        while (watch.Elapsed < TimeSpan.FromSeconds(40))
        {
            if (child.HasExited) return false;
            if (ready.WaitOne(100)) return !child.WaitForExit(2000);
        }
        // Only the process started above may be stopped, and only before it
        // signalled readiness. Never kill a process discovered by PID or name.
        if (!fresh) return !child.HasExited;
        if (!child.HasExited && !ready.WaitOne(0) && SamePath(child.MainModule?.FileName, Installed))
        {
            child.Kill(entireProcessTree: false);
            child.WaitForExit(5000);
        }
        return ready.WaitOne(0) && !child.HasExited;
    }

    private static bool FileMatches(string path, byte[] expected)
    {
        using var file = OpenFile(path);
        return Matches(file, expected);
    }

    private static bool Apply(string installed, string candidate, string backup, string failed,
        Version target, byte[] original, byte[] digest, Func<bool, bool> launch)
    {
        try
        {
            if (!FileMatches(installed, original) || !FileMatches(candidate, digest))
                throw new InvalidDataException();
            CheckDestination(backup);
            File.Replace(candidate, installed, backup);
            if (FileMatches(installed, digest) && launch(true)) return true;
        }
        catch { /* Restore only the known original, never an unrelated backup. */ }

        try { WriteAtomic(failed, stream => stream.Write(System.Text.Encoding.ASCII.GetBytes(target.ToString(3)))); }
        catch { /* Failure reporting must not prevent rollback. */ }
        if (!File.Exists(installed))
        {
            if (!FileMatches(backup, original)) return false;
            File.Move(backup, installed);
        }
        else if (!FileMatches(installed, original))
        {
            if (!FileMatches(installed, digest) || !FileMatches(backup, original)) return false;
            File.Replace(backup, installed, null);
        }
        if (FileMatches(installed, original)) launch(false);
        return false;
    }

    private static void CheckDestination(string path)
    {
        try { using var file = OpenFile(path); }
        catch (FileNotFoundException) { }
    }

    private static void WriteAtomic(string path, Action<Stream> write)
    {
        CheckDestination(path);
        string temp = Path.Combine(Path.GetDirectoryName(path)!, Path.GetRandomFileName());
        bool created = false;
        try
        {
            using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                created = true;
                write(output);
                output.Flush(true);
            }
            File.Move(temp, path, overwrite: true);
            created = false;
        }
        finally { if (created) File.Delete(temp); }
    }

    [DllImport("kernel32.dll")] private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out int id);
    [DllImport("kernel32.dll")] private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out int id);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, FileShare sharing, IntPtr security,
        FileMode mode, uint flags, IntPtr template);
    [StructLayout(LayoutKind.Sequential)]
    private struct StandardInfo { public long Allocation, End; public uint Links; public byte Deleted, Directory; }
    [DllImport("kernel32.dll")] private static extern bool GetFileInformationByHandleEx(SafeFileHandle file,
        int kind, out StandardInfo info, uint size);

    private static SafeFileHandle OpenLocal(string path, bool directory)
    {
        const uint readAttributes = 0x80, read = 0x80000000, openReparsePoint = 0x200000, backupSemantics = 0x2000000;
        var handle = CreateFileW(path, directory ? readAttributes : read, directory ? FileShare.ReadWrite : FileShare.Read,
            IntPtr.Zero, FileMode.Open, openReparsePoint | (directory ? backupSemantics : 0), IntPtr.Zero);
        try
        {
            if (handle.IsInvalid)
            {
                if (Marshal.GetLastWin32Error() is 2 or 3) throw new FileNotFoundException();
                throw new IOException();
            }
            var attrs = File.GetAttributes(handle);
            if ((attrs & FileAttributes.ReparsePoint) != 0 || ((attrs & FileAttributes.Directory) != 0) != directory)
                throw new InvalidDataException();
            if (!directory && (!GetFileInformationByHandleEx(handle, 1, out var info, (uint)Marshal.SizeOf<StandardInfo>())
                || info.Links != 1)) throw new InvalidDataException();
            return handle;
        }
        catch { handle.Dispose(); throw; }
    }

    private static FileStream OpenFile(string path) => new(OpenLocal(path, false), FileAccess.Read);

    private sealed class DirectoryLock : IDisposable
    {
        private readonly Stack<SafeFileHandle> parents = new();
        internal DirectoryLock(string path, bool createLast = false)
        {
            if (!Path.IsPathFullyQualified(path) || !char.IsAsciiLetter(path[0]) || path[1] != ':' ||
                new DriveInfo(path[..3]).DriveType != DriveType.Fixed || !SamePath(Path.GetFullPath(path), path))
                throw new InvalidDataException();
            try
            {
                string current = path[..3];
                foreach (var segment in path[3..].Split(Path.DirectorySeparatorChar))
                {
                    current = Path.Combine(current, segment);
                    try { parents.Push(OpenLocal(current, true)); }
                    catch (FileNotFoundException) when (createLast && SamePath(current, path))
                    {
                        Directory.CreateDirectory(current);
                        parents.Push(OpenLocal(current, true));
                    }
                }
            }
            catch { Dispose(); throw; }
        }
        public void Dispose() { while (parents.TryPop(out var handle)) handle.Dispose(); }
    }

#if DEBUG
    internal static bool TestApply(string fixture, Version target, byte[] original, byte[] digest,
        Func<bool, bool> launch)
    {
        using var folder = new DirectoryLock(fixture);
        return Apply(Path.Combine(fixture, "old.test"), Path.Combine(fixture, "candidate.test"),
            Path.Combine(fixture, "backup.test"), Path.Combine(fixture, "failed.test"), target, original, digest, launch);
    }
#endif
}
