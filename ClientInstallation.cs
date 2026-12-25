using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace VpnOtpAssistant;

internal enum ClientProblem { None, Files, Signature, Publisher, Product, Resources, Restart }

internal sealed class ClientInstallation
{
    internal const string Root = @"C:\Program Files\OpenVPN Connect";
    internal const string Exe = Root + @"\OpenVPNConnect.exe";
    internal const string Ui = Root + @"\resources\app.asar";
    internal string Version { get; private set; } = "";
    internal int SignatureStatus { get; private set; }
    private readonly Dictionary<string, FileMark> files = new(StringComparer.OrdinalIgnoreCase);
    private ClientInstallation() { }

    [StructLayout(LayoutKind.Sequential)]
    private struct BasicInfo
    {
        public long Created, Access, Written, Changed;
        public uint Attributes;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct FileId { public ulong Volume, Low, High; }

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int kind, out BasicInfo info, uint size);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int kind, out FileId info, uint size);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder buffer, uint size, uint flags);

    // The cached decision is only valid for the specific files checked and the
    // live process holding that installation. Replacing files with identical
    // names or preserving their last-write dates invalidates the cache.
    internal readonly record struct FileMark(ulong Volume, ulong Low, ulong High, long Changed, long Written, long Size)
    {
        internal static FileMark Read(SafeFileHandle handle)
        {
            if (!GetFileInformationByHandleEx(handle, 0, out BasicInfo info, (uint)Marshal.SizeOf<BasicInfo>()) ||
                !GetFileInformationByHandleEx(handle, 18, out FileId id, (uint)Marshal.SizeOf<FileId>()))
                throw new IOException();
            return new(id.Volume, id.Low, id.High, info.Changed, info.Written, RandomAccess.GetLength(handle));
        }
    }

    internal static bool ProductMatches(string? product, string? original, string? version)
    {
        if (!string.Equals(product, "OpenVPN Connect", StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(original, "OpenVPNConnect.exe", StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrWhiteSpace(version)) return false;
        var numeric = version.Split(new[] { ' ', '-', '+' }, 2)[0];
        return System.Version.TryParse(numeric, out var v) && v >= new System.Version(3,9,0);
    }

    private void Track(string path, SafeFileHandle handle)
    {
        var actual = new StringBuilder(1024);
        uint n = GetFinalPathNameByHandleW(handle, actual, (uint)actual.Capacity, 0);
        if (n == 0 || n >= actual.Capacity ||
            !string.Equals(actual.ToString(), @"\\?\" + path, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException();
        files.Add(path, FileMark.Read(handle));
    }

    internal bool Current()
    {
        try
        {
            foreach (var (path, expected) in files)
            {
                using var handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (expected != FileMark.Read(handle)) return false;
            }
            return files.Count >= 2;
        }
        catch { return false; }
    }

    internal static ClientProblem Verify(out ClientInstallation snapshot)
    {
        snapshot = new ClientInstallation();
        var install = snapshot;
        try
        {
            foreach (string path in new[]{ Root, Path.GetDirectoryName(Ui)!, Exe, Ui })
                if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return ClientProblem.Files;
            using var exe = File.OpenRead(Exe);
            using var ui = File.OpenRead(Ui);
            install.Track(Exe, exe.SafeFileHandle);
            install.Track(Ui, ui.SafeFileHandle);
            if (!CodeSigning.Verify(exe, out int status))
            {
                install.SignatureStatus = status;
                return status == 0 ? ClientProblem.Publisher : ClientProblem.Signature;
            }
            var metadata = FileVersionInfo.GetVersionInfo(Exe);
            if (!ProductMatches(metadata.ProductName, metadata.OriginalFilename, metadata.ProductVersion))
                return ClientProblem.Product;
            install.Version = metadata.ProductVersion!;
            bool Native(string path)
            {
                using var file = File.OpenRead(path);
                bool trusted = CodeSigning.Verify(file, out int nativeStatus);
                if (!trusted) install.SignatureStatus = nativeStatus;
                return trusted;
            }
            try
            {
                if (!AsarIntegrity.Check(Exe, ui, Native, install.Track)) return ClientProblem.Resources;
            }
            catch { return ClientProblem.Resources; }
            return install.Current() ? ClientProblem.None : ClientProblem.Files;
        }
        catch { return ClientProblem.Files; }
    }

    internal static int Diagnose()
    {
        var problem = Verify(out var package);
        if (problem == ClientProblem.None)
            Console.WriteLine($"OpenVPN Connect {package.Version}: verified (OpenVPN Inc., Authenticode, Electron resources)");
        else
            Console.WriteLine($"OpenVPN Connect: {problem}, trust status 0x{package.SignatureStatus:X8}");
        return problem == ClientProblem.None ? 0 : 1;
    }
}
