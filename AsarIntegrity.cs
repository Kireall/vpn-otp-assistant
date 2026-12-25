using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace VpnOtpAssistant;

internal static class AsarIntegrity
{
    private const int MaxHeader = 16 * 1024 * 1024, MaxEntries = 30000;
    private const long MaxBytes = 512L * 1024 * 1024;
    private static readonly char[] InvalidChars = Path.GetInvalidFileNameChars();
    private sealed record Entry(long Offset, long Size, byte[] Hash);

    // The caller authenticates the publisher and holds both files open against
    // writes/replacement. Only map the signed executable as a resource image.
    internal static bool Check(string exePath, FileStream archive, Func<string, bool> signedNative,
        Action<string, SafeFileHandle> track)
    {
        if (!Path.IsPathFullyQualified(exePath) ||
            !string.Equals(archive.Name, Path.Combine(Path.GetDirectoryName(exePath)!, "resources", "app.asar"),
                StringComparison.OrdinalIgnoreCase)) return false;
        const uint datafileExclusive = 0x40, imageResource = 0x20;
        var image = LoadLibraryExW(exePath, IntPtr.Zero, datafileExclusive | imageResource);
        if (image == IntPtr.Zero) return false;
        byte[] resource;
        try
        {
            var key = FindResourceW(image, "ElectronAsar", "Integrity");
            if (key == IntPtr.Zero) return false;
            uint size = SizeofResource(image, key);
            if (size is 0 or > 65536) return false;
            var handle = LoadResource(image, key);
            if (handle == IntPtr.Zero) return false;
            var ptr = LockResource(handle);
            if (ptr == IntPtr.Zero) return false;
            resource = new byte[size];
            Marshal.Copy(ptr, resource, 0, resource.Length);
        }
        finally { FreeLibrary(image); }
        return Verify(archive, resource, signedNative, track);
    }

    // The SHA-256 in Electron's resource covers the raw UTF-8 JSON header,
    // excluding Chromium's two Pickle envelopes and the final alignment bytes.
    private static bool Verify(FileStream archive, byte[] resource, Func<string, bool> signedNative,
        Action<string, SafeFileHandle>? track = null)
    {
        if (archive.Length is < 16 or > MaxBytes) return false;
        using var manifest = JsonDocument.Parse(resource);
        var entries = manifest.RootElement;
        if (entries.ValueKind != JsonValueKind.Array || entries.GetArrayLength() != 1) return false;
        var item = entries[0];
        if (!Unique(item) || item.GetProperty("file").GetString()?.Replace('/', '\\') != @"resources\app.asar"
            || !IsSha256(item.GetProperty("alg"))) return false;

        archive.Position = 0;
        Span<byte> prefix = stackalloc byte[16];
        archive.ReadExactly(prefix);
        int length = BinaryPrimitives.ReadInt32LittleEndian(prefix[12..]);
        if (length is <= 0 or > MaxHeader) return false;
        int padded = (length + 3) & ~3;
        if (BinaryPrimitives.ReadInt32LittleEndian(prefix) != 4 ||
            BinaryPrimitives.ReadInt32LittleEndian(prefix[4..]) != padded + 8 ||
            BinaryPrimitives.ReadInt32LittleEndian(prefix[8..]) != padded + 4 ||
            16 + padded > archive.Length) return false;
        var header = new byte[length];
        archive.ReadExactly(header);
        for (int i = length; i < padded; i++) if (archive.ReadByte() != 0) return false;
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(header), Digest(item.GetProperty("value"))))
            return false;

        using var tree = JsonDocument.Parse(header);
        var packed = new List<Entry>();
        var external = new Dictionary<string, Entry>(StringComparer.OrdinalIgnoreCase);
        int remaining = MaxEntries;
        if (!Collect(tree.RootElement, "", packed, external, ref remaining) || packed.Count == 0)
            return false;
        packed.Sort((a,b) => a.Offset != b.Offset ? a.Offset.CompareTo(b.Offset) : a.Size.CompareTo(b.Size));
        var buffer = new byte[65536];
        long dataStart = archive.Position;
        foreach (var entry in packed)
        {
            if (entry.Offset != archive.Position - dataStart || entry.Size > archive.Length - archive.Position
                || !Matches(archive, entry, buffer)) return false;
        }
        if (archive.Position != archive.Length) return false;

        string unpacked = archive.Name + ".unpacked";
        if (external.Count == 0) return !Directory.Exists(unpacked) && !File.Exists(unpacked);
        long bytesLeft = MaxBytes;
        remaining = MaxEntries;
        return VerifyDirectory(unpacked, "", external, signedNative, buffer, ref bytesLeft, ref remaining, 0, track)
            && external.Count == 0;
    }

    private static bool Unique(JsonElement item)
    {
        if (item.ValueKind != JsonValueKind.Object) return false;
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pair in item.EnumerateObject()) if (!names.Add(pair.Name)) return false;
        return true;
    }

    private static bool IsSha256(JsonElement algorithm) =>
        string.Equals(algorithm.GetString(), "SHA256", StringComparison.OrdinalIgnoreCase);

    private static byte[] Digest(JsonElement property)
    {
        var hash = property.GetString();
        if (hash == null || hash.Length != 64) throw new InvalidDataException();
        return Convert.FromHexString(hash);
    }

    private static bool SafeName(string name)
    {
        if (name.Length is 0 or > 255 || name[^1] is '.' or ' ' || name.IndexOfAny(InvalidChars) >= 0)
            return false;
        string stem = name.Split('.', 2)[0].TrimEnd().ToUpperInvariant();
        if (stem is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$") return false;
        return !(stem.Length == 4 && (stem[..3] is "COM" or "LPT")
            && "0123456789¹²³".Contains(stem[3]));
    }

    private static bool Collect(JsonElement folder, string relative, List<Entry> packed,
        Dictionary<string, Entry> external, ref int remaining)
    {
        if (!Unique(folder) || folder.TryGetProperty("link", out _) || folder.TryGetProperty("size", out _)
            || folder.TryGetProperty("offset", out _)) return false;
        var files = folder.GetProperty("files");
        if (!Unique(files)) return false;
        foreach (var pair in files.EnumerateObject())
        {
            if (--remaining < 0 || !SafeName(pair.Name)) return false;
            var file = pair.Value;
            string name = Path.Combine(relative, pair.Name);
            if (file.TryGetProperty("files", out _))
            {
                if (!Collect(file, name, packed, external, ref remaining)) return false;
                continue;
            }
            if (!Unique(file) || file.TryGetProperty("link", out _)) return false;
            long size = file.GetProperty("size").GetInt64();
            var integrity = file.GetProperty("integrity");
            if (size is < 0 or > MaxBytes || !Unique(integrity) || !IsSha256(integrity.GetProperty("algorithm")))
                return false;
            byte[] hash = Digest(integrity.GetProperty("hash"));
            if (file.TryGetProperty("unpacked", out var flag) && flag.GetBoolean())
            {
                if (file.TryGetProperty("offset", out _) || !external.TryAdd(name, new Entry(0, size, hash)))
                    return false;
            }
            else
            {
                if (!long.TryParse(file.GetProperty("offset").GetString(), NumberStyles.None,
                    CultureInfo.InvariantCulture, out long offset) || offset is < 0 or > MaxBytes) return false;
                packed.Add(new Entry(offset, size, hash));
            }
        }
        return true;
    }

    private static bool Matches(Stream stream, Entry entry, byte[] buffer)
    {
        using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        for (long left = entry.Size; left > 0;)
        {
            int count = (int)Math.Min(buffer.Length, left);
            stream.ReadExactly(buffer, 0, count);
            digest.AppendData(buffer, 0, count);
            left -= count;
        }
        return CryptographicOperations.FixedTimeEquals(digest.GetHashAndReset(), entry.Hash);
    }

    // Never follow a reparse point. Keep each parent open without delete
    // sharing while enumerating it and checking all its descendants.
    private static bool VerifyDirectory(string root, string relative, Dictionary<string, Entry> expected,
        Func<string, bool> signedNative, byte[] buffer, ref long bytesLeft, ref int remaining, int depth,
        Action<string, SafeFileHandle>? track)
    {
        if (depth > 32) return false;
        string current = Path.Combine(root, relative);
        using var directory = OpenLocal(current, true);
        foreach (string path in Directory.EnumerateFileSystemEntries(current))
        {
            string name = Path.GetFileName(path);
            if (--remaining < 0 || !SafeName(name)) return false;
            string key = Path.Combine(relative, name);
            var attrs = File.GetAttributes(path);
            if ((attrs & FileAttributes.ReparsePoint) != 0) return false;
            if ((attrs & FileAttributes.Directory) != 0)
            {
                if (!VerifyDirectory(root, key, expected, signedNative, buffer, ref bytesLeft, ref remaining, depth + 1, track))
                    return false;
                continue;
            }
            if (!expected.Remove(key, out var entry)) return false;
            using var handle = OpenLocal(path, false);
            track?.Invoke(path, handle);
            using var file = new FileStream(handle, FileAccess.Read);
            if (file.Length > bytesLeft) return false;
            bytesLeft -= file.Length;
            if (file.Length == entry.Size && Matches(file, entry, buffer)) continue;
            // The publisher signs the PE modules after packaging. Keep the
            // read-only handle open for the separate Authenticode check.
            if (!string.Equals(Path.GetExtension(name), ".node", StringComparison.OrdinalIgnoreCase)
                || !signedNative(path)) return false;
        }
        return true;
    }

    private static SafeFileHandle OpenLocal(string path, bool directory)
    {
        const uint reparsePoint = 0x00200000, backupSemantics = 0x02000000;
        var handle = CreateFileW(path, directory ? 0x80u : 0x80000000u,
            directory ? FileShare.ReadWrite : FileShare.Read, IntPtr.Zero, FileMode.Open,
            reparsePoint | (directory ? backupSemantics : 0), IntPtr.Zero);
        try
        {
            if (handle.IsInvalid) throw new IOException();
            var attrs = File.GetAttributes(handle);
            if ((attrs & FileAttributes.ReparsePoint) != 0 ||
                ((attrs & FileAttributes.Directory) != 0) != directory) throw new InvalidDataException();
            if (!directory && (!GetFileInformationByHandleEx(handle, 1, out var info,
                (uint)Marshal.SizeOf<StandardInfo>()) || info.Links != 1)) throw new InvalidDataException();
            return handle;
        }
        catch { handle.Dispose(); throw; }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StandardInfo { public long AllocationSize, EndOfFile; public uint Links; public byte DeletePending, Directory; }

#if DEBUG
    internal static bool CheckFixture(FileStream archive, byte[] resource, Func<string, bool> signedNative)
        => Verify(archive, resource, signedNative);
#endif
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern IntPtr LoadLibraryExW(string file, IntPtr reserved, uint flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern IntPtr FindResourceW(IntPtr module, string name, string type);
    [DllImport("kernel32.dll")] private static extern uint SizeofResource(IntPtr module, IntPtr resource);
    [DllImport("kernel32.dll")] private static extern IntPtr LoadResource(IntPtr module, IntPtr resource);
    [DllImport("kernel32.dll")] private static extern IntPtr LockResource(IntPtr handle);
    [DllImport("kernel32.dll")] private static extern bool FreeLibrary(IntPtr module);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share, IntPtr security,
        FileMode mode, uint flags, IntPtr template);
    [DllImport("kernel32.dll")] private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle,
        int infoClass, out StandardInfo info, uint size);
}
