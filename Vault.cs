using System;
using System.Buffers.Binary;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace VpnOtpAssistant;

internal sealed class Vault
{
    private const int MaxProfileBytes = 2048;
    private const int MaxPayloadBytes = 256;
    private const int MaxFileBytes = 16 * 1024;
    private const string InvalidData = "Не удалось прочитать настройки VPN. Проверьте привязку.";
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private static readonly byte[] Context = "VpnOtpAssistant/settings/v1"u8.ToArray();
    private readonly string folder;
    private readonly string path;

    internal Vault() : this(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)) { }

    internal Vault(string parent)
    {
        if (!Path.IsPathFullyQualified(parent) || !char.IsAsciiLetter(parent[0]) || parent[1] != ':'
            || new DriveInfo(parent[..3]).DriveType != DriveType.Fixed)
            throw new IOException("Для настроек нужен локальный диск.");
        folder = Path.Combine(Path.GetFullPath(parent), "VpnOtpAssistant");
        path = Path.Combine(folder, "settings.bin");
    }

    internal bool Exists => InFolder(false, HasFile);

    // Keep the directory chain open without delete sharing while accessing the vault.
    // OPEN_REPARSE_POINT prevents resolving a link before checking its attributes.
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share,
        IntPtr security, FileMode mode, uint flags, IntPtr template);

    private static SafeFileHandle OpenLocal(string name, bool directory)
    {
        const uint openReparsePoint = 0x00200000, backupSemantics = 0x02000000;
        const uint readAttributes = 0x80, genericRead = 0x80000000;
        var handle = CreateFileW(name, directory ? readAttributes : genericRead,
            directory ? FileShare.ReadWrite : FileShare.Read, IntPtr.Zero,
            FileMode.Open, openReparsePoint | (directory ? backupSemantics : 0), IntPtr.Zero);
        try
        {
            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastWin32Error();
                if (error is 2 or 3) throw new FileNotFoundException();
                throw new IOException("Нет доступа к локальным настройкам VPN.");
            }
            var attributes = File.GetAttributes(handle);
            if ((attributes & FileAttributes.ReparsePoint) != 0
                || ((attributes & FileAttributes.Directory) != 0) != directory)
                throw new IOException("Ссылки в расположении настроек VPN не поддерживаются.");
            return handle;
        }
        catch { handle.Dispose(); throw; }
    }

    private bool InFolder(bool create, Func<bool> action)
    {
        string root = Path.GetPathRoot(folder)!;
        string[] parts = folder[root.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries);
        return Visit(root, 0);

        bool Visit(string parent, int index)
        {
            string current = Path.Combine(parent, parts[index]);
            bool last = index == parts.Length - 1;
            SafeFileHandle handle;
            try { handle = OpenLocal(current, true); }
            catch (FileNotFoundException)
            {
                if (!create) return false;
                if (!last) throw;
                Directory.CreateDirectory(current);
                handle = OpenLocal(current, true);
            }
            using (handle) return last ? action() : Visit(current, index + 1);
        }
    }

    private bool HasFile()
    {
        try { using var file = OpenLocal(path, false); return true; }
        catch (FileNotFoundException) { return false; }
    }

    internal void Save(string profile, byte[] payload)
    {
        if (string.IsNullOrWhiteSpace(profile) || profile.Length > MaxProfileBytes
            || Utf8.GetByteCount(profile) > MaxProfileBytes || payload.Length is 0 or > MaxPayloadBytes)
            throw new ArgumentException("Проверьте имя профиля и настройки TOTP.");

        // Encrypt the profile binding and the enrollment together, before any file is opened.
        int size = Utf8.GetByteCount(profile);
        byte[] plain = new byte[2 + size + payload.Length];
        byte[] encrypted;
        try
        {
            BinaryPrimitives.WriteUInt16LittleEndian(plain, (ushort)size);
            Utf8.GetBytes(profile.AsSpan(), plain.AsSpan(2, size));
            payload.CopyTo(plain, 2 + size);
            encrypted = ProtectedData.Protect(plain, Context, DataProtectionScope.CurrentUser);
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
        try
        {
            InFolder(true, () =>
            {
                _ = HasFile(); // Reject a redirected destination even during replacement.
                string temporary = Path.Combine(folder, Path.GetRandomFileName());
                bool created = false;
                try
                {
                    using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        created = true;
                        output.Write(encrypted);
                        output.Flush(true);
                    }
                    File.Move(temporary, path, true);
                    created = false;
                    return true;
                }
                finally { if (created) File.Delete(temporary); }
            });
        }
        finally { CryptographicOperations.ZeroMemory(encrypted); }
    }

    internal string Profile() => Read((profile, _, _) => profile);

    // The caller owns the returned buffer and clears it after use.
    internal byte[] Payload() => Payload(null);
    internal byte[] Payload(string? expectedProfile) => Read((profile, plain, offset) =>
    {
        if (expectedProfile != null && !string.Equals(expectedProfile, profile, StringComparison.Ordinal))
            throw new InvalidDataException("Привязка VPN изменилась.");
        return plain[offset..];
    });

    private T Read<T>(Func<string, byte[], int, T> select)
    {
        T result = default!;
        if (!InFolder(false, () =>
        {
            using var handle = OpenLocal(path, false);
            using var stream = new FileStream(handle, FileAccess.Read);
            if (stream.Length is <= 0 or > MaxFileBytes) throw new InvalidDataException(InvalidData);
            byte[] encrypted = new byte[(int)stream.Length];
            byte[] plain;
            try
            {
                stream.ReadExactly(encrypted);
                plain = ProtectedData.Unprotect(encrypted, Context, DataProtectionScope.CurrentUser);
            }
            finally { CryptographicOperations.ZeroMemory(encrypted); }
            try
            {
                if (plain.Length < 4) throw new InvalidDataException(InvalidData);
                int size = BinaryPrimitives.ReadUInt16LittleEndian(plain);
                if (size is 0 or > MaxProfileBytes || (plain.Length - 2 - size) is <= 0 or > MaxPayloadBytes)
                    throw new InvalidDataException(InvalidData);
                result = select(Utf8.GetString(plain, 2, size), plain, 2 + size);
                return true;
            }
            finally { CryptographicOperations.ZeroMemory(plain); }
        })) throw new FileNotFoundException(InvalidData);
        return result;
    }

    internal void Delete() => InFolder(false, () =>
    {
        if (HasFile()) File.Delete(path);
        return true;
    });
}
