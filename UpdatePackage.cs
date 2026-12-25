using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text;

namespace VpnOtpAssistant;

internal static class UpdatePackage
{
    private const string Executable = "VpnOtpAssistant.exe";
    private const long MaxBytes = 180L * 1024 * 1024;
    private static readonly string[] AllowedNames =
    {
        Executable, "README.md", "LICENSE-Otp.NET.txt", "LICENSE-ZXing.Net.txt",
        "LICENSE-DotNet.txt", "LICENSE-WindowsDesktop.txt", "THIRD-PARTY-NOTICES.txt"
    };

    internal static string VerifyAndExtract(string zipPath, byte[] checksumFile, string archiveName,
        string archiveSha256, Version version, string commitSha, string candidatePath)
    {
        if (version.Build < 0 || version.Revision != -1 || version.Major > 65534 ||
            version.Minor > 65534 || version.Build > 65534 ||
            archiveName != $"VpnOtpAssistant-{version}-win-x64.zip" ||
            !Hex(archiveSha256, 64) || !Hex(commitSha, 40) || checksumFile.Length > 512)
            throw new InvalidDataException("Недопустимые данные релиза.");

        string expected = archiveSha256.ToLowerInvariant() + "  " + archiveName;
        string actual = Encoding.ASCII.GetString(checksumFile);
        if (actual != expected && actual != expected + "\n" && actual != expected + "\r\n")
            throw new InvalidDataException("Контрольная сумма релиза не совпала.");

        string source = LocalFile(zipPath, false);
        string destination = LocalFile(candidatePath, true);
        if (string.Equals(source, destination, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Пути архива и обновления должны различаться.");

        // Keep the same read-only file open between hashing and decoding the ZIP.
        using var file = File.OpenRead(source);
        if (file.Length is < 22 or > MaxBytes ||
            !CryptographicOperations.FixedTimeEquals(SHA256.HashData(file), Convert.FromHexString(archiveSha256)))
            throw new InvalidDataException("Проверка SHA-256 архива не пройдена.");

        int count = CheckDirectorySize(file);
        file.Position = 0;
        using var archive = new ZipArchive(file, ZipArchiveMode.Read, leaveOpen: true);
        var exe = SelectExecutable(archive, count);

        // No archive entry name is ever used as a filesystem path.
        string part = Path.Combine(Path.GetDirectoryName(destination)!, Path.GetRandomFileName() + ".part");
        bool created = false;
        try
        {
            byte[] digest;
            using (var output = new FileStream(part, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                created = true;
                digest = CopyExecutable(exe, output);
                output.Flush(true);
            }
            using (var staged = File.OpenRead(LocalFile(part, false)))
            {
                if (staged.Length != exe.Length ||
                    !CryptographicOperations.FixedTimeEquals(digest, SHA256.HashData(staged)))
                    throw new InvalidDataException("Файл обновления изменился во время проверки.");
                staged.Position = 0;
                VerifyImage(staged, version, commitSha);
            }
            LocalFile(destination, true);
            File.Move(part, destination, overwrite: true);
            created = false;
            return Convert.ToHexString(digest).ToLowerInvariant();
        }
        finally { if (created) File.Delete(part); }
    }

    private static bool Hex(string value, int length) =>
        value.Length == length && Array.TrueForAll(value.ToCharArray(), char.IsAsciiHexDigit);

    private static string LocalFile(string original, bool allowMissing)
    {
        if (!Path.IsPathFullyQualified(original) || !char.IsAsciiLetter(original[0]) ||
            original[1] != ':' || original[2..].Contains(':') || Path.EndsInDirectorySeparator(original))
            throw new InvalidDataException("Ожидался путь к локальному файлу.");
        string path = Path.GetFullPath(original);
        string current = path[..3];
        if (new DriveInfo(current).DriveType != DriveType.Fixed)
            throw new InvalidDataException("Для обновлений нужен локальный диск.");
        foreach (string part in path[3..].Split(Path.DirectorySeparatorChar))
        {
            current = Path.Combine(current, part);
            FileAttributes attributes;
            try { attributes = File.GetAttributes(current); }
            catch (FileNotFoundException) when (allowMissing && current == path) { return path; }
            if ((attributes & FileAttributes.ReparsePoint) != 0 ||
                attributes.HasFlag(FileAttributes.Directory) != (current != path))
                throw new InvalidDataException("Ссылки в путях обновления запрещены.");
        }
        return path;
    }

    private static int CheckDirectorySize(FileStream file)
    {
        // The release script emits an ordinary single-volume ZIP without a comment.
        // Bound its directory before ZipArchive materializes the entry collection.
        Span<byte> end = stackalloc byte[22];
        file.Position = file.Length - end.Length;
        file.ReadExactly(end);
        int count = BinaryPrimitives.ReadUInt16LittleEndian(end[10..]);
        long length = BinaryPrimitives.ReadUInt32LittleEndian(end[12..]);
        long start = BinaryPrimitives.ReadUInt32LittleEndian(end[16..]);
        if (BinaryPrimitives.ReadUInt32LittleEndian(end) != 0x06054b50 ||
            BinaryPrimitives.ReadUInt32LittleEndian(end[4..]) != 0 ||
            BinaryPrimitives.ReadUInt16LittleEndian(end[8..]) != count ||
            count == 0 || count > AllowedNames.Length || length is < 46 or > 65536 ||
            start + length != file.Length - end.Length || BinaryPrimitives.ReadUInt16LittleEndian(end[20..]) != 0)
            throw new InvalidDataException("Недопустимый каталог ZIP.");
        return count;
    }

    private static ZipArchiveEntry SelectExecutable(ZipArchive zip, int count)
    {
        if (zip.Entries.Count != count) throw new InvalidDataException("Неверное число файлов в ZIP.");
        var allowed = new HashSet<string>(AllowedNames, StringComparer.Ordinal);
        ZipArchiveEntry? result = null;
        long remaining = MaxBytes;
        foreach (var entry in zip.Entries)
        {
            int type = (entry.ExternalAttributes >> 16) & 0xf000;
            const int forbidden = (int)(FileAttributes.Directory | FileAttributes.Device | FileAttributes.ReparsePoint);
            if (!allowed.Remove(entry.FullName) || type is not (0 or 0x8000) ||
                (entry.ExternalAttributes & forbidden) != 0 || entry.Length <= 0 || entry.Length > remaining ||
                entry.CompressedLength is <= 0 or > MaxBytes)
                throw new InvalidDataException("Недопустимая запись в ZIP.");
            remaining -= entry.Length;
            if (entry.FullName == Executable) result = entry;
        }
        return result ?? throw new InvalidDataException("В архиве нет исполняемого файла.");
    }

    private static byte[] CopyExecutable(ZipArchiveEntry entry, Stream destination)
    {
        using var source = entry.Open();
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = new byte[65536];
        long remaining = entry.Length;
        while (remaining > 0)
        {
            int n = source.Read(buffer, 0, (int)Math.Min(remaining, buffer.Length));
            if (n == 0) throw new InvalidDataException("Неполный файл обновления.");
            destination.Write(buffer, 0, n);
            hash.AppendData(buffer, 0, n);
            remaining -= n;
        }
        if (source.ReadByte() != -1) throw new InvalidDataException("Превышен заявленный размер файла.");
        return hash.GetHashAndReset();
    }

    private static void VerifyImage(FileStream file, Version version, string commitSha)
    {
        // PEReader and FileVersionInfo inspect data only. No assembly is loaded.
        using var image = new PEReader(file, PEStreamOptions.LeaveOpen);
        var headers = image.PEHeaders;
        var flags = headers.CoffHeader.Characteristics;
        if (headers.CoffHeader.Machine != Machine.Amd64 ||
            (flags & (Characteristics.ExecutableImage | Characteristics.Dll)) != Characteristics.ExecutableImage ||
            headers.PEHeader?.Magic != PEMagic.PE32Plus || headers.PEHeader.Subsystem != Subsystem.WindowsGui)
            throw new InvalidDataException("Ожидалось приложение Windows x64.");
        var info = FileVersionInfo.GetVersionInfo(file.Name);
        if (info.ProductName != "VpnOtpAssistant" ||
            !string.Equals(info.ProductVersion, $"{version}+{commitSha}", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Приложение, версия или коммит не соответствуют релизу.");
    }
}
