#if DEBUG
using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace VpnOtpAssistant;

internal static class UpdatePackageTests
{
    internal static void Run()
    {
        var folder = Directory.CreateTempSubdirectory("VpnOtpAssistant-Package-");
        string zip = Path.Combine(folder.FullName, "input.zip");
        string candidate = Path.Combine(folder.FullName, "pending.exe");
        string nested = Path.Combine(folder.FullName, "nested");
        const string exe = "VpnOtpAssistant.exe";
        const string name = "VpnOtpAssistant-1.2.3-win-x64.zip";
        const string commit = "abcdef0123456789abcdef0123456789abcdef01";
        byte[] original = "existing candidate"u8.ToArray();
        byte[] synthetic = "synthetic content, not a program"u8.ToArray();

        string Archive(params (string Name, int Attributes, byte[] Data)[] files)
        {
            using (var output = File.Create(zip))
            using (var archive = new ZipArchive(output, ZipArchiveMode.Create))
            {
                foreach (var spec in files)
                {
                    var entry = archive.CreateEntry(spec.Name);
                    entry.ExternalAttributes = spec.Attributes;
                    using var stream = entry.Open();
                    stream.Write(spec.Data);
                }
            }
            return Digest(zip);
        }

        void Reject(string label, string hash, string? checksum = null, string archive = name,
            string sha = commit, string? destination = null)
        {
            try
            {
                UpdatePackage.VerifyAndExtract(zip, Encoding.ASCII.GetBytes(checksum ?? $"{hash}  {name}\n"),
                    archive, hash, new Version(1, 2, 3), sha, destination ?? candidate);
                throw new InvalidOperationException("Unexpected package acceptance: " + label);
            }
            catch (Exception e) when (e is InvalidDataException ||
                (label == "not a PE" && e is BadImageFormatException or IOException))
            {
                Check(File.ReadAllBytes(candidate).SequenceEqual(original), "previous candidate changed");
                Check(Directory.GetFiles(folder.FullName).Length == 2, "unexpected extracted file");
            }
        }

        try
        {
            File.WriteAllBytes(candidate, original);
            var file = (exe, 0, synthetic);
            string hash = Archive(file);
            Reject("wrong hash", new string('0', 64));
            Reject("non-hex hash", new string('g', 64));
            Reject("wrong checksum name", hash, $"{hash}  unrelated.zip\n");
            Reject("extra line", hash, $"{hash}  {name}\r\n{hash}  {name}\n");
            Reject("ambiguous separator", hash, $"{hash} {name}");
            Reject("unrelated archive", hash, archive: "VpnOtpAssistant-2.0.0-win-x64.zip");
            Reject("short revision", hash, sha: "abcde");
            Reject("not a PE", hash);
            Reject("reserved destination", hash, destination: candidate + ":stream");
            Reject("overwrite input", hash, destination: zip);
            Reject("duplicate executable", Archive(file, file));
            Reject("extra executable", Archive(file, ("other.exe", 0, synthetic)));
            Reject("case collision", Archive(file, ("vpnotpassistant.exe", 0, synthetic)));
            Reject("missing executable", Archive(("README.md", 0, synthetic)));
            Reject("nested path", Archive(("nested/" + exe, 0, synthetic)));
            Reject("Windows path", Archive((@"nested\" + exe, 0, synthetic)));
            Reject("parent path", Archive(("nested/../" + exe, 0, synthetic)));
            Reject("directory", Archive((exe, (int)FileAttributes.Directory, synthetic)));
            Reject("reparse entry", Archive((exe, (int)FileAttributes.ReparsePoint, synthetic)));
            Reject("Unix symlink", Archive((exe, unchecked((int)0xa1ff0000), synthetic)));
            Check(!Directory.Exists(nested), "archive controlled a path");
            Archive(file);
            byte[] badSize = File.ReadAllBytes(zip);
            int directory = BinaryPrimitives.ReadInt32LittleEndian(badSize.AsSpan(badSize.Length - 6));
            BinaryPrimitives.WriteInt32LittleEndian(badSize.AsSpan(directory + 24), 180 * 1024 * 1024 + 1);
            File.WriteAllBytes(zip, badSize);
            Reject("excess uncompressed size", Digest(zip));
            Archive(file);
            using (var stream = File.OpenWrite(zip)) stream.SetLength(stream.Length - 1);
            Reject("truncated archive", Digest(zip));

            // A Git checkout built with the .NET 8 SDK supplies a local Debug
            // apphost carrying the exact version + commit in its PE resources.
            // Package this fixture as data only. It is never run or installed.
            string host = Path.Combine(AppContext.BaseDirectory, exe);
            if (!File.Exists(host) || RuntimeInformation.ProcessArchitecture != Architecture.X64) return;
            string[] metadata = (FileVersionInfo.GetVersionInfo(host).ProductVersion ?? "").Split('+');
            if (metadata.Length != 2 || metadata[1].Length != 40 || !metadata[1].All(char.IsAsciiHexDigit) ||
                !Version.TryParse(metadata[0], out var version) || version.Build < 0 || version.Revision != -1)
                return; // Source archives without a Git commit have no revision metadata.
            string fullName = $"VpnOtpAssistant-{version}-win-x64.zip";
            hash = Archive((exe, 0, File.ReadAllBytes(host)), ("README.md", 0, synthetic));
            var sums = Encoding.ASCII.GetBytes($"{hash}  {fullName}\r\n");
            var wrong = metadata[1] == commit ? new string('0', 40) : commit;
            try
            {
                UpdatePackage.VerifyAndExtract(zip, sums, fullName, hash, version, wrong, candidate);
                throw new InvalidOperationException("Wrong commit accepted.");
            }
            catch (InvalidDataException) { Check(File.ReadAllBytes(candidate).SequenceEqual(original), "rollback"); }
            var digest = UpdatePackage.VerifyAndExtract(zip, sums, fullName, hash, version, metadata[1], candidate);
            Check(digest == Digest(host) && Digest(candidate) == digest, "executable digest");
            Check(Directory.GetFiles(folder.FullName).Length == 2, "extracted additional files");
        }
        finally
        {
            File.Delete(candidate);
            File.Delete(zip);
            folder.Delete();
        }
    }

    private static string Digest(string path)
    {
        using var input = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(input)).ToLowerInvariant();
    }

    private static void Check(bool ok, string name)
    {
        if (!ok) throw new InvalidOperationException("Update package test failed: " + name);
    }
}
#endif
