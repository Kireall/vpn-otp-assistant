#if DEBUG
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;

namespace VpnOtpAssistant;

internal static class UpdateInstallerTests
{
    internal static void Run()
    {
        // No real executables, process launches, installation paths or user files.
        var folder = Directory.CreateTempSubdirectory("vpn-update-test-");
        var old = Path.Combine(folder.FullName, "old.test");
        var candidate = Path.Combine(folder.FullName, "candidate.test");
        var backup = Path.Combine(folder.FullName, "backup.test");
        var failed = Path.Combine(folder.FullName, "failed.test");
        var originalBytes = "synthetic old version"u8.ToArray();
        var newBytes = "synthetic new version"u8.ToArray();
        var original = SHA256.HashData(originalBytes);
        var digest = SHA256.HashData(newBytes);
        var version = new Version(8, 4, 2);
        var launches = new List<bool>();

        static void Check(bool good, string label)
        {
            if (!good) throw new InvalidOperationException("Installer test failed: " + label);
        }
        static bool Same(string path, byte[] contents) => File.ReadAllBytes(path).AsSpan().SequenceEqual(contents);

        bool Exercise(Func<bool, bool> start, bool corruptCandidate = false)
        {
            File.WriteAllBytes(old, originalBytes);
            File.WriteAllBytes(candidate, corruptCandidate ? "modified"u8.ToArray() : newBytes);
            File.Delete(failed);
            launches.Clear();
            return UpdateInstaller.TestApply(folder.FullName, version, original, digest, isNew =>
            {
                launches.Add(isNew);
                return start(isNew);
            });
        }
        void CheckRollback(string label, int count)
        {
            Check(launches.Count == count && !launches[^1], label + " restarts original");
            Check(Same(old, originalBytes), label + " restores original");
            Check(File.ReadAllText(failed) == "8.4.2", label + " failure marker");
        }
        try
        {
            Check(!UpdateInstaller.IsInstalled, "developer builds cannot self-update");
            Check(UpdateInstaller.RunWorker(new[] { "--apply-update", "unexpected" }) != 0, "reject bad arguments");
            Check(Exercise(_ => true), "successful installation");
            Check(launches.Count == 1 && launches[0] && Same(old, newBytes)
                && Same(backup, originalBytes) && !File.Exists(failed), "healthy installation");
            Check(!Exercise(isNew => !isNew), "new version signalled no readiness");
            CheckRollback("missing readiness", 2);
            Check(!Exercise(isNew => isNew ? throw new IOException() : true), "failed to launch new version");
            CheckRollback("failed launch", 2);
            Check(!Exercise(_ => true, corruptCandidate: true), "invalid candidate");
            CheckRollback("candidate validation", 1);

            File.Delete(failed);
            File.WriteAllBytes(candidate, newBytes);
            File.WriteAllText(old, "unrelated file");
            launches.Clear();
            Check(!UpdateInstaller.TestApply(folder.FullName, version, original, digest,
                isNew => { launches.Add(isNew); return true; }), "changed original");
            Check(launches.Count == 0 && File.ReadAllText(old) == "unrelated file", "no unrelated file modified");
        }
        finally
        {
            foreach (var file in new[] { old, candidate, backup, failed }) File.Delete(file);
            folder.Delete();
        }
    }
}
#endif
