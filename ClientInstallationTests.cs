#if DEBUG
using System;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography.X509Certificates;

namespace VpnOtpAssistant;

internal static class ClientInstallationTests
{
    private static void Require(bool condition, string reason)
    {
        if (!condition) throw new InvalidOperationException("Client verification: " + reason);
    }

    internal static void Run(bool requireClient)
    {
        // Hypothetical metadata for future releases, not real software versions.
        foreach (string version in new[] { "3.9.0", "3.10.0", "4.0.0", "5.12.0.10", "6.1.2-100" })
            Require(ClientInstallation.ProductMatches("OpenVPN Connect", "OpenVPNConnect.exe", version), "version");
        Require(!ClientInstallation.ProductMatches("Other", "OpenVPNConnect.exe", "4.0.0"), "wrong product");
        Require(!ClientInstallation.ProductMatches("OpenVPN Connect", "Other.exe", "4.0.0"), "wrong binary");
        Require(!ClientInstallation.ProductMatches("OpenVPN Connect", "OpenVPNConnect.exe", "3.8.0"), "downgrade");
        Require(ClientUi.Label("  Trying to connect…", "Trying to connect ..."), "ellipsis style");
        Require(ClientUi.Label("MULTI‑FACTOR AUTHENTICATION", "Multi-factor authentication"), "label styling");
        Require(!ClientUi.Label("Send password", "Send") && !ClientUi.Label("Password", "Response"), "ambiguous label");

        // Regression test the subject checks in isolation. Without WinVerifyTrust
        // success, no subject (including these synthetic ones) could authorize the app.
        bool Publisher(string subject) => CodeSigning.OpenVpnPublisher(new X500DistinguishedName(subject));
        Require(Publisher("CN=New Certificate, O=OpenVPN Inc., C=US, SERIALNUMBER=3761256"), "certificate renewal");
        Require(!Publisher("CN=OpenVPN Inc., O=Other Inc., C=US, SERIALNUMBER=3761256"), "wrong organization");
        Require(!Publisher("CN=OpenVPN Inc., O=OpenVPN Inc., C=US, SERIALNUMBER=1234567"), "wrong registration");
        Require(!Publisher("CN=OpenVPN Inc., O=OpenVPN Inc., C=US"), "missing registration");
        Require(!Publisher("O=OpenVPN Inc., O=Other, C=US, SERIALNUMBER=3761256"), "ambiguous publisher");

        var here = typeof(ClientInstallationTests).Assembly.Location;
        using (var local = File.OpenRead(here))
            Require(!CodeSigning.Verify(local, out var status) && status != 0, "unsigned assembly");

        var sample = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe");
        if (File.Exists(sample))
        {
            using var microsoft = File.OpenRead(sample);
            Require(!CodeSigning.Verify(microsoft, out var status), "other vendor's binary");
            Console.WriteLine($"Different publisher rejected (WinVerifyTrust 0x{status:X8}).");
        }
        if (requireClient)
        {
            var result = ClientInstallation.Verify(out var installed);
            Require(result == ClientProblem.None, $"{result}, 0x{installed.SignatureStatus:X8}");
            var sw = Stopwatch.StartNew();
            for (int i=0; i<30; i++) Require(installed.Current(), "healthy installation changed unexpectedly");
            Console.WriteLine($"Trusted installation {installed.Version}. Mean metadata check {sw.Elapsed.TotalMilliseconds/30:F2} ms.");
        }

        var folder = Directory.CreateTempSubdirectory("VpnOtp-FileMark-");
        var path = Path.Combine(folder.FullName, "fixture.bin");
        var next = Path.Combine(folder.FullName, "next.bin");
        ClientInstallation.FileMark Read()
        {
            using var f = File.OpenRead(path);
            return ClientInstallation.FileMark.Read(f.SafeFileHandle);
        }
        try
        {
            File.WriteAllText(path, "original");
            var timestamp = File.GetLastWriteTimeUtc(path);
            var mark = Read();
            Require(mark == Read(), "stable file not recognized");
            File.WriteAllText(next, "modified");
            File.SetLastWriteTimeUtc(next, timestamp);
            File.Move(next, path, true);
            Require(mark != Read(), "replacement with preserved date and length");
            var gate = new Attempt();
            var utc = DateTime.UnixEpoch.AddSeconds(1);
            Require(gate.Step(Screen.Challenge, 0, true) == Decision.Submit, "initial window");
            gate.MarkUsed(100, utc);
            gate.ClientChanged();
            Require(gate.Step(Screen.Challenge, 1000) == Decision.Unbound, "leaked profile binding");
            Require(gate.Step(Screen.Challenge, 1200, true) == Decision.Submit, "new profile not recognized");
            Require(gate.DelayMs(1200, utc.AddSeconds(1)) == 28000, "lost replay protection after restart");
        }
        finally
        {
            File.Delete(next);
            File.Delete(path);
            folder.Delete();
        }
    }
}
#endif
