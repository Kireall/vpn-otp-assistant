using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace VpnOtpAssistant;

internal static class VaultTests
{
    internal static void Run()
    {
        var root = Directory.CreateTempSubdirectory("VpnOtpAssistant-Test-");
        string folder = Path.Combine(root.FullName, "VpnOtpAssistant");
        string file = Path.Combine(folder, "settings.bin");
        const string profile = "Демонстрационный профиль №1";
        byte[] synthetic = RandomNumberGenerator.GetBytes(32);
        try
        {
            var vault = new Vault(root.FullName);
            Require(!vault.Exists);
            vault.Delete();
            Require(!Directory.Exists(folder));
            vault.Save(profile, synthetic);
            Require(vault.Exists && vault.Profile() == profile);
            CheckPayload(vault, profile, synthetic);
            byte[] raw = File.ReadAllBytes(file);
            Require(raw.AsSpan().IndexOf(synthetic) < 0);
            Require(raw.AsSpan().IndexOf(Encoding.UTF8.GetBytes(profile)) < 0);
            Reject(() => vault.Payload("Другой профиль"));
            Reject(() => vault.Save(profile, Array.Empty<byte>()));
            Reject(() => vault.Save(new string('x', 8192), synthetic));
            Require(File.ReadAllBytes(file).AsSpan().SequenceEqual(raw));

            RandomNumberGenerator.Fill(synthetic);
            vault.Save("Second", synthetic);
            Require(vault.Profile() == "Second" && Directory.GetFiles(folder).Length == 1);
            CheckPayload(vault, "Second", synthetic);
            Reject(() => vault.Payload(profile));
            raw = File.ReadAllBytes(file);
            raw[raw.Length / 2] ^= 1;
            File.WriteAllBytes(file, raw);
            Reject(() => vault.Payload());
            File.WriteAllBytes(file, new byte[17 * 1024]);
            Reject(() => vault.Profile());
            vault.Delete();
            vault.Delete();
            Require(!vault.Exists);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(synthetic);
            if (File.Exists(file)) File.Delete(file);
            if (Directory.Exists(folder)) Directory.Delete(folder);
            root.Delete();
        }
    }

    private static void CheckPayload(Vault vault, string profile, byte[] expected)
    {
        byte[] actual = vault.Payload(profile);
        try { Require(actual.AsSpan().SequenceEqual(expected)); }
        finally { CryptographicOperations.ZeroMemory(actual); }
    }

    private static void Require(bool ok)
    {
        if (!ok) throw new InvalidOperationException("Vault self-test failed.");
    }

    private static void Reject(Action action)
    {
        try { action(); }
        catch (Exception e) when (e is InvalidDataException or CryptographicException or ArgumentException)
        {
            return;
        }
        throw new InvalidOperationException("Vault accepted invalid data.");
    }
}
