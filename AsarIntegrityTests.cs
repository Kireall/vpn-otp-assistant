#if DEBUG
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace VpnOtpAssistant;

internal static class AsarIntegrityTests
{
    internal static void Run()
    {
        // The executable resource and all file contents are synthetic. No
        // application installation, user profile or actual native code is used.
        var temp = Directory.CreateTempSubdirectory("vpn-archive-test-");
        string archivePath = Path.Combine(temp.FullName, "app.asar");
        string folder = archivePath + ".unpacked";
        string sub = Path.Combine(folder, "nested");
        string native = Path.Combine(sub, "fixture.node");
        string image = Path.Combine(sub, "fixture.ico");
        string unexpected = Path.Combine(sub, "unexpected");
        byte[] body = "firstsecond"u8.ToArray();
        string alpha = Packed(0, body[..5]);
        string beta = Packed(5, body[5..]);
        string valid = "{\"files\":{\"nested\":{\"files\":{\"a\":" + alpha + ",\"b\":" + beta + "}}}}";
        byte[] resource = Array.Empty<byte>();
        int calls = 0;
        bool Signed(string path)
        {
            if (!path.Equals(native, StringComparison.Ordinal)) throw new Exception("Unexpected signer invocation");
            calls++;
            return true;
        }

        void Fixture(string json)
        {
            var header = Encoding.UTF8.GetBytes(json);
            int padding = (4 - header.Length % 4) % 4;
            int aligned = header.Length + padding;
            using var output = new BinaryWriter(File.Create(archivePath));
            output.Write(4);
            output.Write(aligned + 8);
            output.Write(aligned + 4);
            output.Write(header.Length);
            output.Write(header);
            output.Write(new byte[padding]);
            output.Write(body);
            resource = Resource(header);
        }

        void Expect(bool expected, string label, bool permitSignature = false)
        {
            bool result;
            try
            {
                using var stream = File.OpenRead(archivePath);
                result = AsarIntegrity.CheckFixture(stream, resource, permitSignature ? Signed : _ => false);
            }
            catch (Exception ex) when (!expected &&
                ex is IOException or InvalidDataException or JsonException or FormatException)
            {
                return;
            }
            if (result != expected) throw new Exception("ASAR test failed: " + label);
        }

        try
        {
            Fixture(valid);
            Expect(true, "nested archive");
            resource = Resource(Encoding.UTF8.GetBytes(valid), "other.asar");
            Expect(false, "wrong resource");
            resource = Resource("wrong"u8.ToArray());
            Expect(false, "wrong header digest");
            Fixture(valid);
            using (var f = File.OpenWrite(archivePath)) { f.Position = f.Length - 1; f.WriteByte(0); }
            Expect(false, "changed payload");
            Fixture(valid);
            using (var f = File.OpenWrite(archivePath)) f.SetLength(f.Length - 1);
            Expect(false, "truncated payload");
            Fixture(valid);
            using (var f = File.OpenWrite(archivePath)) f.SetLength(f.Length + 1);
            Expect(false, "unknown trailing data");
            Fixture(valid);
            using (var f = File.OpenWrite(archivePath)) f.WriteByte(8);
            Expect(false, "invalid Pickle length");
            Fixture(valid.Replace(beta, Packed(4, body[5..])));
            Expect(false, "overlap");
            Fixture(valid.Replace("SHA256", "unsupported"));
            Expect(false, "unknown hash algorithm");
            foreach (string name in new[] { "..", "a", "A", ". ", "AUX", "x/y", "x\\\\y", "x:stream" })
            {
                Fixture(valid.Replace("\"b\":", "\"" + name + "\":"));
                Expect(false, "invalid or duplicate path");
            }
            Fixture(valid.Replace(beta, "{\"link\":\"a\"}"));
            Expect(false, "archive symlink");

            var original = "original"u8.ToArray();
            string unpack = JsonSerializer.Serialize(new
            {
                size = original.Length, unpacked = true, integrity = Integrity(original)
            });
            Fixture(valid.Replace("\"a\":", "\"fixture.node\":" + unpack + ",\"fixture.ico\":" + unpack + ",\"a\":"));
            Expect(false, "missing unpacked files");
            Directory.CreateDirectory(sub);
            File.WriteAllBytes(native, original);
            File.WriteAllBytes(image, original);
            Expect(true, "nested unpacked files");
            File.WriteAllBytes(unexpected, original);
            Expect(false, "extra unpacked file");
            File.Delete(unexpected);
            File.WriteAllBytes(image, "modified"u8.ToArray());
            Expect(false, "non-native file with bad digest", true);
            File.WriteAllBytes(image, original);
            File.WriteAllBytes(native, "synthetic signed payload"u8.ToArray());
            Expect(false, "native signature failed");
            Expect(true, "separate native signature", true);
            if (calls != 1) throw new Exception("Incorrect native verifier invocation count.");
        }
        finally
        {
            foreach (var name in new[] { unexpected, image, native, archivePath }) File.Delete(name);
            if (Directory.Exists(sub)) Directory.Delete(sub);
            if (Directory.Exists(folder)) Directory.Delete(folder);
            temp.Delete();
        }
    }

    private static byte[] Resource(byte[] header, string file = @"resources\app.asar") =>
        JsonSerializer.SerializeToUtf8Bytes(new[]
        {
            new { file, alg = "sha256", value = Convert.ToHexString(SHA256.HashData(header)) }
        });

    private static object Integrity(byte[] bytes) =>
        new { algorithm = "SHA256", hash = Convert.ToHexString(SHA256.HashData(bytes)) };

    private static string Packed(int start, byte[] bytes) =>
        JsonSerializer.Serialize(new { offset = start.ToString(System.Globalization.CultureInfo.InvariantCulture),
            size = bytes.Length, integrity = Integrity(bytes) });
}
#endif
