using System;
using FormatException = System.FormatException;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using OtpNet;
using ZXing;
using ZXing.QrCode;

namespace VpnOtpAssistant;

internal static class EnrollmentTests
{
    private const string TestKey = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    private const string TestUri = "otpauth://totp/Example%3Afixture?secret=" + TestKey
        + "&digits=6&period=30&algorithm=SHA1&issuer=Example";

    internal static void Run()
    {
        // Public RFC 6238 Appendix B sample keys, six-digit truncation at t=59.
        DateTime time = DateTime.UnixEpoch.AddSeconds(59);
        foreach (var (algorithm, length, expected) in new[]
        {
            ("SHA1", 20, "287082"), ("SHA256", 32, "119246"), ("SHA512", 64, "693936")
        })
        {
            const string fixture = "1234567890123456789012345678901234567890123456789012345678901234";
            string key = Base32Encoding.ToString(Encoding.ASCII.GetBytes(fixture[..length]));
            byte[] payload = Enrollment.Parse($"otpauth://totp/test?secret={Uri.EscapeDataString(key)}&algorithm={algorithm}");
            Check(Enrollment.Code(payload, time) == expected, algorithm);
        }
        Check(Enrollment.Remaining(time) == 1 && Enrollment.Remaining(time.AddSeconds(1)) == 30, "time boundary");
        byte[] raw = Enrollment.Parse("gezdgnbv gy3tqojq-gezdgnbv gy3tqojq");
        Check(CryptographicOperations.FixedTimeEquals(raw, Enrollment.Parse(TestUri)), "normalization");
        Check(Enrollment.Code(raw, DateTime.UnixEpoch.AddSeconds(1111111109)) == "081804", "leading zero");
        foreach (string bad in new[]
        {
            "", "123456", TestKey + "!", TestKey + "=", TestKey + "A",
            "otpauth://totp/missing?issuer=sample", "https://example.org/?secret=" + TestKey,
            TestUri.Replace("/totp/", "/hotp/"), TestUri.Replace("digits=6", "digits=8"),
            TestUri.Replace("period=30", "period=60"), TestUri.Replace("SHA1", "MD5"),
            TestUri + "&SECRET=" + TestKey, TestUri + "&counter=0"
        })
            Reject(() => Enrollment.Parse(bad));
        Reject(() => Enrollment.Code(Array.Empty<byte>(), time));

        // Only the synthetic QR data below is ever written to the test directory.
        string path = Path.Combine(Path.GetTempPath(), "vpn-otp-test-" + Guid.NewGuid().ToString("N") + ".png");
        try
        {
            SaveFixture(path, TestUri);
            Check(CryptographicOperations.FixedTimeEquals(raw, Enrollment.ReadQr(path)), "QR round trip");
            SaveFixture(path, TestUri, TestUri.Replace("fixture", "second"));
            Reject(() => Enrollment.ReadQr(path));
            SaveFixture(path, "https://example.org/");
            Reject(() => Enrollment.ReadQr(path));
            File.WriteAllBytes(path, new byte[] { 1, 2, 3 });
            Reject(() => Enrollment.ReadQr(path));
        }
        finally { File.Delete(path); }
    }

    private static void SaveFixture(string path, params string[] data)
    {
        const int side = 384;
        int width = side * data.Length;
        byte[] pixels = new byte[width * side];
        for (int n = 0; n < data.Length; n++)
        {
            var qr = new QRCodeWriter().encode(data[n], BarcodeFormat.QR_CODE, side, side);
            for (int y = 0; y < side; y++)
                for (int x = 0; x < side; x++)
                    pixels[y * width + side * n + x] = qr[x,y] ? (byte)0 : (byte)255;
        }
        var image = BitmapSource.Create(width, side, 96, 96, PixelFormats.Gray8, null, pixels, width);
        var png = new PngBitmapEncoder();
        png.Frames.Add(BitmapFrame.Create(image));
        using var file = File.Create(path);
        png.Save(file);
    }

    private static void Reject(Action action)
    {
        try { action(); }
        catch (FormatException) { return; }
        throw new InvalidOperationException("Enrollment accepted invalid test input.");
    }

    private static void Check(bool ok, string test)
    {
        if (!ok) throw new InvalidOperationException("Enrollment test failed: " + test);
    }
}
