using System;
using FormatException = System.FormatException;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using OtpNet;
using ZXing;

namespace VpnOtpAssistant;

internal static class Enrollment
{
    private const int Period = 30;
    private const int Digits = 6;
    private const byte FormatVersion = 1;
    private const string Prefix = "otpauth://totp/";
    private const string BadKey = "Проверьте ключ Base32 или ссылку otpauth для TOTP.";
    private sealed class InputError(string message) : FormatException(message) { }

    // Only the format version, hash mode and binary key are retained.
    // Never persist the QR, account name, issuer or any other metadata.
    internal static byte[] Parse(string text)
    {
        if (string.IsNullOrWhiteSpace(text) || text.Length > 4096) throw new InputError(BadKey);
        string keyText = text.Trim();
        byte algorithm = 1;
        if (keyText.StartsWith("otpauth:", StringComparison.OrdinalIgnoreCase))
        {
            if (!keyText.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase)
                || !Uri.TryCreate(keyText, UriKind.Absolute, out var uri)
                || uri.Host != "totp" || uri.Fragment.Length != 0 || uri.Query.Length <= 1)
                throw new InputError("Требуется QR-код настройки TOTP для рабочего VPN.");

            var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string item in uri.Query[1..].Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                int pos = item.IndexOf('=');
                if (pos <= 0 || !fields.TryAdd(Uri.UnescapeDataString(item[..pos]),
                        Uri.UnescapeDataString(item[(pos + 1)..])))
                    throw new InputError(BadKey);
            }
            if (fields.GetValueOrDefault("digits", "6") != "6"
                || fields.GetValueOrDefault("period", "30") != "30"
                || fields.ContainsKey("counter") || fields.ContainsKey("encoder"))
                throw new InputError("Поддерживается TOTP из 6 цифр с интервалом 30 секунд.");

            algorithm = fields.GetValueOrDefault("algorithm", "SHA1").ToUpperInvariant() switch
            {
                "SHA1" => 1, "SHA256" => 2, "SHA512" => 3,
                _ => throw new InputError("Неизвестный алгоритм TOTP.")
            };
            keyText = fields.GetValueOrDefault("secret", "");
        }

        string compact = keyText.Replace(" ", "").Replace("-", "").ToUpperInvariant();
        string base32 = compact.TrimEnd('=');
        if (base32.Length is < 16 or > 205
            || base32.Length % 8 is 1 or 3 or 6
            || (base32.Length != compact.Length && compact.Length != ((base32.Length + 7) / 8) * 8))
            throw new InputError(BadKey);
        foreach (char c in base32)
            if (c is not (>= 'A' and <= 'Z' or >= '2' and <= '7')) throw new InputError(BadKey);

        byte[] key = Base32Encoding.ToBytes(base32);
        try
        {
            if (Base32Encoding.ToString(key).TrimEnd('=') != base32) throw new InputError(BadKey);
            var payload = new byte[key.Length + 2];
            payload[0] = FormatVersion;
            payload[1] = algorithm;
            key.CopyTo(payload, 2);
            return payload;
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    internal static string Code(byte[] payload, DateTime utc)
    {
        if (utc.Kind != DateTimeKind.Utc || utc < DateTime.UnixEpoch)
            throw new ArgumentException("Проверьте системное время.");
        const string invalid = "Не удалось прочитать настройки TOTP.";
        if (payload.Length is < 12 or > 130 || payload[0] != FormatVersion)
            throw new FormatException(invalid);
        var mode = payload[1] switch
        {
            1 => OtpHashMode.Sha1, 2 => OtpHashMode.Sha256, 3 => OtpHashMode.Sha512,
            _ => throw new FormatException(invalid)
        };
        byte[] key = payload[2..];
        try { return new Totp(key, Period, mode, Digits).ComputeTotp(utc); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    internal static int Remaining(DateTime utc)
    {
        if (utc.Kind != DateTimeKind.Utc || utc < DateTime.UnixEpoch)
            throw new ArgumentException("Проверьте системное время.");
        return Period - (int)(new DateTimeOffset(utc).ToUnixTimeSeconds() % Period);
    }

    internal static byte[] ReadQr(string localPath)
    {
        try
        {
            if (!Path.IsPathFullyQualified(localPath) || !char.IsAsciiLetter(localPath[0])
                || localPath[1] != ':' || localPath[2..].Contains(':')
                || new DriveInfo(localPath[..3]).DriveType is not (DriveType.Fixed or DriveType.Removable))
                throw new InputError("Выберите файл с локального диска.");

            localPath = Path.GetFullPath(localPath);
            string current = localPath[..3];
            foreach (string part in localPath[3..].Split(Path.DirectorySeparatorChar))
            {
                current = Path.Combine(current, part);
                if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                    throw new InputError("Выберите локальную копию без ссылок и облачной синхронизации.");
            }

            using var file = File.OpenRead(localPath);
            if (file.Length is <= 0 or > 16 * 1024 * 1024)
                throw new InputError("Выберите непустое изображение размером до 16 МБ.");
            // Decode through a stream, so no URI or account metadata can initiate a download.
            var decoder = BitmapDecoder.Create(file,
                BitmapCreateOptions.IgnoreColorProfile | BitmapCreateOptions.PreservePixelFormat,
                BitmapCacheOption.None);
            if (decoder is not (PngBitmapDecoder or JpegBitmapDecoder or BmpBitmapDecoder or GifBitmapDecoder)
                || decoder.Frames.Count != 1)
                throw new InputError("Нужен один кадр PNG, JPG, BMP или GIF.");
            var frame = decoder.Frames[0];
            int width = frame.PixelWidth, height = frame.PixelHeight;
            if (width is < 21 or > 4096 || height is < 21 or > 4096 || width * height > 10_000_000)
                throw new InputError("Обрежьте изображение до области QR-кода.");

            byte[] pixels = new byte[width * height];
            try
            {
                var gray = new FormatConvertedBitmap(frame, PixelFormats.Gray8, null, 0);
                gray.CopyPixels(pixels, width, 0);
                var reader = new BarcodeReaderGeneric();
                reader.Options.PossibleFormats = new[] { BarcodeFormat.QR_CODE };
                reader.Options.TryHarder = true;
                var codes = reader.DecodeMultiple(pixels, width, height, RGBLuminanceSource.BitmapFormat.Gray8);
                if (codes is not { Length: 1 })
                    throw new InputError("На изображении должен быть ровно один читаемый QR-код.");
                if (!codes[0].Text.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase))
                    throw new InputError("Нужен QR-код настройки TOTP для рабочего VPN.");
                return Parse(codes[0].Text);
            }
            finally { CryptographicOperations.ZeroMemory(pixels); }
        }
        catch (InputError) { throw; }
        catch (Exception)
        {
            // Downstream imaging exceptions can include file names or decoded data.
            throw new FormatException("Не удалось прочитать изображение. Проверьте файл или введите ключ вручную.");
        }
    }
}
