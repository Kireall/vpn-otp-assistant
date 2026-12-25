using System;
using System.Linq;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Threading;
using Microsoft.Win32;

namespace VpnOtpAssistant;

public partial class SetupWindow : Window
{
    private readonly Vault vault;
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromMilliseconds(250) };
    private byte[]? candidate;
    private readonly string bound;
    private int last = -1;
    private long expires;
    internal bool Saved { get; private set; }
    internal bool AutoStart => OnLogin.IsChecked == true;
    internal SetupWindow(Vault vault, string profile, bool startup, bool exists)
    {
        InitializeComponent();
        this.vault = vault;
        bound = profile;
        MaxHeight = Math.Min(MaxHeight, SystemParameters.WorkArea.Height - 14);
        Profile.Text = profile;
        OnLogin.IsChecked = startup;
        if (exists)
            Explanation.Text = "Ключ уже сохранён. Чтобы заменить его, выберите новый QR-код или введите ключ. Пока окно открыто, автоввод приостановлен.";
        Profile.TextChanged += (_, _) => RefreshSave();
        timer.Tick += (_, _) => Preview();
        Closed += (_, _) => Reset();
        Loaded += (_, _) => Profile.Focus();
        RefreshSave();
    }
    private void RefreshSave()
    {
        bool configured = !string.IsNullOrEmpty(bound) && KeyPanel.Visibility != Visibility.Visible
            && string.Equals(Profile.Text.Trim(), bound, StringComparison.Ordinal);
        Enable.Content = candidate != null || !configured ? "Код совпал, включить" : "Сохранить настройки";
        Enable.IsEnabled = (candidate != null || configured) && Profile.Text.Trim().Length != 0;
    }
    private void Warn(string text)
    {
        Error.Text = text;
        Error.Visibility = Visibility.Visible;
    }
    private void Reset()
    {
        timer.Stop();
        if (candidate != null) CryptographicOperations.ZeroMemory(candidate);
        candidate = null;
        Key.Clear();
        Digits.Text = "";
        last = -1;
        KeyPanel.Visibility = PreviewPanel.Visibility = Error.Visibility = Visibility.Collapsed;
        RefreshSave();
    }
    private void Manual(object sender, RoutedEventArgs e)
    {
        Reset();
        KeyPanel.Visibility = Visibility.Visible;
        Explanation.Text = "Введите ключ настройки Base32 или ссылку otpauth://totp/. Шестизначный код сюда не подходит.";
        Key.Focus();
        RefreshSave();
    }
    private void SelectQr(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Filter = "Изображение QR-кода|*.png;*.jpg;*.jpeg;*.bmp;*.gif", CheckFileExists = true,
            Title = "Выберите QR-код настройки VPN", AddToRecent = false,
            DereferenceLinks = false, Multiselect = false, RestoreDirectory = true
        };
        if (dialog.ShowDialog(this) != true) return;
        Reset();
        Explanation.Text = "Изображение обрабатывается локально. Для сохранения сверьте код с телефоном.";
        LoadCandidate(() => Enrollment.ReadQr(dialog.FileName));
    }
    private void UseKey(object sender, RoutedEventArgs e)
    {
        LoadCandidate(() => Enrollment.Parse(Key.Password));
        Key.Clear();
    }
    private void LoadCandidate(Func<byte[]> get)
    {
        try
        {
            candidate = get();
            KeyPanel.Visibility = Error.Visibility = Visibility.Collapsed;
            PreviewPanel.Visibility = Visibility.Visible;
            expires = Environment.TickCount64 + 120000;
            Preview();
            timer.Start();
            RefreshSave();
        }
        catch (FormatException ex) { Warn(ex.Message); }
        catch { Warn("Не удалось обработать ключ. Проверьте формат."); }
    }
    private void Preview()
    {
        if (Environment.TickCount64 > expires) { Reset(); Warn("Время проверки истекло. Выберите ключ ещё раз."); return; }
        var now = DateTime.UtcNow;
        int left = Enrollment.Remaining(now);
        if (candidate == null || left == last) return;
        if (last < 0 || left > last)
        {
            string otp = Enrollment.Code(candidate, now);
            Digits.Text = otp[..3] + " " + otp[3..];
        }
        Seconds.Text = $"Обновится через {left} с";
        last = left;
    }
    private void Dismiss(object sender, RoutedEventArgs e) => Close();
    private void Save(object sender, RoutedEventArgs e)
    {
        string profile = Profile.Text.Trim();
        if (profile.Length == 0 || profile.Any(char.IsControl)
            || profile is "Connect" or "Disconnect" or "Send" or "Cancel" or "Response" or "Multi-factor authentication")
        { Warn("Проверьте название профиля."); return; }
        if (!TrustedClient.CheckFiles()) { Warn("Не удалось подтвердить подлинность OpenVPN Connect. Настройки не сохранены. Если клиент обновляется, дождитесь завершения и повторите попытку."); return; }
        try
        {
            if (candidate != null)
            {
                if (Environment.TickCount64 > expires) { Reset(); Warn("Сверьте код заново."); return; }
                vault.Save(profile, candidate);
            }
            else if (bound.Length == 0 || bound != profile) { Warn("Для смены профиля выберите ключ заново."); return; }
            Saved = true;
            Close();
        }
        catch { Warn("Не удалось сохранить ключ. Проверьте доступ к локальной папке пользователя."); }
    }
}
