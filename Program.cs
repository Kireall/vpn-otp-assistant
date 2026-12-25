using System;
using System.IO;
using System.Threading;
using System.Windows;
using Microsoft.Win32;
using Forms = System.Windows.Forms;

namespace VpnOtpAssistant;

internal static class Startup
{
    private const string Key = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string Name = "VpnOtpAssistant";
    private static string Command => $"\"{Environment.ProcessPath}\" --tray";
    internal static bool Enabled
    {
        get
        {
            using var key = Registry.CurrentUser.OpenSubKey(Key);
            return string.Equals(key?.GetValue(Name) as string, Command, StringComparison.OrdinalIgnoreCase);
        }
    }
    internal static void Set(bool enabled)
    {
        if (enabled == Enabled) return;
        using var key = Registry.CurrentUser.CreateSubKey(Key);
        if (enabled)
        {
            string folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "VpnOtpAssistant", "app");
            if (!string.Equals(Path.GetDirectoryName(Environment.ProcessPath), folder, StringComparison.OrdinalIgnoreCase)
                || key.GetValue(Name) != null)
                throw new IOException();
            key.SetValue(Name, Command, RegistryValueKind.String);
        }
        else key.DeleteValue(Name, false);
    }
}

internal static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        if (args.Length > 0 && args[0] == "--apply-update") return UpdateInstaller.RunWorker(args);
        if (args is ["--update-status"]) { Console.WriteLine(Flow.LastUpdate()); return 0; }
        if (args is ["--verify-client"]) return ClientInstallation.Diagnose();
        if (args is ["--hello-status"])
            return System.Threading.Tasks.Task.Run(WindowsHello.StatusAsync).GetAwaiter().GetResult();
        if (args is ["--test-hello"]) return WindowsHello.Test();
        if (args is ["--check"])
            return System.Threading.Tasks.Task.Run(ClientUi.CheckCurrentWindow).GetAwaiter().GetResult();
#if DEBUG
        if (args is ["--update-probe"])
            return System.Threading.Tasks.Task.Run(GitHubUpdates.ProbeAsync).GetAwaiter().GetResult();
        if (args is ["--self-test"] or ["--ci-test"] or ["--ui-test"])
        {
            try
            {
                if (args[0] == "--ui-test")
                {
                    AutomationTests.Run();
                }
                else
                {
                    EnrollmentTests.Run();
                    VaultTests.Run();
                    AttemptTests.Run();
                    SetupTests.Run();
                    AsarIntegrityTests.Run();
                    UpdateInstallerTests.Run();
                    UpdatePackageTests.Run();
                    GitHubUpdateTests.Run();
                    bool requireClient = args[0] == "--self-test";
                    ClientInstallationTests.Run(requireClient);
                    if ((requireClient && !TrustedClient.CheckFiles()) || TrustedClient.StillActive(IntPtr.Zero, 0))
                        throw new InvalidOperationException("Client verification failed.");
                }
                Console.WriteLine("OK " + args[0]);
                return 0;
            }
            catch (Exception ex) { Console.Error.WriteLine(ex); return 1; }
        }
#endif
        if (args.Length > 0 && args is not ["--tray"]) return 2;
        try
        {
            if (UpdateInstaller.AnotherUpdateInProgress) return 0;
            using var single = new Mutex(true, @"Local\VpnOtpAssistant.Instance", out bool first);
            using var signal = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\VpnOtpAssistant.Show");
            if (!first)
            {
                if (args.Length == 0) signal.Set();
                return 0;
            }
            Flow.Start();
            var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
            using var tray = new Tray(app);
            var wait = ThreadPool.RegisterWaitForSingleObject(signal, (_, _) =>
                app.Dispatcher.InvokeAsync(() => tray.Open()), null, Timeout.Infinite, false);
            try
            {
                app.Startup += (_, _) =>
                {
                    tray.Begin(args.Length == 0);
                    UpdateInstaller.SignalReady();
                };
                return app.Run();
            }
            finally { wait.Unregister(null); }
        }
        catch (Exception)
        {
            MessageBox.Show("Не удалось запустить помощник. Автоввод отключён. Можно подключиться к VPN вручную.",
                "Автоввод VPN", MessageBoxButton.OK, MessageBoxImage.Warning);
            return 1;
        }
    }
}

internal sealed class Tray : IDisposable
{
    private readonly Application app;
    private readonly Vault vault = new();
    private readonly Forms.NotifyIcon icon;
    private readonly Forms.ToolStripMenuItem status;
    private readonly Forms.ToolStripMenuItem pause;
    private readonly Forms.ToolStripMenuItem startup;
    private readonly Forms.ToolStripMenuItem forget;
    private readonly UpdateController updates;
    private Watcher? watcher;
    private SetupWindow? setup;
    private bool exiting;
    private bool paused;
    private int generation;

    internal Tray(Application application)
    {
        app = application;
        var menu = new Forms.ContextMenuStrip();
        status = new Forms.ToolStripMenuItem("Ожидаю настройки") { Enabled = false };
        menu.Items.Add(status);
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add("Настройки…", null, (_, _) => Open());
        pause = new Forms.ToolStripMenuItem("Приостановить", null, (_, _) => TogglePause());
        menu.Items.Add(pause);
        startup = new Forms.ToolStripMenuItem("Запускать при входе в Windows", null, (_, _) =>
        {
            try { Startup.Set(!Startup.Enabled); startup!.Checked = Startup.Enabled; }
            catch { WarnStartup(); }
        });
        menu.Items.Add(startup);
        forget = new Forms.ToolStripMenuItem("Удалить ключ…", null, (_, _) => Forget());
        menu.Items.Add(forget);
        updates = new UpdateController(menu, Balloon,
            () => !exiting && !paused && setup == null && watcher != null && !menu.Visible &&
                app.Windows.Count == 0 && !TrustedClient.TryGet(out _, out _, out _),
            Exit, application.Dispatcher);
        menu.Opening += (_, e) => e.Cancel = updates.Installing;
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add("Выход", null, (_, _) => Exit());
        icon = new Forms.NotifyIcon
        {
            Text = "Автоввод VPN",
            Icon = System.Drawing.Icon.ExtractAssociatedIcon(Environment.ProcessPath!) ?? System.Drawing.SystemIcons.Shield,
            ContextMenuStrip = menu, Visible = true
        };
        icon.DoubleClick += (_, _) => Open();
    }

    private void Status(string message)
    {
        status.Text = message;
        icon.Text = message.Length > 62 ? message[..61] + "…" : message;
    }
    private void Stop()
    {
        ++generation;
        watcher?.Dispose();
        watcher = null;
    }
    private void Resume()
    {
        Stop();
        if (exiting) return;
        pause.Text = paused ? "Возобновить" : "Приостановить";
        try
        {
            pause.Enabled = forget.Enabled = startup.Enabled = vault.Exists && setup == null;
            if (setup != null || !vault.Exists || paused)
            {
                Status(paused ? "Автоввод на паузе" : "Ожидаю настройки");
                return;
            }
            string name = vault.Profile();
            int id = generation;
            watcher = new Watcher(vault, name, s => app.Dispatcher.InvokeAsync(() =>
            {
                if (generation == id)
                {
                    Status(s);
                    if (s.StartsWith("Проверка OpenVPN") || s.StartsWith("Вернитесь в окно")
                        || s.StartsWith("Повторный вход.") || s.StartsWith("Windows Hello недоступен")) Balloon(s);
                }
            }));
            watcher.Start();
        }
        catch { Status("Настройки недоступны. Откройте помощник."); }
    }
    internal void Begin(bool interactive)
    {
        try { startup.Checked = Startup.Enabled; } catch { startup.Enabled = false; }
        if (interactive)
        {
            try
            {
                if (vault.Exists)
                {
                    _ = vault.Profile();
                    Resume();
                    Balloon("Помощник запущен. Настройки доступны по двойному щелчку на значке в трее.");
                    return;
                }
            }
            catch { }
            Open();
        }
        else Resume();
    }
    private void TogglePause() { paused = !paused; Resume(); }
    private void Balloon(string text) =>
        icon.ShowBalloonTip(4500, "Автоввод VPN", text, Forms.ToolTipIcon.Info);

    internal void Open()
    {
        if (exiting || updates.Installing) return;
        if (setup != null) { setup.WindowState = WindowState.Normal; setup.Activate(); return; }
        bool exists = false;
        string profile = "";
        try { exists = vault.Exists; if (exists) profile = vault.Profile(); }
        catch { MessageBox.Show("Настройки не читаются. При необходимости подключите ключ заново."); }
        Stop();
        pause.Enabled = forget.Enabled = startup.Enabled = false;
        Status("Настройка. Автоввод на паузе");
        var dialog = new SetupWindow(vault, profile, startup.Checked, exists);
        setup = dialog;
        dialog.Closed += (_, _) =>
        {
            setup = null;
            if (exiting) return;
            if (!dialog.Saved && !exists) { Exit(); return; }
            if (dialog.Saved)
            {
                paused = false;
                try { Startup.Set(dialog.AutoStart); startup.Checked = Startup.Enabled; }
                catch { WarnStartup(); }
                Balloon("Откройте нужный профиль в OpenVPN Connect. Нажмите Connect и оставьте окно активным.");
            }
            Resume();
        };
        dialog.Show();
    }

    private static void WarnStartup() => MessageBox.Show(
        "Не удалось изменить автозапуск. Проверьте размещение программы в локальной папке пользователя.",
        "Автоввод VPN", MessageBoxButton.OK, MessageBoxImage.Warning);

    private void Forget()
    {
        if (MessageBox.Show("Удалить сохранённый ключ с этого компьютера и отключить автозапуск? Ключ на телефоне останется.",
                "Автоввод VPN", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No)
            != MessageBoxResult.Yes) return;
        Stop();
        try { vault.Delete(); }
        catch { MessageBox.Show("Не удалось удалить ключ. Автоввод остановлен."); return; }
        try { Startup.Set(false); } catch { WarnStartup(); }
        Exit();
    }
    private void Exit()
    {
        exiting = true;
        Stop();
        app.Shutdown();
    }
    public void Dispose()
    {
        updates.Dispose();
        Stop();
        icon.Visible = false;
        icon.ContextMenuStrip?.Dispose();
        icon.Icon?.Dispose();
        icon.Dispose();
    }
}
