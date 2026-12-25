using System;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Threading;
using Microsoft.Win32;
using Forms = System.Windows.Forms;

namespace VpnOtpAssistant;

// Shared by all watcher generations. Never end the process with the VPN
// window disabled, Hello pending or a consent-bound OTP in flight.
internal static class ActivityGate
{
    private static int reserved;
    private static long holdUntil;
    internal static bool EnterLogin() => Interlocked.CompareExchange(ref reserved, 1, 0) == 0;
    internal static void EndLogin()
    {
        Volatile.Write(ref holdUntil, Environment.TickCount64 + 30000);
        Interlocked.Exchange(ref reserved, 0);
    }
    internal static bool EnterInstall()
    {
        if (Interlocked.CompareExchange(ref reserved, 2, 0) != 0) return false;
        if (Environment.TickCount64 >= Volatile.Read(ref holdUntil)) return true;
        EndInstall();
        return false;
    }
    internal static void EndInstall() => Interlocked.Exchange(ref reserved, 0);
}

internal enum UpdateState
{
    Waiting, Disabled, UnsupportedLocation, Checking, Current, Downloading, Pending,
    Restarting, NoAccess, Offline, VerificationFailed, WaitingForBuild, InstallFailed, RolledBack
}

internal sealed class UpdateController : IDisposable
{
    private const string Preferences = @"Software\VpnOtpAssistant";
    private const string Setting = "AutoUpdate";
    private readonly DispatcherTimer timer = new(DispatcherPriority.Background);
    private readonly Forms.ToolStripMenuItem status = new() { Enabled = false };
    private readonly Forms.ToolStripMenuItem check = new("Проверить обновления");
    private readonly Forms.ToolStripMenuItem automatic = new("Обновлять автоматически");
    private readonly Action<string> notify;
    private readonly Func<bool> idle;
    private readonly Action shutdown;
    private readonly Dispatcher ui;
    private UpdateOffer? pending;
    private CancellationTokenSource? current;
    private bool disposed;
    internal bool Installing { get; private set; }

    internal UpdateController(Forms.ContextMenuStrip menu, Action<string> balloon, Func<bool> canRestart,
        Action exit, Dispatcher dispatcher)
    {
        ui = dispatcher;
        notify = balloon;
        idle = canRestart;
        shutdown = exit;
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add(status);
        menu.Items.Add(check);
        menu.Items.Add(automatic);
        if (!UpdateInstaller.IsInstalled)
        {
            Set(UpdateState.UnsupportedLocation, "Установите автономный EXE в папку app");
            check.Enabled = automatic.Enabled = false;
            return;
        }
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(Preferences);
            automatic.Checked = key?.GetValue(Setting) is not 0;
        }
        catch { automatic.Checked = false; }
        check.Click += (_, _) => ui.InvokeAsync(() => CheckAsync(true));
        automatic.Click += (_, _) => Toggle();
        timer.Tick += async (_, _) =>
        {
            timer.Stop();
            if (pending != null) await InstallAsync();
            else await CheckAsync(false);
        };
        Set(automatic.Checked ? UpdateState.Waiting : UpdateState.Disabled,
            automatic.Checked ? "Ожидание проверки" : "Автообновление отключено");
        Schedule(TimeSpan.FromSeconds(15));
    }

    private void Set(UpdateState state, string text, bool alert = false)
    {
        if (disposed) return;
        Flow.RecordUpdate(state);
        status.Text = $"v{GitHubUpdates.Current} · {text}";
        if (alert) notify(text);
    }

    private void Schedule(TimeSpan delay)
    {
        timer.Stop();
        if (disposed || (!automatic.Checked && pending == null)) return;
        timer.Interval = delay;
        timer.Start();
    }

    private void Toggle()
    {
        if (disposed || Installing) return;
        try
        {
            using var key = Registry.CurrentUser.CreateSubKey(Preferences);
            key.SetValue(Setting, automatic.Checked ? 0 : 1, RegistryValueKind.DWord);
            automatic.Checked = !automatic.Checked;
        }
        catch { notify("Не удалось сохранить настройку обновлений."); return; }
        if (!automatic.Checked)
        {
            timer.Stop();
            current?.Cancel();
            pending = null;
            check.Enabled = current == null;
            Set(UpdateState.Disabled, "Автообновление отключено");
        }
        else
        {
            Set(UpdateState.Waiting, "Ожидание проверки");
            Schedule(TimeSpan.FromSeconds(1));
        }
    }

    private async Task CheckAsync(bool manual)
    {
        if (disposed || current != null || pending != null || Installing || (!manual && !automatic.Checked)) return;
        timer.Stop();
        check.Enabled = false;
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(10));
        current = timeout;
        TimeSpan retry = TimeSpan.FromMinutes(30);
        Set(UpdateState.Checking, "Проверяю GitHub…");
        try
        {
            void Download(Version v) => ui.InvokeAsync(() =>
            {
                if (current == timeout && !timeout.IsCancellationRequested)
                    Set(UpdateState.Downloading, $"Скачиваю v{v}…");
            });
            var result = await Task.Run(() => GitHubUpdates.CheckAsync(manual, Download, timeout.Token));
            timeout.Token.ThrowIfCancellationRequested();
            if (disposed) return;
            pending = result;
            if (result == null) Set(UpdateState.Current, "Установлена актуальная версия", manual);
            else Set(UpdateState.Pending, $"Готова v{result.Version}. Жду завершения входа.");
            retry = TimeSpan.FromHours(6);
        }
        catch (NoReleaseAccess)
        {
            Set(UpdateState.NoAccess, "Нет доступа к GitHub. Проверьте вход через Git Credential Manager.", manual);
        }
        catch (BuildPending)
        {
            Set(UpdateState.WaitingForBuild, "Жду завершения выпуска на GitHub", manual);
            retry = TimeSpan.FromMinutes(3);
        }
        catch (PreviousRollback)
        {
            Set(UpdateState.RolledBack, "После отката. Повторите установку вручную.", manual);
            retry = TimeSpan.FromHours(6);
        }
        catch (Exception e) when (e is OperationCanceledException or HttpRequestException)
        {
            if (manual || automatic.Checked)
                Set(UpdateState.Offline, "Не удалось связаться с GitHub. Повторю проверку позже.", manual);
        }
        catch
        {
            Set(UpdateState.VerificationFailed, "Не удалось проверить обновление. Сохранена текущая версия.", manual);
        }
        finally
        {
            current = null;
            if (!disposed)
            {
                check.Enabled = pending == null;
                Schedule(pending == null ? retry : TimeSpan.FromSeconds(2));
            }
        }
    }

    private async Task InstallAsync()
    {
        var update = pending;
        if (disposed || Installing || update == null) return;
        if (!idle() || !ActivityGate.EnterInstall())
        {
            Schedule(TimeSpan.FromSeconds(5));
            return;
        }
        Installing = true;
        automatic.Enabled = false;
        Set(UpdateState.Restarting, $"Устанавливаю v{update.Version}…");
        bool started;
        try { started = await Task.Run(() => UpdateInstaller.StartWorker(update.Version, update.ExeHash)); }
        catch { started = false; }
        if (started)
        {
            shutdown();
            return;
        }
        ActivityGate.EndInstall();
        Installing = false;
        pending = null;
        if (disposed) return;
        automatic.Enabled = check.Enabled = true;
        Set(UpdateState.InstallFailed, "Обновление не установлено. Продолжаю работу.", true);
        Schedule(TimeSpan.FromMinutes(30));
    }

    public void Dispose()
    {
        disposed = true;
        timer.Stop();
        current?.Cancel();
    }
}
