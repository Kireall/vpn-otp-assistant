using System;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Windows.Automation;
using System.Threading.Tasks;

namespace VpnOtpAssistant;

internal enum Screen { Other, Ready, DifferentProfile, Connecting, Challenge, Incomplete, Connected, Disconnecting }
internal enum Decision { Wait, Unbound, Submit }

internal sealed class Attempt
{
    private long until = -1;
    private long hardStop = -1;
    private long lastPeriod = -1;
    private long nextAllowed = -1;
    private bool consumed;
    internal bool Consumed => consumed;

    internal void Reset() { until = hardStop = -1; }
    internal void ClientChanged() { Reset(); consumed = false; }

    // The selected profile must be visible now or have been verified just before
    // the challenge. A connection boundary ends the previous challenge even
    // when Ready only flashes between two polls of the same Electron window.
    internal Decision Step(Screen view, long now, bool profileVisible = false)
    {
        if (view is Screen.Connected or Screen.Disconnecting)
        {
            ClientChanged();
            return Decision.Wait;
        }
        if (view is Screen.DifferentProfile or Screen.Other) Reset();
        if (view == Screen.Ready)
        {
            consumed = false;
            until = now + 12000;
            hardStop = now + 40000;
        }
        // Chromium may expose the already-open modal on the very first poll.
        // A visible, verified card can bind this attempt even if Ready was missed.
        if (!consumed && hardStop < 0 && (view == Screen.Connecting ||
                (view == Screen.Challenge && profileVisible)))
        {
            until = now + 12000;
            hardStop = now + 40000;
        }
        if (view == Screen.Connecting && now <= until) until = Math.Min(hardStop, now + 12000);
        if (view != Screen.Challenge) return Decision.Wait;
        if (now > until) return Decision.Unbound;
        // Fill and PreparePrompt both re-read the field and the button before
        // consent. OTP freshness only matters after Windows Hello has returned.
        consumed = true;
        Reset();
        return Decision.Submit;
    }

    internal void MarkUsed(long now, DateTime utc)
    {
        lastPeriod = new DateTimeOffset(utc).ToUnixTimeSeconds() / 30;
        nextAllowed = now + 12000;
    }

    // Authorization belongs to a new prompt. Reuse protection belongs to the
    // last OTP that was sent and survives connection/window changes.
    internal long DelayMs(long now, DateTime utc) =>
        Math.Max(0L, Math.Max(nextAllowed - now,
            (lastPeriod + 1) * 30000 - new DateTimeOffset(utc).ToUnixTimeMilliseconds()));
}

internal sealed record View(Screen Kind, AutomationElement? Field = null, AutomationElement? Submit = null,
    bool ProfileVisible = false, AutomationElement? Cancel = null);

internal static class ClientUi
{
    // Read-only check for the currently displayed OpenVPN window. No key or
    // field value is requested. The only output is a fixed state description.
    internal static int CheckCurrentWindow()
    {
        Console.WriteLine("Last attempt: " + Flow.Last());
        try
        {
            var issue = ClientInstallation.Verify(out _);
            if (issue != ClientProblem.None) { Console.WriteLine("OpenVPN verification: " + issue); return 2; }
            var profile = new Vault().Profile();
            foreach (var client in System.Diagnostics.Process.GetProcessesByName("OpenVPNConnect"))
            using (client)
            {
                var handle = client.MainWindowHandle;
                if (handle == IntPtr.Zero || !TrustedClient.IsOriginal(handle, client.Id))
                    continue;
                Thread.Sleep(200);
                var view = Read(handle, client.Id, profile);
                if (view.Kind == Screen.Other) { Thread.Sleep(600); view = Read(handle, client.Id, profile); }
                Console.WriteLine($"Screen={view.Kind}, profileConfirmed={view.ProfileVisible || view.Kind is Screen.Ready or Screen.Connecting}, active={TrustedClient.StillActive(handle, client.Id)}");
                return 0;
            }
            Console.WriteLine("No open client window");
            return 3;
        }
        catch (Exception ex) { Console.WriteLine("Recognition unavailable: " + ex.GetType().Name); return 1; }
    }

    private static Condition Named(string name) => new PropertyCondition(AutomationElement.NameProperty, name,
        PropertyConditionFlags.IgnoreCase);
    private static Condition TypeIs(ControlType type) => new PropertyCondition(AutomationElement.ControlTypeProperty, type);

    // Only fixed UI labels may vary in typography. Never normalize a profile
    // name, accept partial matches, or guess based on a generic edit field.
    internal static bool Label(string? text, string expected)
    {
        if (text == null) return false;
        text = text.Trim().Replace('\u2011', '-').Replace('\u2010', '-');
        if (expected.EndsWith(" ...", StringComparison.Ordinal))
        {
            if (text.EndsWith('…')) text = text[..^1].TrimEnd() + " ...";
            else if (text.EndsWith("...", StringComparison.Ordinal)) text = text[..^3].TrimEnd() + " ...";
        }
        return string.Equals(text, expected, StringComparison.OrdinalIgnoreCase);
    }

    internal static View Read(IntPtr hwnd, int pid, string profile)
    {
        var root = AutomationElement.FromHandle(hwnd);
        if (root == null || root.Current.ProcessId != pid) return new(Screen.Other);
        // Visible static labels establish the order of the connection card.
        // Do not read edit values or use the clipboard while identifying a screen.
        var filter = new OrCondition(TypeIs(ControlType.Text), TypeIs(ControlType.Edit),
            new PropertyCondition(AutomationElement.NameProperty, profile), Named("Connect"),
            Named("Disconnect"), Named("Multi-factor authentication"), Named("Send"), Named("Cancel"));
        var cache = new CacheRequest();
        foreach (var property in new[] { AutomationElement.NameProperty, AutomationElement.ControlTypeProperty,
                AutomationElement.IsOffscreenProperty, AutomationElement.IsEnabledProperty, AutomationElement.ProcessIdProperty })
            cache.Add(property);
        AutomationElement[] items;
        using (cache.Activate())
            items = root.FindAll(TreeScope.Descendants, filter).Cast<AutomationElement>()
                .Where(el => el.Cached.ProcessId == pid && !el.Cached.IsOffscreen).ToArray();

        bool Has(string name) => items.Any(el => el.Cached.ControlType != ControlType.Edit && Label(el.Cached.Name, name));
        var edits = items.Where(el => el.Cached.ControlType == ControlType.Edit).ToArray();
        bool mfa = Has("Multi-factor authentication");
        if (!mfa && Has("Disconnect") && (Has("Securely Connected!") || Has("Insecure Connection")))
            return new(Screen.Connected);
        if (!mfa && Has("Disconnecting ...")) return new(Screen.Disconnecting);
        bool profileVisible = false;
        if (Has("Connect") || Has("Disconnect"))
        {
            var labels = items.Where(i => i.Cached.ControlType != ControlType.Edit
                && !string.IsNullOrWhiteSpace(i.Cached.Name)).Select(i => i.Cached.Name).ToArray();
            bool ready = Has("Connect");
            var heading = ready ? "Ready to connect" : "Trying to connect ...";
            int status = Array.FindIndex(labels, n => Label(n, heading));
            int button = Array.FindIndex(labels, n => Label(n, ready ? "Connect" : "Disconnect"));
            // In 3.9.0 the title precedes the server. While connecting an elapsed
            // time label may precede the title. Never bind to the server label.
            int title = status + 1;
            if (!ready && title < button && TimeSpan.TryParse(labels[title], out _)) title++;
            if (Has("Connect") == Has("Disconnect") || status < 0 || title >= button || labels[title] != profile
                || labels.Count(n => Label(n, heading)) != 1 || button - title > 2)
                return new(Screen.DifferentProfile);
            profileVisible = true;
            if (!mfa && edits.Length == 0) return new(ready ? Screen.Ready : Screen.Connecting);
        }
        if (!mfa) return new(Screen.Other);
        if (edits.Length != 1 || !edits[0].Cached.IsEnabled || !Has("Cancel"))
            return new(Screen.Incomplete);
        // On Windows 3.9.0 the response input can have an unrelated accessible
        // name. Its placeholder is HelpText, with a separate visible label.
        if (!Label(edits[0].Cached.Name, "Response") &&
            (!Label(edits[0].Current.HelpText, "Response") || !Has("Response")
                || !items.Any(i => i.Cached.ControlType == ControlType.Text &&
                    i.Cached.Name.Contains("OTP", StringComparison.OrdinalIgnoreCase))))
            return new(Screen.Incomplete);

        // Chromium may also expose the button's text child. Only invoke the
        // actionable control, never click the screen or synthesize keystrokes.
        var send = items.Where(e => Label(e.Cached.Name, "Send") && e.Cached.IsEnabled
            && e.Cached.ControlType != ControlType.Text && e.TryGetCurrentPattern(InvokePattern.Pattern, out _)).ToArray();
        var cancel = items.Where(e => Label(e.Cached.Name, "Cancel") && e.Cached.IsEnabled
            && e.Cached.ControlType == ControlType.Button).ToArray();
        return send.Length == 1
            ? new(Screen.Challenge, edits[0], send[0], profileVisible, cancel.Length == 1 ? cancel[0] : null)
            : new(Screen.Incomplete);
    }

    // Park keyboard focus on a non-editable control before showing even the
    // activation notice. Never invoke the button. The mandatory native input
    // pause is independent of whether the accessibility provider accepts this.
    internal static bool PreparePrompt(View before, Func<View> read, Func<bool> active)
    {
        if (before.Field == null || before.Submit == null || !active()) return false;
        if (before.Cancel is { } cancel && cancel.Current.IsKeyboardFocusable)
        {
            try { cancel.SetFocus(); }
            catch (InvalidOperationException) { /* Check the live dialog below. */ }
        }
        var now = read();
        return now.Kind == Screen.Challenge && active() &&
            now.Field != null && now.Submit != null &&
            Automation.Compare(before.Field, now.Field) && Automation.Compare(before.Submit, now.Submit)
            && (!before.ProfileVisible || now.ProfileVisible);
    }

    private static bool IsEmpty(AutomationElement field, ValuePattern value)
    {
        if (!field.Current.IsPassword) return value.Current.Value == "";
        // Chromium exposes the literal placeholder as a nonempty UIA text range
        // in an empty protected field. Nonempty inputs expose masking characters.
        if (!field.TryGetCurrentPattern(TextPattern.Pattern, out var p)) return false;
        var range = ((TextPattern)p).DocumentRange;
        return range.CompareEndpoints(System.Windows.Automation.Text.TextPatternRangeEndpoint.Start,
            range, System.Windows.Automation.Text.TextPatternRangeEndpoint.End) == 0
            || range.GetText(9) == "Response";
    }

    internal static string Fill(View before, Func<View> read, Func<bool> active, Func<Approval> verify,
        Func<DateTime, string> code, Action<DateTime>? markUsed = null, CancellationToken stop = default,
        Action<string>? report = null, Attempt? attempt = null)
    {
        const string changed = "Окно изменилось. Проверьте подключение вручную.";
        const string unsupported = "Поле ответа недоступно. Введите код вручную.";
        const string occupied = "Поле уже заполнено или защищено от проверки.";
        var field = before.Field;
        if (before.Kind != Screen.Challenge || field == null || stop.IsCancellationRequested || !active()
            || !field.Current.HasKeyboardFocus
            || !field.TryGetCurrentPattern(ValuePattern.Pattern, out var vp)
            || vp is not ValuePattern value || value.Current.IsReadOnly) return unsupported;
        if (before.Submit == null) return unsupported;
        int[] fieldId = field.GetRuntimeId(), buttonId = before.Submit.GetRuntimeId();
        if (fieldId.Length == 0 || buttonId.Length == 0) return unsupported;
        bool Unchanged(View next) => next.Kind == Screen.Challenge &&
            (!before.ProfileVisible || next.ProfileVisible) &&
            next.Field != null && next.Submit != null &&
            fieldId.SequenceEqual(next.Field.GetRuntimeId()) && buttonId.SequenceEqual(next.Submit.GetRuntimeId());
        if (!Unchanged(read()) || !active()) return changed;
        if (!IsEmpty(field, value)) return occupied;

        // This consent belongs only to this invocation and this UIA dialog.
        // Windows Hello temporarily takes focus away from the VPN client.
        Flow.Record(Stage.HelloRequested);
        var started = Environment.TickCount64;
        var approved = verify();
        if (approved != Approval.Verified)
        {
            Flow.Record(approved == Approval.Canceled ? Stage.HelloDeclined : Stage.HelloUnavailable);
            return approved switch
            {
                Approval.Canceled => "Windows Hello отменён. Код не отправлен.",
                Approval.Changed => changed,
                Approval.TimedOut => "Время Windows Hello истекло. Код не отправлен.",
                _ => "Windows Hello недоступен. Введите код вручную."
            };
        }
        if (stop.IsCancellationRequested || Environment.TickCount64 - started > 60000) return changed;

        long verified = Environment.TickCount64;
        long expires = verified + 18000;
        bool Fresh() => !stop.IsCancellationRequested && Environment.TickCount64 < expires;
        Flow.Record(Stage.WaitingForWindow);
        bool notified = false;
        while (!active())
        {
            var elapsed = Environment.TickCount64 - verified;
            if (elapsed >= 12000 || stop.WaitHandle.WaitOne(75))
            {
                Flow.Record(Stage.WindowNotActive);
                return "OpenVPN не стал активным. Введите код вручную.";
            }
            if (!notified && elapsed > 1100)
            {
                notified = true;
                report?.Invoke("Вернитесь в окно OpenVPN Connect для отправки кода.");
            }
        }
        Flow.Record(Stage.CheckingDialog);
        // Reacquire the UIA provider after the Hello prompt closes. Compare
        // both original runtime IDs before touching focus or generating a code.
        var current = read();
        if (!Fresh() || !Unchanged(current) || !active())
        {
            Flow.Record(Stage.DialogChanged);
            return changed;
        }
        if (current.Field == null || !current.Field.TryGetCurrentPattern(ValuePattern.Pattern, out var renewed)
            || renewed is not ValuePattern provider || provider.Current.IsReadOnly) return unsupported;
        field = current.Field;
        value = provider;
        if (!IsEmpty(current.Field, value)) { Flow.Record(Stage.FieldOccupied); return occupied; }
        if (!current.Field.Current.HasKeyboardFocus)
        {
            Flow.Record(Stage.RestoringField);
            if (!Fresh() || !active() || !Unchanged(read())) return changed;
            current.Field.SetFocus();
            long start = Environment.TickCount64;
            while (!current.Field.Current.HasKeyboardFocus)
            {
                if (!active() || Environment.TickCount64 - start >= 1000 || stop.WaitHandle.WaitOne(50))
                {
                    Flow.Record(Stage.FieldNotFocused);
                    return "Не удалось вернуть фокус полю OTP. Введите код вручную.";
                }
            }
        }
        if (!Fresh() || !Unchanged(read()) || !active()) return changed;
        // A fast reconnect can fall into the previously used 30-second OTP
        // period. Keep consent only for this very same foreground dialog.
        long delay = attempt?.DelayMs(Environment.TickCount64, DateTime.UtcNow) ?? 0;
        if (delay > 0)
        {
            if (delay > 30000) return changed;
            expires = Math.Max(expires, Math.Min(verified + 35000, Environment.TickCount64 + delay + 4000));
            Flow.Record(Stage.WaitingForFreshCode);
            if (delay > 1000)
                report?.Invoke($"Повторный вход. Новый код отправится через {(delay + 999) / 1000} с.");
            while (delay > 0)
            {
                if (!Fresh() || !active() || !field.Current.HasKeyboardFocus || !Unchanged(read())) return changed;
                if (!IsEmpty(field, value)) return occupied;
                if (stop.WaitHandle.WaitOne((int)Math.Min(delay, 200))) return changed;
                delay = attempt!.DelayMs(Environment.TickCount64, DateTime.UtcNow);
            }
        }
        while (Enrollment.Remaining(DateTime.UtcNow) <= 4)
        {
            if (!Fresh() || !active() || !field.Current.HasKeyboardFocus || stop.WaitHandle.WaitOne(100))
                return changed;
        }
        if (!Fresh() || !Unchanged(read()) || !active() || !field.Current.HasKeyboardFocus) return changed;
        if (!IsEmpty(field, value)) return occupied;
        DateTime issued = DateTime.UtcNow;
        if (Enrollment.Remaining(issued) <= 4 || attempt?.DelayMs(Environment.TickCount64, issued) > 0) return changed;
        Flow.Record(Stage.PreparingCode);
        string otp = code(issued);
        if (otp.Length != 6 || !otp.All(char.IsAsciiDigit)) return unsupported;
        if (!Fresh() || !IsEmpty(field, value) || !field.Current.HasKeyboardFocus || !active()
            || Math.Abs((DateTime.UtcNow - issued).TotalSeconds) > 2) return changed;
        markUsed?.Invoke(issued);
        Flow.Record(Stage.Writing);
        value.SetValue(otp);
        Thread.Sleep(180);
        Flow.Record(Stage.CheckingInput);
        if (!Fresh() || !active()) return changed;
        var after = read();
        if (!Unchanged(after)
            || after.Submit == null || !after.Submit.TryGetCurrentPattern(InvokePattern.Pattern, out var ip)
            || !field.Current.HasKeyboardFocus) return changed;
        if (field.Current.IsPassword)
        {
            if (!field.TryGetCurrentPattern(TextPattern.Pattern, out var tp)
                || ((TextPattern)tp).DocumentRange.GetText(7).Length != 6) return changed;
        }
        else if (value.Current.Value != otp) return changed;
        if (!Fresh() || !active() || Math.Abs((DateTime.UtcNow - issued).TotalSeconds) > 3) return changed;
        Flow.Record(Stage.InvokingSend);
        ((InvokePattern)ip).Invoke();
        Flow.Record(Stage.Sent);
        return "Код отправлен. Результат покажет OpenVPN Connect.";
    }
}

internal sealed class Watcher(Vault vault, string profile, Action<string> report) : IDisposable
{
    private readonly CancellationTokenSource stop = new();
    private readonly Attempt attempt = new();
    private string previous = "";
    private void Show(string status)
    {
        if (status == previous || stop.IsCancellationRequested) return;
        previous = status;
        report(status);
    }
    internal void Start() => _ = Task.Run(Loop);
    public void Dispose() => stop.Cancel();

    // Only poll rapidly when the selected profile can transition into MFA.
    // Limit work on inactive, connected and already handled windows.
    internal static int NextPoll(Screen kind, long duration, bool consumed) => kind switch
    {
        Screen.Ready => duration < 12000 ? 90 : 180,
        Screen.Connecting when !consumed => 70,
        Screen.Incomplete when !consumed && duration < 1500 => 45,
        Screen.Disconnecting => 70,
        Screen.Connected => 450,
        _ => 320
    };

    private void Loop()
    {
        var token = stop.Token;
        IntPtr window = IntPtr.Zero;
        int process = 0;
        Screen previousKind = Screen.Other;
        long entered = 0;
        Show("Ожидаю OpenVPN Connect");
        TrustedClient.WarmUp();
        while (!token.IsCancellationRequested)
        {
            int delay = 320;
            try
            {
                if (!TrustedClient.TryGet(out var hwnd, out var pid, out var issue))
                {
                    attempt.Reset();
                    window = IntPtr.Zero;
                    previousKind = Screen.Other;
                    if (issue != ClientProblem.None)
                    {
                        Show(issue switch
                        {
                            ClientProblem.Restart => "Проверка OpenVPN. Файлы изменились. Перезапустите клиент.",
                            ClientProblem.Files => "Проверка OpenVPN. Жду завершения установки.",
                            ClientProblem.Resources => "Проверка OpenVPN. Не подтверждена целостность интерфейса.",
                            _ => "Проверка OpenVPN. Не подтверждена подлинность клиента."
                        });
                    }
                    token.WaitHandle.WaitOne(issue == ClientProblem.None ? 200 : 3000);
                    continue;
                }
                if (pid != process) attempt.ClientChanged();
                else if (hwnd != window) attempt.Reset();
                window = hwnd;
                process = pid;
                View Read() => ClientUi.Read(hwnd, pid, profile);
                bool Active() => !token.IsCancellationRequested && TrustedClient.StillActive(hwnd, pid);
                var view = Read();
                if (!Active()) { attempt.Reset(); continue; }
                var kind = view.Kind == Screen.Challenge && view.Field?.Current.HasKeyboardFocus != true
                    ? Screen.Incomplete : view.Kind;
                long tick = Environment.TickCount64;
                if (kind != previousKind)
                {
                    entered = tick;
                    previousKind = kind;
                    if (kind is Screen.Ready or Screen.Connecting) WindowsHello.PrepareAvailability();
                }
                var step = attempt.Step(kind, tick, view.ProfileVisible);
                delay = NextPoll(kind, tick - entered, attempt.Consumed);
                if (view.Kind == Screen.Ready) Show("Профиль распознан. Можно нажать Connect.");
                else if (view.Kind == Screen.Connected) Show("VPN подключён");
                else if (view.Kind == Screen.DifferentProfile) Show("Название профиля не совпало. Проверьте настройки.");
                else if (view.Kind == Screen.Incomplete) Show("Не удалось однозначно распознать окно MFA.");
                else if (kind == Screen.Incomplete && !attempt.Consumed) Show("Выберите поле Response в OpenVPN.");
                if (step == Decision.Unbound && !attempt.Consumed)
                    Show("Сначала откройте нужный профиль в OpenVPN Connect.");
                if (step == Decision.Submit)
                {
                    Approval Verify()
                    {
                        if (!ClientUi.PreparePrompt(view, Read, Active)) return Approval.Changed;
                        Show("Подготовка Windows Hello. Дождитесь системного окна.");
                        return WindowsHello.Verify(hwnd, pid, token);
                    }
                    string Code(DateTime issued)
                    {
                        token.ThrowIfCancellationRequested();
                        var data = vault.Payload(profile);
                        try { return Enrollment.Code(data, issued); }
                        finally { CryptographicOperations.ZeroMemory(data); }
                    }
                    if (!ActivityGate.EnterLogin()) continue;
                    try
                    {
                        Show(ClientUi.Fill(view, Read, Active, Verify, Code,
                            issued => attempt.MarkUsed(Environment.TickCount64, issued), token, Show, attempt));
                    }
                    finally { ActivityGate.EndLogin(); }
                }
            }
            catch (Exception)
            {
                attempt.Reset();
                Show("Автоввод приостановлен. Проверьте окно, введите код вручную.");
            }
            token.WaitHandle.WaitOne(delay);
        }
    }
}
