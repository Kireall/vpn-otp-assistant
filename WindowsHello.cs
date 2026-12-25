using System;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Threading;
using Windows.Security.Credentials.UI;

namespace VpnOtpAssistant;

internal enum Approval { Unavailable, Verified, Canceled, TimedOut, Changed }

internal static class WindowsHello
{
    private static int inProgress;
    // UI thread only. This caches capability detection, never consent.
    private static Task<bool>? availability;
    private static long checkedAt;

    private static async Task<bool> CheckCapabilityAsync()
    {
        try
        {
            return await UserConsentVerifier.CheckAvailabilityAsync() == UserConsentVerifierAvailability.Available;
        }
        catch { return false; }
    }

    private static Task<bool> Capability()
    {
        var now = Environment.TickCount64;
        if (availability == null || now - checkedAt >= 15000 ||
            (availability.IsCompletedSuccessfully && !availability.Result))
        {
            checkedAt = now;
            availability = CheckCapabilityAsync();
        }
        return availability;
    }

    internal static void PrepareAvailability()
    {
        Application.Current.Dispatcher.InvokeAsync(() => { _ = Capability(); }, DispatcherPriority.Background);
    }

    internal static async Task<int> StatusAsync()
    {
        try
        {
            var result = await UserConsentVerifier.CheckAvailabilityAsync();
            Console.WriteLine("Windows Hello: " + result);
            return result == UserConsentVerifierAvailability.Available ? 0 : 1;
        }
        catch (Exception ex)
        {
            Console.WriteLine("Windows Hello unavailable: " + ex.GetType().Name);
            return 2;
        }
    }

    internal static Approval Verify(IntPtr vpn, int pid, CancellationToken stop)
    {
        if (stop.IsCancellationRequested || Interlocked.Exchange(ref inProgress, 1) != 0)
            return Approval.Canceled;
        try
        {
            // Called from the MTA watcher. The UI thread must stay free to
            // dispatch the native consent operation, tray actions and shutdown.
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
            deadline.CancelAfter(TimeSpan.FromSeconds(60));
            var token = deadline.Token;
            return Application.Current.Dispatcher.InvokeAsync(
                () => RequestAsync(vpn, pid, token), DispatcherPriority.Normal, token)
                .Task.Unwrap().WaitAsync(token).GetAwaiter().GetResult();
        }
        catch (OperationCanceledException)
        {
            return stop.IsCancellationRequested ? Approval.Canceled : Approval.TimedOut;
        }
        catch { return Approval.Unavailable; }
        finally { Interlocked.Exchange(ref inProgress, 0); }
    }

    private static async Task<Approval> RequestAsync(IntPtr vpn, int pid, CancellationToken token)
    {
        if (!await Capability().WaitAsync(token)) return Approval.Unavailable;
        token.ThrowIfCancellationRequested();
        if (!TrustedClient.StillActive(vpn, pid)) return Approval.Changed;
        return await PromptAsync(vpn, pid, token);
    }

    // A real HWND is required to own the Windows dialog and receive foreground
    // activation. Configure it before first Show so no WPF frame is painted.
    internal static Window CreateOwner(bool testing = false) => new()
    {
        Title = "Автоввод VPN",
        WindowStyle = WindowStyle.None, ResizeMode = ResizeMode.NoResize,
        AllowsTransparency = true, Background = Brushes.Transparent, Opacity = 0,
        Width = 1, Height = 1, IsHitTestVisible = false,
        ShowInTaskbar = false, ShowActivated = true,
        WindowStartupLocation = testing ? WindowStartupLocation.CenterScreen : WindowStartupLocation.CenterOwner
    };

    // The app supplies only a message and an owner window. All identity
    // verification and handling of PIN/biometric data is performed by Windows.
    private static async Task<Approval> PromptAsync(IntPtr vpn, int pid, CancellationToken token, bool testing = false)
    {
        using var session = CancellationTokenSource.CreateLinkedTokenSource(token);
        var window = CreateOwner(testing);
        // Associate the short-lived prompt with the exact foreground client.
        // The system verification itself is always owned by our own WPF HWND.
        // Keep the dispatcher pumping and restore input before returning focus.
        var helper = new WindowInteropHelper(window);
        VpnInputPause? pause = null;
        bool pending = true;
        window.Closing += (_, e) =>
        {
            if (!pending) return;
            // Keep our owner alive until Windows has dismissed the request
            // and the original VPN window has its input back.
            e.Cancel = true;
            session.Cancel();
        };
        window.Closed += (_, _) => session.Cancel();
        try
        {
            session.Token.ThrowIfCancellationRequested();
            if (!testing)
            {
                if (!TrustedClient.StillActive(vpn, pid)) return Approval.Changed;
                helper.Owner = vpn;
            }
            window.Show();
            await window.Dispatcher.InvokeAsync(() => { }, DispatcherPriority.Loaded, session.Token);
            // A background tray app may be refused foreground activation.
            // Never present a PIN prompt while another app still takes input.
            if (!VpnInputPause.InFront(helper.Handle))
            {
                if (!testing && !TrustedClient.StillActive(vpn, pid)) return Approval.Changed;
                window.Activate();
                for (int n = 0; n < 6 && !VpnInputPause.InFront(helper.Handle); n++)
                    await Task.Delay(15, session.Token);
            }
            if (!VpnInputPause.InFront(helper.Handle))
            {
                if (!testing && !TrustedClient.StillActive(vpn, pid)) return Approval.Changed;
                // A transparent owner cannot be clicked. Fail closed instead
                // of prompting for a PIN without a verified foreground window.
                return Approval.Unavailable;
            }
            session.Token.ThrowIfCancellationRequested();
            if (!testing)
            {
                pause = VpnInputPause.TryEnter(vpn, pid, helper.Handle);
                if (pause == null)
                {
                    Flow.Record(Stage.ProtectionUnavailable);
                    return Approval.Changed;
                }
                Flow.Record(Stage.VpnInputPaused);
            }
            if (!VpnInputPause.InFront(helper.Handle) || (!testing && pause?.Paused != true))
                return Approval.Changed;
            session.Token.ThrowIfCancellationRequested();
            var operation = UserConsentVerifierInterop.RequestVerificationForWindowAsync(
                helper.Handle, testing ? "Тест Windows Hello для помощника VPN. Код не отправляется."
                    : "Разрешить однократную отправку кода в OpenVPN Connect?");
            var result = await operation.AsTask(session.Token);
            session.Token.ThrowIfCancellationRequested();
            if (pause != null)
            {
                if (!pause.Paused) return Approval.Changed;
                pause.Dispose();
                if (!pause.Restored) return Approval.Changed;
                Flow.Record(Stage.VpnInputRestored);
            }
            if (!testing && result == UserConsentVerificationResult.Verified)
            {
                Flow.Record(Stage.HelloVerified);
                await TrustedClient.ReturnFromHello(helper.Handle, vpn, pid, session.Token);
                session.Token.ThrowIfCancellationRequested();
            }
            return result switch
            {
                UserConsentVerificationResult.Verified => Approval.Verified,
                UserConsentVerificationResult.Canceled => Approval.Canceled,
                _ => Approval.Unavailable
            };
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested) { return Approval.Canceled; }
        finally
        {
            pause?.Dispose();
            pending = false;
            if (window.IsVisible) window.Close();
        }
    }

    // Standalone interactive diagnostic. No watcher, profile, secret or VPN I/O.
    internal static int Test()
    {
        var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        app.Startup += async (_, _) =>
        {
            using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            Approval result;
            try
            {
                result = await PromptAsync(IntPtr.Zero, 0, stop.Token, testing: true);
            }
            catch (OperationCanceledException) { result = Approval.TimedOut; }
            catch (Exception ex)
            {
                Console.WriteLine($"Windows Hello: {ex.GetType().Name} 0x{ex.HResult:X8}");
                result = Approval.Unavailable;
            }
            Console.WriteLine("Windows Hello test: " + result);
            app.Shutdown(result == Approval.Verified ? 0 : 1);
        };
        return app.Run();
    }
}
