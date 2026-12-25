#if DEBUG
using System;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Threading;

namespace VpnOtpAssistant;

internal static class AutomationTests
{
    internal static void Run()
    {
        if (Thread.CurrentThread.GetApartmentState() != ApartmentState.STA)
            throw new InvalidOperationException("The UI test requires an STA thread.");

        const string profile = "Synthetic profile";
        const string sample = "012345";
        var ready = new StackPanel { Margin = new Thickness(16) };
        ready.Children.Add(new TextBlock { Text = "Ready to connect" });
        ready.Children.Add(new TextBlock { Text = profile });
        ready.Children.Add(new TextBlock { Text = "server.test" });
        ready.Children.Add(new Button { Content = "Connect" });

        var challenge = new StackPanel { Margin = new Thickness(16) };
        var responseLabel = new TextBlock { Text = "Response" };
        var response = new TextBox { Margin = new Thickness(0, 8, 0, 8) };
        AutomationProperties.SetName(response, "Response");
        var cancel = new Button { Content = "Cancel" };
        var send = new Button { Content = "Send" };
        challenge.Children.Add(new TextBlock { Text = "Multi-factor authentication" });
        challenge.Children.Add(response);
        challenge.Children.Add(cancel);
        challenge.Children.Add(send);
        int sent = 0;
        string submitted = "";
        send.Click += (_, _) => { sent++; submitted = response.Text; };

        var window = new Window
        {
            Title = "VPN OTP • локальный тест", Content = ready, Width = 330, Height = 360,
            WindowStartupLocation = WindowStartupLocation.CenterScreen, ShowInTaskbar = true
        };
        var ui = window.Dispatcher;
        IntPtr handle = IntPtr.Zero;
        Exception? failure = null;
        bool finished = false;
        var deadline = new DispatcherTimer(DispatcherPriority.Send) { Interval = TimeSpan.FromSeconds(38) };
        deadline.Tick += (_, _) =>
        {
            deadline.Stop();
            failure = new TimeoutException("UI Automation did not finish in 38 seconds.");
            window.Close();
        };

        // The only handle passed to UIA comes from this in-process WPF fixture.
        // Neither the watcher nor any process lookup or real key store is used.
        void Exercise()
        {
            View Read() => ClientUi.Read(handle, Environment.ProcessId, profile);
            bool Active() => ui.Invoke(() => window.IsActive && window.IsVisible);
            void Focus(Control control) => ui.Invoke(() =>
            {
                window.UpdateLayout();
                control.Focus();
                Check(window.IsActive && control.IsKeyboardFocused, "test window lacks keyboard focus");
            });
            void Verify(string text, int count) => ui.Invoke(() =>
            {
                Check(response.Text == text, "unexpected response text");
                Check(sent == count, "unexpected submit count");
                if (count > 0) Check(submitted == sample, "wrong submitted value");
            }, DispatcherPriority.ApplicationIdle);

            if (!VpnInputPause.InFront(handle))
            {
                ui.Invoke(() =>
                {
                    window.Title = "Тест ввода • нажмите на это окно";
                    window.Topmost = true;
                    window.Content = new TextBlock
                    {
                        Margin = new Thickness(18), TextWrapping = TextWrapping.Wrap,
                        Text = "Проверка блокировки ввода. Нажмите один раз на это окно. Ничего вводить не нужно."
                    };
                    window.Activate();
                });
                Check(SpinWait.SpinUntil(() => VpnInputPause.InFront(handle), 23000), "test needs foreground");
                ui.Invoke(() => { window.Content = ready; window.Topmost = false; window.Title = "Локальный тест"; window.UpdateLayout(); });
            }
            Check(Read().Kind == Screen.Ready, "profile recognition");
            Check(ClientUi.Read(handle, Environment.ProcessId, "Other profile").Kind == Screen.DifferentProfile,
                "profile mismatch");
            Check(ClientUi.Read(handle, Environment.ProcessId, "server.test").Kind == Screen.DifferentProfile,
                "server mistaken for title");
            Check(ClientUi.Read(handle, 0, profile).Kind == Screen.Other, "process mismatch");
            ui.Invoke(() => { window.Content = challenge; });
            Focus(response);
            if (!VpnInputPause.InFront(handle))
            {
                ui.Invoke(() => { window.Activate(); response.Focus(); });
                SpinWait.SpinUntil(() => VpnInputPause.InFront(handle), 900);
            }
            ui.Invoke(() => CheckInputPause(window, response, handle));
            Check(Active() && ui.Invoke(() => response.IsKeyboardFocused), "focus after input guard tests");
            var view = Read();
            Check(view.Kind == Screen.Challenge, "MFA recognition");
            Check(ClientUi.PreparePrompt(view, Read, Active), "control for parking focus unavailable");
            Check(ui.Invoke(() => cancel.IsKeyboardFocused && !response.IsKeyboardFocused),
                "OTP field kept focus during activation");
            Focus(response);
            Verify("", 0);
            Approval Yes() => Approval.Verified;
            string SyntheticCode(DateTime time) => sample;
            string NeverGenerate(DateTime _) => throw new InvalidOperationException("Unapproved code generation");
            Approval NeverPrompt() => throw new InvalidOperationException("Unexpected prompt");
            ClientUi.Fill(view, Read, () => false, NeverPrompt, NeverGenerate);
            Verify("", 0);
            foreach (var refusal in new[] { Approval.Canceled, Approval.Changed, Approval.Unavailable, Approval.TimedOut })
            {
                int asked = 0;
                ClientUi.Fill(view, Read, Active, () => { asked++; return refusal; }, NeverGenerate);
                Check(asked == 1, "one verification per attempt");
                Verify("", 0);
            }
            using (var stop = new CancellationTokenSource())
            {
                ClientUi.Fill(view, Read, Active, () => { stop.Cancel(); return Approval.Verified; },
                    NeverGenerate, stop: stop.Token);
            }
            Verify("", 0);
            bool replaced = false;
            ClientUi.Fill(view, () => replaced ? new View(Screen.DifferentProfile) : Read(), Active,
                () => { replaced = true; return Approval.Verified; }, NeverGenerate);
            Verify("", 0);

            // Move focus between the original check and the attempted write.
            ClientUi.Fill(view, Read, Active, Yes, _ => { Focus(cancel); return sample; });
            Verify("", 0);
            ui.Invoke(() => { response.Text = "123"; });
            Focus(response);
            ClientUi.Fill(Read(), Read, Active, NeverPrompt, NeverGenerate);
            Verify("123", 0);

            ui.Invoke(() =>
            {
                response.Clear();
                challenge.Children.Add(new TextBox());
                window.UpdateLayout();
            });
            Check(Read().Kind != Screen.Challenge, "ambiguous input");
            ui.Invoke(() => challenge.Children.RemoveAt(challenge.Children.Count - 1));
            Focus(response);
            bool verified = false;
            ClientUi.Fill(Read(), Read, Active, () => { verified = true; return Approval.Verified; },
                now => { Check(verified && Enrollment.Remaining(now) > 4, "fresh code after approval"); return sample; });
            // WPF's InvokePattern posts a dispatcher operation. Verify drains it
            // at idle priority before looking at the synthetic submit handler.
            Verify(sample, 1);

            // In Connect 3.9.0 the profile card can remain visible beneath
            // the dialog, and the edit's placeholder is exposed as HelpText.
            ui.Invoke(() =>
            {
                challenge.Children.Clear();
                response.Clear();
                AutomationProperties.SetName(response, "Synthetic input");
                AutomationProperties.SetHelpText(response, "Response");
                ready.Children.Add(new TextBlock { Text = "Multi-factor authentication" });
                ready.Children.Add(new TextBlock { Text = "Enter OTP" });
                ready.Children.Add(responseLabel);
                ready.Children.Add(response);
                ready.Children.Add(send);
                ready.Children.Add(cancel);
                window.Content = ready;
            });
            Focus(response);
            var overlay = Read();
            Check(overlay.Kind == Screen.Challenge && overlay.ProfileVisible, "MFA over matching profile");
            Check(ClientUi.Read(handle, Environment.ProcessId, "Other profile").Kind == Screen.DifferentProfile,
                "MFA over wrong profile");
            ui.Invoke(() => AutomationProperties.SetHelpText(response, "Other hint"));
            Focus(response);
            Check(Read().Kind != Screen.Challenge, "unrecognized field with Response label alone");
            ui.Invoke(() =>
            {
                AutomationProperties.SetHelpText(response, "Response");
                ready.Children.Remove(responseLabel);
            });
            Focus(response);
            Check(Read().Kind != Screen.Challenge, "unrecognized field with Response hint alone");
            Verify("", 1);
            ui.Invoke(() => ready.Children.Insert(6, responseLabel));
            Focus(response);
            Approval SimulateWindow()
            {
                var dialog = ui.Invoke(() =>
                {
                    var w = WindowsHello.CreateOwner();
                    new WindowInteropHelper(w).Owner = handle;
                    w.Show();
                    return w;
                });
                Thread.Sleep(160);
                ui.Invoke(dialog.Close);
                return Approval.Verified;
            }
            var reconnect = new Attempt();
            reconnect.MarkUsed(Environment.TickCount64 - 11300, DateTime.UtcNow.AddSeconds(-40));
            ClientUi.Fill(Read(), Read, Active, SimulateWindow, now =>
            {
                Check(reconnect.DelayMs(Environment.TickCount64, now) == 0, "previous code cooldown");
                return SyntheticCode(now);
            }, attempt: reconnect);
            Verify(sample, 2);

            // A visible dialog alone must not initiate Hello. Only after an
            // approved prompt may the same empty field regain keyboard focus.
            ui.Invoke(response.Clear);
            Focus(cancel);
            Check(Read().Kind == Screen.Challenge, "unfocused MFA still recognized");
            ClientUi.Fill(Read(), Read, Active, NeverPrompt, NeverGenerate);
            Verify("", 2);
            Focus(response);
            ClientUi.Fill(Read(), Read, Active, () =>
            {
                Focus(cancel);
                return Approval.Verified;
            }, _ =>
            {
                Check(ui.Invoke(() => response.IsKeyboardFocused), "response focus not restored");
                return sample;
            });
            Verify(sample, 3);

            // Manual input during Hello must survive even a successful approval.
            ui.Invoke(response.Clear);
            Focus(response);
            ClientUi.Fill(Read(), Read, Active, () =>
            {
                ui.Invoke(() => { response.Text = "246"; });
                return Approval.Verified;
            }, NeverGenerate);
            Verify("246", 3);

            // A new field with identical labels and keyboard focus belongs to
            // a different request. Approval cannot be transferred to it.
            ui.Invoke(response.Clear);
            Focus(response);
            var substitute = ui.Invoke(() =>
            {
                var input = new TextBox();
                AutomationProperties.SetName(input, "Synthetic input");
                AutomationProperties.SetHelpText(input, "Response");
                return input;
            });
            bool switched = false;
            ClientUi.Fill(Read(), Read, Active, () =>
            {
                ui.Invoke(() =>
                {
                    int position = ready.Children.IndexOf(response);
                    ready.Children.RemoveAt(position);
                    ready.Children.Insert(position, substitute);
                });
                Focus(substitute);
                Check(Read().Kind == Screen.Challenge, "replacement still resembles the same MFA");
                switched = true;
                return Approval.Verified;
            }, NeverGenerate);
            Check(switched && ui.Invoke(() => substitute.Text.Length == 0), "replacement field was filled");
            Verify("", 3);
        }

        void Start(object? sender, EventArgs args)
        {
            window.ContentRendered -= Start;
            handle = new WindowInteropHelper(window).Handle;
            var worker = new Thread(() =>
            {
                Exception? error = null;
                try { Exercise(); }
                catch (Exception e) { error = e; }
                ui.BeginInvoke(new Action(() =>
                {
                    if (!window.IsVisible) return;
                    failure = error;
                    finished = true;
                    window.Close();
                }));
            }) { IsBackground = true };
            worker.SetApartmentState(ApartmentState.MTA);
            worker.Start();
        }
        window.ContentRendered += Start;
        deadline.Start();
        try { window.ShowDialog(); }
        finally { deadline.Stop(); }
        if (failure != null) throw new InvalidOperationException("UI Automation test failed.", failure);
        Check(finished, "test window was closed early");
    }

    [DllImport("user32.dll")]
    private static extern bool IsWindowEnabled(IntPtr hwnd);

    private static void CheckInputPause(Window window, TextBox response, IntPtr client)
    {
        // Both HWNDs are local fixtures. Run every transition on their owner
        // thread so native EnableWindow messages never wait on the UI worker.
        var prompt = new Window
        {
            Title = "Тест защиты ввода", Width = 270, Height = 96,
            Content = new TextBlock { Text = "Только тестовые данные", Margin = new Thickness(10) },
            ShowInTaskbar = false, ShowActivated = false,
            WindowStartupLocation = WindowStartupLocation.CenterScreen
        };
        void Reject(IntPtr target, IntPtr owner, string reason)
        {
            using var unexpected = VpnInputPause.TestEnter(target, owner);
            Check(unexpected == null && IsWindowEnabled(client), reason);
        }
        try
        {
            prompt.Show();
            var dialog = new WindowInteropHelper(prompt).Handle;
            window.Activate();
            Check(VpnInputPause.InFront(client), "client initially active");
            Reject(client, dialog, "inactive prompt accepted");
            prompt.Activate();
            Check(VpnInputPause.InFront(dialog), "prompt not active");
            Reject(IntPtr.Zero, dialog, "null client accepted");
            Reject(client, IntPtr.Zero, "null prompt accepted");
            Reject(dialog, dialog, "same HWND accepted");

            void ExerciseGuard(Exception? simulatedFailure)
            {
                var guard = VpnInputPause.TestEnter(client, dialog)
                    ?? throw new InvalidOperationException("Guard rejected own active prompt");
                try
                {
                    using (guard)
                    {
                        Check(guard.Paused && !IsWindowEnabled(client), "client still enabled");
                        Check(IsWindowEnabled(dialog) && VpnInputPause.InFront(dialog), "prompt lost input");
                        using var duplicate = VpnInputPause.TestEnter(client, dialog);
                        Check(duplicate == null && guard.Paused, "nested guard changed client state");
                        if (simulatedFailure != null) throw simulatedFailure;
                    }
                }
                catch (Exception e) when (ReferenceEquals(e, simulatedFailure)) { }
                Check(guard.Restored && !guard.Paused && IsWindowEnabled(client), "guard did not restore client");
                guard.Dispose();
                Check(IsWindowEnabled(client), "double dispose changed client state");
            }
            ExerciseGuard(null);
            ExerciseGuard(new OperationCanceledException());
            ExerciseGuard(new InvalidOperationException("Synthetic failure"));
        }
        finally
        {
            prompt.Close();
            window.Activate();
            response.Focus();
        }
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException("UI test: " + message);
    }
}
#endif
