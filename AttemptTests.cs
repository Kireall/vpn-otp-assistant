#if DEBUG
using System;
namespace VpnOtpAssistant;

internal static class AttemptTests
{
    internal static void Run()
    {
        var g = new Attempt();
        var utc = DateTime.UnixEpoch;
        void Verify(Screen s, int ms, Decision d, bool profileVisible = false)
        {
            if (g.Step(s, ms, profileVisible) != d) throw new Exception($"Unexpected {s} state at {ms}");
        }
        void Delay(Attempt attempt, long ms, DateTime time, long expected)
        {
            long actual = attempt.DelayMs(ms, time);
            if (actual != expected) throw new Exception($"Expected {expected} ms before OTP, got {actual} ms at {ms}");
        }
        Delay(g, 0, utc, 0);
        Verify(Screen.Challenge, 0, Decision.Unbound);
        Verify(Screen.Ready, 200, Decision.Wait);
        Verify(Screen.DifferentProfile, 400, Decision.Wait);
        Verify(Screen.Challenge, 700, Decision.Unbound);
        Verify(Screen.Ready, 800, Decision.Wait);
        Verify(Screen.Connecting, 900, Decision.Wait);
        Verify(Screen.Challenge, 1200, Decision.Submit);
        Verify(Screen.Challenge, 1450, Decision.Unbound);
        g.MarkUsed(1450, utc.AddMilliseconds(1450));
        Verify(Screen.Challenge, 1900, Decision.Unbound);
        Verify(Screen.Ready, 2900, Decision.Wait);
        // A new consent prompt can open immediately. Only sending has to wait.
        Verify(Screen.Challenge, 3200, Decision.Submit);
        Delay(g, 3200, utc.AddMilliseconds(3200), 26800);
        Verify(Screen.Challenge, 3700, Decision.Unbound);
        g.Reset();
        Verify(Screen.Challenge, 4200, Decision.Unbound, true);
        Verify(Screen.Other, 4600, Decision.Wait);
        Verify(Screen.Challenge, 5000, Decision.Unbound, true);
        Delay(g, 5000, utc.AddMilliseconds(5000), 25000);
        Verify(Screen.Ready, 30000, Decision.Wait);
        Verify(Screen.Challenge, 43000, Decision.Unbound);
        Verify(Screen.Ready, 55000, Decision.Wait);
        Verify(Screen.Challenge, 57000, Decision.Submit);
        Verify(Screen.Challenge, 57400, Decision.Unbound);
        Verify(Screen.Challenge, 60001, Decision.Unbound);
        Verify(Screen.Challenge, 90100, Decision.Unbound);
        Verify(Screen.Ready, 100000, Decision.Wait);
        for (int time=105000; time<=145000; time+=5000) Verify(Screen.Connecting,time,Decision.Wait);
        Verify(Screen.Challenge, 146000, Decision.Unbound);
        var fast = new Attempt();
        if (fast.Step(Screen.Connecting, 0) != Decision.Wait
            || fast.Step(Screen.Challenge, 300) != Decision.Submit
            || fast.Step(Screen.Challenge, 600) != Decision.Unbound)
            throw new Exception("Fast connect was missed");
        var overlay = new Attempt();
        if (overlay.Step(Screen.Challenge, 0, true) != Decision.Submit
            || overlay.Step(Screen.Challenge, 300, true) != Decision.Unbound
            || overlay.Step(Screen.Challenge, 700, true) != Decision.Unbound)
            throw new Exception("Modal profile recognition");
        overlay.Reset();
        if (overlay.Step(Screen.Challenge, 31000, true) != Decision.Unbound)
            throw new Exception("Unexpected retry after focus loss");

        // Without a previous send no part of an OTP cycle delays consent.
        for (int second = 0; second < 30; second++)
        {
            var fresh = new Attempt();
            var now = utc.AddSeconds(second).AddMilliseconds(999);
            Delay(fresh, 0, now, 0);
            fresh.Step(Screen.Ready, 0);
            if (fresh.Step(Screen.Challenge, 90) != Decision.Submit ||
                fresh.Step(Screen.Challenge, 180) != Decision.Unbound)
                throw new Exception("Unexpected consent delay or repeat at second " + second);
        }
        var retry = new Attempt();
        retry.MarkUsed(0, utc.AddMilliseconds(29999));
        Delay(retry, 0, utc.AddMilliseconds(29999), 12000);
        Delay(retry, 1, utc.AddSeconds(30), 11999);
        Delay(retry, 11999, utc.AddMilliseconds(41998), 1);
        Delay(retry, 12000, utc.AddMilliseconds(41999), 0);
        retry.MarkUsed(30001, utc.AddSeconds(60));
        Delay(retry, 30001, utc.AddSeconds(60), 30000);
        Delay(retry, 42001, utc.AddSeconds(72), 18000);
        Delay(retry, 60000, utc.AddMilliseconds(89999), 1);
        Delay(retry, 60001, utc.AddSeconds(90), 0);
        Delay(retry, 100001, utc.AddSeconds(130), 0);

        // Same window: Ready was shorter than a poll, or an entire intermediate
        // connection/disconnection state was missed. Neither event alone
        // authorizes an unbound challenge or permits reuse of the last OTP.
        foreach (var boundary in new[] { Screen.Connected, Screen.Disconnecting })
        {
            var same = new Attempt();
            if (same.Step(Screen.Challenge, 100, true) != Decision.Submit || !same.Consumed)
                throw new Exception("First attempt was not consumed");
            same.MarkUsed(500, utc.AddMilliseconds(500));
            if (same.Step(boundary, 1000) != Decision.Wait || same.Consumed ||
                same.Step(Screen.Challenge, 1100) != Decision.Unbound ||
                same.Step(Screen.Challenge, 1200, true) != Decision.Submit ||
                same.Step(Screen.Challenge, 1300, true) != Decision.Unbound)
                throw new Exception("Missed Ready after " + boundary);
            Delay(same, 1300, utc.AddMilliseconds(1300), 28700);
            Delay(same, 29999, utc.AddMilliseconds(29999), 1);
            Delay(same, 30000, utc.AddSeconds(30), 0);
            if (same.Step(Screen.Challenge, 31000, true) != Decision.Unbound)
                throw new Exception("Same challenge repeated after new OTP");
            if (same.Step(boundary, 32000) != Decision.Wait ||
                same.Step(Screen.Connecting, 32100) != Decision.Wait ||
                same.Step(Screen.Challenge, 32300) != Decision.Submit)
                throw new Exception("Missed connecting state after " + boundary);
        }
        if (Watcher.NextPoll(Screen.Ready, 100, false) > 100 ||
            Watcher.NextPoll(Screen.Connecting, 300, false) > 100 ||
            Watcher.NextPoll(Screen.Incomplete, 10, false) > 60 ||
            Watcher.NextPoll(Screen.Connected, 0, false) < 320)
            throw new Exception("Unexpected window polling intervals");
    }
}
#endif
