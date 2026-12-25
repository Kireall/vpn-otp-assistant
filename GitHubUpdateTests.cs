#if DEBUG
using System;
using System.IO;
using System.Text.Json;

namespace VpnOtpAssistant;

internal static class GitHubUpdateTests
{
    internal static void Run()
    {
        static void Check(bool value, string description)
        {
            if (!value) throw new InvalidOperationException("Update test failed: " + description);
        }
        static void Reject(Action f)
        {
            try { f(); }
            catch (InvalidDataException) { return; }
            throw new InvalidOperationException("Untrusted release accepted");
        }
        foreach (string tag in new[] { "v1.2", "1.2.3.4", "01.2.3", "1.2.3-beta", "1.2.3/zip", "v1.2.3+build", "65535.1.2" })
            Check(GitHubUpdates.Stable(tag) == null, "bad tag");
        var current = new Version(1, 9, 9);
        var next = new Version(1, 10, 0);
        Check(GitHubUpdates.Stable("1.10.0") == next && GitHubUpdates.Stable("v1.10.0") == next, "version parsing");
        foreach (string url in new[] { "http://release-assets.githubusercontent.com/x", "https://example.com/file",
            "https://user@release-assets.githubusercontent.com/a", "https://release-assets.githubusercontent.com:81/x",
            "https://release-assets.githubusercontent.com.example.net/file", "https://api.github.com/x" })
            Check(!GitHubUpdates.SafeRedirect(new Uri(url)), "unsafe redirect");
        Check(GitHubUpdates.SafeRedirect(new Uri("https://release-assets.githubusercontent.com/asset?test=1")),
            "valid asset host");
        var bot = new { login = "github-actions[bot]", id = 41898282 };
        const string name = "VpnOtpAssistant-1.10.0-win-x64.zip";
        JsonElement Release(bool draft = false, bool preview = false, int actor = 41898282,
            int uploader = 41898282, string state = "uploaded", string digest = "sha256:") =>
            JsonSerializer.SerializeToElement(new
            {
                tag_name = "v1.10.0", draft, prerelease = preview, author = new { bot.login, id = actor },
                assets = new[] { new { id = 2, name, size = 1024, state, uploader = new { bot.login, id = uploader },
                    digest = digest + new string('a',64) } }
            });
        Check(GitHubUpdates.NewRelease(Release(), current) == next, "new release");
        Check(GitHubUpdates.NewRelease(Release(), next) == null, "same release");
        Check(GitHubUpdates.NewRelease(Release(), new Version(2,0,0)) == null, "downgrade");
        Check(GitHubUpdates.NewRelease(Release(true), current) == null, "draft");
        Check(GitHubUpdates.NewRelease(Release(preview:true), current) == null, "preview");
        Reject(() => GitHubUpdates.NewRelease(Release(actor: 1), current));
        Check(GitHubUpdates.Asset(Release(), name, 4096).Id == 2, "bot asset");
        Reject(() => GitHubUpdates.Asset(Release(), name, 1023));
        Reject(() => GitHubUpdates.Asset(Release(uploader: 1), name, 4096));
        Reject(() => GitHubUpdates.Asset(Release(state:"starter"), name, 4096));
        Reject(() => GitHubUpdates.Asset(Release(digest:"other:"), name, 4096));

        string sha = new('c', 40);
        JsonElement Runs(string trigger = "push", string conclusion = "success", int repo = 1511766723, int workflow = 468421974)
            => JsonSerializer.SerializeToElement(new { workflow_runs = new[] {
                new { workflow_id = workflow, repository = new { id = repo }, head_sha = sha, @event = trigger, conclusion } } });
        Check(GitHubUpdates.ValidBuild(Runs(), sha), "matching Actions run");
        Check(!GitHubUpdates.ValidBuild(Runs("workflow_dispatch"), sha) &&
              !GitHubUpdates.ValidBuild(Runs(conclusion: "failure"), sha) &&
              !GitHubUpdates.ValidBuild(Runs(workflow:1), sha) &&
              !GitHubUpdates.ValidBuild(Runs(repo:1), sha) &&
              !GitHubUpdates.ValidBuild(Runs(), new string('b',40)), "unrelated run");
        Check(ActivityGate.EnterInstall(), "available installer");
        try { Check(!ActivityGate.EnterLogin(), "login must not race with update"); }
        finally { ActivityGate.EndInstall(); }
        Check(ActivityGate.EnterLogin(), "available login");
        try { Check(!ActivityGate.EnterInstall(), "update must not interrupt login"); }
        finally { ActivityGate.EndLogin(); }
        Check(!ActivityGate.EnterInstall(), "post-login cooldown");
    }
}
#endif
