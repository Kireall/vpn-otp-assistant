using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace VpnOtpAssistant;

internal sealed record UpdateOffer(Version Version, string ExeHash);
internal sealed record ReleaseAsset(long Id, string Name, long Size, string Hash);
internal sealed class NoReleaseAccess : Exception { }
internal sealed class BuildPending : Exception { }
internal sealed class PreviousRollback : Exception { }

// A single, fixed private repository. No profile, OTP, machine identifier or
// Windows Hello data is used for release checks. Never follow a URL from JSON.
internal static class GitHubUpdates
{
    private const string Repo = "Kireall/vpn-otp-assistant";
    private const long RepositoryId = 1511766723;
    private const long ReleaseWorkflowId = 468421974;
    private const long ActionsBot = 41898282;
    private const string Api = "https://api.github.com/repos/" + Repo;
    private const long MaxZipBytes = 180 * 1024 * 1024;
    private static readonly HttpClient Client = new(new HttpClientHandler
    {
        AllowAutoRedirect = false, UseCookies = false, UseDefaultCredentials = false
    }) { Timeout = TimeSpan.FromSeconds(50) };

    internal static Version Current
    {
        get
        {
            var v = typeof(GitHubUpdates).Assembly.GetName().Version!;
            return new Version(v.Major, v.Minor, v.Build);
        }
    }

    // Use the installed, signed Git for Windows credential provider directly.
    // No shell, config from a working repository, user prompts or token files.
    private static async Task<string> ExistingLogin(CancellationToken token)
    {
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var path = Path.Combine(programFiles, @"Git\mingw64\bin\git-credential-manager.exe");
        if (!File.Exists(path)) throw new NoReleaseAccess();
        using var file = File.OpenRead(path);
        if (!CodeSigning.VerifyGitCredentialManager(file)) throw new NoReleaseAccess();
        var start = new ProcessStartInfo(path, "get")
        {
            WorkingDirectory = Path.GetDirectoryName(path)!,
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        start.Environment["GCM_INTERACTIVE"] = "0";
        start.Environment["GIT_TERMINAL_PROMPT"] = "0";
        start.Environment["GCM_TRACE"] = "0";
        start.Environment["GCM_TRACE_SECRETS"] = "0";
        using var helper = Process.Start(start) ?? throw new NoReleaseAccess();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
        limit.CancelAfter(TimeSpan.FromSeconds(20));
        try
        {
            var errors = helper.StandardError.BaseStream.CopyToAsync(Stream.Null, limit.Token);
            await helper.StandardInput.WriteAsync("protocol=https\nhost=github.com\nusername=Kireall\n\n");
            helper.StandardInput.Close();
            string? secret = null;
            while (await helper.StandardOutput.ReadLineAsync(limit.Token) is { } line)
                if (line.StartsWith("password=", StringComparison.Ordinal)) secret = line[9..];
            await helper.WaitForExitAsync(limit.Token);
            await errors;
            if (helper.ExitCode != 0 || string.IsNullOrEmpty(secret)) throw new NoReleaseAccess();
            return secret;
        }
        finally
        {
            if (!helper.HasExited) helper.Kill();
        }
    }

    internal static bool SafeRedirect(Uri? uri) =>
        uri is { IsAbsoluteUri: true, Scheme: "https", IsDefaultPort: true, UserInfo.Length: 0, Fragment.Length: 0 }
        && uri.IdnHost is "release-assets.githubusercontent.com" or "objects.githubusercontent.com";

    private static async Task<HttpResponseMessage> Fetch(string suffix, string credential, bool binary, CancellationToken stop)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, Api + suffix);
        request.Headers.UserAgent.ParseAdd("VpnOtpAssistant/" + Current);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", credential);
        request.Headers.Accept.ParseAdd(binary ? "application/octet-stream" : "application/vnd.github+json");
        request.Headers.Add("X-GitHub-Api-Version", "2022-11-28");
        var response = await Client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, stop);
        if (binary && response.StatusCode == HttpStatusCode.Found)
        {
            var redirect = response.Headers.Location;
            response.Dispose();
            if (!SafeRedirect(redirect)) throw new InvalidDataException();
            // Signed asset URLs never receive the Authorization header.
            using var download = new HttpRequestMessage(HttpMethod.Get, redirect);
            response = await Client.SendAsync(download, HttpCompletionOption.ResponseHeadersRead, stop);
        }
        if (response.StatusCode == HttpStatusCode.OK) return response;
        var status = response.StatusCode;
        response.Dispose();
        if (status is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden or HttpStatusCode.NotFound)
            throw new NoReleaseAccess();
        throw new HttpRequestException();
    }

    private static async Task<long> Copy(HttpResponseMessage response, Stream target, long max, CancellationToken stop)
    {
        if (response.Content.Headers.ContentLength > max) throw new InvalidDataException();
        await using var source = await response.Content.ReadAsStreamAsync(stop);
        var block = new byte[65536];
        long total = 0;
        int count;
        while ((count = await source.ReadAsync(block, stop)) != 0)
        {
            total += count;
            if (total > max) throw new InvalidDataException();
            await target.WriteAsync(block.AsMemory(0, count), stop);
        }
        return total;
    }

    private static async Task<JsonElement> Json(string suffix, string credential, CancellationToken stop)
    {
        using var response = await Fetch(suffix, credential, false, stop);
        using var data = new MemoryStream();
        await Copy(response, data, 4 * 1024 * 1024, stop);
        using var document = JsonDocument.Parse(data.ToArray());
        return document.RootElement.Clone();
    }

    internal static Version? Stable(string? tag)
    {
        if (tag == null || !Regex.IsMatch(tag, @"\Av?(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){2}\z"))
            return null;
        var v = Version.Parse(tag.TrimStart('v'));
        return v.Major > 65534 || v.Minor > 65534 || v.Build > 65534 ? null : v;
    }

    private static bool Bot(JsonElement user) => user.GetProperty("id").GetInt64() == ActionsBot
        && user.GetProperty("login").GetString() == "github-actions[bot]";

    internal static ReleaseAsset Asset(JsonElement release, string name, long limit)
    {
        var match = release.GetProperty("assets").EnumerateArray().Single(x => x.GetProperty("name").GetString() == name);
        long id = match.GetProperty("id").GetInt64();
        long size = match.GetProperty("size").GetInt64();
        var digest = match.GetProperty("digest").GetString();
        if (id <= 0 || size < 1 || size > limit || match.GetProperty("state").GetString() != "uploaded"
            || !Bot(match.GetProperty("uploader")) || digest == null ||
            !Regex.IsMatch(digest, @"\Asha256:[0-9A-Fa-f]{64}\z")) throw new InvalidDataException();
        return new(id, name, size, digest[7..].ToLowerInvariant());
    }

    internal static Version? NewRelease(JsonElement release, Version current)
    {
        if (release.GetProperty("draft").GetBoolean() || release.GetProperty("prerelease").GetBoolean()) return null;
        var version = Stable(release.GetProperty("tag_name").GetString());
        if (version == null || version <= current) return null;
        if (!Bot(release.GetProperty("author"))) throw new InvalidDataException();
        return version;
    }

    internal static bool ValidBuild(JsonElement runs, string sha) =>
        runs.GetProperty("workflow_runs").EnumerateArray().Any(run =>
            run.GetProperty("workflow_id").GetInt64() == ReleaseWorkflowId &&
            run.GetProperty("repository").GetProperty("id").GetInt64() == RepositoryId &&
            run.GetProperty("head_sha").GetString() == sha &&
            run.GetProperty("event").GetString() == "push" &&
            run.GetProperty("conclusion").GetString() == "success");

    private static async Task<JsonElement> LatestAsync(string credential, CancellationToken stop)
    {
        var repo = await Json("", credential, stop);
        if (repo.GetProperty("id").GetInt64() != RepositoryId || repo.GetProperty("full_name").GetString() != Repo
            || repo.GetProperty("owner").GetProperty("id").GetInt64() != 4572242) throw new InvalidDataException();
        return await Json("/releases/latest", credential, stop);
    }

#if DEBUG
    internal static async Task<int> ProbeAsync()
    {
        try
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            var credential = await ExistingLogin(deadline.Token);
            var release = await LatestAsync(credential, deadline.Token);
            var version = Stable(release.GetProperty("tag_name").GetString());
            Console.WriteLine("GitHub stable release: " + version);
            return version == null ? 1 : 0;
        }
        catch (Exception ex) { Console.Error.WriteLine(ex.GetType().Name); return 1; }
    }
#endif

    internal static async Task<UpdateOffer?> CheckAsync(bool manual, Action<Version> downloading, CancellationToken stop)
    {
        if (!UpdateInstaller.IsInstalled) throw new InvalidOperationException();
        var credential = await ExistingLogin(stop);
        var release = await LatestAsync(credential, stop);
        var version = NewRelease(release, Current);
        if (version == null) return null;
        using var directoryLock = UpdateInstaller.LockUpdateFolder();
        var folder = Path.GetDirectoryName(UpdateInstaller.CandidatePath)!;
        string failed = Path.Combine(folder, "failed-version.txt");
        if (!manual && File.Exists(failed) && new FileInfo(failed) is { Length: < 128, LinkTarget: null }
            && File.ReadAllText(failed).Trim() == version.ToString()) throw new PreviousRollback();

        var tag = release.GetProperty("tag_name").GetString()!;
        var commit = await Json("/commits/" + tag, credential, stop);
        var sha = commit.GetProperty("sha").GetString()!;
        if (!Regex.IsMatch(sha, @"\A[0-9a-f]{40}\z")) throw new InvalidDataException();
        var runs = await Json($"/actions/workflows/{ReleaseWorkflowId}/runs?event=push&head_sha={sha}&status=success&per_page=5", credential, stop);
        if (!ValidBuild(runs, sha)) throw new BuildPending();

        var zip = Asset(release, $"VpnOtpAssistant-{version}-win-x64.zip", MaxZipBytes);
        var manifest = Asset(release, "SHA256SUMS.txt", 4096);
        downloading(version);
        using var checksum = new MemoryStream();
        using (var response = await Fetch("/releases/assets/" + manifest.Id, credential, true, stop))
            if (await Copy(response, checksum, manifest.Size, stop) != manifest.Size) throw new InvalidDataException();
        byte[] bytes = checksum.ToArray();
        if (!Convert.ToHexString(SHA256.HashData(bytes)).Equals(manifest.Hash, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException();

        string archive = Path.Combine(folder, Guid.NewGuid().ToString("N") + ".zip");
        using var data = await Fetch("/releases/assets/" + zip.Id, credential, true, stop);
        bool created = false;
        try
        {
            await using (var file = new FileStream(archive, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                65536, FileOptions.Asynchronous))
            {
                created = true;
                if (await Copy(data, file, zip.Size, stop) != zip.Size) throw new InvalidDataException();
            }
            stop.ThrowIfCancellationRequested();
            string hash = UpdatePackage.VerifyAndExtract(archive, bytes, zip.Name, zip.Hash, version, sha, UpdateInstaller.CandidatePath);
            return new UpdateOffer(version, hash);
        }
        finally { if (created) File.Delete(archive); }
    }
}
