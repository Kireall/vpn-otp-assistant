#requires -Version 7.0
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string] $Version
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (-not $IsWindows) { throw 'Build this release on Windows with .NET SDK 8.' }

Push-Location -LiteralPath $PSScriptRoot
try {
    $project = [xml](Get-Content -Raw -LiteralPath '.\VpnOtpAssistant.csproj')
    if (-not $PSBoundParameters.ContainsKey('Version')) {
        $Version = $project.SelectSingleNode('/Project/PropertyGroup/Version').InnerText
    }
    $runtime = $project.SelectSingleNode('//FrameworkReference/@RuntimeFrameworkVersion').Value
    # Limit tag input before using it in a path or passing it to MSBuild.
    $number = '(?:0|[1-9][0-9]{0,4})'
    $identifier = '(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)'
    if ($Version.Length -gt 100 -or
        $Version -cnotmatch "\A$number\.$number\.$number(?:-$identifier(?:\.$identifier)*)?\z" -or
        ($Version.Split('-')[0].Split('.') | Where-Object { [int]$_ -gt 65534 })) {
        throw 'Expected a version like 1.2.3 or 1.2.3-rc.1, with each numeric component <= 65534.'
    }
    if ($runtime -notmatch '^8\.0\.\d+$') { throw 'Check RuntimeFrameworkVersion in the project.' }

    # Isolate every invocation. Only the explicit allowlist below goes into the ZIP.
    $work = Join-Path $PSScriptRoot ('bin\bundle-' + [guid]::NewGuid().ToString('N'))
    $out = Join-Path $PSScriptRoot 'artifacts'
    $archiveName = "VpnOtpAssistant-$Version-win-x64.zip"
    $publishOptions = @(
        'publish', '.\VpnOtpAssistant.csproj', '-c', 'Release', '-r', 'win-x64',
        "-p:Version=$Version",
        '--self-contained', 'true', '-p:PublishSingleFile=true',
        '-p:IncludeNativeLibrariesForSelfExtract=true', '-p:EnableCompressionInSingleFile=true',
        '-p:ContinuousIntegrationBuild=true', '-p:DebugType=None', '-p:UseSharedCompilation=false',
        '-p:NuGetLockFilePath=packages.win-x64.lock.json', '-p:RestoreLockedMode=true',
        '--source', 'https://api.nuget.org/v3/index.json', '--output', $work
    )
    & dotnet @publishOptions
    if ($LASTEXITCODE -ne 0) { throw 'Publication failed.' }
    $exe = Get-Item -LiteralPath (Join-Path $work 'VpnOtpAssistant.exe')
    if ($exe.VersionInfo.ProductVersion.Split('+')[0] -cne $Version) {
        throw 'Unexpected product version in the published executable.'
    }
    if ($env:GITHUB_ACTIONS -eq 'true') {
        $revision = git rev-parse HEAD
        if ($LASTEXITCODE -ne 0 -or $revision -cnotmatch '^[0-9a-f]{40}$' -or
            $exe.VersionInfo.ProductVersion -cne "$Version+$revision" -or
            $exe.VersionInfo.ProductName -cne 'VpnOtpAssistant' -or
            $exe.VersionInfo.OriginalFilename -cne 'VpnOtpAssistant.dll') {
            throw 'The release executable does not match the checked-out commit or updater identity.'
        }
    }

    $cache = (dotnet nuget locals global-packages --list --force-english-output) -replace '^global-packages:\s*', ''
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $cache -PathType Container)) {
        throw 'NuGet package cache not found.'
    }
    $core = Join-Path $cache "microsoft.netcore.app.runtime.win-x64\$runtime"
    $desktop = Join-Path $cache "microsoft.windowsdesktop.app.runtime.win-x64\$runtime"
    $files = [ordered]@{
        'VpnOtpAssistant.exe' = $exe.FullName
        'README.md' = Join-Path $PSScriptRoot 'README.md'
        'LICENSE-Otp.NET.txt' = Join-Path $PSScriptRoot 'LICENSE-Otp.NET.txt'
        'LICENSE-ZXing.Net.txt' = Join-Path $PSScriptRoot 'LICENSE-ZXing.Net.txt'
        'LICENSE-DotNet.txt' = Join-Path $core 'LICENSE.TXT'
        'LICENSE-WindowsDesktop.txt' = Join-Path $desktop 'LICENSE'
        'THIRD-PARTY-NOTICES.txt' = Join-Path $core 'THIRD-PARTY-NOTICES.TXT'
    }
    $zip = Join-Path $work $archiveName
    $writer = [IO.Compression.ZipFile]::Open($zip, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($file in $files.GetEnumerator()) {
            [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $writer, $file.Value, $file.Key, [IO.Compression.CompressionLevel]::Fastest
            )
        }
    }
    finally { $writer.Dispose() }

    # Read the finished ZIP and verify every entry against its source.
    $reader = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        if (Compare-Object -CaseSensitive @($files.Keys) @($reader.Entries.FullName)) {
            throw 'Unexpected release contents.'
        }
        foreach ($entry in $reader.Entries) {
            $stream = $entry.Open()
            try { $actual = (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash }
            finally { $stream.Dispose() }
            if ($actual -cne (Get-FileHash -LiteralPath $files[$entry.FullName] -Algorithm SHA256).Hash) {
                throw "ZIP verification failed for $($entry.FullName)."
            }
        }
    }
    finally { $reader.Dispose() }

    [void][IO.Directory]::CreateDirectory($out)
    $published = Join-Path $out $archiveName
    Copy-Item -LiteralPath $zip -Destination $published
    $digest = (Get-FileHash -LiteralPath $published -Algorithm SHA256).Hash.ToLowerInvariant()
    "$digest  $archiveName" | Set-Content -LiteralPath (Join-Path $out 'SHA256SUMS.txt') -Encoding ascii
    Write-Output "Release: $published"
    Write-Output "SHA256: $digest"
}
finally { Pop-Location }
