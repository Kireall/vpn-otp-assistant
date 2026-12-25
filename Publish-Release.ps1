#requires -Version 7.0
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (-not $IsWindows) { throw 'Build this release on Windows with .NET SDK 8.' }

Push-Location -LiteralPath $PSScriptRoot
try {
    $project = [xml](Get-Content -Raw -LiteralPath '.\VpnOtpAssistant.csproj')
    $version = $project.SelectSingleNode('/Project/PropertyGroup/Version').InnerText
    $runtime = $project.SelectSingleNode('//FrameworkReference/@RuntimeFrameworkVersion').Value
    if ($version -notmatch '^\d+\.\d+\.\d+$' -or $runtime -notmatch '^8\.0\.\d+$') {
        throw 'Check Version and RuntimeFrameworkVersion in the project.'
    }

    # Isolate every invocation. Only the explicit allowlist below goes into the ZIP.
    $work = Join-Path $PSScriptRoot ('bin\bundle-' + [guid]::NewGuid().ToString('N'))
    $out = Join-Path $PSScriptRoot 'artifacts'
    $archiveName = "VpnOtpAssistant-$version-win-x64.zip"
    $publishOptions = @(
        'publish', '.\VpnOtpAssistant.csproj', '-c', 'Release', '-r', 'win-x64',
        '--self-contained', 'true', '-p:PublishSingleFile=true',
        '-p:IncludeNativeLibrariesForSelfExtract=true', '-p:EnableCompressionInSingleFile=true',
        '-p:ContinuousIntegrationBuild=true', '-p:DebugType=None', '-p:UseSharedCompilation=false',
        '-p:NuGetLockFilePath=packages.win-x64.lock.json', '-p:RestoreLockedMode=true',
        '--source', 'https://api.nuget.org/v3/index.json', '--output', $work
    )
    & dotnet @publishOptions
    if ($LASTEXITCODE -ne 0) { throw 'Publication failed.' }

    $cache = (dotnet nuget locals global-packages --list --force-english-output) -replace '^global-packages:\s*', ''
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $cache -PathType Container)) {
        throw 'NuGet package cache not found.'
    }
    $core = Join-Path $cache "microsoft.netcore.app.runtime.win-x64\$runtime"
    $desktop = Join-Path $cache "microsoft.windowsdesktop.app.runtime.win-x64\$runtime"
    $files = [ordered]@{
        'VpnOtpAssistant.exe' = Join-Path $work 'VpnOtpAssistant.exe'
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

    [void][IO.Directory]::CreateDirectory($out)
    $published = Join-Path $out $archiveName
    Copy-Item -LiteralPath $zip -Destination $published
    $digest = (Get-FileHash -LiteralPath $published -Algorithm SHA256).Hash.ToLowerInvariant()
    "$digest  $archiveName" | Set-Content -LiteralPath (Join-Path $out 'SHA256SUMS.txt') -Encoding ascii
    Write-Output "Release: $published"
    Write-Output "SHA256: $digest"
}
finally { Pop-Location }
