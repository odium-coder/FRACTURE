# FRACTURE optional vendor-download helper. No installation, no execution.
# The verified release is pinned intentionally; re-audit before any update.
[CmdletBinding()]
param([switch]$Download)
Set-StrictMode -Version 3
$ErrorActionPreference = 'Stop'
$version = '1.5.5'
$asset = 'clamav-1.5.5.win.x64.msi'
$base = 'https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.5.5/'
$msiHash = '58876d43d212bef67c104c8d1a1caf59834e03bc3571a7bb418a27d196726d79'
$sigHash = '3ade6c5a86008b263e1dc28eb9cb1dca64f4f73fa6fafdb24811f65de2181413'
Write-Host "Official ClamAV $version x64 | https://www.clamav.net/downloads"
Write-Host "MSI SHA-256: $msiHash"
Write-Host 'FRACTURE setup stays offline. This optional helper never runs the MSI or any engine.'
if (-not $Download) {
    Write-Host 'See CLAMAV-SETUP.md. To download the pinned official MSI and signature only, use -Download.'
    return
}
if ($env:OS -ne 'Windows_NT') { throw 'This optional helper is intended for Windows.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Use ordinary non-elevated PowerShell; no administrator token is required for download.'
    }
} finally { $identity.Dispose() }
if ((Read-Host 'Download ~215 MiB from official GitHub? Type DOWNLOAD to confirm') -cne 'DOWNLOAD') {
    Write-Host 'Cancelled. Nothing downloaded.'
    return
}
Add-Type -AssemblyName System.Net.Http

# Do not write into a redirected/network/reparse location. Same-user concurrent
# modification is not a security boundary; do not use on a compromised PC.
function Assert-PlainDirectory([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($full))
    if ($drive.DriveType -ne [IO.DriveType]::Fixed) { throw 'A fixed local drive is required.' }
    $dir = [IO.DirectoryInfo]::new($full)
    while ($null -ne $dir) {
        if (-not $dir.Exists -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'A plain existing directory tree is required.'
        }
        $dir = $dir.Parent
    }
}
$parent = [IO.Path]::Combine([Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData), 'Temp')
Assert-PlainDirectory $parent
$folder = [IO.Path]::Combine($parent, ('FRACTURE-ClamAV-1.5.5-' + [Guid]::NewGuid().ToString('N')))
if ([IO.Directory]::Exists($folder) -or [IO.File]::Exists($folder)) { throw 'Unexpected existing destination.' }
# New random folder; do not share or widen its inherited user-temp permissions.
[IO.Directory]::CreateDirectory($folder) | Out-Null
Assert-PlainDirectory $folder
$allowedHosts = @('github.com','release-assets.githubusercontent.com','objects.githubusercontent.com')
$handler = [Net.Http.HttpClientHandler]::new()
$handler.AllowAutoRedirect = $false
$handler.UseDefaultCredentials = $false
$handler.UseCookies = $false
$client = [Net.Http.HttpClient]::new($handler)
$client.DefaultRequestHeaders.UserAgent.ParseAdd('FRACTURE-ClamAV-download/0.5.6')
$client.Timeout = [TimeSpan]::FromMinutes(20)
$cancel = [Threading.CancellationTokenSource]::new([TimeSpan]::FromMinutes(20))
function Save-PinnedAsset([string]$Name, [long]$Length, [string]$Sha) {
    $uri = [Uri]::new($base + $Name)
    $response = $null
    $stream = $null
    $file = $null
    $partial = [IO.Path]::Combine($folder, $Name + '.partial')
    try {
        for ($i=0; $i -lt 6; $i++) {
            if ($uri.Scheme -cne 'https' -or -not $uri.IsDefaultPort -or
                $uri.UserInfo -ne '' -or $allowedHosts -notcontains $uri.DnsSafeHost) {
                throw 'Unexpected download redirect; refusing.'
            }
            $response = $client.GetAsync($uri,[Net.Http.HttpCompletionOption]::ResponseHeadersRead,$cancel.Token).GetAwaiter().GetResult()
            if ([int]$response.StatusCode -in @(301,302,303,307,308)) {
                if ($null -eq $response.Headers.Location) { throw 'Redirect without location.' }
                $uri = [Uri]::new($uri,$response.Headers.Location)
                $response.Dispose()
                $response = $null
                continue
            }
            break
        }
        if ($null -eq $response -or [int]$response.StatusCode -ne 200) { throw 'Official download unavailable.' }
        if ($null -ne $response.Content.Headers.ContentLength -and $response.Content.Headers.ContentLength -ne $Length) {
            throw 'Unexpected published file size.'
        }
        $stream = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
        $file = [IO.File]::Open($partial,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        $buffer = New-Object byte[] 131072
        [long]$total = 0
        while (($n = $stream.ReadAsync($buffer,0,$buffer.Length,$cancel.Token).GetAwaiter().GetResult()) -gt 0) {
            $total += $n
            if ($total -gt $Length) { throw 'Published file size exceeded.' }
            $file.Write($buffer,0,$n)
        }
        $file.Flush($true)
        $file.Dispose()
        $file = $null
        if ($total -ne $Length) { throw 'Incomplete download.' }
        $actual = (Get-FileHash -LiteralPath $partial -Algorithm SHA256).Hash
        if ($actual.ToLowerInvariant() -cne $Sha) { throw 'SHA-256 mismatch. Do not run this file.' }
        return $partial
    } finally {
        if ($null -ne $file) { $file.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
        if ($null -ne $response) { $response.Dispose() }
    }
}
try {
    $msiPartial = Save-PinnedAsset $asset 224510215 $msiHash
    $sigPartial = Save-PinnedAsset ($asset + '.sig') 801 $sigHash
    # Preserve the Windows Internet-zone warning. Fail closed if ADS is unavailable.
    Set-Content -LiteralPath $msiPartial -Stream Zone.Identifier -Encoding Ascii -Value "[ZoneTransfer]`r`nZoneId=3"
    $msi = [IO.Path]::Combine($folder,$asset)
    $sig = [IO.Path]::Combine($folder,$asset + '.sig')
    [IO.File]::Move($sigPartial,$sig)
    [IO.File]::Move($msiPartial,$msi)
    Write-Host "Downloaded and matched pinned SHA-256: $msi"
    Write-Host 'Nothing executed. Compare the official detached signature using the guide; Windows publisher trust is separate.'
} catch {
    Write-Warning "Download did not complete. Any partial files remain only in: $folder"
    throw
} finally {
    $cancel.Dispose()
    $client.Dispose()
}
