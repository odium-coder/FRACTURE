#requires -Version 5.1
# FRACTURE optional vendor-download helper. No installation, no execution.
# The verified release is pinned intentionally; re-audit before any update.
[CmdletBinding(DefaultParameterSetName='Guide')]
param(
    [Parameter(Mandatory,ParameterSetName='Download')][switch]$Download,
    [Parameter(Mandatory,ParameterSetName='Verify')][string]$VerifyFolder,
    [Parameter(ParameterSetName='Guide')][switch]$GuideOnly,
    [ValidateSet('ru','en')][string]$Language = 'en'
)
Set-StrictMode -Version 3
$ErrorActionPreference = 'Stop'
if (-not $PSBoundParameters.ContainsKey('Language') -and [Globalization.CultureInfo]::CurrentUICulture.TwoLetterISOLanguageName -eq 'ru') {
    $Language = 'ru'
}
function LocalText([string]$Ru, [string]$En) {
    if ($Language -eq 'ru') { $Ru } else { $En }
}
$version = '1.5.5'
$asset = 'clamav-1.5.5.win.x64.msi'
$base = 'https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.5.5/'
$msiHash = '58876d43d212bef67c104c8d1a1caf59834e03bc3571a7bb418a27d196726d79'
$sigHash = '3ade6c5a86008b263e1dc28eb9cb1dca64f4f73fa6fafdb24811f65de2181413'
Write-Host (LocalText "Официальный ClamAV $version x64 | https://www.clamav.net/downloads" "Official ClamAV $version x64 | https://www.clamav.net/downloads")
Write-Host "MSI SHA-256: $msiHash"
Write-Host (LocalText 'Setup FRACTURE работает офлайн. Этот помощник не запускает MSI или движок.' 'FRACTURE setup stays offline. This optional helper never runs the MSI or any engine.')
if ($PSCmdlet.ParameterSetName -eq 'Guide' -or ($PSCmdlet.ParameterSetName -eq 'Download' -and -not $Download)) {
    Write-Host (LocalText 'Справка: CLAMAV-SETUP.md. Для необязательной загрузки:' 'See CLAMAV-SETUP.md. Optional download:')
    Write-Host '.\ClamAV-Download.ps1 -Download'
    Write-Host (LocalText 'Для проверки двух уже скачанных файлов без сети:' 'For an offline check of both already downloaded files:')
    Write-Host ".\ClamAV-Download.ps1 -VerifyFolder 'C:\Users\YourName\Downloads'"
    Write-Host (LocalText 'Язык: -Language ru или -Language en. Ничего не запускается.' 'Language: -Language ru or -Language en. Nothing is executed.')
    return
}
if ($env:OS -ne 'Windows_NT') { throw 'This optional helper is intended for Windows.' }
# Do not accept network, reparse or device locations. Verification is read-only;
# downloading creates a unique private folder and never opens an installer.
function Assert-PlainDirectory([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    if ($full -notmatch '^[A-Za-z]:\\' -or $full.Substring(2).Contains(':')) {
        throw 'A normal absolute Windows directory is required.'
    }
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
function Assert-PinnedFile([string]$Path, [long]$Length, [string]$Hash) {
    $obj = Get-Item -LiteralPath $Path -Force
    if ($obj.PSIsContainer -or ($obj.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $obj.Length -ne $Length) {
        throw 'Incorrect file type or published size. Refusing.'
    }
    # No write/delete sharing while checking; restrict to exact published length.
    $inputStream = [IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        if ($inputStream.Length -ne $Length) { throw 'File changed before verification.' }
        $actual = [BitConverter]::ToString($sha.ComputeHash($inputStream)).Replace('-','').ToLowerInvariant()
        if ($actual -cne $Hash -or $inputStream.Length -ne $Length) { throw 'SHA-256 mismatch. Do not run this file.' }
    } finally { $sha.Dispose(); $inputStream.Dispose() }
}
if ($PSCmdlet.ParameterSetName -eq 'Verify') {
    $verify = [IO.Path]::GetFullPath($VerifyFolder)
    Assert-PlainDirectory $verify
    Assert-PinnedFile ([IO.Path]::Combine($verify,$asset)) 224510215 $msiHash
    Assert-PinnedFile ([IO.Path]::Combine($verify,$asset + '.sig')) 801 $sigHash
    Write-Host (LocalText 'Оба файла совпали с официальными размером и SHA-256. Сеть не использовалась, файлы не запускались.' 'Both files match the pinned official size and SHA-256. Nothing executed, no network used.')
    Write-Host (LocalText 'Это проверка целостности, а не Authenticode или независимая проверка GPG.' 'This is a pinned integrity check, not an Authenticode or independent GPG verification.')
    return
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $userSid = $identity.User.Value
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Use ordinary non-elevated PowerShell; no administrator token is required for download.'
    }
} finally { $identity.Dispose() }
if ((Read-Host (LocalText 'Скачать около 215 МиБ из официального GitHub? Введи DOWNLOAD для подтверждения' 'Download ~215 MiB from official GitHub? Type DOWNLOAD to confirm')) -cne 'DOWNLOAD') {
    Write-Host (LocalText 'Отменено. Ничего не скачано.' 'Cancelled. Nothing downloaded.')
    return
}
Add-Type -AssemblyName System.Net.Http

# Same-user or administrator concurrent modification is not a security boundary.
# The random new folder is never shared with untrusted accounts.
$parent = [IO.Path]::Combine([Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData), 'Temp')
Assert-PlainDirectory $parent
$drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($parent))
if ($drive.AvailableFreeSpace -lt 250MB) { throw "At least 250 MiB of free download space is required." }
$folder = [IO.Path]::Combine($parent, ('FRACTURE-ClamAV-1.5.5-' + [Guid]::NewGuid().ToString('N')))
if ([IO.Directory]::Exists($folder) -or [IO.File]::Exists($folder)) { throw 'Unexpected existing destination.' }
# Check parent access before creating the unique directory, then apply a protected
# ACL only to that new directory. Do not change any parent permissions.
$trustedSids = @($userSid,'S-1-5-18','S-1-5-32-544')
$writeBits = [Security.AccessControl.FileSystemRights]::WriteData -bor
    [Security.AccessControl.FileSystemRights]::AppendData -bor
    [Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
    [Security.AccessControl.FileSystemRights]::WriteAttributes -bor
    [Security.AccessControl.FileSystemRights]::Delete -bor
    [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
    [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
    [Security.AccessControl.FileSystemRights]::TakeOwnership
$parentAcl = Get-Acl -LiteralPath $parent
if ($trustedSids -notcontains $parentAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value) {
    throw 'User Temp has an untrusted owner. Use the official browser download instead.'
}
foreach($rule in $parentAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
    if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
        -not ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
        ($rule.FileSystemRights -band $writeBits) -and $trustedSids -notcontains $rule.IdentityReference.Value) {
        throw 'User Temp permits an untrusted account to write. Use the official browser download instead.'
    }
}
[IO.Directory]::CreateDirectory($folder) | Out-Null
Assert-PlainDirectory $folder
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true,$false)
$inherit = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
foreach ($sid in $trustedSids) {
    $rule = [Security.AccessControl.FileSystemAccessRule]::new(
        [Security.Principal.SecurityIdentifier]::new($sid),
        [Security.AccessControl.FileSystemRights]::FullControl,
        $inherit,[Security.AccessControl.PropagationFlags]::None,
        [Security.AccessControl.AccessControlType]::Allow)
    $acl.AddAccessRule($rule)
}
Set-Acl -LiteralPath $folder -AclObject $acl
$checkedAcl = Get-Acl -LiteralPath $folder
if (-not $checkedAcl.AreAccessRulesProtected -or $trustedSids -notcontains $checkedAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value) { throw 'Private download ACL could not be established.' }
foreach($rule in $checkedAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
    if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
        $trustedSids -notcontains $rule.IdentityReference.Value) { throw 'Unexpected download ACL.' }
}
$allowedHosts = @('github.com','release-assets.githubusercontent.com','objects.githubusercontent.com')
$handler = [Net.Http.HttpClientHandler]::new()
$handler.AllowAutoRedirect = $false
$handler.UseDefaultCredentials = $false
$handler.UseCookies = $false
$client = [Net.Http.HttpClient]::new($handler)
$client.DefaultRequestHeaders.UserAgent.ParseAdd('FRACTURE-ClamAV-download/0.6.2')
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
        $lastPercent = -1
        while (($n = $stream.ReadAsync($buffer,0,$buffer.Length,$cancel.Token).GetAwaiter().GetResult()) -gt 0) {
            $total += $n
            if ($total -gt $Length) { throw 'Published file size exceeded.' }
            $file.Write($buffer,0,$n)
            $percent = [int][Math]::Floor((100.0 * $total) / $Length)
            if ($percent -ne $lastPercent) {
                Write-Progress -Activity (LocalText "Официальная загрузка: $Name" "Official download: $Name") -Status "$total / $Length bytes" -PercentComplete $percent
                $lastPercent = $percent
            }
        }
        $file.Flush($true)
        $file.Dispose()
        $file = $null
        if ($total -ne $Length) { throw 'Incomplete download.' }
        Assert-PinnedFile $partial $Length $Sha
        return $partial
    } finally {
        Write-Progress -Activity (LocalText "Официальная загрузка: $Name" "Official download: $Name") -Completed
        if ($null -ne $file) { $file.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
        if ($null -ne $response) { $response.Dispose() }
    }
}
try {
    # Verify the tiny official signature asset first to avoid a large download
    # if the pinned release metadata or upstream access is already unavailable.
    $sigPartial = Save-PinnedAsset ($asset + '.sig') 801 $sigHash
    $msiPartial = Save-PinnedAsset $asset 224510215 $msiHash
    # Preserve the Windows Internet-zone warning. Fail closed if ADS is unavailable.
    Set-Content -LiteralPath $msiPartial -Stream Zone.Identifier -Encoding Ascii -Value "[ZoneTransfer]`r`nZoneId=3"
    $msi = [IO.Path]::Combine($folder,$asset)
    $sig = [IO.Path]::Combine($folder,$asset + '.sig')
    [IO.File]::Move($sigPartial,$sig)
    [IO.File]::Move($msiPartial,$msi)
    Assert-PinnedFile $sig 801 $sigHash
    Assert-PinnedFile $msi 224510215 $msiHash
    Write-Host (LocalText "Скачано, SHA-256 совпал: $msi" "Downloaded and matched pinned SHA-256: $msi")
    Write-Host (LocalText 'Ничего не запускалось. Сверь подпись по инструкции; доверие Windows к издателю проверяется отдельно.' 'Nothing executed. Compare the official detached signature using the guide; Windows publisher trust is separate.')
} catch {
    Write-Warning "Download did not complete. Any partial files remain only in: $folder"
    throw
} finally {
    $cancel.Dispose()
    $client.Dispose()
}
