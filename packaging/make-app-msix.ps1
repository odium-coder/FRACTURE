# Developer release preparation only. Never called by the application.
# Requires an already provisioned, current-user, trusted code signing cert and
# Microsoft Windows SDK. Does not install, elevate, export keys, or change trust.
[CmdletBinding()]
param([Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$Thumbprint,
      [Parameter(Mandatory)][string]$Executable,
      [Parameter(Mandatory)][string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
$repo = (Get-Item (Join-Path $PSScriptRoot '..')).FullName
$exe = Get-Item -LiteralPath $Executable
$cert = Get-Item -LiteralPath "Cert:\CurrentUser\My\$Thumbprint"
if (!$cert.HasPrivateKey -or $cert.NotBefore -gt (Get-Date) -or $cert.NotAfter -le (Get-Date)) {throw 'Current trusted code signing certificate required.'}
if (!$env:FRACTURE_MSIX_PUBLISHER -or $env:FRACTURE_MSIX_PUBLISHER -cne $cert.Subject) {throw 'Compile the application with the exact intended publisher certificate subject first.'}
if ($cert.Subject -cnotmatch '^CN=[\p{L}\p{N} ._-]+(,\s*(O|OU|L|S|ST|C|STREET|POSTALCODE|SERIALNUMBER)=[\p{L}\p{N} ._-]+)*$' -or $cert.Subject.Length -gt 200) {throw 'Unsupported MSIX publisher.'}
if ($cert.EnhancedKeyUsageList.ObjectId.Value -notcontains '1.3.6.1.5.5.7.3.3') {throw 'Certificate lacks Code Signing usage.'}
$base = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Windows Kits\10\bin'
$kit = Get-ChildItem -LiteralPath $base -Directory | Where-Object { $_.Name -match '^10\.0\.\d+\.\d+$' -and (Test-Path -LiteralPath (Join-Path $_.FullName 'x64\makeappx.exe')) -and (Test-Path -LiteralPath (Join-Path $_.FullName 'x64\signtool.exe')) } | Sort-Object {[version]$_.Name} -Descending | Select-Object -First 1
if (!$kit) {throw 'Microsoft Windows SDK x64 required.'}
$make = Join-Path $kit.FullName 'x64\makeappx.exe'
$sign = Join-Path $kit.FullName 'x64\signtool.exe'
foreach ($tool in @($make,$sign)) {$auth = Get-AuthenticodeSignature -LiteralPath $tool;if ($auth.Status -ne 'Valid' -or $auth.SignerCertificate.Subject -notmatch '(?:^|, )O=Microsoft Corporation(?:,|$)'){throw 'SDK tool publisher could not be confirmed.'}}
$v = $exe.VersionInfo
$version = '{0}.{1}.{2}.{3}' -f $v.FileMajorPart,$v.FileMinorPart,$v.FileBuildPart,$v.FilePrivatePart
if ($version -eq '0.0.0.0') {throw 'Missing numeric file version.'}
$out = Get-Item -LiteralPath $OutputDirectory
if (!$out.PSIsContainer) {throw 'Use an existing local output directory.'}
$release = Join-Path $out.FullName ('FRACTURE-msix-'+[guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $release
$stage = Join-Path $release 'stage'
$null = New-Item -ItemType Directory -Path $stage
$ico = Join-Path $stage 'Assets'
$null = New-Item -ItemType Directory -Path $ico
Copy-Item -LiteralPath $exe.FullName -Destination (Join-Path $stage 'FRACTURE.exe')
Add-Type -AssemblyName System.Drawing
$image = [System.Drawing.Image]::FromFile((Join-Path $repo 'assets\fracture-mark-black.png'))
try {
 foreach($size in @(44,50,150)){
  $bmp = New-Object System.Drawing.Bitmap($size,$size)
  try {$g=[System.Drawing.Graphics]::FromImage($bmp)
   try {$g.InterpolationMode=[System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic;$g.DrawImage($image,0,0,$size,$size)}
   finally {$g.Dispose()}
   $bmp.Save((Join-Path $ico "Logo$size.png"),[System.Drawing.Imaging.ImageFormat]::Png)
  }finally{$bmp.Dispose()}
 }
}finally{$image.Dispose()}
$template = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'AppxManifest.xml.in'))
$manifest=$template.Replace('@PUBLISHER@',[Security.SecurityElement]::Escape($cert.Subject)).Replace('@VERSION@',$version)
[IO.File]::WriteAllText((Join-Path $stage 'AppxManifest.xml'),$manifest,(New-Object Text.UTF8Encoding($false)))
# An incomplete or unsigned artifact is deliberately never named for publication.
$pending = Join-Path $release 'PENDING-DO-NOT-PUBLISH.msix'
& $make pack /d $stage /p $pending /h SHA256
if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $pending)) {throw 'MSIX packaging failed.'}
& $sign sign /sha1 $Thumbprint /s My /fd SHA256 $pending
if ($LASTEXITCODE -ne 0) {throw 'Code signing failed.'}
& $sign verify /pa /v $pending
if ($LASTEXITCODE -ne 0) {throw 'Windows publisher verification failed. Do not distribute.'}
$releaseFile = Join-Path $release 'FRACTURE-App-x64.msix'
[IO.File]::Move($pending,$releaseFile)
Get-FileHash -LiteralPath $releaseFile -Algorithm SHA256
