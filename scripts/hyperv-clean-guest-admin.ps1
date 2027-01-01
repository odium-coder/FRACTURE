# FRACTURE clean Windows guest controller, embedded in the gated native CLI.
# Use Windows PowerShell 5.1 x64, in an already authorized administrator session.
# No automatic elevation, feature setup, restart, internet, guest file transfer,
# guest shell or unknown samples. A clean installer VM is NOT an analysis sandbox.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$VerbosePreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
Set-StrictMode -Version 2.0
$action = [string]$env:FRACTURE_GUEST_ACTION
$drive = [string]$env:FRACTURE_GUEST_VOLUME
$consent = [string]$env:FRACTURE_GUEST_CONSENT
$vmName = 'FRACTURE-Windows-Clean-Preview'
$rootName = 'FRACTURE-Windows-Guest-Preview-v1'
$pinset = @{
 'ru-RU' = '3dd71e8f84bfdc0054e1c4383db2eac921d21952ac03b2231cb6e9610a2f7423'
 'en-US' = 'bd4307df32bc8af33b39ccecb1174aeb345386630f89a2b86c7a4e36b55ea650'
 'en-International' = '7e3f373bd3c2321b5d5125dfcf718dfbf1a0abc50a267118669951890df98a5d'
}
$obs = [ordered]@{
 schema=1; action=$action; ok=$false; reason='backend_not_completed'; state='unknown';
 vm_id=''; host_free_bytes=[UInt64]0; host_free_ram_mib=[UInt64]0;
 network_adapters=-1; enabled_integrations=-1; enhanced_session_disabled=$false;
 installed_os_verified=$false; isolation_attested=$false;
 malware_execution_enabled=$false; session_discard=$false
}
$phase = 'validate_request'
$lock = $null
$sourceHandle = $null
$isoHandle = $null
function Assert-True([bool]$value,[string]$code) {
 if(-not $value){throw [InvalidOperationException]::new($code)}
}
function Same-Path([string]$one,[string]$two){
 return [String]::Equals($one,$two,[StringComparison]::OrdinalIgnoreCase)
}
function Assert-Ordinary([string]$p,[bool]$directory){
 # No network, relative path, ADS, wildcard, DOS device, reparse or aliases.
 Assert-True ($p -cmatch '^[A-Za-z]:\\[^:*?"<>|/\x00-\x1f]*$') 'ordinary_path_required'
 Assert-True ((Same-Path ([IO.Path]::GetFullPath($p)) $p)) 'path_alias_refused'
 $dr=[IO.DriveInfo]::new($p.Substring(0,3))
 Assert-True ($dr.DriveType -eq [IO.DriveType]::Fixed -and $dr.IsReady -and $dr.DriveFormat -eq 'NTFS') 'fixed_ntfs_drive_required'
 $parts=$p.Substring(3).Split([char]92)
 $cursor=$p.Substring(0,3)
 for($i=0;$i -lt $parts.Count;$i++){
  $part=$parts[$i]
  if($part -eq '' -and $p.Length -eq 3){break}
  Assert-True ($part.Length -gt 0 -and -not $part.EndsWith('.') -and -not $part.EndsWith(' ') -and $part -notmatch '^(?i:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])(\..*)?$') 'path_component_refused'
  $cursor=[IO.Path]::Combine($cursor,$part)
  $attr=[IO.File]::GetAttributes($cursor)
  Assert-True (($attr -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'reparse_refused'
  $isDir=(($attr -band [IO.FileAttributes]::Directory) -ne 0)
  Assert-True ($isDir -eq (($i -lt $parts.Count-1) -or $directory)) 'file_type_mismatch'
 }
}
function Assert-RootAcl([string]$p) {
 Assert-Ordinary $p $true
 $acl=[IO.Directory]::GetAccessControl($p)
 $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
 Assert-True ($acl.AreAccessRulesProtected -and @('S-1-5-18','S-1-5-32-544') -contains $owner) 'guest_root_acl_untrusted'
 $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
 Assert-True ($rules.Count -eq 2) 'guest_root_acl_untrusted'
 foreach($rule in $rules){
  Assert-True (@('S-1-5-18','S-1-5-32-544') -contains $rule.IdentityReference.Value -and -not $rule.IsInherited -and $rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and $rule.FileSystemRights -eq [Security.AccessControl.FileSystemRights]::FullControl) 'guest_root_acl_untrusted'
 }
}
function New-ProtectedRoot([string]$p){
 Assert-True (-not [IO.Directory]::Exists($p) -and -not [IO.File]::Exists($p)) 'existing_root_not_adopted'
 $acl=[Security.AccessControl.DirectorySecurity]::new()
 $acl.SetAccessRuleProtection($true,$false)
 $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
 foreach($sidText in @('S-1-5-18','S-1-5-32-544')){
  $sid=[Security.Principal.SecurityIdentifier]::new($sidText)
  $rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::FullControl,([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit),[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
  $acl.AddAccessRule($rule)
 }
 $null=[IO.Directory]::CreateDirectory($p,$acl)
 Assert-RootAcl $p
}
function Get-Hash([IO.Stream]$stream){
 $sha=[Security.Cryptography.SHA256]::Create()
 try{
  $stream.Position=0
  return ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-','').ToLowerInvariant()
 }finally{$sha.Dispose()}
}
function Read-OwnedMarker {
 Assert-RootAcl $root
 Assert-Ordinary $marker $false
 $f=[IO.File]::Open($marker,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try{
  Assert-True ($f.Length -gt 0 -and $f.Length -le 2048) 'owned_marker_invalid'
  $r=[IO.StreamReader]::new($f,[Text.Encoding]::UTF8,$true,1024,$true)
  try{$m=ConvertFrom-Json -InputObject $r.ReadToEnd()}finally{$r.Dispose()}
 }finally{$f.Dispose()}
 Assert-True (@($m.PSObject.Properties).Count -eq 4 -and $m.schema -eq 1 -and $m.vm_name -ceq $vmName -and $pinset.Values -contains $m.iso_sha256) 'owned_marker_invalid'
 $id=[Guid]::ParseExact([string]$m.id,'D')
 Assert-True ($id -ne [Guid]::Empty) 'owned_marker_invalid'
 return $m
}
function Assert-ManagedLocation($vm){
 $dir=[IO.Path]::Combine($root,'vm')
 $location=[string]$vm.Path
 Assert-True ((Same-Path $location $dir) -or (Same-Path $location ([IO.Path]::Combine($dir,$vmName)))) 'owned_vm_path_mismatch'
 Assert-Ordinary $location $true
}
function Get-OwnedVM {
 $script:m=Read-OwnedMarker
 $v=Get-VM -Id ([Guid]$script:m.id)
 Assert-True ($v.Name -ceq $vmName) 'owned_vm_identity_mismatch'
 Assert-ManagedLocation $v
 $obs.vm_id=$v.Id.ToString('D')
 $obs.state=$v.State.ToString().ToLowerInvariant()
 return $v
}
function Assert-GuestConfiguration($v,$expectedHash,[bool]$allowEmptyDvd){
 Assert-RootAcl $root
 Assert-True (($v.Generation -eq 2) -and ($v.ProcessorCount -eq 2) -and ($v.MemoryStartup -eq 4GB) -and (-not $v.DynamicMemoryEnabled)) 'vm_generation_resources_changed'
 Assert-True ($v.AutomaticStartAction.ToString() -eq 'Nothing' -and $v.CheckpointType.ToString() -eq 'Disabled' -and (-not $v.AutomaticCheckpointsEnabled)) 'vm_autostart_checkpoint_changed'
 Assert-True (@(Get-VMSnapshot -VM $v).Count -eq 0 -and $v.ReplicationMode.ToString() -eq 'None') 'vm_snapshot_or_replication_changed'
 $obs.network_adapters=@(Get-VMNetworkAdapter -VM $v).Count
 $obs.enabled_integrations=@(Get-VMIntegrationService -VM $v | Where-Object {$_.Enabled -eq $true}).Count
 Assert-True ($obs.network_adapters -eq 0 -and $obs.enabled_integrations -eq 0) 'vm_network_or_integration_changed'
 # No device passthrough, physical disks or externally mounted media.
 Assert-True (@(Get-VMAssignableDevice -VMName $vmName).Count -eq 0) 'assigned_device_present'
 Assert-True (@(Get-VMGpuPartitionAdapter -VMName $vmName).Count -eq 0) 'assigned_gpu_present'
 Assert-True (@(Get-VMFibreChannelHba -VMName $vmName).Count -eq 0) 'fibre_channel_present'
 foreach($com in @(Get-VMComPort -VMName $vmName)){
  Assert-True ([String]::IsNullOrEmpty([string]$com.Path)) 'serial_redirect_present'
 }
 $disks=@(Get-VMHardDiskDrive -VM $v)
 $dvds=@(Get-VMDvdDrive -VM $v)
 Assert-True ($disks.Count -eq 1 -and (Same-Path ([string]$disks[0].Path) $disk) -and $dvds.Count -eq 1) 'unexpected_virtual_media'
 Assert-Ordinary $disk $false
 $diskAttributes=[IO.File]::GetAttributes($disk)
 Assert-True (($diskAttributes -band ([IO.FileAttributes]::SparseFile -bor [IO.FileAttributes]::Compressed)) -eq 0) 'fixed_vhdx_sparse_or_compressed'
 $vhd=Get-VHD -Path $disk
 Assert-True ($vhd.VhdFormat.ToString() -eq 'VHDX' -and $vhd.VhdType.ToString() -eq 'Fixed' -and $vhd.Size -eq 64GB -and $vhd.FileSize -ge 64GB -and [String]::IsNullOrEmpty([string]$vhd.ParentPath)) 'vhd_changed_or_parent_present'
 $attached=[string]$dvds[0].Path
 Assert-True ((Same-Path $attached $iso) -or ($allowEmptyDvd -and [String]::IsNullOrEmpty($attached))) 'dvd_media_changed'
 Assert-Ordinary $iso $false
 if($null -ne $script:isoHandle){$script:isoHandle.Dispose();$script:isoHandle=$null}
 $script:isoHandle=[IO.File]::Open($iso,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 Assert-True ((Get-Hash $script:isoHandle) -ceq $expectedHash) 'installer_hash_mismatch'
 $firmware=Get-VMFirmware -VM $v
 $security=Get-VMSecurity -VMName $vmName
 Assert-True ($firmware.SecureBoot.ToString() -eq 'On' -and $firmware.SecureBootTemplate -eq 'MicrosoftWindows' -and $security.TpmEnabled -eq $true) 'secure_boot_or_vtpm_changed'
 # Re-read global policy; controller never changes other VMs or this host flag.
 $obs.enhanced_session_disabled=((Get-VMHost).EnableEnhancedSessionMode -eq $false)
 Assert-True $obs.enhanced_session_disabled 'disable_enhanced_session_manually_first'
}
try{
 Assert-True (@('check','create','start','console','eject','poweroff') -ccontains $action) 'action_not_allowed'
 Assert-True ($drive -cmatch '^[A-Z]$') 'fixed_volume_required'
 $expectedConsent=switch -CaseSensitive($action){'check'{''};'create'{'--separately-licensed-clean-guest'};'start'{'--clean-guest-only'};'console'{'--clean-guest-only'};'eject'{'--eject-clean-installer'};'poweroff'{'--confirm-poweroff-data-loss'}}
 Assert-True ($consent -ceq $expectedConsent) 'explicit_confirmation_required'
 $phase='host_platform'
 Assert-True ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT -and [Environment]::Is64BitProcess -and $PSVersionTable.PSEdition -eq 'Desktop' -and $PSVersionTable.PSVersion.Major -eq 5) 'windows_powershell_x64_required'
 $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
 $principal=[Security.Principal.WindowsPrincipal]::new($identity)
 Assert-True ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'authorized_admin_session_required'
 $root=[IO.Path]::Combine(($drive+':\'),$rootName)
 $marker=[IO.Path]::Combine($root,'managed.json')
 $disk=[IO.Path]::Combine($root,'guest.vhdx')
 $iso=[IO.Path]::Combine($root,'windows-official.iso')
 $target=[IO.DriveInfo]::new($drive+':\')
 Assert-True ($target.IsReady -and $target.DriveType -eq [IO.DriveType]::Fixed -and $target.DriveFormat -eq 'NTFS') 'fixed_ntfs_drive_required'
 $obs.host_free_bytes=[UInt64]$target.AvailableFreeSpace
 # Use only protected, OS-installed modules. No profiles, arbitrary module path,
 # third-party cmdlets, internet install, or executable from PATH.
 $phase='hyperv_module'
 $modules=[IO.Path]::Combine($PSHOME,'Modules')
 $env:PSModulePath=$modules
 $candidates=@('Hyper-V\2.0.0.0\Hyper-V.psd1','Hyper-V\1.1\Hyper-V.psd1','Hyper-V\Hyper-V.psd1')
 $manifest=$null
 foreach($relative in $candidates){
  $candidate=[IO.Path]::Combine($modules,$relative)
  if([IO.File]::Exists($candidate)){Assert-Ordinary $candidate $false;$manifest=$candidate;break}
 }
 Assert-True ($null -ne $manifest) 'hyperv_management_module_not_installed'
 $null=Import-Module -Name $manifest -PassThru -ErrorAction Stop
 $phase='hyperv_host_readiness'
 $os=Get-CimInstance -ClassName Win32_OperatingSystem
 $cs=Get-CimInstance -ClassName Win32_ComputerSystem
 Assert-True ($os.ProductType -eq 1 -and [Int64]$os.BuildNumber -ge 22000 -and @(4,27,48,49) -contains [int]$os.OperatingSystemSKU -and $cs.SystemType -like 'x64*') 'unsupported_host_edition_or_architecture'
 $obs.host_free_ram_mib=[UInt64][Math]::Floor([double]$os.FreePhysicalMemory/1024)
 Assert-True ($cs.HypervisorPresent -eq $true -and $cs.NumberOfLogicalProcessors -ge 2) 'hypervisor_not_running_or_cpu_unavailable'
 $feature=Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All
 Assert-True ($feature.State.ToString() -eq 'Enabled' -and (Get-Service -Name vmms).Status.ToString() -eq 'Running') 'hyperv_feature_or_service_not_ready'
 $hv=Get-VMHost
 $obs.enhanced_session_disabled=($hv.EnableEnhancedSessionMode -eq $false)
 # Force-off is permitted only for the exact managed VM, even if its previous
 # configuration drifted. It cannot target another VM or disable the host.
 if($action -ne 'poweroff'){
  Assert-True $obs.enhanced_session_disabled 'disable_enhanced_session_manually_first'
 }
 $existing=@(Get-VM | Where-Object {$_.Name -ceq $vmName})
 Assert-True ($existing.Count -le 1) 'ambiguous_vm_name'
 $phase='owned_vm_state'
 if($action -eq 'check' -and $existing.Count -eq 0){
  Assert-True (-not [IO.Directory]::Exists($root) -and -not [IO.File]::Exists($root)) 'partial_or_unmanaged_root_manual_review'
  $obs.state='not_created'
  # No exact ISO chosen for Check. This is a lower bound, not permission
  # to create; Create needs full source bytes + disk + reserve.
  Assert-True ($obs.host_free_bytes -ge 73GB) 'insufficient_storage_minimum_73_gib'
  Assert-True ($obs.host_free_ram_mib -ge 6144) 'insufficient_memory_minimum_6144_mib'
  $obs.ok=$true;$obs.reason='host_readiness_only_choose_licensed_iso'
 }elseif($action -eq 'create'){
  $phase='license_and_official_media'
  Assert-True ($existing.Count -eq 0) 'existing_vm_not_adopted'
  Assert-True (-not [IO.Directory]::Exists($root) -and -not [IO.File]::Exists($root)) 'existing_root_not_adopted'
  $language=[string]$env:FRACTURE_GUEST_LANGUAGE
  Assert-True ($pinset.Keys -ccontains $language) 'unreviewed_official_media'
  $source=[string]$env:FRACTURE_GUEST_ISO
  Assert-True ($source.EndsWith('.iso',[StringComparison]::OrdinalIgnoreCase)) 'official_iso_required'
  Assert-Ordinary $source $false
  $sourceHandle=[IO.File]::Open($source,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
  $size=[UInt64]$sourceHandle.Length
  Assert-True ($size -ge 1GB -and $size -le 20GB) 'iso_size_out_of_bounds'
  Assert-True ($obs.host_free_bytes -ge (64GB+8GB+$size)) 'insufficient_storage_disk_iso_and_reserve'
  Assert-True ($obs.host_free_ram_mib -ge 6144) 'insufficient_memory_minimum_6144_mib'
  $expectedHash=[string]$pinset[$language]
  Assert-True ((Get-Hash $sourceHandle) -ceq $expectedHash) 'official_iso_sha256_mismatch'
  $phase='fresh_protected_guest_storage'
  New-ProtectedRoot $root
  $lock=[IO.File]::Open([IO.Path]::Combine($root,'controller.lock'),[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
  $dest=[IO.File]::Open($iso,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
  try{$sourceHandle.Position=0;$sourceHandle.CopyTo($dest,1048576);$dest.Flush($true);Assert-True ($dest.Length -eq $size -and (Get-Hash $dest) -ceq $expectedHash) 'staged_iso_hash_mismatch'}finally{$dest.Dispose()}
  Assert-Ordinary $iso $false
  Assert-True (([IO.DriveInfo]::new($drive+':\')).AvailableFreeSpace -ge 72GB) 'insufficient_storage_after_iso'
  # The protected root is new and owns the only target. New-VM is deliberately
  # not supplied a switch; remove its default unconnected adapter before start.
  $phase='create_gen2_offline_vm'
  $null=[IO.Directory]::CreateDirectory([IO.Path]::Combine($root,'vm'))
  $null=New-VHD -Path $disk -SizeBytes 64GB -Fixed
  Assert-True (([IO.DriveInfo]::new($drive+':\')).AvailableFreeSpace -ge 8GB) 'insufficient_reserve_after_fixed_vhdx'
  $v=New-VM -Name $vmName -Generation 2 -MemoryStartupBytes 4GB -VHDPath $disk -Path ([IO.Path]::Combine($root,'vm'))
  $obs.vm_id=$v.Id.ToString('D');$obs.state=$v.State.ToString().ToLowerInvariant()
  Assert-True ($v.State.ToString() -eq 'Off') 'new_vm_not_off'
  Set-VM -VM $v -AutomaticStartAction Nothing -AutomaticStopAction Save -CheckpointType Disabled -AutomaticCheckpointsEnabled $false
  Set-VMProcessor -VM $v -Count 2
  Set-VMMemory -VM $v -DynamicMemoryEnabled $false -StartupBytes 4GB
  Get-VMNetworkAdapter -VM $v | Remove-VMNetworkAdapter -Confirm:$false
  Get-VMIntegrationService -VM $v | Where-Object {$_.Enabled -eq $true} | Disable-VMIntegrationService -Confirm:$false
  # Native Hyper-V grants the VM access to its new VHDX; grant only read
  # for the one verified ISO to its exact virtual-machine account.
  $nt=[Security.Principal.NTAccount]::new('NT VIRTUAL MACHINE',$v.Id.ToString('D'))
  $vmSid=$nt.Translate([Security.Principal.SecurityIdentifier])
  $isoAcl=[IO.File]::GetAccessControl($iso)
  $isoAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($vmSid,[Security.AccessControl.FileSystemRights]::ReadAndExecute,[Security.AccessControl.AccessControlType]::Allow))
  [IO.File]::SetAccessControl($iso,$isoAcl)
  $existingDvd=@(Get-VMDvdDrive -VM $v)
  if($existingDvd.Count -eq 0){$null=Add-VMDvdDrive -VM $v -Path $iso -Passthru}
  elseif($existingDvd.Count -eq 1 -and [String]::IsNullOrEmpty([string]$existingDvd[0].Path)){$existingDvd[0] | Set-VMDvdDrive -Path $iso}
  else{throw [InvalidOperationException]::new('unexpected_new_dvd')}
  Set-VMKeyProtector -VM $v -NewLocalKeyProtector
  Enable-VMTPM -VM $v
  $dvd=@(Get-VMDvdDrive -VMName $vmName);$hdd=@(Get-VMHardDiskDrive -VMName $vmName)
  Assert-True ($dvd.Count -eq 1 -and $hdd.Count -eq 1) 'unexpected_new_media'
  Set-VMFirmware -VM $v -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows -BootOrder @($dvd[0],$hdd[0])
  $phase='post_create_validation'
  $v=Get-VM -Id $v.Id
  Assert-ManagedLocation $v
  Assert-GuestConfiguration $v $expectedHash $false
  $data=[ordered]@{schema=1;id=$v.Id.ToString('D');vm_name=$vmName;iso_sha256=$expectedHash}
  $bytes=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $data -Compress))
  $file=[IO.File]::Open($marker,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  try{$file.Write($bytes,0,$bytes.Length);$file.Flush($true)}finally{$file.Dispose()}
  $obs.ok=$true;$obs.reason='clean_vm_created_not_started'
 }else{
  Assert-True ($existing.Count -eq 1) 'managed_vm_missing'
  Assert-RootAcl $root
  Assert-Ordinary ([IO.Path]::Combine($root,'controller.lock')) $false
  # Check is read-only: open existing lock read-only with exclusive sharing.
  $lock=[IO.File]::Open([IO.Path]::Combine($root,'controller.lock'),[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)
  $v=Get-OwnedVM
  Assert-True ($existing[0].Id -eq $v.Id) 'owned_vm_identity_mismatch'
  if($action -eq 'poweroff'){
   $phase='explicit_owned_vm_poweroff'
   Assert-True ($v.State.ToString() -eq 'Running') 'poweroff_requires_running_owned_vm'
   Stop-VM -VM $v -TurnOff -Confirm:$false
   $v=Get-VM -Id $v.Id;$obs.state=$v.State.ToString().ToLowerInvariant()
   Assert-True ($obs.state -ceq 'off') 'poweroff_not_confirmed'
   $obs.ok=$true;$obs.reason='owned_vm_powered_off_persistent_disk_preserved'
  }else{
   $phase='revalidate_owned_clean_vm'
   Assert-True (@('Off','Running') -contains $v.State.ToString()) 'vm_state_requires_manual_review'
   Assert-GuestConfiguration $v ([string]$script:m.iso_sha256) $true
   switch -CaseSensitive ($action){
    'check' {$obs.ok=$true;$obs.reason='owned_configuration_checked_not_os_attested'}
    'start' {
     Assert-True ($v.State.ToString() -eq 'Off') 'start_requires_off_owned_vm'
     Assert-True ($obs.host_free_ram_mib -ge 6144) 'insufficient_memory_minimum_6144_mib'
     # The fixed VHDX is already physically provisioned; still retain host
     # free space, and never claim a safety guarantee against disk exhaustion.
     $nowFree=[UInt64]([IO.DriveInfo]::new($drive+':\')).AvailableFreeSpace
     Assert-True ($nowFree -ge 8GB) 'insufficient_storage_start_reserve'
     $phase='start_owned_clean_vm'
     Start-VM -VM $v
     $v=Get-VM -Id $v.Id;$obs.state=$v.State.ToString().ToLowerInvariant()
     Assert-True ($obs.state -ceq 'running') 'start_not_confirmed'
     Assert-GuestConfiguration $v ([string]$script:m.iso_sha256) $true
     $obs.ok=$true;$obs.reason='clean_vm_running_os_installation_not_verified'
    }
    'console' {
     Assert-True ($v.State.ToString() -eq 'Running') 'console_requires_running_owned_vm'
     $phase='open_native_basic_console'
     $console=[IO.Path]::GetFullPath([IO.Path]::Combine($PSHOME,'..\..\..\vmconnect.exe'))
     Assert-Ordinary $console $false
     $signature=Get-AuthenticodeSignature -LiteralPath $console
     Assert-True ($signature.Status.ToString() -eq 'Valid' -and $signature.SignerCertificate.Subject -match '(^|,\s*)O=Microsoft Corporation(,|$)') 'microsoft_vmconnect_signature_unverified'
     $p=Start-Process -FilePath $console -ArgumentList @('localhost',$vmName) -PassThru
     Assert-True ($null -ne $p -and $p.Id -gt 0) 'console_process_not_confirmed'
     $obs.ok=$true;$obs.reason='native_console_requested_window_not_verified'
    }
    'eject' {
     Assert-True ($v.State.ToString() -eq 'Off') 'eject_requires_off_owned_vm'
     $phase='remove_installer_from_virtual_dvd'
     $hdd=@(Get-VMHardDiskDrive -VM $v)
     Set-VMFirmware -VM $v -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows -BootOrder @($hdd[0])
     Get-VMDvdDrive -VM $v | Set-VMDvdDrive -Path $null
     $v=Get-VM -Id $v.Id
     Assert-GuestConfiguration $v ([string]$script:m.iso_sha256) $true
     Assert-True ([String]::IsNullOrEmpty([string](Get-VMDvdDrive -VM $v).Path)) 'installer_eject_not_confirmed'
     $obs.ok=$true;$obs.reason='installer_detached_verified_iso_and_persistent_disk_preserved'
    }
    default {throw [InvalidOperationException]::new('unexpected_action')}
   }
  }
 }
}catch{
 # No automatic repair, cleanup, overwrite, global host configuration or
 # deletion. A partial creation remains powered off unless Start was actually
 # called; any failure after Start is a separate manual ownership review.
 $obs.ok=$false
 $message=[string]$_.Exception.Message
 if($message -cmatch '^[a-z][a-z0-9_]{0,130}$'){$obs.reason=$message}
 else{$obs.reason=('blocked_'+$phase)}
}finally{
 foreach($h in @($sourceHandle,$isoHandle,$lock)){if($null -ne $h){$h.Dispose()}}
}
[Console]::OutputEncoding=[Text.Encoding]::UTF8
[Console]::WriteLine((ConvertTo-Json -InputObject $obs -Compress))
if($obs.ok){exit 0}else{exit 3}
