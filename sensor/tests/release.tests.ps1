using namespace System.Security.Cryptography
$ErrorActionPreference='Stop'
. "$PSScriptRoot/../windows_lab.ps1"
function Check($Value) { if (!$Value) { throw "failed at $($MyInvocation.ScriptLineNumber)" } }
function Denied($Action) { try { & $Action } catch { return }; throw 'accepted' }
$r=[ECDsa]::Create()
$a=[ECDsa]::Create()
$d=New-LabSensor $r $a @(1) @(2)
Invoke-LabService $d Install
Invoke-LabService $d Start
[byte[]]$b=3,4
$s=$r.SignData([Text.Encoding]::UTF8.GetBytes("sensor|1|$(Get-LabDigest $b)"),[HashAlgorithmName]::SHA256)
Denied { Invoke-LabUpdate $d 1 @(5) $s 100 { $true } }
Denied { Invoke-LabUpdate $d 2 $b $s 100 { $true } }
Check ((Invoke-LabUpdate $d 1 $b $s 0 { $true }) -eq 'Deferred')
Check ((Invoke-LabUpdate $d 1 $b $s 100 { throw 'fail' }) -eq 'RolledBack')
Check ($d.Binary[0] -eq 1 -and $d.Version -eq 0)
Check ((Invoke-LabUpdate $d 1 $b $s 100 { $true }) -eq 'Updated')
Denied { Invoke-LabUpdate $d 1 $b $s 100 { $true } }
Check (!(Test-LabIntegrity $d))
$d.Binary[0]=8
$d.Config[0]=9
Check (((Test-LabIntegrity $d) -join ',') -eq 'Binary-changed,Config-changed')
Invoke-LabService $d Stop
$m=[Text.Encoding]::UTF8.GetBytes("remove|$($d.Id)|1|1")
Denied { Invoke-LabService $d Remove -Pending 0 }
Denied { Invoke-LabService $d Remove -Pending 0 -Permit ($r.SignData($m,[HashAlgorithmName]::SHA256)) }
Invoke-LabService $d Remove -Pending 0 -Permit ($a.SignData($m,[HashAlgorithmName]::SHA256))
Check ($d.State -eq 'Absent' -and $d.Audit[-1] -eq 'remove-approved')
'PASS release and integrity'

# Revocation while probing must abort the signed release and invalidate outstanding packets.
$d=New-LabSensor $r $a @(1) @(2)
Invoke-LabService $d Install
Invoke-LabService $d Start
$packet=New-LabHeartbeat $d
Check ((Invoke-LabUpdate $d 1 $b $s 100 { Revoke-LabSensor $d; $true }) -eq 'RolledBack')
Check ($d.Version -eq 0 -and $d.Binary[0] -eq 1 -and !(Get-LabHealth $d).Healthy)
Check (!(Test-LabHeartbeat $d $packet))
Denied { Update-LabCertificate $d }
'PASS revocation during update'

# Repeated partial rollout must select the same devices before full promotion.
$cohorts = @()
foreach ($index in 1..12) {
    $device = New-LabSensor $r $a @(1) @(2)
    Invoke-LabService $device Install
    Invoke-LabService $device Start
    $outcome = Invoke-LabUpdate $device 1 $b $s 50 { $false }
    Check ($outcome -in 'Deferred','RolledBack')
    Check ((Invoke-LabUpdate $device 1 $b $s 50 { $false }) -eq $outcome)
    Check ($device.Version -eq 0 -and $device.Binary[0] -eq 1)
    Check ((Invoke-LabUpdate $device 1 $b $s 100 { $true }) -eq 'Updated')
    Check ((Get-LabHealth $device).Healthy)
    $cohorts += $outcome
    Revoke-LabSensor $device
}
$cohorts | Group-Object | ForEach-Object { "50% rollout $($_.Name) $($_.Count)" }
