$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../windows_lab.ps1"
function Assert-Condition($Value) { if (!$Value) { throw "Failed at $($MyInvocation.ScriptLineNumber)" } }
function Assert-Denied([scriptblock]$Operation) {
    try { & $Operation } catch { return }
    throw 'Expected denial'
}
$admin = [Security.Cryptography.ECDsa]::Create()
$d = New-LabSensor ([Security.Cryptography.ECDsa]::Create()) $admin
$id = $d.Id
$key = $d.Certificate.GetPublicKeyString()
$serial = $d.Certificate.SerialNumber
Update-LabCertificate $d
Assert-Condition ($d.Id -eq $id -and $d.Generation -eq 2 -and $d.Certificate.GetPublicKeyString() -ne $key -and $d.Certificate.SerialNumber -ne $serial)
$t = [datetime]::UtcNow
Assert-Condition (!(Get-LabHealth $d $t.AddDays(31)).Authorized)
$d.Account = 'LocalSystem'
Assert-Denied { Invoke-LabService $d Install }
$d.Account = 'NT AUTHORITY\LocalService'
Invoke-LabService $d Install
Invoke-LabService $d Start
Assert-Condition (Get-LabHealth $d).Healthy
Assert-Denied { Invoke-LabService $d Remove -Pending 0 }
foreach ($delay in 5,30,120) {
    Invoke-LabService $d Crash $t
    Assert-Denied { Invoke-LabService $d Recover $t }
    $t = $t.AddSeconds($delay)
    Invoke-LabService $d Recover $t
}
Invoke-LabService $d Crash $t
Assert-Condition ($d.State -eq 'Stopped')
Invoke-LabService $d Start
Invoke-LabService $d Stop
Assert-Denied { Invoke-LabService $d Remove -Pending 1 }
Assert-Denied { Invoke-LabService $d Remove }
$msg = [Text.Encoding]::UTF8.GetBytes("remove|$($d.Id)|$($d.Generation)|$($d.Version)")
Invoke-LabService $d Remove -Pending 0 -Permit ($admin.SignData($msg,[Security.Cryptography.HashAlgorithmName]::SHA256))
Assert-Condition ($d.State -eq 'Absent' -and !$d.Certificate -and !(Get-LabHealth $d).Authorized)
Assert-Denied { Update-LabCertificate $d }
'Windows lab OK'

$d = New-LabSensor
Invoke-LabService $d Install
Invoke-LabService $d Start
$packet = New-LabHeartbeat $d
$bad = $packet.Clone()
$bad.Body = $bad.Body.Replace('Running','Stopped')
Assert-Condition (!(Test-LabHeartbeat $d $bad))
Assert-Condition (!(Test-LabHeartbeat $d $packet ([datetime]::UtcNow.AddMinutes(3))))
Assert-Condition (Test-LabHeartbeat $d $packet)
Assert-Condition (!(Test-LabHeartbeat $d $packet))
$old = New-LabHeartbeat $d
Update-LabCertificate $d
Assert-Condition (!(Test-LabHeartbeat $d $old))
Invoke-LabService $d Crash
$due = $d.RetryAt
$d.Privileges += 'SeDebugPrivilege'
Assert-Denied { Invoke-LabService $d Recover $due }
$d.Privileges = @('SeChangeNotifyPrivilege')
$d.RetryAt = $null
Assert-Denied { Invoke-LabService $d Recover $due }
Revoke-LabSensor $d
Assert-Denied { Invoke-LabService $d Start }
Assert-Denied { New-LabHeartbeat $d }
'Heartbeat and service guards OK'
