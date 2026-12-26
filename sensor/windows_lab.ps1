# Offline Windows lifecycle model. No certificate store or SCM writes.
using namespace System.Security.Cryptography
using namespace System.Security.Cryptography.X509Certificates

function New-LabSensor([ECDsa]$ReleaseKey, [ECDsa]$AdminKey, [byte[]]$Binary = @(), [byte[]]$Config = @()) {
    if (($null -eq $ReleaseKey) -ne ($null -eq $AdminKey)) { throw 'Both trust keys required' }
    $device = @{
        ReleaseKey = $ReleaseKey
        AdminKey = $AdminKey
        Binary = $Binary.Clone()
        Config = $Config.Clone()
        Baseline = @{ Binary = Get-LabDigest $Binary; Config = Get-LabDigest $Config }
        Version = 0
        Audit = @()
        Id = [guid]::NewGuid()
        Revoked = $false
        Certificate = $null
        Generation = 0
        State = 'Absent'
        Account = 'NT AUTHORITY\LocalService'
        Privileges = @('SeChangeNotifyPrivilege')
        Failures = 0
        RetryAt = $null
    }
    Update-LabCertificate $device
    return $device
}

function Update-LabCertificate($Device) {
    if ($Device.Revoked) { throw 'Registration revoked' }
    $key = [ECDsa]::Create([ECCurve+NamedCurves]::nistP256)
    try {
        $request = [CertificateRequest]::new("CN=$($Device.Id)", $key, [HashAlgorithmName]::SHA256)
        $request.CertificateExtensions.Add([X509KeyUsageExtension]::new([X509KeyUsageFlags]::DigitalSignature,$true))
        $now = [datetimeoffset]::UtcNow
        $next = $request.CreateSelfSigned($now.AddMinutes(-1),$now.AddDays(30))
        $old = $Device.Certificate
        $Device.Thumbprint = $next.Thumbprint
        $Device.Certificate = $next
        $Device.Generation++
        if ($old) { $old.Dispose() }
    } finally { $key.Dispose() }
}

function Revoke-LabSensor($Device) {
    $Device.Revoked = $true
    if ($Device.Certificate) { $Device.Certificate.Dispose() }
    $Device.Certificate = $null
    $Device.RetryAt = $null
    if ($Device.State -ne 'Absent') { $Device.State = 'Stopped' }
}

function Get-LabHealth($Device, [datetime]$Now = [datetime]::UtcNow) {
    $valid = !$Device.Revoked -and $null -ne $Device.Certificate -and
        $Device.Certificate.Subject -eq "CN=$($Device.Id)" -and $Device.Certificate.Thumbprint -eq $Device.Thumbprint -and
        $Device.Certificate.HasPrivateKey -and $Device.Certificate.NotBefore.ToUniversalTime() -le $Now -and
        $Device.Certificate.NotAfter.ToUniversalTime() -gt $Now
    [pscustomobject]@{
        SensorId = $Device.Id
        Generation = $Device.Generation
        Authorized = $valid
        Running = $Device.State -eq 'Running'
        Healthy = $valid -and $Device.State -eq 'Running'
        Timestamp = $Now
    }
}

function Invoke-LabService($Device, [ValidateSet('Install','Start','Stop','Crash','Recover','Remove')]$Action,
                           [datetime]$Now = [datetime]::UtcNow, [int]$Pending = 0, [byte[]]$Permit) {
    $allowed = @{
        Absent = @('Install')
        Stopped = @('Start','Remove')
        Running = @('Stop','Crash')
        Waiting = @('Stop','Recover')
    }
    if ($Action -notin $allowed[$Device.State]) { throw 'Invalid transition' }
    if ($Action -in 'Install','Start','Recover') {
        if ($Device.Account -ne 'NT AUTHORITY\LocalService' -or
            ($Device.Privileges -join ',') -ne 'SeChangeNotifyPrivilege' -or
            !(Get-LabHealth $Device $Now).Authorized) { throw 'Unsafe configuration' }
    }
    switch ($Action) {
        Install { $Device.State = 'Stopped' }
        Start { $Device.Failures = 0; $Device.State = 'Running' }
        Stop { $Device.State = 'Stopped'; $Device.RetryAt = $null }
        Crash {
            $Device.Failures++
            if ($Device.Failures -gt 3) { $Device.State = 'Stopped'; return }
            $Device.RetryAt = $Now.AddSeconds(@(5,30,120)[$Device.Failures-1])
            $Device.State = 'Waiting'
        }
        Recover {
            if (!$Device.RetryAt -or $Now -lt $Device.RetryAt) { throw 'Recovery delayed' }
            $Device.State = 'Running'
            $Device.RetryAt = $null
        }
        Remove {
            if (!$PSBoundParameters.ContainsKey('Pending') -or $Pending -ne 0) { throw 'Queue not confirmed empty' }
            $msg = [Text.Encoding]::UTF8.GetBytes("remove|$($Device.Id)|$($Device.Generation)|$($Device.Version)")
            if (!$Device.AdminKey -or !$Permit -or !$Device.AdminKey.VerifyData($msg,$Permit,[HashAlgorithmName]::SHA256)) {
                $Device.Audit += 'remove-denied'
                throw 'Removal authorization required'
            }
            $Device.Audit += 'remove-approved'
            Revoke-LabSensor $Device
            $Device.State = 'Absent'
        }
    }
}
function Get-LabDigest([byte[]]$Bytes) {
    [Convert]::ToHexString([SHA256]::HashData($Bytes))
}

function Test-LabIntegrity($Device) {
    foreach ($item in 'Binary','Config') {
        if ((Get-LabDigest $Device[$item]) -cne $Device.Baseline[$item]) {
            $Device.Audit += "$item-changed"
            "$item-changed"
        }
    }
}

function Invoke-LabUpdate($Device, [int]$Version, [byte[]]$Payload, [byte[]]$Signature,
                          [ValidateRange(0,100)][int]$Percent, [scriptblock]$Probe) {
    $candidate = $Payload.Clone()
    $digest = Get-LabDigest $candidate
    $message = [Text.Encoding]::UTF8.GetBytes("sensor|$Version|$digest")
    if (!$Device.ReleaseKey.VerifyData($message,$Signature,[HashAlgorithmName]::SHA256) -or
        $Version -le $Device.Version -or !$candidate.Length) { throw 'Invalid release' }
    if (!(Get-LabHealth $Device).Healthy -or (Test-LabIntegrity $Device)) { throw 'Unsafe device' }
    $bucket = [Convert]::ToUInt32((Get-LabDigest $Device.Id.ToByteArray()).Substring(0,8),16) % 100
    if ($bucket -ge $Percent) { return 'Deferred' }
    $old = $Device.Binary
    $Device.Binary = $candidate
    try {
        $ok = & $Probe $Device.Binary
        if (!(Get-LabHealth $Device).Healthy -or $ok -isnot [bool] -or !$ok -or (Get-LabDigest $Device.Binary) -cne $digest) {
            throw 'Health check failed'
        }
    } catch {
        $Device.Binary = $old
        $Device.Audit += "rollback-$Version"
        return 'RolledBack'
    }
    $Device.Version = $Version
    $Device.Baseline.Binary = $digest
    $Device.Audit += "updated-$Version"
    'Updated'
}


function New-LabHeartbeat($Device) {
    $health = Get-LabHealth $Device
    if (!$health.Authorized) { throw 'Unauthorized sensor' }
    $body = "$($Device.Id)|$($Device.Generation)|$($health.Timestamp.Ticks)|$($Device.State)"
    $key = [ECDsaCertificateExtensions]::GetECDsaPrivateKey($Device.Certificate)
    try {
        @{Body=$body; Signature=$key.SignData([Text.Encoding]::UTF8.GetBytes($body),[HashAlgorithmName]::SHA256)}
    } finally { $key.Dispose() }
}

function Test-LabHeartbeat($Device,$Packet,[datetime]$Now=[datetime]::UtcNow) {
    if (!(Get-LabHealth $Device $Now).Authorized) { return $false }
    $id,$generation,$ticks,$state = $Packet.Body.Split('|')
    if ($id -ne $Device.Id -or $generation -ne "$($Device.Generation)" -or $ticks -notmatch '^\d{1,18}$' -or
        [long]$ticks -le [long]$Device.LastAccepted -or [long]$ticks -gt $Now.Ticks -or
        [long]$ticks -lt $Now.AddMinutes(-2).Ticks) { return $false }
    $key = [ECDsaCertificateExtensions]::GetECDsaPublicKey($Device.Certificate)
    try {
        if (!$Packet.Signature -or !$key.VerifyData([Text.Encoding]::UTF8.GetBytes($Packet.Body),$Packet.Signature,[HashAlgorithmName]::SHA256)) { return $false }
        $Device.LastAccepted = [long]$ticks
        return $true
    } finally { $key.Dispose() }
}
