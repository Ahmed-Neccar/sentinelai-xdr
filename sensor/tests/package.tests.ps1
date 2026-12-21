$ErrorActionPreference='Stop'
$out="sensor/__pycache__/msi-$([guid]::NewGuid())"
. "$PSScriptRoot/../package_lab.ps1" $PSCommandPath $out
foreach ($dir in 'Intune','GPO') {
    $base=(Resolve-Path "$out/$dir").Path
    if (Test-Path "$base/Sensor.exe") { throw 'loose payload' }
    if ((Get-Content "$base/uninstall.cmd") -notmatch '/x .+ /qn /norestart') { throw 'remove' }
    $i=New-Object -ComObject WindowsInstaller.Installer
    $db=$i.GetType().InvokeMember('OpenDatabase','InvokeMethod',$null,$i,@("$base/Sensor.msi",0))
    $v=$db.GetType().InvokeMember('OpenView','InvokeMethod',$null,$db,@("SELECT * FROM InstallExecuteSequence WHERE Action='InstallFiles'"))
    $v.GetType().InvokeMember('Execute','InvokeMethod',$null,$v,@())
    if (!$v.GetType().InvokeMember('Fetch','InvokeMethod',$null,$v,@())) { throw 'sequence' }
}
if ((Get-Content "$out/Intune/install.cmd") -notmatch '/qn /norestart') { throw 'silent' }
if ((Get-Content "$out/build-intune.cmd") -notmatch "IntuneWinAppUtil.exe .* -s Sensor.msi") { throw "packaging" }
"PASS MSI"

foreach ($dir in 'GPO','Intune') {
    $manifest = Get-Content "$out/$dir/SHA256SUMS"
    foreach ($name in 'install.cmd','uninstall.cmd','Sensor.msi') {
        if ("$((Get-FileHash "$out/$dir/$name").Hash)  $name" -notin $manifest) { throw 'hash' }
    }
}
'PASS deployment hashes'

$extract=(New-Item -ItemType Directory "$out/extracted").FullName
& "$env:SystemRoot/System32/expand.exe" "$out/build/Sensor.cab" '-R' '-F:*' $extract | Out-Null
if ($LASTEXITCODE -or (Get-FileHash "$extract/Sensor").Hash -ne (Get-FileHash $PSCommandPath).Hash) { throw 'cabinet' }
$v=Call-Com $db OpenView @("SELECT ~Data~ FROM ~_Streams~ WHERE ~Name~='Sensor.cab'".Replace('~',[char]96))
Call-Com $v Execute @()
$r=Call-Com $v Fetch @()
if (!$r -or $r.GetType().InvokeMember('DataSize','GetProperty',$null,$r,@(1)) -ne (Get-Item "$out/build/Sensor.cab").Length) { throw 'embedded cabinet' }
'PASS embedded payload'
