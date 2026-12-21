# Offline, single-file MSI for a self-contained sensor build.
param([Parameter(Mandatory)][string]$Payload,[Parameter(Mandatory)][string]$Output)
$ErrorActionPreference='Stop'
$src=Get-Item -LiteralPath $Payload
$root=(New-Item -ItemType Directory -Path $Output).FullName
$gpo=(New-Item -ItemType Directory "$root/GPO").FullName
$intune=(New-Item -ItemType Directory "$root/Intune").FullName
$path="$gpo/Sensor.msi"
function Call-Com($obj,$name,[object[]]$params) {
    $obj.GetType().InvokeMember($name,'InvokeMethod',$null,$obj,$params)
}
function Run-Sql($sql) {
    $view=Call-Com $db OpenView @($sql)
    Call-Com $view Execute @()
    Call-Com $view Close @()
    [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
}
$i=New-Object -ComObject WindowsInstaller.Installer
$db=Call-Com $i OpenDatabase @($path,3)
$summary=$db.GetType().InvokeMember('SummaryInformation','GetProperty',$null,$db,@(20))
function New-Code { [guid]::NewGuid().ToString('B').ToUpperInvariant() }
$code=New-Code
$props=@{2='Installation Database';3='SentinelAI Sensor';7='Intel;1033';9=(New-Code);14=200;15=2}
foreach ($k in $props.Keys) {
    $summary.GetType().InvokeMember('Property','SetProperty',$null,$summary,@($k,$props[$k]))
}
Call-Com $summary Persist @()
function Add-Table($name,$columns,$key,$rows) {
    $fields=@()
    $defs=foreach ($col in $columns.Split(',')) {
        $field,$type=$col.Split(' ',2)
        $fields+='~'+$field+'~'
        '~'+$field+'~ '+$type
    }
    Run-Sql ("CREATE TABLE ~$name~ ($($defs -join ',') PRIMARY KEY ~$key~)".Replace('~',[char]96))
    foreach ($row in $rows) {
        Run-Sql ("INSERT INTO ~$name~ ($($fields -join ',')) VALUES ($row)".Replace('~',[char]96))
    }
}
Add-Table Property 'Property CHAR(72) NOT NULL,Value CHAR(0) NOT NULL' Property @(
"'ProductName','SentinelAI Sensor'","'ProductVersion','1.0.0'","'ProductLanguage','1033'",
"'Manufacturer','SentinelAI'","'ProductCode','$code'","'ALLUSERS','1'")
Add-Table Directory 'Directory CHAR(72) NOT NULL,Directory_Parent CHAR(72),DefaultDir CHAR(255) NOT NULL' Directory @(
"'TARGETDIR',NULL,'SourceDir'","'ProgramFilesFolder','TARGETDIR','.'","'INSTALLDIR','ProgramFilesFolder','SENTINEL|SentinelAI:.'")
Add-Table Component 'Component CHAR(72) NOT NULL,ComponentId CHAR(38),Directory_ CHAR(72) NOT NULL,Attributes SHORT NOT NULL,Condition CHAR(255),KeyPath CHAR(72)' Component @(
"'Core','$(New-Code)','INSTALLDIR',0,NULL,'Sensor'")
Add-Table Feature 'Feature CHAR(38) NOT NULL,Feature_Parent CHAR(38),Title CHAR(64),Description CHAR(255),Display SHORT,Level SHORT NOT NULL,Directory_ CHAR(72),Attributes SHORT NOT NULL' Feature @(
"'Main',NULL,'Sensor',NULL,1,1,NULL,0")
Add-Table FeatureComponents 'Feature_ CHAR(38) NOT NULL,Component_ CHAR(72) NOT NULL' Feature_ @("'Main','Core'")
Add-Table File 'File CHAR(72) NOT NULL,Component_ CHAR(72) NOT NULL,FileName CHAR(255) NOT NULL,FileSize LONG NOT NULL,Version CHAR(72),Language CHAR(20),Attributes SHORT,Sequence SHORT NOT NULL' File @(
"'Sensor','Core','Sensor.exe',$($src.Length),NULL,NULL,16384,1")
Add-Table Media 'DiskId SHORT NOT NULL,LastSequence SHORT NOT NULL,DiskPrompt CHAR(64),Cabinet CHAR(255),VolumeLabel CHAR(32),Source CHAR(72)' DiskId @("1,1,NULL,'#Sensor.cab',NULL,NULL")
$n=0
$rows=foreach ($action in 'CostInitialize','FileCost','CostFinalize','InstallValidate','InstallInitialize','ProcessComponents','UnpublishFeatures','RemoveFiles','InstallFiles','RegisterUser','RegisterProduct','PublishFeatures','PublishProduct','InstallFinalize') {
    $n+=100
    "'$action',NULL,$n"
}
Add-Table InstallExecuteSequence 'Action CHAR(72) NOT NULL,Condition CHAR(255),Sequence SHORT' Action $rows
# Cabinet entry names must match the File primary key.
$stage=(New-Item -ItemType Directory "$root/build").FullName
Copy-Item -LiteralPath $src.FullName -Destination "$stage/Sensor"
& "$env:SystemRoot/System32/makecab.exe" "$stage/Sensor" "$stage/Sensor.cab" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Cabinet creation failed' }
$record=Call-Com $i CreateRecord @(1)
Call-Com $record SetStream @(1,"$stage/Sensor.cab")
$stream=Call-Com $db OpenView @("INSERT INTO ~_Streams~ (~Name~,~Data~) VALUES ('Sensor.cab', ?)".Replace('~',[char]96))
Call-Com $stream Execute @($record)
Call-Com $stream Close @()
[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($stream)
[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($record)
Call-Com $db Commit @()
[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($summary)
[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($db)
Copy-Item "$gpo/Sensor.msi" $intune
foreach ($folder in $gpo,$intune) {
    'msiexec.exe /i "%~dp0Sensor.msi" /qn /norestart' | Set-Content "$folder/install.cmd" -Encoding ascii
    "msiexec.exe /x $code /qn /norestart" | Set-Content "$folder/uninstall.cmd" -Encoding ascii
}
@{productCode=$code;install='install.cmd';source='Intune';setup='Sensor.msi';gpo='GPO/Sensor.msi'} | ConvertTo-Json | Set-Content "$root/deployment.json"

'IntuneWinAppUtil.exe -c "%~dp0Intune" -s Sensor.msi -o "%~dp0Output" -q' | Set-Content "$root/build-intune.cmd" -Encoding ascii
$hashes = foreach ($name in 'install.cmd','uninstall.cmd','Sensor.msi') {
    $hash = (Get-FileHash "$gpo/$name" -Algorithm SHA256).Hash
    if ((Get-FileHash "$intune/$name").Hash -ne $hash) { throw 'Package mismatch' }
    "$hash  $name"
}
foreach ($folder in $gpo,$intune) {
    $hashes | Set-Content "$folder/SHA256SUMS" -Encoding ascii
}
