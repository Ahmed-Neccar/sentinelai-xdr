# Inspect syntax only. Never invoke a scheduled task, installer or controller.
$ErrorActionPreference = 'Stop'
foreach ($path in 'install_sensor_autostart.ps1', 'install_sensor_boot_task.ps1') {
    $errors = $null
    $tokens = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile(
        (Resolve-Path $path).Path, [ref]$tokens, [ref]$errors
    )
    if ($errors.Count) { throw "Cannot parse $path" }
    $calls = $ast.FindAll({
        param($n)
        $n -is [System.Management.Automation.Language.CommandAst]
    }, $true)
    foreach ($check in 'New-ScheduledTaskAction','New-ScheduledTaskTrigger','Register-ScheduledTask') {
        $matchesForCheck = @($calls | Where-Object { $_.GetCommandName() -eq $check })
        if ($matchesForCheck.Count -ne 1) { throw "Expected one $check in $path" }
    }
    $method = $calls | Where-Object { $_.GetCommandName() -eq 'New-ScheduledTaskTrigger' }
    $trigger = if ($path -eq 'install_sensor_autostart.ps1') { '-AtLogOn' } else { '-AtStartup' }
    if ($method.Extent.Text -notmatch $trigger) { throw "Unexpected trigger in $path" }
    Write-Output "LAB parsed $path $trigger (no registration)"
}
