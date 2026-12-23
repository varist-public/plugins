# Runs the Windows hooks as hooks.json does. Dot-source it in BeforeAll.

$script:ScanScript = (Resolve-Path (Join-Path $PSScriptRoot '..\..\plugins\varist-skill-scan-windows\scripts\varist_skill_scan.ps1')).Path

function Invoke-Hook([string]$Mode, [string]$Stdin, [hashtable]$Fakes = @{}, [hashtable]$Settings = @{}, [string]$Path = '') {
    # Runs one hook in a child Windows PowerShell, as hooks.json does. Each entry in $Fakes
    # replaces the script's function of that name with the given body: an alias wins over
    # a function of the same name. $Path is the skill for a mode that takes one.
    $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString())
    New-Item -ItemType Directory -Path $dir | Out-Null
    $lines = @("`$env:VARIST_SKILL_SCAN_DIR = '$dir'")
    foreach ($k in $Settings.Keys) { $lines += "`$env:$k = '$($Settings[$k])'" }
    $i = 0
    foreach ($name in $Fakes.Keys) {
        $lines += "function Fake-$i { $($Fakes[$name]) }"
        $lines += "Set-Alias -Name '$name' -Value Fake-$i -Scope Global"
        $i++
    }
    $lines += "& '$($script:ScanScript)' '$Mode'" + $(if ($Path) { " '$Path'" } else { '' })
    $lines += 'exit $LASTEXITCODE'
    return Invoke-Driver $dir $lines $Stdin
}

function Invoke-Driver([string]$Dir, [string[]]$Lines, [string]$Stdin) {
    # Writes $Lines to a script in $Dir and runs it with powershell.exe -File, $Stdin on stdin.
    $driver = Join-Path $Dir 'driver.ps1'
    Set-Content -LiteralPath $driver -Encoding UTF8 -Value $Lines

    $psi = [Diagnostics.ProcessStartInfo]::new('powershell.exe', "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$driver`"")
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    # The child's stdin writer takes this console's input encoding and, for UTF-8 with a
    # byte-order mark, writes the mark as the process starts. Claude Code sends none.
    $saved = [Console]::InputEncoding
    [Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
    try { $p = [Diagnostics.Process]::Start($psi) } finally { [Console]::InputEncoding = $saved }
    $p.StandardInput.Write($Stdin)
    $p.StandardInput.Close()
    $stderr = $p.StandardError.ReadToEndAsync()
    $stdout = $p.StandardOutput.ReadToEnd()
    $p.WaitForExit()
    return @{ Code = $p.ExitCode; Out = $stdout; Err = $stderr.Result }
}

function Get-Reply($Result, [string]$EventName) {
    # Checks the hook exited 0 with one JSON reply for the given event and returns its hookSpecificOutput.
    $Result.Code | Should -Be 0 -Because $Result.Err
    $out = ($Result.Out | ConvertFrom-Json).hookSpecificOutput
    $out.hookEventName | Should -Be $EventName -Because "stdout was [$($Result.Out)], stderr was [$($Result.Err)]"
    return $out
}

$script:SkillEvent = '{"tool_name":"Skill","tool_input":{"skill":"x"}}'
