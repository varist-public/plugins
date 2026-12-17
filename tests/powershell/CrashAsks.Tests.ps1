# An unexpected error in a hook asks instead of letting the skill run (issue 7).

BeforeAll {
    $script:ScanScript = (Resolve-Path (Join-Path $PSScriptRoot '..\..\plugins\varist-skill-scan-windows\scripts\varist_skill_scan.ps1')).Path

    function Invoke-Hook([string]$Mode, [string]$Stdin, [hashtable]$Fakes = @{}, [hashtable]$Settings = @{}) {
        # Runs one hook in a child Windows PowerShell, as hooks.json does. Each entry in $Fakes
        # replaces the script's function of that name with the given body: an alias wins over
        # a function of the same name.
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
        $lines += "& '$($script:ScanScript)' '$Mode'"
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

    $script:Boom = "throw 'boom'"
    $script:SkillEvent = '{"tool_name":"Skill","tool_input":{"skill":"x"}}'
}

Describe 'A child Windows PowerShell started as hooks.json starts it' {
    It 'receives the event exactly as sent' {
        # Reports length and first character code: reading the child's stdout back would drop
        # a leading byte-order mark and hide it.
        $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString())
        New-Item -ItemType Directory -Path $dir | Out-Null
        $lines = @(
            'try { [Console]::InputEncoding = [Text.UTF8Encoding]::new($false) } catch {}'
            '$raw = [Console]::In.ReadToEnd()'
            '[Console]::Out.Write("$($raw.Length) $([int]$raw[0])")'
        )
        $r = Invoke-Driver $dir $lines $SkillEvent

        $r.Out | Should -Be "$($SkillEvent.Length) $([int][char]'{')" -Because "stderr was [$($r.Err)]"
    }
}

Describe 'A crash in a hook' {
    It 'asks in PreToolUse instead of letting the skill run' {
        $r = Invoke-Hook 'hook' $SkillEvent -Fakes @{ 'Find-Skill' = $Boom }

        $out = Get-Reply $r 'PreToolUse'
        $out.permissionDecision | Should -Be 'ask'
        $out.permissionDecisionReason | Should -Match 'could not check'
        $r.Err | Should -Match 'boom'
    }

    It 'asks when the event is <Case>' -TestCases @(
        @{ Case = 'cut short'; Stdin = '{"tool_name":"Skill","tool_input":' }
        @{ Case = 'empty'; Stdin = '' }
        @{ Case = 'a list'; Stdin = '[]' }
        @{ Case = 'null'; Stdin = 'null' }
    ) {
        $r = Invoke-Hook 'hook' $Stdin

        (Get-Reply $r 'PreToolUse').permissionDecision | Should -Be 'ask'
    }

    It 'asks when a setting read at load time is invalid' {
        $r = Invoke-Hook 'hook' $SkillEvent -Settings @{ VARIST_SKILL_SCAN_WAIT = '10m' }

        (Get-Reply $r 'PreToolUse').permissionDecision | Should -Be 'ask'
    }

    It 'still gives one reply when it fails after deciding to ask' {
        $r = Invoke-Hook 'hook' $SkillEvent -Fakes @{
            'Find-Skill' = 'return (Join-Path $env:TEMP ''x'')'
            'Under-Root' = 'return $false'
            'Scan'       = 'return @{ action = ''ask''; verdict = ''suspicious''; confidence = ''low''; cached = $true }'
            'Tell'       = $Boom
        }

        (Get-Reply $r 'PreToolUse').permissionDecision | Should -Be 'ask'
    }

    It 'tells Claude in <Mode>' -TestCases @(
        @{ Mode = 'prompt'; EventName = 'UserPromptSubmit'; Stdin = '{"prompt":"hi"}'; Says = 'it was not checked' }
        @{ Mode = 'post'; EventName = 'PostToolUse'; Stdin = '{"tool_name":"Skill","tool_input":{"skill":"x"}}'; Says = 'may not have been reported' }
    ) {
        $context = (Get-Reply (Invoke-Hook $Mode $Stdin -Fakes @{ 'Take-Alerts' = $Boom }) $EventName).additionalContext

        $context | Should -Match $Says
        # The error's message can carry a skill name; only its type is passed on.
        $context | Should -Match '\(RuntimeException\)'
        $context | Should -Not -Match 'boom'
    }

    It 'reports at SessionStart without blocking startup' {
        $r = Invoke-Hook 'session-start' '{}' -Fakes @{ 'Installed' = $Boom }

        (Get-Reply $r 'SessionStart').additionalContext | Should -Match 'could not check installed skills'
    }

    It 'leaves errors in a manual scan as errors' {
        $r = Invoke-Hook (Join-Path $TestDrive 'missing') ''

        $r.Code | Should -Not -Be 0
        $r.Out | Should -Not -Match 'hookSpecificOutput'
    }
}
