# An unexpected error in a hook asks instead of letting the skill run (issue 7).

BeforeAll {
    . (Join-Path $PSScriptRoot 'HookHelpers.ps1')

    $script:Boom = "throw 'boom'"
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
