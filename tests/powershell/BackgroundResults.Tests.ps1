# A background result is told in the session that started the check, and a summary is a
# status line for the user rather than something Claude is asked to repeat.

BeforeAll {
    . (Join-Path $PSScriptRoot 'HookHelpers.ps1')

    function Invoke-Prompt($Alerts, [string]$Session = 'B', [switch]$NoLock) {
        # Runs the prompt hook in a session with these queued results. Returns its reply
        # (empty if none) and the results file. -NoLock: the lock cannot be taken.
        $state = Join-Path $TestDrive ([guid]::NewGuid().ToString())
        New-Item -ItemType Directory -Path $state | Out-Null
        if ($NoLock) { New-Item -ItemType Directory -Path (Join-Path $state 'state.lock') | Out-Null }
        $file = Join-Path $state 'alerts.json'
        [IO.File]::WriteAllText($file, (ConvertTo-Json $Alerts -Depth 5 -Compress))
        $stdin = if ($Session) { "{`"prompt`":`"hello`",`"session_id`":`"$Session`"}" } else { '{"prompt":"hello"}' }
        $r = Invoke-Hook 'prompt' $stdin -Settings @{ VARIST_SKILL_SCAN_DIR = $state }
        $r.Code | Should -Be 0 -Because $r.Err
        $out = if ($r.Out.Trim()) { $r.Out | ConvertFrom-Json } else { $null }
        return @{ Out = $out; File = $file }
    }

    function Get-Context($out) { return "$($out.hookSpecificOutput.additionalContext)" }

    function Now { [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0 }
}

Describe 'Background results' {
    It "keeps another session's clean result for it" {
        $r = Invoke-Prompt @{ x = @{ skill = 'pdf'; verdict = 'clean'; action = 'allow'; session = 'A'; t = (Now) } }

        $r.Out | Should -BeNullOrEmpty
        (Get-Content -LiteralPath $r.File -Raw | ConvertFrom-Json).x.session | Should -Be 'A'
    }

    It "tells a session's own clean result there" {
        $r = Invoke-Prompt @{ x = @{ skill = 'pdf'; verdict = 'clean'; action = 'allow'; session = 'B'; t = (Now) } }

        $r.Out.systemMessage | Should -Match "'pdf' is clean"
        Test-Path -LiteralPath $r.File | Should -BeFalse
    }

    It 'tells a result that needs action in any session' {
        $r = Invoke-Prompt @{ x = @{ skill = 'pdf'; verdict = 'malicious'; action = 'block'; session = 'A'; t = (Now) } }

        Get-Context $r.Out | Should -Match 'It is now blocked'
        Test-Path -LiteralPath $r.File | Should -BeFalse
    }

    It 'tells a result that needs action when the lock cannot be taken' {
        $r = Invoke-Prompt @{ x = @{ skill = 'pdf'; verdict = 'malicious'; action = 'block'; session = 'A'; t = (Now) } } -NoLock

        Get-Context $r.Out | Should -Match 'It is now blocked'
        Test-Path -LiteralPath $r.File | Should -BeTrue
    }

    It 'tells a result naming no session anywhere: <Case>' -TestCases @(
        @{ Case = 'no-session'; Session = '' }
        @{ Case = 'session'; Session = 'B' }
    ) {
        $r = Invoke-Prompt @{ x = @{ skill = 'pdf'; verdict = 'clean'; action = 'allow' } } $Session

        $r.Out.systemMessage | Should -Match "'pdf' is clean"
        Test-Path -LiteralPath $r.File | Should -BeFalse
    }

    It "drops another session's old result" {
        $r = Invoke-Prompt @{
            old = @{ skill = 'pdf'; verdict = 'clean'; action = 'allow'; session = 'A'; t = (Now) - 2 * 86400 }
            odd = @{ skill = 'pdf'; verdict = 'clean'; action = 'allow'; session = 'A'; t = 'noon' }
            new = @{ skill = 'pdf'; verdict = 'clean'; action = 'allow'; session = 'A'; t = (Now) }
        }

        $r.Out | Should -BeNullOrEmpty
        @((Get-Content -LiteralPath $r.File -Raw | ConvertFrom-Json).PSObject.Properties.Name) | Should -Be @('new')
    }

    It 'shows a summary without asking Claude to repeat it' {
        $summary = 'Varist checked 3 skill(s)/plugin(s) in the background: 1 clean'
        $r = Invoke-Prompt @{ 'summary:B' = @{ summary = $summary; session = 'B' } }

        $r.Out.systemMessage | Should -Match ([regex]::Escape($summary))
        Get-Context $r.Out | Should -Not -Match ([regex]::Escape($summary))
    }
}
