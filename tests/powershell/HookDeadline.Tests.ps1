# A hook answers before its timeout, however long the API takes (issue 11).

BeforeAll {
    . (Join-Path $PSScriptRoot 'HookHelpers.ps1')

    # A stand-in for the Varist API that takes connections and never answers: the system
    # completes each connection into the backlog, and nothing ever reads it.
    $script:Silent = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $script:Silent.Start()
    $script:Slow = @{
        VARIST_BASE_URL            = "http://127.0.0.1:$($script:Silent.LocalEndpoint.Port)"
        VARIST_SKILL_SCAN_KEY      = 'test-key'
        VARIST_SKILL_SCAN_STRICT   = '1'
        VARIST_SKILL_SCAN_WAIT     = '900'
        VARIST_SKILL_SCAN_DEADLINE = '5'
    }

    $script:Skill = Join-Path $TestDrive 'slow'
    New-Item -ItemType Directory -Path $script:Skill | Out-Null
    Set-Content -LiteralPath (Join-Path $script:Skill 'SKILL.md') -Value "---`nname: slow`n---"
}

AfterAll {
    $script:Silent.Stop()
}

Describe 'A hook whose API never answers' {
    It 'asks in PreToolUse when its deadline comes' {
        $took = Measure-Command {
            $script:r = Invoke-Hook 'hook' $SkillEvent -Settings $Slow -Fakes @{ 'Find-Skill' = "return '$Skill'" }
        }

        $out = Get-Reply $r 'PreToolUse'
        $out.permissionDecision | Should -Be 'ask'
        $out.permissionDecisionReason | Should -BeLike '*out of time*'
        $took.TotalSeconds | Should -BeLessThan 30
    }

    It 'tells Claude a typed skill was not checked when its deadline comes' {
        $r = Invoke-Hook 'prompt' '{"prompt":"/slow"}' -Settings $Slow -Fakes @{ 'Find-Skill' = "return '$Skill'" }

        (Get-Reply $r 'UserPromptSubmit').additionalContext | Should -BeLike '*could not check skill*out of time*'
    }
}
