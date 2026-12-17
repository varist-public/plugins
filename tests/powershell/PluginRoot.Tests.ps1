# The hook skips only the plugin itself, not folders whose names start like it (issue 6).

BeforeAll {
    . (Join-Path $PSScriptRoot 'HookHelpers.ps1')

    $script:PluginRoot = Split-Path (Split-Path $script:ScanScript)

    function Invoke-HookFor([string]$SkillPath) {
        # Runs PreToolUse with the skill found at $SkillPath. A scan throws, which the hook
        # answers with an ask, so any reply means the skill was scanned.
        return Invoke-Hook 'hook' $SkillEvent -Fakes @{
            'Find-Skill' = "return '$SkillPath'"
            'Scan'       = "throw 'scanned'"
        }
    }
}

Describe 'Telling the plugin itself from other skills' {
    It 'does not scan <Case>' -TestCases @(
        @{ Case = 'the plugin folder'; Rel = '' }
        @{ Case = 'a folder inside the plugin'; Rel = '\skills\x' }
    ) {
        $r = Invoke-HookFor ($PluginRoot + $Rel)

        $r.Code | Should -Be 0 -Because $r.Err
        $r.Out | Should -BeNullOrEmpty
    }

    It 'scans a sibling folder whose name starts with the plugin folder name' {
        $r = Invoke-HookFor ($PluginRoot + '-extra\skills\x')

        $out = Get-Reply $r 'PreToolUse'
        $out.permissionDecision | Should -Be 'ask'
        # The fake scan's error, so the ask came from scanning, not from a crash before it.
        $out.permissionDecisionReason | Should -BeLike '*(scanned)*'
    }
}
