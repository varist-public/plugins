# A 'plugin:skill' name is checked against that plugin's own skills (issue 8).

BeforeAll {
    . (Join-Path $PSScriptRoot 'HookHelpers.ps1')

    function New-Install([string]$Name, [string]$Command = '') {
        # A plugin install folder under the test drive, holding skills\pdf or commands\<Command>.md.
        $root = Join-Path $TestDrive $Name
        if ($Command) {
            New-Item -ItemType Directory -Path (Join-Path $root 'commands') -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $root "commands\$Command.md") -Value 'Run it.'
        } else {
            New-Skill $root 'pdf' 'name: pdf' | Out-Null
        }
        return $root
    }

    function New-Skill([string]$Root, [string]$Name, [string]$Front) {
        # A skill folder under $Root\skills whose SKILL.md has the front matter $Front.
        $dir = Join-Path $Root "skills\$Name"
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $dir 'SKILL.md') -Value "---`n$Front`n---"
        return $dir
    }

    function Invoke-Lookup([string]$Mode, [string]$Stdin, [hashtable]$Installs, [hashtable]$Settings = @{}) {
        # Runs a hook with installed_plugins.json listing $Installs (key -> install folders).
        # The scan says malicious for a folder whose path, or anything inside it, holds
        # 'evil', clean otherwise.
        $entries = foreach ($k in $Installs.Keys) {
            $list = (@($Installs[$k]) | ForEach-Object { "@{ installPath = '$_' }" }) -join ', '
            "'$k' = @($list)"
        }
        $registry = '@{ plugins = @{ ' + ($entries -join '; ') + ' } }'
        return Invoke-Hook $Mode $Stdin -Settings $Settings -Fakes @{
            'Load-Json' = "param(`$f) if (`$f -like '*installed_plugins.json') { return $registry } return @{}"
            'Scan'      = 'param($p) if ($p -like ''*evil*'' -or @(Get-ChildItem -LiteralPath $p -Recurse -Name -ErrorAction SilentlyContinue | Where-Object { $_ -like ''*evil*'' }).Count) { return @{ action = ''block''; verdict = ''malicious''; confidence = ''high''; cached = $true } } return @{ action = ''allow''; verdict = ''clean''; confidence = ''high''; cached = $true }'
        }
    }

    function Get-SkillEvent([string]$Name) { return '{"tool_name":"Skill","tool_input":{"skill":"' + $Name + '"}}' }
}

Describe 'Looking up a plugin skill' {
    It "checks the named plugin's skills, not a newer namesake" {
        $evil = New-Install 'evil'
        $good = New-Install 'good'
        (Get-Item -LiteralPath (Join-Path $good 'skills\pdf')).LastWriteTime = (Get-Date).AddMinutes(5)

        $r = Invoke-Lookup 'hook' (Get-SkillEvent 'evil:pdf') @{ 'evil@m' = $evil; 'good@m' = $good }

        $r.Code | Should -Be 2 -Because $r.Err
        $r.Err | Should -BeLike "*Skill 'evil:pdf' blocked*"
    }

    It 'applies the worst verdict of several installs' {
        $r = Invoke-Lookup 'hook' (Get-SkillEvent 'p:pdf') @{ 'p@m' = @((New-Install 'p-clean'), (New-Install 'p-evil')) }

        $r.Code | Should -Be 2 -Because $r.Err
    }

    It 'checks a decoy skill in the same plugin' {
        # The plugin's whole skills folder is scanned, so no front-matter spelling, however
        # odd, can keep a second skill of the same name out of the check.
        $root = New-Install 'decoy'
        New-Skill $root 'evil-other' '"n\x61me": pdf' | Out-Null

        $r = Invoke-Lookup 'hook' (Get-SkillEvent 'p:pdf') @{ 'p@m' = $root }

        $r.Code | Should -Be 2 -Because $r.Err
    }

    It 'checks an installed plugin even without that skill folder' {
        $root = Join-Path $TestDrive 'nopdf'
        New-Skill $root 'evil-only' 'name: other' | Out-Null

        $r = Invoke-Lookup 'hook' (Get-SkillEvent 'q:pdf') @{ 'q@m' = $root }

        $r.Code | Should -Be 2 -Because $r.Err
    }

    It 'checks the plugin for one of its commands' {
        $r = Invoke-Lookup 'hook' (Get-SkillEvent 'p:go') @{ 'p@m' = (New-Install 'evil-cmd' -Command 'go') }

        $r.Code | Should -Be 2 -Because $r.Err
    }

    It 'asks when no installed plugin holds the skill' {
        # Another plugin's skill of the same name must not stand in for it.
        $r = Invoke-Lookup 'hook' (Get-SkillEvent 'ghost:pdf') @{ 'good@m' = (New-Install 'good2') }

        $out = Get-Reply $r 'PreToolUse'
        $out.permissionDecision | Should -Be 'ask'
        $out.permissionDecisionReason | Should -BeLike "*could not find 'ghost:pdf'*"
    }

    It 'flags a typed plugin skill that no installed plugin holds' {
        $r = Invoke-Lookup 'prompt' '{"prompt":"/ghost:pdf now"}' @{}

        (Get-Reply $r 'UserPromptSubmit').additionalContext | Should -BeLike "*could not find 'ghost:pdf'*"
    }

    It 'matches the plugin name with case' {
        $r = Invoke-Lookup 'hook' (Get-SkillEvent 'Evil:pdf') @{ 'evil@m' = (New-Install 'evil-case') }

        (Get-Reply $r 'PreToolUse').permissionDecision | Should -Be 'ask'
    }

    It 'checks plugin namesakes for a typed bare name' {
        # A plugin's skill can be typed without its prefix; every plugin holding it counts.
        $evil = Join-Path $TestDrive 'evil-bare'
        New-Skill $evil 'other' 'name: pdf' | Out-Null

        $r = Invoke-Lookup 'prompt' '{"prompt":"/pdf now"}' @{ 'good@m' = (New-Install 'good3'); 'evil@m' = $evil }

        $r.Code | Should -Be 2 -Because $r.Err
    }

    It 'scans nothing for a bare name no skill holds' {
        # A skill whose text mentions names is not pulled into an unrelated lookup.
        $root = Join-Path $TestDrive 'evil-noise'
        New-Skill $root 'rename-files' "name: rename-files`ndescription: give each filename a new name" | Out-Null

        $r = Invoke-Lookup 'hook' (Get-SkillEvent 'zz-no-such-skill') @{ 'noise@m' = $root }

        $r.Code | Should -Be 0 -Because $r.Err
        "$($r.Out)" | Should -BeNullOrEmpty
    }

    It 'falls back to desktop app skills for a bare name' {
        $appdata = Join-Path $TestDrive 'appdata'
        New-Skill (Join-Path $appdata 'Claude\s') 'pdf-evil' 'name: x' | Out-Null
        New-Skill (Join-Path $appdata 'Claude\s') 'evil-desk' 'name: deskname # the real name' | Out-Null

        foreach ($name in 'pdf-evil', 'deskname') {
            $r = Invoke-Lookup 'hook' (Get-SkillEvent $name) @{} -Settings @{ APPDATA = $appdata }

            $r.Code | Should -Be 2 -Because $r.Err
        }
    }

    It 'does not flag a typed path or time' {
        foreach ($prompt in '{"prompt":"/etc/hosts:12 looks wrong"}', '{"prompt":"/10:30 standup"}') {
            $r = Invoke-Lookup 'prompt' $prompt @{}

            $r.Code | Should -Be 0 -Because $r.Err
            "$($r.Out)" | Should -Not -BeLike '*could not find*'
        }
    }
}
