# The real Scan, with only the Varist API faked: verdicts and running checks are saved to
# their own files and read back, also when several scans finish at the same moment.

BeforeAll {
    . (Join-Path $PSScriptRoot 'HookHelpers.ps1')

    function New-Folder([string]$Name) {
        $path = Join-Path $TestDrive "$([guid]::NewGuid())\$Name"
        New-Item -ItemType Directory -Path $path -Force | Out-Null
        return $path
    }

    function New-Skill([string]$Name) {
        $path = New-Folder $Name
        Set-Content -LiteralPath (Join-Path $path 'SKILL.md') -Value "---`nname: $Name`n---"
        return $path
    }

    function Get-FakeApi([string]$State, [string]$OnAnalysis = '') {
        # Finds every skill clean. Notes each upload in uploads.txt, and runs $OnAnalysis
        # when the full analysis is asked for its result.
        return "param(`$method, `$url, `$content) " +
            "if (`$content) { [IO.File]::AppendAllText('$State\uploads.txt', 'x'); return @{ id = 'a1' } } " +
            "if (`$method -eq 'POST') { return @{} } " +
            "if (`$url -notlike '*/aitr') { return @{ status = 'succeeded'; rating_flag = '' } } " +
            "$OnAnalysis; return @{ status = 'succeeded'; result = @{ report = @{ verdict = @{ classification = 'clean'; confidence = 'high' } } } }"
    }

    function Invoke-Scan([string]$Skill, [string]$State, [string]$OnAnalysis = '') {
        return Invoke-Hook $Skill '' -Settings @{ VARIST_SKILL_SCAN_DIR = $State } -Fakes @{ 'Api' = (Get-FakeApi $State $OnAnalysis) }
    }

    function Get-Entries([string]$File) {
        if (-not (Test-Path -LiteralPath $File)) { return }  # a file left empty is removed
        return @((Get-Content -LiteralPath $File -Raw | ConvertFrom-Json).PSObject.Properties)
    }
}

Describe 'A finished scan' {
    It 'is remembered, so an unchanged skill is not uploaded again' {
        $state = New-Folder 'state'
        $skill = New-Skill 'pdf'

        $first = Invoke-Scan $skill $state
        $second = Invoke-Scan $skill $state

        $first.Code | Should -Be 0 -Because $first.Err
        $second.Code | Should -Be 0 -Because $second.Err
        $second.Out | Should -Match 'pdf: clean \(high\) \[cached\]'
        [IO.File]::ReadAllText("$state\uploads.txt") | Should -Be 'x'
        $entries = @(Get-Entries "$state\verdicts.json")
        $entries.Count | Should -Be 1
        $entries[0].Value.verdict | Should -Be 'clean'
        @(Get-Entries "$state\pending.json").Count | Should -Be 0
        foreach ($folder in $state, [Environment]::CurrentDirectory) {
            Join-Path $folder 'System.Collections.Hashtable' | Should -Not -Exist
        }
    }
}

Describe 'A scan that was cut short' {
    It 'is continued, not uploaded again' {
        $state = New-Folder 'state'
        $skill = New-Skill 'pdf'

        $null = Invoke-Scan $skill $state 'exit 9'
        $running = @(Get-Entries "$state\pending.json")
        $second = Invoke-Scan $skill $state

        $running.Count | Should -Be 1
        $running[0].Value.aid | Should -Be 'a1'
        $running[0].Value.stage | Should -Be 'aitr'
        $second.Code | Should -Be 0 -Because $second.Err
        [IO.File]::ReadAllText("$state\uploads.txt") | Should -Be 'x'
    }
}

Describe 'Scans that finish at the same moment' {
    It 'all keep their verdicts and their results for the user' {
        $state = New-Folder 'state'
        $ready = New-Folder 'ready'
        $count = 6
        # Each scan waits here until all have come this far (at most a minute).
        $wait = "[IO.File]::WriteAllText('$ready\' + [guid]::NewGuid(), ''); `$end = (Get-Date).AddSeconds(60); " +
            "while ([IO.Directory]::GetFiles('$ready').Count -lt $count -and (Get-Date) -lt `$end) { Start-Sleep -Milliseconds 5 }"
        # One upload file per scan: the fake is not what is tested here.
        $jobs = foreach ($i in 1..$count) {
            $fake = Get-FakeApi (New-Folder 'uploads') $wait
            Start-Job -ArgumentList $PSScriptRoot, "$TestDrive", (New-Skill "skill$i"), $state, $fake -ScriptBlock {
                param($tests, $TestDrive, $skill, $state, $fake)
                . (Join-Path $tests 'HookHelpers.ps1')
                # A background check: it also queues its result in alerts.json.
                Invoke-Hook 'finish' '' -Path $skill -Settings @{ VARIST_SKILL_SCAN_DIR = $state } -Fakes @{ 'Api' = $fake; 'Toast' = 'return' }
            }
        }
        $results = @($jobs | Wait-Job -Timeout 180 | Receive-Job)
        $jobs | Remove-Job -Force

        $results.Count | Should -Be $count
        foreach ($r in $results) { $r.Code | Should -Be 0 -Because $r.Err }
        @(Get-Entries "$state\verdicts.json").Count | Should -Be $count
        @(Get-Entries "$state\alerts.json").Count | Should -Be $count
        @(Get-Entries "$state\pending.json").Count | Should -Be 0
        @(Get-ChildItem -LiteralPath $state -Filter '*.tmp').Count | Should -Be 0
    }
}

Describe 'A verdict that cannot be saved' {
    It 'is fetched again by the next check, without an upload' {
        $state = New-Folder 'state'
        $skill = New-Skill 'pdf'
        [IO.File]::WriteAllText("$state\verdicts.json", '{"other":{"verdict":"clean"}}')
        $verdict = "return @{ status = 'succeeded'; result = @{ report = @{ verdict = @{ classification = 'malicious'; confidence = 'high' } } } }"
        # Only verdicts.json is in use, so the record of the running check can be saved.
        $busy = "`$global:busy = [IO.File]::Open('$state\verdicts.json', 'Open', 'Read', 'None'); "

        $first = Invoke-Scan $skill $state ($busy + $verdict)
        $running = @(Get-Entries "$state\pending.json")
        $second = Invoke-Scan $skill $state $verdict

        $first.Code | Should -Be 2 -Because $first.Err
        $running.Count | Should -Be 1
        $running[0].Value.aid | Should -Be 'a1'
        $second.Code | Should -Be 2 -Because $second.Err
        [IO.File]::ReadAllText("$state\uploads.txt") | Should -Be 'x'
        @(Get-Entries "$state\verdicts.json").Count | Should -Be 2
        @(Get-Entries "$state\pending.json").Count | Should -Be 0
    }

    It 'still blocks the skill' {
        $state = New-Folder 'state'
        # Another process holding the lock: this handle refuses every other one.
        $malicious = "`$global:busy = [IO.File]::Open('$state\state.lock', 'OpenOrCreate', 'ReadWrite', 'None'); " +
            "return @{ status = 'succeeded'; result = @{ report = @{ verdict = @{ classification = 'malicious'; confidence = 'high' } } } }"

        $r = Invoke-Scan (New-Skill 'pdf') $state $malicious

        $r.Code | Should -Be 2 -Because $r.Err
        $r.Out | Should -Match 'BLOCK\s+pdf: malicious'
        "$state\verdicts.json" | Should -Not -Exist
        Get-Content -LiteralPath "$state\worker.log" -Raw | Should -Match 'could not save verdicts.json'
    }
}

Describe 'A note for Claude' {
    It 'is told once' {
        $state = New-Folder 'state'
        Set-Content -LiteralPath "$state\told.json" -Value '{"x":"note for x","y":"note for y"}'

        $r = Invoke-Hook 'post' $script:SkillEvent -Settings @{ VARIST_SKILL_SCAN_DIR = $state }

        (Get-Reply $r 'PostToolUse').additionalContext | Should -Match 'note for x'
        @(Get-Entries "$state\told.json").Name | Should -Be 'y'
    }
}

Describe 'The paths of the state files' {
    It 'are not hidden by a variable in a function' {
        # PowerShell ignores case in names, and a function sees its caller's variables.
        $ast = [Management.Automation.Language.Parser]::ParseFile($script:ScanScript, [ref]$null, [ref]$null)
        $paths = @($ast.EndBlock.Statements |
                Where-Object { $_ -is [Management.Automation.Language.AssignmentStatementAst] -and $_.Right.Extent.Text -like 'Join-Path $DIR *' } |
                ForEach-Object { $_.Left.VariablePath.UserPath })
        $paths | Should -Contain 'CACHE'

        $functions = $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)
        $hidden = foreach ($f in $functions) {
            $set = $f.FindAll({ $args[0] -is [Management.Automation.Language.AssignmentStatementAst] }, $true) | ForEach-Object { $_.Left }
            $set = @($set) + @($f.FindAll({ $args[0] -is [Management.Automation.Language.ForEachStatementAst] }, $true) | ForEach-Object { $_.Variable })
            $set += @($f.FindAll({ $args[0] -is [Management.Automation.Language.ParameterAst] }, $true) | ForEach-Object { $_.Name })
            foreach ($v in $set) {
                while ($v -is [Management.Automation.Language.AttributedExpressionAst]) { $v = $v.Child }  # a typed variable
                if ($v -is [Management.Automation.Language.VariableExpressionAst] -and $paths -contains $v.VariablePath.UserPath) { "$($f.Name): $v" }
            }
        }
        $hidden | Should -BeNullOrEmpty
    }
}
