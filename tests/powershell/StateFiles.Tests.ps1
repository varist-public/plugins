# State goes to the folder the tests name, is written whole, and a manual scan reports a
# pending result.

BeforeAll {
    . (Join-Path $PSScriptRoot 'HookHelpers.ps1')
}

Describe 'State files' {
    It 'go to VARIST_SKILL_SCAN_DIR, not the real state folder' {
        $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString())
        $local = Join-Path $TestDrive 'localappdata'
        New-Item -ItemType Directory -Path $dir, $local | Out-Null
        $lines = @(
            "`$env:VARIST_SKILL_SCAN_DIR = '$dir'"
            "`$env:LOCALAPPDATA = '$local'"
            "& '$($script:ScanScript)' 'session-start'"
            'exit $LASTEXITCODE'
        )

        $r = Invoke-Driver $dir $lines '{"hook_event_name":"SessionStart"}'

        $r.Code | Should -Be 0 -Because $r.Err
        Join-Path $dir 'baseline.json' | Should -Exist
        Join-Path $local 'varist-skill-scan' | Should -Not -Exist
    }

    It 'are replaced whole, with no temporary file left behind' {
        $save = "Save-Json (Join-Path `$DIR 'x.json') @{ a = 1 }; Save-Json (Join-Path `$DIR 'x.json') @{ a = 2 }; return @{ action = 'allow'; verdict = 'clean'; skill = 'x' }"

        $r = Invoke-Hook (Join-Path $TestDrive 'any') '' -Fakes @{ 'Scan' = $save }

        $r.Code | Should -Be 0 -Because $r.Err
        $dir = Split-Path (Get-ChildItem -LiteralPath $TestDrive -Recurse -Filter 'x.json').FullName
        ([IO.File]::ReadAllText((Join-Path $dir 'x.json')) | ConvertFrom-Json).a | Should -Be 2
        @(Get-ChildItem -LiteralPath $dir -Filter '*.tmp').Count | Should -Be 0
    }
}

Describe 'A manual scan' {
    It 'reports a result that is still pending' {
        $r = Invoke-Hook (Join-Path $TestDrive 'any') '' -Fakes @{ 'Scan' = "return @{ action = 'pending'; verdict = 'pending'; skill = 'x' }" }

        $r.Code | Should -Be 3 -Because $r.Err
        $r.Out | Should -Match 'PENDING\s+x: pending'
    }
}
