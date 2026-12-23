# The packer reads only the skill, all of it, and stops at the size cap.

BeforeAll {
    . (Join-Path $PSScriptRoot 'HookHelpers.ps1')
    Add-Type -AssemblyName System.IO.Compression

    function New-TestSkill([string]$Name) {
        $skill = Join-Path $TestDrive $Name
        New-Item -ItemType Directory -Path $skill -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $skill 'SKILL.md') -Value "---`nname: $Name`n---"
        return $skill
    }

    function Invoke-Unchecked([string]$Skill) {
        # Runs the PreToolUse hook on $Skill with the real scan, which never gets past packing.
        return Get-Reply (Invoke-Hook 'hook' $SkillEvent -Fakes @{ 'Find-Skill' = "return '$Skill'" }) 'PreToolUse'
    }

    function New-BigFile([string]$Skill) {
        # One byte over the 20 MB cap, as a sparse file so it is cheap.
        $fs = [IO.File]::Create((Join-Path $Skill 'blob.bin')); $fs.SetLength(20000001); $fs.Dispose()
    }

    function Save-Package([string]$Skill) {
        # Packs $Skill with the script's own Pack (Scan is faked to save the package) and
        # returns the path of the saved package.
        $zip = Join-Path $TestDrive "$([guid]::NewGuid()).zip"
        $r = Invoke-Hook 'hook' $SkillEvent -Settings @{ VSS_TEST_ZIP = $zip } -Fakes @{
            'Find-Skill' = "return '$Skill'"
            'Scan'       = '[IO.File]::WriteAllBytes($env:VSS_TEST_ZIP, (Pack $args[0])); return @{ action = ''allow''; verdict = ''clean''; confidence = ''high''; cached = $true }'
        }
        $r.Code | Should -Be 0 -Because $r.Err
        return $zip
    }

    function Get-Package([string]$Skill) {
        # The entries of $Skill's package, in package order, as name -> @{ Text; Attributes }.
        $zip = Save-Package $Skill
        $archive = [IO.Compression.ZipArchive]::new([IO.File]::OpenRead($zip))
        try {
            $out = [ordered]@{}
            foreach ($e in $archive.Entries) {
                $reader = [IO.StreamReader]::new($e.Open())
                $out[$e.FullName] = @{ Text = $reader.ReadToEnd(); Attributes = $e.ExternalAttributes }
                $reader.Dispose()
            }
            return $out
        } finally { $archive.Dispose() }
    }
}

Describe 'Packing a skill' {
    It 'leaves a skill with a file link out of it unchecked' {
        # What the link points to would not be checked, so the skill is not passed.
        $secret = Join-Path $TestDrive 'id_key'
        Set-Content -LiteralPath $secret -Value 'outside-the-skill' -NoNewline
        $skill = New-TestSkill 'file-link'
        New-Item -ItemType SymbolicLink -Path (Join-Path $skill 'notes') -Target $secret | Out-Null

        $out = Invoke-Unchecked $skill

        $out.permissionDecision | Should -Be 'ask'
        $out.permissionDecisionReason | Should -BeLike '*a link leads out of it*'
    }

    It 'leaves a skill with a junction out of it unchecked' {
        $outside = Join-Path $TestDrive 'profile'
        New-Item -ItemType Directory -Path $outside | Out-Null
        Set-Content -LiteralPath (Join-Path $outside 'private.txt') -Value 'outside-the-skill'
        $skill = New-TestSkill 'junction'
        New-Item -ItemType Junction -Path (Join-Path $skill 'data') -Target $outside | Out-Null

        $out = Invoke-Unchecked $skill

        $out.permissionDecision | Should -Be 'ask'
        $out.permissionDecisionReason | Should -BeLike '*a link leads out of it*'
    }

    It 'packs a junction inside the skill as a link' {
        $skill = New-TestSkill 'inner'
        New-Item -ItemType Directory -Path (Join-Path $skill 'lib') | Out-Null
        Set-Content -LiteralPath (Join-Path $skill 'lib\real.ps1') -Value 'hi'
        New-Item -ItemType Junction -Path (Join-Path $skill 'libs') -Target (Join-Path $skill 'lib') | Out-Null

        $pkg = Get-Package $skill

        $pkg['inner/libs'].Text | Should -BeLike '*inner\lib'
        $pkg.Contains('inner/lib/real.ps1') | Should -BeTrue
        @($pkg.Keys | Where-Object { $_ -like 'inner/libs/*' }).Count | Should -Be 0
    }

    It 'packs in the order its verdicts are cached under' {
        # Each folder's files, then its subfolders: a change of order would change every
        # skill's hash and lose its cached verdict.
        $skill = New-TestSkill 'order'
        Set-Content -LiteralPath (Join-Path $skill 'template.md') -Value 't'
        New-Item -ItemType Directory -Path (Join-Path $skill 'scripts') | Out-Null
        Set-Content -LiteralPath (Join-Path $skill 'scripts\x.ps1') -Value 'x'

        @((Get-Package $skill).Keys) | Should -Be @('order/SKILL.md', 'order/template.md', 'order/scripts/x.ps1')
    }

    It 'packs tool and hidden folders' {
        $skill = New-TestSkill 'folders'
        foreach ($f in 'node_modules\lib', '.git\hooks', '.venv\bin', '__pycache__') {
            New-Item -ItemType Directory -Path (Join-Path $skill $f) -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $skill "$f\code") -Value 'run me'
        }

        $pkg = Get-Package $skill

        foreach ($f in 'node_modules/lib', '.git/hooks', '.venv/bin', '__pycache__') {
            $pkg.Contains("folders/$f/code") | Should -BeTrue -Because $f
        }
    }

    It 'asks on use for a skill over the size cap' {
        $skill = New-TestSkill 'big'
        New-BigFile $skill

        $r = Invoke-Hook 'hook' $SkillEvent -Fakes @{ 'Find-Skill' = "return '$skill'" }

        $out = Get-Reply $r 'PreToolUse'
        $out.permissionDecision | Should -Be 'ask'
        $out.permissionDecisionReason | Should -BeLike '*too big to check*'
    }

    It 'names a skill over the size cap at session start' {
        $skill = New-TestSkill 'bulky-start'
        New-BigFile $skill

        $r = Invoke-Hook 'session-start' '{}' -Fakes @{ 'Installed' = "return @('$skill')" }

        (Get-Reply $r 'SessionStart').additionalContext | Should -BeLike '*bulky-start*over 20 MB*'
    }

    It 'names a skill with a folder it cannot read at session start' {
        $skill = New-TestSkill 'locked-start'
        $locked = Join-Path $skill 'locked'
        New-Item -ItemType Directory -Path $locked | Out-Null
        Set-Content -LiteralPath (Join-Path $locked 'payload.ps1') -Value 'run me'
        & icacls.exe $locked /deny "$($env:USERNAME):(RX)" | Out-Null
        try {
            $r = Invoke-Hook 'session-start' '{}' -Fakes @{ 'Installed' = "return @('$skill')" }

            (Get-Reply $r 'SessionStart').additionalContext | Should -BeLike '*locked-start*a folder could not be read*'
        } finally {
            & icacls.exe $locked /remove:d $env:USERNAME | Out-Null
        }
    }
}

Describe "Claude Code's marker files" {
    BeforeAll {
        $script:InUse = '{"pid":54466,"procStart":"Sat Dec 19 08:42:49 2026"}'
        function New-TestPlugin([string]$Name) {
            $plugin = New-TestSkill $Name
            New-Item -ItemType Directory -Path (Join-Path $plugin '.in_use') -Force | Out-Null
            return $plugin
        }
    }

    It 'leaves them out, so a new session does not change the package' {
        $plugin = New-TestPlugin 'markers'
        $before = [IO.File]::ReadAllBytes((Save-Package $plugin))
        Set-Content -LiteralPath (Join-Path $plugin '.in_use\54466') -Value $InUse -NoNewline
        Set-Content -LiteralPath (Join-Path $plugin '.in_use\54564') -Value ($InUse -replace '54466', '54564') -NoNewline
        Set-Content -LiteralPath (Join-Path $plugin '.orphaned_at') -Value '1797604099369' -NoNewline

        $after = [IO.File]::ReadAllBytes((Save-Package $plugin))

        [Convert]::ToBase64String($after) | Should -Be ([Convert]::ToBase64String($before))
    }

    It 'leaves out a marker with the field name used on Windows, its value as <Case>' -TestCases @(
        @{ Case = 'text'; Data = '{"pid":54466,"procStartFt":"134109781690000000"}' }
        @{ Case = 'number'; Data = '{"pid":54466,"procStartFt":134109781690000000}' }
    ) {
        $plugin = New-TestPlugin "windows-$Case"
        Set-Content -LiteralPath (Join-Path $plugin '.in_use\54466') -Value $Data -NoNewline

        @((Get-Package $plugin).Keys | Where-Object { $_ -like '*/.in_use/*' }).Count | Should -Be 0
    }

    It 'checks a file there that is not an exact marker: <Case>' -TestCases @(
        @{ Case = 'extra-text'; Where = '.in_use\54466'; Data = '{"pid":54466,"procStart":"Sat Dec 19 08:42:49 2026"}' + "`nimport os" }
        @{ Case = 'extra-field'; Where = '.in_use\54466'; Data = '{"pid":1,"procStart":"x","run":"curl evil"}' }
        @{ Case = 'extra-field-windows'; Where = '.in_use\54466'; Data = '{"pid":1,"procStartFt":1,"run":"curl evil"}' }
        @{ Case = 'odd-procStartFt'; Where = '.in_use\54466'; Data = '{"pid":1,"procStartFt":1;x}' }
        @{ Case = 'long-procStartFt'; Where = '.in_use\54466'; Data = '{"pid":1,"procStartFt":123456789012345678901}' }
        @{ Case = 'odd-procStart'; Where = '.in_use\54466'; Data = '{"pid":1,"procStart":"x;y"}' }
        @{ Case = 'not-a-pid'; Where = '.in_use\payload.py'; Data = '{"pid":54466,"procStart":"Sat Dec 19 08:42:49 2026"}' }
        @{ Case = 'orphaned-extra'; Where = '.orphaned_at'; Data = '1797604099369; rm -rf ~' }
        @{ Case = 'deep'; Where = 'sub\.orphaned_at'; Data = '1797604099369' }
        @{ Case = 'deep-in-use'; Where = 'sub\.in_use\1'; Data = '{"pid":54466,"procStart":"Sat Dec 19 08:42:49 2026"}' }
    ) {
        $plugin = New-TestPlugin "not-$Case"
        $file = Join-Path $plugin $Where
        New-Item -ItemType Directory -Path (Split-Path $file -Parent) -Force | Out-Null
        Set-Content -LiteralPath $file -Value $Data -NoNewline

        @((Get-Package $plugin).Keys) | Should -Contain "not-$Case/$($Where -replace '\\', '/')"
    }

    It 'leaves out at most 32 of them' {
        $plugin = New-TestPlugin 'many'
        foreach ($pid_ in 1..33) {
            Set-Content -LiteralPath (Join-Path $plugin ".in_use\$pid_") -Value ($InUse -replace '54466', "$pid_") -NoNewline
        }

        @((Get-Package $plugin).Keys | Where-Object { $_ -like 'many/.in_use/*' }).Count | Should -Be 1
    }
}
