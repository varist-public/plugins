# The analysis refuses a colon in a file name, so a 'plugin:skill' label must not reach it.

BeforeAll {
    . (Join-Path $PSScriptRoot 'HookHelpers.ps1')
}

Describe 'Uploading a plugin skill' {
    It 'names the upload without the colon' {
        $root = Join-Path $TestDrive 'tools'
        $skill = Join-Path $root 'skills\pdf'
        New-Item -ItemType Directory -Path $skill -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $skill 'SKILL.md') -Value "---`nname: pdf`n---"
        $seen = Join-Path $TestDrive 'upload-name.txt'
        $registry = "@{ plugins = @{ 'tools@m' = @(@{ installPath = '$root' }) } }"

        # Label is faked because the plugin cache is found from `$HOME, which a test
        # cannot move. Api records the uploaded file name, then fails the scan.
        $r = Invoke-Hook 'hook' '{"tool_name":"Skill","tool_input":{"skill":"tools:pdf"}}' -Settings @{ VARIST_SKILL_SCAN_KEY = 'test-key' } -Fakes @{
            'Load-Json' = "param(`$f) if (`$f -like '*installed_plugins.json') { return $registry } return @{}"
            'Label'     = "param(`$p) return 'tools:pdf'"
            'Api'       = "param(`$m, `$u, `$c) if (`$c) { Set-Content -LiteralPath '$seen' -Value (@(`$c)[0].Headers.ContentDisposition.FileName.Trim('`"')) } throw 'stop here'"
        }

        $r.Code | Should -Be 0 -Because $r.Err
        (Get-Content -LiteralPath $seen -Raw).Trim() | Should -Be 'tools_pdf.zip'
    }
}
