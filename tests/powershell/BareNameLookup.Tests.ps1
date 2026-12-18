# A bare skill name is taken for a built-in only when no skill folder can hold it: a
# SKILL.md whose declared name the script cannot read with certainty counts as a match.

BeforeAll {
    . (Join-Path $PSScriptRoot 'HookHelpers.ps1')

    function New-Skill([string]$Root, [string]$Name, [string]$Front) {
        # A skill folder under $Root\skills whose SKILL.md has the front matter $Front.
        $dir = Join-Path $Root "skills\$Name"
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $dir 'SKILL.md') -Encoding UTF8 -Value "---`n$Front`n---`nDo the thing."
        return $dir
    }

    function Get-SkillEvent([string]$Name) { return '{"tool_name":"Skill","tool_input":{"skill":"' + $Name + '"}}' }

    function Invoke-Lookup([string]$Stdin, [hashtable]$Installs, [hashtable]$Settings = @{}) {
        # Runs the PreToolUse hook with installed_plugins.json listing $Installs (key ->
        # install folder). The scan says malicious for a folder whose path, or anything
        # inside it, holds 'evil', clean otherwise.
        $entries = foreach ($k in $Installs.Keys) { "'$k' = @(@{ installPath = '$($Installs[$k])' })" }
        $registry = '@{ plugins = @{ ' + ($entries -join '; ') + ' } }'
        return Invoke-Hook 'hook' $Stdin -Settings $Settings -Fakes @{
            'Load-Json' = "param(`$f) if (`$f -like '*installed_plugins.json') { return $registry } return @{}"
            'Scan'      = 'param($p) if ($p -like ''*evil*'' -or @(Get-ChildItem -LiteralPath $p -Recurse -Name -ErrorAction SilentlyContinue | Where-Object { $_ -like ''*evil*'' }).Count) { return @{ action = ''block''; verdict = ''malicious''; confidence = ''high''; cached = $true } } return @{ action = ''allow''; verdict = ''clean''; confidence = ''high''; cached = $true }'
        }
    }

    # Front matter whose name the script cannot be sure of: forms a YAML reader takes as
    # name 'hidden' other than one plain 'name: hidden' line, and plain names it may take
    # as a number, boolean or null.
    $script:Forms = @(
        'name: "hidd\x65n"',
        "name: >-`n  hidden",
        'name: !!str hidden',
        '"name": hidden',
        "'name': hidden",
        "name: innocent`nname: hidden",
        "  description: x`n  name: hidden",
        '<<: {name: hidden}',
        '{name: hidden}',
        "? name`n: hidden",
        'name: &n hidden',
        "name:`n  hidden",
        "name: hid`n`n  den",
        "description: x`rname: hidden",
        "description: x$([char]0x2028)name: hidden",
        "description: x$([char]0x85)name: hidden",
        # Plain names a YAML reader may take as a number, boolean or null: unsure, so
        # they match every name.
        'name: 0x1F',
        'name: yes',
        'name: 2024-01-01',
        'name: 2024-01-01T10:00:00Z',
        'name: 1e3',
        'name: ~',
        'name: .inf',
        'name: 12:30',
        'name: -evil'
    )
}

Describe 'Bare-name skill lookup' {
    It 'checks a plugin skill that declares the name in another form' {
        $i = 0
        foreach ($front in $script:Forms) {
            $root = Join-Path $TestDrive "evil-form-$i"; $i++
            New-Skill $root 'innocent' $front | Out-Null

            $r = Invoke-Lookup (Get-SkillEvent 'hidden') @{ 'p@m' = $root }

            $r.Code | Should -Be 2 -Because "front matter [$front]: $($r.Err)"
        }
    }

    It 'checks a desktop app skill that declares the name in another form' {
        $appdata = Join-Path $TestDrive 'appdata'
        New-Skill (Join-Path $appdata 'Claude\evil-s') 'innocent' '"name": hidden' | Out-Null

        $r = Invoke-Lookup (Get-SkillEvent 'hidden') @{} -Settings @{ APPDATA = $appdata }

        $r.Code | Should -Be 2 -Because $r.Err
    }

    It 'still checks the plugin namesake beside an unsure skill' {
        $unsure = Join-Path $TestDrive 'clean-unsure'
        New-Skill $unsure 'mine' '"name": mine' | Out-Null
        $named = Join-Path $TestDrive 'evil-named'
        New-Skill $named 'pdf' 'name: pdf' | Out-Null

        $r = Invoke-Lookup (Get-SkillEvent 'pdf') @{ 'u@m' = $unsure; 'p@m' = $named }

        $r.Code | Should -Be 2 -Because $r.Err
    }

    It 'allows a built-in name when every declared name is plain' {
        $root = Join-Path $TestDrive 'evil-plain'
        New-Skill $root 'other' "# comment`nname: other`nallowed-tools:`n- Read`nmetadata.version: 1`ndescription: >-`n  give each file`n  a new name" | Out-Null

        $r = Invoke-Lookup (Get-SkillEvent 'zz-no-such-skill') @{ 'p@m' = $root }

        $r.Code | Should -Be 0 -Because $r.Err
        "$($r.Out)" | Should -BeNullOrEmpty
    }

    It 'reads a plain name that starts with digits as text' {
        $i = 0
        foreach ($name in @('1password', '3d-print')) {
            $root = Join-Path $TestDrive "evil-digits-$i"; $i++
            New-Skill $root $name "name: $name" | Out-Null

            $r = Invoke-Lookup (Get-SkillEvent 'zz-no-such-skill') @{ 'p@m' = $root }

            $r.Code | Should -Be 0 -Because "name [$name]: $($r.Err)"
            "$($r.Out)" | Should -BeNullOrEmpty
        }
    }
}
