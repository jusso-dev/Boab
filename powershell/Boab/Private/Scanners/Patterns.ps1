# Regex packs for the codebase scanner, from Data/codebase-patterns.json. The Rust
# tests write that file from src/scanners/codebase/patterns/mod.rs.
#
# Rust `regex` and .NET regex read every construct used there the same way: inline
# flags, \b, \s, character classes and alternation. Both use Unicode-aware \b and
# \s. CultureInvariant keeps (?i) from depending on the current culture.

function New-BoabPatternRegex {
    [CmdletBinding()]
    [OutputType([regex])]
    param([Parameter(Mandatory)] [string] $Pattern)
    $opts = [System.Text.RegularExpressions.RegexOptions]::CultureInvariant -bor
        [System.Text.RegularExpressions.RegexOptions]::Compiled
    return [regex]::new($Pattern, $opts)
}

function Get-BoabPatternPack {
    # Read and compiled once, then cached.
    $cached = Get-Variable -Name BoabPatternPackCache -Scope Script -ValueOnly -ErrorAction Ignore
    if ($null -ne $cached) { return $cached }
    $json = [System.IO.File]::ReadAllText((Join-Path $PSScriptRoot '..' '..' 'Data' 'codebase-patterns.json')) | ConvertFrom-Json -AsHashtable
    $script:BoabPatternPackCache = @{
        Algorithms = @(foreach ($p in $json.algorithms) {
                [pscustomobject]@{
                    Regex         = New-BoabPatternRegex -Pattern $p.regex
                    AlgorithmName = $p.algorithm_name
                    PqcStatus     = $p.pqc_status
                    Confidence    = $p.confidence
                    Primitive     = $p.primitive
                    KeySizeBits   = $p.key_size_bits
                    Unless        = $p.unless
                    ProtocolVersion = $p.protocol_version
                }
            })
        Libraries  = @(foreach ($p in $json.libraries) {
                [pscustomobject]@{
                    Regex       = New-BoabPatternRegex -Pattern $p.regex
                    LibraryName = $p.library_name
                    Language    = $p.language
                    Confidence  = $p.confidence
                }
            })
        Extensions = $json.extensions
    }
    $script:BoabPatternPackCache
}

function Get-BoabGenericPatterns { return , (Get-BoabPatternPack).Algorithms }

# Lower-confidence library imports. They show that cryptography is in use even when
# the algorithm cannot be inferred. Only applied to files of the matching language.
function Get-BoabLibraryPatterns { return , (Get-BoabPatternPack).Libraries }

function Get-BoabScanPathExtension {
    <#
    .SYNOPSIS
    Port of Rust's `Path::extension()` (not .NET's GetExtension).
    .DESCRIPTION
    Returns $null when the file name has no dot, or when its only dot is the
    leading one (".gitignore"). "foo." gives an empty string. The extension is
    returned as-is; callers lowercase it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Path)
    $name = [System.IO.Path]::GetFileName($Path.TrimEnd('/', '\'))
    if ([string]::IsNullOrEmpty($name) -or $name -eq '..') { return $null }
    $idx = $name.LastIndexOf([char]'.')
    if ($idx -lt 0) { return $null }
    if ($idx -eq 0) { return $null }
    return $name.Substring($idx + 1)
}

function Get-BoabLanguage {
    <#
    .SYNOPSIS
    Port of `Language::from_path(..).unwrap_or(Language::Generic)`. Returns the
    Debug name of the language.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Path)
    $ext = Get-BoabScanPathExtension -Path $Path
    if ($null -eq $ext) { return 'Generic' }
    (Get-BoabPatternPack).Extensions[$ext.ToLowerInvariant()] ?? 'Generic'
}
