#!/usr/bin/env pwsh
#Requires -Version 5.1

<#
.SYNOPSIS
    hBlock - generates a hosts file to block ads, trackers, and malicious domains

.DESCRIPTION
    PowerShell port of the hBlock script (https://github.com/hectorm/hblock)
    Downloads domain lists from multiple sources and creates a hosts file to block unwanted content.

.PARAMETER Output
    Path to the output file. Default: C:\Windows\System32\drivers\etc\hosts

.PARAMETER Header
    File with content for the header. Default: builtin

.PARAMETER Footer
    File with content for the footer. Default: none

.PARAMETER Sources
    File with URL sources. Default: builtin

.PARAMETER Allowlist
    File with domains to exclude from the blocklist. Default: builtin

.PARAMETER Denylist
    File with domains to add to the blocklist. Default: builtin

.PARAMETER Redirection
    IP address to redirect all blocked domains. Default: 0.0.0.0

.PARAMETER Wrap
    Number of domains per line. Default: 1

.PARAMETER Template
    Template for each entry. %D - domain, %R - redirection. Default: %R %D

.PARAMETER Comment
    Comment character. Default: #

.PARAMETER Lenient
    Process all entries from sources regardless of their IP. Default: false

.PARAMETER Regex
    Use regular expressions in allowlist. Default: false

.PARAMETER FilterSubdomains
    Exclude subdomains if the parent domain is already blocked. Default: false

.PARAMETER Retry
    Number of retry attempts for downloads. Default: 0

.PARAMETER ContinueOnError
    Continue if download errors occur. Default: false

.PARAMETER Parallel
    Maximum concurrent downloads. Default: 4

.PARAMETER Quiet
    Suppress non-error messages. Default: false

.PARAMETER Color
    Colorized output. Default: auto

.PARAMETER Version
    Show version and exit

.PARAMETER Help
    Show help and exit

.EXAMPLE
    .\hblock.ps1

.EXAMPLE
    .\hblock.ps1 -Output C:\hosts -Quiet

.EXAMPLE
    .\hblock.ps1 -Sources sources.list -Allowlist allow.list -Redirection 127.0.0.1
#>

[CmdletBinding()]
param(
    [Parameter()]
    [string]$Output = "C:\Windows\System32\drivers\etc\hosts",
    
    [Parameter()]
    [string]$Header = "builtin",
    
    [Parameter()]
    [string]$Footer = "none",
    
    [Parameter()]
    [string]$Sources = "builtin",
    
    [Parameter()]
    [string]$Allowlist = "builtin",
    
    [Parameter()]
    [string]$Denylist = "builtin",
    
    [Parameter()]
    [string]$Redirection = "0.0.0.0",
    
    [Parameter()]
    [int]$Wrap = 1,
    
    [Parameter()]
    [string]$Template = "%R %D",
    
    [Parameter()]
    [string]$Comment = "#",
    
    [Parameter()]
    [bool]$Lenient = $false,
    
    [Parameter()]
    [bool]$Regex = $false,
    
    [Parameter()]
    [bool]$FilterSubdomains = $false,
    
    [Parameter()]
    [int]$Retry = 0,
    
    [Parameter()]
    [bool]$ContinueOnError = $false,
    
    [Parameter()]
    [int]$Parallel = 4,
    
    [Parameter()]
    [bool]$Quiet = $false,
    
    [Parameter()]
    [string]$Color = "auto",
    
    [Parameter()]
    [switch]$Version,
    
    [Parameter()]
    [switch]$Help
)

# Script version
$HBLOCK_VERSION = "3.5.1-powershell"
$HBLOCK_AUTHOR = "Héctor Molinero Fernández <hector@molinero.dev>"
$HBLOCK_LICENSE = "MIT, https://opensource.org/licenses/MIT"
$HBLOCK_REPOSITORY = "https://github.com/hectorm/hblock"

# Built-in values
$HBLOCK_HEADER_BUILTIN = @"
127.0.0.1       localhost $env:COMPUTERNAME
255.255.255.255 broadcasthost
::1             localhost $env:COMPUTERNAME
::1             ip6-localhost ip6-loopback
fe00::0         ip6-localnet
ff00::0         ip6-mcastprefix
ff02::1         ip6-allnodes
ff02::2         ip6-allrouters
ff02::3         ip6-allhosts
"@

$HBLOCK_FOOTER_BUILTIN = ""

$HBLOCK_SOURCES_BUILTIN = @"
https://raw.githubusercontent.com/hectorm/hmirror/master/data/adaway.org/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/adblock-nocoin-list/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/adguard-simplified/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/awavenue-ads/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/d3host/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/dandelionsprout-nordic/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/easylist/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/easylist-ara/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/easylist-bul/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/easylist-ces-slk/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/easylist-deu/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/easylist-fra/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/easylist-heb/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/easylist-ind/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/easylist-ita/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/easylist-kor/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/easylist-lav/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/easylist-lit/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/easylist-nld/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/easylist-pol/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/easylist-por/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/easylist-rus/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/easylist-spa/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/easylist-zho/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/easyprivacy/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/eth-phishing-detect/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/gfrogeye-firstparty-trackers/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/hostsvn/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/kadhosts/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/matomo.org-spammers/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/mitchellkrogza-badd-boyz-hosts/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/pgl.yoyo.org/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/phishing.army/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/red.flag.domains/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/someonewhocares.org/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/spam404.com/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/stevenblack/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/turkish-ad-hosts/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/ublock/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/ublock-2020/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/ublock-2021/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/ublock-2022/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/ublock-2023/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/ublock-2024/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/ublock-2025/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/ublock-abuse/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/ublock-badware/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/ublock-privacy/list.txt
https://raw.githubusercontent.com/hectorm/hmirror/master/data/urlhaus/list.txt
"@

$HBLOCK_ALLOWLIST_BUILTIN = ""
$HBLOCK_DENYLIST_BUILTIN = "hblock-check.molinero.dev"

# Console colors
$COLOR_RESET = ""
$COLOR_BRED = ""
$COLOR_BGREEN = ""
$COLOR_BYELLOW = ""
$COLOR_BCYAN = ""

# Color output functions
function Set-ConsoleColors {
    if ($Color -eq "true" -or ($Color -eq "auto" -and -not $env:NO_COLOR -and $Host.UI.RawUI.ForegroundColor)) {
        $esc = [char]27
        $COLOR_RESET = "${esc}[0m"
        $COLOR_BRED = "${esc}[1;31m"
        $COLOR_BGREEN = "${esc}[1;32m"
        $COLOR_BYELLOW = "${esc}[1;33m"
        $COLOR_BCYAN = "${esc}[1;36m"
    }
}

function Write-Info {
    if (-not $Quiet) {
        Write-Host "${COLOR_RESET}[${COLOR_BGREEN}INFO${COLOR_RESET}] $($args -join ' ')"
    }
}

function Write-Warning {
    Write-Host "${COLOR_RESET}[${COLOR_BYELLOW}WARN${COLOR_RESET}] $($args -join ' ')" -ForegroundColor Yellow
}

function Write-ErrorMsg {
    Write-Host "${COLOR_RESET}[${COLOR_BRED}ERROR${COLOR_RESET}] $($args -join ' ')" -ForegroundColor Red
}

function Write-List {
    if (-not $Quiet) {
        Write-Host "${COLOR_RESET} ${COLOR_BCYAN}*${COLOR_RESET} $($args -join ' ')"
    }
}

# Create temporary file
function New-TempFile {
    $tempDir = [System.IO.Path]::GetTempPath()
    $fileName = "hblock_$PID_$(Get-Random).tmp"
    $filePath = Join-Path $tempDir $fileName
    New-Item -ItemType File -Path $filePath -Force | Out-Null
    return $filePath
}

function New-TempDir {
    $tempDir = [System.IO.Path]::GetTempPath()
    $dirName = "hblock_$PID_$(Get-Random)"
    $dirPath = Join-Path $tempDir $dirName
    New-Item -ItemType Directory -Path $dirPath -Force | Out-Null
    return $dirPath
}

# Download URL content
function Get-UrlContent {
    param([string]$Url, [int]$RetryCount = 0)
    
    if ($Url -like "file://*") {
        $filePath = $Url -replace "^file://", ""
        return Get-Content -Path $filePath -Raw
    }
    
    $userAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:115.0) Gecko/20100101 Firefox/115.0"
    $attempt = 0
    $maxAttempts = $RetryCount + 1
    
    while ($true) {
        try {
            $response = Invoke-WebRequest -Uri $Url -UserAgent $userAgent -ErrorAction Stop
            return $response.Content + "`n"
        }
        catch {
            $attempt++
            if ($attempt -ge $maxAttempts) {
                if ($ContinueOnError) {
                    Write-Warning "Cannot obtain source: $Url"
                    return $null
                }
                else {
                    Write-ErrorMsg "Cannot obtain source: $Url"
                    exit 1
                }
            }
            else {
                Start-Sleep -Seconds 1
            }
        }
    }
}

# Remove comments from string
function Remove-Comments {
    param([string]$Content)
    $lines = $Content -split "`n"
    $result = @()
    foreach ($line in $lines) {
        $cleanLine = $line -replace "#.*$", ""
        $cleanLine = $cleanLine -replace "^\s+|\s+$", ""
        if ($cleanLine -ne "") {
            $result += $cleanLine
        }
    }
    return $result
}

# Sanitize blocklist (extract domains from hosts entries)
function ConvertTo-Domains {
    param([string]$Content, [bool]$Lenient)
    
    $domainRegex = '([0-9a-z_-]{1,63}\.)+[a-z][0-9a-z-]{0,61}[0-9a-z]\.{0,1}'
    $lines = $Content -split "`n"
    $domains = @()
    
    foreach ($line in $lines) {
        $cleanLine = $line -replace "`r", ""
        $cleanLine = $cleanLine -replace "^\s+|\s+$", ""
        
        if (-not $Lenient) {
            # Remove IP addresses
            $cleanLine = $cleanLine -replace '^(0{0,1}(127){0,1}(\.[0-9]{1,3}){3})\s+', ""
            $cleanLine = $cleanLine -replace '^((0{0,4}:){2,7}0{0,3}[01]{0,1})\s+', ""
        }
        else {
            $cleanLine = $cleanLine -replace '^(([0-9]{1,3}\.){3}[0-9]{1,3})\s+', ""
            $cleanLine = $cleanLine -replace '^(([0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4})\s+', ""
        }
        
        # Find domains
        $matches = [regex]::Matches($cleanLine, $domainRegex)
        foreach ($match in $matches) {
            $domain = $match.Value -replace '\.$', ""
            $domain = $domain.ToLower()
            $domains += $domain
        }
    }
    return $domains
}

# Remove reserved TLDs
function Remove-ReservedTLDs {
    param([string[]]$Domains)
    $reservedTLDs = @('corp', 'domain', 'example', 'home', 'host', 'invalid', 'lan', 'local', 'localdomain', 'localhost', 'test')
    return $Domains | Where-Object {
        $tld = ($_ -split "\.")[-1]
        $tld -notin $reservedTLDs
    }
}

# Apply template to domains
function Apply-Template {
    param([string[]]$Domains, [string]$Template, [string]$Redirection, [int]$WrapCount)
    
    $result = @()
    if ($WrapCount -gt 1) {
        for ($i = 0; $i -lt $Domains.Count; $i += $WrapCount) {
            $batch = $Domains[$i..([Math]::Min($i + $WrapCount - 1, $Domains.Count - 1))]
            $line = $Template -replace "%R", $Redirection -replace "%D", ($batch -join " ")
            $result += $line
        }
    }
    else {
        foreach ($domain in $Domains) {
            $line = $Template -replace "%R", $Redirection -replace "%D", $domain
            $result += $line
        }
    }
    return $result
}

# Filter subdomains
function Filter-Subdomains {
    param([string[]]$Domains)
    
    $sorted = $Domains | Sort-Object
    $result = @()
    $lastDomain = ""
    
    foreach ($domain in $sorted) {
        if ($lastDomain -eq "") {
            $result += $domain
            $lastDomain = $domain
        }
        else {
            $isSubdomain = $domain -like "*.$lastDomain"
            if (-not $isSubdomain) {
                $result += $domain
                $lastDomain = $domain
            }
        }
    }
    return $result
}

# Apply allowlist
function Apply-Allowlist {
    param([string[]]$Domains, [string[]]$AllowList, [bool]$UseRegex)
    
    if ($UseRegex) {
        $pattern = $AllowList -join "|"
        return $Domains | Where-Object { $_ -notmatch $pattern }
    }
    else {
        return $Domains | Where-Object { $_ -notin $AllowList }
    }
}

# Show help
function Show-Help {
    @"
Usage: hblock.ps1 [OPTION]...

hBlock - PowerShell port for generating a hosts file to block ads, trackers, and malicious domains

Options:
 -O, -Output <FILE>            Output file location (default: $Output)
 -H, -Header <FILE|builtin|none> Header content (default: builtin)
 -F, -Footer <FILE|builtin|none> Footer content (default: none)
 -S, -Sources <FILE|builtin|none> Sources file (default: builtin)
 -A, -Allowlist <FILE|builtin|none> Allowlist file (default: builtin)
 -D, -Denylist <FILE|builtin|none> Denylist file (default: builtin)
 -R, -Redirection <IP>         Redirection IP address (default: $Redirection)
 -W, -Wrap <NUMBER>            Domains per line (default: $Wrap)
 -T, -Template <TEMPLATE>      Entry template (default: $Template)
 -C, -Comment <CHAR>           Comment character (default: $Comment)
 -l, -Lenient                  Process all IPs (default: $Lenient)
 -r, -Regex                    Use regex in allowlist (default: $Regex)
 -f, -FilterSubdomains         Filter subdomains (default: $FilterSubdomains)
 -n, -Retry <NUMBER>           Retry attempts (default: $Retry)
 -c, -ContinueOnError          Continue on errors (default: $ContinueOnError)
 -p, -Parallel <NUMBER>        Concurrent downloads (default: $Parallel)
 -q, -Quiet                    Suppress messages (default: $Quiet)
 -x, -Color <auto|true|false>  Color output (default: $Color)
 -v, -Version                  Show version
 -h, -Help                     Show this help

Report bugs to: <https://github.com/hectorm/hblock/issues>
"@
}

# Main function
function Main {
    Set-ConsoleColors

    if ($Help) {
        Show-Help
        return
    }

    if ($Version) {
        @"
hBlock $HBLOCK_VERSION
Author: $HBLOCK_AUTHOR
License: $HBLOCK_LICENSE
Repository: $HBLOCK_REPOSITORY
"@
        return
    }

    # Process files
    $tempFiles = @()
    
    function Get-FileContent {
        param([string]$FileRef, [string]$BuiltinContent)
        
        switch ($FileRef) {
            "builtin" { return $BuiltinContent }
            "none" { return "" }
            default {
                if (Test-Path $FileRef) {
                    return Get-Content -Path $FileRef -Raw
                }
                else {
                    Write-ErrorMsg "No such file: $FileRef"
                    exit 1
                }
            }
        }
    }

    $headerContent = Get-FileContent -FileRef $Header -BuiltinContent $HBLOCK_HEADER_BUILTIN
    $footerContent = Get-FileContent -FileRef $Footer -BuiltinContent $HBLOCK_FOOTER_BUILTIN
    $sourcesContent = Get-FileContent -FileRef $Sources -BuiltinContent $HBLOCK_SOURCES_BUILTIN
    $allowlistContent = Get-FileContent -FileRef $Allowlist -BuiltinContent $HBLOCK_ALLOWLIST_BUILTIN
    $denylistContent = Get-FileContent -FileRef $Denylist -BuiltinContent $HBLOCK_DENYLIST_BUILTIN

    # Collect domains
    Write-Info "Downloading sources"
    $allDomains = @()

    if ($sourcesContent) {
        $sourceUrls = Remove-Comments -Content $sourcesContent
        
        foreach ($url in $sourceUrls) {
            Write-List $url
            $content = Get-UrlContent -Url $url -RetryCount $Retry
            if ($content) {
                $domains = ConvertTo-Domains -Content $content -Lenient $Lenient
                $allDomains += $domains
            }
        }
    }

    # Add denylist
    if ($denylistContent) {
        Write-Info "Applying denylist"
        $denyDomains = Remove-Comments -Content $denylistContent
        $allDomains += $denyDomains
    }

    # Sanitize and filter
    if ($allDomains.Count -gt 0) {
        Write-Info "Sanitizing blocklist"
        $allDomains = $allDomains | Where-Object { $_ -ne "" } | Select-Object -Unique
        $allDomains = Remove-ReservedTLDs -Domains $allDomains

        # Apply allowlist
        if ($allowlistContent) {
            Write-Info "Applying allowlist"
            $allowList = Remove-Comments -Content $allowlistContent
            $allDomains = Apply-Allowlist -Domains $allDomains -AllowList $allowList -UseRegex $Regex
        }

        # Filter subdomains
        if ($FilterSubdomains) {
            Write-Info "Filtering redundant subdomains"
            $allDomains = Filter-Subdomains -Domains $allDomains
        }

        # Sort
        Write-Info "Sorting blocklist"
        $allDomains = $allDomains | Sort-Object | Select-Object -Unique
    }

    $blocklistCount = $allDomains.Count

    # Apply template
    if ($blocklistCount -gt 0) {
        Write-Info "Applying format template"
        $blocklistEntries = Apply-Template -Domains $allDomains -Template $Template -Redirection $Redirection -WrapCount $Wrap
    }
    else {
        $blocklistEntries = @()
    }

    # Generate output
    Write-Info "$blocklistCount blocked domains!"

    $outputLines = @()
    
    # Banner
    if ($Comment) {
        $outputLines += "$Comment Generated with hBlock $HBLOCK_VERSION ($HBLOCK_REPOSITORY)"
        $outputLines += "$Comment Blocked domains: $blocklistCount"
        $outputLines += "$Comment Date: $(Get-Date)"
    }

    # Header
    if ($headerContent) {
        if ($Comment) { $outputLines += "$Comment BEGIN HEADER" }
        $outputLines += $headerContent
        if ($Comment) { $outputLines += "$Comment END HEADER" }
    }

    # Blocklist
    if ($blocklistEntries.Count -gt 0) {
        if ($Comment) { $outputLines += "$Comment BEGIN BLOCKLIST" }
        $outputLines += $blocklistEntries
        if ($Comment) { $outputLines += "$Comment END BLOCKLIST" }
    }

    # Footer
    if ($footerContent) {
        if ($Comment) { $outputLines += "$Comment BEGIN FOOTER" }
        $outputLines += $footerContent
        if ($Comment) { $outputLines += "$Comment END FOOTER" }
    }

    # Write to file
    try {
        $content = $outputLines -join "`n"
        if ($Output -eq "-") {
            Write-Output $content
        }
        else {
            $directory = Split-Path $Output -Parent
            if ($directory -and -not (Test-Path $directory)) {
                New-Item -ItemType Directory -Path $directory -Force | Out-Null
            }
            $content | Out-File -FilePath $Output -Encoding Default -Force
            Write-Info "Written to: $Output"
        }
    }
    catch {
        Write-ErrorMsg "Cannot write file: $Output"
        Write-ErrorMsg $_.Exception.Message
        exit 1
    }
}

# Run
Main