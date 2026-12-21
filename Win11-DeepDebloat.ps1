#Requires -Version 5.1
#Requires -PSEdition Desktop
#Requires -RunAsAdministrator

<#
.SYNOPSIS
    Deep privacy and debloat tool for Windows 11: telemetry, tracking, ads, AI snapshot features,
    preinstalled and promo apps, and the data they leave behind.

.DESCRIPTION
    Always done (no questions):
      - telemetry, diagnostics, error reporting, CEIP and inventory policies; telemetry services,
        scheduled tasks and trace sessions; outbound firewall blocks for the telemetry programs
      - ads, suggestions, Spotlight, web search in Start, Widgets, news feeds
      - Recall, Click to Do, Copilot and Paint AI policies
      - typing, handwriting and speech data collection
      - Windows Security: preserve existing Defender settings
      - preinstalled junk apps (Bing apps, Solitaire, Feedback Hub, M365 companions, ...)
      - obsolete or risky Windows features (PowerShell 2.0, SMB1, Recall, Steps Recorder, ...)
      - junk files (temp files of all profiles, selected caches; existing crash dumps and diagnostic evidence are preserved)
      - every per-user setting is written to ALL user profiles and to the Default profile

    You are asked (y or n, any case) about things only some people use: Camera, Photos, Xbox,
    Phone Link, WhatsApp and other social apps, OneDrive, Edge, Office, printing, Bluetooth,
    location, clipboard history, recent-files tracking, app permissions, network name broadcasts,
    local activity traces, hibernation, and other optional privacy changes...
    Type d at any question to take the default for all remaining questions.

    Every change is checked afterwards and reported as [ OK ], [WARN] or [FAIL]. Before anything is
    changed the script creates a restore point and a journal of every old value in
    %ProgramData%\Win11DeepDebloat, which -Restore uses to put settings back.

    Not touched: Windows Update, Microsoft Defender protection, the Microsoft Store, winget, drivers,
    the WebView2 runtime.

.PARAMETER DryRun
    Show what would be done without making persistent Windows configuration changes. A log/transcript
    is created and other users' registry hives may be mounted temporarily to read them.

.PARAMETER UseDefaults
    Do not ask anything: use the default answer for every question and apply without confirmation.

.PARAMETER Strict
    Privacy-first profile. Changes the default answer of many questions to "yes"
    (clipboard history, recent files, app permissions, network name broadcasts, local traces,
    Xbox, OneDrive, ...). Things that would break the PC (printing, Bluetooth, search indexing,
    webcam, Photos, Notepad, ...) stay "no". Combine with -UseDefaults for an unattended run.

.PARAMETER Restore
    Put back the registry values, scheduled tasks, Defender settings, optional features and
    firewall rules that earlier runs changed, using the journals in %ProgramData%\Win11DeepDebloat.
    Removed apps, deleted files and the component-store cleanup cannot be restored this way.

.EXAMPLE
    .\Win11-DeepDebloat.ps1 -DryRun

.EXAMPLE
    .\Win11-DeepDebloat.ps1

.EXAMPLE
    .\Win11-DeepDebloat.ps1 -Strict

.EXAMPLE
    .\Win11-DeepDebloat.ps1 -Restore

.NOTES
    Get the file with the Download button, not with copy and paste: some copy buttons and text boxes cut
    text at 100000 characters. A cut file fails with "The string is missing the terminator" or
    "Missing closing '}'" before anything runs. A complete file ends with the line  # END OF SCRIPT
    Win11-DeepDebloat.Compact.ps1 is the same code without comments, small enough to be pasted.
#>

[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$UseDefaults,
    [switch]$Strict,
    [switch]$Restore
)

$scriptVersion = '2.2.3'

# Counters and lists used by the summary at the end.
$script:okCount         = 0
$script:failures        = New-Object System.Collections.Generic.List[string]
$script:warnings        = New-Object System.Collections.Generic.List[string]
$script:attemptedApps   = New-Object System.Collections.Generic.List[string]
$script:softApps        = @{}
$script:takeDefaults    = $false
$script:restartNeeded   = $false
$script:cachePrerequisiteFailed = $false
$script:lastRegistryOk  = $false
$script:journalFile     = $null
$script:backupFolder    = $null
$script:userHives       = @()
$script:userHiveInventoryComplete = $true
$script:userOps         = New-Object System.Collections.Generic.List[object]
$script:allTasks        = $null
$script:capabilities    = $null
$script:capabilitiesQueryFailed = $false
$script:optionalFeatures = $null
$script:optionalFeatureQueryFailed = $false
$script:allTasksQueryFailed = $false
$script:installedApps   = @()
$script:provisionedApps = @()

# Accepted answers. With a Greek keyboard layout the keys Y, N and D type upsilon, nu and delta, and people
# also type the words nai / oxi. This file is ASCII-only, so the Greek letters are built from code points.
$script:answerYes = @('y', 'yes', ([string][char]0x03C5),
                      (-join [char[]](0x03BD, 0x03B1, 0x03B9)), (-join [char[]](0x03BD, 0x03B1, 0x03AF)))
$script:answerNo  = @('n', 'no', ([string][char]0x03BD),
                      (-join [char[]](0x03BF, 0x03C7, 0x03B9)), (-join [char[]](0x03CC, 0x03C7, 0x03B9)))
$script:answerD   = @('d', ([string][char]0x03B4))

$systemDrive     = $env:SystemDrive    # normally C:
$programFilesX86 = [Environment]::GetEnvironmentVariable('ProgramFiles(x86)')
$logFolder       = Join-Path $env:ProgramData 'Win11DeepDebloat'
$stamp           = '{0}-{1}' -f (Get-Date -Format 'yyyyMMdd-HHmmss-fff'), ([guid]::NewGuid().ToString('N').Substring(0, 8))
$firewallGroup   = 'Win11DeepDebloat'


# =============================================================================
# Output and questions
# =============================================================================

function Write-Section {
    param([string]$Title)
    Write-Host ''
    Write-Host "=== $Title ===" -ForegroundColor Cyan
}

function Write-Ok {
    param([string]$Message)
    $script:okCount++
    Write-Host "  [ OK ] $Message" -ForegroundColor Green
}

function Write-Fail {
    param([string]$Message)
    $script:failures.Add($Message)
    Write-Host "  [FAIL] $Message" -ForegroundColor Red
}

# Something Windows may legitimately refuse or undo. Reported, but not counted as a failure.
function Write-Warn {
    param([string]$Message)
    $script:warnings.Add($Message)
    Write-Host "  [WARN] $Message" -ForegroundColor Yellow
}

function Write-Info {
    param([string]$Message)
    Write-Host "  [ -- ] $Message" -ForegroundColor DarkGray
}

# Asks a yes/no question. Accepts y, yes, n, no in any case. Enter selects the default.
# -StrictDefault replaces the default when the script runs with -Strict.
# Typing d takes the default for this question and for all remaining questions.
# -Force ignores -UseDefaults (used by -Restore, which must always ask).
function Read-YesNo {
    param(
        [string]$Question,
        [bool]$Default,
        $StrictDefault = $null,
        [switch]$Force
    )

    $effective = $Default
    if ($Strict -and ($null -ne $StrictDefault)) { $effective = [bool]$StrictDefault }

    if (-not $Force) {
        if ($UseDefaults -or $script:takeDefaults) { return $effective }
    }

    if ($effective) { $hint = 'Y/n' } else { $hint = 'y/N' }

    while ($true) {
        $answer = ([string](Read-Host "$Question [$hint]")).Trim().ToLowerInvariant()

        if ($answer -eq '') { return $effective }
        if ($script:answerYes -contains $answer) { return $true }
        if ($script:answerNo -contains $answer) { return $false }
        if (($script:answerD -contains $answer) -and (-not $Force)) {
            $script:takeDefaults = $true
            return $effective
        }

        Write-Host '    Type y or n (any case; the Greek letters on the same keys work too), Enter for the default, or d for the default on all remaining questions.' -ForegroundColor Yellow
    }
}


# =============================================================================
# Registry: machine settings, journal, per-user settings
# =============================================================================

# Records the current state of one registry value in the journal so that -Restore can put it back.
# Owner is '' for HKLM, a user SID, or DEFAULT for the Default profile.
# Rel is the path below the hive root (for example SOFTWARE\Policies\Microsoft\Windows\DataCollection).
function Save-RegistryState {
    param(
        [string]$Path,
        [string]$Name,
        [string]$Owner,
        [string]$Rel
    )

    if (-not $script:journalFile -or -not (Test-Path -LiteralPath (Split-Path -Parent $script:journalFile))) {
        throw 'Registry journal is not initialized; refusing registry mutation.'
    }

    $existed = $false
    $kind    = ''
    $text    = ''
    try {
        if (Test-Path -LiteralPath $Path -ErrorAction Stop) {
            $key = Get-Item -LiteralPath $Path -ErrorAction Stop
            if (@($key.GetValueNames()) -contains $Name) {
                $existed = $true
                $kind    = [string]$key.GetValueKind($Name)
                if ($kind -notin @('DWord', 'QWord', 'String', 'ExpandString', 'MultiString', 'Binary')) {
                    throw "Registry value '$Path\$Name' uses unsupported rollback type '$kind'; refusing to overwrite it."
                }
                $raw     = $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                if ($raw -is [byte[]]) {
                    $text = (($raw | ForEach-Object { $_.ToString('x2') }) -join '')
                } elseif ($raw -is [string[]]) {
                    $text = 'JSON:' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject @($raw) -Compress)))
                } else {
                    $text = [string]$raw
                }
            }
        }
    } catch {
        throw "Cannot snapshot registry value '$Path\$Name'; refusing mutation: $($_.Exception.Message)"
    }

    [pscustomobject]@{
        Owner   = $Owner
        Path    = $Rel
        Name    = $Name
        Existed = $existed
        Kind    = $kind
        Value   = $text
    } | Export-Csv -LiteralPath $script:journalFile -Append -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
}

# Writes one registry value and reads it back to prove it is there.
# Sets $script:lastRegistryOk so that callers can report on the result.
function Set-RegistryValue {
    param(
        [string]$Path,
        [string]$Name,
        $Value,
        [string]$Type = 'DWord',
        [string]$Owner = '',
        [string]$Rel = ''
    )

    $script:lastRegistryOk = $false
    if (($Rel -eq '') -and ($Path -like 'HKLM:\*')) { $Rel = $Path.Substring(6) }

    if ($DryRun) {
        $current = $null
        try { $current = (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name } catch { $current = $null }
        if (($null -ne $current) -and ("$current" -eq "$Value")) {
            Write-Info "already set: $Name = $Value in $Path"
        } else {
            Write-Info "would set $Name = $Value in $Path"
        }
        $script:lastRegistryOk = $true
        return
    }

    try {
        Save-RegistryState -Path $Path -Name $Name -Owner $Owner -Rel $Rel

        if (-not (Test-Path -LiteralPath $Path)) {
            New-Item -Path $Path -Force -ErrorAction Stop | Out-Null
        }
        New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Type -Force -ErrorAction Stop | Out-Null

        $actualKey = Get-Item -LiteralPath $Path -ErrorAction Stop
        $actualKind = [string]$actualKey.GetValueKind($Name)
        $actual = (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name
        if (($actualKind -eq $Type) -and ("$actual" -eq "$Value")) {
            $script:okCount++
            $script:lastRegistryOk = $true
        } else {
            Write-Fail "$Path\$Name is '$actual' (type $actualKind) but should be '$Value' (type $Type)"
        }
    } catch {
        Write-Fail "$Path\$Name : $($_.Exception.Message)"
    }
}

# Deletes one registry value (if it exists) and checks that it is gone.
function Remove-RegistryValue {
    param(
        [string]$Path,
        [string]$Name,
        [string]$Owner = '',
        [string]$Rel = ''
    )

    if (($Rel -eq '') -and ($Path -like 'HKLM:\*')) { $Rel = $Path.Substring(6) }

    try { $keyExists = Test-Path -LiteralPath $Path -ErrorAction Stop }
    catch { Write-Fail "cannot inspect registry key '$Path': $($_.Exception.Message)"; return }
    if (-not $keyExists) { return }
    try { $key = Get-Item -LiteralPath $Path -ErrorAction Stop }
    catch { Write-Fail "cannot read registry key '$Path': $($_.Exception.Message)"; return }
    if (@($key.GetValueNames()) -notcontains $Name) { return }

    if ($DryRun) {
        Write-Info "would delete value $Name in $Path"
        return
    }

    try {
        Save-RegistryState -Path $Path -Name $Name -Owner $Owner -Rel $Rel
        Remove-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop

        $after = Get-Item -LiteralPath $Path -ErrorAction Stop
        if (@($after.GetValueNames()) -contains $Name) {
            Write-Fail "$Path\$Name could not be deleted"
        } else {
            $script:okCount++
        }
    } catch {
        Write-Fail "$Path\$Name : $($_.Exception.Message)"
    }
}

# Deletes all values and all subkeys of one registry key, but keeps the key itself.
# Used for history lists (Run box, recent documents, ...). Not journaled: history cannot be restored.
function Clear-RegistryKey {
    param([string]$Path)

    try { $keyExists = Test-Path -LiteralPath $Path -ErrorAction Stop }
    catch { Write-Fail "cannot inspect registry key '$Path': $($_.Exception.Message)"; return }
    if (-not $keyExists) { return }
    if ($DryRun) {
        Write-Info "would clear $Path"
        return
    }

    try {
        $key = Get-Item -LiteralPath $Path -ErrorAction Stop
        foreach ($valueName in @($key.GetValueNames())) {
            if ($valueName -ne '') {
                Remove-ItemProperty -LiteralPath $Path -Name $valueName -ErrorAction Stop
            }
        }
        foreach ($child in @(Get-ChildItem -LiteralPath $Path -ErrorAction Stop)) {
            Remove-Item -LiteralPath $child.PSPath -Recurse -Force -ErrorAction Stop
        }
        $after = Get-Item -LiteralPath $Path -ErrorAction Stop
        $remainingValues = @($after.GetValueNames() | Where-Object { $_ -ne '' })
        $remainingKeys = @(Get-ChildItem -LiteralPath $Path -ErrorAction Stop)
        if (($remainingValues.Count -eq 0) -and ($remainingKeys.Count -eq 0)) {
            Write-Ok "cleared $Path (not journaled; this history cannot be restored)"
        } else {
            Write-Fail "$Path was only partly cleared: $($remainingValues.Count) value(s), $($remainingKeys.Count) subkey(s) remain"
        }
    } catch {
        Write-Fail "$Path : $($_.Exception.Message)"
    }
}


# -----------------------------------------------------------------------------
# Per-user settings. They are queued while the script runs and then applied to every
# user profile on the PC and to the Default profile (so new users inherit them).
# SubKey is the path below HKEY_CURRENT_USER, for example Software\Microsoft\Windows\...
# -----------------------------------------------------------------------------

function Add-UserValue {
    param(
        [string]$SubKey,
        [string]$Name,
        $Value,
        [string]$Type = 'DWord'
    )
    $script:userOps.Add(@{ Op = 'Set'; SubKey = $SubKey; Name = $Name; Value = $Value; Type = $Type })
}

function Add-UserDelete {
    param(
        [string]$SubKey,
        [string]$Name
    )
    $script:userOps.Add(@{ Op = 'Delete'; SubKey = $SubKey; Name = $Name; Value = $null; Type = '' })
}

function Add-UserClear {
    param([string]$SubKey)
    $script:userOps.Add(@{ Op = 'Clear'; SubKey = $SubKey; Name = ''; Value = $null; Type = '' })
}

# Sets every value of a key whose NAME matches a regular expression (used for SubscribedContent-*Enabled).
function Add-UserValueMatching {
    param(
        [string]$SubKey,
        [string]$NamePattern,
        $Value,
        [string]$Type = 'DWord'
    )
    $script:userOps.Add(@{ Op = 'SetMatching'; SubKey = $SubKey; Name = $NamePattern; Value = $Value; Type = $Type })
}

# Loads the registry of every user profile that is not logged in, plus the Default profile.
# Returns one object per hive: Owner (SID or DEFAULT), Label, Root (registry path), Folder, TempName.
function Open-UserHives {
    $found = New-Object System.Collections.Generic.List[object]
    $script:userHives = @()
    $script:userHiveInventoryComplete = $true
    $profileList = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'

    # These inventories are prerequisites for destructive per-user actions. Do not hide query errors.
    $loaded = @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction Stop |
        ForEach-Object { $_.PSChildName })

    $counter = 0
    foreach ($entry in @(Get-ChildItem -LiteralPath $profileList -ErrorAction Stop)) {
        $sid = $entry.PSChildName
        if ($sid -notmatch '^S-1-(5-21|12-1)-\d+-\d+-\d+-\d+$') { continue }   # local/Microsoft accounts and Entra ID accounts

        $info   = Get-ItemProperty -LiteralPath $entry.PSPath -ErrorAction Stop
        $folder = [Environment]::ExpandEnvironmentVariables([string]$info.ProfileImagePath)
        if ([string]::IsNullOrWhiteSpace($folder)) {
            $script:userHiveInventoryComplete = $false
            Write-Warn "Profile $sid has no readable ProfileImagePath; profile-dependent removals will be skipped."
            continue
        }
        $label = Split-Path -Leaf $folder

        if ($loaded -contains $sid) {
            $hiveRecord = [pscustomobject]@{
                Owner    = $sid
                Label    = $label
                Root     = "Registry::HKEY_USERS\$sid"
                Folder   = $folder
                TempName = ''
            }
            $found.Add($hiveRecord)
            $script:userHives += $hiveRecord
            continue
        }

        $hiveFile = Join-Path $folder 'NTUSER.DAT'
        if (-not (Test-Path -LiteralPath $hiveFile -PathType Leaf -ErrorAction Stop)) {
            $script:userHiveInventoryComplete = $false
            Write-Warn "Profile $label has no accessible NTUSER.DAT; profile-dependent removals will be skipped."
            continue
        }

        $tempName = "DeepDebloat_$counter"
        $counter++
        & reg.exe load "HKU\$tempName" $hiveFile 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) {
            $hiveRecord = [pscustomobject]@{
                Owner    = $sid
                Label    = $label
                Root     = "Registry::HKEY_USERS\$tempName"
                Folder   = $folder
                TempName = $tempName
            }
            $found.Add($hiveRecord)
            $script:userHives += $hiveRecord
        } else {
            $script:userHiveInventoryComplete = $false
            Write-Warn "The registry of user $label could not be loaded (reg.exe exit code $LASTEXITCODE). Per-user settings and profile-dependent removals were skipped."
        }
    }

    # The Default profile is the template for every new user.
    $defaultFolder = ''
    $listInfo = Get-ItemProperty -LiteralPath $profileList -ErrorAction Stop
    if ($listInfo -and $listInfo.Default) {
        $defaultFolder = [Environment]::ExpandEnvironmentVariables([string]$listInfo.Default)
    }
    if ($defaultFolder -eq '') { $defaultFolder = "$systemDrive\Users\Default" }

    $defaultHive = Join-Path $defaultFolder 'NTUSER.DAT'
    if (Test-Path -LiteralPath $defaultHive -ErrorAction Stop) {
        $tempName = "DeepDebloat_$counter"
        & reg.exe load "HKU\$tempName" $defaultHive 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) {
            $hiveRecord = [pscustomobject]@{
                Owner    = 'DEFAULT'
                Label    = 'Default profile (new users)'
                Root     = "Registry::HKEY_USERS\$tempName"
                Folder   = $defaultFolder
                TempName = $tempName
            }
            $found.Add($hiveRecord)
            $script:userHives += $hiveRecord
        } else {
            $script:userHiveInventoryComplete = $false
            Write-Warn "The Default profile registry could not be loaded (reg.exe exit code $LASTEXITCODE). New users will not inherit the per-user settings."
        }
    } else {
        Write-Info 'The Default profile has no NTUSER.DAT; new users will not inherit the per-user settings'
    }

    return $found.ToArray()
}

# Unloads the hives that Open-UserHives loaded.
function Close-UserHives {
    foreach ($hive in @($script:userHives)) {
        if ($hive.TempName -eq '') { continue }

        $done = $false
        for ($attempt = 1; ($attempt -le 6) -and (-not $done); $attempt++) {
            [gc]::Collect()
            [gc]::WaitForPendingFinalizers()
            & reg.exe unload "HKU\$($hive.TempName)" 2>&1 | Out-Null
            if ($LASTEXITCODE -eq 0) {
                $done = $true
            } else {
                Start-Sleep -Milliseconds 500
            }
        }
        if (-not $done) {
            Write-Warn "Could not unload the registry of $($hive.Label) (HKU\$($hive.TempName)). It is unloaded after a restart."
        }
    }
    $script:userHives = @()
}

# Applies all queued per-user operations to every opened hive, then empties the queue.
function Invoke-UserOperations {
    if ($script:userOps.Count -eq 0) { return }

    # PowerShell 5.1 can throw "Argument types do not match" when an object-typed
    # generic List is expanded through an array subexpression. Use the .NET array copy.
    $operations = $script:userOps.ToArray()
    $script:userOps.Clear()

    if (@($script:userHives).Count -eq 0) {
        Write-Warn 'No user profile could be opened, so the per-user settings were not applied.'
        return
    }

    foreach ($hive in @($script:userHives)) {
        if ($DryRun) {
            Write-Info "would apply $($operations.Count) per-user operations to $($hive.Label)"
            continue
        }

        $failuresBefore = $script:failures.Count
        foreach ($operation in $operations) {
            $target = $hive.Root + '\' + $operation.SubKey
            switch ($operation.Op) {
                'Set'    { Set-RegistryValue -Path $target -Name $operation.Name -Value $operation.Value -Type $operation.Type -Owner $hive.Owner -Rel $operation.SubKey }
                'Delete' { Remove-RegistryValue -Path $target -Name $operation.Name -Owner $hive.Owner -Rel $operation.SubKey }
                'Clear'  { Clear-RegistryKey -Path $target }
                'SetMatching' {
                    try {
                        $key = if (Test-Path -LiteralPath $target -ErrorAction Stop) { Get-Item -LiteralPath $target -ErrorAction Stop } else { $null }
                    } catch { Write-Fail "cannot inspect per-user registry key '$target': $($_.Exception.Message)"; continue }
                    if ($key) {
                        foreach ($valueName in @($key.GetValueNames() | Where-Object { $_ -match $operation.Name })) {
                            Set-RegistryValue -Path $target -Name $valueName -Value $operation.Value -Type $operation.Type -Owner $hive.Owner -Rel $operation.SubKey
                        }
                    }
                }
            }
        }
        if ($script:failures.Count -eq $failuresBefore) {
            Write-Ok "per-user settings applied and verified for $($hive.Label)"
        }
    }
}

# Names of the users whose Desktop, Documents, Pictures ... live inside OneDrive.
function Get-OneDriveRedirectedUsers {
    if (-not $script:userHiveInventoryComplete) {
        throw 'OneDrive cannot be safely uninstalled because one or more user profiles could not be fully inspected.'
    }
    $users = New-Object System.Collections.Generic.List[string]
    foreach ($hive in @($script:userHives)) {
        if ($hive.Owner -eq 'DEFAULT') { continue }

        $path    = $hive.Root + '\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
        $folders = Get-ItemProperty -LiteralPath $path -ErrorAction Stop

        $hits = @($folders.PSObject.Properties |
            Where-Object { ($_.Name -notlike 'PS*') -and ("$($_.Value)" -match 'OneDrive') })
        if ($hits.Count -gt 0) { $users.Add($hive.Label) }
    }
    return @($users)
}

# Folder of every real user profile (not the Default profile).
function Get-ProfileFolders {
    return @($script:userHives | Where-Object { $_.Owner -ne 'DEFAULT' } | ForEach-Object { $_.Folder })
}


# =============================================================================
# Services, scheduled tasks, firewall
# =============================================================================

# Journals the registry Start value of a service so that -Restore can put it back.
function Save-ServiceState {
    param([string]$Name)

    $path = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    $rel  = "SYSTEM\CurrentControlSet\Services\$Name"
    Save-RegistryState -Path $path -Name 'Start' -Owner '' -Rel $rel
    Save-RegistryState -Path $path -Name 'DelayedAutostart' -Owner '' -Rel $rel
}

# Windows PowerShell 5.1 does not reliably expose startup type on Get-Service objects.
# Win32_Service.StartMode is the supported source for service startup configuration.
function Get-ServiceConfiguration {
    param([string]$Name)
    if ($Name -notmatch '^[A-Za-z0-9_.-]+$') { throw "Invalid service name '$Name'." }
    $items = @(Get-CimInstance -ClassName Win32_Service -Filter "Name = '$Name'" -ErrorAction Stop)
    if ($items.Count -ne 1) { throw "Could not uniquely inventory service '$Name' through Win32_Service." }
    $startType = switch ([string]$items[0].StartMode) {
        'Auto'     { 'Automatic' }
        'Manual'   { 'Manual' }
        'Disabled' { 'Disabled' }
        'Boot'     { 'Boot' }
        'System'   { 'System' }
        default    { throw "Service '$Name' has unsupported startup mode '$($items[0].StartMode)'." }
    }
    return [pscustomobject]@{
        Name      = $Name
        StartType = $startType
        StartMode = [string]$items[0].StartMode
        State     = [string]$items[0].State
    }
}

# Stops a service and sets its start type to Disabled.
function Disable-WindowsService {
    param([string]$Name)

    try {
        $service = Get-Service -Name $Name -ErrorAction Stop
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoServiceFoundForGivenName*') {
            Write-Info "service $Name is not present on this Windows edition/build"
        } else {
            Write-Fail "service inventory for $Name failed: $($_.Exception.Message)"
        }
        return
    }
    if (-not $service) {
        Write-Info "service $Name does not exist on this PC"
        return
    }
    try { $serviceConfiguration = Get-ServiceConfiguration -Name $Name }
    catch { Write-Fail "service configuration inventory for $Name failed: $($_.Exception.Message)"; return }
    if ($service.Status -eq 'Paused') {
        Write-Warn "service $Name is Paused; it was not changed because its exact runtime state cannot be safely reconstructed."
        return
    }
    if ($serviceConfiguration.StartType -eq 'Disabled') {
        if ($service.Status -eq 'Stopped') {
            Write-Info "service $Name is already disabled and stopped"
        } else {
            $script:restartNeeded = $true
            Write-Warn "service $Name is disabled but still $($service.Status); it was not force-stopped and may require a restart to terminate."
        }
        return
    }

    $runningDependents = @($service.DependentServices | Where-Object { $_.Status -eq 'Running' })
    if ($runningDependents.Count -gt 0) {
        Write-Warn "service $Name was not disabled because dependent service(s) are running: $(@($runningDependents | ForEach-Object Name) -join ', ')"
        return
    }
    if ($DryRun) {
        Write-Info "would stop and disable service $Name (without force-stopping dependents)"
        return
    }

    $originalService = [pscustomobject]@{ StartType = $serviceConfiguration.StartType; Status = [string]$service.Status }
    $serviceMutationStarted = $false
    try {
        Save-ServiceState $Name
        $serviceMutationStarted = $true
        if ($service.Status -ne 'Stopped') {
            Stop-Service -Name $Name -ErrorAction Stop
            $service = Get-Service -Name $Name -ErrorAction Stop
            $service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(10))
        }

        Set-Service -Name $Name -StartupType Disabled -ErrorAction Stop
        $verified = Get-Service -Name $Name -ErrorAction Stop
        $verifiedConfiguration = Get-ServiceConfiguration -Name $Name
        if (($verifiedConfiguration.StartType -eq 'Disabled') -and ($verified.Status -eq 'Stopped')) {
            Write-Ok "service $Name disabled and stopped; both states verified"
        } else {
            throw "post-change state is startup='$($verifiedConfiguration.StartType)', status='$($verified.Status)'"
        }
    } catch {
        $failure = $_.Exception.Message
        if ($serviceMutationStarted) {
        try {
            $current = Get-Service -Name $Name -ErrorAction Stop
            $currentConfiguration = Get-ServiceConfiguration -Name $Name
            if ($currentConfiguration.StartType -ne $originalService.StartType) {
                Set-Service -Name $Name -StartupType $originalService.StartType -ErrorAction Stop
                $currentConfiguration = Get-ServiceConfiguration -Name $Name
                if ($currentConfiguration.StartType -ne $originalService.StartType) { throw 'original startup type did not verify during recovery' }
            }
            if (($originalService.Status -eq 'Running') -and ($current.Status -ne 'Running')) {
                Start-Service -Name $Name -ErrorAction Stop
                $current = Get-Service -Name $Name -ErrorAction Stop
                $current.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(15))
                if ((Get-Service -Name $Name -ErrorAction Stop).Status -ne 'Running') { throw 'original Running state did not verify during recovery' }
            }
            Write-Warn "service $Name was restored to its previous startup/runtime state after the failed disable attempt"
        } catch {
            Write-Fail "service $Name recovery after failed disable was incomplete: $($_.Exception.Message)"
        }
        }
        Write-Fail "service ${Name}: $failure; no registry fallback was attempted"
    }
}

# Per-user services (CDPUserSvc, OneSyncSvc, ...) are created from a template at every sign-in.
# The template is turned off in the registry; copies that run now stop at sign-out.
function Disable-UserServiceTemplate {
    param([string]$Name)

    $path = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    if (-not (Test-Path -LiteralPath $path)) {
        Write-Info "user service template $Name does not exist on this PC"
        return
    }
    if ($DryRun) {
        Write-Info "would disable user service template $Name"
        return
    }

    Set-RegistryValue -Path $path -Name 'Start' -Value 4
    if ($script:lastRegistryOk) {
        Write-Ok "user service template $Name disabled; existing instances remain until sign-out"
    }
}

function Get-AllTasks {
    if ($null -eq $script:allTasks -and -not $script:allTasksQueryFailed) {
        try {
            $script:allTasks = @(Get-ScheduledTask -ErrorAction Stop)
            if ($script:allTasks.Count -eq 0) { throw 'Scheduled-task inventory returned no tasks.' }
        } catch {
            $script:allTasksQueryFailed = $true
            Write-Fail "scheduled-task inventory failed; no tasks will be changed: $($_.Exception.Message)"
            $script:allTasks = @()
        }
    }
    return $script:allTasks
}

# Remembers a task that was enabled before this tool disabled it.
function Add-TaskJournal {
    param($Task)

    if (-not $script:backupFolder -or -not (Test-Path -LiteralPath $script:backupFolder)) {
        throw 'Task backup folder is unavailable; refusing to disable a scheduled task.'
    }
    [pscustomobject]@{ TaskPath = $Task.TaskPath; TaskName = $Task.TaskName } |
        Export-Csv -LiteralPath (Join-Path $script:backupFolder 'tasks-disabled.csv') -Append -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
}

# Disables named tasks in one exact task folder. Prefix patterns are narrowly restricted.
function Disable-ScheduledTaskPattern {
    param(
        [string]$Path,
        [string]$Name
    )

    if ([string]::IsNullOrWhiteSpace($Path) -or $Path -match '[*?]') {
        Write-Fail "refusing broad scheduled-task folder pattern '$Path'; use an exact task folder"
        return
    }
    if ([string]::IsNullOrWhiteSpace($Name) -or $Name -eq '*') {
        Write-Fail "refusing blanket scheduled-task name pattern '$Name'; use an exact name or a specific prefix"
        return
    }
    if (($Name -match '[*?]') -and ($Name -notmatch '^[A-Za-z0-9][A-Za-z0-9 _.-]{2,}\*$')) {
        Write-Fail "refusing broad scheduled-task name pattern '$Name'"
        return
    }

    $tasks = Get-AllTasks
    if ($script:allTasksQueryFailed) { return }
    $found = @($tasks | Where-Object { ($_.TaskPath -like $Path) -and ($_.TaskName -like $Name) })
    if ($found.Count -eq 0) {
        Write-Info "no task like $Path$Name on this PC"
        return
    }

    foreach ($cached in $found) {
        $full = "$($cached.TaskPath)$($cached.TaskName)"

        # The list of tasks was read earlier; look at the task again in case it changed or is gone.
        try { $task = Get-ScheduledTask -TaskPath $cached.TaskPath -TaskName $cached.TaskName -ErrorAction Stop }
        catch { Write-Fail "cannot re-read task ${full}: $($_.Exception.Message)"; continue }
        if (-not $task) {
            Write-Info "task $full no longer exists"
            continue
        }
        if ("$($task.State)" -eq 'Disabled') {
            Write-Info "task $full is already disabled"
            continue
        }
        if ($DryRun) {
            Write-Info "would disable task $full"
            continue
        }

        try {
            Add-TaskJournal $task
            Disable-ScheduledTask -TaskPath $task.TaskPath -TaskName $task.TaskName -ErrorAction Stop | Out-Null

            $now = Get-ScheduledTask -TaskPath $task.TaskPath -TaskName $task.TaskName -ErrorAction Stop
            if ("$($now.State)" -eq 'Disabled') {
                Write-Ok "task $full disabled"
            } else {
                Write-Fail "task $full is not disabled"
            }
        } catch {
            Write-Fail "task ${full}: $($_.Exception.Message)"
        }
    }
}

# Blocks outgoing traffic of a service or a program in the Windows firewall.
function Add-FirewallBlockRule {
    param([string]$DisplayName, [string]$Program, [string]$Service)
    if ($DryRun) { Write-Info "would add firewall rule: $DisplayName"; return }
    try {
        # Only replace rules owned by this utility, never a foreign rule with the same display name.
        $ownedRules = @(Get-NetFirewallRule -Group $firewallGroup -ErrorAction Stop | Where-Object { $_.DisplayName -eq $DisplayName })
        if ($ownedRules.Count -gt 0) { $ownedRules | Remove-NetFirewallRule -ErrorAction Stop }
        if ($Service) {
            New-NetFirewallRule -DisplayName $DisplayName -Group $firewallGroup -Direction Outbound -Action Block -Service $Service -ErrorAction Stop | Out-Null
        } else {
            New-NetFirewallRule -DisplayName $DisplayName -Group $firewallGroup -Direction Outbound -Action Block -Program $Program -ErrorAction Stop | Out-Null
        }
        $rules = @(Get-NetFirewallRule -Group $firewallGroup -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.DisplayName -eq $DisplayName })
        $valid = @($rules | Where-Object { ($_.Enabled -eq $true) -and ($_.Direction -eq 'Outbound') -and ($_.Action -eq 'Block') })
        $filterValid = $false
        if (($rules.Count -eq 1) -and ($Service)) {
            $serviceFilters = @($rules | Get-NetFirewallServiceFilter -ErrorAction Stop)
            $filterValid = ($serviceFilters.Count -eq 1) -and ($serviceFilters[0].Service -eq $Service)
        } elseif (($rules.Count -eq 1) -and ($Program)) {
            $applicationFilters = @($rules | Get-NetFirewallApplicationFilter -ErrorAction Stop)
            if ($applicationFilters.Count -eq 1) {
                $actualProgram = [Environment]::ExpandEnvironmentVariables([string]$applicationFilters[0].Program)
                $expectedProgram = [System.IO.Path]::GetFullPath($Program)
                try { $filterValid = ([System.IO.Path]::GetFullPath($actualProgram) -ieq $expectedProgram) } catch { $filterValid = $false }
            }
        }
        if (($rules.Count -eq 1) -and ($valid.Count -eq 1) -and $filterValid) {
            $filterType = 'program'
            if ($Service) { $filterType = 'service' }
            Write-Ok "firewall block rule and its $filterType filter verified: $DisplayName"
        } else {
            Write-Fail "firewall rule $DisplayName failed verification (rules: $($rules.Count), valid rule properties: $($valid.Count), target filter valid: $filterValid)"
        }
    } catch { Write-Fail "firewall rule ${DisplayName}: $($_.Exception.Message)" }
}

# Block rules only work while the firewall profile is on.
function Test-FirewallProfiles {
    try {
        $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)
        $off = @($profiles | Where-Object { "$($_.Enabled)" -ne 'True' } | ForEach-Object { $_.Name })
        if ($off.Count -gt 0) {
            Write-Warn "Windows Firewall is off for: $($off -join ', '). The block rules do nothing for those profiles."
        } elseif ($profiles.Count -eq 0) {
            Write-Fail 'Windows Firewall returned no profiles; firewall rule effectiveness could not be verified.'
        }
    } catch {
        Write-Fail "Could not inspect Windows Firewall profiles: $($_.Exception.Message)"
    }
}


# =============================================================================
# Store apps, Windows capabilities, optional features
# =============================================================================

function Test-StoreAppPresent {
    param([string]$Name)

    $installed   = @($script:installedApps   | Where-Object { $_.Name -eq $Name })
    $provisioned = @($script:provisionedApps | Where-Object { $_.DisplayName -eq $Name })
    return (($installed.Count + $provisioned.Count) -gt 0)
}

# Names of all apps that exist on this PC: installed for some user, or provisioned for new users.
function Get-AllAppNames {
    $names = @($script:installedApps | ForEach-Object { $_.Name }) +
             @($script:provisionedApps | ForEach-Object { $_.DisplayName })
    return @($names | Where-Object { $_ } | Select-Object -Unique)
}

# Writes the full names of the packages that are about to be removed, so you know what to reinstall.
function Save-AppJournal {
    param($Installed, $Provisioned)

    if (-not $script:backupFolder -or -not (Test-Path -LiteralPath $script:backupFolder)) {
        throw 'App removal journal is unavailable; refusing package removal.'
    }
    $file = Join-Path $script:backupFolder 'removed-apps.txt'
    foreach ($package in @($Installed))   { Add-Content -LiteralPath $file -Value "installed    $($package.PackageFullName)" -ErrorAction Stop }
    foreach ($package in @($Provisioned)) { Add-Content -LiteralPath $file -Value "provisioned  $($package.PackageName)" -ErrorAction Stop }
}

# Removes an app for all users and from the Windows image (so new users do not get it).
# Windows-reported NonRemovable metadata is respected; other removal errors remain failures.
function Remove-StoreApp {
    param([string]$Name)

    $installed   = @($script:installedApps   | Where-Object { $_.Name -eq $Name })
    $provisioned = @($script:provisionedApps | Where-Object { $_.DisplayName -eq $Name })

    if (($installed.Count + $provisioned.Count) -eq 0) {
        Write-Info "$Name is not installed"
        return
    }
    $nonRemovable = @($installed | Where-Object { $_.NonRemovable -eq $true })
    if ($nonRemovable.Count -gt 0) {
        $script:softApps[$Name] = $true
        Write-Warn "$Name includes package(s) marked NonRemovable by Windows; all copies and provisioning for this app will be left in place"
        return
    }
    if ($DryRun) {
        Write-Info "would remove $Name"
        return
    }

    Write-Info "removing $Name ..."
    $script:attemptedApps.Add($Name)
    Save-AppJournal -Installed $installed -Provisioned $provisioned

    foreach ($package in $installed) {
        try {
            Remove-AppxPackage -Package $package.PackageFullName -AllUsers -ErrorAction Stop
        } catch {
            $text = ($_.Exception.Message -replace '\s+', ' ').Trim()
            Write-Fail "$Name (installed copy): $text"
        }
    }

    foreach ($package in $provisioned) {
        try {
            $provisionedResult = Remove-AppxProvisionedPackage -Online -PackageName $package.PackageName -ErrorAction Stop
            if ($provisionedResult.RestartNeeded) { $script:restartNeeded = $true }
        } catch {
            $text = ($_.Exception.Message -replace '\s+', ' ').Trim()
            Write-Fail "$Name (Windows image copy): $text"
        }
    }
}

# Looks again, after the removals, to see whether the packages are really gone.
function Confirm-AppsRemoved {
    if ($script:attemptedApps.Count -eq 0) { return }

    try {
        $nowInstalled = @(Get-AppxPackage -AllUsers -ErrorAction Stop)
        $nowProvisioned = @(Get-AppxProvisionedPackage -Online -ErrorAction Stop)
    } catch {
        Write-Fail "AppX verification failed; removal cannot be confirmed: $($_.Exception.Message)"
        return
    }

    foreach ($name in $script:attemptedApps) {
        $stillInstalled   = @($nowInstalled   | Where-Object { $_.Name -eq $name })
        $stillProvisioned = @($nowProvisioned | Where-Object { $_.DisplayName -eq $name })

        if (($stillInstalled.Count + $stillProvisioned.Count) -eq 0) {
            Write-Ok "$name removed"
        } elseif ($script:softApps.ContainsKey($name)) {
            Write-Warn "$name is still there. Windows protects it on this build."
        } else {
            Write-Fail "$name is still there after removal"
        }
    }
}

# Removes installed Windows capabilities whose name matches a -like pattern.
function Remove-WindowsCapabilityByPattern {
    param([string]$Pattern)
    if ($null -eq $script:capabilities -and -not $script:capabilitiesQueryFailed) {
        Write-Info 'reading the list of Windows capabilities (this can take a minute) ...'
        try {
            $script:capabilities = @(Get-WindowsCapability -Online -ErrorAction Stop)
            if ($script:capabilities.Count -eq 0) { throw 'DISM returned an empty capability inventory.' }
        } catch {
            $script:capabilitiesQueryFailed = $true
            Write-Fail "Could not inventory Windows capabilities; none will be removed: $($_.Exception.Message)"
            return
        }
    }
    if ($script:capabilitiesQueryFailed) { return }
    $hits = @($script:capabilities | Where-Object { ($_.Name -like $Pattern) -and ("$($_.State)" -eq 'Installed') })
    if ($hits.Count -eq 0) { Write-Info "no installed capability matches $Pattern"; return }
    foreach ($capability in $hits) {
        if ($DryRun) { Write-Info "would remove capability $($capability.Name)"; continue }
        try {
            if (-not $script:backupFolder) { throw 'Feature restore journal is unavailable; refusing capability removal.' }
            Add-Content -LiteralPath (Join-Path $script:backupFolder 'features-removed.txt') -Value "capability:$($capability.Name)" -ErrorAction Stop
            $removeResult = Remove-WindowsCapability -Online -Name $capability.Name -ErrorAction Stop
            if ($removeResult.RestartNeeded) { $script:restartNeeded = $true }
            $after = Get-WindowsCapability -Online -Name $capability.Name -ErrorAction Stop
            if ("$($after.State)" -eq 'NotPresent') {
                if ($removeResult.RestartNeeded) { Write-Warn "capability $($capability.Name) is absent from the current inventory; DISM also requires a restart" }
                else { Write-Ok "capability $($capability.Name) removed and verified" }
            } elseif ("$($after.State)" -eq 'Installed') {
                Write-Fail "capability $($capability.Name) is still installed"
            } else {
                Write-Warn "capability $($capability.Name) is in state '$($after.State)'; restart may be required"
                $script:restartNeeded = $true
            }
        } catch { Write-Fail "capability $($capability.Name): $($_.Exception.Message)" }
    }
}

# Turns off one Windows optional feature and checks the result.
# DisablePending means the feature goes away at the next restart; that counts as success.
function Disable-OptionalFeatureChecked {
    param([string]$Name)
    if ($null -eq $script:optionalFeatures -and -not $script:optionalFeatureQueryFailed) {
        try {
            $script:optionalFeatures = @(Get-WindowsOptionalFeature -Online -ErrorAction Stop)
            if ($script:optionalFeatures.Count -eq 0) { throw 'DISM returned an empty optional-feature inventory.' }
        } catch {
            $script:optionalFeatureQueryFailed = $true
            Write-Fail "Could not inventory Windows optional features; no feature will be changed: $($_.Exception.Message)"
            return
        }
    }
    if ($script:optionalFeatureQueryFailed) { return }
    $state = @($script:optionalFeatures | Where-Object { $_.FeatureName -eq $Name }) | Select-Object -First 1
    if (-not $state) { Write-Info "optional feature $Name is not available in this Windows image"; return }
    if ("$($state.State)" -eq 'DisablePending') {
        $script:restartNeeded = $true
        Write-Warn "feature $Name is already pending disable until restart"
        return
    }
    if (("$($state.State)" -eq 'Disabled') -or ("$($state.State)" -eq 'DisabledWithPayloadRemoved')) {
        Write-Info "feature $Name is already off"
        return
    }
    if ($DryRun) { Write-Info "would turn off feature $Name"; return }
    try {
        if (-not $script:backupFolder) { throw 'Feature restore journal is unavailable; refusing optional-feature disable.' }
        Add-Content -LiteralPath (Join-Path $script:backupFolder 'features-removed.txt') -Value "feature:$Name" -ErrorAction Stop
        $disableResult = Disable-WindowsOptionalFeature -Online -FeatureName $Name -NoRestart -ErrorAction Stop
        if ($disableResult.RestartNeeded) { $script:restartNeeded = $true }
        $after = (Get-WindowsOptionalFeature -Online -FeatureName $Name -ErrorAction Stop).State
        if ("$after" -like 'Disabled*') {
            if ($disableResult.RestartNeeded) { Write-Warn "feature $Name is disabled in inventory; DISM also requires a restart" }
            else { Write-Ok "feature $Name turned off and verified" }
        }
        elseif ("$after" -eq 'DisablePending') { Write-Warn "feature $Name is pending disable until restart"; $script:restartNeeded = $true }
        else { Write-Fail "feature $Name is in state '$after' after disable request"; return }
    } catch { Write-Fail "feature ${Name}: $($_.Exception.Message)" }
}


# =============================================================================
# Files and folders
# =============================================================================

# Safety net for every delete helper: refuses drive roots, system folders and whole user profiles.
function Test-SafeDeletePath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    try { $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\') } catch { return $false }
    if ($full -notmatch '^[A-Za-z]:\\') { return $false }
    $relative = $full.Substring(3).ToLowerInvariant()
    if ($relative -eq '') { return $false }

    $blockedExact = @('windows', 'users', 'programdata')
    if ($blockedExact -contains $relative) { return $false }
    $blockedTrees = @(
        'windows\system32', 'windows\syswow64', 'windows\winsxs', 'windows\servicing',
        'program files', 'program files (x86)', 'documents and settings',
        'system volume information', 'recovery', 'boot', 'efi'
    )
    foreach ($blocked in $blockedTrees) {
        if (($relative -eq $blocked) -or $relative.StartsWith($blocked + '\')) { return $false }
    }
    if ($relative -match '^users\\[^\\]+$') { return $false }

    # Do not follow a junction/symlink in any parent component. A leaf reparse point
    # may be removed as a link by Remove-PathSafely; its target is not entered.
    $parent = Split-Path -LiteralPath $full -Parent
    while ($parent -and ($parent -match '^[A-Za-z]:\\')) {
        try {
            if (Test-Path -LiteralPath $parent -ErrorAction Stop) {
                $ancestor = Get-Item -LiteralPath $parent -Force -ErrorAction Stop
                if (([int]$ancestor.Attributes -band 0x400) -ne 0) { return $false }
            }
        } catch { return $false }
        $next = Split-Path -LiteralPath $parent -Parent
        if ($next -eq $parent) { break }
        $parent = $next
    }
    return $true
}

# Deletes a file or folder. Junctions and symbolic links are removed as links; their target is never entered.
function Remove-PathSafely {
    param([string]$Path)
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    } catch {
        Write-Fail "cannot inspect '$Path' before deletion: $($_.Exception.Message)"
        return
    }
    try {
        if (-not $item.PSIsContainer) {
            Remove-Item -LiteralPath $Path -Force -ErrorAction Stop
        } elseif (([int]$item.Attributes -band 0x400) -ne 0) {
            # Remove the reparse point itself; do not recurse into its target.
            Remove-Item -LiteralPath $Path -Force -ErrorAction Stop
        } else {
            # Recurse explicitly so nested junctions/symlinks are inspected and removed as links.
            $children = @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop)
            foreach ($child in $children) { Remove-PathSafely -Path $child.FullName }
            [System.IO.Directory]::Delete($Path, $false)
        }
    } catch {
        Write-Fail "cannot delete '$Path': $($_.Exception.Message)"
        return
    }
    try {
        if (Test-Path -LiteralPath $Path -ErrorAction Stop) {
            Write-Fail "'$Path' still exists after the deletion attempt"
        } else {
            Write-Ok "deleted $Path"
        }
    } catch { Write-Fail "cannot verify deletion of '$Path': $($_.Exception.Message)" }
}

# Empties a folder but keeps the folder itself. Files that are in use are left alone.
function Clear-FolderContents {
    param([string]$Path, [switch]$Quiet)
    if (-not (Test-SafeDeletePath $Path)) {
        Write-Warn "refusing unsafe or protected path '$Path'"
        return
    }
    try { $exists = Test-Path -LiteralPath $Path -ErrorAction Stop }
    catch { Write-Fail "cannot inspect folder '$Path': $($_.Exception.Message)"; return }
    if (-not $exists) {
        if (-not $Quiet) { Write-Info "$Path does not exist" }
        return
    }
    try {
        $targetItem = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if (([int]$targetItem.Attributes -band 0x400) -ne 0) {
            Write-Warn "refusing to clear reparse-point directory '$Path'; its target is not traversed"
            return
        }
    } catch { Write-Fail "cannot inspect directory attributes for '$Path': $($_.Exception.Message)"; return }
    try { $children = @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop) }
    catch { Write-Fail "cannot enumerate folder '$Path': $($_.Exception.Message)"; return }
    if ($children.Count -eq 0) {
        if (-not $Quiet) { Write-Info "$Path is already empty" }
        return
    }
    if ($DryRun) { Write-Info "would empty $Path ($($children.Count) items)"; return }

    foreach ($child in $children) { Remove-PathSafely -Path $child.FullName }
    try { $left = @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop) }
    catch { Write-Fail "cannot verify folder '$Path' after cleanup: $($_.Exception.Message)"; return }
    if ($left.Count -eq 0) { Write-Ok "emptied $Path" }
    else { Write-Warn "cleanup incomplete for ${Path}: $($left.Count) item(s) remain" }
}

# Deletes the files of one folder that match a filter (for example thumbcache_*.db).
function Remove-FilesByPattern {
    param([string]$Folder, [string]$Filter)
    if (-not (Test-SafeDeletePath $Folder)) { Write-Warn "refusing unsafe or protected path '$Folder'"; return }
    try { $exists = Test-Path -LiteralPath $Folder -ErrorAction Stop }
    catch { Write-Fail "cannot inspect '$Folder': $($_.Exception.Message)"; return }
    if (-not $exists) { return }
    try {
        $targetItem = Get-Item -LiteralPath $Folder -Force -ErrorAction Stop
        if (([int]$targetItem.Attributes -band 0x400) -ne 0) {
            Write-Warn "refusing to enumerate reparse-point directory '$Folder'; its target is not traversed"
            return
        }
    } catch { Write-Fail "cannot inspect directory attributes for '$Folder': $($_.Exception.Message)"; return }
    try { $files = @(Get-ChildItem -LiteralPath $Folder -Filter $Filter -Force -File -ErrorAction Stop) }
    catch { Write-Fail "cannot enumerate '$Folder' for '$Filter': $($_.Exception.Message)"; return }
    if ($files.Count -eq 0) { return }
    if ($DryRun) { Write-Info "would delete $($files.Count) file(s) $Filter in $Folder"; return }
    foreach ($file in $files) {
        try { Remove-Item -LiteralPath $file.FullName -Force -ErrorAction Stop }
        catch { Write-Fail "cannot delete '$($file.FullName)': $($_.Exception.Message)" }
    }
    try { $left = @(Get-ChildItem -LiteralPath $Folder -Filter $Filter -Force -File -ErrorAction Stop) }
    catch { Write-Fail "cannot verify '$Filter' in '$Folder': $($_.Exception.Message)"; return }
    if ($left.Count -eq 0) { Write-Ok "deleted $($files.Count) file(s) $Filter in $Folder" }
    else { Write-Warn "cleanup incomplete for ${Folder}: $($left.Count) file(s) matching $Filter remain" }
}

# Servicing-managed folders are never force-deleted or taken over by this utility.
function Remove-LockedFolder {
    param([string]$Path)
    if (-not (Test-SafeDeletePath $Path)) { Write-Warn "refusing protected or unsafe path: $Path"; return }
    try { $exists = Test-Path -LiteralPath $Path -ErrorAction Stop }
    catch { Write-Fail "cannot inspect servicing-managed folder '$Path': $($_.Exception.Message)"; return }
    if ($exists) { Write-Warn "not deleting servicing-managed folder '$Path'; use supported Windows cleanup" }
    else { Write-Info "$Path does not exist" }
}
function Remove-LockedFile {
    param([string]$Path)
    if (-not (Test-SafeDeletePath $Path)) { Write-Warn "refusing protected or unsafe file: $Path"; return }
    try { $exists = Test-Path -LiteralPath $Path -ErrorAction Stop }
    catch { Write-Fail "cannot inspect protected file '$Path': $($_.Exception.Message)"; return }
    if ($exists) { Write-Warn "not taking ownership or changing ACLs for '$Path'; file preserved" }
}

# Empties a folder inside every user profile, for example AppData\Local\Temp.
function Clear-ProfileFolder {
    param([string]$Relative)

    foreach ($folder in @(Get-ProfileFolders)) {
        Clear-FolderContents -Path (Join-Path $folder $Relative) -Quiet
    }
}

# Deletes a whole folder inside every user profile, for example AppData\Local\CoreAIPlatform.00.
function Remove-ProfileFolder {
    param([string]$Relative)

    foreach ($folder in @(Get-ProfileFolders)) {
        $target = Join-Path $folder $Relative
        if (-not (Test-SafeDeletePath $target)) { continue }
        try { $targetExists = Test-Path -LiteralPath $target -ErrorAction Stop }
        catch { Write-Fail "cannot inspect profile folder '$target': $($_.Exception.Message)"; continue }
        if (-not $targetExists) { continue }

        if ($DryRun) {
            Write-Info "would delete $target"
            continue
        }

        Remove-PathSafely -Path $target
        try {
            if (Test-Path -LiteralPath $target -ErrorAction Stop) { Write-Warn "$target still exists after deletion attempt" }
            else { Write-Ok "deleted $target and verified absence" }
        } catch { Write-Fail "cannot verify '$target': $($_.Exception.Message)" }
    }
}

# Deletes files that match a filter inside a folder of every user profile.
function Remove-ProfileFiles {
    param(
        [string]$Relative,
        [string]$Filter
    )

    foreach ($folder in @(Get-ProfileFolders)) {
        Remove-FilesByPattern -Folder (Join-Path $folder $Relative) -Filter $Filter
    }
}


# =============================================================================
# Programs: OneDrive, Edge, Office
# =============================================================================

function Remove-OneDrive {
    # Desktop, Documents or Pictures may live inside OneDrive. Uninstalling would then hide your files.
    try { $redirected = @(Get-OneDriveRedirectedUsers) }
    catch { Write-Fail "OneDrive was NOT removed because user-folder redirection could not be verified: $($_.Exception.Message)"; return }
    if ($redirected.Count -gt 0) {
        Write-Fail "OneDrive was NOT removed: Desktop, Documents or Pictures of $($redirected -join ', ') are stored in OneDrive. Move them back first."
        return
    }
    if ($DryRun) {
        Write-Info 'would uninstall OneDrive and stop it from coming back'
        return
    }

    try {
        $runningOneDrive = @(Get-Process -Name OneDrive -ErrorAction Stop)
    } catch {
        Write-Fail "Could not inspect the OneDrive process state; refusing to uninstall: $($_.Exception.Message)"
        return
    }
    if ($runningOneDrive.Count -gt 0) {
        Write-Fail 'OneDrive is still running. Wait for sync to finish, quit OneDrive from its notification-area menu, then run the removal again.'
        return
    }

    $setup = Join-Path $env:SystemRoot 'System32\OneDriveSetup.exe'
    if (-not (Test-Path -LiteralPath $setup -ErrorAction Stop)) {
        $setup = Join-Path $env:SystemRoot 'SysWOW64\OneDriveSetup.exe'
    }
    if (-not (Test-Path -LiteralPath $setup -ErrorAction Stop)) {
        Write-Fail 'OneDriveSetup.exe was not found'
        return
    }

    try {
        $setupProcess = Start-Process -FilePath $setup -ArgumentList '/uninstall' -Wait -PassThru -ErrorAction Stop
        if ($setupProcess.ExitCode -notin @(0, 3010)) { throw "OneDrive setup exited with code $($setupProcess.ExitCode)." }
        if ($setupProcess.ExitCode -eq 3010) {
            $script:restartNeeded = $true
            Write-Warn 'OneDrive uninstall is pending restart; skipping the second uninstaller and post-reboot verification.'
            return
        }

        # A per-machine installation has its own uninstaller inside Program Files.
        $machineRoot = "$env:ProgramFiles\Microsoft OneDrive"
        $machineSetup = @()
        if (Test-Path -LiteralPath $machineRoot -ErrorAction Stop) {
            $machineSetup = @(Get-ChildItem -LiteralPath $machineRoot -Filter 'OneDriveSetup.exe' -Recurse -File -ErrorAction Stop |
                Select-Object -First 1)
        }
        if ($machineSetup) {
            $machineProcess = Start-Process -FilePath $machineSetup.FullName -ArgumentList '/uninstall /allusers' -Wait -PassThru -ErrorAction Stop
            if ($machineProcess.ExitCode -notin @(0, 3010)) { throw "Per-machine OneDrive setup exited with code $($machineProcess.ExitCode)." }
            if ($machineProcess.ExitCode -eq 3010) {
                $script:restartNeeded = $true
                Write-Warn 'Per-machine OneDrive uninstall is pending restart; post-reboot removal is not yet verified.'
                return
            }
        }
    } catch {
        Write-Fail "OneDrive uninstall: $($_.Exception.Message)"
        return
    }

    $leftovers = @(
        "$env:LOCALAPPDATA\Microsoft\OneDrive\OneDrive.exe",
        "$env:ProgramFiles\Microsoft OneDrive\OneDrive.exe"
    ) | Where-Object { Test-Path -LiteralPath $_ -ErrorAction Stop }

    if (@($leftovers).Count -gt 0) {
        Write-Fail "OneDrive is still installed: $(@($leftovers) -join ', ')"
        return
    }
    # The uninstaller only works for the account that runs it. Other accounts keep their own copy.
    $otherCopies = @()
    foreach ($profileFolder in @(Get-ProfileFolders)) {
        $otherCopy = Join-Path $profileFolder 'AppData\Local\Microsoft\OneDrive\OneDrive.exe'
        if ((Test-Path -LiteralPath $otherCopy -ErrorAction Stop) -and
            ([System.IO.Path]::GetFullPath($profileFolder) -ne [System.IO.Path]::GetFullPath($env:USERPROFILE))) {
            $otherCopies += $profileFolder
        }
    }
    if ($otherCopies.Count -gt 0) {
        Write-Warn 'OneDrive was removed for the current account, but remains installed in other profiles:'
        foreach ($profileFolder in $otherCopies) { Write-Warn "  $(Split-Path -Leaf $profileFolder)" }
        Write-Warn 'System-wide OneDrive blocking and shared startup/task changes were skipped to avoid affecting those users.'
        return
    }
    Write-Ok 'OneDrive removed for the current account; current and other-profile install locations verified'

    # Stop it from coming back: policy, the first-sign-in installer of every profile, scheduled tasks.
    Set-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OneDrive' -Name 'DisableFileSyncNGSC' -Value 1
    Add-UserDelete -SubKey 'Software\Microsoft\Windows\CurrentVersion\Run' -Name 'OneDriveSetup'
    Add-UserDelete -SubKey 'Software\Microsoft\Windows\CurrentVersion\Run' -Name 'OneDrive'
    Disable-ScheduledTaskPattern -Path '\' -Name 'OneDrive*'

    foreach ($folder in @("$env:ProgramData\Microsoft OneDrive", "$env:ProgramFiles\Microsoft OneDrive")) {
        if (Test-Path -LiteralPath $folder -ErrorAction Stop) { Remove-LockedFolder -Path $folder }
    }

    # Leftover program folders are deleted only for profiles where OneDrive is really gone.
    foreach ($profileFolder in @(Get-ProfileFolders)) {
        $programFolder = Join-Path $profileFolder 'AppData\Local\Microsoft\OneDrive'
        if (-not (Test-SafeDeletePath $programFolder)) {
            Write-Warn "refusing unsafe OneDrive application path '$programFolder'"
            continue
        }
        if (-not (Test-Path -LiteralPath $programFolder -ErrorAction Stop)) { continue }
        if (Test-Path -LiteralPath (Join-Path $programFolder 'OneDrive.exe') -PathType Leaf -ErrorAction Stop) { continue }

        Remove-PathSafely -Path $programFolder
        if (Test-Path -LiteralPath $programFolder -ErrorAction Stop) {
            Write-Warn "$programFolder is still present after cleanup; deletion was incomplete"
        } else {
            Write-Ok "deleted $programFolder"
        }
    }

    # OneDrive is a user-data sync root, not an application directory. Never delete it automatically.
    foreach ($profileFolder in @(Get-ProfileFolders)) {
        $oneDriveFolder = Join-Path $profileFolder 'OneDrive'
        if (Test-Path -LiteralPath $oneDriveFolder -ErrorAction Stop) {
            Write-Info "preserved user data folder $oneDriveFolder"
        }
    }
}

# Names of web browsers other than Edge that are registered on this PC (all users).
function Get-OtherBrowsers {
    $names = New-Object System.Collections.Generic.List[string]

    $locations = @(
        'HKLM:\SOFTWARE\Clients\StartMenuInternet',
        'HKLM:\SOFTWARE\WOW6432Node\Clients\StartMenuInternet'
    )
    foreach ($hive in @($script:userHives)) {
        if ($hive.Owner -ne 'DEFAULT') {
            $locations += ($hive.Root + '\Software\Clients\StartMenuInternet')
        }
    }

    foreach ($location in $locations) {
        if (-not (Test-Path -LiteralPath $location -ErrorAction Stop)) { continue }
        foreach ($entry in @(Get-ChildItem -LiteralPath $location -ErrorAction Stop)) {
            if ($entry.PSChildName -match 'Edge|IEXPLORE') { continue }
            $commandKey = Join-Path $entry.PSPath 'shell\open\command'
            try {
                $command = [string](Get-Item -LiteralPath $commandKey -ErrorAction Stop).GetValue('')
                $command = [Environment]::ExpandEnvironmentVariables($command)
                if ($command -match '^\s*"([^"]+)"') {
                    $browserExe = $matches[1]
                } else {
                    # Accept an unquoted command only when its first token is an actual executable path.
                    $browserExe = ($command -split '\s+', 2)[0]
                }
                if (-not [string]::IsNullOrWhiteSpace($browserExe) -and
                    (Test-Path -LiteralPath $browserExe -PathType Leaf -ErrorAction Stop)) {
                    $names.Add($entry.PSChildName)
                }
            } catch {
                # Missing/inaccessible registration or executable is not proof of an alternative browser.
                continue
            }
        }
    }
    return @($names | Select-Object -Unique)
}

function Remove-Edge {

    # Never remove the only browser. Portable browsers (Tor Browser, Mullvad Browser) are not registered
    # with Windows, so they do not count: install one properly, or keep Edge.
    $otherBrowsers = @(Get-OtherBrowsers)
    if ($otherBrowsers.Count -eq 0) {
        Write-Fail 'Edge was NOT removed: no other registered web browser was found. Install one first.'
        return
    }
    if ($DryRun) {
        Write-Info "would uninstall Microsoft Edge (other browser found: $($otherBrowsers -join ', '))"
        return
    }

    $uninstallKey = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Microsoft Edge'
    if (-not (Test-Path -LiteralPath $uninstallKey -ErrorAction Stop)) {
        Write-Info 'Microsoft Edge has no uninstall entry'
        return
    }
    $entry = Get-ItemProperty -LiteralPath $uninstallKey -ErrorAction Stop
    if (-not $entry.UninstallString) {
        Write-Info 'Microsoft Edge has no uninstall entry'
        return
    }

    $edgeCandidates = New-Object System.Collections.Generic.List[string]
    foreach ($root in @($programFilesX86, $env:ProgramFiles)) {
        if (-not [string]::IsNullOrWhiteSpace($root)) {
            $edgeCandidates.Add((Join-Path $root 'Microsoft\Edge\Application\msedge.exe'))
        }
    }
    if ($entry.InstallLocation) {
        $installLocation = [Environment]::ExpandEnvironmentVariables([string]$entry.InstallLocation)
        $edgeCandidates.Add((Join-Path $installLocation 'msedge.exe'))
        $edgeCandidates.Add((Join-Path $installLocation 'Application\msedge.exe'))
    }
    $edgeMatches = @($edgeCandidates | Select-Object -Unique | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf -ErrorAction Stop })
    if ($edgeMatches.Count -eq 0) {
        Write-Fail 'Edge was NOT uninstalled: its actual installation path could not be identified reliably from the uninstall registration and standard program locations.'
        return
    }
    $edgeExe = $edgeMatches[0]

    try {
        $runningEdge = @(Get-Process -Name msedge -ErrorAction Stop)
    } catch {
        Write-Fail "Could not inspect Edge process state; refusing to uninstall: $($_.Exception.Message)"
        return
    }
    if ($runningEdge.Count -gt 0) {
        Write-Fail 'Microsoft Edge is still running. Save your work, close every Edge window, then run the removal again.'
        return
    }

    try {
        # The command looks like:  "C:\...\setup.exe" --uninstall --msedge --system-level --verbose-logging
        $parts = $entry.UninstallString -split '"', 3
        if ($parts.Count -lt 3 -or [string]::IsNullOrWhiteSpace($parts[1])) { throw 'Edge uninstall command could not be parsed safely.' }
        $setupExe = $parts[1]
        if (-not (Test-Path -LiteralPath $setupExe -PathType Leaf -ErrorAction Stop)) { throw "Edge setup executable was not found: $setupExe" }
        $setupArguments = $parts[2].Trim() + ' --force-uninstall'
        $edgeProcess = Start-Process -FilePath $setupExe -ArgumentList $setupArguments -Wait -PassThru -ErrorAction Stop
        if ($edgeProcess.ExitCode -notin @(0, 3010)) { throw "Edge setup exited with code $($edgeProcess.ExitCode)." }
        if ($edgeProcess.ExitCode -eq 3010) {
            $script:restartNeeded = $true
            Write-Warn 'Edge uninstall is pending restart; post-reboot removal is not yet verified.'
            return
        }
    } catch {
        Write-Fail "Edge uninstall: $($_.Exception.Message)"
        return
    }

    $remainingEdge = @($edgeMatches | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf -ErrorAction Stop })
    if ($remainingEdge.Count -gt 0) {
        Write-Fail "Edge is still installed at: $($remainingEdge -join ', '). Windows may block its removal on this device."
        return
    }

    Write-Ok 'Edge removed (the WebView2 runtime and its updater stay on purpose; other apps need them)'

    # Keep Windows and the Edge updater from installing Edge again. Only Edge Stable is blocked;
    # the WebView2 runtime keeps updating.
    Set-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\EdgeUpdate' -Name 'Install{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}' -Value 0
}

function Get-OfficeUninstallEntries {
    $roots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
    )
    $entries = New-Object System.Collections.Generic.List[object]
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root -ErrorAction Stop)) { continue }
        foreach ($key in @(Get-ChildItem -LiteralPath $root -ErrorAction Stop)) {
            $entry = Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction Stop
            if ($entry.UninstallString -like '*OfficeClickToRun.exe*') { $entries.Add($entry) }
        }
    }
    return $entries.ToArray()
}

function Remove-Office {
    $officeRestartPending = $false
    if ($DryRun) {
        Write-Info 'would uninstall Microsoft Office'
        return
    }

    $initialEntries = @(Get-OfficeUninstallEntries)
    if ($initialEntries.Count -eq 0) {
        Write-Info 'Office Click-to-Run installation was not found; nothing to remove.'
        return
    }
    [void](Read-Host 'Save your work and close Word, Excel, PowerPoint, Outlook and other Office apps, then press Enter')
    try {
        $officeProcessNames = @('WINWORD', 'EXCEL', 'POWERPNT', 'OUTLOOK', 'MSACCESS', 'MSPUB', 'ONENOTE', 'VISIO')
        $openOfficeProcesses = @(Get-Process -ErrorAction Stop | Where-Object { $officeProcessNames -contains $_.ProcessName.ToUpperInvariant() })
    } catch {
        Write-Fail "Could not inspect Office process state; refusing to uninstall: $($_.Exception.Message)"
        return
    }
    if ($openOfficeProcesses.Count -gt 0) {
        Write-Fail "Office is still running: $(@($openOfficeProcesses | ForEach-Object ProcessName | Select-Object -Unique) -join ', '). Close these programs and run the removal again."
        return
    }

    for ($pass = 1; $pass -le 3; $pass++) {
        $entries = @(Get-OfficeUninstallEntries)
        if ($entries.Count -eq 0) { break }

        try {
            # The command looks like:  "C:\...\OfficeClickToRun.exe" scenario=install scenariosubtype=ARP ...
            $parts = $entries[0].UninstallString -split '"', 3
            if ($parts.Count -lt 3 -or [string]::IsNullOrWhiteSpace($parts[1])) { throw 'Office uninstall command could not be parsed safely.' }
            if (-not (Test-Path -LiteralPath $parts[1] -PathType Leaf -ErrorAction Stop)) { throw "Office setup executable was not found: $($parts[1])" }
            $officeArguments = $parts[2].Trim() + ' DisplayLevel=False'
            $officeProcess = Start-Process -FilePath $parts[1] -ArgumentList $officeArguments -Wait -PassThru -ErrorAction Stop
            if ($officeProcess.ExitCode -notin @(0, 3010)) { throw "Office Click-to-Run exited with code $($officeProcess.ExitCode)." }
            if ($officeProcess.ExitCode -eq 3010) {
                $script:restartNeeded = $true
                $officeRestartPending = $true
                Write-Warn 'Office uninstall is pending restart; stopping repeated uninstall attempts.'
                break
            }
        } catch {
            Write-Fail "Office uninstall: $($_.Exception.Message)"
            return
        }
    }

    if ($officeRestartPending) {
        Write-Warn 'Office removal requires reboot before final installation state can be verified.'
    } elseif (@(Get-OfficeUninstallEntries).Count -eq 0) {
        Write-Ok 'Microsoft Office removed and uninstall inventory verified'
    } else {
        Write-Fail 'Microsoft Office is still installed'
    }
}


# =============================================================================
# Safety net: restore point, backups, journal, restore
# =============================================================================

function New-SafetyRestorePoint {
    try {
        # Do not enable System Protection or override its creation-frequency policy: the prior
        # enablement state cannot be reliably reconstructed. Let Windows decide whether this
        # machine can create a restore point now (including its normal frequency limit).
        $beforePoints = @(Get-ComputerRestorePoint -ErrorAction Stop)
        $beforeSequence = 0
        if ($beforePoints.Count -gt 0) { $beforeSequence = [int](($beforePoints | Measure-Object -Property SequenceNumber -Maximum).Maximum) }
        Checkpoint-Computer -Description 'Win11-DeepDebloat (before changes)' -RestorePointType MODIFY_SETTINGS -ErrorAction Stop
        $created = @(Get-ComputerRestorePoint -ErrorAction Stop |
            Where-Object { ($_.Description -eq 'Win11-DeepDebloat (before changes)') -and ([int]$_.SequenceNumber -gt $beforeSequence) })
        if ($created.Count -eq 0) { throw 'No new restore point was found after the creation request; an older point is not accepted as verification.' }
        Write-Ok 'restore point created and verified'
    } catch {
        Write-Fail "restore point: $($_.Exception.Message)"
        if (-not (Read-YesNo 'No restore point could be created. Continue anyway?' $false)) {
            throw 'Stopped because no restore point was created. No debloating changes were made.'
        }
    }
}

# Creates the backup folder, lists the current state of services and tasks, and starts the change journal.
# From here on, every registry value that this script changes is recorded in registry-journal.csv first.
function Save-Backups {
    $script:backupFolder = Join-Path $logFolder "backup-$stamp"
    New-Item -ItemType Directory -Path $script:backupFolder -Force -ErrorAction Stop | Out-Null
    if (-not (Test-Path -LiteralPath $script:backupFolder -PathType Container -ErrorAction Stop)) {
        throw "Backup directory was not created: $($script:backupFolder)"
    }
    $script:journalFile = Join-Path $script:backupFolder 'registry-journal.csv'

    # These are required snapshots. If they cannot be written, do not begin remediation.
    $servicesBefore = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)
    if ($servicesBefore.Count -eq 0) { throw 'Service inventory returned no entries; refusing to proceed without a trustworthy service snapshot.' }
    $servicesFile = Join-Path $script:backupFolder 'services-before.csv'
    $servicesBefore | Select-Object Name, DisplayName,
        @{Name='Status'; Expression={$_.State}}, StartMode, StartName, PathName |
        Export-Csv -LiteralPath $servicesFile -NoTypeInformation -ErrorAction Stop
    if (-not (Test-Path -LiteralPath $servicesFile -PathType Leaf -ErrorAction Stop)) {
        throw 'Service state snapshot was not written; refusing to continue.'
    }

    $tasksBefore = @(Get-ScheduledTask -ErrorAction Stop)
    if ($tasksBefore.Count -eq 0) { throw 'Scheduled-task inventory returned no entries; refusing to proceed without a trustworthy task snapshot.' }
    $tasksFile = Join-Path $script:backupFolder 'tasks-before.csv'
    $tasksBefore | Select-Object TaskPath, TaskName, State |
        Export-Csv -LiteralPath $tasksFile -NoTypeInformation -ErrorAction Stop
    if (-not (Test-Path -LiteralPath $tasksFile -PathType Leaf -ErrorAction Stop)) {
        throw 'Scheduled-task snapshot was not written; refusing to continue.'
    }

    # Defender settings are preserved by this version; this optional record is informational only.
    try {
        $defender = Get-MpPreference -ErrorAction Stop
        [pscustomobject]@{
            SubmitSamplesConsent = [int]$defender.SubmitSamplesConsent
            MAPSReporting        = [int]$defender.MAPSReporting
        } | Export-Csv -LiteralPath (Join-Path $script:backupFolder 'defender-before.csv') -NoTypeInformation -ErrorAction Stop
    } catch {
        Write-Warn "Could not read optional Defender preference snapshot; no Defender settings will be changed: $($_.Exception.Message)"
    }

    # Whole-key exports are secondary convenience backups; registry-journal.csv is authoritative.
    $registryKeys = @(
        'HKLM\SOFTWARE\Policies\Microsoft',
        'HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager',
        'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced',
        'HKCU\Software\Microsoft\Windows\CurrentVersion\Search',
        'HKCU\Software\Microsoft\Windows\CurrentVersion\SearchSettings',
        'HKCU\Software\Microsoft\Windows\CurrentVersion\Privacy'
    )
    foreach ($key in $registryKeys) {
        $providerPath = $key -replace '^HKLM\\', 'HKLM:\' -replace '^HKCU\\', 'HKCU:\'
        if (-not (Test-Path -LiteralPath $providerPath -ErrorAction Stop)) { continue }
        $file = Join-Path $script:backupFolder (($key -replace '[\\:]', '_') + '.reg')
        & reg.exe export $key $file /y 2>&1 | Out-Null
        $nativeExit = $LASTEXITCODE
        if ($nativeExit -ne 0 -or -not (Test-Path -LiteralPath $file -PathType Leaf -ErrorAction Stop)) {
            Write-Warn "Supplementary registry export failed for $key (reg.exe exit code $nativeExit); per-value journal remains the rollback source."
        }
    }

    Write-Ok "required service/task snapshots created; registry change journal is ready in $($script:backupFolder)"
}

# Puts back one value from a registry journal.
function Restore-RegistryJournal {
    param([string]$File)

    if (-not (Test-Path -LiteralPath $File -ErrorAction Stop)) { return }

    # Newest change first, so that a value changed twice ends up with its oldest state.
    $rows = @(Import-Csv -LiteralPath $File -ErrorAction Stop)
    [array]::Reverse($rows)

    $restored = 0
    $skipped = 0
    foreach ($row in $rows) {
        $root = $null
        if ($row.Owner -eq '') {
            $root = 'HKLM:'
        } else {
            $hive = @($script:userHives | Where-Object { $_.Owner -eq $row.Owner }) | Select-Object -First 1
            if ($hive) { $root = $hive.Root }
        }
        if (-not $root) {
            Write-Warn "skipped $($row.Path)\$($row.Name): profile $($row.Owner) is not available"
            $skipped++
            continue
        }

        $path = $root + '\' + $row.Path
        try {
            if ($row.Existed -eq 'True') {
                $kind = $row.Kind
                $value = $null
                $supported = $true
                switch ($kind) {
                    'DWord'        { $value = [int]$row.Value }
                    'QWord'        { $value = [long]$row.Value }
                    'String'       { $value = [string]$row.Value }
                    'ExpandString' { $value = [string]$row.Value }
                    'MultiString'  {
                        if ([string]$row.Value -like 'JSON:*') {
                            $json = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(([string]$row.Value).Substring(5)))
                            $value = [string[]]@(ConvertFrom-Json -InputObject $json -ErrorAction Stop)
                        } else { $value = [string[]]($row.Value -split '\|') }
                    }
                    'Binary'       {
                        $hex = [string]$row.Value
                        if (($hex.Length % 2) -ne 0) { throw 'Invalid binary value in registry journal.' }
                        $bytes = New-Object byte[] ([int]($hex.Length / 2))
                        for ($i = 0; $i -lt $bytes.Length; $i++) {
                            $bytes[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16)
                        }
                        $value = $bytes
                    }
                    default        { $supported = $false }
                }
                if (-not $supported) {
                    Write-Warn "skipped $($row.Path)\$($row.Name): unsupported type $kind"
                    $skipped++
                    continue
                }

                if (-not (Test-Path -LiteralPath $path -ErrorAction Stop)) { New-Item -Path $path -Force -ErrorAction Stop | Out-Null }
                New-ItemProperty -LiteralPath $path -Name $row.Name -Value $value -PropertyType $kind -Force -ErrorAction Stop | Out-Null

                $restoredKey = Get-Item -LiteralPath $path -ErrorAction Stop
                if (@($restoredKey.GetValueNames()) -notcontains $row.Name) { throw 'Value is missing after restore.' }
                if ([string]$restoredKey.GetValueKind($row.Name) -ne $kind) { throw 'Registry value type did not verify after restore.' }
                $actual = $restoredKey.GetValue($row.Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                if ($kind -eq 'Binary') {
                    if (([byte[]]$actual -join ',') -ne ([byte[]]$value -join ',')) { throw 'Binary registry value did not verify after restore.' }
                } elseif ($kind -eq 'MultiString') {
                    if (([string[]]$actual -join ([char]0)) -cne ([string[]]$value -join ([char]0))) { throw 'MultiString registry value did not verify after restore.' }
                } elseif ([string]$actual -cne [string]$value) {
                    throw 'Registry value data did not verify after restore.'
                }
            } else {
                if (Test-Path -LiteralPath $path -ErrorAction Stop) {
                    Remove-ItemProperty -LiteralPath $path -Name $row.Name -ErrorAction Stop
                    $afterDelete = Get-Item -LiteralPath $path -ErrorAction Stop
                    if (@($afterDelete.GetValueNames()) -contains $row.Name) { throw 'Value is still present after deletion restore.' }
                }
            }
            $restored++
        } catch {
            Write-Fail "restore $($row.Path)\$($row.Name): $($_.Exception.Message)"
        }
    }
    Write-Info "$restored registry value(s) restored and verified from $File"
    if ($skipped -gt 0) { Write-Warn "$skipped registry journal row(s) could not be restored because the profile or value type was unavailable" }
}

# Undoes what the journals of earlier runs recorded: registry values (including service start types),
# scheduled tasks, Windows Security settings, optional features and firewall rules.
function Invoke-Restore {
    Write-Section 'Restore'

    try {
        $folders = @(Get-ChildItem -LiteralPath $logFolder -Directory -Filter 'backup-*' -ErrorAction Stop |
            Sort-Object Name -Descending)
    } catch {
        Write-Fail "Could not enumerate backup folders in ${logFolder}: $($_.Exception.Message)"
        return
    }
    if ($folders.Count -eq 0) {
        Write-Fail "No backup folders were found in $logFolder, so there is nothing to restore."
        return
    }

    Write-Host "  Earlier runs found (newest first):"
    foreach ($folder in $folders) { Write-Host "    $($folder.Name)" }
    Write-Host '  Restore puts back registry values, service start types, scheduled tasks, Windows Security settings,'
    Write-Host '  removed optional features and firewall rules. It does NOT bring back removed apps, deleted files'
    Write-Host '  or the component-store cleanup. Some Store apps may be reinstallable, but this utility cannot restore removed packages.'

    if (-not (Read-YesNo -Question 'Restore the state from before these runs?' -Default $false -Force)) {
        Write-Info 'nothing was restored'
        return
    }

    if ($DryRun) {
        Write-Info 'dry run: nothing is restored'
        return
    }

    $script:userHives = @(Open-UserHives)
    try {
        foreach ($folder in $folders) {
            Write-Info "restoring from $($folder.Name) ..."

            Restore-RegistryJournal -File (Join-Path $folder.FullName 'registry-journal.csv')

            # Restoring Start/DelayedAutostart in the registry does not restart a service that
            # was previously running with Manual startup. Restore that runtime state explicitly.
            $serviceFile = Join-Path $folder.FullName 'services-before.csv'
            $registryJournal = Join-Path $folder.FullName 'registry-journal.csv'
            $journaledServices = @()
            if (Test-Path -LiteralPath $registryJournal -PathType Leaf -ErrorAction Stop) {
                $journalRows = @(Import-Csv -LiteralPath $registryJournal -ErrorAction Stop)
                $journaledServices = @($journalRows |
                    Where-Object { ($_.Name -eq 'Start') -and ($_.Path -match '^SYSTEM\\CurrentControlSet\\Services\\[^\\]+$') } |
                    ForEach-Object { ($_.Path -split '\\')[-1] } | Select-Object -Unique)
            }
            if ((Test-Path -LiteralPath $serviceFile -PathType Leaf -ErrorAction Stop) -and ($journaledServices.Count -gt 0)) {
                foreach ($serviceRow in @(Import-Csv -LiteralPath $serviceFile -ErrorAction Stop |
                    Where-Object { ($_.Status -eq 'Running') -and ($journaledServices -contains $_.Name) })) {
                    try {
                        $serviceNow = Get-Service -Name $serviceRow.Name -ErrorAction Stop
                        $serviceConfiguration = Get-ServiceConfiguration -Name $serviceRow.Name
                        if ($serviceNow.Status -ne 'Running') {
                            if ($serviceConfiguration.StartType -eq 'Disabled') {
                                throw 'Original service was running but its restored startup type is Disabled; manual recovery is required.'
                            }
                            Start-Service -Name $serviceRow.Name -ErrorAction Stop
                            $serviceNow = Get-Service -Name $serviceRow.Name -ErrorAction Stop
                            $serviceNow.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(15))
                        }
                        $serviceNow = Get-Service -Name $serviceRow.Name -ErrorAction Stop
                        if ($serviceNow.Status -ne 'Running') { throw "Service did not return to Running (current state: $($serviceNow.Status))." }
                        Write-Ok "service $($serviceRow.Name) running state restored and verified"
                    } catch {
                        Write-Fail "service $($serviceRow.Name) runtime restore: $($_.Exception.Message)"
                    }
                }
            }

            $taskFile = Join-Path $folder.FullName 'tasks-disabled.csv'
            if (Test-Path -LiteralPath $taskFile -ErrorAction Stop) {
                foreach ($row in @(Import-Csv -LiteralPath $taskFile -ErrorAction Stop)) {
                    try {
                        Enable-ScheduledTask -TaskPath $row.TaskPath -TaskName $row.TaskName -ErrorAction Stop | Out-Null
                        $restoredTask = Get-ScheduledTask -TaskPath $row.TaskPath -TaskName $row.TaskName -ErrorAction Stop
                        if ($restoredTask.Settings.Enabled -ne $true) { throw 'Task settings still report Enabled=False after restore.' }
                        Write-Ok "task $($row.TaskPath)$($row.TaskName) enabled and verified"
                    } catch {
                        Write-Fail "task $($row.TaskPath)$($row.TaskName): $($_.Exception.Message)"
                    }
                }
            }

            $defenderFile = Join-Path $folder.FullName 'defender-before.csv'
            if (Test-Path -LiteralPath $defenderFile -ErrorAction Stop) {
                $row = @(Import-Csv -LiteralPath $defenderFile -ErrorAction Stop) | Select-Object -First 1
                if ($row) {
                    try {
                        Set-MpPreference -SubmitSamplesConsent ([int]$row.SubmitSamplesConsent) -MAPSReporting ([int]$row.MAPSReporting) -ErrorAction Stop
                        $defenderAfter = Get-MpPreference -ErrorAction Stop
                        if (([int]$defenderAfter.SubmitSamplesConsent -ne [int]$row.SubmitSamplesConsent) -or
                            ([int]$defenderAfter.MAPSReporting -ne [int]$row.MAPSReporting)) {
                            throw 'Windows Security values did not match the saved configuration after restore.'
                        }
                        Write-Ok 'Windows Security sample and cloud settings restored and verified'
                    } catch {
                        Write-Fail "Windows Security settings: $($_.Exception.Message)"
                    }
                }
            }

            $featureFile = Join-Path $folder.FullName 'features-removed.txt'
            if (Test-Path -LiteralPath $featureFile -ErrorAction Stop) {
                foreach ($line in @(Get-Content -LiteralPath $featureFile -ErrorAction Stop)) {
                    try {
                        if ($line -like 'feature:*') {
                            $featureName = $line.Substring(8)
                            $enableResult = Enable-WindowsOptionalFeature -Online -FeatureName $featureName -NoRestart -ErrorAction Stop
                            if ($enableResult.RestartNeeded) { $script:restartNeeded = $true }
                            $featureState = (Get-WindowsOptionalFeature -Online -FeatureName $featureName -ErrorAction Stop).State
                            if ("$featureState" -eq 'Enabled') { Write-Ok "feature $featureName enabled and verified" }
                            elseif ("$featureState" -eq 'EnablePending') { Write-Warn "feature $featureName is pending enable until restart"; $script:restartNeeded = $true }
                            else { throw "Feature is in state '$featureState' after restore." }
                        } elseif ($line -like 'capability:*') {
                            $capabilityName = $line.Substring(11)
                            $addResult = Add-WindowsCapability -Online -Name $capabilityName -ErrorAction Stop
                            if ($addResult.RestartNeeded) { $script:restartNeeded = $true }
                            $capabilityState = (Get-WindowsCapability -Online -Name $capabilityName -ErrorAction Stop).State
                            if ("$capabilityState" -eq 'Installed') { Write-Ok "capability $capabilityName installed and verified" }
                            elseif ("$capabilityState" -like '*Pending*') { Write-Warn "capability $capabilityName is pending until restart"; $script:restartNeeded = $true }
                            else { throw "Capability is in state '$capabilityState' after restore." }
                        }
                    } catch {
                        Write-Fail "${line}: $($_.Exception.Message)"
                    }
                }
            }

            if (Test-Path -LiteralPath (Join-Path $folder.FullName 'hibernate-was-on.txt')) {
                & powercfg.exe /hibernate on 2>&1 | Out-Null
                $hibernateExit = $LASTEXITCODE
                if ($hibernateExit -ne 0) { Write-Fail "powercfg /hibernate on failed during restore (exit code $hibernateExit)" }
                elseif (Test-Path -LiteralPath (Join-Path $env:SystemDrive 'hiberfil.sys')) { Write-Ok 'hibernation enabled; hiberfil.sys verified' }
                else { Write-Warn 'powercfg accepted the hibernation request, but hiberfil.sys was not found; verify after restart' ; $script:restartNeeded = $true }
            }
        }

        try {
            $rules = @(Get-NetFirewallRule -Group $firewallGroup -ErrorAction Stop |
                Where-Object { $_.DisplayName -like 'Win11-DeepDebloat:*' })
            if ($rules.Count -gt 0) {
                $rules | Remove-NetFirewallRule -ErrorAction Stop
                $remainingRules = @(Get-NetFirewallRule -Group $firewallGroup -ErrorAction Stop |
                    Where-Object { $_.DisplayName -like 'Win11-DeepDebloat:*' })
                if ($remainingRules.Count -eq 0) { Write-Ok "$($rules.Count) Win11-DeepDebloat firewall rule(s) removed and verified" }
                else { Write-Fail "$($remainingRules.Count) Win11-DeepDebloat firewall rule(s) remain after restore" }
            }
        } catch { Write-Fail "firewall rule restore: $($_.Exception.Message)" }
    } finally {
        Close-UserHives
    }

    Write-Host ''
    Write-Host '  Restart the PC to finish: service start types are read at boot.' -ForegroundColor Yellow
    Write-Host '  The lists of removed apps are in the backup folders (removed-apps.txt).' -ForegroundColor Yellow
}


# =============================================================================
# Start
# =============================================================================

Write-Host ''
Write-Host "Win11-DeepDebloat $scriptVersion" -ForegroundColor Cyan
if ($DryRun) { Write-Host 'DRY RUN: no persistent Windows configuration changes will be made; logs and temporary hive mounts may occur.' -ForegroundColor Magenta }
if ($Strict) { Write-Host 'STRICT profile: privacy-first default answers.' -ForegroundColor Magenta }

New-Item -ItemType Directory -Path $logFolder -Force -ErrorAction Stop | Out-Null
try {
    Start-Transcript -Path (Join-Path $logFolder "log-$stamp.txt") -ErrorAction Stop | Out-Null
} catch {
    throw "Cannot start the required transcript; refusing to make changes: $($_.Exception.Message)"
}

try {

if ($Restore) {
    Invoke-Restore
    return
}

Write-Section 'Checking this PC'

if ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion -lt [version]'5.1' -or $PSVersionTable.PSVersion.Major -ne 5) {
    throw 'This script requires Windows PowerShell 5.1 (Desktop edition), not PowerShell 7 or another runtime.'
}
$operatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
$build = [int]$operatingSystem.BuildNumber
if ($build -lt 22000 -or [int]$operatingSystem.ProductType -ne 1) {
    throw "This script is for Windows 11 client (build 22000 or newer). This PC reports build $build and product type $($operatingSystem.ProductType)."
}
if (-not [Environment]::Is64BitProcess) {
    throw 'Open the 64-bit Windows PowerShell (not the x86 one) and run the script again.'
}
if ("$($ExecutionContext.SessionState.LanguageMode)" -ne 'FullLanguage') {
    throw 'PowerShell runs in Constrained Language Mode (AppLocker or WDAC). This script cannot run there.'
}
$osVersion = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
$edition = [string]$osVersion.EditionID
$productName = [string]$osVersion.ProductName
if ([string]::IsNullOrWhiteSpace($edition)) {
    throw "Windows edition could not be identified reliably (ProductName '$productName')."
}

$script:installedApps   = @(Get-AppxPackage -AllUsers -ErrorAction Stop)
$script:provisionedApps = @(Get-AppxProvisionedPackage -Online -ErrorAction Stop)
if ($script:installedApps.Count -lt 5) {
    throw 'Cannot list the installed Store apps. Run this script in Windows PowerShell 5.1 started as Administrator.'
}

Write-Info "Windows build $build ($edition), $($script:installedApps.Count) Store packages, $($script:provisionedApps.Count) provisioned packages"
if (($edition -like 'Core*') -or ($edition -like 'Professional*')) {
    Write-Info 'Home and Pro treat diagnostic level 0 as 1 (Required). The telemetry services, tasks, firewall rules and per-user settings do the real work there.'
}

$enrolmentKey = 'HKLM:\SOFTWARE\Microsoft\Enrollments'
$enrolments = @()
if (Test-Path -LiteralPath $enrolmentKey -ErrorAction Stop) {
    try {
        foreach ($enrolment in @(Get-ChildItem -LiteralPath $enrolmentKey -ErrorAction Stop)) {
            $enrolmentData = Get-ItemProperty -LiteralPath $enrolment.PSPath -ErrorAction Stop
            if ($enrolmentData.ProviderID) { $enrolments += $enrolment }
        }
    } catch { throw "Could not reliably inspect MDM enrolment state; refusing to change a potentially managed device: $($_.Exception.Message)" }
}
if ($enrolments.Count -gt 0) {
    Write-Warn 'This PC looks managed (MDM enrolment found). MDM can overwrite policies and relies on management components.'
    if (-not (Read-YesNo -Question 'Continue making privacy and service changes on this managed device?' -Default $false)) {
        throw 'Stopped because this device is MDM-enrolled and explicit consent was not given.'
    }
}

try {
    if ((Get-MpComputerStatus -ErrorAction Stop).IsTamperProtected) {
        Write-Info 'Tamper Protection is on: Windows may refuse the Windows Security changes. That is reported, not hidden.'
    }
} catch {
    Write-Warn "Could not inspect Tamper Protection status: $($_.Exception.Message)"
}

$rebootPending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                 (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
if ($rebootPending) {
    Write-Info 'A restart is pending. Servicing-managed upgrade folders are preserved by this utility.'
}

# Every user profile, plus the Default profile, is opened so that per-user settings reach all of them.
$script:userHives = @(Open-UserHives)
$profileNames = @($script:userHives | ForEach-Object { $_.Label })
if ($profileNames.Count -gt 0) {
    Write-Info "per-user settings will be written to: $($profileNames -join ', ')"
}


# =============================================================================
# Questions
# =============================================================================

# Apps that only some people use. Default = the recommended answer; Strict = the answer with -Strict.
$optionalApps = @(
    @{ Id = 'camera'; Name = 'Camera'; Default = $false; Packages = @('Microsoft.WindowsCamera') },
    @{ Id = 'photos'; Name = 'Photos'; Default = $false; Packages = @('Microsoft.Windows.Photos', 'Microsoft.Photos.MediaEngineDLC');
       Note = 'Without Photos, pictures have no default viewer until you install one.' },
    @{ Id = 'paint'; Name = 'Paint'; Default = $false; Packages = @('Microsoft.Paint') },
    @{ Id = 'snip'; Name = 'Snipping Tool'; Default = $false; Packages = @('Microsoft.ScreenSketch') },
    @{ Id = 'notepad'; Name = 'Notepad'; Default = $false; Packages = @('Microsoft.WindowsNotepad');
       Note = 'Only remove Notepad if you use another text editor.' },
    @{ Id = 'calc'; Name = 'Calculator'; Default = $false; Packages = @('Microsoft.WindowsCalculator') },
    @{ Id = 'clock'; Name = 'Alarms & Clock'; Default = $false; Packages = @('Microsoft.WindowsAlarms') },
    @{ Id = 'sticky'; Name = 'Sticky Notes'; Default = $false; Strict = $true; Packages = @('Microsoft.MicrosoftStickyNotes');
       Note = 'Sticky Notes syncs your notes to your Microsoft account.' },
    @{ Id = 'media'; Name = 'Media Player and Movies & TV'; Default = $true; Packages = @('Microsoft.ZuneMusic', 'Microsoft.ZuneVideo') },
    @{ Id = 'recorder'; Name = 'Sound Recorder'; Default = $true; Packages = @('Microsoft.WindowsSoundRecorder') },
    @{ Id = 'todo'; Name = 'Microsoft To Do'; Default = $true; Packages = @('Microsoft.Todos') },
    @{ Id = 'mail'; Name = 'Mail, Calendar and People (retired apps)'; Default = $true;
       Packages = @('microsoft.windowscommunicationsapps', 'Microsoft.People') },
    @{ Id = 'outlook'; Name = 'New Outlook'; Default = $true; Packages = @('Microsoft.OutlookForWindows') },
    @{ Id = 'onenote'; Name = 'OneNote (Store app)'; Default = $true; Packages = @('Microsoft.Office.OneNote') },
    @{ Id = 'maps'; Name = 'Maps'; Default = $true; Packages = @('Microsoft.WindowsMaps') },
    @{ Id = 'phone'; Name = 'Phone Link'; Default = $true; Packages = @('Microsoft.YourPhone', 'MicrosoftWindows.CrossDevice') },
    @{ Id = 'teams'; Name = 'Microsoft Teams (chat app)'; Default = $true; Packages = @('MicrosoftTeams', 'MSTeams') },
    @{ Id = 'clipchamp'; Name = 'Clipchamp'; Default = $true; Packages = @('Clipchamp.Clipchamp') },
    @{ Id = 'devhome'; Name = 'Dev Home'; Default = $true; Packages = @('Microsoft.Windows.DevHome') },
    @{ Id = 'automate'; Name = 'Power Automate'; Default = $true; Packages = @('Microsoft.PowerAutomateDesktop') },
    @{ Id = 'quickassist'; Name = 'Quick Assist'; Default = $true; Packages = @('MicrosoftCorporationII.QuickAssist');
       Note = 'Quick Assist lets someone else control this PC remotely. Keep it only if you need that.' },
    @{ Id = 'family'; Name = 'Family Safety'; Default = $true; Packages = @('MicrosoftCorporationII.MicrosoftFamily');
       Note = 'Keep it if a child account on this PC is supervised.' },
    @{ Id = 'misc'; Name = 'Journal, Whiteboard, Network Speed Test'; Default = $true;
       Packages = @('Microsoft.MicrosoftJournal', 'Microsoft.Whiteboard', 'Microsoft.NetworkSpeedTest') },
    @{ Id = 'copilot'; Name = 'Copilot app'; Default = $true; Packages = @('Microsoft.Copilot') },
    @{ Id = 'xbox'; Name = 'Xbox app and Game Bar'; Default = $false; Strict = $true;
       Packages = @('Microsoft.GamingApp', 'Microsoft.XboxApp', 'Microsoft.XboxGameOverlay',
                    'Microsoft.XboxGamingOverlay', 'Microsoft.XboxIdentityProvider',
                    'Microsoft.XboxSpeechToTextOverlay', 'Microsoft.Xbox.TCUI', 'Microsoft.GamingServices');
       Note = 'Needed for Game Pass, the Minecraft launcher sign-in and many Store games.' }
)

# Services that only some people need.
$optionalServices = @(
    @{ Id = 'search'; Name = 'Windows Search indexing'; Default = $false; Services = @('WSearch');
       Note = 'Start menu and File Explorer search become slower.' },
    @{ Id = 'spooler'; Name = 'Printing (Print Spooler)'; Default = $false; Services = @('Spooler', 'PrintNotify');
       Note = 'No printers and no "Microsoft Print to PDF".' },
    @{ Id = 'bluetooth'; Name = 'Bluetooth'; Default = $false; Services = @('bthserv', 'BTAGService', 'BthAvctpSvc');
       Note = 'Bluetooth mice, keyboards, headphones and controllers stop working.' },
    @{ Id = 'location'; Name = 'Location services, Find My Device and location access for apps'; Default = $true;
       Services = @('lfsvc');
       Note = 'Automatic time zone, Night light by sunset and weather features stop working.' },
    @{ Id = 'smartcard'; Name = 'Smart-card services'; Default = $false; Strict = $false;
       Services = @('SCardSvr', 'ScDeviceEnum', 'SCPolicySvc');
       Note = 'Keep them if you log in with a smart card or a hardware token (PIV, GPG, some YubiKey modes).' },
    @{ Id = 'webcam'; Name = 'Webcam frame server'; Default = $false; Services = @('FrameServer', 'FrameServerMonitor');
       Note = 'Some apps (browsers, Teams, Zoom) can no longer open the webcam.' }
)

# More privacy features. Each one has its own checkbox-style question.
$optionalGroups = @(
    @{ Id = 'cdp'; Name = 'Turn off the Connected Devices Platform (Nearby sharing, Cast to device, cross-device features)';
       Default = $false; Strict = $true;
       Note = 'Win+K casting and Nearby sharing stop working. Phone Link needs this too.' },
    @{ Id = 'dps'; Name = 'Turn off the Diagnostic Policy Service (Windows troubleshooting and some diagnostics will stop)';
       Default = $false; Strict = $true;
       Note = 'Windows troubleshooters and network diagnostics stop working.' },
    @{ Id = 'sysmain'; Name = 'Turn off Prefetch and SysMain (Superfetch) and delete the Prefetch folder';
       Default = $false; Strict = $true;
       Note = 'Prefetch records which programs you ran. Programs may start a little slower on a hard disk; SSDs do not notice.' },
    @{ Id = 'clipboard'; Name = 'Turn off clipboard history (Win+V)';
       Default = $false; Strict = $true },
    @{ Id = 'recent'; Name = 'Stop recording recent files, frequent folders and jump lists';
       Default = $false; Strict = $true;
       Note = 'Quick access and the Start menu stop listing recent files.' },
    @{ Id = 'perms'; Name = 'Block Store apps from your account info, contacts, calendar, email, messages, call history, tasks and motion data';
       Default = $false; Strict = $true;
       Note = 'This is a policy for all apps. Keep the answer "no" if you use the Mail or Calendar apps or Phone Link.' },
    @{ Id = 'bgapps'; Name = 'Stop Store apps from running in the background';
       Default = $false; Strict = $true;
       Note = 'Store apps no longer deliver notifications while they are closed.' },
    @{ Id = 'netnames'; Name = 'Stop name broadcasts on the local network (LLMNR, mDNS, NetBIOS, UPnP and SSDP discovery)';
       Default = $false; Strict = $true;
       Note = 'Network printers, Chromecast and AirPlay discovery and old Windows file sharing by name may stop working.' },
    @{ Id = 'remote'; Name = 'Turn off Remote Assistance and incoming Remote Desktop';
       Default = $false; Strict = $true;
       Note = 'If you are connected through Remote Desktop right now, you will lose access.' },
    @{ Id = 'crashdumps'; Name = 'Turn off crash dumps (no MEMORY.DMP or minidumps are written)';
       Default = $false; Strict = $true;
       Note = 'Memory dumps can contain passwords and keys. Without them, blue screens are harder to analyse.' },
    @{ Id = 'pagefile'; Name = 'Wipe the page file at every shutdown';
       Default = $false; Strict = $false;
       Note = 'Shutdown becomes slower. This matters most together with full-disk encryption.' },
    @{ Id = 'traces'; Name = 'Delete local activity traces now (recent files, jump lists, Run and Explorer history, thumbnail cache, notification database, activity history, Recall data, Search index and Prefetch)';
       Default = $false; Strict = $true;
       Note = 'Applies to all user profiles. WER reports, setup logs, crash dumps and SRUM are preserved. Windows rebuilds the selected caches. Pinned Quick access folders, jump-list pins and Explorer folder view settings are reset too. Old copies can survive in restore points and on SSDs.' },
    @{ Id = 'eventlogs'; Name = 'Clear ALL Windows event logs (including the Security log)';
       Default = $false; Strict = $false;
       Note = 'This removes the audit trail. Only do this if you do not need it for security investigations.' }
)

Write-Section 'Questions'
if ($UseDefaults) {
    Write-Info 'Using the default answer for every question.'
} else {
    Write-Host '  Answer y or n (any case). Enter accepts the answer shown in capitals. Type d to use the defaults for the rest.'
}

$answers = @{}

$appsToRemove = New-Object System.Collections.Generic.List[string]
foreach ($app in $optionalApps) {
    $present = @($app.Packages | Where-Object { Test-StoreAppPresent $_ })
    if ($present.Count -eq 0) { continue }

    if ($app.Note) { Write-Host "  Note: $($app.Note)" -ForegroundColor Yellow }
    $answers[$app.Id] = Read-YesNo "Remove $($app.Name)?" $app.Default $app.Strict
    if ($answers[$app.Id]) {
        foreach ($package in $app.Packages) { $appsToRemove.Add($package) }
    }
}

# Promo apps that Windows or the PC maker installs (Spotify, Netflix, Candy Crush, ...).
$promoPattern = '^(SpotifyAB\.|4DF9E0F8\.Netflix|Disney\.|AmazonVideo\.|Amazon\.com\.Amazon|57540AMZNMobileLLC\.|king\.com\.|Zynga\.|A278AB0D\.|ROBLOXCORPORATION\.|D5EA27B7\.Duolingo|HuluLLC\.|PandoraMediaInc|NORDCURRENT\.|ShazamEntertainmentLtd\.|FitbitInc\.|ClearChannelRadioDigital\.|TuneIn\.|XINGAG\.|AdobeSystemsIncorporated\.)'
$allAppNames = @(Get-AllAppNames)
$promoApps = @($allAppNames | Where-Object { $_ -match $promoPattern })
if ($promoApps.Count -gt 0) {
    Write-Host "  Promo apps found: $($promoApps -join ', ')"
    if (Read-YesNo 'Remove these promo apps?' $true) {
        foreach ($name in $promoApps) { $appsToRemove.Add($name) }
    }
}

# Social and messaging apps are asked one by one, because you may really use them.
$socialApps = @(
    @{ Pattern = '^5319275A\.WhatsAppDesktop$';   Label = 'WhatsApp';           Default = $false },
    @{ Pattern = '^TelegramMessengerLLP\.';       Label = 'Telegram';           Default = $false },
    @{ Pattern = '^Facebook\.Facebook$';          Label = 'Facebook';           Default = $true },
    @{ Pattern = '^Facebook\.InstagramBeta$';     Label = 'Instagram';          Default = $true },
    @{ Pattern = '^BytedancePte\.';               Label = 'TikTok';             Default = $true },
    @{ Pattern = '^9E2F88E3\.Twitter$';           Label = 'X (Twitter)';        Default = $true },
    @{ Pattern = '^7EE7776C\.LinkedInforWindows$'; Label = 'LinkedIn';          Default = $true }
)
foreach ($social in $socialApps) {
    $found = @($allAppNames | Where-Object { $_ -match $social.Pattern })
    if ($found.Count -eq 0) { continue }

    if (Read-YesNo "Remove $($social.Label) ($($found -join ', '))?" $social.Default $true) {
        foreach ($name in $found) { $appsToRemove.Add($name) }
    }
}

# Apps that the PC maker installs. They are only listed, and removed only if you say yes.
$oemGroups = @(
    @{ Label = 'HP';        Pattern = '^AD2F1837\.' },
    @{ Label = 'Dell';      Pattern = '^DellInc\.' },
    @{ Label = 'Lenovo';    Pattern = '^(E046963F\.|E0469640\.|LenovoCompanyLimited\.)' },
    @{ Label = 'ASUS';      Pattern = '^(B9ECED6F\.|ASUSTeK)' },
    @{ Label = 'Acer';      Pattern = '^AcerIncorporated\.' },
    @{ Label = 'Samsung';   Pattern = '^SAMSUNGELECTRONICSCoLtd\.' },
    @{ Label = 'Security trials (McAfee, Norton)'; Pattern = 'McAfee|Norton' },
    @{ Label = 'Other bundled utilities (ExpressVPN, Dropbox, Evernote)'; Pattern = '^(ExpressVPN|DropboxInc\.|Evernote\.)' }
)
foreach ($group in $oemGroups) {
    $found = @($allAppNames | Where-Object { $_ -match $group.Pattern })
    if ($found.Count -eq 0) { continue }

    Write-Host "  Note: $($group.Label) apps can include driver control panels, hotkey and battery tools. Remove them only if you know you do not need them." -ForegroundColor Yellow
    Write-Host "  Found: $($found -join ', ')"
    if (Read-YesNo "Remove these $($group.Label) apps?" $false) {
        foreach ($name in $found) { $appsToRemove.Add($name) }
    }
}

$servicesToDisable = New-Object System.Collections.Generic.List[string]
$availableServiceNames = @(Get-Service -ErrorAction Stop | ForEach-Object { $_.Name })
foreach ($item in $optionalServices) {
    $present = @($item.Services | Where-Object { $availableServiceNames -contains $_ })
    if ($present.Count -eq 0) { continue }

    Write-Host "  Note: $($item.Note)" -ForegroundColor Yellow
    $answers[$item.Id] = Read-YesNo "Turn off $($item.Name)?" $item.Default $item.Strict
    if ($answers[$item.Id]) {
        foreach ($service in $item.Services) { $servicesToDisable.Add($service) }
    }
}

foreach ($group in $optionalGroups) {
    if ($group.Note) { Write-Host "  Note: $($group.Note)" -ForegroundColor Yellow }
    $answers[$group.Id] = Read-YesNo "$($group.Name)?" $group.Default $group.Strict
}

$oneDrivePresent = Test-Path "$env:ProgramFiles\Microsoft OneDrive\OneDrive.exe"
foreach ($profileFolder in @(Get-ProfileFolders)) {
    if (Test-Path -LiteralPath (Join-Path $profileFolder 'AppData\Local\Microsoft\OneDrive\OneDrive.exe')) {
        $oneDrivePresent = $true
    }
}
$removeOneDrive = $false
if ($oneDrivePresent) {
    Write-Host '  Note: the uninstaller removes OneDrive for the account that runs this script (and for the whole PC if it was installed per machine).' -ForegroundColor Yellow
    $removeOneDrive = Read-YesNo 'Uninstall OneDrive?' $false $true
}

$edgePresent = Test-Path (Join-Path $programFilesX86 'Microsoft\Edge\Application\msedge.exe')
$removeEdge = $false
if ($edgePresent) {
    Write-Host '  Note: needs another registered browser. Outside the EEA Windows may bring Edge back after updates.' -ForegroundColor Yellow
    $removeEdge = Read-YesNo 'Uninstall Microsoft Edge?' $false $false
}
$edgePolicies = $false
if ($edgePresent -and (-not $removeEdge)) {
    Write-Host '  Note: Edge will show "managed by your organization". Browser sign-in and sync are turned off.' -ForegroundColor Yellow
    $edgePolicies = Read-YesNo 'Apply privacy policies to Microsoft Edge (telemetry, shopping, sidebar, Copilot icon, sign-in)?' $true
}

$removeOffice = $false
$officePresent = @(Get-OfficeUninstallEntries).Count -gt 0
if ($officePresent) {
    Write-Host '  Note: this removes the whole Office suite (Word, Excel, PowerPoint, Outlook, ...).' -ForegroundColor Yellow
    $removeOffice = Read-YesNo 'Uninstall Microsoft Office (Word, Excel, PowerPoint, ...)?' $false
}
$officePolicies = $false
if ($officePresent -and (-not $removeOffice)) {
    $officePolicies = Read-YesNo 'Apply privacy policies to Microsoft Office (telemetry, connected experiences, feedback)?' $true
}

$upgradeFolders = @("$systemDrive\Windows.old", "$systemDrive\`$Windows.~BT", "$systemDrive\`$Windows.~WS", "$systemDrive\`$WinREAgent") |
    Where-Object { Test-Path -LiteralPath $_ -ErrorAction Stop }
if (@($upgradeFolders).Count -gt 0) {
    Write-Host "  Found servicing-managed upgrade folder(s): $(@($upgradeFolders) -join ', ')" -ForegroundColor Yellow
    Write-Host '  These folders are preserved. Use Windows Settings > System > Storage > Temporary files for supported cleanup; this script will not take ownership or delete them.' -ForegroundColor Yellow
}

$turnOffHibernation = $false
if (Test-Path -LiteralPath "$systemDrive\hiberfil.sys") {
    Write-Host '  Note: this also turns off Fast Startup.' -ForegroundColor Yellow
    $turnOffHibernation = Read-YesNo 'Turn off hibernation and delete hiberfil.sys?' $false
}


# =============================================================================
# Confirmation
# =============================================================================

Write-Section 'Ready to apply'

$appsText = 'none'
if ($appsToRemove.Count -gt 0) { $appsText = ($appsToRemove | Select-Object -Unique) -join ', ' }
$servicesText = 'none'
if ($servicesToDisable.Count -gt 0) { $servicesText = $servicesToDisable -join ', ' }
$groupsText = 'none'
$chosenGroups = @($optionalGroups | Where-Object { $answers[$_.Id] } | ForEach-Object { $_.Id })
if ($chosenGroups.Count -gt 0) { $groupsText = $chosenGroups -join ', ' }

Write-Host '  Always: telemetry, ads, search, AI and typing-data settings (all user profiles), telemetry services, tasks and firewall rules,'
Write-Host '          junk apps, obsolete Windows features, junk files.'
Write-Host "  Optional apps to remove : $appsText"
Write-Host "  Optional services to off: $servicesText"
Write-Host "  Privacy options chosen  : $groupsText"
Write-Host "  OneDrive: $removeOneDrive   Edge: $removeEdge   Office: $removeOffice   Hibernation off: $turnOffHibernation"
Write-Host "  Edge policies: $edgePolicies   Office policies: $officePolicies"

if (-not $DryRun) {
    if (-not (Read-YesNo 'Apply these changes now?' $true)) {
        Write-Host '  Nothing was changed.'
        return
    }
}



# =============================================================================
# Apply
# =============================================================================

if (-not $DryRun) {
    Write-Section 'Safety net'
    New-SafetyRestorePoint
    Save-Backups
}

$freeBefore = (Get-PSDrive -Name $systemDrive.Substring(0, 1)).Free

$policies = 'HKLM:\SOFTWARE\Policies\Microsoft'
$explorerKey = 'Software\Microsoft\Windows\CurrentVersion\Explorer'


Write-Section 'Telemetry and diagnostics settings'
$dataPolicy = "$policies\Windows\DataCollection"
Set-RegistryValue $dataPolicy 'AllowTelemetry' 0
Set-RegistryValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection' 'AllowTelemetry' 0
Set-RegistryValue $dataPolicy 'DoNotShowFeedbackNotifications' 1
Set-RegistryValue $dataPolicy 'DisableOneSettingsDownloads' 1
Set-RegistryValue $dataPolicy 'LimitDiagnosticLogCollection' 1
Set-RegistryValue $dataPolicy 'LimitDumpCollection' 1
Set-RegistryValue $dataPolicy 'AllowDeviceNameInTelemetry' 0
Set-RegistryValue "$policies\Windows\AppCompat" 'AITEnable' 0
Set-RegistryValue "$policies\Windows\AppCompat" 'DisableInventory' 1
Set-RegistryValue "$policies\Windows\AppCompat" 'DisableUAR' 1
Set-RegistryValue "$policies\Windows\AppCompat" 'DisablePCA' 1
Set-RegistryValue "$policies\SQMClient\Windows" 'CEIPEnable' 0
Set-RegistryValue "$policies\Windows\Windows Error Reporting" 'Disabled' 1
Set-RegistryValue "$policies\Windows\Windows Error Reporting" 'DontSendAdditionalData' 1
Set-RegistryValue "$policies\Windows\Windows Error Reporting" 'LoggingDisabled' 1
Set-RegistryValue 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting' 'Disabled' 1
Set-RegistryValue "$policies\MRT" 'DontReportInfectionInformation' 1
Set-RegistryValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Device Metadata' 'PreventDeviceMetadataFromNetwork' 1
Set-RegistryValue "$policies\Windows\PreviewBuilds" 'AllowBuildPreview' 0
Set-RegistryValue "$policies\Windows\PreviewBuilds" 'EnableConfigFlighting' 0
Set-RegistryValue "$policies\Windows\PreviewBuilds" 'EnableExperimentation' 0
Add-UserValue 'Software\Microsoft\Siuf\Rules' 'NumberOfSIUFInPeriod' 0
Add-UserValue 'Software\Microsoft\Windows\CurrentVersion\Privacy' 'TailoredExperiencesWithDiagnosticDataEnabled' 0

# The telemetry trace sessions that Windows starts at boot.
foreach ($session in 'AutoLogger-Diagtrack-Listener', 'Diagtrack-Listener', 'SQMLogger') {
    $sessionKey = "HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Autologger\$session"
    if (Test-Path -LiteralPath $sessionKey) {
        Set-RegistryValue $sessionKey 'Start' 0
    } else {
        Write-Info "trace session $session does not exist on this PC"
    }
}


Write-Section 'Activity history, clipboard sync, settings sync, message sync'
Set-RegistryValue "$policies\Windows\System" 'EnableActivityFeed' 0
Set-RegistryValue "$policies\Windows\System" 'PublishUserActivities' 0
Set-RegistryValue "$policies\Windows\System" 'UploadUserActivities' 0
Set-RegistryValue "$policies\Windows\System" 'AllowCrossDeviceClipboard' 0
Set-RegistryValue "$policies\Windows\SettingSync" 'DisableSettingSync' 2
Set-RegistryValue "$policies\Windows\SettingSync" 'DisableSettingSyncUserOverride' 1
Set-RegistryValue "$policies\Windows\Messaging" 'AllowMessageSync' 0
Set-RegistryValue "$policies\Windows\DeliveryOptimization" 'DODownloadMode' 0


Write-Section 'Ads and suggestions'
Set-RegistryValue "$policies\Windows\AdvertisingInfo" 'DisabledByGroupPolicy' 1
Add-UserValue 'Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo' 'Enabled' 0
Add-UserValue 'Control Panel\International\User Profile' 'HttpAcceptLanguageOptOut' 1

foreach ($name in 'DisableWindowsConsumerFeatures', 'DisableSoftLanding', 'DisableCloudOptimizedContent',
                  'DisableWindowsSpotlightFeatures', 'DisableThirdPartySuggestions',
                  'DisableTailoredExperiencesWithDiagnosticData', 'DisableWindowsSpotlightOnActionCenter',
                  'DisableWindowsSpotlightOnSettings', 'DisableWindowsSpotlightWindowsWelcomeExperience') {
    Set-RegistryValue "$policies\Windows\CloudContent" $name 1
}
# Several of these Spotlight policies are per-user policies, so they are written to every profile too.
foreach ($name in 'DisableWindowsSpotlightFeatures', 'DisableThirdPartySuggestions',
                  'DisableTailoredExperiencesWithDiagnosticData', 'DisableWindowsSpotlightOnActionCenter',
                  'DisableWindowsSpotlightOnSettings', 'DisableWindowsSpotlightWindowsWelcomeExperience') {
    Add-UserValue 'Software\Policies\Microsoft\Windows\CloudContent' $name 1
}

$contentDelivery = 'Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'
foreach ($name in 'ContentDeliveryAllowed', 'FeatureManagementEnabled', 'OemPreInstalledAppsEnabled',
                  'PreInstalledAppsEnabled', 'PreInstalledAppsEverEnabled', 'RotatingLockScreenEnabled',
                  'RotatingLockScreenOverlayEnabled', 'SilentInstalledAppsEnabled', 'SoftLandingEnabled',
                  'SlideshowEnabled', 'SystemPaneSuggestionsEnabled', 'SubscribedContent-202914Enabled',
                  'SubscribedContent-280810Enabled', 'SubscribedContent-280811Enabled',
                  'SubscribedContent-280813Enabled', 'SubscribedContent-310093Enabled',
                  'SubscribedContent-314559Enabled', 'SubscribedContent-314563Enabled',
                  'SubscribedContent-338380Enabled', 'SubscribedContent-338381Enabled',
                  'SubscribedContent-338387Enabled', 'SubscribedContent-338388Enabled',
                  'SubscribedContent-338389Enabled', 'SubscribedContent-338393Enabled',
                  'SubscribedContent-353694Enabled', 'SubscribedContent-353696Enabled',
                  'SubscribedContent-353698Enabled') {
    Add-UserValue $contentDelivery $name 0
}
# Any other SubscribedContent-<number>Enabled value that a profile already has is switched off too.
Add-UserValueMatching $contentDelivery '^SubscribedContent-\d+Enabled$' 0

$explorerAdvanced = "$explorerKey\Advanced"
Add-UserValue $explorerAdvanced 'ShowSyncProviderNotifications' 0
Add-UserValue $explorerAdvanced 'Start_IrisRecommendations' 0
Add-UserValue $explorerAdvanced 'Start_AccountNotifications' 0
Add-UserValue $explorerAdvanced 'Start_TrackProgs' 0


Write-Section 'Web search in Start, Widgets, Teams chat icon, Ink Workspace'
$searchPolicy = "$policies\Windows\Windows Search"
foreach ($name in 'AllowCortana', 'AllowCloudSearch', 'ConnectedSearchUseWeb',
                  'ConnectedSearchUseWebOverMeteredConnections', 'AllowSearchToUseLocation',
                  'EnableDynamicContentInWSB') {
    Set-RegistryValue $searchPolicy $name 0
}
Set-RegistryValue $searchPolicy 'DisableWebSearch' 1
Set-RegistryValue "$policies\Windows\Explorer" 'DisableSearchBoxSuggestions' 1
Set-RegistryValue "$policies\Windows\Explorer" 'AllowOnlineTips' 0
# On Windows 11 the web results in Start are controlled by this per-user policy.
Add-UserValue 'Software\Policies\Microsoft\Windows\Explorer' 'DisableSearchBoxSuggestions' 1
Add-UserValue 'Software\Microsoft\Windows\CurrentVersion\Search' 'BingSearchEnabled' 0
foreach ($name in 'IsDynamicSearchBoxEnabled', 'IsAADCloudSearchEnabled', 'IsMSACloudSearchEnabled',
                  'IsDeviceSearchHistoryEnabled') {
    Add-UserValue 'Software\Microsoft\Windows\CurrentVersion\SearchSettings' $name 0
}
Set-RegistryValue "$policies\Dsh" 'AllowNewsAndInterests' 0
Set-RegistryValue "$policies\Windows\Windows Feeds" 'EnableFeeds' 0
Set-RegistryValue "$policies\Windows\Windows Chat" 'ChatIcon' 3
Set-RegistryValue "$policies\WindowsInkWorkspace" 'AllowWindowsInkWorkspace' 0
Set-RegistryValue "$policies\WindowsInkWorkspace" 'AllowSuggestedAppsInWindowsInkWorkspace' 0


Write-Section 'Recall, Click to Do, Copilot, Paint AI'
$aiPolicy = "$policies\Windows\WindowsAI"
Set-RegistryValue $aiPolicy 'DisableAIDataAnalysis' 1
Set-RegistryValue $aiPolicy 'AllowRecallEnablement' 0
Set-RegistryValue $aiPolicy 'DisableClickToDo' 1
Set-RegistryValue $aiPolicy 'DisableSettingsAgent' 1
Set-RegistryValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Paint' 'DisableCocreator' 1
Set-RegistryValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Paint' 'DisableGenerativeFill' 1
Set-RegistryValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Paint' 'DisableImageCreator' 1
# These two are per-user policies (Microsoft lists TurnOffWindowsCopilot as User scope only).
Add-UserValue 'Software\Policies\Microsoft\Windows\WindowsAI' 'DisableAIDataAnalysis' 1
Add-UserValue 'Software\Policies\Microsoft\Windows\WindowsAI' 'DisableClickToDo' 1
Add-UserValue 'Software\Policies\Microsoft\Windows\WindowsCopilot' 'TurnOffWindowsCopilot' 1


Write-Section 'Typing, speech and handwriting data'
Set-RegistryValue "$policies\InputPersonalization" 'AllowInputPersonalization' 0
Set-RegistryValue "$policies\InputPersonalization" 'RestrictImplicitInkCollection' 1
Set-RegistryValue "$policies\InputPersonalization" 'RestrictImplicitTextCollection' 1
Set-RegistryValue "$policies\Windows\TabletPC" 'PreventHandwritingDataSharing' 1
Set-RegistryValue "$policies\Windows\HandwritingErrorReports" 'PreventHandwritingErrorReports' 1
Add-UserValue 'Software\Microsoft\InputPersonalization' 'RestrictImplicitInkCollection' 1
Add-UserValue 'Software\Microsoft\InputPersonalization' 'RestrictImplicitTextCollection' 1
Add-UserValue 'Software\Microsoft\InputPersonalization\TrainedDataStore' 'HarvestContacts' 0
Add-UserValue 'Software\Microsoft\Input\TIPC' 'Enabled' 0
Add-UserValue 'Software\Microsoft\Speech_OneCore\Settings\OnlineSpeechPrivacy' 'HasAccepted' 0


Write-Section 'Settings for the options you chose'

if ($answers['location']) {
    Set-RegistryValue "$policies\Windows\LocationAndSensors" 'DisableLocation' 1
    Set-RegistryValue "$policies\Windows\LocationAndSensors" 'DisableLocationScripting' 1
    Set-RegistryValue "$policies\Windows\LocationAndSensors" 'DisableWindowsLocationProvider' 1
    Set-RegistryValue "$policies\Windows\AppPrivacy" 'LetAppsAccessLocation' 2
    Set-RegistryValue "$policies\FindMyDevice" 'AllowFindMyDevice' 0
    Set-RegistryValue 'HKLM:\SOFTWARE\Microsoft\Settings\FindMyDevice' 'LocationSyncEnabled' 0
    Set-RegistryValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location' 'Value' 'Deny' 'String'
}

if ($answers['maps']) {
    Set-RegistryValue "$policies\Windows\Maps" 'AutoDownloadAndUpdateMapData' 0
    Set-RegistryValue "$policies\Windows\Maps" 'AllowUntriggeredNetworkTrafficOnSettingsPage' 0
}

if ($answers['phone']) {
    Set-RegistryValue "$policies\Windows\System" 'EnableMmx' 0
}

if ($answers['copilot']) {
    # Microsoft documents this policy for removing the Copilot app; it only acts under conditions
    # described in the policy, the app removal above does the real work.
    Set-RegistryValue $aiPolicy 'RemoveMicrosoftCopilotApp' 1
    Add-UserValue 'Software\Policies\Microsoft\Windows\WindowsAI' 'RemoveMicrosoftCopilotApp' 1
}

if ($answers['xbox']) {
    Set-RegistryValue "$policies\Windows\GameDVR" 'AllowGameDVR' 0
    Add-UserValue 'System\GameConfigStore' 'GameDVR_Enabled' 0
    Add-UserValue 'Software\Microsoft\Windows\CurrentVersion\GameDVR' 'AppCaptureEnabled' 0
}

if ($answers['cdp']) {
    Set-RegistryValue "$policies\Windows\System" 'EnableCdp' 0
}

if ($answers['clipboard']) {
    Set-RegistryValue "$policies\Windows\System" 'AllowClipboardHistory' 0
    Add-UserValue 'Software\Microsoft\Clipboard' 'EnableClipboardHistory' 0
}

if ($answers['recent']) {
    Add-UserValue $explorerAdvanced 'Start_TrackDocs' 0
    Add-UserValue $explorerKey 'ShowRecent' 0
    Add-UserValue $explorerKey 'ShowFrequent' 0
    Add-UserValue 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoRecentDocsHistory' 1
    Add-UserValue 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'ClearRecentDocsOnExit' 1
}

if ($answers['perms']) {
    foreach ($name in 'LetAppsAccessAccountInfo', 'LetAppsAccessContacts', 'LetAppsAccessCalendar',
                      'LetAppsAccessEmail', 'LetAppsAccessMessaging', 'LetAppsAccessCallHistory',
                      'LetAppsAccessPhone', 'LetAppsAccessTasks', 'LetAppsAccessMotion',
                      'LetAppsAccessTrustedDevices', 'LetAppsSyncWithDevices', 'LetAppsGetDiagnosticInfo') {
        Set-RegistryValue "$policies\Windows\AppPrivacy" $name 2
    }
}

if ($answers['bgapps']) {
    Set-RegistryValue "$policies\Windows\AppPrivacy" 'LetAppsRunInBackground' 2
}

if ($answers['netnames']) {
    # LLMNR and mDNS answer name queries on the local network; NetBIOS broadcasts the PC name.
    Set-RegistryValue "$policies\Windows NT\DNSClient" 'EnableMulticast' 0
    Set-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters' 'EnableMDNS' 0
    $netbtRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces'
    $netbtAdapters = @()
    if (Test-Path -LiteralPath $netbtRoot -ErrorAction Stop) {
        $netbtAdapters = @(Get-ChildItem -LiteralPath $netbtRoot -ErrorAction Stop |
                           Where-Object { $_.PSChildName -like 'Tcpip_*' })
    }
    foreach ($adapter in $netbtAdapters) {
        Set-RegistryValue "$netbtRoot\$($adapter.PSChildName)" 'NetbiosOptions' 2
    }
}

if ($answers['remote']) {
    Set-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp' 0
    Set-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowFullControl' 0
    Set-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections' 1
}

if ($answers['sysmain']) {
    $prefetch = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters'
    Set-RegistryValue $prefetch 'EnablePrefetcher' 0
    Set-RegistryValue $prefetch 'EnableSuperfetch' 0
}

if ($answers['crashdumps']) {
    Set-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl' 'CrashDumpEnabled' 0
}

if ($answers['pagefile']) {
    Set-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' 'ClearPageFileAtShutdown' 1
}

if ($edgePolicies) {
    $edgePolicy = "$policies\Edge"
    foreach ($name in 'MetricsReportingEnabled', 'DiagnosticData', 'PersonalizationReportingEnabled',
                      'SearchSuggestEnabled', 'ShowRecommendationsEnabled', 'EdgeShoppingAssistantEnabled',
                      'HubsSidebarEnabled', 'StartupBoostEnabled', 'BackgroundModeEnabled',
                      'EdgeFollowEnabled', 'EdgeCollectionsEnabled', 'ShowMicrosoftRewards',
                      'SpotlightExperiencesAndRecommendationsEnabled', 'UserFeedbackAllowed',
                      'AlternateErrorPagesEnabled', 'ResolveNavigationErrorsUseWebService',
                      'NewTabPageContentEnabled', 'BrowserSignin', 'Microsoft365CopilotChatIconEnabled',
                      'LaunchEdgeOnWindowsStartupEnabled') {
        Set-RegistryValue $edgePolicy $name 0
    }
    Set-RegistryValue $edgePolicy 'SyncDisabled' 1
    Set-RegistryValue $edgePolicy 'ConfigureDoNotTrack' 1
    Set-RegistryValue $edgePolicy 'NetworkPredictionOptions' 2
}

if ($officePolicies) {
    $officeCommon = 'Software\Policies\Microsoft\office\16.0\common'
    foreach ($name in 'DisconnectedState', 'UserContentDisabled', 'DownloadContentDisabled',
                      'ControllerConnectedServicesEnabled') {
        Add-UserValue "$officeCommon\privacy" $name 2
    }
    Add-UserValue 'Software\Policies\Microsoft\office\common\clienttelemetry' 'SendTelemetry' 3
    Add-UserValue "$officeCommon\clienttelemetry" 'SendTelemetry' 3
    Add-UserValue $officeCommon 'SendCustomerData' 0
    Add-UserValue $officeCommon 'QMEnable' 0
    Add-UserValue $officeCommon 'UpdateReliabilityData' 0
    Add-UserValue "$officeCommon\feedback" 'Enabled' 0
    Add-UserValue "$officeCommon\feedback" 'IncludeScreenshot' 0
    Add-UserValue "$officeCommon\feedback" 'SurveyEnabled' 0
    Add-UserValue 'Software\Policies\Microsoft\office\16.0\osm' 'Enablelogging' 0
    Add-UserValue 'Software\Policies\Microsoft\office\16.0\osm' 'EnableUpload' 0
}


Write-Section 'Per-user settings (every profile and the Default profile)'
Invoke-UserOperations



Write-Section 'Telemetry services'
foreach ($name in 'DiagTrack', 'dmwappushservice', 'WerSvc', 'diagnosticshub.standardcollector.service',
                  'RetailDemo', 'wisvc', 'WMPNetworkSvc', 'RemoteRegistry', 'TrkWks', 'WSAIFabricSvc') {
    Disable-WindowsService $name
}

Write-Section 'Telemetry scheduled tasks'
# Exact task names only: do not disable unknown tasks added by Windows or OEM software.
$telemetryTasks = @(
    @('\Microsoft\Windows\Application Experience\', 'Microsoft Compatibility Appraiser'),
    @('\Microsoft\Windows\Application Experience\', 'ProgramDataUpdater'),
    @('\Microsoft\Windows\Application Experience\', 'StartupAppTask'),
    @('\Microsoft\Windows\Autochk\', 'Proxy'),
    @('\Microsoft\Windows\Customer Experience Improvement Program\', 'Consolidator'),
    @('\Microsoft\Windows\Customer Experience Improvement Program\', 'KernelCeipTask'),
    @('\Microsoft\Windows\Customer Experience Improvement Program\', 'UsbCeip'),
    @('\Microsoft\Windows\DiskDiagnostic\', 'Microsoft-Windows-DiskDiagnosticDataCollector'),
    @('\Microsoft\Windows\Feedback\Siuf\', 'DmClient'),
    @('\Microsoft\Windows\Feedback\Siuf\', 'DmClientOnScenarioDownload'),
    @('\Microsoft\Windows\Windows Error Reporting\', 'QueueReporting'),
    @('\Microsoft\Windows\NetTrace\', 'GatherNetworkInfo'),
    @('\Microsoft\Windows\Device Information\', 'Device'),
    @('\Microsoft\Windows\Device Information\', 'DeviceUser'),
    @('\Microsoft\Windows\SettingSync\', 'BackgroundUploadTask'),
    @('\Microsoft\Windows\SettingSync\', 'NetworkStateChangeTask'),
    @('\Microsoft\Windows\Power Efficiency Diagnostics\', 'AnalyzeSystem'),
    @('\Microsoft\Windows\PI\', 'Sqm-Tasks'),
    @('\Microsoft\Windows\Input\', 'SyncDataAvailable'),
    @('\Microsoft\Office\', 'OfficeTelemetryAgentLogOn2016'),
    @('\Microsoft\Office\', 'OfficeTelemetryAgentFallBack2016')
)
foreach ($task in $telemetryTasks) {
    Disable-ScheduledTaskPattern -Path $task[0] -Name $task[1]
}

function Start-ChosenSection {
    if (-not $script:chosenSectionShown) {
        $script:chosenSectionShown = $true
        Write-Section 'Services and tasks that belong to the options you chose'
    }
}
$script:chosenSectionShown = $false

if ($answers['location']) {
    Start-ChosenSection
    Write-Info 'Location scheduled tasks are left unchanged; only the selected Location service is affected.'
}
if ($answers['maps']) {
    Start-ChosenSection
    Disable-WindowsService 'MapsBroker'
    Write-Info 'Maps scheduled tasks are left unchanged; only the selected Maps service is affected.'
}
if ($answers['phone']) {
    Start-ChosenSection
    Disable-WindowsService 'PhoneSvc'
}
if ($answers['mail']) {
    Start-ChosenSection
    foreach ($name in 'OneSyncSvc', 'PimIndexMaintenanceSvc', 'MessagingService') {
        Disable-UserServiceTemplate $name
    }
}
if ($answers['xbox']) {
    Start-ChosenSection
    foreach ($name in 'XblAuthManager', 'XblGameSave', 'XboxGipSvc', 'XboxNetApiSvc') {
        Disable-WindowsService $name
    }
    Disable-UserServiceTemplate 'BcastDVRUserService'
    Write-Info 'Xbox scheduled tasks are left unchanged; selected Xbox services are affected.'
}
if ($answers['family']) {
    Start-ChosenSection
    Disable-WindowsService 'WpcMonSvc'
    Disable-ScheduledTaskPattern -Path '\Microsoft\Windows\Shell\' -Name 'FamilySafetyMonitor'
    Disable-ScheduledTaskPattern -Path '\Microsoft\Windows\Shell\' -Name 'FamilySafetyRefresh'
}
if ($answers['cdp']) {
    Start-ChosenSection
    Disable-WindowsService 'CDPSvc'
    Disable-UserServiceTemplate 'CDPUserSvc'
    # DeviceDirectoryClient includes device-management tasks; no blanket changes here.
}
if ($answers['clipboard']) {
    Start-ChosenSection
    Disable-UserServiceTemplate 'cbdhsvc'
}
if ($answers['dps']) {
    Start-ChosenSection
    foreach ($name in 'DPS', 'WdiServiceHost', 'WdiSystemHost') { Disable-WindowsService $name }
}
if ($answers['sysmain']) {
    Start-ChosenSection
    Disable-WindowsService 'SysMain'
    Write-Info 'SysMain scheduled tasks are left unchanged; only the selected SysMain service is affected.'
}
if ($answers['netnames']) {
    Start-ChosenSection
    foreach ($name in 'SSDPSRV', 'upnphost', 'FDResPub') { Disable-WindowsService $name }
}


Write-Section 'Firewall: block the telemetry programs'
Add-FirewallBlockRule -DisplayName 'Win11-DeepDebloat: block DiagTrack service' -Service 'DiagTrack'
foreach ($program in 'CompatTelRunner.exe', 'DeviceCensus.exe', 'wsqmcons.exe', 'WerFault.exe', 'wermgr.exe') {
    $programPath = Join-Path $env:SystemRoot "System32\$program"
    if (Test-Path -LiteralPath $programPath) {
        $ruleName = $program -replace '\.exe$', ''
        Add-FirewallBlockRule -DisplayName "Win11-DeepDebloat: block $ruleName" -Program $programPath
    } else {
        Write-Info "$program does not exist on this PC"
    }
}
Test-FirewallProfiles


Write-Section 'Windows Security: preserve existing Defender cloud and sample settings'
# Sample submission and cloud reporting affect cloud-assisted protection. Preserve existing settings.
if ($DryRun) { Write-Info 'Defender sample-submission and cloud-reporting settings will be preserved' }
else {
    try { $null = Get-MpPreference -ErrorAction Stop; Write-Ok 'Defender inspected; no protection settings changed' }
    catch { Write-Warn "Defender preferences unavailable; no changes made: $($_.Exception.Message)" }
}


Write-Section 'Windows features and capabilities'
foreach ($feature in 'Recall', 'MicrosoftWindowsPowerShellV2Root', 'MicrosoftWindowsPowerShellV2',
                     'SMB1Protocol', 'SMB1Protocol-Client', 'SMB1Protocol-Server', 'WorkFolders-Client',
                     'Printing-XPSServices-Features', 'FaxServicesClientPackage', 'TelnetClient', 'TFTP') {
    Disable-OptionalFeatureChecked $feature
}
foreach ($pattern in 'App.StepsRecorder*', 'Microsoft.Windows.WordPad*', 'MathRecognizer*', 'Browser.InternetExplorer*') {
    Remove-WindowsCapabilityByPattern $pattern
}
if ($answers['quickassist']) { Remove-WindowsCapabilityByPattern '*QuickAssist*' }
if ($answers['media'])       { Remove-WindowsCapabilityByPattern 'Media.WindowsMediaPlayer*' }


Write-Section 'Removing apps'
$junkApps = @(
    'Microsoft.BingNews', 'Microsoft.BingWeather', 'Microsoft.BingSearch', 'Microsoft.BingFinance',
    'Microsoft.BingSports', 'Microsoft.BingTranslator', 'Microsoft.BingTravel', 'Microsoft.BingFoodAndDrink',
    'Microsoft.BingHealthAndFitness', 'Microsoft.News', 'Microsoft.549981C3F5F10', 'Microsoft.GetHelp',
    'Microsoft.Getstarted', 'Microsoft.MicrosoftOfficeHub', 'Microsoft.MicrosoftSolitaireCollection',
    'Microsoft.WindowsFeedbackHub', 'Microsoft.MSPaint', 'Microsoft.Microsoft3DViewer', 'Microsoft.3DBuilder',
    'Microsoft.Print3D', 'Microsoft.MixedReality.Portal', 'Microsoft.SkypeApp', 'Microsoft.Wallet',
    'Microsoft.OneConnect', 'Microsoft.Messaging', 'Microsoft.Office.Sway',
    'Microsoft.MicrosoftPowerBIForWindows', 'Microsoft.M365Companions',
    'Microsoft.StartExperiencesApp'
)
# Each package is handled once, even if it is on the junk list and was also chosen above.
$allAppsToRemove = @($junkApps + @($appsToRemove)) | Select-Object -Unique
foreach ($name in $allAppsToRemove) { Remove-StoreApp $name }
Confirm-AppsRemoved


if ($removeOneDrive -or $removeEdge -or $removeOffice) {
    Write-Section 'Removing programs'
    if ($removeOneDrive) { Remove-OneDrive }
    if ($removeEdge)     { Remove-Edge }
    if ($removeOffice)   { Remove-Office }
    Invoke-UserOperations
}


if ($servicesToDisable.Count -gt 0) {
    Write-Section 'Turning off the services you chose'
    foreach ($name in $servicesToDisable) { Disable-WindowsService $name }
}


if ($turnOffHibernation) {
    Write-Section 'Hibernation'
    if ($DryRun) {
        Write-Info 'would turn off hibernation'
    } else {
        if (-not $script:backupFolder) { throw 'Hibernation rollback journal is unavailable; refusing to change hibernation.' }
        Set-Content -LiteralPath (Join-Path $script:backupFolder 'hibernate-was-on.txt') -Value 'on' -ErrorAction Stop
        & powercfg.exe /hibernate off
        $powercfgExit = $LASTEXITCODE
        if ($powercfgExit -ne 0) { Write-Fail "powercfg /hibernate off failed (exit code $powercfgExit)" }
        else {
            try {
                if (Test-Path -LiteralPath "$systemDrive\hiberfil.sys" -ErrorAction Stop) {
                    Write-Fail 'hiberfil.sys is still there after powercfg accepted the request'
                } else {
                    Write-Ok 'hibernation off, hiberfil.sys absence verified'
                }
            } catch { Write-Fail "could not verify hiberfil.sys state: $($_.Exception.Message)" }
        }
    }
}


Write-Section 'Junk files'

# The update download cache is in use by Windows Update and BITS. Never force-stop dependents.
$servicesToRestart = @()
if (-not $DryRun) {
    foreach ($name in 'wuauserv', 'bits') {
        try {
            $service = Get-Service -Name $name -ErrorAction Stop
            if ($service.Status -eq 'Running') {
                # Record before issuing Stop-Service: even a timeout/error may occur after state changes.
                $servicesToRestart += $name
                Stop-Service -Name $name -ErrorAction Stop
                $check = Get-Service -Name $name -ErrorAction Stop
                $check.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(15))
                if ((Get-Service -Name $name -ErrorAction Stop).Status -ne 'Stopped') { throw 'Service did not reach Stopped state.' }
            }
        } catch {
            Write-Fail "Cannot safely clean update cache because $name could not be stopped and verified: $($_.Exception.Message)"
            $script:cachePrerequisiteFailed = $true
            break
        }
    }
}
if (-not $script:cachePrerequisiteFailed) { Clear-FolderContents "$env:SystemRoot\SoftwareDistribution\Download" }
foreach ($name in $servicesToRestart) {
    try {
        Start-Service -Name $name -ErrorAction Stop
        $check = Get-Service -Name $name -ErrorAction Stop
        $check.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(15))
        if ((Get-Service -Name $name -ErrorAction Stop).Status -ne 'Running') { throw 'Service did not return to Running state.' }
    } catch { Write-Fail "Could not restore service $name to Running after cache cleanup: $($_.Exception.Message)" }
}

if (-not $DryRun) {
    try {
        Delete-DeliveryOptimizationCache -Force -ErrorAction Stop
        Write-Info 'Delivery Optimization cache deletion command returned without an error; this cmdlet provides no post-delete inventory for independent verification.'
    } catch {
        Write-Warn "Delivery Optimization cache was not touched: $($_.Exception.Message)"
    }
}

# Preserve existing diagnostic records and crash dumps; these are troubleshooting evidence.
Write-Info 'existing WER reports, crash dumps, diagnostic transcripts and MEMORY.DMP are preserved'


if ($answers['traces']) {
    Write-Section 'Local activity traces (all user profiles)'

    # Histories in the registry of every profile.
    foreach ($key in 'RunMRU', 'TypedPaths', 'WordWheelQuery', 'RecentDocs',
                     'ComDlg32\OpenSavePidlMRU', 'ComDlg32\LastVisitedPidlMRU',
                     'ComDlg32\LastVisitedPidlMRULegacy', 'ComDlg32\CIDSizeMRU', 'ComDlg32\FirstFolder') {
        Add-UserClear "$explorerKey\$key"
    }
    foreach ($guid in '{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}', '{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}') {
        Add-UserClear "$explorerKey\UserAssist\$guid\Count"
    }
    foreach ($key in 'AppLaunch', 'AppSwitched', 'ShowJumpView', 'TrayButtonClicked') {
        Add-UserClear "$explorerKey\FeatureUsage\$key"
    }
    Add-UserClear 'Software\Microsoft\Windows\CurrentVersion\Search\JumplistData'
    Add-UserClear 'Software\Microsoft\Windows\Shell\BagMRU'
    Add-UserClear 'Software\Microsoft\Windows\Shell\Bags'
    Add-UserClear 'Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store'
    Add-UserClear 'Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Persisted'
    Invoke-UserOperations

    # Files of every profile.
    Clear-ProfileFolder 'AppData\Roaming\Microsoft\Windows\Recent'
    Remove-ProfileFiles 'AppData\Local\Microsoft\Windows\Explorer' 'thumbcache_*.db'
    Remove-ProfileFiles 'AppData\Local\Microsoft\Windows\Explorer' 'iconcache_*.db'
    Clear-ProfileFolder 'AppData\Local\Microsoft\Windows\INetCache'
    Clear-ProfileFolder 'AppData\Local\Microsoft\Windows\INetCookies'
    Clear-ProfileFolder 'AppData\Local\Microsoft\Windows\History'
    Clear-ProfileFolder 'AppData\Local\Microsoft\Windows\WebCache'
    Clear-ProfileFolder 'AppData\Local\ConnectedDevicesPlatform'
    Remove-ProfileFiles 'AppData\Local\Microsoft\Windows\Notifications' 'wpndatabase.db*'
    Remove-ProfileFolder 'AppData\Local\CoreAIPlatform.00'
    Clear-ProfileFolder 'AppData\Local\Packages\Microsoft.Windows.ContentDeliveryManager_cw5n1h2txyewy\LocalState\Assets'
    Clear-ProfileFolder 'AppData\Local\Packages\Microsoft.Windows.ContentDeliveryManager_cw5n1h2txyewy\TempState'

    # System-wide activity traces. SetupAPI, Panther, WER and crash evidence are intentionally preserved.
    Remove-FilesByPattern "$env:SystemRoot\Prefetch" '*.pf'
    Remove-FilesByPattern "$env:SystemRoot\Prefetch" 'Layout.ini'

    # The search index lists the names (and parts of the content) of your files.
    $searchWasRunning = $false
    $searchCanClean = $true
    try {
        $searchService = Get-Service -Name 'WSearch' -ErrorAction Stop
        $searchWasRunning = ($searchService.Status -eq 'Running')
        if ($searchWasRunning -and (-not $DryRun)) {
            Stop-Service -Name 'WSearch' -ErrorAction Stop
            $stoppedSearch = Get-Service -Name 'WSearch' -ErrorAction Stop
            $stoppedSearch.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(15))
            if ((Get-Service -Name 'WSearch' -ErrorAction Stop).Status -ne 'Stopped') { throw 'Windows Search did not reach Stopped state.' }
        }
    } catch {
        Write-Fail "Windows Search could not be stopped and verified; the search index will be preserved: $($_.Exception.Message)"
        $searchCanClean = $false
    }
    if ($searchCanClean) { Clear-FolderContents "$env:ProgramData\Microsoft\Search\Data\Applications\Windows" -Quiet }
    if ($searchWasRunning -and (-not $DryRun)) {
        try {
            Start-Service -Name 'WSearch' -ErrorAction Stop
            $startedSearch = Get-Service -Name 'WSearch' -ErrorAction Stop
            $startedSearch.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(15))
            if ((Get-Service -Name 'WSearch' -ErrorAction Stop).Status -ne 'Running') { throw 'Windows Search did not return to Running state.' }
        } catch { Write-Fail "Could not restore Windows Search to Running state: $($_.Exception.Message)" }
    }

    # SRUM is Windows-managed state; do not seize ownership or delete its database.
    Write-Info 'SRUM database preserved; this cleanup option does not delete SRUM data'
}

if ($answers['eventlogs']) {
    Write-Section 'Windows event logs'
    if ($DryRun) {
        Write-Info 'would clear all event logs'
    } else {
        try {
            $logNames = @(& wevtutil.exe el 2>$null)
            $listExit = $LASTEXITCODE
            if ($listExit -ne 0) { throw "wevtutil el failed with exit code $listExit" }
            $cleared = 0
            $failedLogs = 0
            foreach ($logName in $logNames) {
                & wevtutil.exe cl "$logName" 2>&1 | Out-Null
                $clearExit = $LASTEXITCODE
                if ($clearExit -eq 0) { $cleared++ } else { $failedLogs++; Write-Fail "event log '$logName' could not be cleared (wevtutil exit code $clearExit)" }
            }
            Write-Info "$cleared of $($logNames.Count) event logs cleared; analytic/debug logs and protected logs may remain"
            if ($failedLogs -eq 0) { Write-Ok 'all enumerated event logs accepted the clear request' }
        } catch { Write-Fail "event log inventory/clear failed: $($_.Exception.Message)" }
    }
}


Write-Section 'Windows Update leftovers (component store)'
if ($DryRun) {
    Write-Info 'would run: DISM /Online /Cleanup-Image /StartComponentCleanup'
} else {
    Write-Info 'running DISM (this can take several minutes) ...'
    & dism.exe /Online /Cleanup-Image /StartComponentCleanup | Out-Null
    if ($LASTEXITCODE -eq 0) {
        Write-Ok 'DISM component cleanup completed (command exit code 0)'
    } elseif ($LASTEXITCODE -eq 3010) {
        Write-Warn 'DISM component cleanup completed but Windows requires a restart (exit code 3010)'
        $script:restartNeeded = $true
    } else {
        Write-Fail "DISM failed with exit code $LASTEXITCODE"
    }
}



# =============================================================================
# Summary
# =============================================================================

Write-Section 'Summary'

if ($DryRun) {
    Write-Host '  Dry run finished. No persistent Windows configuration changes were requested; transcript/log files and temporary hive mounts may have occurred.' -ForegroundColor Magenta
} else {
    $freeAfter = (Get-PSDrive -Name $systemDrive.Substring(0, 1)).Free
    Write-Host ('  Changes that worked : {0}' -f $script:okCount) -ForegroundColor Green
    Write-Host ('  Disk space freed    : {0:N2} GB' -f (($freeAfter - $freeBefore) / 1GB))

    if ($script:warnings.Count -gt 0) {
        Write-Host ('  Warnings            : {0}' -f $script:warnings.Count) -ForegroundColor Yellow
        foreach ($message in $script:warnings) {
            Write-Host "    - $message" -ForegroundColor Yellow
        }
    }

    if ($script:failures.Count -eq 0) {
        Write-Host '  Nothing failed.' -ForegroundColor Green
    } else {
        Write-Host ('  Changes that FAILED : {0}' -f $script:failures.Count) -ForegroundColor Red
        foreach ($message in $script:failures) {
            Write-Host "    - $message" -ForegroundColor Red
        }
    }

    Write-Host "  Log and backups     : $logFolder"
    Write-Host '  To undo the settings: .\Win11-DeepDebloat.ps1 -Restore'
    if ($script:restartNeeded) { Write-Host '  Restart required to complete one or more pending operations.' -ForegroundColor Yellow }
    else { Write-Host '  Restart recommended to apply all service and shell changes.' -ForegroundColor Yellow }
}

} finally {
    Close-UserHives
    try {
        Stop-Transcript | Out-Null
    } catch {
        # No transcript was running; nothing to stop.
        $null = $_
    }
}

# END OF SCRIPT (if your copy does not end with this line, it is incomplete)
