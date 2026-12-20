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
      - Windows Security: stop sending file samples
      - preinstalled junk apps (Bing apps, Solitaire, Feedback Hub, M365 companions, ...)
      - obsolete or risky Windows features (PowerShell 2.0, SMB1, Recall, Steps Recorder, ...)
      - junk files (temp files of all profiles, error reports, crash dumps, update download cache,
        diagnostic transcripts)
      - every per-user setting is written to ALL user profiles and to the Default profile

    You are asked (y or n, any case) about things only some people use: Camera, Photos, Xbox,
    Phone Link, WhatsApp and other social apps, OneDrive, Edge, Office, printing, Bluetooth,
    location, clipboard history, recent-files tracking, app permissions, network name broadcasts,
    local activity traces, hibernation, crash dumps, deleting Windows.old (no rollback afterwards), ...
    Type d at any question to take the default for all remaining questions.

    Every change is checked afterwards and reported as [ OK ], [WARN] or [FAIL]. Before anything is
    changed the script creates a restore point and a journal of every old value in
    %ProgramData%\Win11DeepDebloat, which -Restore uses to put settings back.

    Not touched: Windows Update, Microsoft Defender protection, the Microsoft Store, winget, drivers,
    the WebView2 runtime.

.PARAMETER DryRun
    Show what would be done. Nothing is changed. Other users' registry hives are loaded temporarily
    to read them.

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
#>

[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$UseDefaults,
    [switch]$Strict,
    [switch]$Restore
)

$scriptVersion = '2.1.1'

# Counters and lists used by the summary at the end.
$script:okCount         = 0
$script:failures        = New-Object System.Collections.Generic.List[string]
$script:warnings        = New-Object System.Collections.Generic.List[string]
$script:attemptedApps   = New-Object System.Collections.Generic.List[string]
$script:softApps        = @{}
$script:takeDefaults    = $false
$script:restartNeeded   = $false
$script:lastRegistryOk  = $false
$script:journalFile     = $null
$script:backupFolder    = $null
$script:userHives       = @()
$script:userOps         = New-Object System.Collections.Generic.List[object]
$script:allTasks        = $null
$script:capabilities    = $null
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
$stamp           = Get-Date -Format 'yyyyMMdd-HHmmss'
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

    if (-not $script:journalFile) { return }

    $existed = $false
    $kind    = ''
    $text    = ''
    try {
        if (Test-Path -LiteralPath $Path) {
            $key = Get-Item -LiteralPath $Path -ErrorAction Stop
            if (@($key.GetValueNames()) -contains $Name) {
                $existed = $true
                $kind    = [string]$key.GetValueKind($Name)
                $raw     = $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                if ($raw -is [byte[]]) {
                    $text = (($raw | ForEach-Object { $_.ToString('x2') }) -join '')
                } elseif ($raw -is [string[]]) {
                    $text = ($raw -join '|')
                } else {
                    $text = [string]$raw
                }
            }
        }
    } catch {
        # The old value cannot be read, so it cannot be restored. Nothing is journaled for it.
        return
    }

    [pscustomobject]@{
        Owner   = $Owner
        Path    = $Rel
        Name    = $Name
        Existed = $existed
        Kind    = $kind
        Value   = $text
    } | Export-Csv -LiteralPath $script:journalFile -Append -NoTypeInformation -Encoding UTF8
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

        $actual = (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name
        if ("$actual" -eq "$Value") {
            $script:okCount++
            $script:lastRegistryOk = $true
        } else {
            Write-Fail "$Path\$Name is '$actual' but should be '$Value'"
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

    if (-not (Test-Path -LiteralPath $Path)) { return }
    $key = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $key) { return }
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

    if (-not (Test-Path -LiteralPath $Path)) { return }
    if ($DryRun) {
        Write-Info "would clear $Path"
        return
    }

    try {
        $key = Get-Item -LiteralPath $Path -ErrorAction Stop
        foreach ($valueName in @($key.GetValueNames())) {
            if ($valueName -ne '') {
                Remove-ItemProperty -LiteralPath $Path -Name $valueName -ErrorAction SilentlyContinue
            }
        }
        foreach ($child in @(Get-ChildItem -LiteralPath $Path -ErrorAction SilentlyContinue)) {
            Remove-Item -LiteralPath $child.PSPath -Recurse -Force -ErrorAction SilentlyContinue
        }
        $script:okCount++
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
    $profileList = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'

    $loaded = @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue |
        ForEach-Object { $_.PSChildName })

    $counter = 0
    foreach ($entry in @(Get-ChildItem -LiteralPath $profileList -ErrorAction SilentlyContinue)) {
        $sid = $entry.PSChildName
        if ($sid -notmatch '^S-1-(5-21|12-1)-\d+-\d+-\d+-\d+$') { continue }   # local/Microsoft accounts and Entra ID accounts

        $info   = Get-ItemProperty -LiteralPath $entry.PSPath -ErrorAction SilentlyContinue
        $folder = [Environment]::ExpandEnvironmentVariables([string]$info.ProfileImagePath)
        if ([string]::IsNullOrWhiteSpace($folder)) { continue }
        $label = Split-Path -Leaf $folder

        if ($loaded -contains $sid) {
            $found.Add([pscustomobject]@{
                Owner    = $sid
                Label    = $label
                Root     = "Registry::HKEY_USERS\$sid"
                Folder   = $folder
                TempName = ''
            })
            continue
        }

        $hiveFile = Join-Path $folder 'NTUSER.DAT'
        if (-not (Test-Path -LiteralPath $hiveFile)) {
            Write-Info "profile $label has no NTUSER.DAT; skipped"
            continue
        }

        $tempName = "DeepDebloat_$counter"
        $counter++
        & reg.exe load "HKU\$tempName" $hiveFile 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) {
            $found.Add([pscustomobject]@{
                Owner    = $sid
                Label    = $label
                Root     = "Registry::HKEY_USERS\$tempName"
                Folder   = $folder
                TempName = $tempName
            })
        } else {
            Write-Warn "The registry of user $label could not be loaded (the profile may be in use). Its settings were not changed."
        }
    }

    # The Default profile is the template for every new user.
    $defaultFolder = ''
    $listInfo = Get-ItemProperty -LiteralPath $profileList -ErrorAction SilentlyContinue
    if ($listInfo -and $listInfo.Default) {
        $defaultFolder = [Environment]::ExpandEnvironmentVariables([string]$listInfo.Default)
    }
    if ($defaultFolder -eq '') { $defaultFolder = "$systemDrive\Users\Default" }

    $defaultHive = Join-Path $defaultFolder 'NTUSER.DAT'
    if (Test-Path -LiteralPath $defaultHive) {
        $tempName = "DeepDebloat_$counter"
        & reg.exe load "HKU\$tempName" $defaultHive 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) {
            $found.Add([pscustomobject]@{
                Owner    = 'DEFAULT'
                Label    = 'Default profile (new users)'
                Root     = "Registry::HKEY_USERS\$tempName"
                Folder   = $defaultFolder
                TempName = $tempName
            })
        } else {
            Write-Warn 'The Default profile registry could not be loaded. New users will not inherit the per-user settings.'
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

    $operations = @($script:userOps)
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
                    $key = Get-Item -LiteralPath $target -ErrorAction SilentlyContinue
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
    $users = New-Object System.Collections.Generic.List[string]
    foreach ($hive in @($script:userHives)) {
        if ($hive.Owner -eq 'DEFAULT') { continue }

        $path    = $hive.Root + '\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
        $folders = Get-ItemProperty -LiteralPath $path -ErrorAction SilentlyContinue
        if (-not $folders) { continue }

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

# Stops a service and sets its start type to Disabled.
function Disable-WindowsService {
    param([string]$Name)

    $service = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $service) {
        Write-Info "service $Name does not exist on this PC"
        return
    }
    if ("$($service.StartType)" -eq 'Disabled') {
        Write-Info "service $Name is already disabled"
        return
    }
    if ($DryRun) {
        Write-Info "would disable service $Name"
        return
    }

    try {
        Save-ServiceState $Name

        if ($service.Status -ne 'Stopped') {
            try {
                Stop-Service -Name $Name -Force -ErrorAction Stop
            } catch {
                Write-Info "service $Name cannot be stopped right now; it stays off after the next restart"
            }
        }

        $viaRegistry = $false
        try {
            Set-Service -Name $Name -StartupType Disabled -ErrorAction Stop
        } catch {
            # Some services refuse Set-Service. Writing the Start value in the registry is the second try.
            Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$Name" -Name 'Start' -Value 4
            if (-not $script:lastRegistryOk) { return }
            $viaRegistry = $true
        }

        if ($viaRegistry) {
            Write-Ok "service $Name disabled through the registry (takes effect after the next restart)"
            $script:restartNeeded = $true
        } elseif ("$((Get-Service -Name $Name).StartType)" -eq 'Disabled') {
            Write-Ok "service $Name disabled"
        } else {
            Write-Fail "service $Name is not disabled"
        }
    } catch {
        Write-Fail "service ${Name}: $($_.Exception.Message)"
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
        foreach ($instance in @(Get-Service -Name "${Name}_*" -ErrorAction SilentlyContinue)) {
            Stop-Service -InputObject $instance -Force -ErrorAction SilentlyContinue
        }
        Write-Ok "user service $Name disabled (Start = 4)"
    }
}

function Get-AllTasks {
    if ($null -eq $script:allTasks) {
        $script:allTasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue)
    }
    return $script:allTasks
}

# Remembers a task that was enabled before this tool disabled it.
function Add-TaskJournal {
    param($Task)

    if (-not $script:backupFolder) { return }
    [pscustomobject]@{ TaskPath = $Task.TaskPath; TaskName = $Task.TaskName } |
        Export-Csv -LiteralPath (Join-Path $script:backupFolder 'tasks-disabled.csv') -Append -NoTypeInformation -Encoding UTF8
}

# Disables every scheduled task whose folder matches Path and whose name matches Name.
# Both are -like patterns. A Path ending in * also matches subfolders.
function Disable-ScheduledTaskPattern {
    param(
        [string]$Path,
        [string]$Name = '*'
    )

    $found = @(Get-AllTasks | Where-Object { ($_.TaskPath -like $Path) -and ($_.TaskName -like $Name) })
    if ($found.Count -eq 0) {
        Write-Info "no task like $Path$Name on this PC"
        return
    }

    foreach ($cached in $found) {
        $full = "$($cached.TaskPath)$($cached.TaskName)"

        # The list of tasks was read earlier; look at the task again in case it changed or is gone.
        $task = Get-ScheduledTask -TaskPath $cached.TaskPath -TaskName $cached.TaskName -ErrorAction SilentlyContinue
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
    param(
        [string]$DisplayName,
        [string]$Program,
        [string]$Service
    )

    if ($DryRun) {
        Write-Info "would add firewall rule: $DisplayName"
        return
    }

    try {
        Get-NetFirewallRule -DisplayName $DisplayName -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue

        if ($Service) {
            New-NetFirewallRule -DisplayName $DisplayName -Group $firewallGroup -Direction Outbound -Action Block -Service $Service -ErrorAction Stop | Out-Null
        } else {
            New-NetFirewallRule -DisplayName $DisplayName -Group $firewallGroup -Direction Outbound -Action Block -Program $Program -ErrorAction Stop | Out-Null
        }

        $rule = Get-NetFirewallRule -DisplayName $DisplayName -ErrorAction Stop
        if ("$($rule.Enabled)" -eq 'True') {
            Write-Ok "firewall rule: $DisplayName"
        } else {
            Write-Fail "firewall rule exists but is disabled: $DisplayName"
        }
    } catch {
        Write-Fail "firewall rule ${DisplayName}: $($_.Exception.Message)"
    }
}

# Block rules only work while the firewall profile is on.
function Test-FirewallProfiles {
    $off = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue |
        Where-Object { "$($_.Enabled)" -ne 'True' } |
        ForEach-Object { $_.Name })
    if ($off.Count -gt 0) {
        Write-Warn "Windows Firewall is off for: $($off -join ', '). The block rules do nothing for those profiles."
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

    if (-not $script:backupFolder) { return }
    $file = Join-Path $script:backupFolder 'removed-apps.txt'
    foreach ($package in @($Installed))   { Add-Content -LiteralPath $file -Value "installed    $($package.PackageFullName)" }
    foreach ($package in @($Provisioned)) { Add-Content -LiteralPath $file -Value "provisioned  $($package.PackageName)" }
}

# Removes an app for all users and from the Windows image (so new users do not get it).
# -Soft marks apps that some Windows builds refuse to remove; they are reported as a warning.
function Remove-StoreApp {
    param(
        [string]$Name,
        [switch]$Soft
    )

    $installed   = @($script:installedApps   | Where-Object { $_.Name -eq $Name })
    $provisioned = @($script:provisionedApps | Where-Object { $_.DisplayName -eq $Name })

    if (($installed.Count + $provisioned.Count) -eq 0) {
        Write-Info "$Name is not installed"
        return
    }
    if ($DryRun) {
        Write-Info "would remove $Name"
        return
    }

    Write-Info "removing $Name ..."
    $script:attemptedApps.Add($Name)
    if ($Soft) { $script:softApps[$Name] = $true }
    Save-AppJournal -Installed $installed -Provisioned $provisioned

    foreach ($package in $installed) {
        try {
            Remove-AppxPackage -Package $package.PackageFullName -AllUsers -ErrorAction Stop
        } catch {
            $text = ($_.Exception.Message -replace '\s+', ' ').Trim()
            if ($Soft -or ($text -match '0x80073CFA|NonRemovable')) {
                $script:softApps[$Name] = $true
                Write-Info "$Name is protected by this Windows build: $text"
            } else {
                Write-Fail "$Name (installed copy): $text"
            }
        }
    }

    foreach ($package in $provisioned) {
        try {
            Remove-AppxProvisionedPackage -Online -PackageName $package.PackageName -ErrorAction Stop | Out-Null
        } catch {
            $text = ($_.Exception.Message -replace '\s+', ' ').Trim()
            if ($Soft -or ($text -match '0x80073CFA|NonRemovable')) {
                $script:softApps[$Name] = $true
                Write-Info "$Name (Windows image copy) is protected by this Windows build: $text"
            } else {
                Write-Fail "$Name (Windows image copy): $text"
            }
        }
    }
}

# Looks again, after the removals, to see whether the packages are really gone.
function Confirm-AppsRemoved {
    if ($script:attemptedApps.Count -eq 0) { return }

    $nowInstalled   = @(Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue)
    $nowProvisioned = @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue)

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

    if ($null -eq $script:capabilities) {
        Write-Info 'reading the list of Windows capabilities (this can take a minute) ...'
        try {
            $script:capabilities = @(Get-WindowsCapability -Online -ErrorAction Stop)
        } catch {
            $script:capabilities = @()
            Write-Warn "Could not read the Windows capabilities: $($_.Exception.Message)"
        }
    }

    $hits = @($script:capabilities | Where-Object { ($_.Name -like $Pattern) -and ("$($_.State)" -eq 'Installed') })
    if ($hits.Count -eq 0) {
        Write-Info "capability $Pattern is not installed"
        return
    }

    foreach ($capability in $hits) {
        if ($DryRun) {
            Write-Info "would remove capability $($capability.Name)"
            continue
        }

        try {
            Remove-WindowsCapability -Online -Name $capability.Name -ErrorAction Stop | Out-Null

            $after = Get-WindowsCapability -Online -Name $capability.Name -ErrorAction Stop
            if ("$($after.State)" -eq 'Installed') {
                Write-Fail "capability $($capability.Name) is still installed"
            } else {
                Write-Ok "capability $($capability.Name) removed"
                if ($script:backupFolder) {
                    Add-Content -LiteralPath (Join-Path $script:backupFolder 'features-removed.txt') -Value "capability:$($capability.Name)"
                }
            }
        } catch {
            Write-Fail "capability $($capability.Name): $($_.Exception.Message)"
        }
    }
}

# Turns off one Windows optional feature and checks the result.
# DisablePending means the feature goes away at the next restart; that counts as success.
function Disable-OptionalFeatureChecked {
    param([string]$Name)

    try {
        $state = Get-WindowsOptionalFeature -Online -FeatureName $Name -ErrorAction Stop
    } catch {
        $state = $null
    }

    if (-not $state) {
        Write-Info "feature $Name does not exist on this PC"
        return
    }
    if ("$($state.State)" -like 'Disable*') {
        Write-Info "feature $Name is already off"
        return
    }
    if ($DryRun) {
        Write-Info "would turn off feature $Name"
        return
    }

    try {
        Disable-WindowsOptionalFeature -Online -FeatureName $Name -NoRestart -ErrorAction Stop | Out-Null

        $after = (Get-WindowsOptionalFeature -Online -FeatureName $Name -ErrorAction Stop).State
        if ("$after" -like 'Disabled*') {
            Write-Ok "feature $Name turned off"
        } elseif ("$after" -eq 'DisablePending') {
            Write-Ok "feature $Name turned off (finishes after the next restart)"
            $script:restartNeeded = $true
        } else {
            Write-Fail "feature $Name is still on"
            return
        }
        if ($script:backupFolder) {
            Add-Content -LiteralPath (Join-Path $script:backupFolder 'features-removed.txt') -Value "feature:$Name"
        }
    } catch {
        Write-Fail "feature ${Name}: $($_.Exception.Message)"
    }
}


# =============================================================================
# Files and folders
# =============================================================================

# Safety net for every delete helper: refuses drive roots, system folders and whole user profiles.
function Test-SafeDeletePath {
    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }

    $full = $Path.TrimEnd('\')
    if ($full -notmatch '^[A-Za-z]:\\') { return $false }

    $relative = $full.Substring(3).ToLowerInvariant()
    if ($relative -eq '') { return $false }

    $blocked = @(
        'windows', 'windows\system32', 'windows\syswow64', 'windows\winsxs', 'windows\servicing',
        'users', 'program files', 'program files (x86)', 'programdata', 'documents and settings',
        'system volume information', 'recovery', 'boot', 'efi'
    )
    if ($blocked -contains $relative) { return $false }

    # A whole user profile (C:\Users\name) is never deleted, only folders inside it.
    if ($relative -match '^users\\[^\\]+$') { return $false }

    return $true
}

# Deletes a file or folder. Junctions and symbolic links are removed as links; their target is never entered.
function Remove-PathSafely {
    param([string]$Path)

    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item) { return }

    if (-not $item.PSIsContainer) {
        Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
        return
    }

    # 0x400 is the ReparsePoint flag: junctions and symbolic links.
    if (([int]$item.Attributes -band 0x400) -ne 0) {
        & cmd.exe /c rmdir "$Path" 2>&1 | Out-Null
        return
    }

    try {
        [System.IO.Directory]::Delete($Path, $true)
    } catch {
        $null = $_
    }
    if (Test-Path -LiteralPath $Path) {
        & cmd.exe /c rd /s /q "$Path" 2>&1 | Out-Null
    }
}

# Empties a folder but keeps the folder itself. Files that are in use are left alone.
function Clear-FolderContents {
    param(
        [string]$Path,
        [switch]$Quiet
    )

    if (-not (Test-SafeDeletePath $Path)) {
        Write-Info "refusing to touch '$Path'"
        return
    }
    if (-not (Test-Path -LiteralPath $Path)) {
        if (-not $Quiet) { Write-Info "$Path does not exist" }
        return
    }

    $children = @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue)
    if ($children.Count -eq 0) {
        if (-not $Quiet) { Write-Info "$Path is already empty" }
        return
    }
    if ($DryRun) {
        Write-Info "would empty $Path ($($children.Count) items)"
        return
    }

    foreach ($child in $children) { Remove-PathSafely -Path $child.FullName }

    $left = @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue).Count
    if ($left -eq 0) {
        Write-Ok "emptied $Path"
    } else {
        Write-Info "emptied $Path ($left items are in use and were left alone)"
    }
}

# Deletes the files of one folder that match a filter (for example thumbcache_*.db).
function Remove-FilesByPattern {
    param(
        [string]$Folder,
        [string]$Filter
    )

    if (-not (Test-SafeDeletePath $Folder)) { return }
    if (-not (Test-Path -LiteralPath $Folder)) { return }

    $files = @(Get-ChildItem -LiteralPath $Folder -Filter $Filter -Force -File -ErrorAction SilentlyContinue)
    if ($files.Count -eq 0) { return }
    if ($DryRun) {
        Write-Info "would delete $($files.Count) file(s) $Filter in $Folder"
        return
    }

    foreach ($file in $files) { Remove-Item -LiteralPath $file.FullName -Force -ErrorAction SilentlyContinue }

    $left = @(Get-ChildItem -LiteralPath $Folder -Filter $Filter -Force -File -ErrorAction SilentlyContinue).Count
    if ($left -eq 0) {
        Write-Ok "deleted $($files.Count) file(s) $Filter in $Folder"
    } else {
        Write-Info "deleted $($files.Count - $left) of $($files.Count) file(s) $Filter in $Folder ($left in use)"
    }
}

# Folders that are protected by TrustedInstaller (Windows.old, $Windows.~BT, ...): take ownership, then delete.
function Remove-LockedFolder {
    param([string]$Path)

    if (-not (Test-SafeDeletePath $Path)) {
        Write-Info "refusing to touch '$Path'"
        return
    }
    if (-not (Test-Path -LiteralPath $Path)) {
        Write-Info "$Path does not exist"
        return
    }
    if ($DryRun) {
        Write-Info "would delete $Path"
        return
    }

    try {
        # icacls with a SID works in every Windows language. takeown /d expects a localized "yes" letter,
        # so it is only a second attempt here.
        & icacls.exe $Path /setowner '*S-1-5-32-544' /t /c /q 2>&1 | Out-Null
        & takeown.exe /f $Path /r /d y 2>&1 | Out-Null
        & icacls.exe $Path /grant '*S-1-5-32-544:F' /t /c /q 2>&1 | Out-Null
        & cmd.exe /c rd /s /q "$Path" 2>&1 | Out-Null

        if (Test-Path -LiteralPath $Path) {
            Write-Fail "$Path could not be removed completely"
        } else {
            Write-Ok "deleted $Path"
        }
    } catch {
        Write-Fail "${Path}: $($_.Exception.Message)"
    }
}

# One protected file (for example the telemetry database): take ownership, then delete it.
function Remove-LockedFile {
    param([string]$Path)

    if (-not (Test-SafeDeletePath $Path)) { return }
    if (-not (Test-Path -LiteralPath $Path)) { return }
    if ($DryRun) {
        Write-Info "would delete $Path"
        return
    }

    try {
        & icacls.exe $Path /setowner '*S-1-5-32-544' /c /q 2>&1 | Out-Null
        & takeown.exe /f $Path 2>&1 | Out-Null
        & icacls.exe $Path /grant '*S-1-5-32-544:F' /c /q 2>&1 | Out-Null
        Remove-Item -LiteralPath $Path -Force -ErrorAction Stop
        Write-Ok "deleted $Path"
    } catch {
        Write-Info "$Path is in use and was left in place"
    }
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
        if (-not (Test-Path -LiteralPath $target)) { continue }

        if ($DryRun) {
            Write-Info "would delete $target"
            continue
        }

        Remove-PathSafely -Path $target
        if (Test-Path -LiteralPath $target) {
            Write-Info "$target is partly in use and was left in place"
        } else {
            Write-Ok "deleted $target"
        }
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
    $redirected = @(Get-OneDriveRedirectedUsers)
    if ($redirected.Count -gt 0) {
        Write-Fail "OneDrive was NOT removed: Desktop, Documents or Pictures of $($redirected -join ', ') are stored in OneDrive. Move them back first."
        return
    }
    if ($DryRun) {
        Write-Info 'would uninstall OneDrive and stop it from coming back'
        return
    }

    Stop-Process -Name OneDrive -Force -ErrorAction SilentlyContinue

    $setup = Join-Path $env:SystemRoot 'System32\OneDriveSetup.exe'
    if (-not (Test-Path -LiteralPath $setup)) {
        $setup = Join-Path $env:SystemRoot 'SysWOW64\OneDriveSetup.exe'
    }
    if (-not (Test-Path -LiteralPath $setup)) {
        Write-Fail 'OneDriveSetup.exe was not found'
        return
    }

    try {
        Start-Process -FilePath $setup -ArgumentList '/uninstall' -Wait -ErrorAction Stop

        # A per-machine installation has its own uninstaller inside Program Files.
        $machineSetup = @(Get-ChildItem -LiteralPath "$env:ProgramFiles\Microsoft OneDrive" -Filter 'OneDriveSetup.exe' -Recurse -File -ErrorAction SilentlyContinue) |
            Select-Object -First 1
        if ($machineSetup) {
            Start-Process -FilePath $machineSetup.FullName -ArgumentList '/uninstall /allusers' -Wait -ErrorAction Stop
        }
    } catch {
        Write-Fail "OneDrive uninstall: $($_.Exception.Message)"
        return
    }

    $leftovers = @(
        "$env:LOCALAPPDATA\Microsoft\OneDrive\OneDrive.exe",
        "$env:ProgramFiles\Microsoft OneDrive\OneDrive.exe"
    ) | Where-Object { Test-Path -LiteralPath $_ }

    if (@($leftovers).Count -gt 0) {
        Write-Fail "OneDrive is still installed: $(@($leftovers) -join ', ')"
        return
    }
    Write-Ok 'OneDrive removed'

    # The uninstaller only works for the account that runs it. Other accounts keep their own copy.
    foreach ($profileFolder in @(Get-ProfileFolders)) {
        $otherCopy = Join-Path $profileFolder 'AppData\Local\Microsoft\OneDrive\OneDrive.exe'
        if ((Test-Path -LiteralPath $otherCopy) -and ($profileFolder -ne $env:USERPROFILE)) {
            Write-Warn "OneDrive is still installed for $(Split-Path -Leaf $profileFolder). Run this script from that account to remove it."
        }
    }

    # Stop it from coming back: policy, the first-sign-in installer of every profile, scheduled tasks.
    Set-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OneDrive' -Name 'DisableFileSyncNGSC' -Value 1
    Add-UserDelete -SubKey 'Software\Microsoft\Windows\CurrentVersion\Run' -Name 'OneDriveSetup'
    Add-UserDelete -SubKey 'Software\Microsoft\Windows\CurrentVersion\Run' -Name 'OneDrive'
    Disable-ScheduledTaskPattern -Path '\' -Name 'OneDrive*'

    foreach ($folder in @("$env:ProgramData\Microsoft OneDrive", "$env:ProgramFiles\Microsoft OneDrive")) {
        if (Test-Path -LiteralPath $folder) { Remove-LockedFolder -Path $folder }
    }

    # Leftover program folders are deleted only for profiles where OneDrive is really gone.
    foreach ($profileFolder in @(Get-ProfileFolders)) {
        $programFolder = Join-Path $profileFolder 'AppData\Local\Microsoft\OneDrive'
        if (-not (Test-Path -LiteralPath $programFolder)) { continue }
        if (Test-Path -LiteralPath (Join-Path $programFolder 'OneDrive.exe')) { continue }

        Remove-PathSafely -Path $programFolder
        if (Test-Path -LiteralPath $programFolder) {
            Write-Info "$programFolder is partly in use and was left in place"
        } else {
            Write-Ok "deleted $programFolder"
        }
    }

    # The empty OneDrive folder in the profile is removed only when it holds no files at all,
    # and only for profiles where OneDrive itself is gone.
    foreach ($profileFolder in @(Get-ProfileFolders)) {
        $oneDriveFolder = Join-Path $profileFolder 'OneDrive'
        if (-not (Test-Path -LiteralPath $oneDriveFolder)) { continue }
        if (Test-Path -LiteralPath (Join-Path $profileFolder 'AppData\Local\Microsoft\OneDrive\OneDrive.exe')) { continue }

        $files = @(Get-ChildItem -LiteralPath $oneDriveFolder -Recurse -Force -File -ErrorAction SilentlyContinue)
        if ($files.Count -eq 0) {
            Remove-PathSafely -Path $oneDriveFolder
            Write-Ok "removed the empty folder $oneDriveFolder"
        } else {
            Write-Info "$oneDriveFolder still contains $($files.Count) file(s) and was kept"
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
        foreach ($entry in @(Get-ChildItem -LiteralPath $location -ErrorAction SilentlyContinue)) {
            if ($entry.PSChildName -notmatch 'Edge|IEXPLORE') { $names.Add($entry.PSChildName) }
        }
    }
    return @($names | Select-Object -Unique)
}

function Remove-Edge {
    $edgeExe = Join-Path $programFilesX86 'Microsoft\Edge\Application\msedge.exe'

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
    $entry = Get-ItemProperty -LiteralPath $uninstallKey -ErrorAction SilentlyContinue
    if ((-not $entry) -or (-not $entry.UninstallString)) {
        Write-Info 'Microsoft Edge has no uninstall entry'
        return
    }

    Stop-Process -Name msedge -Force -ErrorAction SilentlyContinue

    try {
        # The command looks like:  "C:\...\setup.exe" --uninstall --msedge --system-level --verbose-logging
        $parts = $entry.UninstallString -split '"', 3
        $setupExe = $parts[1]
        $setupArguments = $parts[2].Trim() + ' --force-uninstall'
        Start-Process -FilePath $setupExe -ArgumentList $setupArguments -Wait -ErrorAction Stop
    } catch {
        Write-Fail "Edge uninstall: $($_.Exception.Message)"
        return
    }

    if (Test-Path -LiteralPath $edgeExe) {
        Write-Fail 'Edge is still installed. Outside the EEA, Windows can block removing it.'
        return
    }

    Write-Ok 'Edge removed (the WebView2 runtime and its updater stay on purpose; other apps need them)'

    # Keep Windows and the Edge updater from installing Edge again. Only Edge Stable is blocked;
    # the WebView2 runtime keeps updating.
    Set-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\EdgeUpdate' -Name 'Install{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}' -Value 0
}

function Get-OfficeUninstallEntries {
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    return @(Get-ItemProperty -Path $keys -ErrorAction SilentlyContinue |
        Where-Object { $_.UninstallString -like '*OfficeClickToRun.exe*' })
}

function Remove-Office {
    if ($DryRun) {
        Write-Info 'would uninstall Microsoft Office'
        return
    }

    [void](Read-Host 'Save your work and close Word, Excel, PowerPoint and Outlook, then press Enter')

    for ($pass = 1; $pass -le 3; $pass++) {
        $entries = @(Get-OfficeUninstallEntries)
        if ($entries.Count -eq 0) { break }

        try {
            # The command looks like:  "C:\...\OfficeClickToRun.exe" scenario=install scenariosubtype=ARP ...
            $parts = $entries[0].UninstallString -split '"', 3
            $officeArguments = $parts[2].Trim() + ' DisplayLevel=False forceappshutdown=True'
            Start-Process -FilePath $parts[1] -ArgumentList $officeArguments -Wait -ErrorAction Stop
        } catch {
            Write-Fail "Office uninstall: $($_.Exception.Message)"
            return
        }
    }

    if (@(Get-OfficeUninstallEntries).Count -eq 0) {
        Write-Ok 'Microsoft Office removed'
    } else {
        Write-Fail 'Microsoft Office is still installed'
    }
}


# =============================================================================
# Safety net: restore point, backups, journal, restore
# =============================================================================

function New-SafetyRestorePoint {
    $frequencyKey  = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore'
    $frequencyName = 'SystemRestorePointCreationFrequency'

    # Remember a value that was already there, so that it can be put back afterwards.
    $frequencyExisted = $false
    $frequencyBefore  = $null
    $frequencyInfo = Get-ItemProperty -LiteralPath $frequencyKey -ErrorAction SilentlyContinue
    if ($frequencyInfo -and ($null -ne $frequencyInfo.$frequencyName)) {
        $frequencyExisted = $true
        $frequencyBefore  = $frequencyInfo.$frequencyName
    }

    try {
        Enable-ComputerRestore -Drive "$systemDrive\" -ErrorAction Stop

        # Windows normally allows one restore point per 24 hours. Allow one right now.
        New-ItemProperty -LiteralPath $frequencyKey -Name $frequencyName -Value 0 -PropertyType DWord -Force | Out-Null
        Checkpoint-Computer -Description 'Win11-DeepDebloat (before changes)' -RestorePointType MODIFY_SETTINGS -ErrorAction Stop

        $created = @(Get-ComputerRestorePoint -ErrorAction SilentlyContinue |
            Where-Object { $_.Description -like 'Win11-DeepDebloat*' })
        if ($created.Count -eq 0) { throw 'The restore point was not found after creating it.' }

        Write-Ok 'restore point created'
    } catch {
        Write-Fail "restore point: $($_.Exception.Message)"
        if (-not (Read-YesNo 'No restore point could be created. Continue anyway?' $false)) {
            throw 'Stopped because there is no restore point. Nothing was changed.'
        }
    } finally {
        if ($frequencyExisted) {
            New-ItemProperty -LiteralPath $frequencyKey -Name $frequencyName -Value $frequencyBefore -PropertyType DWord -Force -ErrorAction SilentlyContinue | Out-Null
        } else {
            Remove-ItemProperty -LiteralPath $frequencyKey -Name $frequencyName -ErrorAction SilentlyContinue
        }
    }
}

# Creates the backup folder, lists the current state of services and tasks, and starts the change journal.
# From here on, every registry value that this script changes is recorded in registry-journal.csv first.
function Save-Backups {
    $script:backupFolder = Join-Path $logFolder "backup-$stamp"
    New-Item -ItemType Directory -Path $script:backupFolder -Force | Out-Null
    $script:journalFile = Join-Path $script:backupFolder 'registry-journal.csv'

    Get-Service | Select-Object Name, DisplayName, StartType, Status |
        Export-Csv -Path (Join-Path $script:backupFolder 'services-before.csv') -NoTypeInformation
    Get-ScheduledTask | Select-Object TaskPath, TaskName, State |
        Export-Csv -Path (Join-Path $script:backupFolder 'tasks-before.csv') -NoTypeInformation

    # Windows Defender settings that this script changes.
    try {
        $defender = Get-MpPreference -ErrorAction Stop
        [pscustomobject]@{
            SubmitSamplesConsent = [int]$defender.SubmitSamplesConsent
            MAPSReporting        = [int]$defender.MAPSReporting
        } | Export-Csv -Path (Join-Path $script:backupFolder 'defender-before.csv') -NoTypeInformation
    } catch {
        Write-Info 'Windows Security settings could not be read; they will not be restorable'
    }

    # Whole-key exports as a second, human-readable backup (importable with a double click).
    $registryKeys = @(
        'HKLM\SOFTWARE\Policies\Microsoft',
        'HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager',
        'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced',
        'HKCU\Software\Microsoft\Windows\CurrentVersion\Search',
        'HKCU\Software\Microsoft\Windows\CurrentVersion\SearchSettings',
        'HKCU\Software\Microsoft\Windows\CurrentVersion\Privacy'
    )
    foreach ($key in $registryKeys) {
        $file = Join-Path $script:backupFolder (($key -replace '[\\:]', '_') + '.reg')
        & reg.exe export $key $file /y 2>&1 | Out-Null
    }

    Write-Ok "backups and the change journal are in $($script:backupFolder)"
}

# Puts back one value from a registry journal.
function Restore-RegistryJournal {
    param([string]$File)

    if (-not (Test-Path -LiteralPath $File)) { return }

    # Newest change first, so that a value changed twice ends up with its oldest state.
    $rows = @(Import-Csv -LiteralPath $File)
    [array]::Reverse($rows)

    $restored = 0
    foreach ($row in $rows) {
        $root = $null
        if ($row.Owner -eq '') {
            $root = 'HKLM:'
        } else {
            $hive = @($script:userHives | Where-Object { $_.Owner -eq $row.Owner }) | Select-Object -First 1
            if ($hive) { $root = $hive.Root }
        }
        if (-not $root) {
            Write-Info "skipped $($row.Path)\$($row.Name): the profile $($row.Owner) is not available"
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
                    'MultiString'  { $value = [string[]]($row.Value -split '\|') }
                    'Binary'       {
                        $hex = [string]$row.Value
                        $bytes = New-Object byte[] ([int]($hex.Length / 2))
                        for ($i = 0; $i -lt $bytes.Length; $i++) {
                            $bytes[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16)
                        }
                        $value = $bytes
                    }
                    default        { $supported = $false }
                }
                if (-not $supported) {
                    Write-Info "skipped $($row.Path)\$($row.Name): unsupported type $kind"
                    continue
                }

                if (-not (Test-Path -LiteralPath $path)) { New-Item -Path $path -Force -ErrorAction Stop | Out-Null }
                New-ItemProperty -LiteralPath $path -Name $row.Name -Value $value -PropertyType $kind -Force -ErrorAction Stop | Out-Null
            } else {
                if (Test-Path -LiteralPath $path) {
                    Remove-ItemProperty -LiteralPath $path -Name $row.Name -ErrorAction SilentlyContinue
                }
            }
            $restored++
        } catch {
            Write-Fail "restore $($row.Path)\$($row.Name): $($_.Exception.Message)"
        }
    }
    Write-Ok "$restored registry value(s) restored from $File"
}

# Undoes what the journals of earlier runs recorded: registry values (including service start types),
# scheduled tasks, Windows Security settings, optional features and firewall rules.
function Invoke-Restore {
    Write-Section 'Restore'

    $folders = @(Get-ChildItem -LiteralPath $logFolder -Directory -Filter 'backup-*' -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending)
    if ($folders.Count -eq 0) {
        Write-Fail "No backup folders were found in $logFolder, so there is nothing to restore."
        return
    }

    Write-Host "  Earlier runs found (newest first):"
    foreach ($folder in $folders) { Write-Host "    $($folder.Name)" }
    Write-Host '  Restore puts back registry values, service start types, scheduled tasks, Windows Security settings,'
    Write-Host '  removed optional features and firewall rules. It does NOT bring back removed apps, deleted files'
    Write-Host '  or the component-store cleanup. Removed apps can be reinstalled from the Microsoft Store.'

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

            $taskFile = Join-Path $folder.FullName 'tasks-disabled.csv'
            if (Test-Path -LiteralPath $taskFile) {
                foreach ($row in @(Import-Csv -LiteralPath $taskFile)) {
                    try {
                        Enable-ScheduledTask -TaskPath $row.TaskPath -TaskName $row.TaskName -ErrorAction Stop | Out-Null
                        Write-Ok "task $($row.TaskPath)$($row.TaskName) enabled again"
                    } catch {
                        Write-Fail "task $($row.TaskPath)$($row.TaskName): $($_.Exception.Message)"
                    }
                }
            }

            $defenderFile = Join-Path $folder.FullName 'defender-before.csv'
            if (Test-Path -LiteralPath $defenderFile) {
                $row = @(Import-Csv -LiteralPath $defenderFile) | Select-Object -First 1
                if ($row) {
                    try {
                        Set-MpPreference -SubmitSamplesConsent ([int]$row.SubmitSamplesConsent) -MAPSReporting ([int]$row.MAPSReporting) -ErrorAction Stop
                        Write-Ok 'Windows Security sample and cloud settings restored'
                    } catch {
                        Write-Fail "Windows Security settings: $($_.Exception.Message)"
                    }
                }
            }

            $featureFile = Join-Path $folder.FullName 'features-removed.txt'
            if (Test-Path -LiteralPath $featureFile) {
                foreach ($line in @(Get-Content -LiteralPath $featureFile)) {
                    try {
                        if ($line -like 'feature:*') {
                            $featureName = $line.Substring(8)
                            Enable-WindowsOptionalFeature -Online -FeatureName $featureName -NoRestart -ErrorAction Stop | Out-Null
                            Write-Ok "feature $featureName turned on again"
                        } elseif ($line -like 'capability:*') {
                            $capabilityName = $line.Substring(11)
                            Add-WindowsCapability -Online -Name $capabilityName -ErrorAction Stop | Out-Null
                            Write-Ok "capability $capabilityName installed again"
                        }
                    } catch {
                        Write-Fail "${line}: $($_.Exception.Message)"
                    }
                }
            }

            if (Test-Path -LiteralPath (Join-Path $folder.FullName 'hibernate-was-on.txt')) {
                & powercfg.exe /hibernate on 2>&1 | Out-Null
                Write-Ok 'hibernation turned on again'
            }
        }

        $rules = @(Get-NetFirewallRule -Group $firewallGroup -ErrorAction SilentlyContinue)
        if ($rules.Count -gt 0) {
            $rules | Remove-NetFirewallRule -ErrorAction SilentlyContinue
            Write-Ok "$($rules.Count) firewall block rule(s) removed"
        }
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
if ($DryRun) { Write-Host 'DRY RUN: nothing will be changed.' -ForegroundColor Magenta }
if ($Strict) { Write-Host 'STRICT profile: privacy-first default answers.' -ForegroundColor Magenta }

New-Item -ItemType Directory -Path $logFolder -Force | Out-Null
try {
    Start-Transcript -Path (Join-Path $logFolder "log-$stamp.txt") | Out-Null
} catch {
    Write-Info "Could not start the log file: $($_.Exception.Message)"
}

try {

if ($Restore) {
    Invoke-Restore
    return
}

Write-Section 'Checking this PC'

$operatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem
$build = [int]$operatingSystem.BuildNumber
if ($build -lt 22000) {
    throw "This script is for Windows 11 (build 22000 or newer). This PC has build $build."
}
if (-not [Environment]::Is64BitProcess) {
    throw 'Open the 64-bit Windows PowerShell (not the x86 one) and run the script again.'
}
if ("$($ExecutionContext.SessionState.LanguageMode)" -ne 'FullLanguage') {
    throw 'PowerShell runs in Constrained Language Mode (AppLocker or WDAC). This script cannot run there.'
}

$script:installedApps   = @(Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue)
$script:provisionedApps = @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue)
if ($script:installedApps.Count -lt 5) {
    throw 'Cannot list the installed Store apps. Run this script in Windows PowerShell 5.1 started as Administrator.'
}

$edition = [string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).EditionID
Write-Info "Windows build $build ($edition), $($script:installedApps.Count) Store packages, $($script:provisionedApps.Count) provisioned packages"
if (($edition -like 'Core*') -or ($edition -like 'Professional*')) {
    Write-Info 'Home and Pro treat diagnostic level 0 as 1 (Required). The telemetry services, tasks, firewall rules and per-user settings do the real work there.'
}

$enrolments = @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Enrollments' -ErrorAction SilentlyContinue |
    Where-Object { (Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue).ProviderID })
if ($enrolments.Count -gt 0) {
    Write-Warn 'This PC looks managed (MDM enrolment found). Your organisation may overwrite these policies, and dmwappushservice is used for management.'
}

try {
    if ((Get-MpComputerStatus -ErrorAction Stop).IsTamperProtected) {
        Write-Info 'Tamper Protection is on: Windows may refuse the Windows Security changes. That is reported, not hidden.'
    }
} catch {
    $null = $_
}

$rebootPending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                 (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
if ($rebootPending) {
    Write-Info 'A restart is pending: leftover upgrade folders will be skipped. Restart and run again to remove them.'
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
    @{ Id = 'smartcard'; Name = 'Smart-card services'; Default = $true; Strict = $false;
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
    @{ Id = 'dps'; Name = 'Turn off the Diagnostic Policy Service (also stops the SRUM usage database)';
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
    @{ Id = 'traces'; Name = 'Delete local activity traces now (recent files, jump lists, Run and Explorer history, thumbnail cache, notification database, activity history, Recall data, Search index, SRUM, Prefetch)';
       Default = $false; Strict = $true;
       Note = 'Applies to all user profiles. Windows rebuilds these caches. Pinned Quick access folders, jump-list pins and Explorer folder view settings are reset too. Old copies can survive in restore points and on SSDs.' },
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
foreach ($item in $optionalServices) {
    $present = @($item.Services | Where-Object { Get-Service -Name $_ -ErrorAction SilentlyContinue })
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
    Where-Object { Test-Path -LiteralPath $_ }
$deleteUpgradeFolders = $false
if ((@($upgradeFolders).Count -gt 0) -and (-not $rebootPending)) {
    Write-Host "  Found: $(@($upgradeFolders) -join ', ')" 
    Write-Host '  Note: after this you can no longer roll back to the previous Windows version. Windows.old can also hold copies of old user files.' -ForegroundColor Yellow
    $deleteUpgradeFolders = Read-YesNo 'Delete Windows.old and the leftover upgrade folders?' $true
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
Write-Host "  Delete Windows.old and upgrade folders: $deleteUpgradeFolders"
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
    foreach ($adapter in @(Get-ChildItem -LiteralPath $netbtRoot -ErrorAction SilentlyContinue |
                           Where-Object { $_.PSChildName -like 'Tcpip_*' })) {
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
    Add-UserValue 'Softw