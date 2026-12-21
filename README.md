# Win11-DeepDebloat

**A Windows 11 privacy and debloating utility for turning off telemetry, disabling unwanted services and tasks, removing selected apps, and cleaning selected caches and traces.**

![PowerShell](https://img.shields.io/badge/PowerShell-5.1-5391FE)
![Windows](https://img.shields.io/badge/Windows-11-0078D4)
![License](https://img.shields.io/badge/license-MIT-green)
![Version](https://img.shields.io/badge/version-2.2.3-informational)

> [!WARNING]
> This script changes system settings, removes apps and files, and disables Windows features and services. Read this file and inspect the script before running it. Test on a virtual machine or a disposable PC first. Do not run it on a work or school computer without explicit authorization.

## What it does

Win11-DeepDebloat combines privacy settings, app removal, service changes and cleanup in one PowerShell script. It is interactive by default and shows the complete change plan before asking for final confirmation.

The script can:

- Apply diagnostic, advertising, search, AI, clipboard, activity-history and typing-data policies.
- Disable selected telemetry, diagnostics, reporting and indexing services and scheduled tasks.
- Add outbound Windows Firewall rules for common telemetry executables.
- Remove built-in junk apps and selected Store apps.
- Ask before removing optional apps and programs such as OneDrive, Edge or Office.
- Remove selected optional Windows capabilities and features.
- Clean update-cache, temporary, recent-file, thumbnail, notification and search-index data.
- Run `DISM /Online /Cleanup-Image /StartComponentCleanup`.
- Create a registry journal and service/task snapshots before applying reversible changes.
- Offer a `-Restore` mode for settings, services, tasks, features and firewall rules.

After each operation, the script reports `[ OK ]`, `[WARN]` or `[FAIL]`. It does not assume that a registry write, app removal or service change succeeded without checking it.

## What it does not do

The script intentionally leaves several areas unchanged:

- Windows Update
- Microsoft Defender malware protection
- SmartScreen
- Windows Firewall profiles
- Microsoft Store and `winget`
- Device drivers
- The WebView2 runtime
- Existing crash dumps, WER reports, diagnostic evidence and `MEMORY.DMP`
- The SRUM database
- Servicing-managed upgrade folders such as `Windows.old`, `$Windows.~BT`, `$Windows.~WS` and `$WinREAgent`

Defender preferences are inspected and preserved. The script does not disable Defender protection.

## Requirements

- Windows 11, build 22000 or newer
- Windows 11 client edition (managed-server roles are not supported)
- 64-bit Windows
- Windows PowerShell 5.1, Desktop edition
- Full Language Mode
- Administrator privileges

PowerShell 7 is not supported directly. The script ends if it is started by an unsupported runtime.

The script detects MDM/Intune enrollment and requires explicit consent before proceeding on an enrolled device. MDM policies may undo or overwrite changes made by this script.

## Download

Download the script through GitHub's **Download raw file** button or save it with PowerShell:

```powershell
Invoke-WebRequest `
  -Uri "https://raw.githubusercontent.com/damianospap/Win11-DeepDebloat/main/Win11-DeepDebloat.ps1" `
  -OutFile "$env:USERPROFILE\Downloads\Win11-DeepDebloat.ps1"
```

Open **Windows PowerShell** as Administrator and change to the download directory:

```powershell
cd "$env:USERPROFILE\Downloads"
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
Unblock-File .\Win11-DeepDebloat.ps1
```

The script is one 150 KB+ PowerShell file. Copying it by hand or from a truncated text box can leave it incomplete.

## Usage

### Preview everything first

```powershell
.\Win11-DeepDebloat.ps1 -DryRun
```

Dry-run mode:

- Does not apply persistent Windows configuration changes
- Still asks for optional choices and shows the proposed plan
- May create a transcript and temporarily mount other users' registry hives to inspect them
- Does not create the restore point or backup journal

To answer every optional question with its default value:

```powershell
.\Win11-DeepDebloat.ps1 -DryRun -UseDefaults
```

### Run interactively

```powershell
.\Win11-DeepDebloat.ps1
```

The script:

1. Checks the Windows edition, architecture, PowerShell mode and inventory.
2. Detects MDM enrollment and warns about a pending restart.
3. Asks which optional apps, services and privacy options should be changed.
4. Shows the final plan.
5. Asks for confirmation before making changes.
6. Creates a System Restore point and saves a rollback journal.
7. Applies and verifies the selected changes.
8. Prints a summary and writes a transcript under `%ProgramData%\Win11DeepDebloat`.

Before applying changes, answer `Y` to the final confirmation. The script exits without changing the system if final confirmation is declined.

### Privacy-first defaults

```powershell
.\Win11-DeepDebloat.ps1 -Strict
```

`-Strict` changes the default answer of many optional privacy questions to `Yes`. It does not change the default on options the script considers likely to break a PC, such as printing, Bluetooth, search indexing, webcam access and common productivity apps.

Combine it with `-UseDefaults` for a non-interactive run using the strict defaults:

```powershell
.\Win11-DeepDebloat.ps1 -Strict -UseDefaults
```

### Restore

```powershell
.\Win11-DeepDebloat.ps1 -Restore
```

Restore mode reads the latest saved backups and journals under `%ProgramData%\Win11DeepDebloat\backup-*`, then asks for confirmation.

It can restore:

- Journaled registry values
- Previously saved service startup types and, where reconstructable, runtime states
- Previously disabled scheduled tasks
- Saved Defender cloud/sample preferences
- Optional Windows capabilities and features
- Hibernation when the script recorded that it was enabled
- Firewall rules created by this tool

It cannot restore:

- Removed Store apps
- Removed desktop programs
- Deleted files or folders
- The component-store cleanup
- App data that was already deleted

Some Store apps may be reinstallable from the Store or `winget`, but this script does not provide app reinstallation.

## Parameters

| Parameter | Effect |
|---|---|
| `-DryRun` | Preview changes without applying persistent configuration changes. |
| `-UseDefaults` | Use each question's default answer and skip interactive answers. |
| `-Strict` | Use privacy-first defaults for supported optional privacy questions. |
| `-Restore` | Restore reversible changes recorded by earlier runs. |

## Question behavior

Optional choices only appear when the corresponding app, service or feature is detected.

At a prompt:

- `y` or `yes` accepts the yes answer
- `n` or `no` accepts the no answer
- Enter accepts the default shown in `[Y/n]` or `[y/N]`
- `d` uses the current defaults for the remaining questions
- Greek `Υ/ν`, `Ναι/Όχι` and `Δ` answers are also recognized

The script always asks for final confirmation before a real run unless the question itself is declined.

## Applied settings

### Always applied

These areas are included in a real run unless preflight or an individual operation fails:

- `AllowTelemetry`, feedback, inventory and error-reporting policy values
- Application-compatibility, CEIP and device-name telemetry settings
- Activity history, cross-device clipboard and settings synchronization
- Advertising ID, consumer content, lock-screen and Start suggestions
- Web and cloud search in Start, Widgets, news and Teams chat icons
- Recall, Click to Do, Copilot and Paint AI policies
- Input personalization, handwriting sharing and online speech privacy
- ETW/AutoLogger sessions used by diagnostic collection
- Telemetry and diagnostics services
- Known Microsoft telemetry, CEIP, feedback and sync scheduled tasks
- Outbound firewall blocks for selected telemetry programs
- Preinstalled junk and common promotional Microsoft apps
- Selected obsolete Windows features and capabilities
- SoftwareDistribution downloads, caches and selected temporary/profile data
- DISM component-store cleanup

Home and Pro may still report diagnostic policy level `1` because Windows requires a minimum level. The script adds the other settings, services, tasks and firewall rules that it can control.

### Optional apps

The script asks about installed Store apps and desktop software, including:

- Camera, Photos, Paint, Snipping Tool, Notepad and Calculator
- Alarms, Sticky Notes, Media Player, Sound Recorder and To Do
- Mail/People, new Outlook and OneNote
- Maps, Phone Link, Teams, Clipchamp and Dev Home
- Power Automate, Quick Assist and Family Safety
- Copilot and Xbox/Game Bar
- WhatsApp, Telegram, Facebook, Instagram, TikTok, X and LinkedIn
- Detected promo apps and supported HP, Dell, Lenovo, ASUS, Acer and Samsung bundles
- Security trials and common bundled utilities
- Microsoft OneDrive
- Microsoft Edge, when another registered browser is available
- Microsoft Office, when a supported Click-to-Run installation is detected

The script respects Windows package metadata for non-removable apps. It does not report a removal as successful unless it can verify the result.

### Optional services

When detected, the script can ask to turn off:

- Windows Search indexing
- Print Spooler
- Bluetooth services
- Location and Find My Device
- Smart-card services
- Webcam frame server
- Selected maps, Phone Link, Mail, Xbox, Family Safety, diagnostics and networking services

Turning off these services can break devices, printers, logon tokens, app notifications and remote or administrative features.

### Optional privacy features

The script can also ask to:

- Disable the Connected Devices Platform
- Disable diagnostic, troubleshooting or Prefetch/SysMain services
- Turn off clipboard history
- Stop recent-file and jump-list tracking
- Restrict Store-app access to account, contact, calendar and motion data
- Stop Store apps from running in the background
- Disable local-network name discovery
- Turn off Remote Assistance and incoming Remote Desktop
- Disable crash dumps
- Wipe the page file at shutdown
- Delete local activity traces and the search index
- Clear all visible Windows event logs
- Turn off hibernation and delete `hiberfil.sys`

Clearing event logs removes audit and troubleshooting records. This option is off by default.

## Safety and reversibility

Before applying changes, the script:

- Requires 64-bit Windows PowerShell 5.1 in Full Language Mode
- Confirms that Windows 11 build 22000 or newer is running
- Reads the Store-app inventory
- Checks MDM enrollment
- Checks for pending reboot state
- Opens all readable user registries and the Default profile registry
- Creates a verified System Restore point
- Creates a backup journal for registry values, services and scheduled tasks
- Asks for final confirmation

Individual values are saved before the first change and read back after changes. The script is designed to detect failures rather than hide them behind a generic success message.

Still, no Windows debloating utility can guarantee that every OEM setting, managed policy or application will remain unchanged. Test first and keep a full backup or disk image for your own recovery process.

## Logs and backups

The script creates its data under:

```text
%ProgramData%\Win11DeepDebloat
```

Typical files include:

- `log-<timestamp>.txt` - PowerShell transcript
- `backup-<timestamp>\registry-journal.csv` - rollback source for registry values
- `backup-<timestamp>\services-before.csv`
- `backup-<timestamp>\tasks-before.csv`
- `backup-<timestamp>\removed-apps.txt`
- `backup-<timestamp>\features-removed.txt`
- Supplementary `.reg` exports and selected Defender snapshots

Backup folders are created only for real runs, not for dry runs.

## After running

Restart the PC after the script completes. Some service startup types, removed packages and DISM changes do not take effect until a reboot.

After a Windows feature update, rerun a preview and review the final plan again. Feature updates may add apps, reset policies or remove functionality that this script previously blocked.

If you plan to restore:

```powershell
.\Win11-DeepDebloat.ps1 -Restore
```

Review the backups and the restore description shown by the script before confirming.

## Troubleshooting

### Script is blocked or reports an execution-policy error

The script runs with process-only execution-policy bypass:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\Win11-DeepDebloat.ps1 -DryRun
```

This bypass expires when that PowerShell process closes. It does not change the Local Machine policy.

### Script says it requires Windows PowerShell 5.1

Open **Windows PowerShell**, not PowerShell 7:

```powershell
powershell.exe
```

Then start the script from an Administrator terminal.

### Script says a copy is incomplete

The final line is `# END OF SCRIPT (if your copy does not end with this line, it is incomplete)`. Re-download the raw file instead of copying and pasting it.

### A restore point or component-store cleanup fails

The script reports failed operations rather than hiding them. A restore point failure does not prevent the script from being run, but the script asks before continuing. Disk cleanup operations can fail because Windows protects or currently uses files.

### An app or setting returns after reboot or an update

Some OEM, Store or servicing processes can reinstall or re-enable content. MDM-managed PCs are especially likely to overwrite local policy. Re-run the script only after reviewing a dry run; do not assume that the prior choices are still appropriate for a new Windows build.

## Security and auditability

- The script is plain-text PowerShell; it is not obfuscated.
- It does not download packages or call a remote API.
- It starts a PowerShell transcript and creates local backups.
- System Restore, registry, service, task and app operations are implemented directly in the script.
- There are no separate binaries or installer bundles in this repository.

Run it only after reviewing the code. Software that changes the operating system should not be trusted solely because it prints `[ OK ]`.

## License

Released under the [MIT License](LICENSE).

## Disclaimer

This project is provided as-is, without warranty. It may disable or remove features you use. The author and contributors are not responsible for data loss, service interruption, application incompatibility or an unusable system. You are responsible for backups, restore planning and compliance with your organization's policies.
