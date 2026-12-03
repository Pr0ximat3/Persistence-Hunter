# Persistence Hunter

Strictly **read-only** DFIR triage scripts for Windows, Linux, and macOS — network activity, open ports, and common/advanced persistence-mechanism audits. Useful for quick triage, a security health-check, or just understanding what's actually running and phoning home on a machine.

| OS | Script | Language |
|---|---|---|
| Windows | [`windows/triage_windows.ps1`](windows/triage_windows.ps1) | PowerShell 5.1+ / 7+ |
| Linux | [`linux/triage_linux.sh`](linux/triage_linux.sh) | Bash |
| macOS | [`macos/triage_macos.sh`](macos/triage_macos.sh) | Bash (Zsh-compatible) |

## What they check

**Network (all three)**
- Every listening port and established connection, mapped to owning process (PID, name/command, path, user)
- Reverse DNS on external (non-private) remote IPs, with a timeout so it never hangs
- Code-signing / Authenticode status of the owning binary where the OS exposes it

**Windows persistence**
- Registry Run / RunOnce / RunServices keys (HKLM + HKCU, including WOW6432Node and Policies\Explorer\Run)
- Winlogon `Shell`/`Userinit`/`Notify` and `AppInit_DLLs`
- Startup folders (current user, all-users, and every local user profile)
- Enabled, non-Microsoft scheduled tasks (actions, triggers, last/next run)
- Services, flagged for: an orphaned entry (binary path no longer exists), an unsigned/invalid Authenticode signature, or a binary living in a user-writable path
- WMI event subscriptions (`__EventFilter` / `__EventConsumer` / `__FilterToConsumerBinding`)
- Image File Execution Options (`Debugger` / `SilentProcessExit` hijacks)
- BITS transfer jobs
- HKCU CLSID entries that override an HKLM-registered CLSID (COM hijacking)

**Linux persistence**
- Cron (`/etc/crontab`, `/etc/cron.d`, `/etc/cron.{hourly,daily,weekly,monthly}`, per-user spools) and `at` jobs
- Enabled systemd services/timers (system and per-user), with unit file path and `ExecStart`
- `/etc/rc.local`, `/etc/init.d`, `/etc/inittab`
- Shell/environment profiles (`/etc/profile`, `/etc/profile.d`, `/etc/bash.bashrc`, and every user's rc files)
- `/etc/ld.so.preload`, a set `LD_PRELOAD`, `/etc/modules`, and loaded kernel modules with signer status
- SSH `authorized_keys` per user, `AuthorizedKeysCommand`/`ForceCommand` in `sshd_config`, and non-standard PAM modules
- Executable `update-motd.d` scripts and `udev` rules

**macOS persistence**
- LaunchAgents/LaunchDaemons (system, per-user, and `/System`), parsed for label, `ProgramArguments`, `RunAtLoad`, `KeepAlive` (Apple-labeled system plists filtered out of the noise)
- Login Items / Background Task Management (`sfltool dumpbtm`, System Events), time-boxed so an un-granted Automation prompt can't hang the script
- Cron, `periodic`, and `at` jobs
- Shell/environment configs (`/etc/zshrc`, `/etc/bashrc`, `/etc/profile`, and every user's rc files)
- Loaded kernel extensions and system extensions (Apple-labeled kexts filtered out), Security Agent plugins
- `emond` rules, Folder Action scripts, SSH `authorized_keys` per user

## Usage

**Windows** (admin recommended, not required):
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\triage_windows.ps1
```
Pass `-ReportDir` to choose where reports are written (defaults to the current directory):
```powershell
.\triage_windows.ps1 -ReportDir C:\triage-reports
```

**Linux / macOS** (sudo recommended, not required):
```bash
chmod +x triage_linux.sh     # or triage_macos.sh
sudo ./triage_linux.sh
```
Reports are written to the current directory. Without elevation, other users' crontabs/SSH keys/home configs may be unreadable — the script tells you this up front and keeps going.

## Output

- **Windows**: a console summary, plus `triage_windows_<timestamp>.json` (full data), `.html` (one table per category), and `_connections.csv` / `_persistence.csv` (flattened for spreadsheet review)
- **Linux / macOS**: a console summary tee'd to `triage_<os>_<timestamp>.log`, plus `triage_<os>_<timestamp>.json` with every section as a structured array

**Treat the reports as sensitive.** They reflect whatever is legitimately present on the machine — including any plaintext secrets that other software may have carelessly left in a scheduled task argument, a Run key value, a cron line, or a process command line. Don't post report output publicly.

## Design notes / safety

- **No code execution of anything found.** Every script only reads registry values/task definitions/service paths/plist files/cron lines/command lines — it never runs, dot-sources, or otherwise invokes them. A malicious persistence entry cannot cause the script itself to execute it.
- **No persistent side effects.** Nothing here creates services, scheduled tasks/cron jobs, users, groups, kernel modules, registry keys, or ACL/permission changes. There is nothing to abuse to gain elevated access, because nothing is created.
- **Windows HTML output is auto-encoded** by PowerShell's `ConvertTo-Html`, so a maliciously-named registry value or task can't produce stored XSS when you open the report in a browser.
- Every lookup is wrapped in try/catch (PowerShell) or guarded with existence/command checks (Bash); a missing command, access-denied error, or absent feature is reported and skipped rather than aborting the run.
- The macOS script time-boxes every `osascript`/System Events call so a never-granted Automation/TCC permission prompt can't stall the run indefinitely.

## Requirements

- **Windows**: PowerShell 5.1+ or 7+. No external modules beyond what ships with Windows (`NetTCPIP`, `BitsTransfer`, `ScheduledTasks`).
- **Linux**: Bash, plus standard distro tooling (`ss` or `netstat`, `systemctl`, `getent`/`host`, `find`, `awk`) — all present by default on Ubuntu/Debian/RHEL.
- **macOS**: Bash, plus native tools only (`lsof`, `netstat`, `launchctl`, `plutil`, `osascript`, `codesign`) — no third-party dependencies.
