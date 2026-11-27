# Windows Persistence Hunter

A strictly **read-only** PowerShell script for triaging a Windows host's network activity, open ports, and common/advanced persistence mechanisms — useful for quick DFIR triage, a security health-check, or just understanding what's actually running and phoning home on a machine.

## What it checks

**Network**
- Every TCP/UDP listening port and established connection, mapped to owning process (PID, name, path, command line)
- Reverse DNS on external (non-private) remote IPs, with a timeout so it never hangs

**Persistence**
- Registry Run / RunOnce / RunServices keys (HKLM + HKCU, including WOW6432Node and Policies\Explorer\Run)
- Winlogon `Shell`/`Userinit`/`Notify` and `AppInit_DLLs`
- Startup folders (current user, all-users, and every local user profile)
- Enabled, non-Microsoft scheduled tasks (actions, triggers, last/next run)
- Services, flagged for: an orphaned entry (binary path no longer exists), an unsigned/invalid Authenticode signature, or a binary living in a user-writable path
- WMI event subscriptions (`__EventFilter` / `__EventConsumer` / `__FilterToConsumerBinding`)
- Image File Execution Options (`Debugger` / `SilentProcessExit` hijacks)
- BITS transfer jobs
- HKCU CLSID entries that override an HKLM-registered CLSID (COM hijacking)

## Usage

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\triage_windows.ps1
```

Admin is not required but recommended — without it, some service binary paths, other users' registry hives/startup folders, and other users' BITS jobs will be skipped (the script tells you this at the top of its output).

Pass `-ReportDir` to choose where reports are written (defaults to the current directory):

```powershell
.\triage_windows.ps1 -ReportDir C:\triage-reports
```

## Output

A console summary as it runs, plus four timestamped files in `-ReportDir`:
- `triage_windows_<timestamp>.json` — full structured data
- `triage_windows_<timestamp>.html` — readable report, one table per category
- `triage_windows_<timestamp>_connections.csv` / `..._persistence.csv` — flattened for spreadsheet review

**Treat the reports as sensitive.** They reflect whatever is legitimately present on the machine — including any plaintext secrets that other software may have carelessly left in a scheduled task argument, a Run key value, or a process command line. Don't post report output publicly.

## Design notes / safety

- **No code execution of anything it finds.** The script only reads registry values, task definitions, service paths, and command lines — it never runs, dot-sources, or otherwise invokes them. A malicious persistence entry cannot cause the script itself to execute it.
- **No persistent side effects.** It creates no services, scheduled tasks, users, groups, registry keys, or ACL changes. It cannot grant elevated access to anyone because it doesn't create anything that could be abused to get it.
- **HTML output is auto-encoded** by PowerShell's `ConvertTo-Html`, so a maliciously-named registry value or task can't produce stored XSS when you open the report in a browser.
- Every lookup is wrapped in try/catch; a missing command, access-denied error, or absent feature is reported and skipped rather than aborting the run.

## Requirements

Windows PowerShell 5.1+ or PowerShell 7+. No external modules beyond what ships with Windows (`NetTCPIP`, `BitsTransfer`, `ScheduledTasks` — all built in).

## License

MIT — see [LICENSE](LICENSE).
