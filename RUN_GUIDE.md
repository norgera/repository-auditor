# Repository Auditor: Run Guide

**Needs:** Python 3.10+, git and VS Code. Any laptop works (tested on an Apple M1, 16 GB).

## 1. Start everything

From this folder:

| macOS / Linux | Windows (PowerShell) |
|---|---|
| `./start.sh` | `powershell -ExecutionPolicy Bypass -File .\start.ps1` |

The script installs any missing scanning tools (after asking), installs the VS Code extension, creates a sample
project with planted problems, starts both registries and all five scanners, checks each one, and opens VS Code.
Press Ctrl+C in the terminal to stop.

To use our cloud deployment instead (no local services or scanning tools needed), add the two registry URLs we
provided: `./start.sh --cloud <registry A URL> <registry B URL>` (Windows: `.\start.ps1 -Cloud <A URL>,<B URL>`).

## 2. Try it

1. In VS Code, click **Yes, I trust the authors** if asked, then the shield icon (**Repository Auditor**).
2. **Audit repository (all scanners)**: expect *Release blocked*, 4 of 4 scans blocking, 73 findings.
   Click a finding's location to open the exact line; each finding shows how to fix it.
3. **System view**: paste the token the script printed, then use the buttons:

| Button | Shows |
|---|---|
| Registry A: Take down / Restore | Failover to Registry B, then recovery |
| Scanner: Stop | Clean removal (deregisters at once) |
| Scanner: Crash | Removal when its 15 s lease lapses |
| Scanner: Start | A service joining at runtime |

`demo-project/README.md` lists the expected result of every case.

## 3. Run the tests

```
python3 -m unittest discover -s tests       # 35 backend tests
cd extension && npm install && npm test     # 6 extension tests
python3 demo/host_test.py                   # the extension inside a real VS Code window
```

## Troubleshooting

| Problem | Fix |
|---|---|
| A scanner reports `error` | Its tool is missing: re-run the script and accept the install |
| Port already in use | Stop the earlier run (Ctrl+C in its terminal) |
| System view says *Token rejected* | Paste the token from the current run |

Azure deployment (`./start.sh --azure`, `deploy/azure.sh`), manual setup and the full API are in [README.md](README.md).
