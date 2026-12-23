# 9lab — Terminal9 Script Security and Testing Laboratory

A Terminal9 plugin that analyzes, tests and safely executes scripts you
don't trust. Static analysis runs as ordinary Python; dynamic tests reuse
Terminal9's own bubblewrap sandbox recipe — the script runs in a disposable
namespace (no host home, no network, read-only system) while every syscall
attempt is captured for the report.

Works inside a Terminal9 pane and inside the Kodachi guest — Python 3
standard library only, no extra dependencies. `strace` is used when
available (syscall-level observation); everything else degrades cleanly.

## Install

### From the tarball

```sh
wget https://github.com/0hex01/script-tester_plugin/raw/master/9lab-1.3.tar.gz
tar -xzf 9lab-1.3.tar.gz
cd 9lab-1.3
```

Then either let Terminal9 do it — inside any Terminal9 pane:

```sh
sudo -k && plugin "$PWD/9lab.bash"
9lab
9full suspect.sh # run the plugin — full analysis + report window
```

For installation outside Terminal9, run `make install` as your desktop user and enter your sudo password when prompted.

The tarball ships a prebuilt x86-64 `9lab-report.so` (the GTK report
window). On another architecture — or if you simply prefer — rebuild it
first (`libgtk-3-dev` and `libgmodule-2.0` headers required):

```sh
make            # rebuilds 9lab-report.so in place, then install as above
```

Open a new pane afterwards. `delete plugins` removes the bundle via the
cleanup manifest.

### From source

```sh
git clone https://github.com/0hex01/script-tester_plugin
cd script-tester_plugin
make            # builds 9lab-report.so (GTK report window)
make install    # copies the bundle into ~/.config/terminal9/plugins
```

## Commands

### Analysis & security

| Command | Functionality |
|---|---|
| `9malware file` | Offline malware hashes, optional ClamAV, script patterns and compiled-file indicators |
| `9intent script.sh` | What the script appears designed to do |
| `9obfuscation script.sh` | Encoded/concealed commands |
| `9deobfuscate script.sh` | Decode base64/hex/octal without executing |
| `9privilege script.sh` | Commands needing or seeking root |
| `9persistence script.sh` | cron, systemd, startup-file, profile edits |
| `9credentials script.sh` | Passwords, SSH keys, tokens, browser creds |
| `9exfiltration script.sh` | Unauthorized outbound data transfers |
| `9destructive script.sh` | Deletes, disk writes, system damage |
| `9depscan script.sh` | Suspicious dependencies and install paths |
| `9payload script.sh` | Downloads that feed a shell (remote payloads) |
| `9permissions script.sh` | Least-privilege manifest for the script |

### Testing

| Command | Functionality |
|---|---|
| `9syntax script.sh` | Syntax validation per language |
| `9logic script.sh` | Incorrect programming logic |
| `9loop script.sh` | Loops that may never terminate |
| `9deadcode script.sh` | Unreachable/unused code |
| `9depcheck script.sh` | Missing packages and executables |
| `9distrotest script.sh` | Debian/Ubuntu/Fedora/Kali/Kodachi portability |
| `9envtest script.sh` | Runs under different environments |
| `9profile script.sh` | CPU/RAM/exec/file/network profile |
| `9race script.sh` | Concurrency and timing hazards |
| `9memleak script.sh` | RSS growth trend during a run |
| `9errors script.sh` | Missing or inadequate error handling |
| `9fuzz script.sh` | Malformed argument/stdin mutations |
| `9debug script.sh` | Instrumented run (bash -x, strace) |
| `9trace script.sh` | Syscall trace summary |

### Unique features

| Command | Functionality |
|---|---|
| `9ghost script.sh` | Disposable run — shows every attempted file write, exec, permission change and connection; host untouched |
| `9timetravel script.sh` | Filesystem checkpoints during a run; inspect earlier states |
| `9explore script.sh` | Same script, several inputs/envs; shows behavioral divergences |
| `9canary script.sh` | Fake SSH keys/credentials seeded into the sandbox; reports any access |
| `9fingerprint script.sh` | Behavioral fingerprint hash — compares differently written scripts |
| `9chaos script.sh` | Injected failures: read-only fs, tiny disk, restricted PATH, killed mid-run |
| `9impact script.sh` | Static + observed behavior → predicted host impact |
| `9compare old.sh new.sh` | New findings/behavior between two versions |
| `9sandboxgen script.sh` | Generated least-privilege bwrap profile |
| `9simnet script.sh` | Outbound requests observed without real internet |

### Reports

| Command | Functionality |
|---|---|
| `9scan script.sh` | Full static pass, all categories |
| `9report script.sh` | Aggregated report (`--gui`, `--json f`, `--html f`) |
| `9test script.sh` | Test all — opens the GTK monitor dashboard, one risk widget per command |
| `9full script.sh` | Everything, in order |

## Usage examples

Triage an installer you just downloaded:

```sh
9scan ~/Downloads/setup.sh        # every static check at once
9deobfuscate ~/Downloads/setup.sh # decode embedded payloads safely
```

Watch a script run without letting it touch anything:

```sh
9ghost install.sh    # disposable run; lists every attempted write/exec/connect
9canary install.sh   # same, but seeded with fake SSH keys and credentials
9simnet install.sh   # what it would have sent, with no real internet
```

Find the difference after an upstream update:

```sh
9compare tool-1.2.sh tool-1.3.sh
```

Chaos-test your own scripts:

```sh
9chaos backup.sh     # read-only fs, tiny disk, restricted PATH, killed mid-run
9fuzz backup.sh      # malformed args and stdin
9profile backup.sh   # CPU/RAM/IO profile of an isolated run
```

Full battery plus the GTK monitor dashboard:

```sh
9full suspect.sh     # opens a live dashboard and runs the checks
9test suspect.sh     # straight to the dashboard — one gauge per command
```

## Safety model

Dynamic commands never execute the script on the host. The disposable
environment uses the same bubblewrap flags as `9sandbox`: private user/PID/
UTS/IPC/cgroup namespaces, `--cap-drop ALL`, cleared environment, read-only
system binds, tmpfs `/etc`, `/var`, `/tmp`, and **no network** by default.
Everything the script "writes" lands in a throwaway workspace under
`~/.local/share/terminal9/9lab/runs/` — nothing touches the real system.

For scripts you believe are actively malicious, use a disposable VM
instead: `9vm`, `9vm gui` or `9vm-kodachi` — never just bubblewrap.
Scores are heuristic indicators, not malware verdicts.

## Supported languages

Bash/POSIX shell, Python, Ruby, Perl, Node.js, PHP, Lua, PowerShell
(interpreter must exist on the host — the sandbox ro-binds `/usr`).

External tools integrate when installed: `shellcheck` (bash), `bandit`
(python), `strace` (all dynamic commands).

## GTK report window

Run `9lab` or `9Lab` first in each Terminal9 pane to load the plugin. After authentication it prints only `9lab loaded`. Use `9lab --dashboard` to reopen the latest dashboard. After a successful invocation, `9help` includes the 9Lab commands in that pane. Use `9lab script.sh` to review a
script without running it. `9lab --help` lists commands. `9test script.sh`
and `9report script.sh --gui` include the sandbox checks when available.
Use `sudo -k` before `plugin` to clear any cached password. Terminal9 authenticates after confirmation. Loading commands with `9lab` requests a separate fresh password. On XFCE/X11, the dashboard opens beside the launching terminal. The analysis commands run as your desktop user without sudo.
`9full script.sh` opens the dashboard immediately. A blinking cursor
beside **9full running** marks the analysis in progress. The same window
shows the source preview and then the finished report. In an interactive
pane, `9full` streams the report in the pane where you started it and saves
it to the displayed log path. The shell prompt returns after the checks finish.
Redirected output omits the blinking indicator.
`9full` asks what the input should do. Press Enter if unknown. For unattended
use, pass `--purpose "Install a font"` or `--purpose ""` to skip the question.
Redirected runs skip the prompt. Local keyword rules flag sensitive actions
that the stated task does not explain. High and critical findings stay in the
first review group. All findings and the original scores remain visible.

Use `9full file --sha256 HEX` with the publisher's trusted 64-digit SHA-256
for the primary file. A mismatch limits scripts to source review. Programs and
packages always receive static inspection. Without a reference, the report
shows the computed digest and marks it unverified.

The launching pane shows the same numbered monitor results, score labels,
source excerpts, explanations and skipped checks as the dashboard. During a
quiet part of a running analysis, `checking` blinks in that terminal. Large
reports have page controls within each monitor. If Terminal9 does not confirm
that the report window opened, the launching pane prints the diagnostic log path.

`9full new.sh old.sh` includes a comparison against the older version. The report and test monitors share a sandbox observation. Each analyzer runs to completion. Individual sandbox trials have time limits so a hanging program cannot block later checks. The output identifies trials that reach their limit.

`9scan`, `9lab`, `9test`, `9report` and `9full` also accept executables, AppImages,
Debian packages, archives and other files. Static inspection includes a SHA-256
digest, permissions, format identification and available metadata. Depending on
the format it uses file, readelf, dpkg-deb, unsquashfs or 7z. The report gives
reasons for unavailable checks. Binary inspection does not run or install the
input. Risk reflects observed file properties. Source quality is unavailable.

During quiet foreground checks, `checking` blinks at the output cursor after
half a second. It clears when output resumes or the command ends.

Each monitor has the same number as its text section below the gauges.
Findings include source lines, code and explanations. Runtime observations
list matching resource references as related code. Process-wide measurements
explain why they have no line. **Not run** entries give the reason for each skip.

Risk ratings are Info (0–9), Warn (10–34), Moderate (35–69) and Severe (70–100).
Quality ratings are Poor (0–49), Moderate (50–69), Good (70–89) and Excellent (90–100).

## Files

- `9lab.bash` — plugin launcher; defines all 9* commands
- `9lab.py` — analysis engine
- `9lab-report.so` — native GTK report module (`src/9lab-report.c`)
- `tests/` — `make test`

## License

MIT — 0hex01 (Michael McClure)

## Malware checks

Run `9malware file` for a static terminal check or `9lab file` for a static dashboard.
`9scan`, `9report`, `9test` and `9full` also include malware results. The latter
three can perform sandbox trials on scripts. A bundled hash match or ClamAV
detection sets the risk score to 100 and restricts those reports to static review.

9Lab checks the exact file against 6,162 SHA-256 hashes from the published
[ESET investigation data](https://github.com/eset/malware-ioc/tree/b32ec0c4fba9c45421d72749fe09ae8b703d318f).
The compressed database contains the original BSD license and attribution.
This offline snapshot covers specific sample versions. For broader signature
coverage, 9Lab also uses `clamscan` when available with a local ClamAV database.
The report identifies missing scanners and failed checks. No file is uploaded.

For ELF, AppImage, Windows and generic binaries, 9Lab looks for combinations
of embedded ASCII or UTF-16LE strings and shows byte offsets in hexadecimal.
It also checks ELF memory permissions when `readelf` is available. These are
review clues. Legitimate software can contain the same patterns, and unfamiliar
or packed malware may produce no warnings. The built-in hash and byte checks
inspect the supplied file itself. ClamAV can inspect supported archive contents
within its configured limits.

## What this script does

Script reports end with a plain-language summary of inferred actions and their
first matching lines. When sandbox observations are available, the summary also
shows the exit result, file changes and network attempts. The same summary is
included in the terminal, dashboard, HTML and JSON reports. Conditions, indirect
calls and generated code can change what actually runs.
