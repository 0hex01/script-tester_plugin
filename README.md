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
wget https://github.com/0hex01/script-tester_plugin/raw/master/9lab-1.0.tar.gz
tar -xzf 9lab-1.0.tar.gz
cd 9lab-1.0
```

Then either let Terminal9 do it — inside any Terminal9 pane:

```sh
plugin /path/to/9lab-1.0/9lab.bash
9full suspect.sh # run the plugin — full analysis + report window
```

or copy the bundle manually (equivalent to `make install`):

```sh
mkdir -p ~/.config/terminal9/plugins
cp 9lab.bash 9lab.py 9lab-report.so ~/.config/terminal9/plugins/
```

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
| `9malware script.sh` | Malicious commands and code patterns |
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
9full suspect.sh     # every analyzer, then opens the report window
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

`9test` and `9report --gui` open `9lab-report.so` — a native plugin window
(ABI v1, id `9lab-1.0`) showing headline scores, one colored monitor card
per command with its individual risk level, behavioral findings and the
static findings list.

## Files

- `9lab.bash` — plugin launcher; defines all 9* commands
- `9lab.py` — analysis engine
- `9lab-report.so` — native GTK report module (`src/9lab-report.c`)
- `tests/` — `make test`

## License

MIT — 0hex01 (Michael McClure)
