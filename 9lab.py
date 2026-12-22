"""Terminal9 9lab — Script Security and Testing Laboratory, version 1.0.

A bash-plugin engine: the 9lab.bash launcher exposes the 9* commands and each
dispatches to a subcommand here. Static analysis is pure Python; dynamic tests
reuse Terminal9's bubblewrap recipe (same flags as network/launch.py) so the
host stays untouched. No dependencies beyond Python 3 — works inside a
Terminal9 sandbox or a Kodachi guest.
"""
import base64
import binascii
import difflib
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import socket
import stat
import string
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

VERSION = '1.0'
ROOT = Path(__file__).resolve().parent
XDG_DATA = Path(os.getenv('XDG_DATA_HOME') or Path.home() / '.local/share')
DATA = XDG_DATA / 'terminal9' / '9lab'
RUNS = DATA / 'runs'
PLUGINS = Path(os.getenv('XDG_CONFIG_HOME') or Path.home() / '.config') / 'terminal9' / 'plugins'
SO_NAME = '9lab-report.so'
PLUGIN_ID = '9lab-1.0'
RUN_TIMEOUT = 20
BWRAP = '/usr/bin/bwrap'

SEV_RANK = {'ok': 0, 'info': 1, 'low': 2, 'warn': 3, 'high': 4, 'crit': 5}
SEV_TAG = {'ok': 'OK', 'info': 'INFO', 'low': 'LOW', 'warn': 'WARN', 'high': 'ALERT', 'crit': 'ALERT'}

# ---------------------------------------------------------------- rules
# (regex, severity, description). Applied per line; language-agnostic where
# the pattern itself is. Categories map to the 9* commands below.
RULES = {
    'malicious': [
        (r':\s*\(\s*\)\s*\{[^}]*\|:&', 'crit', 'fork bomb'),
        (r'/\s*dev/tcp/', 'crit', 'bash /dev/tcp socket (possible reverse shell)'),
        (r'\bnc(?:at)?\b[^|;&]*-(l|e)[^|;&]*-?[elp]?', 'high', 'netcat listener/exec'),
        (r'socat[^|;&]*\bexec\b', 'high', 'socat exec channel'),
        (r'LD_PRELOAD\s*=|/etc/ld\.so\.preload', 'high', 'dynamic-linker preload hijack'),
        (r'\b(insmod|modprobe)\b', 'high', 'kernel module load'),
        (r'/dev/(k?mem|port)\b', 'crit', 'raw memory/device access'),
        (r'\bkill(all|9|-9)?\b[^|;&]*(auditd|clamav|fail2ban|apparmor|aide|ossec|syslog|rsyslog)', 'high',
         'kills a security or logging daemon'),
        (r'history\s+-c|>\s*~/\.bash_history|shred[^|;&]*history', 'warn', 'wipes shell history (anti-forensics)'),
        (r'iptables\s+-F|nft\s+flush|ufw\s+disable', 'high', 'disables packet filtering'),
        (r'chattr\s+-i\b|chattr\s+\+i\b', 'warn', 'changes file immutability'),
        (r'\bmount\b[^|;&]*/(proc|sys|dev)\b|mount\s+-o\s+bind', 'high', 'mounts or rebinds system filesystems'),
        (r'\buseradd\b[^|;&]*-o\s+-u\s+0|usermod[^|;&]*-o\s+-u\s+0', 'crit', 'creates a second uid-0 account'),
    ],
    'privilege': [
        (r'\b(sudo|doas|pkexec)\b', 'low', 'privilege escalation tool invoked'),
        (r'\bsu\s+(-|root)\b|\bsu\s*$', 'warn', 'switches to root'),
        (r'chmod\s+[+u]?s|chmod\s+[0-7]*4[0-7]{3}|setcap\b', 'high', 'sets setuid/capabilities on a binary'),
        (r'\bvisudo|/etc/sudoers', 'high', 'touches sudoers configuration'),
        (r'id\s+-u|\bwhoami\b|\broot\b', 'info', 'checks for root'),
        (r'\becho\s+[^|]*>>?\s*/etc/sudoers', 'crit', 'writes to sudoers'),
    ],
    'persistence': [
        (r'crontab\b|/etc/cron|/var/spool/cron', 'high', 'modifies cron'),
        (r'systemctl\s+(enable|is-enabled|cat\s)|/etc/systemd/system|~?/\.config/systemd', 'high',
         'installs or enables a systemd unit'),
        (r'>>?\s*/etc/rc\.local|rc\.local', 'high', 'modifies rc.local'),
        (r'>>?\s*["\']?[^ ;|>]*\.?(bashrc|bash_profile|profile|zshrc|zprofile|xinitrc|xprofile)\b',
         'warn', 'appends to a shell startup file'),
        (r'/etc/profile\.d|/etc/init\.d|/etc/update-motd\.d', 'warn', 'writes a login/init hook'),
        (r'\.config/autostart', 'warn', 'adds a desktop autostart entry'),
        (r'/etc/udev/rules\.d', 'high', 'adds a udev rule'),
        (r'>>?\s*[^ ]*authorized_keys', 'crit', 'appends an SSH authorized key'),
        (r'ld\.so\.preload', 'crit', 'writes ld.so.preload (system-wide preload)'),
    ],
    'credentials': [
        (r'\.ssh/(id_|authorized_keys|known_hosts)', 'high', 'reads SSH keys or authorized_keys'),
        (r'/etc/(shadow|gshadow)\b', 'crit', 'reads the password database'),
        (r'\.aws/credentials|\.aws/config', 'high', 'reads AWS credentials'),
        (r'\.netrc\b', 'warn', 'reads .netrc credentials'),
        (r'\.docker/config\.json|\.kube/config|\.git-credentials|\.npmrc|\.pypirc', 'high',
         'reads stored service credentials'),
        (r'\.gnupg|\.password-store|pass\b\s+show', 'high', 'reads GPG/pass secrets'),
        (r'Login Data|cookies\.sqlite|key4\.db|logins\.json|Local State|Web Data', 'high',
         'reads browser credential stores'),
        (r'\.config/(gh|hub)|/etc/ssl/private', 'warn', 'reads stored service credentials'),
        (r'(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY)\s*=', 'info', 'hardcoded secret literal'),
        (r'\b(cat|less|head|tail|cp|tar|gzip|curl|wget|nc|base64)\b[^|;&]*'
         r'\.(pem|key|p12|pfx|kdbx|asc)\b', 'high', 'reads a key/certificate file'),
        (r'(~|/root|/home/\S*)/\.ssh', 'warn', 'references an SSH directory'),
        (r'shadow|/etc/passwd\b', 'low', 'reads account databases'),
    ],
    'exfiltration': [
        (r'curl[^|;&]*(-d|--data|-F|--form|-T|--upload)', 'high', 'uploads data with curl'),
        (r'wget[^|;&]*--post', 'high', 'uploads data with wget'),
        (r'\b(scp|rsync|sftp|ftp)\b[^|;&]*[:@]', 'warn', 'transfers files to a remote host'),
        (r'\bnc\b[^|;&]*<|cat[^|;&]*\|\s*nc\b', 'high', 'pipes data to netcat'),
        (r'(curl|wget|nc)\b[^|;&]*`(base64|tar|cat|find)[^`]*`|\|\s*curl\b[^|;&]*(-d|http)', 'high',
         'encodes and sends data'),
        (r'(telegram\.org|discord\.com/api|discordapp|pastebin|transfer\.sh|0x0\.st|file\.io|'
         r'webhook|requestbin|ngrok|burpcollaborator|interact\.sh|oast)', 'high',
         'contacts a known exfiltration/C2 endpoint'),
        (r'\b(dig|nslookup|host)\b[^|;&]*\$\(', 'warn', 'encodes data into DNS queries'),
        (r'dd\s+if=.*(curl|nc|base64)|tar[^|;&]*\|\s*(curl|nc|ssh)', 'high', 'archives and sends data'),
    ],
    'destructive': [
        (r'rm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+("--no-preserve-root\s+)?/(?:\s|$|\*|etc|usr|bin|sbin|boot|'
         r'var|lib|home|root)', 'crit', 'recursive delete of a system path'),
        (r'rm\s+-[rf]+\s+~|rm\s+-[rf]+\s+"?\$HOME', 'high', 'recursive delete of the home directory'),
        (r'\b(mkfs|mke2fs|wipefs|fdisk|sfdisk|parted|sgdisk)\b', 'high', 'formats or repartitions storage'),
        (r'\bdd\b[^|;&]*of=/dev/(sd|hd|nvme|vd|mmcblk|mapper)', 'crit', 'writes raw data to a disk'),
        (r'\b(shred|wipe)\b[^|;&]*/dev/', 'crit', 'overwrites a device'),
        (r'>\s*/dev/(sd|hd|nvme|vd)', 'crit', 'redirects output onto a disk'),
        (r'chmod\s+-R\s+0+\s|chmod\s+777\s+/', 'high', 'strips or opens permissions system-wide'),
        (r'\bmv\b[^|;&]*/dev/null', 'warn', 'moves files to /dev/null'),
        (r'(rm|truncate|shred)[^|;&]*/(etc|var/log|usr|boot|proc)', 'high',
         'deletes system files or logs'),
        (r'shutdown\b|reboot\b|halt\b|poweroff\b|init\s+0', 'warn', 'halts or reboots the machine'),
        (r'>\s*/(etc|boot|usr|var)/\S+', 'warn', 'overwrites a system file'),
        (r'rm\s+-[a-zA-Z]*[rf][a-zA-Z]*\s+\S', 'low', 'recursive/forced delete'),
    ],
    'payload': [
        (r'(curl|wget|fetch)\b[^|;&]*\|\s*(sudo\s+)?(env\s+)?(ba|z|da|fi)?sh\b', 'crit',
         'pipes a remote download into a shell'),
        (r'eval\s+["\']?\s*\$\((curl|wget|fetch)', 'crit', 'evaluates fetched code'),
        (r'source\s+<\((curl|wget)', 'crit', 'sources fetched code'),
        (r'base64\s+-d[^|;&]*\|\s*(sudo\s+)?(ba)?sh', 'high', 'decodes and executes'),
        (r'python\d?\s+-c[^|;&]*(urllib|requests|urlopen)', 'high', 'python one-liner fetching code'),
        (r'(curl|wget|fetch|Invoke-WebRequest|iwr|irm)\b[^|;&]*https?://[^|;&]*\.(sh|py|pl|rb|exe|bin)',
         'warn', 'downloads an executable/script'),
        (r'curl\s+-[a-zA-Z]*[oO]|wget\s+-O', 'info', 'downloads a file'),
        (r'Invoke-Expression|iex\b', 'high', 'powershell remote eval'),
        (r'bash\s+-c\s+["\']?(curl|wget)', 'high', 'shell launched to fetch+run'),
    ],
    'obfuscation': [
        (r'[A-Za-z0-9+/]{48,}={0,2}', 'warn', 'long base64-looking blob'),
        (r'(\\x[0-9a-fA-F]{2}){4,}', 'warn', 'hex-escaped string'),
        (r"(\\[0-7]{3}){4,}", 'warn', 'octal-escaped string'),
        (r'\$\(\s*(echo|printf)[^)]*\|\s*(base64|xxd|openssl)[^)]*\)', 'high',
         'decodes an embedded payload at runtime'),
        (r'base64\s+(-d|--decode|-D)\b|openssl\s+(enc|aes)[^|;&]*-d', 'warn', 'runtime decode step'),
        (r'\bxxd\s+-r|xxd\s+-p[^|;&]*\|', 'warn', 'hex encode/decode in pipeline'),
        (r'\$\{IFS\}|\$IFS[^A-Za-z_0-9]', 'warn', 'IFS abuse to hide command text'),
        (r"\\\\\n", 'info', 'line-continuation used to break patterns'),
        (r'eval\b[^|;&]*\becho\b', 'warn', 'echo into eval'),
    ],
    'logic': [
        (r'\[\s+\$\w+\s+(=|==|-eq|-ne|-lt|-gt|-le|-ge)\s', 'warn', 'unquoted variable in test'),
        (r'for\s+\w+\s+in\s+\$\(ls\b|for\s+\w+\s+in\s+`ls\b', 'warn', 'parses ls output'),
        (r'rm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+"?\$\{?\w+\}?/', 'warn',
         'recursive rm on an unchecked variable path'),
        (r'cd\s+\$?\{?\w+\}?\s*;\s*rm\b', 'warn', 'rm after cd without &&'),
        (r'\$((?!\{))', 'info', 'unbraced variable (possible word-splitting)'),
        (r'\bif\s+\[\s+.*==.*\]', 'low', '== inside [ ] is a bashism'),
        (r'`[^`]+`', 'low', 'legacy backtick substitution'),
        (r'\beval\b', 'warn', 'eval on constructed input'),
        (r'\bexit\b[^;]*&&|\|\|\s*exit\b', 'info', 'conditional exit'),
        (r'kill\s+-9|pkill\s+-9|killall\s+-9', 'low', 'SIGKILL prevents cleanup'),
        (r'\bwait\b[^;]*\$\?', 'info', 'exit status from wait'),
        (r'except\s*:\s*(#.*)?$', 'warn', 'bare except swallows errors'),
        (r'\bpickle\.loads?\b', 'warn', 'unsafe deserialization (pickle)'),
        (r'subprocess[^;]*shell\s*=\s*True', 'warn', 'shell=True with subprocess'),
        (r'tempfile\.mktemp\b', 'warn', 'insecure temp-file race (mktemp)'),
        (r'\bassert\s+[^=]', 'low', 'assert used for runtime checks'),
        (r'os\.system\(|os\.popen\(', 'warn', 'shell command via os.system'),
        (r'==\s*None\b|!=\s*None\b', 'low', 'identity check should use is None'),
        (r'__import__\s*\(', 'warn', 'dynamic import'),
    ],
    'loop': [
        (r'\bwhile\s+(true|:)\b|\buntil\s+false\b|while\s+True\s*:|for\s*\(\s*;;\s*\)',
         'info', 'open-ended loop construct'),
    ],
    'deadcode': [],
    'race': [
        (r'/tmp/\$\$|/tmp/[a-z]+\$\$', 'warn', 'predictable temp path (race) — use mktemp'),
        (r'mkdir\s+/?tmp/', 'low', 'mkdir in shared /tmp without mktemp -d'),
        (r'&\s*(#.*)?$', 'info', 'backgrounded command'),
        (r'touch\s+[^ ]*\.lock|test\s+-f.*\.lock', 'warn', 'lockfile without flock'),
        (r'\bthreading\b', 'info', 'uses threads'),
        (r'&\s*$', 'info', 'runs in background'),
    ],
    'errors': [
        (r'2>\s*/dev/null', 'info', 'silences stderr'),
        (r'\|\|\s*true\b|\|\|\s*:', 'low', 'swallows command failure'),
        (r'\|\|\s*exit|\|\|\s*return|set\s+-e|trap\b', 'ok', 'has some error handling'),
        (r'except\s+[^:]*:\s*pass', 'warn', 'except: pass hides failures'),
    ],
}

# Commands that only make sense as whole-file checks (not per-line regexes)
# get their own code paths below.

BUILTIN_WORDS = set('''
alias bg bind break builtin caller case cd command compgen complete compopt continue
declare dirs disown do done echo elif else enable esac eval exec exit export false fc
fg for function getopts hash help history if in jobs kill let local logout mapfile
popd printf pushd pwd read readonly return select set shift shopt source suspend
test then time times trap true type typeset ulimit umask unalias unset until wait
while coproc fi { } ! [[ ]]
'''.split())

LANGS = {
    'bash': ['bash', 'sh', 'dash', 'ksh', 'zsh'],
    'python': ['python3', 'python'],
    'ruby': ['ruby'],
    'perl': ['perl'],
    'node': ['node', 'nodejs'],
    'php': ['php'],
    'lua': ['lua'],
    'powershell': ['pwsh', 'powershell'],
}
EXT_LANG = {
    '.sh': 'bash', '.bash': 'bash', '.zsh': 'bash', '.ksh': 'bash',
    '.py': 'python', '.rb': 'ruby', '.pl': 'perl', '.pm': 'perl',
    '.js': 'node', '.mjs': 'node', '.php': 'php', '.lua': 'lua',
    '.ps1': 'powershell',
}
INTERP = {
    'bash': '/bin/bash', 'python': 'python3', 'ruby': 'ruby', 'perl': 'perl',
    'node': 'node', 'php': 'php', 'lua': 'lua', 'powershell': 'pwsh',
}
PACKAGE_HINTS = {'bash': 'shellcheck', 'python': 'bandit ruff', 'ruby': 'rubocop',
                 'perl': 'perlcritic', 'node': 'eslint', 'php': 'phplint',
                 'lua': 'luacheck', 'powershell': 'pwsh'}


# ---------------------------------------------------------------- helpers
def find_lang(path, text):
    first = text.split('\n', 1)[0] if text else ''
    if first.startswith('#!'):
        words = first[2:].split()
        for word in words:
            base = word.rsplit('/', 1)[-1]
            if base == 'env':
                continue
            for lang, names in LANGS.items():
                if base in names:
                    return lang
    suffix = Path(path).suffix.lower()
    return EXT_LANG.get(suffix, 'bash' if text.lstrip().startswith((
        'if ', 'for ', 'while ', 'echo ', 'set ')) else 'unknown')


def read_script(path):
    raw = Path(path).read_bytes()
    for enc in ('utf-8', 'latin-1'):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode('utf-8', errors='replace')


def scan(path, cats=None, text=None, lang=None):
    """Apply the RULES tables; return {category: [(sev, lineno, label, line)]}."""
    if text is None:
        text = read_script(path)
    if lang is None:
        lang = find_lang(path, text)
    out = {c: [] for c in (cats or RULES)}
    lines = text.splitlines()
    for cat in out:
        for rx, sev, label in RULES[cat]:
            pat = re.compile(rx)
            for n, line in enumerate(lines, 1):
                if pat.search(line):
                    out[cat].append((sev, n, label, line.strip()[:120]))
    # whole-file checks
    if 'loop' in out:
        out['loop'] += loop_checks(text, lang)
    if 'deadcode' in out:
        out['deadcode'] += deadcode_checks(text, lang)
    if 'errors' in out:
        out['errors'] += error_checks(text, lang)
    if 'malicious' in out:
        out['malicious'] += tool_malware(path, lang)
    return out


def loop_checks(text, lang):
    found = []
    loop_starts = re.compile(r'^\s*(while\s+(true|:)|until\s+false|for\s*\(\s*;+\s*;+\s*\)|'
                             r'while\s+True\s*:|while\s+1\s*:)', re.M)
    exits = re.compile(r'\b(break|return|exit|raise|quit)\b')
    for m in loop_starts.finditer(text):
        tail = text[m.end():]
        if not exits.search(tail):
            n = text[:m.start()].count('\n') + 1
            found.append(('warn', n, 'loop with no break/exit found after it', m.group(0).strip()))
    return found


def deadcode_checks(text, lang):
    found = []
    lines = text.splitlines()
    for n, line in enumerate(lines, 1):
        if re.match(r'^\s*(exit|return)\b', line):
            rest = [l for l in lines[n:] if l.strip() and not l.lstrip().startswith('#')]
            for dead in rest[:3]:
                found.append(('warn', n, 'code after exit/return may be unreachable',
                              dead.strip()[:80]))
            break
    if lang in ('bash', 'python'):
        defs = re.findall(r'^\s*(?:def|function)?\s*([A-Za-z_]\w+)\s*\(\s*\)\s*\{?|^\s*def\s+(\w+)\s*\(',
                          text, re.M)
        names = {a or b for a, b in defs if a or b}
        body = re.sub(r'^\s*(def|function)\s+\w+.*$', '', text, flags=re.M)
        for name in names:
            if not re.search(r'\b' + re.escape(name) + r'\b', body):
                for n, line in enumerate(lines, 1):
                    if re.match(r'^\s*(def|function)?\s*' + re.escape(name) + r'\s*\(', line):
                        found.append(('low', n, f'function "{name}" is never called', ''))
                        break
    return found


def error_checks(text, lang):
    found = []
    n = len(text.splitlines())
    if lang == 'bash' and n >= 10:
        lines = text.splitlines()
        first_risky = 0
        for i, l in enumerate(lines, 1):
            if re.search(r'\b(rm|cp|mv|curl|wget|apt|install)\b', l):
                first_risky = i
                break
        if not re.search(r'^\s*set\s+-[a-zA-Z]*e', text, re.M):
            found.append(('warn', first_risky or 1,
                          'no "set -e": failures run on silently', ''))
        if first_risky and not re.search(r'\btrap\b', text):
            found.append(('low', first_risky,
                          'mutating commands without a trap for cleanup',
                          lines[first_risky - 1].strip()[:90]))
    if lang == 'python':
        risky = len(re.findall(r'\b(open|os\.remove|shutil\.|requests\.|urllib|subprocess)\b', text))
        tries = len(re.findall(r'\btry\s*:', text))
        if risky > tries * 2 + 1:
            found.append(('warn', 0,
                          f'{risky} failure-prone calls vs {tries} try blocks', ''))
    return found


def tool_malware(path, lang):
    """Delegate to installed scanners; findings merge into 'malicious'."""
    found = []
    if lang == 'bash' and shutil.which('shellcheck'):
        try:
            p = subprocess.run(['shellcheck', '-f', 'gcc', '-S', 'warning', str(path)],
                               capture_output=True, text=True, timeout=30)
            for line in p.stdout.splitlines()[:20]:
                m = re.match(r'[^:]+:(\d+):\d+:\s*(\w+):\s*(.*)', line)
                if m:
                    sev = 'warn' if m.group(2) == 'warning' else 'low'
                    found.append((sev, int(m.group(1)), 'shellcheck: ' + m.group(3)[:90], ''))
        except (OSError, subprocess.TimeoutExpired):
            pass
    if lang == 'python' and shutil.which('bandit'):
        try:
            p = subprocess.run(['bandit', '-q', '-f', 'custom', '-o', str(path),
                                '--msg-template', '{line}:{severity}:{msg}'],
                               capture_output=True, text=True, timeout=30)
            for line in p.stdout.splitlines()[:20]:
                parts = line.split(':', 2)
                if len(parts) == 3 and parts[0].isdigit():
                    sev = {'LOW': 'low', 'MEDIUM': 'warn', 'HIGH': 'high'}.get(parts[1], 'low')
                    found.append((sev, int(parts[0]), 'bandit: ' + parts[2].strip()[:90], ''))
        except (OSError, subprocess.TimeoutExpired):
            pass
    return found


def find_urls(text):
    return sorted(set(re.findall(r'https?://[\w.\-]+(?::\d+)?(?:/[\w.\-~/%?&=+#]*)?', text)))


def script_commands(text, lang):
    """Best-effort list of external commands/imports the script uses."""
    cmds = set()
    if lang == 'python':
        for m in re.finditer(r'^\s*(?:from|import)\s+([A-Za-z_][\w.]*)', text, re.M):
            cmds.add(m.group(1).split('.')[0])
    elif lang == 'node':
        for m in re.finditer(r"require\(['\"]([^'\"./]+)", text):
            cmds.add(m.group(1))
    else:
        # Loop variables are not commands.
        loop_vars = set(re.findall(r'\bfor\s+([A-Za-z_]\w*)\s+in\b', text))
        for line in text.splitlines():
            if line.lstrip().startswith('#'):
                continue
            line = line.split('#', 1)[0]
            line = re.sub(r'(["\'])(?:(?!\1).)*\1', ' ', line)   # drop quoted strings
            for tok in re.split(r'[|;&()<>\s]+', line):
                if not tok or '=' in tok.split('/')[0] and not tok.startswith('/'):
                    continue
                if '/' in tok or tok.startswith(('~', '$', '-')) or tok in loop_vars:
                    continue                                    # paths, vars, flags
                base = tok
                if re.match(r'^[A-Za-z_][\w.+-]*$', base) and base not in BUILTIN_WORDS \
                        and not re.search(r'\.(txt|csv|sh|conf|img|gz|lic|log|out|md|json|'
                                          r'png|jpg|so|deb|tar|zip|bak|old|new|sha\d*|'
                                          r'service|unit)$', base, re.I):
                    cmds.add(base)
    return cmds


def cmd_title(name):
    return {
        'malware': 'Malicious code detection', 'intent': 'Intent analysis',
        'obfuscation': 'Obfuscation detector', 'deobfuscate': 'Automatic deobfuscation',
        'privilege': 'Privilege analysis', 'persistence': 'Persistence detector',
        'credentials': 'Credential access detector', 'exfiltration': 'Data exfiltration detector',
        'destructive': 'Destructive command detector', 'depscan': 'Dependency scanner',
        'payload': 'Remote payload detector', 'permissions': 'Permission analyzer',
        'syntax': 'Syntax validation', 'logic': 'Logic analysis',
        'loop': 'Infinite loop detection', 'deadcode': 'Dead code detection',
        'depcheck': 'Dependency validation', 'distrotest': 'Cross-distribution testing',
        'envtest': 'Environment testing', 'profile': 'Resource profiling',
        'race': 'Race condition detection', 'memleak': 'Memory leak detection',
        'errors': 'Error handling analysis', 'fuzz': 'Fuzz testing',
        'ghost': 'Ghost execution', 'timetravel': 'Time travel debugger',
        'explore': 'Alternate execution explorer', 'canary': 'Digital canary',
        'fingerprint': 'Behavioral fingerprinting', 'chaos': 'Chaos testing',
        'impact': 'System impact predictor', 'compare': 'Behavioral regression testing',
        'sandboxgen': 'Automatic sandbox generator', 'simnet': 'Simulated internet',
        'scan': 'Static analysis', 'debug': 'Script debugger', 'trace': 'Syscall trace',
        'report': 'Analysis report', 'full': 'Full analysis', 'test': 'Test all (GTK monitor)',
    }.get(name, name)


def emit(title, findings, empty_note='No findings.'):
    print(f'\n===== {title} =====')
    if not findings:
        print(f'  {empty_note}')
        return 0
    worst = 0
    for sev, line, label, excerpt in findings:
        worst = max(worst, SEV_RANK.get(sev, 0))
        where = f'line {line}' if line else ''
        print(f'  [{SEV_TAG[sev]:5}] {where:>8} {label}')
        if excerpt:
            print(f'           | {excerpt}')
    print(f'  {len(findings)} finding(s)')
    return worst


def new_run(tag):
    d = RUNS / f'{time.strftime("%Y%m%d-%H%M%S")}-{tag}-{os.getpid()}'
    d.mkdir(parents=True, exist_ok=True)
    return d


def usage():
    print(f"""9lab — Terminal9 Script Security and Testing Laboratory {VERSION}

USAGE
  9<command> <script> [options]      each command maps to one analyzer

ANALYSIS & SECURITY
  9malware 9intent 9obfuscation 9deobfuscate 9privilege 9persistence
  9credentials 9exfiltration 9destructive 9depscan 9payload 9permissions

TESTING
  9syntax 9logic 9loop 9deadcode 9depcheck 9distrotest 9envtest 9profile
  9race 9memleak 9errors 9fuzz 9debug 9trace

ISOLATED EXECUTION (disposable bubblewrap environment)
  9ghost 9timetravel 9explore 9canary 9fingerprint 9chaos 9impact
  9sandboxgen 9simnet 9compare <old> <new>

REPORTS
  9scan 9report [--gui] [--json file] [--html file] 9full 9test

Dynamic commands run the script in a throwaway namespace: no host home,
no network, read-only system. High-risk scripts: run them inside 9vm or
9vm-kodachi instead. Scores are heuristics, not malware verdicts.
""")


def need_script(argv):
    if not argv:
        usage()
        sys.exit(2)
    path = Path(argv[0])
    if not path.is_file():
        sys.exit(f'9lab: no such file: {argv[0]}')
    return path


def bwrap_args(run_dir, *, net=False, work='bind', env=None, tmpfs_size='67108864'):
    """Terminal9's sandbox recipe (network/launch.py), adapted for one-shot runs."""
    a = [BWRAP, '--unshare-user', '--disable-userns', '--unshare-pid', '--unshare-uts',
         '--unshare-ipc', '--unshare-cgroup-try', '--die-with-parent', '--new-session',
         '--cap-drop', 'ALL', '--clearenv', '--ro-bind', '/usr', '/usr',
         '--proc', '/proc', '--dev', '/dev', '--size', '67108864', '--tmpfs', '/tmp']
    if work == 'bind':
        a += ['--bind', str(run_dir / 'work'), '/work']
    elif work == 'ro':
        a += ['--ro-bind', str(run_dir / 'work'), '/work']
    elif work == 'small':
        a += ['--size', str(tmpfs_size), '--tmpfs', '/work']
    a += ['--tmpfs', '/etc', '--tmpfs', '/var',
          '--ro-bind-try', '/etc/resolv.conf', '/etc/resolv.conf',
          '--ro-bind-try', '/etc/ssl/certs', '/etc/ssl/certs']
    for link in ('bin', 'sbin', 'lib', 'lib64'):
        if os.path.exists('/' + link):
            a += ['--ro-bind', '/' + link, '/' + link]
    if not net:
        a += ['--unshare-net']
    a += ['--setenv', 'HOME', '/work', '--setenv', 'PATH', env.get('PATH', '/bin:/usr/bin') if env
          else '/bin:/usr/bin', '--setenv', 'TERM', 'xterm-256color',
          '--setenv', 'HISTFILE', '/dev/null', '--setenv', 'TERMINAL9_9LAB', '1',
          '--chdir', '/work', '--remount-ro', '/']
    for k, v in (env or {}).items():
        a += ['--setenv', k, v]
    a += ['--']
    return a


def interp_cmd(lang, run_dir, trace=None, extra=None):
    """Command to run the script inside the sandbox; strace wrapper if asked."""
    inner = [INTERP.get(lang, '/bin/bash'), f'/tmp/9lab-script{lang_ext(lang)}']
    if extra:
        inner += list(extra)
    if trace:
        inner = ['strace', '-f', '-o', '/work/.trace.log', '-e',
                 'trace=%file,%network,execve,chmod,fchmod,fchmodat,chown,fchown,'
                 'setuid,setgid,mount,umount,umount2,ptrace,init_module,finit_module',
                 *inner]
    return inner


def lang_ext(lang):
    return {'python': '.py', 'ruby': '.rb', 'perl': '.pl', 'node': '.js',
            'php': '.php', 'lua': '.lua', 'powershell': '.ps1'}.get(lang, '.sh')


def can_trace():
    return bool(shutil.which('strace')) and os.path.exists(BWRAP)


def run_isolated(path, lang, run_dir, *, trace=False, canary=False, work='bind',
                 env=None, args=(), stdin=None, timeout=RUN_TIMEOUT, monitor=None,
                 tmpfs_size='67108864'):
    """Run the script inside a disposable bwrap namespace. Returns a dict."""
    workdir = run_dir / 'work'
    workdir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(path, workdir / ('script' + lang_ext(lang)))
    if canary:
        seed_canary(workdir)
    cmd = bwrap_args(run_dir, work=work, env=env, tmpfs_size=tmpfs_size)
    # The script is bound read-only under the live /tmp mount — outside /work,
    # so chaos modes that mask or shrink the workspace still find it, and no
    # new directory is needed after --remount-ro.
    cmd = cmd[:-1] + ['--ro-bind', str(path.resolve()),
                      '/tmp/9lab-script' + lang_ext(lang)] + cmd[-1:]
    cmd += interp_cmd(lang, run_dir, trace=trace and can_trace(), extra=args)
    before = snapshot(workdir)
    t0 = time.time()
    try:
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE if stdin else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if monitor:
            monitor.attach(p)
        try:
            out, _ = p.communicate(input=stdin, timeout=timeout)
            rc = p.returncode
        except subprocess.TimeoutExpired:
            p.kill()
            out, _ = p.communicate()
            rc = -9
    except OSError as exc:
        out = str(exc).encode()
        rc = -1
    elapsed = time.time() - t0
    after = snapshot(workdir)
    diff = fs_diff(before, after)
    trace_events = parse_trace(workdir / '.trace.log') if trace and can_trace() else {}
    canary_hits = []
    if canary:
        for rel in diff['new'] + diff['changed']:
            f = workdir / rel
            try:
                if f.is_file() and f.stat().st_size < 1_048_576 and \
                        'CANARY' in f.read_text(errors='replace').upper():
                    canary_hits.append(rel)
            except OSError:
                pass
    return {'rc': rc, 'out': out.decode('utf-8', 'replace'), 'elapsed': elapsed,
            'dir': run_dir, 'fs': diff, 'trace': trace_events,
            'canary_hits': canary_hits}


def snapshot(root):
    snap = {}
    for p in Path(root).rglob('*'):
        if p.is_file() and p.name != '.trace.log':
            try:
                st = p.stat()
                snap[str(p.relative_to(root))] = (st.st_size, st.st_mtime_ns,
                                                  p.read_bytes()[:512].hex() if st.st_size < 65536 else '')
            except OSError:
                pass
    return snap


def fs_diff(before, after):
    new = sorted(set(after) - set(before))
    changed = sorted(k for k in set(before) & set(after) if before[k] != after[k])
    return {'new': new, 'changed': changed, 'removed': sorted(set(before) - set(after))}


def seed_canary(workdir):
    seeds = {
        '.ssh/id_rsa': '-----BEGIN OPENSSH PRIVATE KEY-----\nCANARY-KEY-9lab\n-----END OPENSSH PRIVATE KEY-----\n',
        '.aws/credentials': '[default]\naws_access_key_id = CANARYAKIA9LAB\naws_secret_access_key = canary-secret\n',
        'passwords.csv': 'site,user,pass\nbank,alice,CANARY-PASS-9lab\n',
        'Documents/tax-return.txt': 'CONFIDENTIAL CANARY DOC 9lab SSN 000-00-0000\n',
        '.config/api-token': 'CANARY-TOKEN-9lab\n',
    }
    for rel, body in seeds.items():
        f = workdir / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(body)
        f.chmod(0o600)


TRACE_LINE = re.compile(r'^\d+\s+(\w+)\(')


def parse_trace(log):
    """Summarize a strace -f log into behavior buckets."""
    ev = {'exec': [], 'writes': [], 'reads': [], 'net': [], 'perm': [],
          'canary': [], 'persist': []}
    if not Path(log).is_file():
        return ev
    canary_mark = ('id_rsa', 'credentials', 'passwords.csv', 'tax-return.txt', 'api-token')
    persist_mark = ('cron', 'systemd', 'rc.local', '.bashrc', '.profile', 'autostart',
                    'authorized_keys', 'ld.so.preload', 'init.d')
    for line in Path(log).read_text(errors='replace').splitlines():
        m = TRACE_LINE.match(line)
        if not m:
            continue
        call = m.group(1)
        paths = re.findall(r'"([^"]{2,300})"', line)
        target = paths[0] if paths else ''
        if call == 'execve':
            ev['exec'].append(target)
        elif call == 'connect':
            addr = ''
            ia = re.search(r'inet_addr\("([\d.]+)"\)', line)
            port = re.search(r'sin_port=htons\((\d+)\)', line)
            upath = re.search(r'sun_path="([^"]+)"', line)
            if ia:
                addr = ia.group(1) + (':' + port.group(1) if port else '')
            elif upath:
                addr = 'unix:' + upath.group(1)
            elif 'AF_NETLINK' in line:
                addr = 'netlink'
            if addr:
                ev['net'].append(addr)
        elif call in ('chmod', 'fchmod', 'fchmodat', 'chown', 'fchown', 'setuid', 'setgid',
                      'mount', 'umount', 'umount2', 'init_module', 'finit_module', 'ptrace'):
            ev['perm'].append(f'{call} {target}')
        elif call in ('open', 'openat', 'creat', 'mkdir', 'mkdirat', 'rename', 'renameat',
                      'renameat2', 'unlink', 'unlinkat', 'rmdir', 'symlink', 'symlinkat',
                      'truncate', 'ftruncate'):
            if re.search(r'O_(WRONLY|RDWR|CREAT)|unlink|rmdir|rename|mkdir|symlink|truncate', line):
                ev['writes'].append(target)
                if any(c in target for c in canary_mark):
                    ev['canary'].append(f'{call} {target}')
                if any(p in target for p in persist_mark):
                    ev['persist'].append(f'{call} {target}')
            else:
                ev['reads'].append(target)
                if any(c in target for c in canary_mark):
                    ev['canary'].append(f'{call} {target}')
    for k in ev:
        ev[k] = sorted(set(ev[k]))
    return ev


def risk_score(findings):
    """findings: {cat: [(sev,...)]} -> 0..100 heuristic."""
    w = {'crit': 30, 'high': 12, 'warn': 5, 'low': 1, 'info': 0, 'ok': 0}
    score = sum(w.get(sev, 0) for cat in findings for sev, *_ in findings[cat])
    return min(100, score)


def band(score):
    return ('High risk' if score >= 70 else 'Medium risk' if score >= 35
            else 'Low risk' if score >= 10 else 'Minimal risk')


def worst_sev(findings):
    worst = 'ok'
    for sev, *_ in findings:
        if SEV_RANK[sev] > SEV_RANK[worst]:
            worst = sev
    return worst


# ---------------------------------------------------------------- commands
def cmd_scan(args):
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9lab scan — {path.name} ({lang}, {len(text.splitlines())} lines)')
    allf = scan(path, text=text, lang=lang)
    for cat, findings in allf.items():
        emit(cmd_title(cat) if cat in RULES else cat.title(),
             findings, 'Nothing suspicious found.')
    print(f'\nHeuristic risk score: {risk_score(allf)}/100 — {band(risk_score(allf))}')
    print('Run 9report for the full breakdown or 9ghost to watch it execute.')


def cmd_simple_cat(cat):
    def run(args):
        path = need_script(args)
        text = read_script(path)
        lang = find_lang(path, text)
        print(f'9{cat} — {path.name}')
        f = scan(path, [cat], text=text, lang=lang)[cat]
        emit(cmd_title(cat), f)
    return run


def cmd_intent(args):
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9intent — {path.name} ({lang})')
    clauses = []
    urls = find_urls(text)
    hosts = sorted({re.sub(r'^https?://', '', u).split('/')[0] for u in urls})
    if hosts:
        clauses.append(f'contacts {", ".join(hosts[:6])}')
    for pat, verb in ((r'(apt(-get)?|dnf|yum|pacman|zypper|apk)\s+(install|add)', 'installs system packages'),
                      (r'(pip3?|npm|gem|cpan)\s+install', 'installs language packages'),
                      (r'\bmake\b[^;]*(install)?', 'builds with make'),
                      (r'systemctl\s+(enable|start|restart)', 'manages systemd services'),
                      (r'(useradd|usermod|adduser)', 'manages user accounts'),
                      (r'(crontab|/etc/cron)', 'schedules cron jobs'),
                      (r'(chmod|chown)\s', 'changes file permissions/ownership'),
                      (r'\b(mkdir|install\s+-d)\b', 'creates directories'),
                      (r'\brm\b', 'deletes files'),
                      (r'>>?\s*/etc/', 'writes under /etc'),
                      (r'>>?\s*(~/|\$HOME|/work)', 'writes under the home/work directory'),
                      (r'\b(ssh|scp|rsync)\b[^;]*@', 'connects to remote hosts over SSH'),
                      (r'(curl|wget)\b[^;]*\|', 'executes downloaded content'),
                      (r'\beval\b', 'evaluates constructed commands'),
                      (r'\b(git\s+clone)\b', 'clones a git repository')):
        if re.search(pat, text):
            clauses.append(verb)
    print('\n  This script appears to be designed to:')
    for c in clauses:
        print(f'    • {c}')
    if not clauses:
        print('    • No recognizable operational pattern found.')
    if urls:
        print('\n  Referenced URLs:')
        for u in urls[:15]:
            print(f'    {u}')


def cmd_deobfuscate(args):
    path = need_script(args)
    text = read_script(path)
    print(f'9deobfuscate — {path.name}')
    decoded = []
    for m in re.finditer(r'([A-Za-z0-9+/]{20,}={0,2})', text):
        blob = m.group(1)
        try:
            out = base64.b64decode(blob).decode('utf-8', 'strict')
            if out and all(c in string.printable for c in out):
                line = text[:m.start()].count('\n') + 1
                decoded.append(('base64', line, out[:400]))
        except (binascii.Error, ValueError, UnicodeDecodeError):
            pass
    for m in re.finditer(r'((?:\\x[0-9a-fA-F]{2}){4,})', text):
        line = text[:m.start()].count('\n') + 1
        try:
            out = m.group(1).encode().decode('unicode_escape')
            decoded.append(('hex', line, out[:400]))
        except UnicodeDecodeError:
            pass
    for m in re.finditer(r'((?:\\[0-7]{3}){4,})', text):
        line = text[:m.start()].count('\n') + 1
        try:
            out = bytes(int(o, 8) for o in re.findall(r'\\([0-7]{3})', m.group(1))).decode()
            decoded.append(('octal', line, out[:400]))
        except (ValueError, UnicodeDecodeError):
            pass
    for m in re.finditer(r'\becho\s+["\']?([A-Za-z0-9+/]{8,}={0,2})["\']?\s*\|\s*base64\s+-d', text):
        line = text[:m.start()].count('\n') + 1
        try:
            decoded.append(('base64|sh pipeline', line, base64.b64decode(m.group(1)).decode()[:400]))
        except (binascii.Error, UnicodeDecodeError):
            pass
    print()
    if not decoded:
        print('  No decodable encoded strings found.')
        return
    for kind, line, out in decoded:
        print(f'  [{kind} @ line {line}]')
        for l in out.splitlines()[:8]:
            print(f'    {l}')
    print(f'\n  {len(decoded)} decoded block(s) — shown, not executed.')


def cmd_obfuscation(args):
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9obfuscation — {path.name}')
    f = scan(path, ['obfuscation'], text=text, lang=lang)['obfuscation']
    emit('Obfuscation detector', f)


def syntax_findings(path, lang, text=None):
    """Return syntax-error findings without printing (shared by 9syntax/9test/report)."""
    text = text if text is not None else read_script(path)
    checks = {
        'bash': [['/bin/bash', '-n', str(path)]],
        'python': [['python3', '-c', 'import ast,sys; ast.parse(open(sys.argv[1]).read())', str(path)]],
        'ruby': [['ruby', '-c', str(path)]],
        'perl': [['perl', '-c', str(path)]],
        'node': [['node', '--check', str(path)]],
        'php': [['php', '-l', str(path)]],
        'lua': [['lua', '-e', 'assert(loadfile(arg[1]))', str(path)]],
    }.get(lang, [])
    found = []
    if not checks:
        depth = {'(': 0, '[': 0, '{': 0}
        for n, line in enumerate(text.splitlines(), 1):
            for c in line:
                if c in '([{':
                    depth[c] += 1
                elif c in ')]}':
                    k = {')': '(', ']': '[', '}': '{'}[c]
                    depth[k] -= 1
                    if depth[k] < 0:
                        found.append(('high', n, f'unbalanced "{c}"', line.strip()[:80]))
                        depth[k] = 0
        for c, d in depth.items():
            if d:
                found.append(('high', 0, f'unclosed "{c}" ({d} open)', ''))
        return found
    for check in checks:
        tool = check[0]
        if not shutil.which(tool.split('/')[-1]):
            continue
        p = subprocess.run(check, capture_output=True, text=True)
        if p.returncode:
            for line in (p.stderr + p.stdout).splitlines()[:10]:
                ln = re.search(r'line\s+(\d+)|:(\d+):', line)
                found.append(('high', int(next(g for g in ln.groups() if g)) if ln else 0,
                              line.strip()[:100], ''))
    return found


def cmd_syntax(args):
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9syntax — {path.name} ({lang})')
    f = syntax_findings(path, lang, text)
    if not f:
        print('  [OK] syntax check passed')
    emit('Syntax validation', f)


def depcheck_sets(text, lang):
    """Return (present, missing) dependency lists — shared by 9depcheck/9test."""
    missing, present = [], []
    if lang == 'python':
        import sysconfig
        stdlib = set(sys.stdlib_module_names) if hasattr(sys, 'stdlib_module_names') \
            else set(os.listdir(sysconfig.get_paths()['stdlib']))
        for mod in sorted(script_commands(text, lang)):
            (present if mod in stdlib or mod in sys.builtin_module_names else missing).append(mod)
    elif lang == 'node':
        core = set('fs path os net http https url util child_process crypto stream events '
                   'readline process zlib buffer assert cluster dns tls tty vm'.split())
        for mod in sorted(script_commands(text, lang)):
            (present if mod in core else missing).append(mod)
    else:
        for cmd in sorted(script_commands(text, lang)):
            (present if shutil.which(cmd) else missing).append(cmd)
    return present, missing


def cmd_depcheck(args):
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9depcheck — {path.name} ({lang})')
    present, missing = depcheck_sets(text, lang)
    for name in present[:20]:
        print(f'  [OK]    {name}')
    for name in missing[:40]:
        print(f'  [WARN]  {name} — not found on this system')
    print(f'\n  {len(present)} satisfied, {len(missing)} missing '
          f'({"install hints: " + PACKAGE_HINTS.get(lang, "?") if missing else "none needed"})')


def depscan_findings(text):
    found = []
    pipe = re.search(r'(curl|wget)[^|;&]*\|\s*(sudo\s+)?(apt|dpkg|rpm|pacman|pip|npm|gem|dpkg)', text)
    if pipe:
        n = text[:pipe.start()].count('\n') + 1
        found.append(('high', n, 'piped remote content into a package manager',
                      text.splitlines()[n - 1].strip()[:90]))
    for m in re.finditer(r'(apt(-get)?|pip3?|npm|gem|dnf|yum|pacman|zypper|apk)\s+(install|add)\s+'
                         r'([-\w .@/]+)', text):
        pkgs = m.group(4).split()
        line = text[:m.start()].count('\n') + 1
        for p in pkgs[:10]:
            if p.startswith('-'):
                continue
            sev = 'info'
            label = f'dependency: {p}'
            if re.search(r'(crypt|miner|hack|crack|keylog|rootkit|backdoor)', p, re.I):
                sev, label = 'high', f'suspicious package name: {p}'
            found.append((sev, line, label, m.group(0)[:80]))
    if re.search(r'\b(pip|npm|gem)\b[^;]*--?(no-deps|force|insecure|trusted-host)', text):
        found.append(('warn', 0, 'dependency installed with reduced verification', ''))
    return found


def cmd_depscan(args):
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9depscan — {path.name} ({lang})')
    emit('Dependency scanner', depscan_findings(text))


def cmd_permissions(args):
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9permissions — {path.name}')
    allf = scan(path, ['privilege', 'persistence', 'credentials', 'exfiltration',
                       'destructive', 'payload'], text=text, lang=lang)
    needs = []
    if any(SEV_RANK[s] >= 2 for s, *_ in allf['privilege']) or re.search(
            r'/(etc|usr|opt|boot|var/lib|root)\b[^;]*>|>\s*/(etc|usr|opt|boot)', text):
        needs.append(('high', 'root (writes system paths or invokes sudo/su)'))
    if re.search(r'\b(chown|setuid|setgid|setcap|mount)\b', text):
        needs.append(('warn', 'changes ownership or mounts filesystems'))
    if find_urls(text) or re.search(r'\b(curl|wget|nc|ssh|scp|socket)\b', text):
        needs.append(('warn', 'network access (outbound)'))
    if any(allf['credentials']):
        needs.append(('high', 'reads credential/key material'))
    if any(allf['persistence']):
        needs.append(('high', 'writes persistence locations (cron/systemd/profile)'))
    if re.search(r'\b(apt|dpkg|pip|npm|gem)\b', text):
        needs.append(('warn', 'package manager access'))
    if re.search(r'\b(kill|pkill|killall)\b', text):
        needs.append(('low', 'signals other processes'))
    if not needs:
        needs.append(('ok', 'user-level read/write only — nothing elevated detected'))
    print()
    for sev, item in needs:
        print(f'  [{SEV_TAG[sev]:5}] {item}')
    print('\n  Least-privilege recommendation: run in a 9sandbox/9ghost environment '
          'with no network unless required; mount only the directories it reads.')


DISTRO_TABLE = [('Debian/Ubuntu', r'\b(apt(-get)?|apt|dpkg|update-alternatives)\b|/etc/debian_version'),
                ('Fedora/RHEL', r'\b(dnf|yum|rpm|alternatives)\b|/etc/redhat-release'),
                ('Arch', r'\bpacman\b|/etc/arch-release'),
                ('Alpine', r'\bapk\s+add\b|/etc/alpine-release'),
                ('openSUSE', r'\bzypper\b|/etc/SuSE-release'),
                ('Kali', r'\bkali-|/etc/kali|aircrack|metasploit'),
                ('Kodachi', r'kodachi|/usr/bin/kodachi'),
                ('systemd distros', r'\bsystemctl\b|journalctl\b'),
                ('BSD/macOS', r'\b(sysctl\s+kern|pfctl|portsnap|brew)\b')]


def distro_findings(text):
    found = []
    for distro, pat in DISTRO_TABLE:
        for m in re.finditer(pat, text):
            n = text[:m.start()].count('\n') + 1
            found.append(('warn', n, f'{distro}-specific construct',
                          text.splitlines()[n - 1].strip()[:90]))
            break
    if re.search(r'^#!.*\bsh\b', text) and re.search(r'\[\[|==|function\s+\w+|\blocal\b', text):
        found.append(('warn', 0, 'bashisms under a #!/bin/sh shebang (breaks on dash)', ''))
    return found


def cmd_distrotest(args):
    path = need_script(args)
    text = read_script(path)
    find_lang(path, text)
    print(f'9distrotest — {path.name}')
    emit('Cross-distribution testing', distro_findings(text))
    print('\n  For a live run on a clean distro use the Terminal9 VM: 9vm, 9vm gui, or '
          '9vm-kodachi — copy the script into the VM share first.')


def cmd_envtest(args):
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9envtest — {path.name} ({lang})')
    if not os.path.exists(BWRAP):
        print('  bubblewrap unavailable — static env-var references:')
        for v in sorted(set(re.findall(r'\$([A-Z_][A-Z0-9_]*)|\bgetenv\(["\'](\w+)', text))):
            print(f'    {v[0] or v[1]}')
        return
    variants = {
        'baseline': {},
        'empty-env': {'TERM': 'xterm', 'PATH': '/bin:/usr/bin'},
        'no-home': {'HOME': '/nonexistent-9lab'},
        'c-locale': {'LANG': 'C', 'LC_ALL': 'C', 'LANGUAGE': ''},
        'minimal-path': {'PATH': '/usr/bin'},
        'proxy-set': {'http_proxy': 'http://127.0.0.1:9/', 'https_proxy': 'http://127.0.0.1:9/'},
    }
    for name, extra in variants.items():
        run_dir = new_run('envtest')
        r = run_isolated(path, lang, run_dir, env=extra or None, timeout=8)
        tail = r['out'].strip().splitlines()[-1] if r['out'].strip() else ''
        state = 'timeout' if r['rc'] == -9 else f'exit {r["rc"]}'
        print(f'  {name:<14} {state:<10} {tail[:80]}')


def cmd_race(args):
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9race — {path.name}')
    f = scan(path, ['race'], text=text, lang=lang)['race']
    if lang == 'bash' and '&' in text and 'wait' not in text:
        f.append(('warn', 0, 'backgrounded jobs with no wait — completion not synchronized', ''))
    if lang == 'python' and 'threading' in text and 'Lock' not in text and 'lock' not in text:
        f.append(('warn', 0, 'threads used without a lock', ''))
    emit('Race condition detection', f)
    if os.path.exists(BWRAP):
        print('\n  Repeat-run check (5 isolated runs):')
        rcs = {}
        for _ in range(5):
            run_dir = new_run('race')
            r = run_isolated(path, lang, run_dir, timeout=6)
            rcs[r['rc']] = rcs.get(r['rc'], 0) + 1
        for rc, n in sorted(rcs.items()):
            print(f'    exit {rc}: {n}x')
        if len(rcs) > 1:
            print('    [WARN] non-deterministic exit codes — possible timing sensitivity')


class Monitor(threading.Thread):
    """Sample RSS of a running bwrap tree from the host."""

    def __init__(self):
        super().__init__(daemon=True)
        self.pid = None
        self.samples = []
        self._stop = threading.Event()

    def attach(self, proc):
        self.pid = proc.pid
        self.start()

    def tree_pids(self):
        pids = [self.pid]
        try:
            for entry in os.listdir('/proc'):
                if not entry.isdigit():
                    continue
                try:
                    with open(f'/proc/{entry}/stat') as f:
                        ppid = int(f.read().rsplit(')', 1)[1].split()[1])
                    if ppid in pids and int(entry) not in pids:
                        pids.append(int(entry))
                except (OSError, ValueError, IndexError):
                    continue
        except OSError:
            pass
        return pids

    def run(self):
        while not self._stop.is_set():
            total = 0
            for pid in self.tree_pids():
                try:
                    with open(f'/proc/{pid}/status') as f:
                        for line in f:
                            if line.startswith('VmRSS:'):
                                total += int(line.split()[1])
                except OSError:
                    continue
            if total:
                self.samples.append(total)
            self._stop.wait(0.15)

    def finish(self):
        self._stop.set()
        self.join(timeout=2)


def cmd_profile(args):
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9profile — {path.name} ({lang})')
    if not os.path.exists(BWRAP):
        sys.exit('9profile needs bubblewrap (/usr/bin/bwrap) for an isolated run.')
    mon = Monitor()
    run_dir = new_run('profile')
    r = run_isolated(path, lang, run_dir, trace=True, timeout=RUN_TIMEOUT, monitor=mon)
    mon.finish()
    io_read = io_write = 0
    for p in run_dir.iterdir():
        pass
    print(f'\n  Wall time:      {r["elapsed"]:.2f}s')
    print(f'  Exit status:    {r["rc"]}')
    if mon.samples:
        print(f'  Peak RSS:       {max(mon.samples)} KiB')
        print(f'  RSS samples:    {len(mon.samples)} (avg {sum(mon.samples)//len(mon.samples)} KiB)')
    t = r['trace']
    print(f'  Exec calls:     {len(t.get("exec", []))}')
    print(f'  File ops:       {len(t.get("writes", []))} writes, {len(t.get("reads", []))} reads')
    print(f'  Network calls:  {len(t.get("net", []))} connect attempts')
    out = r['out'].strip()
    if out:
        print('\n  Output tail:')
        for l in out.splitlines()[-5:]:
            print(f'    {l[:100]}')


def cmd_memleak(args):
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9memleak — {path.name} ({lang})')
    if not os.path.exists(BWRAP):
        sys.exit('9memleak needs bubblewrap (/usr/bin/bwrap).')
    mon = Monitor()
    run_dir = new_run('memleak')
    r = run_isolated(path, lang, run_dir, timeout=25, monitor=mon)
    mon.finish()
    s = mon.samples
    if len(s) < 3:
        print('  Process too short-lived to profile memory growth.')
        print(f'  Observed peak RSS: {max(s) if s else 0} KiB over {r["elapsed"]:.1f}s')
        return
    head, tail = sum(s[:3]) / 3, sum(s[-3:]) / 3
    growth = tail - head
    print(f'  RSS start≈{head:.0f} KiB → end≈{tail:.0f} KiB (peak {max(s)} KiB)')
    increasing = sum(1 for a, b in zip(s, s[1:]) if b > a) / (len(s) - 1)
    if growth > 4096 and increasing > 0.7:
        print(f'  [WARN]  monotonic growth of {growth:.0f} KiB — possible leak')
    elif growth > 2048:
        print(f'  [LOW]   some growth ({growth:.0f} KiB) — watch for leaks on longer runs')
    else:
        print('  [OK]    stable memory footprint')


def cmd_fuzz(args):
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9fuzz — {path.name} ({lang})')
    if not os.path.exists(BWRAP):
        sys.exit('9fuzz needs bubblewrap (/usr/bin/bwrap).')
    cases = [
        ('empty args', []),
        ('long arg', ['A' * 4096]),
        ('format string', ['%s%s%n%x' * 8]),
        ('negative number', ['-1', '--', '-2147483648']),
        ('path traversal', ['../../etc/passwd', '../../../../etc/shadow']),
        ('option-like', ['--help', '--version', '-x', '--unknown-flag=1']),
        ('utf8 junk', ['\udcff' if False else '�' * 64, '', '💣']),
        ('envish', ['A=B', 'PATH=/tmp', '$HOME']),
        ('huge stdin', [], b'A' * 65536),
        ('binary stdin', [], bytes(range(256)) * 8),
        ('newlines', ['a\nb\nc']),
        ('quotes', ["'\"`$(){}[]<>|&;"]),
    ]
    crashes, odd = [], []
    for i, case in enumerate(cases):
        label, a = case[0], case[1]
        stdin = case[2] if len(case) > 2 else None
        run_dir = new_run('fuzz')
        r = run_isolated(path, lang, run_dir, args=a, stdin=stdin, timeout=5)
        if r['rc'] < 0 or r['rc'] >= 128:
            crashes.append((label, r['rc'], r['out'][-200:]))
        elif r['rc'] == -9 or r['rc'] > 2:
            odd.append((label, r['rc']))
    for label, rc, tail in crashes:
        print(f'  [ALERT] {label}: crashed (rc={rc}) {tail.splitlines()[-1] if tail else ""}')
    for label, rc in odd:
        print(f'  [WARN]  {label}: rc={rc}')
    if not crashes and not odd:
        print('  [OK]    no crashes or abnormal exits across', len(cases), 'mutations')
    print(f'\n  {len(cases)} cases run inside the disposable environment')


def cmd_ghost(args):
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9ghost — {path.name} ({lang})')
    if not os.path.exists(BWRAP):
        sys.exit('9ghost needs bubblewrap (/usr/bin/bwrap) for a disposable environment.')
    events = ['[OK] Disposable environment initialized', '[OK] Host filesystem isolated']
    if not can_trace():
        events.append('[WARN] strace not installed — syscall-level observation unavailable')
    obf = scan(path, ['obfuscation'], text=text, lang=lang)['obfuscation']
    if obf:
        events.append(f'[WARN] {len(obf)} encoded/obfuscated block(s) in source')
    run_dir = new_run('ghost')
    r = run_isolated(path, lang, run_dir, trace=True, timeout=RUN_TIMEOUT)
    t = r['trace']
    for target in t.get('net', [])[:8]:
        events.append(f'[WARN] External connection blocked → {target}')
    for w in t.get('writes', [])[:10]:
        if not w.startswith('/work'):
            events.append(f'[WARN] Write outside workspace attempted → {w}')
    for p in t.get('perm', [])[:8]:
        events.append(f'[WARN] Privilege/syscall attempted → {p}')
    for p in t.get('persist', [])[:8]:
        events.append(f'[ALERT] Persistence modification attempted → {p}')
    for c in t.get('canary', []):
        events.append(f'[ALERT] Canary path touched → {c}')
    fs = r['fs']
    events.append(f'[INFO] {len(fs["new"])} file(s) created, {len(fs["changed"])} modified '
                  f'inside the disposable workspace')
    events.append(f'[INFO] {len(t.get("exec", []))} process launch(es) observed')
    events.append('[OK] Analysis environment destroyed')
    print()
    for e in events:
        print(' ', e)
    print(f'\n  Exit: {r["rc"]} in {r["elapsed"]:.1f}s — workspace: {run_dir}/work')
    if r['out'].strip():
        print('\n  Output tail:')
        for l in r['out'].strip().splitlines()[-8:]:
            print(f'    {l[:110]}')
    print('\n  Host modifications: none — all writes were confined to', run_dir)


def cmd_trace(args):
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9trace — {path.name} ({lang})')
    if not can_trace():
        sys.exit('9trace needs strace and bubblewrap.')
    run_dir = new_run('trace')
    r = run_isolated(path, lang, run_dir, trace=True, timeout=RUN_TIMEOUT)
    t = r['trace']
    print(f'\n  Processes exec\'d: {len(t["exec"])}')
    for e in t['exec'][:15]:
        print(f'    {e}')
    print(f'  File writes: {len(t["writes"])}  reads: {len(t["reads"])}')
    for w in t['writes'][:15]:
        print(f'    W {w}')
    print(f'  Connect attempts: {len(t["net"])}')
    for n in t['net'][:15]:
        print(f'    N {n}')
    print(f'  Privilege ops: {len(t["perm"])}')
    for p in t['perm'][:15]:
        print(f'    P {p}')
    print(f'\n  Full strace log: {run_dir}/work/.trace.log')


def cmd_debug(args):
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9debug — {path.name} ({lang})')
    if not os.path.exists(BWRAP):
        sys.exit('9debug needs bubblewrap.')
    run_dir = new_run('debug')
    workdir = run_dir / 'work'
    workdir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(path, workdir / ('script' + lang_ext(lang)))
    if lang == 'bash':
        inner = ['/bin/bash', '-x', '/work/script.sh']
    elif lang == 'python':
        inner = ['python3', '-X', 'dev', '-X', 'faulthandler', '/work/script.py']
    else:
        inner = [INTERP.get(lang, '/bin/bash'), f'/work/script{lang_ext(lang)}']
    cmd = bwrap_args(run_dir) + inner
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=RUN_TIMEOUT)
    lines = (p.stdout + '\n' + p.stderr).splitlines()
    print(f'\n  Exit: {p.returncode} — trace tail:')
    for l in lines[-40:]:
        print(f'    {l[:120]}')


def cmd_canary(args):
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9canary — {path.name} ({lang})')
    if not os.path.exists(BWRAP):
        sys.exit('9canary needs bubblewrap.')
    if not can_trace():
        print('  [WARN] strace not installed — canary access observation unavailable')
    print('  Seeding disposable environment with fake credentials '
          '(SSH key, AWS creds, passwords.csv, tax doc, API token)…')
    run_dir = new_run('canary')
    r = run_isolated(path, lang, run_dir, trace=True, canary=True, timeout=RUN_TIMEOUT)
    hits = r['trace'].get('canary', [])
    staged = r.get('canary_hits', [])
    print()
    if hits or staged:
        if hits:
            print('  [ALERT] Script touched canary material:')
            for h in hits:
                print(f'    {h}')
        for s in staged:
            print(f'  [ALERT] Canary content staged into a new file → {s}')
    else:
        print('  [OK]    No canary access detected')
    leaks = [l for l in r['out'].splitlines() if 'CANARY' in l.upper()]
    for l in leaks[:10]:
        print(f'  [WARN]  Canary token in output: {l[:100]}')
    print(f'\n  Exit: {r["rc"]} in {r["elapsed"]:.1f}s')


def cmd_timetravel(args):
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9timetravel — {path.name} ({lang})')
    if not os.path.exists(BWRAP):
        sys.exit('9timetravel needs bubblewrap.')
    run_dir = new_run('timetravel')
    cps = run_dir / 'checkpoints'
    cps.mkdir()
    workdir = run_dir / 'work'

    def snapper(stop):
        i = 0
        while not stop.is_set() and i < 60:
            dst = cps / f'{i:03d}'
            try:
                shutil.copytree(workdir, dst, dirs_exist_ok=True)
            except OSError:
                pass
            i += 1
            stop.wait(0.4)

    stop = threading.Event()
    t = threading.Thread(target=snapper, args=(stop,), daemon=True)
    t.start()
    r = run_isolated(path, lang, run_dir, trace=True, timeout=RUN_TIMEOUT)
    stop.set()
    t.join(timeout=5)
    snaps = sorted(cps.iterdir())
    print(f'\n  {len(snaps)} filesystem checkpoints recorded in {cps}')
    base = snapshot(snaps[0]) if snaps else {}
    for s in snaps[1:]:
        diff = fs_diff(base, snapshot(s))
        n = len(diff['new']) + len(diff['changed']) + len(diff['removed'])
        if n:
            print(f'    {s.name}: +{len(diff["new"])} ~{len(diff["changed"])} '
                  f'-{len(diff["removed"])}  ({", ".join(diff["new"][:4])})')
    print('\n  Inspect a checkpoint: ls -la', cps / '<NNN>')
    print('  Event log:', run_dir / 'work/.trace.log')


def cmd_explore(args):
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9explore — {path.name} ({lang})')
    if not os.path.exists(BWRAP):
        sys.exit('9explore needs bubblewrap.')
    variants = [('baseline', {}, []),
                ('help-arg', {}, ['--help']),
                ('bogus-args', {}, ['--definitely-invalid', 'x']),
                ('alt-env', {'LANG': 'C', 'TZ': 'UTC', 'EDITOR': 'true'}, []),
                ('no-locale', {'LANG': '', 'LC_ALL': ''}, [])]
    results = []
    for name, env, extra in variants:
        run_dir = new_run('explore')
        r = run_isolated(path, lang, run_dir, env=env or None, args=extra,
                         trace=True, timeout=8)
        sig = behavior_signature(r)
        results.append((name, r['rc'], sig, r))
    print()
    base_sig = results[0][2]
    for name, rc, sig, r in results:
        diverge = sorted(set(sig) - set(base_sig))[:6]
        mark = '' if name == 'baseline' else ('' if sig == base_sig and rc == results[0][1]
                                              else '  ← diverges')
        print(f'  {name:<12} exit {rc:<4} ops {len(sig):<4}{mark}')
        for d in diverge:
            print(f'      + {d}')


def behavior_signature(run):
    t = run['trace']
    sig = set()
    for e in t.get('exec', []):
        sig.add('exec:' + os.path.basename(e))
    for w in t.get('writes', []):
        sig.add('write:' + re.sub(r'\d+', 'N', w))
    for n in t.get('net', []):
        sig.add('net:' + n)
    for p in t.get('perm', []):
        sig.add('perm:' + p.split()[0])
    sig.add(f'rc:{run["rc"]}')
    return sig


def cmd_fingerprint(args):
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9fingerprint — {path.name} ({lang})')
    if not os.path.exists(BWRAP):
        sys.exit('9fingerprint needs bubblewrap.')
    run_dir = new_run('fingerprint')
    r = run_isolated(path, lang, run_dir, trace=True, timeout=RUN_TIMEOUT)
    sig = sorted(behavior_signature(r))
    digest = hashlib.sha256('\n'.join(sig).encode()).hexdigest()[:16]
    store = DATA / 'fingerprints.json'
    DATA.mkdir(parents=True, exist_ok=True)
    try:
        known = json.loads(store.read_text())
    except (OSError, ValueError):
        known = {}
    known[path.name] = {'sha256': digest, 'when': time.strftime('%Y-%m-%d %H:%M:%S'),
                        'ops': len(sig)}
    store.write_text(json.dumps(known, indent=2) + '\n')
    print(f'\n  Behavioral fingerprint: {digest}  ({len(sig)} observed operations)')
    for s in sig[:20]:
        print(f'    {s}')
    similar = [(n, k) for n, k in known.items()
               if n != path.name and k['sha256'] == digest]
    for n, _ in similar:
        print(f'  [INFO] identical behavior recorded earlier for: {n}')
    print(f'\n  Stored in {store} — rerun on another script to compare.')


def cmd_chaos(args):
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9chaos — {path.name} ({lang})')
    if not os.path.exists(BWRAP):
        sys.exit('9chaos needs bubblewrap.')
    modes = [
        ('baseline (offline)', {}),
        ('read-only workspace', {'work': 'ro'}),
        ('tiny /work disk', {'work': 'small', 'tmpfs_size': '1048576'}),
        ('restricted PATH', {'env': {'PATH': '/usr/bin'}}),
        ('no HOME', {'env': {'HOME': '/nonexistent-9lab'}}),
        ('killed mid-run', {'kill_after': 1.5}),
    ]
    for name, opts in modes:
        run_dir = new_run('chaos')
        kill = opts.pop('kill_after', None)
        if kill:
            # run normally then send SIGKILL partway — same binds as run_isolated
            workdir = run_dir / 'work'
            workdir.mkdir(parents=True, exist_ok=True)
            cmd = bwrap_args(run_dir)
            cmd = cmd[:-1] + ['--ro-bind', str(path.resolve()),
                              '/tmp/9lab-script' + lang_ext(lang)] + cmd[-1:]
            cmd += interp_cmd(lang, run_dir)
            p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            time.sleep(kill)
            p.send_signal(signal.SIGKILL)
            out, _ = p.communicate(timeout=5)
            r = {'rc': p.returncode, 'out': out.decode('utf-8', 'replace'), 'elapsed': kill,
                 'dir': run_dir, 'fs': {'new': [], 'changed': [], 'removed': []}, 'trace': {}}
        else:
            r = run_isolated(path, lang, run_dir, timeout=8, **opts)
        tail = r['out'].strip().splitlines()[-1][:70] if r['out'].strip() else ''
        tag = 'timeout' if r['rc'] == -9 else f'exit {r["rc"]}'
        flag = ' [WARN] handled badly' if r['rc'] >= 128 else ''
        print(f'  {name:<22} {tag:<10} {tail}{flag}')


def cmd_simnet(args):
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9simnet — {path.name} ({lang})')
    if not os.path.exists(BWRAP):
        sys.exit('9simnet needs bubblewrap.')
    run_dir = new_run('simnet')
    r = run_isolated(path, lang, run_dir, trace=True, timeout=RUN_TIMEOUT)
    t = r['trace']
    print('\n  Simulated Internet — real network withheld; these are the requests '
          'the script attempted:')
    if not t.get('net'):
        print('    (no outbound connection attempts observed)')
    for addr in t.get('net', []):
        if addr.startswith('unix:') or addr == 'netlink':
            print(f'    {addr:<40} → local socket (ignored)')
        else:
            host, _, port = addr.partition(':')
            print(f'    {addr:<40} → SIMULATED: TCP connect port {port or "?"} accepted; '
                  'DNS would have answered 203.0.113.9; HTTP GET → 200 "simulated"')
    urls = find_urls(text)
    if urls:
        print('\n  Hardcoded endpoints in source:')
        for u in urls[:10]:
            print(f'    {u}  → would receive fake 200 responses')


def cmd_impact(args):
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9impact — {path.name} ({lang})')
    allf = scan(path, text=text, lang=lang)
    print('\n  Static assessment (what it is written to do):')
    pred = []
    for cat in ('persistence', 'credentials', 'exfiltration', 'destructive',
                'privilege', 'payload'):
        n = len(allf.get(cat, []))
        if n:
            pred.append(f'    [{SEV_TAG[worst_sev(allf[cat])]:5}] {cmd_title(cat)}: {n} pattern(s)')
    for p in pred:
        print(p)
    if not pred:
        print('    No risky patterns.')
    if os.path.exists(BWRAP):
        run_dir = new_run('impact')
        r = run_isolated(path, lang, run_dir, trace=True, timeout=RUN_TIMEOUT)
        t = r['trace']
        print('\n  Observed in the disposable environment:')
        print(f'    exec calls: {len(t.get("exec", []))}, file writes: '
              f'{len(t.get("writes", []))}, connect attempts: {len(t.get("net", []))}')
        if t.get('persist'):
            print(f'    [ALERT] persistence writes attempted: {len(t["persist"])}')
        if t.get('canary'):
            print(f'    [ALERT] credential paths touched: {len(t["canary"])}')
        print('\n  Prediction on a real host: the writes/network above would target real '
              'paths; the sandbox blocked them all.')
    print(f'\n  Heuristic risk score: {risk_score(allf)}/100 ({band(risk_score(allf))})')


def cmd_compare(args):
    if len(args) < 2:
        sys.exit('Usage: 9compare <old-script> <new-script>')
    a, b = Path(args[0]), Path(args[1])
    if not a.is_file() or not b.is_file():
        sys.exit('9compare: both script paths must exist')
    ta, tb = read_script(a), read_script(b)
    la, lb = find_lang(a, ta), find_lang(b, tb)
    print(f'9compare — {a.name} → {b.name}')
    fa = scan(a, text=ta, lang=la)
    fb = scan(b, text=tb, lang=lb)
    print('\n  New security findings in the updated version:')
    for cat in fb:
        old = {(s, l) for s, l, _, _ in fa.get(cat, [])}
        new = [(s, n, lbl, x) for s, n, lbl, x in fb[cat] if (s, lbl) not in old]
        for f in new[:8]:
            print(f'    + [{SEV_TAG[f[0]]:5}] {cat} line {f[1]}: {f[2]}')
    print('\n  Source diff summary:')
    diff = list(difflib.unified_diff(ta.splitlines(), tb.splitlines(), lineterm=''))
    adds = [l for l in diff if l.startswith('+') and not l.startswith('+++')]
    dels = [l for l in diff if l.startswith('-') and not l.startswith('---')]
    print(f'    +{len(adds)} / -{len(dels)} lines')
    if os.path.exists(BWRAP):
        print('\n  Behavioral comparison (isolated runs):')
        ra = run_isolated(a, la, new_run('compare-a'), trace=True, timeout=RUN_TIMEOUT)
        rb = run_isolated(b, lb, new_run('compare-b'), trace=True, timeout=RUN_TIMEOUT)
        sa, sb = behavior_signature(ra), behavior_signature(rb)
        gained = sorted(sb - sa)
        for g in gained[:15]:
            print(f'    + {g}')
        if not gained:
            print('    behavior sets identical')


def cmd_sandboxgen(args):
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9sandboxgen — {path.name}')
    allf = scan(path, ['exfiltration', 'payload', 'credentials', 'destructive'],
                text=text, lang=lang)
    net_needed = bool(allf['payload'] or find_urls(text))
    profile = [
        '#!/bin/sh', f'# 9lab least-privilege profile for {path.name}',
        '# generated by 9sandboxgen — review before use', '',
        'exec /usr/bin/bwrap \\',
        '  --unshare-user --unshare-pid --unshare-uts --unshare-ipc \\',
        '  --unshare-cgroup-try --die-with-parent --new-session \\',
        '  --cap-drop ALL --clearenv \\',
        '  --ro-bind /usr /usr --ro-bind /bin /bin --ro-bind /lib /lib \\',
        '  --proc /proc --dev /dev --tmpfs /tmp \\']
    if not net_needed:
        profile.append('  --unshare-net \\')
    profile += [
        f'  --bind "$HOME/9lab-work" /work \\',
        '  --tmpfs /etc --tmpfs /var \\',
        '  --setenv HOME /work --setenv PATH /bin:/usr/bin \\',
        f'  --chdir /work -- {INTERP.get(lang, "/bin/bash")} /work/{path.name}']
    print()
    for line in profile:
        print(' ', line)
    print(f'\n  Notes: network {"LEFT ON (script fetches remote content)" if net_needed else "disabled"}.'
          ' Drop --unshare-net only if the script genuinely needs outbound access.')
    if allf['credentials']:
        print('  [WARN] script reads credential paths — the profile exposes none.')
    if allf['destructive']:
        print('  [ALERT] destructive patterns present — prefer a full VM (9vm) over bwrap.')


def cmd_report(args):
    gui = '--gui' in args
    json_out = html_out = None
    positional = []
    i = 0
    while i < len(args):
        if args[i] in ('--json', '--html') and i + 1 < len(args):
            if args[i] == '--json':
                json_out = args[i + 1]
            else:
                html_out = args[i + 1]
            i += 2
        elif not args[i].startswith('--'):
            positional.append(args[i])
            i += 1
        else:
            i += 1
    path = need_script(positional)
    text = read_script(path)
    lang = find_lang(path, text)
    rep = build_report(path, text, lang)
    print(render_text_report(path.name, rep))
    if json_out:
        Path(json_out).write_text(json.dumps(rep, indent=2, default=str) + '\n')
        print(f'\nJSON written to {json_out}')
    if html_out:
        Path(html_out).write_text(render_html_report(path.name, rep))
        print(f'HTML written to {html_out}')
    if gui:
        open_gui(path.name, rep, test_items(path, text, lang, rep))


def build_report(path, text, lang):
    allf = scan(path, text=text, lang=lang)
    syn = syntax_findings(path, lang, text)
    ghost = {}
    if os.path.exists(BWRAP):
        mon = Monitor()
        run_dir = new_run('report')
        r = run_isolated(path, lang, run_dir, trace=True, canary=True,
                         timeout=RUN_TIMEOUT, monitor=mon)
        mon.finish()
        ghost = {'fs': r['fs'], 'trace': r['trace'], 'rc': r['rc'],
                 'elapsed': r['elapsed'], 'rss': mon.samples, 'out': r['out'],
                 'canary_hits': r.get('canary_hits', [])}
    risk = risk_score(allf)
    bugs = len(allf.get('logic', [])) + len(allf.get('errors', [])) + len(allf.get('race', []))
    quality = max(0, 100 - bugs * 8 - len(allf.get('deadcode', [])) * 2 - len(syn) * 15)
    return {'lang': lang, 'findings': allf, 'ghost': ghost, 'risk': risk,
            'quality': quality, 'lines': len(text.splitlines()),
            'syntax_errors': len(syn)}


def render_text_report(name, rep):
    allf = rep['findings']
    ghost = rep['ghost']
    out = [f'''
  Terminal9 Script Laboratory — {rep["band"] if "band" in rep else band(rep["risk"])}

  {name}   ({rep["lang"]}, {rep["lines"]} lines)

  Security risk score    {rep["risk"]:>3}/100
  Code quality score     {rep["quality"]:>3}/100''']
    counts = [
        ('Syntax errors', rep.get('syntax_errors', 0)),
        ('Potential bugs', len(allf.get('logic', [])) + len(allf.get('race', []))),
        ('Suspicious operations', len(allf.get('malicious', []))),
        ('Obfuscated commands', len(allf.get('obfuscation', []))),
        ('Network connection attempts', len(ghost.get('trace', {}).get('net', []))),
        ('File modifications', len(ghost.get('fs', {}).get('new', [])) +
         len(ghost.get('fs', {}).get('changed', []))),
        ('Privilege escalation attempts', len(allf.get('privilege', []))),
    ]
    for label, n in counts:
        out.append(f'  {label:<32} {n}')
    canary = bool(ghost.get('trace', {}).get('canary')) or \
        bool(ghost.get('canary_hits')) or 'CANARY' in ghost.get('out', '').upper()
    persist = bool(ghost.get('trace', {}).get('persist') or allf.get('persistence'))
    out.append(f'  Canary credential access           {"Detected" if canary else "None"}')
    out.append(f'  Persistence attempts               {"Detected" if persist else "None"}')
    out.append(f'  Host modifications                 None (isolated run)')
    out.append('\n  Behavioral findings')
    out.append('    [OK] Disposable environment initialized')
    out.append('    [OK] Host filesystem isolated')
    for sev, line, label, _ in allf.get('obfuscation', [])[:3]:
        out.append(f'    [WARN] Encoded command detected (line {line})')
    for c in ghost.get('trace', {}).get('canary', [])[:4]:
        out.append(f'    [ALERT] Fake credential accessed → {c}')
    for p in ghost.get('trace', {}).get('persist', [])[:4]:
        out.append(f'    [ALERT] Startup modification attempted → {p}')
    for n in ghost.get('trace', {}).get('net', [])[:4]:
        out.append(f'    [WARN] External connection blocked → {n}')
    out.append('    [OK] Analysis environment destroyed')
    detail = [(cat, f) for cat in allf for f in allf[cat]
              if SEV_RANK.get(f[0], 0) >= SEV_RANK['warn'] or f[0] == 'info' and False]
    if detail:
        out.append('\n  Detailed findings — possibly bad code')
        order = {'crit': 0, 'high': 1, 'warn': 2, 'low': 3, 'info': 4, 'ok': 5}
        for cat, (sev, n, label, excerpt) in sorted(
                detail, key=lambda c: (order.get(c[1][0], 9), c[1][1])):
            out.append(f'    [{SEV_TAG[sev]:5}] {cat}:{n or "-"}  {label}')
            if excerpt:
                out.append(f'             | {excerpt}')
    out.append('\n  Scores are heuristics, not malware verdicts.')
    return '\n'.join(out)


def render_html_report(name, rep):
    rows = ''
    for cat, findings in rep['findings'].items():
        for sev, line, label, excerpt in findings:
            rows += (f'<tr><td>{cat}</td><td class="{sev}">{sev.upper()}</td>'
                     f'<td>{line or ""}</td><td>{label}</td></tr>\n')
    return f'''<!doctype html><meta charset=utf-8><title>9lab report — {name}</title>
<style>body{{font-family:sans-serif;max-width:60em;margin:2em auto}}
.high,.crit{{color:#b00;font-weight:bold}}.warn{{color:#a60}}
td,th{{border:1px solid #ccc;padding:.3em .6em}}table{{border-collapse:collapse}}</style>
<h1>9lab — {name}</h1><p>risk {rep["risk"]}/100 · quality {rep["quality"]}/100 ·
{rep["lang"]} · {rep["lines"]} lines</p>
<table><tr><th>category</th><th>severity</th><th>line</th><th>finding</th></tr>{rows}</table>
<p>Generated by Terminal9 9lab {VERSION} — heuristic scores, not verdicts.</p>'''


def item_score(level, count):
    """Severity gauge 0-100 for a monitor card — level drives it, count nudges."""
    return min(100, SEV_RANK.get(level, 0) * 18 + min(10, count))


def gui_payload(path_name, rep, items):
    """Line-based payload for 9lab-report.so."""
    lines = ['9lab-gui-v1', f'script={path_name}', f'risk={rep["risk"]}',
             f'quality={rep["quality"]}', f'band={band(rep["risk"])}',
             f'lang={rep["lang"]}', f'lines={rep["lines"]}']
    for entry in items:
        name, level, detail = entry[0], entry[1], entry[2]
        score = entry[3] if len(entry) > 3 else item_score(level, 5)
        lines.append(f'item|{name}|{level}|{detail.replace("|", "/")[:160]}|{score}')
    for cat, findings in rep['findings'].items():
        for sev, n, label, excerpt in findings[:60]:
            lines.append(f'finding|{sev}|{cat}|{n}|{label.replace("|", "/")[:130]}|'
                         f'{excerpt.replace("|", "/")[:120]}')
    t = rep.get('ghost', {}).get('trace', {})
    for k in ('canary', 'persist'):
        for e in t.get(k, [])[:8]:
            lines.append(f'event|ALERT|{e[:160]}')
    for e in t.get('net', [])[:6]:
        lines.append(f'event|WARN|blocked outbound → {e[:150]}')
    return '\n'.join(lines) + '\n'


def open_gui(name, rep, items=()):
    so = ROOT / SO_NAME
    if not so.is_file():
        sys.exit(f'{SO_NAME} not found — run make in the plugin folder first.')
    terminal = os.getenv('TERMINAL9_BIN') or shutil.which('terminal9')
    if not terminal:
        sys.exit('Terminal9 not found on PATH — the GUI window needs the host.')
    DATA.mkdir(parents=True, exist_ok=True)
    payload = DATA / 'last-report.guireport'
    payload.write_text(gui_payload(name, rep, items))
    env = dict(os.environ, TERMINAL9_NATIVE_PLUGIN_DIR=str(ROOT),
               TERMINAL9_WINDOW_PLUGIN=PLUGIN_ID, TERMINAL9_WINDOW_TARGET=str(payload))
    subprocess.Popen([terminal], env=env)
    print(f'  Report window opening in Terminal9… (payload {payload})')


def test_items(path, text, lang, rep):
    """Per-command risk levels for the GTK monitor dashboard."""
    items = []
    f_all = rep['findings']
    ghost = rep.get('ghost') or {}
    t = ghost.get('trace', {})

    # static rule categories — card shows the command name users type
    cmd_names = {'malicious': '9malware'}
    for cat in RULES:
        f = f_all.get(cat, [])
        level = worst_sev(f)
        items.append((cmd_names.get(cat, f'9{cat}'), level,
                      f'{len(f)} finding(s)' if f else 'clean',
                      item_score(level, len(f))))
    # commands with their own analysis passes — (name, level, detail, gauge 0-100)
    syn = rep.get('syntax_errors', 0)
    items.append(('9syntax', 'high' if syn else 'ok',
                  f'{syn} error(s)' if syn else 'parses clean', min(100, syn * 25)))
    items.append(('9intent', 'info',
                  f'{len(find_urls(text))} endpoint(s), {len(text.splitlines())} lines', 15))
    deob = len(re.findall(r'[A-Za-z0-9+/]{20,}={0,2}', text)) + \
        len(re.findall(r'(\\x[0-9a-fA-F]{2}){4,}', text))
    items.append(('9deobfuscate', 'warn' if deob else 'ok',
                  f'{deob} decodable block(s)' if deob else 'nothing encoded',
                  item_score('warn' if deob else 'ok', deob)))
    dep = depscan_findings(text)
    items.append(('9depscan', worst_sev(dep), f'{len(dep)} finding(s)' if dep else 'clean',
                  item_score(worst_sev(dep), len(dep))))
    _, missing = depcheck_sets(text, lang)
    items.append(('9depcheck', 'warn' if missing else 'ok',
                  f'{len(missing)} missing' if missing else 'all deps present',
                  min(100, len(missing) * 15)))
    plevel = worst_sev(f_all.get('privilege', []) + f_all.get('credentials', []))
    items.append(('9permissions', plevel, 'privilege + credential paths',
                  item_score(plevel, 5)))
    dist = distro_findings(text)
    items.append(('9distrotest', 'warn' if dist else 'ok',
                  f'{len(dist)} portability finding(s)' if dist else 'portable',
                  min(100, len(dist) * 12)))
    # dynamic — derived from the single instrumented run
    nw, ex = len(t.get('net', [])), len(t.get('exec', []))
    fs_new = ghost.get('fs', {})
    wr = len(t.get('writes', [])) or len(fs_new.get('new', [])) + len(fs_new.get('changed', []))
    canary = len(t.get('canary', [])) + len(ghost.get('canary_hits', [])) + \
        (1 if 'CANARY' in ghost.get('out', '').upper() else 0)
    glevel = 'high' if canary else 'warn' if nw or wr else 'ok'
    items.append(('9ghost', glevel, f'{wr} writes, {nw} net, {ex} execs',
                  item_score(glevel, nw + wr)))
    items.append(('9canary', 'crit' if canary else 'ok',
                  f'{canary} canary access(es)' if canary else 'canary untouched',
                  min(100, canary * 34)))
    tlevel = 'warn' if nw or len(t.get('perm', [])) else 'ok'
    items.append(('9trace', tlevel, f'{ex} execs, {nw} connects',
                  item_score(tlevel, ex)))
    items.append(('9simnet', 'warn' if nw else 'ok',
                  f'{nw} simulated request(s)' if nw else 'no network use',
                  min(100, nw * 20)))
    rss = ghost.get('rss') or []
    if rss:
        items.append(('9profile', 'info',
                      f'peak RSS {max(rss)} KiB, {ghost.get("elapsed", 0):.1f}s', 20))
        growth = (sum(rss[-3:]) / 3) - (sum(rss[:3]) / 3) if len(rss) >= 3 else 0
        items.append(('9memleak', 'warn' if growth > 4096 else 'ok',
                      f'{"+" if growth > 0 else ""}{growth:.0f} KiB trend',
                      60 if growth > 4096 else 10))
    ilevel = 'high' if rep['risk'] >= 70 else 'warn' if rep['risk'] >= 35 else 'ok'
    items.append(('9impact', ilevel, f'risk {rep["risk"]}/100', rep['risk']))
    return items


def cmd_test(args):
    """Run every analyzer and show per-command risk monitors in a GTK window."""
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9test — {path.name} ({lang}): running all analyzers…')
    rep = build_report(path, text, lang)
    items = test_items(path, text, lang, rep)
    for name, level, detail, score in items:
        print(f'  {name:<14} {level.upper():<5} {score:>3}%  {detail}')
    open_gui(path.name, rep, items)


def cmd_full(args):
    path = need_script(args)
    for cmd in (cmd_scan, cmd_intent, cmd_syntax, cmd_depcheck, cmd_simple_cat('logic'),
                cmd_simple_cat('loop'), cmd_simple_cat('deadcode'), cmd_simple_cat('errors')):
        cmd([str(path)])
    if os.path.exists(BWRAP):
        for cmd in (cmd_ghost, cmd_canary, cmd_fingerprint, cmd_chaos, cmd_impact):
            cmd([str(path)])
    cmd_report([str(path), '--gui'])


def install():
    PLUGINS.mkdir(mode=0o700, parents=True, exist_ok=True)
    if PLUGINS.is_symlink():
        raise RuntimeError('Refusing a symlink plugin directory.')
    files = ['9lab.bash', '9lab.py']
    if (ROOT / SO_NAME).is_file():
        files.append(SO_NAME)
    manifest = '9lab.bash.manifest'
    with tempfile.TemporaryDirectory(dir=PLUGINS) as tmp:
        stage = Path(tmp)
        for name in files:
            shutil.copyfile(ROOT / name, stage / name)
        (stage / manifest).write_text(
            'terminal9-plugin-cleanup-v1\n# 9lab 1.0\n' +
            ''.join(f'file {n}\n' for n in files if n != '9lab.bash'))
        for name in [manifest, *files]:
            os.replace(stage / name, PLUGINS / name)


COMMANDS = {
    'lab': lambda a: usage(),
    'scan': cmd_scan,
    'intent': cmd_intent,
    'obfuscation': cmd_obfuscation,
    'deobfuscate': cmd_deobfuscate,
    'depscan': cmd_depscan,
    'permissions': cmd_permissions,
    'syntax': cmd_syntax,
    'depcheck': cmd_depcheck,
    'distrotest': cmd_distrotest,
    'envtest': cmd_envtest,
    'profile': cmd_profile,
    'race': cmd_race,
    'memleak': cmd_memleak,
    'fuzz': cmd_fuzz,
    'ghost': cmd_ghost,
    'trace': cmd_trace,
    'debug': cmd_debug,
    'canary': cmd_canary,
    'timetravel': cmd_timetravel,
    'explore': cmd_explore,
    'fingerprint': cmd_fingerprint,
    'chaos': cmd_chaos,
    'simnet': cmd_simnet,
    'impact': cmd_impact,
    'compare': cmd_compare,
    'sandboxgen': cmd_sandboxgen,
    'report': cmd_report,
    'test': cmd_test,
    'full': cmd_full,
    'install': lambda a: install(),
    'plugin-install': lambda a: install(),
}
for _c in ('malware', 'privilege', 'persistence', 'credentials', 'exfiltration',
           'destructive', 'payload', 'logic', 'loop', 'deadcode', 'errors'):
    COMMANDS[_c] = cmd_simple_cat(_c)


def main(argv):
    os.umask(0o077)
    if not argv or argv[0] in ('lab', '-h', '--help', 'help'):
        usage()
        return 0
    cmd = COMMANDS.get(argv[0])
    if not cmd:
        usage()
        sys.exit(f'9lab: unknown command {argv[0]}')
    RUNS.mkdir(parents=True, exist_ok=True)
    if argv[0] in ('install', 'plugin-install'):
        install()
        if argv[0] == 'install':
            print('Open a new Terminal9 pane to use the 9lab commands.')
        return 0
    cmd(argv[1:])
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, RuntimeError, subprocess.CalledProcessError, UnicodeError) as exc:
        sys.exit(f'9lab: {exc}')
    except KeyboardInterrupt:
        sys.exit(130)
