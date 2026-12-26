"""Terminal9 9lab — Script Security and Testing Laboratory, version 1.5.

A bash-plugin engine: the 9lab.bash launcher exposes the 9* commands and each
dispatches to a subcommand here. Static analysis is pure Python; dynamic tests
reuse Terminal9's bubblewrap recipe (same flags as network/launch.py) so the
host stays untouched. No dependencies beyond Python 3 — works inside a
Terminal9 sandbox or a Kodachi guest.
"""
import argparse
import ast
import base64
import binascii
from collections import Counter
from html import escape
from contextlib import contextmanager, redirect_stdout
import difflib
import gzip
import hashlib
import zlib
from functools import lru_cache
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

VERSION = '1.5'
ROOT = Path(__file__).resolve().parent
XDG_DATA = Path(os.getenv('XDG_DATA_HOME') or Path.home() / '.local/share')
DATA = XDG_DATA / 'terminal9' / '9lab'
RUNS = DATA / 'runs'
PLUGINS = Path(os.getenv('XDG_CONFIG_HOME') or Path.home() / '.config') / 'terminal9' / 'plugins'
SO_NAME = '9lab-report.so'
PLUGIN_ID = '9lab-1.5'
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
            rest = [(i, line) for i, line in enumerate(lines[n:], n + 1)
                    if line.strip() and not line.lstrip().startswith('#')]
            for index, dead in rest[:3]:
                found.append(('warn', index, 'code after exit/return may be unreachable',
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


HASH_DATABASE = '9lab-eset.sha256.gz'
SIGNATURE_LABELS = ('Known malware hash', 'ClamAV detection')


@lru_cache(maxsize=1)
def malware_hashes():
    indicators = {}
    with gzip.open(ROOT / HASH_DATABASE, 'rt', encoding='utf-8') as database:
        for line in database:
            if line.startswith('#'):
                continue
            digest, source = line.strip().split(maxsplit=1)
            if not re.fullmatch('[0-9a-f]{64}', digest):
                raise ValueError('invalid SHA-256 entry')
            indicators[digest] = source
    if not indicators:
        raise ValueError('empty database')
    return indicators


@lru_cache(maxsize=4)
def signature_scan(path, digest):
    """Reuse results for repeated checks of the same bytes during one 9full run."""
    notes, hits = [], []
    try:
        database = malware_hashes()
        if digest in database:
            label = f'Known malware hash — ESET investigation {database[digest]}'
            hits.append(('crit', 0, label, 'SHA-256 ' + digest))
            notes.append(label)
        else:
            notes.append(f'No exact match among {len(database):,} bundled ESET sample hashes. Modified files can have different hashes.')
    except (OSError, EOFError, ValueError, zlib.error) as exc:
        notes.append(f'Hash check unavailable — {exc}. Reinstall the complete 9Lab bundle.')
    scanner = shutil.which('clamscan')
    if not scanner:
        notes.append('ClamAV not run — clamscan is unavailable. The bundled hash check works independently.')
        return notes, hits
    try:
        result = subprocess.run([scanner, '--no-summary', '--stdout', '--alert-exceeds-max=yes', str(path.resolve())],
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, errors='replace',
                                env=dict(os.environ, LC_ALL='C'))
    except OSError as exc:
        notes.append(f'ClamAV could not start — {exc}')
        return notes, hits
    output = printable_output(result.stdout).strip()
    if result.returncode == 1 and output.endswith(' FOUND'):
        signature = output.rsplit(': ', 1)[-1].removesuffix(' FOUND')[:180]
        if 'Exceeded.Max' in signature:
            notes.append('ClamAV scan incomplete — a file or archive reached the scanner’s size or recursion limit.')
        else:
            label = 'ClamAV detection — ' + signature
            hits.append(('crit', 0, label, 'SHA-256 ' + digest))
            notes.append(label)
    elif result.returncode == 0 and output.endswith(': OK'):
        notes.append('ClamAV reported no detection with its installed signatures.')
    else:
        notes.append(f'ClamAV scan incomplete (exit {result.returncode}). Check database availability and file permissions.')
    return notes, hits


def add_signatures(path, findings, digest=None):
    if digest is None:
        with path.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    notes, hits = signature_scan(path.resolve(), digest)
    findings['malicious'].extend(hits)
    return list(notes)


def signature_hit(findings):
    return any(row[2].startswith(SIGNATURE_LABELS) for row in findings.get('malicious', []))


# Look for combinations, since individual library names are common in benign code.
BINARY_INDICATORS = (
    ('Process memory modification', ('VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread')),
    ('Private data and remote transfer', ('/etc/shadow', 'curl_easy_perform')),
    ('Browser credentials and remote transfer', ('Login Data', 'Local State', 'CryptUnprotectData', 'WinHttpSendRequest')),
    ('Hidden startup and remote access', ('/etc/ld.so.preload', '/dev/tcp/')),
    ('Mining configuration', ('stratum+tcp://', 'mining.authorize')),
)


def binary_indicators(path):
    """Scan bounded blocks and report original file offsets, including UTF-16LE strings."""
    patterns = {marker: (marker.encode(), marker.encode('utf-16le'))
                for _, markers in BINARY_INDICATORS for marker in markers}
    overlap = max(len(wide) for _, wide in patterns.values()) - 1
    offsets = {}
    tail = b''
    with path.open('rb') as stream:
        while chunk := stream.read(1024 * 1024):
            block = tail + chunk
            start = stream.tell() - len(block)
            for marker, encodings in patterns.items():
                if marker in offsets:
                    continue
                for encoded in encodings:
                    position = block.find(encoded)
                    if position >= 0:
                        offsets[marker] = start + position
                        break
            tail = block[-overlap:]
    findings = []
    for label, markers in BINARY_INDICATORS:
        if all(marker in offsets for marker in markers):
            evidence = ', '.join(f'{marker} at 0x{offsets[marker]:x}' for marker in markers)
            findings.append(('warn', 0, label + ' — possible, based on embedded strings', evidence))
    return findings


def tool_malware(path, lang):
    """Delegate to installed scanners; findings merge into 'malicious'."""
    found = []
    if lang == 'bash' and shutil.which('shellcheck'):
        try:
            p = subprocess.run(['shellcheck', '-f', 'gcc', '-S', 'warning', str(path)],
                               capture_output=True, text=True)
            for line in p.stdout.splitlines()[:20]:
                m = re.match(r'[^:]+:(\d+):\d+:\s*(\w+):\s*(.*)', line)
                if m:
                    sev = 'warn' if m.group(2) == 'warning' else 'low'
                    found.append((sev, int(m.group(1)), 'shellcheck: ' + m.group(3)[:90], ''))
        except OSError as exc:
            print(f'  Optional scanner unavailable — {exc}')
    if lang == 'python' and shutil.which('bandit'):
        try:
            p = subprocess.run(['bandit', '-q', '-f', 'custom', str(path),
                                '--msg-template', '{line}:{severity}:{msg}'],
                               capture_output=True, text=True)
            for line in p.stdout.splitlines()[:20]:
                parts = line.split(':', 2)
                if len(parts) == 3 and parts[0].isdigit():
                    sev = {'LOW': 'low', 'MEDIUM': 'warn', 'HIGH': 'high'}.get(parts[1], 'low')
                    found.append((sev, int(parts[0]), 'bandit: ' + parts[2].strip()[:90], ''))
        except OSError as exc:
            print(f'  Optional scanner unavailable — {exc}')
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
    elif lang == 'bash':
        # Only command positions can name a dependency. Arguments such as
        # the message in `echo skipped | cat` are ordinary data.
        for line in text.splitlines():
            lexer = shlex.shlex(line, posix=True, punctuation_chars=';&|()')
            lexer.whitespace_split = True
            command_position = True
            try:
                for token in lexer:
                    if re.fullmatch(r'[;&|()]+', token):
                        command_position = True
                    elif command_position:
                        if token in ('if', 'then', 'elif', 'else', 'while', 'until', 'do',
                                     '!', '{', 'exec', 'command', 'time') or re.match(r'^\w+=', token):
                            continue
                        if token not in BUILTIN_WORDS and re.fullmatch(r'[A-Za-z_][\w.+-]*', token):
                            cmds.add(token)
                        command_position = False
            except ValueError:
                # An unmatched quote may continue on the next line.
                continue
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
    RUNS.mkdir(parents=True, exist_ok=True)
    prefix = f'{time.strftime("%Y%m%d-%H%M%S")}-{tag}-'
    return Path(tempfile.mkdtemp(prefix=prefix, dir=RUNS))


def usage():
    print(f"""9lab — Terminal9 Script Security and Testing Laboratory {VERSION}

USAGE
  9lab or 9Lab                     load the commands in this pane
  9lab --dashboard                 reopen the latest dashboard
  9lab --help                      list commands without opening the dashboard
  9help                            show Terminal9 and 9Lab commands in this pane
  9lab <script>                    inspect source and open the dashboard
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
  9scan <file>
  9report <file> [--gui] [--json file] [--html file]
  9full <file> [baseline] [--purpose TEXT] [--sha256 HEX]
  9test <file>                     also available as 9testall
  Programs, AppImages, Debian packages and other files receive static inspection.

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
            print(f'  Sandbox process reached its {timeout}s limit. Continuing checks.', flush=True)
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


RISK_POINTS = {'crit': 30, 'high': 12, 'warn': 5, 'low': 1}
QUALITY_COSTS = {'logic': 8, 'errors': 8, 'race': 8, 'deadcode': 2, 'syntax': 15}


def score_details(findings):
    counts = Counter(row[0] for cat in RULES for row in findings.get(cat, []))
    risk = sum(counts[sev] * points for sev, points in RISK_POINTS.items())
    reasons = [f'{counts[sev]} {sev} × {points}' for sev, points in RISK_POINTS.items() if counts[sev]]
    risk_note = 'Risk points by severity — ' + (' + '.join(reasons) or 'No weighted findings')
    risk_note += f' = {risk} points' + (' (capped at 100)' if risk > 100 else '')
    deductions = []
    loss = 0
    for cat, cost in QUALITY_COSTS.items():
        count = sum(row[0] in RISK_POINTS for row in findings.get(cat, []))
        if count:
            deductions.append(f'{count} {cat} × {cost}')
            loss += count * cost
    quality_note = '100 − ' + ' − '.join(deductions) if deductions else '100 points, no quality deductions'
    if deductions:
        quality_note += f' = {max(0, 100 - loss)}'
    if loss > 100:
        quality_note += ' (minimum 0)'
    if deductions:
        quality_note = 'Points deducted by issue type — ' + quality_note
    if signature_hit(findings):
        risk = 100
        risk_note += '. A malware detection sets the final risk to 100.'
    return min(100, risk), max(0, 100 - loss), risk_note, quality_note


def risk_score(findings):
    if signature_hit(findings):
        return 100
    return min(100, sum(RISK_POINTS.get(row[0], 0) for rows in findings.values() for row in rows))


def file_kind(path):
    with path.open('rb') as stream:
        header = stream.read(8192)
    suffix = path.suffix.lower()
    if header.startswith(b'\x7fELF'):
        if header[8:11] in (b'AI\x01', b'AI\x02') or suffix == '.appimage':
            return 'AppImage'
        return 'ELF program'
    if header.startswith(b'!<arch>\n') and b'debian-binary' in header[:80]:
        return 'Debian package'
    if header.startswith(b'MZ'):
        return 'Windows program'
    if header.startswith((b'PK\x03\x04', b'PK\x05\x06')):
        return 'ZIP archive'
    if header.startswith((b'\x1f\x8b', b'BZh', b'\xfd7zXZ', b'7z\xbc\xaf', b'Rar!')) or header[257:262] == b'ustar':
        return 'Archive'
    if header.startswith(b'%PDF-'):
        return 'PDF document'
    if b'\0' in header or suffix in ('.deb', '.appimage', '.exe', '.so', '.bin', '.rpm'):
        return 'Binary file'
    if find_lang(path, header.decode('utf-8', 'replace')) == 'unknown':
        return 'Other file'
    return None


def inspect_file(path, kind):
    """Read file data and metadata without loading the program or extracting members."""
    info = path.stat()
    facts = [f'{kind}, {info.st_size} bytes, mode {stat.filemode(info.st_mode)}']
    findings = {cat: [] for cat in RULES}
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        facts.append('SHA-256 ' + digest)
    coverage = add_signatures(path, findings, digest)
    if kind in ('ELF program', 'AppImage', 'Windows program', 'Binary file'):
        findings['malicious'].extend(binary_indicators(path))
        coverage.append('Checked embedded strings for suspicious combinations. Packed or encrypted content can hide these indicators. Offsets are byte positions in the file.')
    if info.st_mode & (stat.S_ISUID | stat.S_ISGID):
        findings['privilege'].append(('high', 0, 'Set-user-ID or set-group-ID bit present', facts[0]))
    if info.st_mode & stat.S_IWOTH:
        findings['privilege'].append(('warn', 0, 'Anyone can modify this file', facts[0]))
    checks = [['file', '-b', '--', str(path)]]
    if kind in ('AppImage', 'ELF program'):
        checks.append(['readelf', '-W', '-l', '-d', str(path)])
    if kind == 'Debian package':
        checks.append(['dpkg-deb', '--field', str(path), 'Package', 'Version', 'Architecture', 'Depends'])
        checks.append(['dpkg-deb', '--contents', str(path)])
    if kind == 'AppImage':
        with path.open('rb') as stream:
            header = stream.read(16 * 1024 * 1024)
        offset = header.find(b'hsqs')
        while offset >= 0 and header[offset + 28:offset + 32] != b'\x04\0\0\0':
            offset = header.find(b'hsqs', offset + 4)
        if offset >= 0:
            checks.append(['unsquashfs', '-o', str(offset), '-l', str(path)])
        else:
            checks.append(['7z', 'l', '-slt', '--', str(path)])
    if kind in ('ZIP archive', 'Archive'):
        checks.append(['7z', 'l', '-slt', '--', str(path)])
    for command in checks:
        tool = command[0]
        if not shutil.which(tool):
            facts.append(f'Not run — {tool} is unavailable')
            continue
        listing = tool in ('7z', 'unsquashfs') or '--contents' in command
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, errors='replace', env=dict(os.environ, LC_ALL='C')) as proc:
            members = 0
            for line in proc.stdout:
                line = ''.join(c for c in line.strip()[:512] if c.isprintable())
                if listing:
                    if tool == 'dpkg-deb':
                        fields = line.split(maxsplit=5)
                        if len(fields) < 6:
                            continue
                        entry = fields[5].split(' -> ', 1)[0]
                        if 's' in fields[0] or 'S' in fields[0]:
                            findings['privilege'].append(('high', 0, 'Package requests set-ID permissions', line))
                    elif tool == 'unsquashfs':
                        if not line.startswith('squashfs-root/'):
                            continue
                        entry = line[len('squashfs-root/'):]
                    else:
                        if not line.startswith('Path = '):
                            continue
                        entry = line[7:]
                    if entry == str(path):
                        continue
                    members += 1
                    if entry.startswith('/') or '..' in entry.replace('\\', '/').split('/'):
                        findings['destructive'].append(('warn', 0, 'Archive entry can escape its destination', entry))
                    if members <= 6:
                        facts.append(entry)
                elif tool == 'readelf':
                    if line.startswith('LOAD ') and 'RWE' in line:
                        findings['malicious'].append(('warn', 0, 'Writable executable memory segment', line))
                    if 'GNU_STACK' in line and 'RWE' in line:
                        findings['malicious'].append(('warn', 0, 'Program requests an executable stack', line))
                    if 'NEEDED' in line or 'interpreter:' in line:
                        facts.append(line)
                elif line:
                    facts.append(line)
            if proc.wait():
                facts.append(f'{tool} could not read this format (exit {proc.returncode})')
            elif listing:
                facts.append(f'{members} archive entries listed')
    risk, _, risk_note, _ = score_details(findings)
    return dict(lang=kind, lines=0, findings=findings, coverage=coverage, ghost={}, risk=risk, quality=-1, digest=digest,
                risk_note=risk_note + ' from static file checks', facts=facts,
                quality_note='Source quality unavailable for this file type.')


def file_items(rep, mode):
    rows = []
    applicable = {'9scan', '9permissions', '9privilege', '9malware', mode}
    if mode == '9full':
        applicable.update(('9test', '9report'))
    if rep['lang'] in ('Archive', 'ZIP archive', 'Debian package', 'AppImage'):
        applicable.add('9destructive')
    for name, *_ in monitor_items([]):
        if name not in applicable:
            reason = f'{rep["lang"]} — this check requires supported script source.'
            if name in ('9report', '9test', '9full'):
                reason = f'This inspection was requested with {mode}.'
            rows.append((name, 'idle', reason, 0))
            continue
        category = {'9permissions': 'privilege', '9malware': 'malicious'}.get(name, name[1:])
        matches = rep['findings'].get(category)
        if matches is None:
            matches = [row for group in rep['findings'].values() for row in group]
        scope = {'privilege': 'file permissions', 'malicious': 'malware checks',
                 'destructive': 'archive paths'}.get(category, 'static file checks')
        if category == 'destructive':
            tools = ('7z', 'unsquashfs', 'dpkg-deb')
            failure = next((fact for fact in rep['facts'] for tool in tools
                            if fact.startswith((f'Not run — {tool} ', f'{tool} could not read'))), None)
            if failure and not matches:
                rows.append((name, 'idle', failure.removeprefix('Not run — '), 0))
                continue
        detail = f'{len(matches)} findings from {scope}' if matches else f'No warnings from {scope}'
        score = risk_score({category: matches}) if category in rep['findings'] else rep['risk']
        if name == '9malware' and signature_hit(rep['findings']):
            detail = 'Malware detection — see the matching indicator below'
        rows.append((name, worst_sev(matches) if matches else 'info', detail, score))
    return rows


def file_report(path, kind, mode, payload=None, args=(), *, expected=None, purpose=''):
    rep = inspect_file(path, kind)
    if mode == '9full':
        review_context(rep, rep['digest'], expected, purpose)
        rep['facts'].remove('SHA-256 ' + rep['digest'])
    print(f'{path.name} — {kind}')
    print(f'Risk {rep["risk"]}/100 — {rep["risk_note"]}')
    print(rep['quality_note'])
    for fact in rep['facts'] + rep['coverage']:
        print(' ', fact)
    for cat, rows in rep['findings'].items():
        for severity, _, label, excerpt in rows:
            print(f'  [{severity}] {cat}: {label} — {excerpt}')
            print('   ', finding_explanation(cat, severity, label))
    items = file_items(rep, mode)
    contents = gui_payload(path.name, rep, items)
    if mode in ('9full', '9test'):
        print_dashboard(contents)
    if mode == '9report':
        save_exports(path, rep, args)
    if payload:
        status = '9full complete — static file inspection'
        if rep.get('mismatch'):
            status += ' — SHA-256 MISMATCH'
        print(status, flush=True)
        publish_dashboard(payload, contents + f'status={status}\n', save=True)
    elif mode in ('9lab', '9test') or '--gui' in args:
        open_gui(path.name, rep, items, '')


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
    for note in add_signatures(path, allf):
        print(' ', note)
    for cat, findings in allf.items():
        emit(cmd_title(cat) if cat in RULES else cat.title(),
             findings, 'Nothing suspicious found.')
    print(f'\nHeuristic risk score: {risk_score(allf)}/100 — {band(risk_score(allf))}')
    print('Run 9report for the full breakdown or 9ghost to watch it execute.')
    print('\nWhat this script does')
    print('\n'.join(script_summary(text, lang, {}, allf)))


def cmd_simple_cat(cat):
    def run(args):
        path = need_script(args)
        text = read_script(path)
        lang = find_lang(path, text)
        print(f'9{cat} — {path.name}')
        category = 'malicious' if cat == 'malware' else cat
        f = scan(path, [category], text=text, lang=lang)[category]
        if cat == 'malware':
            for note in add_signatures(path, {'malicious': f}):
                print(' ', note)
        emit(cmd_title(cat), f)
    return run


SHELL_ACTIONS = {
    'echo printf': 'Display text or write it to a redirected output',
    'read': 'Read input', 'cat head tail less': 'Read file or stream contents',
    'cp': 'Copy files', 'mv': 'Move or rename files', 'rm unlink rmdir': 'Delete files or directories',
    'mkdir': 'Create directories', 'touch': 'Create files or update timestamps',
    'sha256sum sha512sum': 'Calculate or check file digests',
    'tar gzip zip unzip xz': 'Create or unpack archives', 'rsync': 'Synchronize files',
    'ssh scp sftp': 'Access another machine over SSH', 'curl wget': 'Transfer data over the network',
    'chmod chown': 'Change permissions or ownership', 'crontab': 'Manage scheduled jobs',
    'useradd usermod adduser': 'Manage user accounts', 'systemctl': 'Manage or inspect system services',
    'make cmake gcc g++': 'Build software', 'eval': 'Evaluate constructed commands',
    'grep awk sed cut sort': 'Filter or transform text', 'find ls': 'Locate or list files',
    'df du': 'Measure disk usage', 'ps top free uptime': 'Inspect system activity or resources',
}
SHELL_VERBS = {command: action for words, action in SHELL_ACTIONS.items() for command in words.split()}


def shell_actions(line):
    line = line.rstrip().removesuffix('\\')
    lexer = shlex.shlex(line, posix=True, punctuation_chars=';&|()<>')
    lexer.whitespace_split = True
    try:
        tokens = list(lexer)
    except ValueError:
        return
    position = True
    download = False
    for i, token in enumerate(tokens):
        if token in ('>', '>>'):
            yield 'Redirect output to a file or device'
        elif re.fullmatch('[;&|()]+', token):
            position = True
            download = download and token == '|'
        elif position:
            if token in ('if', 'then', 'elif', 'else', 'while', 'until', 'do', '!', '{', 'exec',
                         'command', 'time', 'sudo', 'doas') or re.match(r'^\w+=', token):
                continue
            position = False
            command = os.path.basename(token)
            if download and command in ('sh', 'bash', 'zsh', 'dash'):
                yield 'Pass downloaded data directly to a shell for execution'
            download = command in ('curl', 'wget')
            if command in SHELL_VERBS:
                yield SHELL_VERBS[command]
            elif command in ('apt', 'apt-get', 'dnf', 'yum', 'pacman', 'zypper', 'apk', 'pip', 'pip3', 'npm', 'gem', 'cpan'):
                yield 'Install packages' if {'install', 'add'} & set(tokens[i+1:]) else 'Manage software packages'
            elif command == 'git' and tokens[i+1:i+2] == ['clone']:
                yield 'Clone a Git repository'


CALL_ACTIONS = {
    'print': 'Display output', 'input': 'Read input', 'open': 'Open a file or stream',
    'read_text': 'Read a text file', 'read_bytes': 'Read binary data',
    'write_text': 'Write a text file', 'write_bytes': 'Write binary data',
    'mkdir': 'Create a directory', 'unlink': 'Delete a file', 'remove': 'Remove an item',
    'rmtree': 'Delete a directory tree', 'copyfile': 'Copy a file', 'rename': 'Rename an item',
    'urlopen': 'Request data from a URL', 'connect': 'Open a connection',
    'eval': 'Evaluate an expression', 'exec': 'Execute constructed code',
}


def script_actions(text, lang):
    """Return the first source line for each inferred action, in source order."""
    actions = {}
    if lang == 'python':
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError):
            return []
        calls = sorted((node for node in ast.walk(tree) if isinstance(node, ast.Call)), key=lambda call: call.lineno)
        for call in calls:
            func = call.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, 'attr', '')
            action = CALL_ACTIONS.get(name)
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                if func.value.id == 'subprocess' or (func.value.id == 'os' and name in ('system', 'popen')):
                    action = 'Launch another program'
                elif func.value.id in ('requests', 'httpx') and name in ('get', 'post', 'put', 'request'):
                    action = 'Send a web request'
            if action:
                actions.setdefault(action, call.lineno)
    else:
        for number, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith(('#', '//', '--')):
                continue
            if lang == 'bash':
                for action in shell_actions(line):
                    actions.setdefault(action, number)
            else:
                for pattern, action in ((r'\b(print|puts|echo|console\.log)\b', 'Display output'),
                                        (r'\b(fetch|curl_exec|http\.get)\s*\(', 'Send a web request'),
                                        (r'\b(readFileSync|readFile|fopen|file_get_contents)\s*\(', 'Read files'),
                                        (r'\b(writeFileSync|writeFile|fwrite|file_put_contents)\s*\(', 'Write files'),
                                        (r'\b(exec|system|spawn)\s*\(', 'Launch another program')):
                    if re.search(pattern, line):
                        actions.setdefault(action, number)
    return [f'Line {line} — {action}.' for action, line in actions.items()]


def script_summary(text, lang, ghost, findings):
    actions = script_actions(text, lang)
    summary = [f'{lang} script, {len(text.splitlines())} lines. These actions are inferred from the source and may depend on input or conditions.']
    summary.extend(actions or ['No recognizable actions were found. The script’s purpose is unclear.'])
    for category, description in [('credentials', 'access to private account data'), ('persistence', 'changes to startup settings'),
                                  ('exfiltration', 'outbound data transfer'), ('destructive', 'destructive file operations')]:
        refs = sorted({n for severity, n, *_ in findings.get(category, []) if n and severity in RISK_POINTS})
        if refs:
            summary.append(f'Check line {refs[0]} for possible {description}.')
    source = '\n'.join(line for line in text.splitlines() if not line.lstrip().startswith(('#', '//', '--')))
    hosts = sorted({url.split('/')[2] for url in find_urls(source)})
    if hosts:
        summary.append('Web addresses reference ' + ', '.join(hosts[:6]) + '.')
    if not ghost:
        summary.append('No sandbox run was recorded for this report.')
        return summary
    rc = ghost.get('rc')
    if rc == -9:
        summary.append('The sandbox run was stopped before completion. Observations may be partial.')
    elif rc is not None:
        summary.append(f'The sandbox run returned exit code {rc}.' if rc == 0 else f'The sandbox run ended unsuccessfully (exit {rc}).')
    fs = ghost.get('fs', {})
    for key, label in [('new', 'Created'), ('changed', 'Modified'), ('removed', 'Removed')]:
        paths = [path for path in fs.get(key, []) if path != '.trace.log']
        if paths:
            summary.append(f'{label} in the sandbox ({len(paths)}) — ' + ', '.join(paths[:4]))
    if ghost.get('traced'):
        destinations = [addr for addr in ghost.get('trace', {}).get('net', []) if not local_socket(addr)]
        summary.append('Network attempts — ' + ', '.join(destinations[:6]) if destinations else 'No network connection attempts were recorded beyond local sockets.')
    else:
        summary.append('No system call trace was available to check network activity.')
    return summary


def cmd_intent(args):
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9intent — {path.name} ({lang})')
    for action in script_actions(text, lang) or ['No recognizable operational pattern found.']:
        print('  ', action)
    urls = find_urls(text)
    if urls:
        print('\n  Referenced URLs:')
        for url in urls[:15]:
            print(f'    {url}')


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
    if lang == 'python':
        try:
            ast.parse(text)
        except SyntaxError as exc:
            return [('high', exc.lineno or 0, exc.msg, (exc.text or '').strip())]
        return []
    checks = {
        'bash': [['/bin/bash', '-n', str(path)]],
        'ruby': [['ruby', '-c', str(path)]],
        'perl': [['perl', '-c', str(path)]],
        'node': [['node', '--check', str(path)]],
        'php': [['php', '-l', str(path)]],
        'lua': [['luac', '-p', str(path)]],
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
            raise RuntimeError(f'Syntax checker {tool} is unavailable.')
        if lang == 'perl':
            if not os.path.exists(BWRAP):
                return [('info', 0, 'Not run — Perl compile hooks require bubblewrap', '')]
            run = new_run('syntax')
            (run / 'work').mkdir()
            shutil.copyfile(path, run / 'work' / 'script.pl')
            check = bwrap_args(run) + ['perl', '-c', '/work/script.pl']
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
    for n, line in enumerate(text.splitlines(), 1):
        if re.search(r'\b(pip|npm|gem)\b[^;]*--?(no-deps|force|insecure|trusted-host)', line):
            found.append(('warn', n, 'dependency installed with reduced verification', line.strip()))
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
    if re.search(r'^#!.*\bsh\b', text):
        for n, line in enumerate(text.splitlines(), 1):
            if re.search(r'\[\[|==|function\s+\w+|\blocal\b', line):
                found.append(('warn', n, 'bashisms under a #!/bin/sh shebang (breaks on dash)', line.strip()))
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
    failures = []
    for name, extra in variants.items():
        run_dir = new_run('envtest')
        r = run_isolated(path, lang, run_dir, env=extra or None, timeout=8)
        tail = r['out'].strip().splitlines()[-1] if r['out'].strip() else ''
        state = 'timeout' if r['rc'] == -9 else f'exit {r["rc"]}'
        print(f'  {name:<14} {state:<10} {tail[:80]}')
        if r['rc']:
            failures.append(f'{name} ({state})')
    if failures:
        return 'warn', 'Unsuccessful environments: ' + ', '.join(failures)
    return 'ok', f'All {len(variants)} environments returned exit code zero.'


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

    peak = f'peak RSS {max(mon.samples)} KiB' if mon.samples else 'ended before first memory sample'
    return f'{r["elapsed"]:.2f}s, {peak}'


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
    if len(s) < 6:
        print('  Process too short-lived to profile memory growth.')
        print(f'  Observed peak RSS: {max(s) if s else 0} KiB over {r["elapsed"]:.1f}s')
        return 'info', f'Ran with {len(s)} samples. Six are needed for a memory trend.'
    head, tail = sum(s[:3]) / 3, sum(s[-3:]) / 3
    growth = tail - head
    print(f'  RSS start≈{head:.0f} KiB → end≈{tail:.0f} KiB (peak {max(s)} KiB)')
    increasing = sum(1 for a, b in zip(s, s[1:]) if b > a) / (len(s) - 1)
    level = 'ok'
    if growth > 4096 and increasing > 0.7:
        level = 'warn'
        print(f'  [WARN]  monotonic growth of {growth:.0f} KiB — possible leak')
    elif growth > 2048:
        level = 'low'
        print(f'  [LOW]   some growth ({growth:.0f} KiB) — watch for leaks on longer runs')
    else:
        print('  [OK]    stable memory footprint')
    return level, f'{growth:+.0f} KiB trend'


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
    return len(crashes), len(odd)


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
    if p.returncode:
        return 'warn', f'Debug run ended with exit code {p.returncode}.'
    return 'ok', 'Debug run returned exit code zero.'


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
    changes = 0
    for s in snaps[1:]:
        diff = fs_diff(base, snapshot(s))
        n = len(diff['new']) + len(diff['changed']) + len(diff['removed'])
        changes += n
        if n:
            print(f'    {s.name}: +{len(diff["new"])} ~{len(diff["changed"])} '
                  f'-{len(diff["removed"])}  ({", ".join(diff["new"][:4])})')
    print('\n  Inspect a checkpoint: ls -la', cps / '<NNN>')
    print('  Event log:', run_dir / 'work/.trace.log')
    return 'info', f'{len(snaps)} filesystem snapshots, {changes} changes between snapshots.'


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
    changed = []
    for name, rc, sig, r in results:
        diverge = sorted(set(sig) - set(base_sig))[:6]
        mark = '' if name == 'baseline' else ('' if sig == base_sig and rc == results[0][1]
                                              else '  ← diverges')
        if mark:
            changed.append(name)
        print(f'  {name:<12} exit {rc:<4} ops {len(sig):<4}{mark}')
        for d in diverge:
            print(f'      + {d}')

    if changed:
        return 'info', 'Behavior changed for ' + ', '.join(changed)
    return 'info', 'All tested inputs produced the same recorded operations and exit code.'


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
    return len(sig)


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
    timed_out = []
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
        if not kill and r['rc'] == -9:
            timed_out.append(name)
    return timed_out


def local_socket(address):
    return address.startswith('unix:') or address == 'netlink'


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
        if local_socket(addr):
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
    if file_kind(a) or file_kind(b):
        sys.exit('9compare needs two supported scripts.')
    ta, tb = read_script(a), read_script(b)
    la, lb = find_lang(a, ta), find_lang(b, tb)
    print(f'9compare — {a.name} → {b.name}')
    fa = scan(a, text=ta, lang=la)
    fb = scan(b, text=tb, lang=lb)
    print('\n  New security findings in the updated version:')
    added = []
    for cat in fb:
        old = {(s, label) for s, _, label, _ in fa.get(cat, [])}
        new = [(s, n, lbl, x) for s, n, lbl, x in fb[cat] if (s, lbl) not in old]
        added.extend(new)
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

    return added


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

    return 'info', 'Generated a profile with network access ' + ('enabled.' if net_needed else 'disabled.')


def save_exports(path, rep, args):
    json_out = args[args.index('--json') + 1] if '--json' in args else None
    html_out = args[args.index('--html') + 1] if '--html' in args else None
    if json_out:
        Path(json_out).write_text(json.dumps(rep, indent=2, default=str) + '\n')
        print(f'\nJSON written to {json_out}')
    if html_out:
        Path(html_out).write_text(render_html_report(path.name, rep))
        print(f'HTML written to {html_out}')


def cmd_report(args):
    gui = '--gui' in args
    positional = []
    i = 0
    while i < len(args):
        if args[i] in ('--json', '--html') and i + 1 < len(args):
            i += 2
        elif args[i] in ('--json', '--html'):
            sys.exit(f'{args[i]} needs an output file')
        elif not args[i].startswith('--'):
            positional.append(args[i])
            i += 1
        else:
            i += 1
    path = need_script(positional).resolve()
    kind = file_kind(path)
    if kind:
        return file_report(path, kind, '9report', args=args)
    text = read_script(path)
    lang = find_lang(path, text)
    rep = build_report(path, text, lang)
    print(render_text_report(path.name, rep))
    save_exports(path, rep, args)
    if gui:
        open_gui(path.name, rep, test_items(path, text, lang, rep, '9report'), text)


def build_report(path, text, lang, *, dynamic=True):
    allf = scan(path, text=text, lang=lang)
    coverage = add_signatures(path, allf)
    if signature_hit(allf):
        dynamic = False
    # Some language-specific syntax tools can execute script initialization code.
    tool = {'lua': 'luac', 'ruby': 'ruby', 'perl': 'perl', 'node': 'node', 'php': 'php'}.get(lang)
    check_syntax = dynamic or lang in ('bash', 'python')
    if (tool and not shutil.which(tool)) or (lang == 'perl' and not os.path.exists(BWRAP)):
        check_syntax = False
    syn = syntax_findings(path, lang, text) if check_syntax else []
    ghost = {}
    if dynamic and os.path.exists(BWRAP):
        mon = Monitor()
        run_dir = new_run('report')
        r = run_isolated(path, lang, run_dir, trace=True, canary=True,
                         timeout=RUN_TIMEOUT, monitor=mon)
        mon.finish()
        ghost = {'fs': r['fs'], 'trace': r['trace'], 'rc': r['rc'],
                 'traced': (run_dir / 'work' / '.trace.log').is_file(),
                 'elapsed': r['elapsed'], 'rss': mon.samples, 'out': r['out'],
                 'canary_hits': r.get('canary_hits', [])}
    allf.update(syntax=syn, depscan=depscan_findings(text), distrotest=distro_findings(text))
    source = text.splitlines()
    _, missing = depcheck_sets(text, lang)
    allf['depcheck'] = []
    unresolved = set(missing)
    for number, line in enumerate(source, 1):
        if not unresolved:
            break
        for dependency in sorted(unresolved.intersection(script_commands(line, lang))):
            allf['depcheck'].append(('warn', number, f'Unverified dependency: {dependency}', line))
            unresolved.remove(dependency)
    for dependency in sorted(unresolved):
        allf['depcheck'].append(('warn', 0, f'Unverified dependency: {dependency}', ''))
    for cat, rows in allf.items():
        allf[cat] = [(sev, n, label, source[n - 1].strip() if 0 < n <= len(source) else excerpt)
                     for sev, n, label, excerpt in rows]
    risk, quality, risk_note, quality_note = score_details(allf)
    return {'lang': lang, 'findings': allf, 'coverage': coverage, 'ghost': ghost,
            'summary': script_summary(text, lang, ghost, allf), 'risk': risk,
            'risk_note': risk_note, 'quality_note': quality_note,
            'syntax_checked': check_syntax, 'dynamic': dynamic,
            'quality': quality, 'lines': len(text.splitlines()),
            'syntax_errors': len(syn)}


def render_text_report(name, rep):
    allf = rep['findings']
    ghost = rep['ghost']
    out = [f'''
  Terminal9 Script Laboratory — {rep["band"] if "band" in rep else band(rep["risk"])}

  {name}   ({rep["lang"]}, {rep["lines"]} lines)

  Security risk score    {rep["risk"]:>3}/100  {rep.get("risk_note", "")}
  Code quality score     {rep["quality"]:>3}/100  {rep.get("quality_note", "")}''']
    counts = [
        ('Syntax errors', rep.get('syntax_errors', 0)),
        ('Potential bugs', len(allf.get('logic', [])) + len(allf.get('race', []))),
        ('Suspicious operations', len(allf.get('malicious', []))),
        ('Obfuscated commands', len(allf.get('obfuscation', []))),
        ('Network connection attempts', sum(not local_socket(addr) for addr in ghost.get('trace', {}).get('net', []))),
        ('File modifications', len(ghost.get('fs', {}).get('new', [])) +
         len(ghost.get('fs', {}).get('changed', []))),
        ('Privilege escalation attempts', len(allf.get('privilege', []))),
    ]
    out.extend(rep.get('coverage', []))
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
        if local_socket(n):
            out.append(f'    [INFO] Local socket → {n}')
        else:
            out.append(f'    [WARN] Network connection attempted → {n}')
    if not ghost:
        out.append('    No sandbox observations were collected.')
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
    if rep.get('summary'):
        out.append('\n  What this script does')
        out.extend('  ' + line for line in rep['summary'])
    return '\n'.join(out)


def render_html_report(name, rep):
    name = escape(name)
    summary = ''
    if rep.get('summary'):
        summary = '<h2>What this script does</h2>' + ''.join(f'<p>{escape(line)}</p>' for line in rep['summary'])
    quality = str(rep['quality']) + '/100' if rep['quality'] >= 0 else 'unavailable'
    facts = ''.join(f'<li>{escape(fact)}</li>' for fact in rep.get('facts', []) + rep.get('coverage', []))
    rows = ''
    for cat, findings in rep['findings'].items():
        for sev, line, label, excerpt in findings:
            rows += (f'<tr><td>{cat}</td><td class="{sev}">{sev.upper()}</td>'
                     f'<td>{line or ""}</td><td>{escape(label)}</td></tr>\n')
    return f'''<!doctype html><meta charset=utf-8><title>9lab report — {name}</title>
<style>body{{font-family:sans-serif;max-width:60em;margin:2em auto}}
.high,.crit{{color:#b00;font-weight:bold}}.warn{{color:#a60}}
td,th{{border:1px solid #ccc;padding:.3em .6em}}table{{border-collapse:collapse}}</style>
<h1>9lab — {name}</h1><p>risk {rep["risk"]}/100 · quality {quality} ·
{rep["lang"]} · {rep["lines"]} lines</p><ul>{facts}</ul>
<table><tr><th>category</th><th>severity</th><th>line</th><th>finding</th></tr>{rows}</table>
<p>Generated by Terminal9 9lab {VERSION} — heuristic scores, not verdicts.</p>{summary}'''


def item_score(level, count):
    """Severity gauge 0-100 for a monitor card — level drives it, count nudges."""
    if level in ('ok', 'info'):
        return 0
    return min(100, SEV_RANK.get(level, 0) * 18 + min(10, count))


EXPLANATIONS = {
    'malicious': 'Check what the operation reads, changes or launches before trusting it.',
    'privilege': 'Elevated permissions can extend the effects of a mistake to the entire system.',
    'persistence': 'A startup change can make this code run again after the session ends.',
    'credentials': 'Access to private authentication data can expose accounts if the data is logged or shared.',
    'exfiltration': 'Data sent off the machine can disclose private files or account information.',
    'destructive': 'This operation can remove or overwrite data. Check the target and scope.',
    'payload': 'External code can change independently of this script. Verify its source before use.',
    'obfuscation': 'Encoded or indirect instructions make the actual operation harder to review.',
    'logic': 'Check the condition and input values. The program may take an unintended branch.',
    'loop': 'Without a reachable stopping condition the loop can keep consuming resources.',
    'deadcode': 'This code may never run, so any work or cleanup here could be skipped.',
    'race': 'Another process can change shared state between operations and invalidate an earlier check.',
    'errors': 'A failure may go unnoticed and leave later commands working with incomplete results.',
    'syntax': 'The interpreter could not parse the script. Check the indicated statement and the preceding line.',
    'depscan': 'Check the dependency source and verification settings before installation.',
    'compare': 'This finding appears in the current version. Review the changed statement against the baseline.',
    'permissions': 'Review the permissions and private data this operation needs.',
    'deobfuscate': 'The content may be encoded. Inspect the original data before trusting it.',
    'depcheck': 'If this dependency is unavailable, the script may stop when it reaches this statement.',
    'distrotest': 'This command or syntax may be unavailable on a different distribution or shell.',
}


def finding_explanation(category, severity, label):
    specific = {
        'Known malware hash': 'The file matches a published malware sample byte for byte by SHA-256. Keep it isolated and verify the source.',
        'ClamAV detection': 'ClamAV flagged this file with the named signature or heuristic. Keep it isolated pending review.',
        'Writable executable memory segment': 'The ELF loader can map this region with both write and execute permission. Check why the program needs to modify executable memory.',
        'Process memory modification': 'These Windows functions together can modify another process. Debuggers also use them. Confirm that the program needs this access.',
        'Private data and remote transfer': 'A system password file path and a network transfer function occur together. Check why the program needs both.',
        'Browser credentials and remote transfer': 'Browser credential storage, decryption and network functions appear together. Review the program’s access to saved logins.',
        'Hidden startup and remote access': 'System library preloading and a shell network path appear together. Review whether the program can persist and communicate externally.',
        'Mining configuration': 'The embedded pool address and authorization method suggest cryptocurrency mining. Check whether you intended to share computing resources.',
        'fork bomb': 'Repeated process creation can exhaust memory and prevent other programs from starting.',
        'bash /dev/tcp': 'The shell can send or receive data through a network socket. Check the destination.',
        'netcat listener': 'A listening socket may accept commands or data from another machine.',
        'socat exec': 'This connects a process to a communication channel. Check who controls the input.',
        'dynamic-linker preload': 'A preloaded library can change the behavior of programs before they start.',
        'kernel module load': 'A module runs with kernel privileges and can affect every process on the machine.',
        'raw memory/device': 'Direct access can expose private data or damage storage outside normal file permissions.',
        'kills a security': 'Stopping this service may interrupt monitoring or leave a gap in the logs.',
        'wipes shell history': 'Removing the history makes it harder to reconstruct which commands ran.',
        'disables packet filtering': 'Traffic that the firewall normally rejects may reach local services.',
        'changes file immutability': 'Changing this flag can prevent legitimate updates or allow a protected file to change.',
        'mounts or rebinds': 'A new mount can hide existing files and change what other programs read.',
        'creates a second uid-0': 'Another account with user ID zero has the same system privileges as root.',
        'has some error handling': 'The script checks for failure or registers cleanup here. This is a positive observation.',
        'checks for root': 'This branch checks the current user and may behave differently under elevated privileges.',
        'hardcoded secret': 'Anyone who can read this script or its history may also obtain the embedded secret.',
        'silences stderr': 'Discarding diagnostic output can hide the reason a command failed.',
        'unbraced variable': 'An unquoted expansion can split a value containing spaces into multiple arguments.',
        'conditional exit': 'This branch stops execution when the preceding command fails.',
        'exit status from wait': 'The result of a background job is available here. Check how failure is handled.',
        'open-ended loop': 'Check that a break, return or other stop condition is reachable.',
        'Endpoint referenced': 'The script mentions a network destination. A literal address alone cannot show whether a connection occurred.',
        'Related source': 'This line names a resource seen in the sandbox. Several statements may use the same resource.',
        'Set-user-ID': 'Executing this file may grant the permissions of its owner or group.',
        'Package requests set-ID': 'Installed programs with these bits can run with the privileges of their owner or group.',
        'Anyone can modify': 'Another local user could replace the contents before you run or install this file.',
        'Program requests an executable stack': 'This program requests permission to execute code in memory normally reserved for data.',
        'Archive entry': 'The member name points outside the extraction directory. An unsafe extractor could overwrite other files.',
        'shellcheck:': 'ShellCheck flagged this statement. The diagnostic identifies the shell behavior to review.',
        'no "set -e"': 'The shell can continue after a failed command unless the script handles the failure explicitly.',
        'mutating commands': 'If execution stops partway through, temporary files or partial changes may remain.',
        'unquoted variable in test': 'Spaces or an empty value can change the number of arguments passed to the test.',
        'parses ls output': 'Spaces and newlines in file names can split one name into several entries.',
        'rm after cd without &&': 'If the directory change fails, deletion continues in the previous directory.',
        'bare except swallows errors': 'Catching every exception can hide a failed operation or an interrupt.',
        'swallows command failure': 'A successful fallback can prevent the caller from seeing that the command failed.',
        'code after exit/return may be unreachable': 'The earlier exit or return can skip this statement.',
        'function "': 'A function definition has no effect until the function is called.',
    }
    for prefix, explanation in specific.items():
        if label.startswith(prefix):
            return explanation
    return EXPLANATIONS.get(category, 'Review this observation in the context of the surrounding statements.')


SEPARATE_CHECKS = {
    '9envtest': 'Run 9envtest separately to compare environments.',
    '9fuzz': 'Input variations require a separate 9fuzz run.',
    '9debug': 'This report does not start a debugger. Run 9debug separately.',
    '9timetravel': 'Checkpoint recording requires a separate 9timetravel run.',
    '9explore': 'Alternate execution paths require a separate 9explore run.',
    '9compare': '9compare needs two script versions. This report has one.',
    '9sandboxgen': 'Profile generation is a separate command, 9sandboxgen.',
}


def skip_reason(name, rep, mode):
    if mode == 'starting':
        return 'Waiting for the initial source review.'
    if not rep:
        return 'No script selected.'
    if signature_hit(rep.get('findings', {})):
        return 'Malware detection. Only static checks were performed.'
    if name in SEPARATE_CHECKS:
        return SEPARATE_CHECKS[name]
    if name in ('9report', '9test', '9full'):
        return f'This report was requested with {mode}, a separate command.'
    if name == '9syntax':
        if rep.get('dynamic'):
            return f'The {rep["lang"]} syntax checker or its required sandbox is unavailable.'
        return f'Source review skips the {rep["lang"]} interpreter.'
    if mode == 'preview':
        return 'Waiting for the sandbox checks to finish.'
    if name in ('9fingerprint', '9chaos') and mode != '9full':
        return f'{mode} does not run this check. Use {name} or 9full.'
    if not rep.get('dynamic', bool(rep.get('ghost'))):
        return 'Source review only. Use 9test or 9full for sandbox observations.'
    if not rep.get('ghost'):
        return 'Sandbox unavailable. The bubblewrap executable was not found.'
    if name == '9memleak':
        return 'Too few memory samples to compare the start and end of the run.'
    if name == '9profile':
        return 'The process ended without a memory sample.'
    if name in ('9trace', '9simnet', '9canary'):
        return 'No system call log was captured.' if can_trace() else 'Tracing requires strace.'
    return 'The analyzer returned no result for this run.'


def monitor_items(items, rep=None, mode='9lab'):
    measured = {row[0]: row for row in items}
    for cmd in COMMANDS:
        if cmd in ('install', 'plugin-install', 'lab'):
            continue
        name = '9' + cmd
        if name in measured:
            yield measured[name]
        else:
            yield name, 'idle', skip_reason(name, rep, mode), 0


def field(value):
    return ' '.join(str(value).splitlines()).replace('|', '/')


def source_context(rep, text):
    """Supplement analyzer findings without changing the scores or claiming causation."""
    findings = rep.get('findings', {})
    source = text.splitlines()
    related = {'permissions': findings.get('privilege', []) + findings.get('credentials', [])}
    for n, line in enumerate(source, 1):
        if find_urls(line):
            related.setdefault('intent', []).append(('info', n, 'Endpoint referenced here', line))
        if re.search(r'[A-Za-z0-9+/]{20,}={0,2}|(?:\\x[0-9a-fA-F]{2}){4,}', line):
            related.setdefault('deobfuscate', []).append(('warn', n, 'Possible encoded block', line))

    ghost = rep.get('ghost', {})
    trace = ghost.get('trace', {})
    # Syscalls identify resources, not program counters in the source file.
    # Show literal matches as related code only, never as a proven call site.
    resources = {}
    for group in ('writes', 'canary', 'persist', 'net', 'perm'):
        for event in trace.get(group, []):
            value = event.split(' ', 1)[-1] if group in ('canary', 'persist', 'perm') else event
            if group == 'net':
                value = value[5:] if value.startswith('unix:') else value.split(':')[0]
            if len(value) >= 4:
                resources.setdefault(value, set()).add(group)
    for name in ghost.get('canary_hits', []):
        resources.setdefault(name, set()).add('canary')
    for name in ghost.get('fs', {}).get('new', []) + ghost.get('fs', {}).get('changed', []):
        resources.setdefault(name, set()).add('writes')
    for n, line in enumerate(source, 1):
        if line.lstrip().startswith('#'):
            continue
        groups = set()
        for token in re.findall(r'[\w./:@+-]+', line):
            groups.update(resources.get(token, ()))
            groups.update(resources.get('/work/' + token.removeprefix('./'), ()))
            if '://' in token:
                groups.update(resources.get(token.split('://', 1)[1].split('/')[0].split(':')[0], ()))
        if not groups:
            continue
        targets = ['ghost', 'trace']
        if 'canary' in groups:
            targets.append('canary')
        if 'net' in groups:
            targets.append('simnet')
        for name in targets:
            related.setdefault(name, []).append(('info', n, 'Related source — resource also seen at runtime', line))
    return related


MONITOR_GUIDANCE = {
    '9envtest': 'These runs vary the home directory, locale, program search path and proxy settings. A failure can reveal an assumption about the environment.',
    '9debug': 'A nonzero exit means the script or interpreter reported a problem. The debug trace in the terminal shows the last steps executed.',
    '9fuzz': 'This check varies arguments and standard input. A crash or abnormal exit may indicate missing input validation.',
    '9timetravel': 'Snapshots capture files created, changed or removed in the sandbox. Short runs may end before two snapshots are available.',
    '9explore': 'This compares the normal run with different arguments and environment settings. Differences can reveal alternate execution paths.',
    '9compare': 'Only findings added since the baseline are listed here. The terminal also shows the source and behavior comparison.',
    '9sandboxgen': 'This is a suggested sandbox configuration. Review its network and file access before using it.',
    '9fingerprint': 'The fingerprint summarizes recorded program launches, file writes, connections and permission changes for comparison across runs.',
    '9chaos': 'Unexpected timeouts indicate that a run did not finish under restricted conditions. Deliberate interruptions are excluded.',
    '9intent': 'This check counts literal web addresses in the source. Constructed addresses may only appear during execution.',
    '9deobfuscate': 'This check looks for encoded blocks that may hide commands or data.',
    '9depcheck': 'This checks whether referenced tools or modules can be found on this system.',
    '9distrotest': 'This checks for commands or syntax that may be specific to one distribution or shell.',
    '9permissions': 'This combines privilege requests and access to private data. Verify that the script needs each permission.',
    '9syntax': 'This checks whether the interpreter can parse the file. Errors can prevent the script from starting.',
}


def location_note(name, rep, lines):
    if 'facts' in rep:
        if name == '9scan':
            return 'The SHA-256 digest identifies these exact file contents. Compare it with a trusted publisher’s digest. Metadata has no source line.'
        if name in ('9privilege', '9permissions'):
            return 'File permissions determine who can change this file and whether it requests elevated privileges.'
        if name == '9destructive':
            return 'Archive member names are checked for paths that could write outside the destination folder.'
        if name == '9malware':
            return 'The file was scanned without executing it. Static checks cannot rule out unknown malware.'
        return 'This score reflects visible file properties. The program was inspected without launching it.'
    if name in MONITOR_GUIDANCE:
        return MONITOR_GUIDANCE[name]
    if name in ('9profile', '9memleak'):
        return 'Memory is sampled across the process tree. Growth can indicate retained memory. Samples contain no source line.'
    if name in ('9ghost', '9trace', '9canary', '9simnet'):
        ghost = rep.get('ghost', {})
        groups = {'9canary': ('canary',), '9simnet': ('net',)}.get(name, ('writes', 'net', 'perm', 'canary', 'persist'))
        events = [f'{group}: {event}' for group in groups for event in ghost.get('trace', {}).get(group, [])]
        if name in ('9canary', '9ghost'):
            events.extend(f'canary: {event}' for event in ghost.get('canary_hits', []))
        if name == '9ghost':
            events.extend(f'{group}: {event}' for group in ('new', 'changed') for event in ghost.get('fs', {}).get(group, []))
        note = 'Runtime observation. No source location was recorded or matched.'
        if lines:
            note = 'Related lines reference the same resource. Runtime data cannot confirm which statement caused the event.'
        if events:
            guidance = {
                '9canary': 'The script accessed a decoy file. It may try to read or change private data on a real system.',
                '9ghost': 'The sandbox recorded operations that could affect files or services on a real system.',
                '9trace': 'The operating system recorded these requests. A request can be recorded even when it fails.',
                '9simnet': 'These are connection attempts. Local sockets connect processes on this machine.',
            }
            note += ' ' + guidance[name] + ' Observed ' + ', '.join(dict.fromkeys(events))
        elif name == '9canary' and 'CANARY' in ghost.get('out', '').upper():
            note += ' The output contained the canary marker, which may indicate that a decoy file was read.'
        elif name == '9canary':
            note += ' No access to the decoy private files was detected during this run.'
        elif name == '9simnet':
            note += ' No connection attempts were recorded during this run.'
        else:
            note += ' No monitored file, network or permission changes were recorded.'
        return note
    if name in ('9scan', '9impact', '9test', '9report', '9full'):
        refs = sorted({n for cat, rows in rep.get('findings', {}).items() if cat in RULES
                       for sev, n, *_ in rows if n and sev not in ('info', 'ok')})
        if refs:
            return 'Risk findings on lines ' + ', '.join(map(str, refs)) + '. See the matching code in the analyzer entries.'
        return 'Whole-script score. No individual risk lines were reported.'
    if not lines:
        return f'{cmd_title(name[1:])} found no matching warning patterns in the source.'
    return ''


def gui_payload(path_name, rep, items, text='', mode='9lab'):
    """Line-based payload for 9lab-report.so."""
    lines = ['9lab-gui-v1']
    if rep:
        lines += [f'script={field(path_name)}', f'risk={rep["risk"]}',
                  f'quality={rep["quality"]}', f'band={band(rep["risk"])}',
                  f'lang={rep["lang"]}', f'lines={rep["lines"]}']
    for key in ('risk_note', 'quality_note', 'integrity', 'purpose', 'priority'):
        if rep.get(key):
            lines.append(f'{key}={field(rep[key])}')
    entries = list(monitor_items(items, rep, mode))
    for entry in entries:
        name, level, detail = entry[:3]
        score = entry[3] if len(entry) > 3 else item_score(level, 5)
        lines.append(f'item|{name}|{level}|{field(detail)}|{score}')
    if any(entry[0] == '9malware' for entry in entries):
        for note in rep.get('coverage', []):
            lines.append(f'note|9malware|{field(note)}')
    for fact in rep.get('facts', []):
        lines.append(f'note|9scan|{field(fact)}')
    evidence = dict(rep.get('findings', {}))
    evidence.update(source_context(rep, text))
    rows = []
    for name, level, detail, *_ in entries:
        if level in ('idle', 'running'):
            continue
        cat = 'malicious' if name == '9malware' else name[1:]
        findings = evidence.get(cat, [])
        note = location_note(name, rep, findings)
        if detail.startswith('Check failed'):
            note = 'The analyzer stopped before producing a result. Its gauge cannot estimate the risk of this check.'
        context = rep.get('context', {}).get(cat)
        if context:
            lines.append(f'note|{name}|{field(context)}')
        if note:
            lines.append(f'note|{name}|{field(note)}')
        rows.extend((n, cat, sev, label, excerpt) for sev, n, label, excerpt in findings)
    for n, cat, sev, label, excerpt in sorted(rows, key=lambda row: (not row[0], row[0])):
        explanation = finding_explanation(cat, sev, label)
        if not n and 'facts' not in rep:
            explanation += ' The analyzer reported no single source location.'
        code = ' '.join(excerpt.splitlines())
        lines.append(f'finding|{sev}|{cat}|{n}|{field(label)}|{field(explanation)}|{code}')
    t = rep.get('ghost', {}).get('trace', {})
    for k in ('canary', 'persist'):
        for e in t.get(k, [])[:8]:
            action = 'Decoy file accessed — check for private data access' if k == 'canary' else 'Startup path changed — review what could run at login'
            lines.append(f'event|ALERT|{action}: {field(e[:160])}')
    for e in t.get('net', [])[:6]:
        if local_socket(e):
            lines.append(f'event|INFO|Local system socket → {field(e[:150])}')
        else:
            lines.append(f'event|WARN|Connection attempted in the sandbox → {field(e[:150])}')
    for sentence in rep.get('summary', []):
        lines.append('summary=' + field(sentence))
    return '\n'.join(lines) + '\n'


def cmd_lab(args):
    if args in (['--help'], ['-h'], ['help']):
        usage()
        return
    if args == ['--dashboard']:
        last = DATA / 'last-report.guireport'
        payload = last.read_text() if last.is_file() else '9lab-gui-v1\n'
        # Fill missing cards and explanations when reopening older reports.
        rows = payload.splitlines()
        for index, row in enumerate(rows):
            if row.startswith('finding|'):
                parts = row.split('|', 6)
                if len(parts) == 6:
                    parts.insert(5, '')
                if len(parts) == 7 and not parts[5]:
                    parts[5] = finding_explanation(parts[2], parts[1], parts[4])
                    rows[index] = '|'.join(parts)
        saved = {row.split('|')[1]: row for row in rows if row.startswith('item|')}
        metadata = [row for row in rows if '|' not in row]
        details = [row for row in rows if row.startswith(('finding|', 'event|', 'note|'))]
        for name, level, detail, score in monitor_items([]):
            row = saved.get(name)
            if saved and (not row or row == f'item|{name}|idle|{cmd_title(name[1:])}|0'):
                reason = SEPARATE_CHECKS.get(name, 'Older report has no recorded result. Run a new review for details.')
                row = f'item|{name}|idle|{reason}|0'
            metadata.append(row or f'item|{name}|{level}|{detail}|{score}')
        launch_dashboard('\n'.join(metadata + details) + '\n')
        return
    path = need_script(args).resolve()
    text = read_script(path)
    lang = find_lang(path, text)
    rep = build_report(path, text, lang, dynamic=False)
    open_gui(path.name, rep, test_items(path, text, lang, rep), text)


def open_gui(name, rep, items, text):
    launch_dashboard(gui_payload(name, rep, items, text), save=True)


def launch_dashboard(contents, *, save=False):
    so = ROOT / SO_NAME
    if not so.is_file():
        sys.exit(f'{SO_NAME} not found — run make in the plugin folder first.')
    terminal = os.getenv('TERMINAL9_BIN') or shutil.which('terminal9')
    if not terminal:
        sys.exit('Terminal9 not found on PATH — the GUI window needs the host.')
    # Each window reads its own snapshot, even when two panes launch together.
    payload = new_run('dashboard') / 'report.guireport'
    publish_dashboard(payload, contents, save=save)
    env = dict(os.environ, TERMINAL9_NATIVE_PLUGIN_DIR=str(ROOT),
               TERMINAL9_WINDOW_PLUGIN=PLUGIN_ID, TERMINAL9_WINDOW_TARGET=str(payload))
    env['NINELAB_PARENT_PID'] = env.pop('TERM9_OWNER', '')
    diagnostics = payload.with_name('dashboard.log')
    receiver, sender = socket.socketpair()
    with receiver, sender, diagnostics.open('wb') as errors:
        env['NINELAB_READY_FD'] = str(sender.fileno())
        host = subprocess.Popen([terminal], env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=errors,
                                start_new_session=True, pass_fds=(sender.fileno(),))
        sender.close()
        receiver.settimeout(5)
        try:
            opened = receiver.recv(1) == b'1'
        except OSError:
            opened = False
        if not opened:
            state = f'launcher exit {host.returncode}' if host.poll() else 'no window confirmation'
            print(f'9Lab could not confirm the dashboard opened ({state}). '
                  f'Terminal9 diagnostics: {diagnostics}', file=sys.stderr)
    return payload


def publish_dashboard(payload, contents, *, save=False):
    # Replace complete snapshots atomically so GTK cannot read a partial report.
    pending = payload.with_suffix('.pending')
    pending.write_text(contents)
    pending.replace(payload)
    if save:
        latest = payload.with_name('latest')
        os.link(payload, latest)
        latest.replace(DATA / 'last-report.guireport')


def test_items(path, text, lang, rep, mode='9lab'):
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
        if cat == 'malicious' and signature_hit(f_all):
            items.append(('9malware', 'crit', 'Malware detection — see the matching indicator below', 100))
            continue
        items.append((cmd_names.get(cat, f'9{cat}'), level,
                      f'{len(f)} finding(s)' if f else 'No matching patterns',
                      item_score(level, len(f))))
    # commands with their own analysis passes — (name, level, detail, gauge 0-100)
    syn = rep.get('syntax_errors', 0)
    items.append(('9syntax', 'high' if syn else 'ok',
                  f'{syn} error(s)' if syn else 'parses clean', min(100, syn * 25)))
    items.append(('9intent', 'info',
                  f'{len(find_urls(text))} endpoint(s), {len(text.splitlines())} lines', 0))
    deob = len(re.findall(r'[A-Za-z0-9+/]{20,}={0,2}', text)) + \
        len(re.findall(r'(\\x[0-9a-fA-F]{2}){4,}', text))
    items.append(('9deobfuscate', 'warn' if deob else 'ok',
                  f'{deob} decodable block(s)' if deob else 'nothing encoded',
                  item_score('warn' if deob else 'ok', deob)))
    dep = f_all['depscan'] if 'depscan' in f_all else depscan_findings(text)
    items.append(('9depscan', worst_sev(dep), f'{len(dep)} finding(s)' if dep else 'clean',
                  item_score(worst_sev(dep), len(dep))))
    missing = f_all.get('depcheck')
    if missing is None:
        _, missing = depcheck_sets(text, lang)
    items.append(('9depcheck', 'warn' if missing else 'ok',
                  f'{len(missing)} unverified' if missing else 'all deps present',
                  min(100, len(missing) * 15)))
    plevel = worst_sev(f_all.get('privilege', []) + f_all.get('credentials', []))
    items.append(('9permissions', plevel, 'privilege + credential paths',
                  item_score(plevel, 5)))
    dist = f_all['distrotest'] if 'distrotest' in f_all else distro_findings(text)
    items.append(('9distrotest', 'warn' if dist else 'ok',
                  f'{len(dist)} portability finding(s)' if dist else 'portable',
                  min(100, len(dist) * 12)))
    # dynamic — derived from the single instrumented run
    connections = t.get('net', [])
    local = sum(local_socket(address) for address in connections)
    nw = len(connections) - local
    ex = len(t.get('exec', []))
    fs_new = ghost.get('fs', {})
    wr = len(t.get('writes', [])) or len(fs_new.get('new', [])) + len(fs_new.get('changed', []))
    canary = len(t.get('canary', [])) + len(ghost.get('canary_hits', [])) + \
        (1 if 'CANARY' in ghost.get('out', '').upper() else 0)
    file_changes = any(fs_new.get(key) for key in ('changed', 'removed', 'new'))
    other_writes = any(target not in ('/dev/tty', '/dev/null') for target in t.get('writes', []))
    glevel = 'high' if canary or t.get('persist') else 'warn' if nw or file_changes or other_writes else 'ok'
    items.append(('9ghost', glevel, f'{wr} writes, {nw} network attempts, {ex} launches',
                  item_score(glevel, nw + wr)))
    items.append(('9canary', 'crit' if canary else 'ok',
                  f'{canary} canary access(es)' if canary else 'No decoy file access detected',
                  min(100, canary * 34)))
    tlevel = 'warn' if nw or len(t.get('perm', [])) else 'ok'
    items.append(('9trace', tlevel, f'{ex} launches, {nw} network attempts, {local} local sockets',
                  item_score(tlevel, ex)))
    items.append(('9simnet', 'warn' if nw else 'ok',
                  f'{nw} network attempts, {local} local sockets',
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
    if not ghost:
        items = [row for row in items if row[0] not in ('9ghost', '9trace', '9simnet', '9canary')]
    if not rep.get('syntax_checked', True):
        items = [row for row in items if row[0] != '9syntax']
    items.append(('9scan', ilevel, 'Static risk score', rep['risk']))
    if not ghost.get('traced', bool(t)):
        unavailable = {'9trace', '9simnet'}
        if not canary:
            unavailable.add('9canary')
        items = [row for row in items if row[0] not in unavailable]
    if len(rss) < 6:
        items = [row for row in items if row[0] != '9memleak']
    if mode in ('9report', '9test'):
        items.append((mode, ilevel, 'Overall risk', rep['risk']))
    return list(monitor_items(items, rep, mode))


def cmd_test(args):
    """Run every analyzer and show per-command risk monitors in a GTK window."""
    path = need_script(args)
    text = read_script(path)
    lang = find_lang(path, text)
    print(f'9test — {path.name} ({lang}): running all analyzers…')
    rep = build_report(path, text, lang)
    items = test_items(path, text, lang, rep, '9test')
    print_dashboard(gui_payload(path.name, rep, items, text))
    open_gui(path.name, rep, items, text)


def print_dashboard(contents):
    """Render the same snapshot as GTK, grouped by numbered monitor."""
    metadata = {}
    sections = {}
    events = []
    summary = []
    for row in contents.splitlines():
        kind, _, data = row.partition('|')
        if kind == 'item':
            name, level, detail, score = data.split('|', 3)
            state = {'idle': 'Not run', 'failed': 'Failed', 'running': 'checking',
                     'crit': 'CRITICAL'}.get(level, level.upper())
            if level not in ('idle', 'failed', 'running'):
                state += f' {score}%'
            sections[name] = [f'{name}  {state}  {detail}']
        elif kind == 'note':
            name, note = data.split('|', 1)
            sections[name].append(note)
        elif kind == 'finding':
            severity, category, line, label, why, excerpt = data.split('|', 5)
            name = '9malware' if category == 'malicious' else '9' + category
            location = f'Line {line}' if line != '0' else 'File-wide'
            sections[name].extend((f'{location} [{severity}] {label}', excerpt, why))
        elif kind == 'event':
            events.append(data.replace('|', '  ', 1))
        elif row.startswith('summary='):
            summary.append(row[8:])
        elif '=' in row:
            key, value = row.split('=', 1)
            metadata[key] = value

    print('\nMonitor results —', printable_output(metadata['script']))
    risk, quality = int(metadata['risk']), int(metadata['quality'])
    risk_label = 'Severe' if risk >= 70 else 'Moderate' if risk >= 35 else 'Warn' if risk >= 10 else 'Info'
    print(f'Risk {risk}/100  {risk_label}  {metadata.get("risk_note", "")}')
    if quality >= 0:
        rating = 'Excellent' if quality >= 90 else 'Good' if quality >= 70 else 'Moderate' if quality >= 50 else 'Poor'
        print(f'Quality {quality}/100  {rating}  {metadata.get("quality_note", "")}')
    else:
        print(metadata['quality_note'])
    for key in ('integrity', 'purpose', 'priority'):
        if key in metadata:
            print(printable_output(metadata[key]))
    for number, section in enumerate(sections.values(), 1):
        print(f'\n{number:02}. ' + printable_output('\n    '.join(filter(None, section))))
    if events:
        print('\nRuntime observations')
        print(printable_output('\n'.join(events)))
    if summary:
        print('\nWhat this script does')
        print(printable_output('\n'.join(summary)))


# Match declared tasks locally. Context affects review order, never severity.
PURPOSE_HINTS = {
    'privilege': ('elevated permissions', r'admin|root|sudo|install\w*|upgrade\w*'),
    'persistence': ('automatic startup', r'startup|autostart|boot|cron|schedul\w*|service'),
    'credentials': ('private account data', r'credentials?|passwords?|keys?|authentication'),
    'exfiltration': ('outbound data transfer', r'upload\w*|sync\w*|remote|send\w*'),
    'destructive': ('data removal', r'delet\w*|remov\w*|clean\w*|eras\w*|purge'),
    'payload': ('external content', r'download\w*|fetch\w*|install\w*|updat\w*'),
    'malicious': ('sensitive system operations', None),
    'obfuscation': ('concealed instructions', None),
}


def review_context(rep, digest, expected, purpose):
    rep['mismatch'] = bool(expected and digest != expected)
    if rep['mismatch']:
        rep['integrity'] = f'SHA-256 MISMATCH — expected {expected}, found {digest}. Check the file version and source before use.'
    elif expected:
        rep['integrity'] = f'SHA-256 matches the supplied digest — {digest}'
    else:
        rep['integrity'] = f'SHA-256 {digest} — no reference supplied. Use --sha256 with a trusted digest to verify it.'
    if not purpose:
        return
    rep['purpose'] = 'Stated purpose — ' + purpose
    if 'facts' in rep:
        rep['priority'] = 'File metadata alone cannot confirm whether the program performs the stated task.'
        return
    first, related = [], []
    rep['context'] = {}
    negative = re.search(r"\b(no|not|never|without|avoid|offline|only|except|don't|mustn't)\b", purpose, re.I)
    for category, (activity, pattern) in PURPOSE_HINTS.items():
        rows = [row for row in rep['findings'].get(category, []) if row[0] in RISK_POINTS]
        if not rows:
            continue
        monitor = '9malware' if category == 'malicious' else '9' + category
        refs = sorted({row[1] for row in rows if row[1]})
        ref = f'{monitor} ({activity}' + (f', line {refs[0]}' if refs else '') + ')'
        matches = pattern and not negative and re.search(r'\b(?:' + pattern + r')\b', purpose, re.I)
        if matches and worst_sev(rows) not in ('high', 'crit'):
            related.append(ref)
            note = f'{activity.capitalize()} may be part of the stated task. Confirm the targets and scope.'
        else:
            first.append(ref)
            note = (f'Check the scope of {activity}. A high-risk operation deserves review even for this task.'
                    if matches else f'The description does not clearly justify {activity}. Verify why the script needs it.')
        rep['context'][category] = note
    summary = []
    if first:
        summary.append('Review first — ' + ', '.join(first))
    if related:
        summary.append('Possibly expected — ' + ', '.join(related))
    rep['priority'] = '. '.join(summary) or 'No sensitive source patterns matched the purpose review rules.'


def full_checks(path, payload, baseline=None, *, expected=None, purpose=''):
    kind = file_kind(path)
    if kind:
        return file_report(path, kind, '9full', payload, expected=expected, purpose=purpose)
    # Bind verification to the exact script bytes used by every analyzer.
    with tempfile.TemporaryDirectory(prefix='9lab-source-') as directory:
        snapshot = Path(directory) / path.name
        shutil.copyfile(path, snapshot)
        with snapshot.open('rb') as source:
            digest = hashlib.file_digest(source, 'sha256').hexdigest()
        script_checks(snapshot, payload, baseline, digest, expected, purpose)


def script_checks(path, payload, baseline, digest, expected, purpose):
    text = read_script(path)
    lang = find_lang(path, text)
    rep = build_report(path, text, lang, dynamic=False)
    review_context(rep, digest, expected, purpose)
    print(rep['integrity'], flush=True)
    if rep['mismatch'] or signature_hit(rep['findings']):
        cause = 'SHA-256 mismatch' if rep['mismatch'] else 'Malware detection'
        reason = cause + '. Only the source review was performed.'
        items = [(name, 'idle', reason, 0) if level == 'idle' else (name, level, detail, score)
                 for name, level, detail, score in test_items(path, text, lang, rep)]
        contents = gui_payload(path.name, rep, items, text)
        print_dashboard(contents)
        print(reason, flush=True)
        publish_dashboard(payload, contents + f'status={reason}\n', save=True)
        return
    items = test_items(path, text, lang, rep, 'preview')
    pending = [(name, 'running', 'Queued for 9full', 0) for name, level, *_ in items if level == 'idle']
    pending.append(('9full', 'running', 'Analyzing script', 0))
    publish_dashboard(payload, gui_payload(path.name, rep, items + pending, text) + 'running=1\n')
    print(f'9full — {path.name}\nRisk {rep["risk"]}/100 — {rep["risk_note"]}\n'
          f'Quality {rep["quality"]}/100 — {rep["quality_note"]}', flush=True)
    completed = {}
    comparison = []
    sandbox = os.path.exists(BWRAP)
    dynamic = {'profile', 'memleak', 'fuzz', 'ghost', 'trace', 'debug', 'canary',
               'timetravel', 'explore', 'fingerprint', 'chaos', 'simnet'}
    # 9report and 9test share one instrumented run and one dashboard below.
    for cmd, handler in COMMANDS.items():
        if cmd in ('lab', 'install', 'plugin-install', 'full', 'report', 'test'):
            continue
        name = '9' + cmd
        print(f'\n{name} — {cmd_title(cmd)}', flush=True)
        args = [str(path)]
        reason = ''
        if cmd == 'compare':
            if baseline is None:
                reason = 'A second version is required. Use 9full <script> <baseline>.'
            elif file_kind(baseline):
                reason = 'The comparison baseline must be a supported script.'
            else:
                args.insert(0, str(baseline))
        elif cmd == 'syntax' and lang == 'lua' and not shutil.which('luac'):
            reason = 'Syntax checking requires luac.'
        elif cmd == 'syntax' and lang == 'perl' and not sandbox:
            reason = 'Perl compile hooks require bubblewrap.'
        elif cmd in dynamic and not sandbox:
            reason = 'The bubblewrap sandbox is unavailable.'
        elif cmd == 'trace' and not can_trace():
            reason = 'System call tracing requires strace.'
        elif (cmd in dynamic or cmd == 'syntax') and not shutil.which(INTERP[lang]):
            reason = f'The {lang} interpreter is unavailable.'
        if reason:
            print('  Not run — ' + reason)
            completed[name] = (name, 'idle', reason, 0)
            continue
        try:
            result = handler(args)
        except (Exception, SystemExit) as exc:
            detail = f'Check failed — {exc or type(exc).__name__}'
            print('  ' + detail, flush=True)
            completed[name] = (name, 'failed', detail, 0)
            continue
        if cmd == 'profile':
            completed[name] = (name, 'info', result, 0)
        elif cmd == 'memleak':
            level, detail = result
            completed[name] = (name, level, detail, item_score(level, 1))
        elif cmd == 'fingerprint':
            completed[name] = (name, 'info', f'{result} observed operations', 0)
        elif cmd == 'chaos':
            completed[name] = (name, 'warn' if result else 'info', f'{len(result)} unexpected timeouts', 55 if result else 0)
        elif cmd == 'fuzz':
            crashes, odd = result
            level = 'high' if crashes else 'warn' if odd else 'ok'
            completed[name] = (name, level, f'{crashes} crashes, {odd} abnormal exits', item_score(level, crashes + odd))
        elif cmd == 'compare':
            comparison = result
            level = worst_sev(result)
            completed[name] = (name, level, f'{len(result)} additional findings relative to {baseline.name}', item_score(level, len(result)))
        elif cmd in ('envtest', 'debug', 'timetravel', 'explore', 'sandboxgen'):
            if result:
                level, detail = result
                completed[name] = (name, level, detail, item_score(level, 1))
            else:
                completed[name] = (name, 'info', 'Only environment references were checked because bubblewrap is unavailable.', 0)
    print('\n9report — collecting final observations', flush=True)
    try:
        rep = build_report(path, text, lang)
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f'9report — sandbox observation failed: {exc}. Showing source results.')
    review_context(rep, digest, expected, purpose)
    if comparison:
        rep['findings']['compare'] = comparison
    print(render_text_report(path.name, rep))
    items = test_items(path, text, lang, rep, '9full')
    risk = rep['risk']
    severity = 'high' if risk >= 70 else 'warn' if risk >= 35 else 'low' if risk >= 10 else 'ok'
    for name in ('9report', '9test', '9full'):
        completed[name] = (name, severity, 'Overall risk', risk)
    items = [completed.get(row[0], row) for row in items]
    contents = gui_payload(path.name, rep, items, text)
    print_dashboard(contents)
    status = '9full complete' if rep['ghost'] else '9full complete — sandbox unavailable'
    print(status, flush=True)
    publish_dashboard(payload, contents + f'status={status}\n', save=True)


def printable_output(chunk):
    return ''.join(c for c in chunk if c.isprintable() or c in '\n\t')


@contextmanager
def full_output(log):
    if not sys.stdout.isatty():
        yield
        return
    print(f'9full running — log: {log}', flush=True)
    with log.open('w', buffering=1) as output, CheckingOutput(sys.stdout, output) as status:
        with redirect_stdout(status):
            yield


def cmd_full(args):
    parser = argparse.ArgumentParser(prog='9full', allow_abbrev=False)
    parser.add_argument('file')
    parser.add_argument('baseline', nargs='?')
    parser.add_argument('--sha256', help='trusted SHA-256 for the primary input')
    parser.add_argument('--purpose', help='intended behavior, or an empty string to skip')
    options = parser.parse_intermixed_args(args)
    path = need_script([options.file]).resolve()
    baseline = need_script([options.baseline]).resolve() if options.baseline else None
    if options.sha256 is not None and not re.fullmatch('[0-9a-fA-F]{64}', options.sha256):
        parser.error('--sha256 requires exactly 64 hexadecimal characters')
    purpose = options.purpose
    if purpose is None and sys.stdin.isatty() and sys.stdout.isatty():
        try:
            purpose = input('What is this script or file supposed to do? (Enter if unknown) ')
        except EOFError:
            purpose = ''
    purpose = printable_output(field(purpose or '')).strip()
    initial = gui_payload('', {}, [('9full', 'running', 'Starting checks', 0)], mode='starting')
    initial += f'script={field(path.name)}\nrunning=1\n'
    payload = launch_dashboard(initial)
    log = payload.with_name('9full.log')
    try:
        with full_output(log):
            full_checks(path, payload, baseline, expected=(options.sha256 or "").lower(), purpose=purpose)
    except (Exception, SystemExit, KeyboardInterrupt) as exc:
        preview = payload.read_text().replace('\nrunning=1\n', '\n')
        rows = [f'item|{row.split("|")[1]}|idle|9full stopped before completion|0'
                if row.startswith('item|') and '|running|' in row else row
                for row in preview.splitlines()]
        rows = [row.replace('Waiting for the sandbox checks to finish.', '9full stopped before sandbox results were available.')
                .replace('Waiting for the initial source review.', '9full stopped before the review finished.')
                for row in rows]
        rows.append(f'status=9full stopped — {field(exc) or type(exc).__name__}')
        print(rows[-1].removeprefix('status='), flush=True)
        publish_dashboard(payload, '\n'.join(rows) + '\n')
        raise


def authenticate(*, terminal9_install=False):
    # Probe the same command, ignoring cached tickets. Kodachi permits sudo true.
    cmd = ['/usr/bin/sudo', '-k', '--', '/usr/bin/id', '-u']
    probe = subprocess.run([cmd[0], '-n', *cmd[1:]], capture_output=True)
    if probe.returncode == 0:
        raise RuntimeError('Passwordless sudo cannot verify the plugin password.')
    # Terminal9 runs sudo -v after confirmation. Check that ticket silently.
    if terminal9_install:
        ticket = subprocess.run([cmd[0], '-n', *cmd[2:]], capture_output=True)
        if ticket.returncode == 0 and ticket.stdout.strip() == b'0':
            return
    if subprocess.run(cmd, stdout=subprocess.DEVNULL).returncode:
        raise RuntimeError('Authentication cancelled or unsuccessful.')


def install():
    PLUGINS.mkdir(mode=0o700, parents=True, exist_ok=True)
    if PLUGINS.is_symlink():
        raise RuntimeError('Refusing a symlink plugin directory.')
    files = ['9lab.bash', '9lab.py', HASH_DATABASE]
    if (ROOT / SO_NAME).is_file():
        files.append(SO_NAME)
    manifest = '9lab.bash.manifest'
    with tempfile.TemporaryDirectory(dir=PLUGINS) as tmp:
        stage = Path(tmp)
        for name in files:
            shutil.copyfile(ROOT / name, stage / name)
        (stage / manifest).write_text(
            'terminal9-plugin-cleanup-v1\n# 9lab 1.5\n' +
            ''.join(f'file {n}\n' for n in files if n != '9lab.bash') + 'data 9lab\n')
        for name in [manifest, *files]:
            os.replace(stage / name, PLUGINS / name)


COMMANDS = {
    'lab': cmd_lab,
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


class CheckingOutput:
    """Show a temporary status only while the foreground command is quiet."""

    def __init__(self, stream, log=None):
        self.stream = stream
        self.log = log
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.last_output = time.monotonic()
        self.visible = False
        self.at_start = True
        self.thread = threading.Thread(target=self.blink, daemon=True)

    def clear(self):
        if self.visible:
            if self.foreground():
                self.stream.write('\r        \r')
            self.stream.flush()
            self.visible = False

    def foreground(self):
        try:
            return os.tcgetpgrp(self.stream.fileno()) == os.getpgrp()
        except OSError:
            return False

    def blink(self):
        while not self.stop.wait(0.5):
            with self.lock:
                if not self.foreground():
                    self.visible = False
                    continue
                if self.visible:
                    self.clear()
                elif self.at_start and time.monotonic() - self.last_output >= 0.5:
                    self.stream.write('checking\r')
                    self.stream.flush()
                    self.visible = True

    def write(self, value):
        with self.lock:
            self.clear()
            if self.log is not None:
                # Sandbox output may contain terminal control sequences.
                value = printable_output(value)
                self.log.write(value)
            self.last_output = time.monotonic()
            if value:
                self.at_start = value.endswith('\n')
            return self.stream.write(value)

    def flush(self):
        if self.log is not None:
            self.log.flush()
        self.stream.flush()

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join()
        self.clear()


def dispatch(cmd, name, args):
    if cmd not in (cmd_full, cmd_report) and args and Path(args[0]).is_file():
        path = Path(args[0]).resolve()
        kind = file_kind(path)
        if kind:
            if name in ('scan', 'test', 'lab', 'malware', 'permissions', 'privilege'):
                return file_report(path, kind, '9' + name)
            sys.exit(f'9{name} requires script source. Use 9scan or 9full for {kind}.')
    cmd(args)


def main(argv):
    os.umask(0o077)
    if os.geteuid() == 0:
        raise RuntimeError('Run 9Lab as your desktop user.')
    if not argv or argv[0] in ('-h', '--help', 'help'):
        usage()
        return 0
    cmd = COMMANDS.get(argv[0])
    if not cmd:
        usage()
        sys.exit(f'9lab: unknown command {argv[0]}')
    installing = argv[0] in ('install', 'plugin-install')
    if argv == ['lab']:
        # Inside a 9sandbox pane sudo cannot run (no_new_privs) and there is
        # no privilege to gate; skip the load-time password check.
        if os.environ.get('TERMINAL9_SANDBOX') != '1':
            authenticate()
        return 0
    if installing:
        authenticate(terminal9_install=argv[0] == 'plugin-install')
        install()
        if argv[0] == 'install':
            print('Run 9lab first to load the plugin in each Terminal9 pane.')
        return 0
    RUNS.mkdir(parents=True, exist_ok=True)
    if cmd is cmd_full or not sys.stdout.isatty():
        dispatch(cmd, argv[0], argv[1:])
    else:
        with CheckingOutput(sys.stdout) as status, redirect_stdout(status):
            dispatch(cmd, argv[0], argv[1:])
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, RuntimeError, subprocess.CalledProcessError, UnicodeError) as exc:
        sys.exit(f'9lab: {exc}')
    except KeyboardInterrupt:
        sys.exit(130)
