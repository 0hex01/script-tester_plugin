# terminal9-reload-on-install
# Terminal9 9lab 1.0 — install the script security and testing laboratory.
_9lab_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P) || return 1

# Terminal9 3.1 sources its installed copy while plugin's source_file is in scope.
_9lab_install_bundle() {
    local root
    root=$(cd -- "$(dirname -- "$1")" && pwd -P) || return 1
    if [[ ! -f $root/9lab.py ]]; then
        printf '9lab: install from the complete plugin directory.\n' >&2
        return 1
    fi
    /usr/bin/python3 -I "$root/9lab.py" plugin-install || return 1
}

if [[ ${FUNCNAME[1]-} == plugin && -n ${source_file-} ]]; then
    _9lab_install_bundle "$source_file" || return 1
elif [[ ! -f $_9lab_dir/9lab.py ]]; then
    printf '9lab: incomplete installation. Reinstall with plugin from the full bundle.\n' >&2
    return 1
fi

_9lab() { /usr/bin/python3 -I "$_9lab_dir/9lab.py" "$1" "${@:2}"; }

9lab() { _9lab lab "$@"; }
9malware() { _9lab malware "$@"; }
9intent() { _9lab intent "$@"; }
9obfuscation() { _9lab obfuscation "$@"; }
9deobfuscate() { _9lab deobfuscate "$@"; }
9privilege() { _9lab privilege "$@"; }
9persistence() { _9lab persistence "$@"; }
9credentials() { _9lab credentials "$@"; }
9exfiltration() { _9lab exfiltration "$@"; }
9destructive() { _9lab destructive "$@"; }
9depscan() { _9lab depscan "$@"; }
9payload() { _9lab payload "$@"; }
9permissions() { _9lab permissions "$@"; }
9syntax() { _9lab syntax "$@"; }
9logic() { _9lab logic "$@"; }
9loop() { _9lab loop "$@"; }
9deadcode() { _9lab deadcode "$@"; }
9depcheck() { _9lab depcheck "$@"; }
9distrotest() { _9lab distrotest "$@"; }
9envtest() { _9lab envtest "$@"; }
9profile() { _9lab profile "$@"; }
9race() { _9lab race "$@"; }
9memleak() { _9lab memleak "$@"; }
9errors() { _9lab errors "$@"; }
9fuzz() { _9lab fuzz "$@"; }
9ghost() { _9lab ghost "$@"; }
9timetravel() { _9lab timetravel "$@"; }
9explore() { _9lab explore "$@"; }
9canary() { _9lab canary "$@"; }
9fingerprint() { _9lab fingerprint "$@"; }
9chaos() { _9lab chaos "$@"; }
9impact() { _9lab impact "$@"; }
9compare() { _9lab compare "$@"; }
9sandboxgen() { _9lab sandboxgen "$@"; }
9simnet() { _9lab simnet "$@"; }
9scan() { _9lab scan "$@"; }
9debug() { _9lab debug "$@"; }
9trace() { _9lab trace "$@"; }
9report() { _9lab report "$@"; }
9full() { _9lab full "$@"; }
9test() { _9lab test "$@"; }
9testall() { _9lab test "$@"; }
