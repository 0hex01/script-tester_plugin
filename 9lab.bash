# terminal9-reload-on-install
# Terminal9 9lab 1.4 — install the script security and testing laboratory.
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

_9lab_write_cleanup_manifest() {
    local plugin_dir=${XDG_CONFIG_HOME:-$HOME/.config}/terminal9/plugins
    local manifest=$plugin_dir/9lab.bash.manifest temporary
    [[ -d $plugin_dir && ! -L $plugin_dir ]] || return 0
    if [[ -e $manifest && ( ! -f $manifest || ! -w $manifest ||
          -L $manifest || -d $manifest ) ]]; then
        printf '9lab: unsafe plugin cleanup manifest path: %s\n' \
            "$manifest" >&2
        return 1
    fi
    temporary=$(mktemp "$plugin_dir/.9lab-cleanup.XXXXXX") || return 1
    {
        printf 'terminal9-plugin-cleanup-v1\n'
        printf '# 9lab 1.4\n'
        printf 'file 9lab.py\n'
        printf 'file 9lab-report.so\n'
        printf 'file 9lab-eset.sha256.gz\n'
        printf 'data 9lab\n'
    } > "$temporary" &&
        mv -f -- "$temporary" "$manifest" || {
            rm -f -- "$temporary"
            printf '9lab: could not register the plugin cleanup manifest.\n' >&2
            return 1
        }
}

if [[ ${FUNCNAME[1]-} == plugin && -n ${source_file-} ]]; then
    _9lab_install_bundle "$source_file" || return 1
    _9lab_write_cleanup_manifest || return 1
    printf 'Run 9lab to load the plugin before using it in each Terminal9 pane.\n'
elif [[ ! -f $_9lab_dir/9lab.py ]]; then
    printf '9lab: incomplete installation. Reinstall with plugin from the full bundle.\n' >&2
    return 1
fi

_9lab() {
    if [[ ( $- == *i* || -n ${TERMINAL9_PANE_SOCKET:-} ) && ${_9lab_loaded:-0} != 1 && $1 != help ]]; then
        printf 'Run 9lab first to load the plugin in this pane.\n' >&2
        return 1
    fi
    /usr/bin/python3 -I "$_9lab_dir/9lab.py" "$@"
}

_9lab_help_section() {
    [[ -f $_9lab_dir/9lab.py ]] || return 0
    printf '\n'
    _9lab help
}

9lab() {
    if (( $# )); then
        if (( $# == 1 )) && [[ $1 == --help || $1 == -h || $1 == help ]]; then
            _9lab help
        else
            _9lab lab "$@"
        fi
        return $?
    fi
    /usr/bin/python3 -I "$_9lab_dir/9lab.py" lab || return $?
    # Share the other plugins' pane-local dispatcher, even after a reload.
    case " ${TERMINAL9_9HELP_SECTIONS[*]-} " in
        *" _9lab_help_section "*) ;;
        *) TERMINAL9_9HELP_SECTIONS+=(_9lab_help_section) ;;
    esac
    if ! declare -F 9help >/dev/null; then
        9help() {
            command 9help "$@" || return $?
            local fn
            for fn in "${TERMINAL9_9HELP_SECTIONS[@]}"; do
                if declare -F "$fn" >/dev/null; then
                    "$fn"
                fi
            done
        }
    fi
    _9lab_loaded=1
    printf '9lab loaded\n'
}
9Lab() { 9lab "$@"; }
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
