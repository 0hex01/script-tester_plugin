#!/bin/bash
# Exercise Terminal9's installed loader in a disposable profile.
set -e
cd "$(dirname "$0")/.."
loader=${1:-/usr/share/terminal9/terminal9-plugins.bash}
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
export HOME=$scratch XDG_CONFIG_HOME=$scratch/config XDG_DATA_HOME=$scratch/data
unset TERMINAL9_PLUGIN_DIR TERMINAL9_SOURCE_ROOT TERMINAL9_RESOURCE_ROOT
bundle="$scratch/test bundle"
mkdir "$bundle"
cp 9lab.bash 9lab.py 9lab-eset.sha256.gz "$bundle/"
test -f 9lab-report.so && cp 9lab-report.so "$bundle/"
# Exercise the password-required path in the disposable bundle only.
cat > "$scratch/sudo" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >> "$HOME/auth.log"
if [[ $* == '-n -- /usr/bin/id -u' && -f $HOME/ticket ]]; then
    echo 0
    exit 0
fi
[[ $* == '-k -- /usr/bin/id -u' ]]
EOF
chmod +x "$scratch/sudo"
sed -i "s|/usr/bin/sudo|$scratch/sudo|g" "$bundle/9lab.py"
source "$loader"
sudo() { [[ $* == -v ]] && touch "$HOME/ticket"; }
plugin "$bundle/9lab.bash"
installed=$XDG_CONFIG_HOME/terminal9/plugins
cmp "$bundle/9lab.bash" "$installed/9lab.bash"
cmp "$bundle/9lab.py" "$installed/9lab.py"
test -f "$installed/9lab.bash.manifest"
declare -F 9lab >/dev/null
declare -F 9ghost >/dev/null
declare -F 9test >/dev/null
declare -F 9compare >/dev/null
if grep -q 'terminal9-reload-on-install' "$loader"; then
    rm -f "$installed/9lab-eset.sha256.gz" "$installed/9lab.py" "$installed/9lab-report.so" "$installed/9lab.bash.manifest"
    plugin "$bundle/9lab.bash"
    cmp "$bundle/9lab.py" "$installed/9lab.py"
    test -f "$installed/9lab.bash.manifest"
fi
cmp "$bundle/9lab-eset.sha256.gz" "$installed/9lab-eset.sha256.gz"
test "$_9lab_dir" = "$installed"
grep -Fxq -- '-n -- /usr/bin/id -u' "$HOME/auth.log"
if grep -Fxq -- '-k -- /usr/bin/id -u' "$HOME/auth.log"; then exit 1; fi
cp "$HOME/auth.log" "$HOME/install-auth.log"
unset TERMINAL9_9HELP_SECTIONS _9lab_loaded
export TERMINAL9_PANE_SOCKET=$scratch/pane
unset -f 9help
9lab --help > "$scratch/commands"
9Lab --help > "$scratch/alias"
cmp "$scratch/commands" "$scratch/alias"
if 9syntax "$bundle/9lab.bash" 2> "$scratch/hint"; then exit 1; fi
grep -q 'Run 9lab first' "$scratch/hint"
cmp "$HOME/install-auth.log" "$HOME/auth.log"
cat > "$scratch/host" <<'EOF'
#!/usr/bin/python3
import os
open(os.path.join(os.environ['HOME'], 'dashboard-opened'), 'w').close()
os.write(int(os.environ['NINELAB_READY_FD']), b'1')
EOF
chmod +x "$scratch/host"
export TERMINAL9_BIN=$scratch/host
9lab > "$scratch/loaded"
printf '9lab loaded\n' > "$scratch/expected"
cmp "$scratch/expected" "$scratch/loaded"
9Lab > "$scratch/reloaded"
cmp "$scratch/expected" "$scratch/reloaded"
test ! -e "$scratch/dashboard-opened"
test "$(grep -Fxc -- '-k -- /usr/bin/id -u' "$HOME/auth.log")" = 2
cp "$HOME/auth.log" "$HOME/install-auth.log"
9lab --dashboard
test -f "$scratch/dashboard-opened"
9help > "$scratch/combined"
test "$(grep -c '9lab — Terminal9' "$scratch/combined")" = 1
grep -q '9full <file>' "$scratch/combined"
grep -q '9testall' "$scratch/combined"
9syntax "$bundle/9lab.bash" | grep -q 'syntax check passed'
cmp "$HOME/install-auth.log" "$HOME/auth.log"
