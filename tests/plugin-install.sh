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
cp 9lab.bash 9lab.py "$bundle/"
test -f 9lab-report.so && cp 9lab-report.so "$bundle/"
source "$loader"
sudo() { [[ $* == -v ]]; }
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
    rm -f "$installed/9lab.py" "$installed/9lab-report.so" "$installed/9lab.bash.manifest"
    plugin "$bundle/9lab.bash"
    cmp "$bundle/9lab.py" "$installed/9lab.py"
    test -f "$installed/9lab.bash.manifest"
fi
test "$_9lab_dir" = "$installed"
9lab >/dev/null
9syntax "$bundle/9lab.bash" | grep -q 'syntax check passed'
