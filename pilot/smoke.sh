#!/usr/bin/env bash
# Explicit, opt-in test on a prepared Linux pilot. Never delete a preexisting Cell.
set -euo pipefail
ctl=${1:-cells-ctl}
base="$HOME/.local/share/bitop-cells/pilot-v1"
"$ctl" list | jq -e 'length==0' >/dev/null
id=$("$ctl" create | jq -er .id)
[[ $id =~ ^[0-9a-f]{32}$ ]]
trap '"$ctl" delete "$id" >/dev/null || echo "Inspect $id before retrying" >&2' EXIT
unit=bitop-cell-$id.service
"$ctl" start "$id" | jq -e '.state=="running"'
pid=$(systemctl show "$unit" -p MainPID --value)
[[ $pid -gt 0 ]]
systemctl show "$unit" -p User -p MemoryMax -p CPUQuotaPerSecUSec -p PrivateNetwork -p NoNewPrivileges
"$ctl" stats "$id" | jq -e '.host_memory_bytes>0 and .cpu_usage_ns>0 and .host_tasks>0'
"$ctl" exec "$id" 'test ! -f marker && echo persisted > marker' | jq -e '.exit_code==0'
"$ctl" exec "$id" 'exit 17' | jq -e '.exit_code==17'
"$ctl" exec "$id" 'ls /sys/class/net' | jq -e '.output=="lo\n"'
"$ctl" stop "$id" | jq -e '.state=="stopped"'
test -f "$base/slot/scratch.ext4"
test ! -d "/proc/$pid"
"$ctl" start "$id" >/dev/null
"$ctl" exec "$id" 'cat marker' | jq -e '.exit_code==0 and .output=="persisted\n"'
if "$ctl" create >/dev/null 2>&1; then exit 1; fi
if "$ctl" delete 00000000000000000000000000000000 >/dev/null 2>&1; then exit 1; fi
pid=$(systemctl show "$unit" -p MainPID --value)
[[ $pid -gt 0 ]]
"$ctl" delete "$id" | jq -e '.state=="deleted" and .unit_removed and .disk_removed'
trap - EXIT
test ! -d "/proc/$pid"
test ! -e "$base/slot"
test ! -e "/sys/fs/cgroup/system.slice/$unit"
test "$(systemctl show "$unit" -p LoadState --value)" = not-found
"$ctl" list | jq -e 'length==0'
echo "PASS: guest execution, isolation checks, restart, stale ID refusal and cleanup"
