#!/usr/bin/env bash
# 检查实验 2A 运行环境；所有检查通过时退出码为 0。
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail=0

check() {
    local name="$1"; shift
    if "$@" >/dev/null 2>&1; then
        echo "[OK]   $name"
    else
        echo "[FAIL] $name"
        fail=1
    fi
}

check "Linux 内核"            uname -s
check "32 位 libc"            test -e /lib/i386-linux-gnu/libc.so.6
check "64 位 libc"            test -e /lib/x86_64-linux-gnu/libc.so.6
check "gcc"                   gcc --version
check "gcc -m32"              bash -c 'echo "int main(void){return 0;}" | gcc -m32 -x c - -o /tmp/t32'
check "gdb"                   gdb --version
check "python3"               python3 --version
check "pwntools"              python3 -c 'import pwn'
check "ROPgadget"             ROPgadget --version
check "checksec"              python3 -c 'from pwn import ELF; ELF("/bin/true").checksec()'
check "objdump"               objdump --version
check "readelf"               readelf --version

echo
echo "==> 题目二进制保护属性"
for f in $(find "$ROOT/challenges" -type f -path "*/bin/*" | sort); do
    echo "--- ${f#$ROOT/}"
    python3 - "$f" <<'EOF'
import sys
from pwn import ELF
print(ELF(sys.argv[1], checksec=False).checksec())
EOF
done

exit "$fail"
