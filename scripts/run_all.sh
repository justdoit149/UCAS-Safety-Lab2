#!/usr/bin/env bash
# 依次运行 7 道题的 exp，返回失败数量。
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG_DIR="$ROOT/logs"
mkdir -p "$LOG_DIR"

challenges=(ret2text ret2shellcode ret2syscall ret2libc1 ret2libc2 ret2libc3 ctfwiki_ret2csu)
failed=0

for c in "${challenges[@]}"; do
    echo "================ $c ================"
    log="$LOG_DIR/${c}.log"
    out="$(cd "$ROOT/challenges/$c" && timeout 60 python3 exp.py 2>&1)"
    rc=$?
    printf '%s\n' "$out" | tee "$log" | tail -n 12
    if [ "$rc" -eq 0 ]; then
        echo "[PASS] $c"
    else
        echo "[FAIL] $c（详见 $log）"
        failed=$((failed + 1))
    fi
done

echo
echo "失败题目数: $failed / ${#challenges[@]}"
exit "$failed"
