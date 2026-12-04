#!/usr/bin/env bash
# 保存静态分析产物到 logs/：反汇编、ELF 头/段表、gadget 列表。
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOGS="$ROOT/logs"
mkdir -p "$LOGS"

pairs=(
    "ret2text:ret2text"
    "ret2shellcode:ret2shellcode"
    "ret2syscall:rop"
    "ret2libc1:ret2libc1"
    "ret2libc2:ret2libc2"
    "ret2libc3:ret2libc3"
    "ctfwiki_ret2csu:level5"
)

for pair in "${pairs[@]}"; do
    name="${pair%%:*}"
    bin="${pair##*:}"
    objdump -d -M intel "$ROOT/challenges/$name/bin/$bin" > "$LOGS/disasm_$name.txt"
    readelf -hSW "$ROOT/challenges/$name/bin/$bin" > "$LOGS/elf_$name.txt"
    echo "已导出 $name"
done

ROPgadget --binary "$ROOT/challenges/ret2syscall/bin/rop" > "$LOGS/ropgadget_rop.txt"
ROPgadget --binary "$ROOT/challenges/ctfwiki_ret2csu/bin/level5" > "$LOGS/ropgadget_level5.txt"
echo "已导出 gadget 列表"
