#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 ret2shellcode 的第二个 PT_LOAD（.data/.bss）标志改为 RWE。

原题依赖“可读页可执行”的旧内核行为（READ_IMPLIES_EXEC），现代内核不再
这样处理，直接跳到 buf2 会触发 NX。为保持原题的利用路径（ret 到 buf2），
这里只修改本地副本的段权限，不改代码和地址。脚本可重复执行。
"""
import struct
import sys

PF_X = 0x1
PT_LOAD = 0x1


def main(path):
    data = bytearray(open(path, "rb").read())
    if data[:4] != b"\x7fELF" or data[4] != 1:
        raise SystemExit("只处理 32 位 ELF")
    phoff = struct.unpack_from("<I", data, 0x1C)[0]
    phentsize = struct.unpack_from("<H", data, 0x2A)[0]
    phnum = struct.unpack_from("<H", data, 0x2C)[0]
    changed = []
    for i in range(phnum):
        base = phoff + i * phentsize
        p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = \
            struct.unpack_from("<IIIIIIII", data, base)
        if p_type == PT_LOAD and not (p_flags & PF_X):
            struct.pack_into("<I", data, base + 24, p_flags | PF_X)
            changed.append(hex(p_vaddr))
    if not changed:
        print("无需修改（第二个 LOAD 已是可执行）")
        return 0
    open(path, "wb").write(data)
    print("已将以下 PT_LOAD 置为 RWE:", ", ".join(changed))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "challenges/ret2shellcode/bin/ret2shellcode"))
