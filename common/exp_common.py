# -*- coding: utf-8 -*-
"""实验 2A 公共辅助：路径定位、进程启动、libc 路径与 shell 自动验收。"""
import os
import time

from pwn import context, log, process

SRC_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHALLENGE_ROOT = os.path.join(SRC_ROOT, "challenges")


def challenge_path(name, *parts):
    return os.path.join(CHALLENGE_ROOT, name, *parts)


def start(challenge, binary, arch="i386", argv=None):
    """以题目目录为工作目录启动本地进程。"""
    context.clear(arch=arch, os="linux")
    context.log_level = "info"
    cwd = challenge_path(challenge)
    argv = [os.path.join(cwd, "bin", binary).encode()] + (argv or [])
    return process(argv, cwd=cwd)


def i386_libc():
    for path in ("/lib/i386-linux-gnu/libc.so.6",
                 "/usr/lib32/libc.so.6",
                 "/lib32/libc.so.6"):
        if os.path.exists(path):
            return path
    raise FileNotFoundError("找不到 32 位 libc，请安装 libc6:i386")


def x64_libc():
    for path in ("/lib/x86_64-linux-gnu/libc.so.6",
                 "/usr/lib/x86_64-linux-gnu/libc.so.6"):
        if os.path.exists(path):
            return path
    raise FileNotFoundError("找不到 64 位 libc")


def verify_shell(p, marker, timeout=5):
    """在已获得的 shell 里执行 echo marker，收到回显即判定成功。

    稍等片刻再发命令：程序用 stdio 的 gets 读输入时可能把紧随其后的
    命令一并读进用户态缓冲区，导致 /bin/sh 直接读管道时看不到它。
    """
    time.sleep(0.3)
    p.sendline(("echo " + marker).encode())
    try:
        data = p.recvuntil(marker.encode(), timeout=timeout)
        ok = marker.encode() in data
    except EOFError:
        data, ok = b"", False
    log.info("shell 回显: %r", data)
    p.close()
    return ok
