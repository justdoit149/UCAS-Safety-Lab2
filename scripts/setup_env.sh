#!/usr/bin/env bash
# 在 Ubuntu 22.04（WSL2）中安装实验 2A 所需环境。可重复执行。
set -euo pipefail

echo "==> 更新软件源"
sudo apt-get update

echo "==> 安装 64 位 + 32 位编译与调试工具"
sudo dpkg --add-architecture i386
sudo apt-get update
sudo apt-get install -y \
    build-essential gcc-multilib gdb \
    libc6:i386 libc6-dev-i386 libstdc++6:i386 \
    python3 python3-pip python3-dev \
    git binutils file patchelf ruby-full

echo "==> 安装 pwntools 与 ROPgadget"
python3 -m pip install --upgrade pip
python3 -m pip install --upgrade pwntools ropgadget

echo "==> 安装 pwndbg（失败不影响实验，gefit 可替代）"
if [ ! -d "$HOME/pwndbg" ]; then
    git clone --depth 1 https://github.com/pwndbg/pwndbg.git "$HOME/pwndbg" || true
fi
if [ -d "$HOME/pwndbg" ]; then
    (cd "$HOME/pwndbg" && ./setup.sh || true)
fi

echo "==> 验证"
python3 - <<'EOF'
import pwn
print("pwntools", pwn.__version__ if hasattr(pwn, "__version__") else "ok")
EOF
echo "setup_env.sh 完成"
