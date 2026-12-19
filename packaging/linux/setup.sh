#!/bin/sh
# 从源码运行只供人类操作的交互式安装向导。
set -eu
source_dir=$(CDPATH= cd -- "$(dirname -- "$0")/../../src" && pwd)
exec /usr/bin/python3 -I -B -c '
import sys
sys.path.insert(0, sys.argv.pop(1))
from drcom_guard.cli import main
sys.exit(main(["setup", *sys.argv[1:]]))
' "$source_dir" "$@"
