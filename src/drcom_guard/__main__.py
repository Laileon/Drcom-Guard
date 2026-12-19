"""将 python -m drcom_guard 转交给命令行入口。"""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
