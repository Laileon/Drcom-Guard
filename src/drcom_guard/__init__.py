"""提供 drcom-guard 的 Python 包入口。"""

import sys

if sys.version_info < (3, 10):
    raise SystemExit("drcom-guard: 需要 Python 3.10 或更新版本。请升级后重试。 / Python 3.10 or later is required. Upgrade Python and retry.")

__version__ = "0.1.0"
