"""让系统 Python 优先使用随 MoonSage 安装的私有依赖。"""

import sys
from pathlib import Path


PYDEPS_DIR = Path("/opt/server-kit/pydeps")


def activate(directory: Path = PYDEPS_DIR) -> bool:
    if not directory.is_dir():
        return False
    path = str(directory)
    if path in sys.path:
        sys.path.remove(path)
    sys.path.insert(0, path)
    return True


activate()
