"""测试基础安装（不带 crypto 扩展）也能正常导入和使用。

cryptography 是可选依赖，README 承诺 `pip install fintest-core` 就能用精度断言和脱敏，
所以 import fintest 不能在顶层无条件导入 cryptography。
"""

import os
import subprocess
import sys

from fintest.security import crypto

# 在子进程里模拟「没有安装 cryptography」
SCRIPT = '''
import sys

sys.modules["cryptography"] = None

import fintest
from fintest import assert_money_equal
from fintest.security import mask_data

# 基础功能可用
assert_money_equal(0.1 + 0.2, "0.3", tolerance=0.0001)
assert mask_data("Card: 6222021234567890") == "Card: 622202******7890"

# 用到 RSA/AES 时给出明确的安装提示，而不是莫名的 ModuleNotFoundError
for call in (
    lambda: fintest.get_crypto_provider("RSA").sign(b"data", "not-a-key"),
    lambda: fintest.get_crypto_provider("RSA").verify(b"data", "sig", "not-a-key"),
    lambda: fintest.get_crypto_provider("RSA").encrypt(b"data", "bm90LWFuLWFuLWtleQ=="),
    lambda: fintest.get_crypto_provider("RSA").decrypt(b"data", "bm90LWFuLWFuLWtleQ=="),
    lambda: fintest.security.crypto.generate_test_keypair(),
):
    try:
        call()
    except ImportError as e:
        assert "fintest-core[crypto]" in str(e), e
    else:
        raise SystemExit("expected ImportError")

# pytest 加载插件也不需要 cryptography。
# 包已安装时，插件会通过 pytest11 入口点自动注册为 fintest-core，这时再传 -p fintest.plugin
# 会因为同一个模块换个名字重复注册而报错；所以只在没装包的情况下显式加载。
import pytest
from importlib.metadata import entry_points

try:
    installed = any(ep.name == "fintest-core" for ep in entry_points(group="pytest11"))
except TypeError:  # Python 3.9 只有字典形式的接口
    installed = any(ep.name == "fintest-core" for ep in entry_points()["pytest11"])

args = ["--help"] if installed else ["--help", "-p", "fintest.plugin"]
assert pytest.main(args) == 0
'''


def _src_root() -> str:
    """src/ 目录：crypto.py 位于 src/fintest/security/crypto.py。"""
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(crypto.__file__))))


def test_base_install_works_without_cryptography():
    env = dict(os.environ)
    env["PYTHONPATH"] = _src_root() + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.run(
        [sys.executable, "-c", SCRIPT],
        env=env,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
