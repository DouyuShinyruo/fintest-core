"""
FinTest-Core — 让金融自动化测试更安全、更精准、更合规。

基于 Pytest 的金融领域测试增强插件库。
"""

__version__ = "0.1.0"

from .assertions.money import assert_money_equal

__all__ = ["assert_money_equal"]
