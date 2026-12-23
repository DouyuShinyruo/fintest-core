"""
FinTest-Core — 让金融自动化测试更安全、更精准、更合规。

基于 Pytest 的金融领域测试增强插件库。
"""

__version__ = "0.3.0"

from .assertions.money import assert_money_equal
from .decorators import FinTestVerificationError, ResponseCheck, fin_request
from .security.crypto import CryptoProvider, get_crypto_provider
from .security.keys import KeyConfig, KeyManager

__all__ = [
    "assert_money_equal",
    "fin_request",
    "FinTestVerificationError",
    "ResponseCheck",
    "KeyManager",
    "KeyConfig",
    "CryptoProvider",
    "get_crypto_provider",
]
