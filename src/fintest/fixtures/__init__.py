"""Pytest fixtures for FinTest-Core."""

import pytest

from ..security.keys import KeyManager, KeyConfig
from ..security.crypto import get_crypto_provider


@pytest.fixture(scope="session")
def fintest_keys():
    """从环境变量加载密钥配置。"""
    return KeyManager.from_env()


@pytest.fixture(scope="session")
def fintest_signer(fintest_keys):
    """提供配置好的加密提供者实例。"""
    return get_crypto_provider(fintest_keys.sign_type)
