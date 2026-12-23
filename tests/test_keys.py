"""测试密钥管理模块。"""

import os

import pytest

from fintest.security.keys import KeyConfig, KeyManager


class TestKeyConfig:
    """测试 KeyConfig。"""

    def test_default_values(self):
        config = KeyConfig()
        assert config.sign_type == "RSA"
        assert config.encrypt_type == "AES"
        assert config.private_key is None
        assert config.public_key is None

    def test_load_private_key_from_string(self):
        config = KeyConfig(private_key="-----BEGIN PRIVATE KEY-----\nMIIBAg==\n-----END PRIVATE KEY-----")
        assert config.load_private_key() == "-----BEGIN PRIVATE KEY-----\nMIIBAg==\n-----END PRIVATE KEY-----"

    def test_load_private_key_none(self):
        config = KeyConfig()
        assert config.load_private_key() is None

    def test_load_public_key_from_string(self):
        config = KeyConfig(public_key="-----BEGIN PUBLIC KEY-----\nMFkw==\n-----END PUBLIC KEY-----")
        assert config.load_public_key() == "-----BEGIN PUBLIC KEY-----\nMFkw==\n-----END PUBLIC KEY-----"

    def test_load_secret_key_from_string(self):
        config = KeyConfig(secret_key="dGVzdGtleQ==")
        assert config.load_secret_key() == "dGVzdGtleQ=="


class TestKeyManager:
    """测试 KeyManager。"""

    def test_from_env_defaults(self):
        """默认环境变量应该返回默认值。"""
        config = KeyManager.from_env()
        assert config.sign_type == "RSA"
        assert config.encrypt_type == "AES"

    def test_from_env_custom(self, monkeypatch):
        """自定义环境变量。"""
        monkeypatch.setenv("FINTEST_SIGN_TYPE", "SM2")
        monkeypatch.setenv("FINTEST_ENCRYPT_TYPE", "SM4")
        monkeypatch.setenv("FINTEST_SECRET_KEY", "dGVzdA==")
        config = KeyManager.from_env()
        assert config.sign_type == "SM2"
        assert config.encrypt_type == "SM4"
        assert config.secret_key == "dGVzdA=="

    def test_from_dict(self):
        config = KeyManager.from_dict({
            "sign_type": "SM2",
            "private_key": "test_key",
        })
        assert config.sign_type == "SM2"
        assert config.private_key == "test_key"

    def test_from_dict_defaults(self):
        config = KeyManager.from_dict({})
        assert config.sign_type == "RSA"
        assert config.private_key is None
