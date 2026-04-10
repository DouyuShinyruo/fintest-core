"""测试 @fin_request 装饰器。"""

import pytest
from fintest.decorators import fin_request
from fintest.security.keys import KeyConfig
from fintest.security.crypto import generate_test_keypair, generate_test_aes_key


PRIVATE_KEY, PUBLIC_KEY = generate_test_keypair()
AES_KEY = generate_test_aes_key()

TEST_KEY_CONFIG = KeyConfig(
    sign_type="RSA",
    encrypt_type="AES",
    private_key=PRIVATE_KEY,
    public_key=PUBLIC_KEY,
    secret_key=AES_KEY,
)


class TestFinRequestBasic:
    """测试装饰器基本功能。"""

    def test_no_payload_passthrough(self):
        """没有 payload 时直接执行原函数。"""
        @fin_request(key_config=TEST_KEY_CONFIG)
        def test_func():
            return "hello"

        result = test_func()
        assert result == "hello"

    def test_preserves_function_name(self):
        @fin_request(key_config=TEST_KEY_CONFIG)
        def my_test_func():
            pass

        assert my_test_func.__name__ == "my_test_func"


class TestFinRequestAntiReplay:
    """测试防重放功能。"""

    def test_adds_timestamp_and_nonce(self):
        @fin_request(sign_type="RSA", encrypt=False, anti_replay=True, key_config=TEST_KEY_CONFIG)
        def test_func(payload):
            return payload

        result = test_func(payload={"amount": "100.50"})
        assert "timestamp" in result
        assert "nonce" in result
        assert result["amount"] == "100.50"

    def test_no_anti_replay(self):
        @fin_request(sign_type="RSA", encrypt=False, anti_replay=False, key_config=TEST_KEY_CONFIG)
        def test_func(payload):
            return payload

        result = test_func(payload={"amount": "100.50"})
        assert "timestamp" not in result
        assert "nonce" not in result


class TestFinRequestSign:
    """测试签名功能。"""

    def test_signs_payload(self):
        @fin_request(sign_type="RSA", encrypt=False, anti_replay=False, key_config=TEST_KEY_CONFIG)
        def test_func(payload):
            return payload

        result = test_func(payload={"amount": "100.50"})
        assert "sign" in result
        assert isinstance(result["sign"], str)

    def test_signature_verifiable(self):
        from fintest.security.crypto import RSACryptoProvider, build_sign_content

        provider = RSACryptoProvider()

        @fin_request(sign_type="RSA", encrypt=False, anti_replay=False, key_config=TEST_KEY_CONFIG)
        def test_func(payload):
            return payload

        result = test_func(payload={"amount": "100.50", "user": "test"})
        sign_content = build_sign_content(result)
        assert provider.verify(sign_content.encode("utf-8"), result["sign"], PUBLIC_KEY)


class TestFinRequestEncrypt:
    """测试加密功能。"""

    def test_encrypts_payload(self):
        @fin_request(sign_type="RSA", encrypt=True, anti_replay=False, key_config=TEST_KEY_CONFIG)
        def test_func(payload):
            return payload

        result = test_func(payload={"amount": "100.50"})
        # 加密后的值应该是 hex 字符串
        assert isinstance(result["amount"], str)
        # 原始值已被加密，不等于 "100.50"
        assert result["amount"] != "100.50"

    def test_no_key_no_encrypt(self):
        """没有密钥时不加密。"""
        config = KeyConfig(sign_type="RSA")
        @fin_request(sign_type="RSA", encrypt=True, anti_replay=False, key_config=config)
        def test_func(payload):
            return payload

        result = test_func(payload={"amount": "100.50"})
        assert result["amount"] == "100.50"


class TestFinRequestCombined:
    """测试组合功能。"""

    def test_sign_and_anti_replay(self):
        @fin_request(sign_type="RSA", encrypt=False, anti_replay=True, key_config=TEST_KEY_CONFIG)
        def test_func(payload):
            return payload

        result = test_func(payload={"amount": "100.50"})
        assert "sign" in result
        assert "timestamp" in result
        assert "nonce" in result
        # sign 字段不应参与签名计算
        assert "sign=sign" not in result["sign"]

    def test_full_pipeline(self):
        """完整流程：防重放 + 签名 + 加密。"""
        @fin_request(sign_type="RSA", encrypt=True, anti_replay=True, key_config=TEST_KEY_CONFIG)
        def test_func(payload):
            return payload

        result = test_func(payload={"amount": "100.50", "account": "6222021234567890"})
        assert "sign" in result
        assert "timestamp" in result
        assert "nonce" in result
        # 字段已被加密
        assert isinstance(result["amount"], str)


class TestFinRequestWithKwargs:
    """测试装饰器与不同 kwargs 形式。"""

    def test_json_kwarg(self):
        @fin_request(sign_type="RSA", encrypt=False, anti_replay=True, key_config=TEST_KEY_CONFIG)
        def test_func(json=None):
            return json

        result = test_func(json={"data": "test"})
        assert "timestamp" in result

    def test_data_kwarg(self):
        @fin_request(sign_type="RSA", encrypt=False, anti_replay=True, key_config=TEST_KEY_CONFIG)
        def test_func(data=None):
            return data

        result = test_func(data={"key": "value"})
        assert "timestamp" in result
