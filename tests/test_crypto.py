"""测试国际标准加密模块 (RSA/AES/SHA256)。"""

import pytest
from fintest.security.crypto import (
    RSACryptoProvider,
    generate_test_keypair,
    generate_test_aes_key,
    get_crypto_provider,
    generate_nonce,
    add_timestamp_nonce,
    verify_timestamp,
    build_sign_content,
)


PRIVATE_KEY, PUBLIC_KEY = generate_test_keypair()
AES_KEY = generate_test_aes_key()
PROVIDER = RSACryptoProvider()


class TestRSAProvider:
    """测试 RSA 签名和验签。"""

    def test_sign_returns_base64(self):
        signature = PROVIDER.sign(b"hello", PRIVATE_KEY)
        assert isinstance(signature, str)
        # Base64 编码的签名应该能解码
        import base64
        base64.b64decode(signature)

    def test_sign_verify_roundtrip(self):
        data = b"test data for signing"
        signature = PROVIDER.sign(data, PRIVATE_KEY)
        assert PROVIDER.verify(data, signature, PUBLIC_KEY) is True

    def test_verify_wrong_data(self):
        signature = PROVIDER.sign(b"original", PRIVATE_KEY)
        assert PROVIDER.verify(b"tampered", signature, PUBLIC_KEY) is False

    def test_verify_wrong_key(self):
        other_priv, other_pub = generate_test_keypair()
        signature = PROVIDER.sign(b"data", PRIVATE_KEY)
        assert PROVIDER.verify(b"data", signature, other_pub) is False

    def test_sign_empty_data(self):
        signature = PROVIDER.sign(b"", PRIVATE_KEY)
        assert PROVIDER.verify(b"", signature, PUBLIC_KEY) is True

    def test_sign_unicode_data(self):
        data = "中文测试数据".encode("utf-8")
        signature = PROVIDER.sign(data, PRIVATE_KEY)
        assert PROVIDER.verify(data, signature, PUBLIC_KEY) is True


class TestAESProvider:
    """测试 AES 加密和解密。"""

    def test_encrypt_decrypt_roundtrip(self):
        plaintext = b"secret financial data"
        ciphertext = PROVIDER.encrypt(plaintext, AES_KEY)
        decrypted = PROVIDER.decrypt(ciphertext, AES_KEY)
        assert decrypted == plaintext

    def test_ciphertext_differs_each_time(self):
        plaintext = b"same data"
        ct1 = PROVIDER.encrypt(plaintext, AES_KEY)
        ct2 = PROVIDER.encrypt(plaintext, AES_KEY)
        assert ct1 != ct2  # 不同 IV

    def test_decrypt_wrong_key_fails(self):
        """用错误的密钥解密，不能得到原文。

        CBC 模式没有完整性校验，密钥错了只会解出一段随机数据，去填充检查偶尔会
        恰好通过而不报错。所以这里不断言「一定抛异常」，只断言「解不出原文」。
        """
        ciphertext = PROVIDER.encrypt(b"secret", AES_KEY)
        for _ in range(8):
            try:
                plaintext = PROVIDER.decrypt(ciphertext, generate_test_aes_key())
            except Exception:
                # 去填充检查失败，是这条路径上最常见的失败方式
                continue
            assert plaintext != b"secret"

    def test_encrypt_empty_data(self):
        ciphertext = PROVIDER.encrypt(b"", AES_KEY)
        assert PROVIDER.decrypt(ciphertext, AES_KEY) == b""

    def test_encrypt_large_data(self):
        plaintext = b"A" * 10000
        ciphertext = PROVIDER.encrypt(plaintext, AES_KEY)
        assert PROVIDER.decrypt(ciphertext, AES_KEY) == plaintext

    def test_ciphertext_format_iv_plus_data(self):
        """密文格式：前 16 字节是 IV，其余是密文。"""
        ciphertext = PROVIDER.encrypt(b"test", AES_KEY)
        assert len(ciphertext) > 16  # 至少 IV + 一个块


class TestSHA256Hash:
    """测试 SHA256 哈希。"""

    def test_hash_deterministic(self):
        h1 = PROVIDER.hash(b"hello")
        h2 = PROVIDER.hash(b"hello")
        assert h1 == h2

    def test_hash_different_inputs(self):
        h1 = PROVIDER.hash(b"hello")
        h2 = PROVIDER.hash(b"world")
        assert h1 != h2

    def test_hash_hex_format(self):
        h = PROVIDER.hash(b"test")
        assert len(h) == 64  # SHA256 = 32 bytes = 64 hex chars
        int(h, 16)  # Should be valid hex


class TestGetCryptoProvider:
    """测试工厂函数。"""

    def test_rsa_provider(self):
        provider = get_crypto_provider("RSA")
        assert isinstance(provider, RSACryptoProvider)

    def test_rsa_case_insensitive(self):
        provider = get_crypto_provider("rsa")
        assert isinstance(provider, RSACryptoProvider)

    def test_unsupported_type(self):
        with pytest.raises(ValueError):
            get_crypto_provider("unsupported")


class TestAntiReplay:
    """测试防重放机制。"""

    def test_generate_nonce_unique(self):
        n1 = generate_nonce()
        n2 = generate_nonce()
        assert n1 != n2
        assert len(n1) == 32  # UUID4 hex

    def test_add_timestamp_nonce(self):
        payload = {"amount": "100.50"}
        result = add_timestamp_nonce(payload)
        assert "timestamp" in result
        assert "nonce" in result
        assert result["amount"] == "100.50"
        assert isinstance(int(result["timestamp"]), int)

    def test_add_timestamp_nonce_custom_keys(self):
        payload = {"data": "test"}
        result = add_timestamp_nonce(payload, timestamp_key="ts", nonce_key="n")
        assert "ts" in result
        assert "n" in result
        assert "timestamp" not in result

    def test_verify_timestamp_valid(self):
        import time
        payload = {"timestamp": str(int(time.time()))}
        assert verify_timestamp(payload) is True

    def test_verify_timestamp_expired(self):
        payload = {"timestamp": str(int(0))}  # 1970
        assert verify_timestamp(payload) is False

    def test_verify_timestamp_missing(self):
        assert verify_timestamp({}) is False

    def test_verify_timestamp_custom_max_age(self):
        import time
        payload = {"timestamp": str(int(time.time()) - 100)}
        assert verify_timestamp(payload, max_age=200) is True
        assert verify_timestamp(payload, max_age=50) is False


class TestBuildSignContent:
    """测试签名原文构建。"""

    def test_sorted_keys(self):
        payload = {"b": "2", "a": "1", "c": "3"}
        content = build_sign_content(payload, exclude_keys=[])
        assert content == "a=1&b=2&c=3"

    def test_exclude_sign_field(self):
        payload = {"amount": "100", "timestamp": "123", "sign": "abc123"}
        content = build_sign_content(payload)
        assert "sign" not in content
        assert "amount=100" in content
        assert "timestamp=123" in content

    def test_empty_payload(self):
        content = build_sign_content({}, exclude_keys=[])
        assert content == ""
