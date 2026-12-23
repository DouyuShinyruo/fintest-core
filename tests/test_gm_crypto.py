"""测试国密加密模块 (SM2/SM3/SM4)。"""

import pytest

# gmssl 可能未安装，跳过测试
gmssl = pytest.importorskip("gmssl")

from fintest.security.crypto import get_crypto_provider
from fintest.security.gm_crypto import (
    SMCryptoProvider,
    generate_test_sm2_keypair,
    generate_test_sm4_key,
)


class TestSM2Provider:
    """测试 SM2 签名和验签。"""

    def setup_method(self):
        self.privkey, self.pubkey = generate_test_sm2_keypair()
        self.provider = SMCryptoProvider()

    def test_sm2_sign_returns_base64(self):
        signature = self.provider.sign(b"hello", self.privkey)
        assert isinstance(signature, str)
        import base64
        base64.b64decode(signature)

    def test_sm2_sign_verify_roundtrip(self):
        data = b"test data for SM2 signing"
        signature = self.provider.sign(data, self.privkey)
        assert self.provider.verify(data, signature, self.pubkey) is True

    def test_sm2_verify_wrong_data(self):
        signature = self.provider.sign(b"original", self.privkey)
        assert self.provider.verify(b"tampered", signature, self.pubkey) is False

    def test_sm2_verify_wrong_key(self):
        other_priv, other_pub = generate_test_sm2_keypair()
        signature = self.provider.sign(b"data", self.privkey)
        assert self.provider.verify(b"data", signature, other_pub) is False

    def test_sm2_sign_unicode(self):
        data = "国密测试数据".encode("utf-8")
        signature = self.provider.sign(data, self.privkey)
        assert self.provider.verify(data, signature, self.pubkey) is True


class TestSM4Provider:
    """测试 SM4 加密和解密。"""

    def setup_method(self):
        self.key = generate_test_sm4_key()
        self.provider = SMCryptoProvider()

    def test_sm4_encrypt_decrypt_roundtrip(self):
        plaintext = b"secret financial data"
        ciphertext = self.provider.encrypt(plaintext, self.key)
        decrypted = self.provider.decrypt(ciphertext, self.key)
        assert decrypted == plaintext

    def test_sm4_ciphertext_differs(self):
        ct1 = self.provider.encrypt(b"same data", self.key)
        ct2 = self.provider.encrypt(b"same data", self.key)
        assert ct1 != ct2

    def test_sm4_decrypt_wrong_key(self):
        """用错误的密钥解密，不能得到原文。

        CBC 模式没有完整性校验，密钥错了只会解出一段随机数据，去填充检查有大约
        1/16 的概率恰好通过而不报错。所以这里不断言「一定抛异常」，只断言「解不出原文」。
        """
        ciphertext = self.provider.encrypt(b"secret", self.key)
        for _ in range(8):
            try:
                plaintext = self.provider.decrypt(ciphertext, generate_test_sm4_key())
            except Exception:
                # 去填充检查失败，是这条路径上最常见的失败方式
                continue
            assert plaintext != b"secret"

    def test_sm4_empty_data(self):
        ciphertext = self.provider.encrypt(b"", self.key)
        assert self.provider.decrypt(ciphertext, self.key) == b""

    def test_sm4_ciphertext_format(self):
        ciphertext = self.provider.encrypt(b"test", self.key)
        assert len(ciphertext) > 16  # IV + data


class TestSM3Hash:
    """测试 SM3 哈希。"""

    def setup_method(self):
        self.provider = SMCryptoProvider()

    def test_sm3_deterministic(self):
        h1 = self.provider.hash(b"hello")
        h2 = self.provider.hash(b"hello")
        assert h1 == h2

    def test_sm3_different_inputs(self):
        h1 = self.provider.hash(b"hello")
        h2 = self.provider.hash(b"world")
        assert h1 != h2

    def test_sm3_hex_format(self):
        h = self.provider.hash(b"test")
        assert len(h) == 64  # SM3 = 32 bytes = 64 hex chars
        int(h, 16)


class TestGetCryptoProviderSM2:
    """测试工厂函数支持 SM2。"""

    def test_sm2_provider(self):
        provider = get_crypto_provider("SM2")
        assert isinstance(provider, SMCryptoProvider)

    def test_sm2_case_insensitive(self):
        provider = get_crypto_provider("sm2")
        assert isinstance(provider, SMCryptoProvider)
