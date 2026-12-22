"""
加密抽象层 + 国际标准实现。

定义统一的 CryptoProvider 接口，实现 RSA/AES/SHA256。
基于 cryptography 库。
"""

import abc
import base64
import hashlib
import os
import time
import uuid
from typing import Optional

# cryptography 属于可选的 crypto 扩展，基础安装（精度断言 + 脱敏）不依赖它，
# 所以这里不能在模块顶层无条件导入，否则 import fintest 就会失败。
try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import padding as sym_padding

    _CRYPTOGRAPHY_AVAILABLE = True
except ImportError:
    _CRYPTOGRAPHY_AVAILABLE = False


def _require_cryptography() -> None:
    """RSA/AES 功能依赖 cryptography；未安装时给出明确的安装提示。"""
    if not _CRYPTOGRAPHY_AVAILABLE:
        raise ImportError(
            "RSA/AES 需要 cryptography，请安装 crypto 扩展：pip install fintest-core[crypto]"
        )


class CryptoProvider(abc.ABC):
    """加密提供者抽象接口。

    所有加密算法实现此接口，确保统一调用方式。
    """

    @abc.abstractmethod
    def sign(self, data: bytes, private_key_pem: str) -> str:
        """签名。

        Args:
            data: 待签名数据
            private_key_pem: PEM 格式私钥

        Returns:
            Base64 编码的签名字符串
        """

    @abc.abstractmethod
    def verify(self, data: bytes, signature_b64: str, public_key_pem: str) -> bool:
        """验签。

        Args:
            data: 原始数据
            signature_b64: Base64 编码的签名
            public_key_pem: PEM 格式公钥

        Returns:
            验签是否通过
        """

    @abc.abstractmethod
    def encrypt(self, plaintext: bytes, key: str) -> bytes:
        """加密。

        Args:
            plaintext: 明文
            key: 加密密钥（格式因实现而异）

        Returns:
            密文（格式因实现而异）
        """

    @abc.abstractmethod
    def decrypt(self, ciphertext: bytes, key: str) -> bytes:
        """解密。

        Args:
            ciphertext: 密文
            key: 解密密钥

        Returns:
            明文
        """

    @abc.abstractmethod
    def hash(self, data: bytes) -> str:
        """哈希摘要。

        Args:
            data: 原始数据

        Returns:
            十六进制摘要字符串
        """


def _load_private_key(pem: str):
    """加载 PEM 格式私钥。"""
    _require_cryptography()
    return serialization.load_pem_private_key(pem.encode("utf-8"), password=None)


def _load_public_key(pem: str):
    """加载 PEM 格式公钥。"""
    _require_cryptography()
    return serialization.load_pem_public_key(pem.encode("utf-8"))


class RSACryptoProvider(CryptoProvider):
    """RSA 签名/验签 + AES 加解密 + SHA256 哈希。

    基于 cryptography 库实现国际标准。
    """

    def sign(self, data: bytes, private_key_pem: str) -> str:
        private_key = _load_private_key(private_key_pem)
        signature = private_key.sign(
            data,
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        return base64.b64encode(signature).decode("utf-8")

    def verify(self, data: bytes, signature_b64: str, public_key_pem: str) -> bool:
        # 放在 try 之外：缺依赖不应该被下面的 except Exception 吞成「验签失败」
        _require_cryptography()
        try:
            public_key = _load_public_key(public_key_pem)
            signature = base64.b64decode(signature_b64)
            public_key.verify(
                signature,
                data,
                padding.PKCS1v15(),
                hashes.SHA256(),
            )
            return True
        except Exception:
            return False

    def encrypt(self, plaintext: bytes, key_b64: str) -> bytes:
        """AES-CBC 加密。

        key_b64: Base64 编码的 16/24/32 字节密钥。
        输出格式: IV(16字节) + 密文
        """
        _require_cryptography()
        key = base64.b64decode(key_b64)
        iv = os.urandom(16)
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        encryptor = cipher.encryptor()

        # PKCS7 填充
        padder = sym_padding.PKCS7(128).padder()
        padded = padder.update(plaintext) + padder.finalize()

        ciphertext = encryptor.update(padded) + encryptor.finalize()
        return iv + ciphertext

    def decrypt(self, ciphertext: bytes, key_b64: str) -> bytes:
        """AES-CBC 解密。

        输入格式: IV(16字节) + 密文
        """
        _require_cryptography()
        key = base64.b64decode(key_b64)
        iv = ciphertext[:16]
        actual_ciphertext = ciphertext[16:]

        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        decryptor = cipher.decryptor()

        padded = decryptor.update(actual_ciphertext) + decryptor.finalize()

        # PKCS7 去填充
        unpadder = sym_padding.PKCS7(128).unpadder()
        return unpadder.update(padded) + unpadder.finalize()

    def hash(self, data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()


def generate_test_keypair() -> tuple[str, str]:
    """生成 RSA 测试密钥对。

    Returns:
        (private_key_pem, public_key_pem)
    """
    _require_cryptography()
    from cryptography.hazmat.primitives.asymmetric import rsa

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    return private_pem, public_pem


def generate_test_aes_key() -> str:
    """生成 AES 测试密钥（Base64 编码）。

    Returns:
        Base64 编码的 32 字节 AES 密钥
    """
    key = os.urandom(32)
    return base64.b64encode(key).decode("utf-8")


def get_crypto_provider(sign_type: str = "RSA") -> CryptoProvider:
    """工厂函数：根据签名类型返回对应的加密提供者。

    Args:
        sign_type: "RSA" 或 "SM2"

    Returns:
        对应的 CryptoProvider 实例
    """
    if sign_type.upper() == "RSA":
        return RSACryptoProvider()
    elif sign_type.upper() == "SM2":
        from .gm_crypto import SMCryptoProvider
        return SMCryptoProvider()
    else:
        raise ValueError(
            f"Unsupported sign type: {sign_type}. Supported: RSA, SM2"
        )


# === 防重放辅助函数 ===

def generate_nonce() -> str:
    """生成随机 Nonce (UUID4)。"""
    return uuid.uuid4().hex


def add_timestamp_nonce(
    payload: dict,
    timestamp_key: str = "timestamp",
    nonce_key: str = "nonce",
) -> dict:
    """给 payload 添加时间戳和 Nonce 字段。"""
    result = dict(payload)
    result[timestamp_key] = str(int(time.time()))
    result[nonce_key] = generate_nonce()
    return result


def verify_timestamp(
    payload: dict,
    timestamp_key: str = "timestamp",
    max_age: int = 300,
) -> bool:
    """验证时间戳是否在允许范围内。

    Args:
        payload: 包含时间戳的字典
        timestamp_key: 时间戳字段名
        max_age: 最大允许时间差（秒），默认 5 分钟

    Returns:
        时间戳是否有效
    """
    ts_str = payload.get(timestamp_key)
    if not ts_str:
        return False
    try:
        ts = int(ts_str)
    except (ValueError, TypeError):
        return False
    return abs(time.time() - ts) <= max_age


def build_sign_content(
    payload: dict,
    exclude_keys: Optional[list] = None,
) -> str:
    """构建签名原文。

    按 key 字典序排列，拼接 value（排除指定字段）。

    Args:
        payload: 原始数据字典
        exclude_keys: 需要排除的字段列表，默认排除 "sign"

    Returns:
        签名原文字符串
    """
    if exclude_keys is None:
        exclude_keys = ["sign"]

    sorted_keys = sorted(k for k in payload.keys() if k not in exclude_keys)
    return "&".join(f"{k}={payload[k]}" for k in sorted_keys)
