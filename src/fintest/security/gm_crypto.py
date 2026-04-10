"""
国密算法实现。

SM2 签名/验签 + SM4 加解密 + SM3 哈希。
基于 gmssl 库。
"""

import base64
import os
import secrets

from .crypto import CryptoProvider


class SMCryptoProvider(CryptoProvider):
    """国密 SM2/SM3/SM4 实现。

    - 签名/验签: SM2
    - 加密/解密: SM4-CBC
    - 哈希: SM3
    """

    def sign(self, data: bytes, private_key_pem: str) -> str:
        from gmssl.sm2 import CryptSM2

        privkey_hex = self._pem_to_hex(private_key_pem)
        crypt = CryptSM2(public_key="", private_key=privkey_hex)
        signature_hex = crypt.sign(data, privkey_hex)
        return base64.b64encode(bytes.fromhex(signature_hex)).decode("utf-8")

    def verify(self, data: bytes, signature_b64: str, public_key_pem: str) -> bool:
        try:
            from gmssl.sm2 import CryptSM2

            pubkey_hex = self._pem_to_hex(public_key_pem)
            crypt = CryptSM2(public_key=pubkey_hex, private_key="")
            signature_hex = bytes.fromhex(base64.b64decode(signature_b64).hex())
            # gmssl verify expects the original sign output (hex string or bytes)
            signature_hex_str = base64.b64decode(signature_b64).hex()
            return crypt.verify(signature_hex_str, data)
        except Exception:
            return False

    def encrypt(self, plaintext: bytes, key_b64: str) -> bytes:
        """SM4-CBC 加密。

        输出格式: IV(16字节) + 密文
        """
        from gmssl.sm4 import CryptSM4, SM4_ENCRYPT
        from gmssl.func import pkcs7_padding

        key = base64.b64decode(key_b64)
        iv = os.urandom(16)

        crypt_sm4 = CryptSM4()
        crypt_sm4.set_key(key, SM4_ENCRYPT)

        padded = pkcs7_padding(list(plaintext))
        ciphertext = crypt_sm4.crypt_cbc(iv, padded)
        return iv + ciphertext

    def decrypt(self, ciphertext: bytes, key_b64: str) -> bytes:
        """SM4-CBC 解密。"""
        from gmssl.sm4 import CryptSM4, SM4_DECRYPT
        from gmssl.func import pkcs7_unpadding

        key = base64.b64decode(key_b64)
        iv = ciphertext[:16]
        actual_ciphertext = ciphertext[16:]

        crypt_sm4 = CryptSM4()
        crypt_sm4.set_key(key, SM4_DECRYPT)

        padded = crypt_sm4.crypt_cbc(iv, actual_ciphertext)
        return bytes(pkcs7_unpadding(padded))

    def hash(self, data: bytes) -> str:
        from gmssl import sm3

        return sm3.sm3_hash(list(data))

    @staticmethod
    def _pem_to_hex(pem: str) -> str:
        """将 PEM 格式密钥转换为 hex 字符串。"""
        lines = pem.strip().split("\n")
        b64_content = "".join(
            line.strip() for line in lines
            if not line.startswith("-----")
        )
        return base64.b64decode(b64_content).hex()


def generate_test_sm2_keypair() -> tuple[str, str]:
    """生成 SM2 测试密钥对。

    Returns:
        (private_key_pem, public_key_pem)
    """
    from gmssl.sm2 import CryptSM2, default_ecc_table

    privkey_hex = secrets.token_hex(32)

    crypt = CryptSM2(public_key="", private_key=privkey_hex)
    g = default_ecc_table["g"]
    pubkey_hex = crypt._kg(int(privkey_hex, 16), g)

    privkey_pem = _hex_to_pem(privkey_hex, "SM2 PRIVATE KEY")
    pubkey_pem = _hex_to_pem(pubkey_hex, "PUBLIC KEY")

    return privkey_pem, pubkey_pem


def generate_test_sm4_key() -> str:
    """生成 SM4 测试密钥（Base64 编码）。"""
    key = os.urandom(16)
    return base64.b64encode(key).decode("utf-8")


def _hex_to_pem(hex_str: str, label: str) -> str:
    """将 hex 字符串转为 PEM 格式。"""
    b64 = base64.b64encode(bytes.fromhex(hex_str)).decode("utf-8")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + "\n-----END {label}-----\n"
