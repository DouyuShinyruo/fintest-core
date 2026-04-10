"""
密钥管理。

从环境变量或配置字典加载密钥，提供统一的密钥访问接口。
密钥通过环境变量加载，严禁硬编码。
"""

import os
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class KeyConfig:
    """密钥配置。"""

    sign_type: str = "RSA"                 # "RSA" | "SM2"
    encrypt_type: str = "AES"              # "AES" | "SM4" | None
    private_key: Optional[str] = None      # PEM 格式字符串
    public_key: Optional[str] = None       # PEM 格式字符串
    private_key_path: Optional[str] = None  # 私钥文件路径
    public_key_path: Optional[str] = None   # 公钥文件路径
    secret_key: Optional[str] = None        # 对称加密密钥（Base64 编码）
    secret_key_path: Optional[str] = None   # 对称加密密钥文件路径

    def load_private_key(self) -> Optional[str]:
        """获取私钥内容（优先从字符串，其次从文件）。"""
        if self.private_key:
            return self.private_key
        if self.private_key_path and os.path.exists(self.private_key_path):
            with open(self.private_key_path, "r", encoding="utf-8") as f:
                return f.read().strip()
        return None

    def load_public_key(self) -> Optional[str]:
        """获取公钥内容。"""
        if self.public_key:
            return self.public_key
        if self.public_key_path and os.path.exists(self.public_key_path):
            with open(self.public_key_path, "r", encoding="utf-8") as f:
                return f.read().strip()
        return None

    def load_secret_key(self) -> Optional[str]:
        """获取对称加密密钥内容。"""
        if self.secret_key:
            return self.secret_key
        if self.secret_key_path and os.path.exists(self.secret_key_path):
            with open(self.secret_key_path, "r", encoding="utf-8") as f:
                return f.read().strip()
        return None


class KeyManager:
    """密钥管理器，从环境变量加载配置。

    支持的环境变量：
        FINTEST_SIGN_TYPE        签名类型 (RSA|SM2)，默认 RSA
        FINTEST_ENCRYPT_TYPE     加密类型 (AES|SM4)，默认 AES
        FINTEST_PRIVATE_KEY      私钥 PEM 内容
        FINTEST_PUBLIC_KEY       公钥 PEM 内容
        FINTEST_PRIVATE_KEY_PATH 私钥文件路径
        FINTEST_PUBLIC_KEY_PATH  公钥文件路径
        FINTEST_SECRET_KEY       对称加密密钥 (Base64)
        FINTEST_SECRET_KEY_PATH  对称加密密钥文件路径
    """

    ENV_PREFIX = "FINTEST_"

    @classmethod
    def from_env(cls) -> KeyConfig:
        """从环境变量创建密钥配置。"""
        def _env(key: str) -> Optional[str]:
            return os.environ.get(f"{cls.ENV_PREFIX}{key}")

        return KeyConfig(
            sign_type=_env("SIGN_TYPE") or "RSA",
            encrypt_type=_env("ENCRYPT_TYPE") or "AES",
            private_key=_env("PRIVATE_KEY"),
            public_key=_env("PUBLIC_KEY"),
            private_key_path=_env("PRIVATE_KEY_PATH"),
            public_key_path=_env("PUBLIC_KEY_PATH"),
            secret_key=_env("SECRET_KEY"),
            secret_key_path=_env("SECRET_KEY_PATH"),
        )

    @classmethod
    def from_dict(cls, d: dict) -> KeyConfig:
        """从字典创建密钥配置。"""
        return KeyConfig(
            sign_type=d.get("sign_type", "RSA"),
            encrypt_type=d.get("encrypt_type", "AES"),
            private_key=d.get("private_key"),
            public_key=d.get("public_key"),
            private_key_path=d.get("private_key_path"),
            public_key_path=d.get("public_key_path"),
            secret_key=d.get("secret_key"),
            secret_key_path=d.get("secret_key_path"),
        )
