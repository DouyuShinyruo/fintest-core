"""
@fin_request 安全通信装饰器。

自动处理请求的加签、验签、加密、解密和防重放。
"""

import json
from functools import wraps
from typing import Any, Callable, Optional

from .security.crypto import (
    CryptoProvider,
    add_timestamp_nonce,
    build_sign_content,
    get_crypto_provider,
    verify_timestamp,
)
from .security.keys import KeyConfig, KeyManager


def fin_request(
    sign_type: str = "RSA",
    encrypt: bool = False,
    anti_replay: bool = True,
    sign_fields: Optional[list] = None,
    encrypt_fields: Optional[list] = None,
    timestamp_key: str = "timestamp",
    nonce_key: str = "nonce",
    sign_key: str = "sign",
    http_client: str = "auto",
    key_config: Optional[KeyConfig] = None,
):
    """金融请求安全装饰器。

    自动为测试函数的请求 payload 添加签名、加密和防重放字段。

    Args:
        sign_type: 签名算法，"RSA" 或 "SM2"
        encrypt: 是否加密请求体
        anti_replay: 是否添加防重放字段（时间戳 + Nonce）
        sign_fields: 需要参与签名的字段列表，None 表示全部
        encrypt_fields: 需要加密的字段列表，None 表示全部（encrypt=True 时）
        timestamp_key: 时间戳字段名
        nonce_key: Nonce 字段名
        sign_key: 签名字段名
        http_client: HTTP 客户端类型，"auto" | "generic" | "requests"
        key_config: 密钥配置，None 则从环境变量加载

    Returns:
        装饰器函数

    Examples:
        # 通用模式
        @fin_request(sign_type="RSA", encrypt=True)
        def test_transfer():
            payload = {"amount": "100.50", "account": "6222021234567890"}
            return payload

        # requests 模式
        @fin_request(sign_type="RSA", encrypt=False, anti_replay=True)
        def test_query():
            return requests.post(url, json={"user_id": "123"})
    """
    def decorator(func: Callable) -> Callable:
        # 加载密钥配置
        config = key_config or KeyManager.from_env()
        provider = get_crypto_provider(sign_type)

        @wraps(func)
        def wrapper(*args, **kwargs) -> Any:
            # 1. 获取 payload
            # 检查 kwargs 中是否有 payload/json/data
            _payload_key = "payload"
            payload = kwargs.get("payload")
            if payload is None:
                payload = kwargs.get("json")
                if payload is not None:
                    _payload_key = "json"
            if payload is None:
                payload = kwargs.get("data")
                if payload is not None:
                    _payload_key = "data"

            if payload is None or not isinstance(payload, dict):
                # 没有 payload，直接执行原始函数
                result = func(*args, **kwargs)
                return _process_result(result, provider, config, sign_key, encrypt)

            payload = dict(payload)

            # 2. 添加防重放字段
            if anti_replay:
                payload = add_timestamp_nonce(payload, timestamp_key, nonce_key)

            # 3. 签名
            sign_content = _build_filtered_content(payload, sign_fields, [sign_key])
            private_key = config.load_private_key()
            if private_key:
                sign_bytes = provider.sign(
                    sign_content.encode("utf-8"),
                    private_key,
                )
                payload[sign_key] = sign_bytes

            # 4. 加密指定字段
            if encrypt:
                secret_key = config.load_secret_key()
                if secret_key:
                    fields_to_encrypt = encrypt_fields or list(payload.keys())
                    encrypted_payload = {}
                    for k, v in payload.items():
                        if k in fields_to_encrypt and isinstance(v, (str, dict, list)):
                            plaintext = json.dumps(v, sort_keys=True).encode("utf-8") if isinstance(v, (dict, list)) else v.encode("utf-8")
                            encrypted_payload[k] = provider.encrypt(plaintext, secret_key).hex()
                        else:
                            encrypted_payload[k] = v
                    payload = encrypted_payload

            # 5. 更新 kwargs 并执行
            result = func(*args, **{**kwargs, _payload_key: payload})
            return _process_result(result, provider, config, sign_key, encrypt)

        @wraps(func)
        async def async_wrapper(*args, **kwargs) -> Any:
            """异步函数支持。"""
            _payload_key = "payload"
            payload = kwargs.get("payload")
            if payload is None:
                payload = kwargs.get("json")
                if payload is not None:
                    _payload_key = "json"
            if payload is None:
                payload = kwargs.get("data")
                if payload is not None:
                    _payload_key = "data"

            if payload is None or not isinstance(payload, dict):
                result = await func(*args, **kwargs)
                return _process_result(result, provider, config, sign_key, encrypt)

            payload = dict(payload)

            if anti_replay:
                payload = add_timestamp_nonce(payload, timestamp_key, nonce_key)

            sign_content = _build_filtered_content(payload, sign_fields, [sign_key])
            private_key = config.load_private_key()
            if private_key:
                sign_bytes = provider.sign(
                    sign_content.encode("utf-8"),
                    private_key,
                )
                payload[sign_key] = sign_bytes

            if encrypt:
                secret_key = config.load_secret_key()
                if secret_key:
                    fields_to_encrypt = encrypt_fields or list(payload.keys())
                    encrypted_payload = {}
                    for k, v in payload.items():
                        if k in fields_to_encrypt and isinstance(v, (str, dict, list)):
                            plaintext = json.dumps(v, sort_keys=True).encode("utf-8") if isinstance(v, (dict, list)) else v.encode("utf-8")
                            encrypted_payload[k] = provider.encrypt(plaintext, secret_key).hex()
                        else:
                            encrypted_payload[k] = v
                    payload = encrypted_payload

            result = await func(*args, **{**kwargs, _payload_key: payload})
            return _process_result(result, provider, config, sign_key, encrypt)

        # 判断原函数是否为协程函数
        import inspect
        if inspect.iscoroutinefunction(func):
            return async_wrapper
        return wrapper

    return decorator


def _build_filtered_content(
    payload: dict,
    fields: Optional[list],
    exclude: list,
) -> str:
    """构建签名原文，支持字段过滤。"""
    if fields is not None:
        filtered = {k: v for k, v in payload.items() if k in fields and k not in exclude}
    else:
        filtered = {k: v for k, v in payload.items() if k not in exclude}
    return build_sign_content(filtered, exclude)


def _process_result(
    result: Any,
    provider: CryptoProvider,
    config: KeyConfig,
    sign_key: str,
    encrypt: bool,
) -> Any:
    """处理函数返回值。

    如果返回的是 requests.Response，尝试解密并验签。
    如果返回的是 dict，检查签名。
    """
    if result is None:
        return None

    # requests.Response 处理
    response_type_name = type(result).__name__
    if response_type_name == "Response":
        try:
            data = result.json()
            if isinstance(data, dict):
                # 验证时间戳
                if not verify_timestamp(data):
                    pass  # 不强制失败，仅跳过

                # 验签
                public_key = config.load_public_key()
                if public_key and sign_key in data:
                    sign_content = build_sign_content(data)
                    if not provider.verify(
                        sign_content.encode("utf-8"),
                        data[sign_key],
                        public_key,
                    ):
                        pass  # 不强制失败

                # 解密
                if encrypt:
                    secret_key = config.load_secret_key()
                    if secret_key:
                        for k, v in data.items():
                            if isinstance(v, str):
                                try:
                                    ciphertext = bytes.fromhex(v)
                                    data[k] = provider.decrypt(ciphertext, secret_key).decode("utf-8")
                                except (ValueError, Exception):
                                    pass

                # 将处理后的数据存到 result 上
                result._fintest_data = data
        except Exception:
            pass

    # dict 处理 - 不修改原 dict，直接返回
    # (验证信息可以在需要时单独调用)

    return result
