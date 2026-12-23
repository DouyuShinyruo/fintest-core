"""
@fin_request 安全通信装饰器。

自动处理请求的加签、验签、加密、解密和防重放。
"""

import inspect
import json
import logging
from dataclasses import dataclass, field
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

logger = logging.getLogger("fintest")

# 本库的密文格式：IV(16 字节) + 若干个 16 字节的块；hex 编码后每个字节占 2 个字符
_BLOCK_HEX_LEN = 32
_MIN_CIPHERTEXT_HEX_LEN = 2 * _BLOCK_HEX_LEN

# 装饰器按这个顺序从 kwargs 里找请求体
_PAYLOAD_KEYS = ("payload", "json", "data")


class FinTestVerificationError(Exception):
    """strict=True 时，响应的签名或时间戳校验失败，或者响应里的密文一个都没解开。"""


@dataclass
class ResponseCheck:
    """对响应做校验的结果，挂在 response._fintest 上。None 表示这一项没有检查。"""

    signature_valid: Optional[bool] = None
    timestamp_valid: Optional[bool] = None
    decrypted_fields: list = field(default_factory=list)
    # 看起来是密文、但解不开的字段
    undecrypted_fields: list = field(default_factory=list)

    @property
    def problems(self) -> list:
        """需要提醒使用者的问题，每一条都可以直接展示。"""
        found = []
        if self.signature_valid is False:
            found.append("响应验签失败")
        if self.timestamp_valid is False:
            found.append("响应时间戳超出允许的时间窗")
        # 一个字段都没解开，却有看起来是密文的字段：多半是密钥不对。
        # 如果有别的字段解开了，说明密钥是对的，解不开的更可能是 hex 格式的明文（哈希、流水号），
        # 这种情况只记 debug 日志，不算问题。
        if self.undecrypted_fields and not self.decrypted_fields:
            names = ", ".join(self.undecrypted_fields)
            found.append(f"响应字段 {names} 看起来是密文但解密失败，请确认密钥是否正确")
        return found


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
    strict: bool = False,
):
    """金融请求安全装饰器。

    自动为测试函数的请求 payload 添加签名、加密和防重放字段；函数返回 HTTP 响应时，
    校验响应的签名和时间戳、按需解密响应字段。

    Args:
        sign_type: 签名算法，"RSA" 或 "SM2"
        encrypt: 是否加密请求体（以及解密响应体）
        anti_replay: 是否添加防重放字段（时间戳 + Nonce）
        sign_fields: 需要参与签名的字段列表，None 表示全部
        encrypt_fields: 需要加密的字段列表，None 表示全部（encrypt=True 时）
        timestamp_key: 时间戳字段名
        nonce_key: Nonce 字段名
        sign_key: 签名字段名
        http_client: 目前未使用，保留只为兼容现有的调用
        key_config: 密钥配置，None 则从环境变量加载
        strict: 发现问题时是否直接抛出 FinTestVerificationError。
            默认 False：问题只记 warning 日志，并挂到 response._fintest 上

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

    响应处理的结果:
        response._fintest      ResponseCheck：签名 / 时间戳是否有效、哪些字段解了密
        response._fintest_data 解密后的响应 JSON
    """
    def decorator(func: Callable) -> Callable:
        config = key_config or KeyManager.from_env()
        provider = get_crypto_provider(sign_type)

        @wraps(func)
        def wrapper(*args, **kwargs) -> Any:
            payload_key, payload = _extract_payload(kwargs)
            if payload is None:
                return _process_result(
                    func(*args, **kwargs), provider, config,
                    sign_key=sign_key, timestamp_key=timestamp_key,
                    encrypt=encrypt, strict=strict,
                )

            payload = _prepare_payload(
                payload, provider, config,
                anti_replay=anti_replay, encrypt=encrypt,
                sign_fields=sign_fields, encrypt_fields=encrypt_fields,
                timestamp_key=timestamp_key, nonce_key=nonce_key, sign_key=sign_key,
            )
            result = func(*args, **{**kwargs, payload_key: payload})
            return _process_result(
                result, provider, config,
                sign_key=sign_key, timestamp_key=timestamp_key,
                encrypt=encrypt, strict=strict,
            )

        @wraps(func)
        async def async_wrapper(*args, **kwargs) -> Any:
            payload_key, payload = _extract_payload(kwargs)
            if payload is None:
                result = await func(*args, **kwargs)
            else:
                payload = _prepare_payload(
                    payload, provider, config,
                    anti_replay=anti_replay, encrypt=encrypt,
                    sign_fields=sign_fields, encrypt_fields=encrypt_fields,
                    timestamp_key=timestamp_key, nonce_key=nonce_key, sign_key=sign_key,
                )
                result = await func(*args, **{**kwargs, payload_key: payload})
            return _process_result(
                result, provider, config,
                sign_key=sign_key, timestamp_key=timestamp_key,
                encrypt=encrypt, strict=strict,
            )

        return async_wrapper if inspect.iscoroutinefunction(func) else wrapper

    return decorator


def _extract_payload(kwargs: dict) -> tuple:
    """按 payload / json / data 的顺序找到请求体，返回 (所在的参数名, 请求体)。"""
    for key in _PAYLOAD_KEYS:
        value = kwargs.get(key)
        if value is None:
            continue
        if isinstance(value, dict):
            return key, value
        break  # 第一个非 None 的参数不是 dict：和原实现一致，不做处理
    return None, None


def _prepare_payload(
    payload: dict,
    provider: CryptoProvider,
    config: KeyConfig,
    *,
    anti_replay: bool,
    encrypt: bool,
    sign_fields: Optional[list],
    encrypt_fields: Optional[list],
    timestamp_key: str,
    nonce_key: str,
    sign_key: str,
) -> dict:
    """给请求体加上防重放字段、签名，并按需加密。"""
    payload = dict(payload)

    if anti_replay:
        payload = add_timestamp_nonce(payload, timestamp_key, nonce_key)

    # 签名
    sign_content = _build_filtered_content(payload, sign_fields, [sign_key])
    private_key = config.load_private_key()
    if private_key:
        payload[sign_key] = provider.sign(sign_content.encode("utf-8"), private_key)
    else:
        logger.warning("fintest: 未配置私钥，请求没有签名")

    # 加密指定字段
    if encrypt:
        secret_key = config.load_secret_key()
        if secret_key:
            fields_to_encrypt = encrypt_fields or list(payload.keys())
            payload = {
                key: _encrypt_field(value, provider, secret_key)
                if key in fields_to_encrypt and isinstance(value, (str, dict, list))
                else value
                for key, value in payload.items()
            }
        else:
            logger.warning("fintest: 未配置对称密钥，请求没有加密")

    return payload


def _encrypt_field(value: Any, provider: CryptoProvider, secret_key: str) -> str:
    """加密单个字段：dict / list 先序列化，结果以 hex 编码。"""
    if isinstance(value, (dict, list)):
        plaintext = json.dumps(value, sort_keys=True).encode("utf-8")
    else:
        plaintext = value.encode("utf-8")
    return provider.encrypt(plaintext, secret_key).hex()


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


def _looks_like_ciphertext(value: str) -> bool:
    """是否像本库产出的密文：hex 编码，长度是 16 字节的整数倍，且至少有 IV 加一个块。"""
    if len(value) < _MIN_CIPHERTEXT_HEX_LEN or len(value) % _BLOCK_HEX_LEN != 0:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def _process_result(
    result: Any,
    provider: CryptoProvider,
    config: KeyConfig,
    *,
    sign_key: str,
    timestamp_key: str,
    encrypt: bool,
    strict: bool,
) -> Any:
    """处理函数返回值。

    返回的是 HTTP 响应（有 json() 方法）时：校验时间戳和签名，按需解密响应字段，
    结果挂到 response._fintest 和 response._fintest_data 上。

    默认不强制失败：发现的问题记 warning 日志（测试失败时会出现在 Captured log 里）。
    strict=True 时改为直接抛出 FinTestVerificationError。
    """
    if result is None or not callable(getattr(result, "json", None)):
        return result

    check = ResponseCheck()
    result._fintest = check

    try:
        data = result.json()
    except Exception as exc:
        # 非 JSON 响应（例如 5xx 的错误页）很常见，交给测试自己的断言去处理
        logger.debug("fintest: 响应不是 JSON，跳过校验（%s）", exc)
        return result
    if inspect.isawaitable(data) or not isinstance(data, dict):
        return result

    # 时间戳
    if timestamp_key in data:
        check.timestamp_valid = verify_timestamp(data, timestamp_key)

    # 验签
    public_key = config.load_public_key()
    if public_key and sign_key in data:
        sign_content = build_sign_content(data, exclude_keys=[sign_key])
        check.signature_valid = provider.verify(
            sign_content.encode("utf-8"),
            data[sign_key],
            public_key,
        )
    elif sign_key in data:
        logger.debug("fintest: 响应带有签名字段 %s，但没有配置公钥，跳过验签", sign_key)

    # 解密
    if encrypt:
        secret_key = config.load_secret_key()
        if secret_key:
            for key, value in data.items():
                if not isinstance(value, str) or not _looks_like_ciphertext(value):
                    continue
                try:
                    data[key] = provider.decrypt(bytes.fromhex(value), secret_key).decode("utf-8")
                except Exception:
                    check.undecrypted_fields.append(key)
                    continue
                check.decrypted_fields.append(key)
            for key in check.undecrypted_fields:
                logger.debug(
                    "fintest: 响应字段 %s 看起来像密文但解不开，按原文保留", key,
                )
    result._fintest_data = data

    problems = check.problems
    if problems:
        if strict:
            raise FinTestVerificationError("; ".join(problems))
        for problem in problems:
            logger.warning("fintest: %s", problem)
    return result
