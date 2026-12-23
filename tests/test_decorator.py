"""测试 @fin_request 装饰器。"""

import asyncio
import logging
import time

import pytest

from fintest.decorators import FinTestVerificationError, ResponseCheck, fin_request
from fintest.security.crypto import (
    RSACryptoProvider,
    add_timestamp_nonce,
    build_sign_content,
    generate_test_aes_key,
    generate_test_keypair,
)
from fintest.security.keys import KeyConfig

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

    def test_non_dict_payload_is_untouched(self):
        """第一个非 None 的参数不是 dict 时，不做任何处理。"""
        @fin_request(sign_type="RSA", encrypt=True, key_config=TEST_KEY_CONFIG)
        def test_func(json=None, payload=None):
            return json

        assert test_func(json=[1, 2]) == [1, 2]


class FakeResponse:
    """模拟 requests.Response：装饰器只用到 json()。"""

    def __init__(self, payload):
        self._payload = payload

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


def _encrypted(plaintext, key=AES_KEY):
    """按接口的约定加密一个字段。"""
    return RSACryptoProvider().encrypt(plaintext.encode("utf-8"), key).hex()


def _signed(payload, sign_key="sign", private_key=PRIVATE_KEY):
    """按接口的约定给响应签名。"""
    payload = dict(payload)
    sign_content = build_sign_content(payload, exclude_keys=[sign_key])
    payload[sign_key] = RSACryptoProvider().sign(sign_content.encode("utf-8"), private_key)
    return payload


def _response_decorator(**options):
    """装饰一个「返回响应」的测试函数。"""
    @fin_request(sign_type="RSA", encrypt=False, anti_replay=False, key_config=TEST_KEY_CONFIG, **options)
    def test_func(response):
        return response

    return test_func


class TestResponseVerification:
    """返回 HTTP 响应时的验签和时间戳校验。"""

    def test_valid_signature_is_recorded(self):
        response = _response_decorator()(FakeResponse(_signed({"amount": "100.50"})))
        assert isinstance(response._fintest, ResponseCheck)
        assert response._fintest.signature_valid is True
        assert response._fintest.timestamp_valid is None
        assert response._fintest.problems == []

    def test_tampered_response_is_recorded_and_logged(self, caplog):
        """默认不强制失败，但问题要能从日志和 _fintest 上看到。"""
        payload = _signed({"amount": "100.50"})
        payload["amount"] = "999.99"
        with caplog.at_level(logging.WARNING, logger="fintest"):
            response = _response_decorator()(FakeResponse(payload))
        assert response._fintest.signature_valid is False
        assert "响应验签失败" in caplog.text

    def test_strict_raises_on_tampered_response(self):
        payload = _signed({"amount": "100.50"})
        payload["amount"] = "999.99"
        with pytest.raises(FinTestVerificationError, match="响应验签失败"):
            _response_decorator(strict=True)(FakeResponse(payload))

    def test_custom_sign_key_is_not_part_of_signed_content(self):
        """验签时要排除的是实际的签名字段，不能写死成 "sign"。"""
        payload = _signed({"amount": "100.50"}, sign_key="signature")
        response = _response_decorator(sign_key="signature")(FakeResponse(payload))
        assert response._fintest.signature_valid is True

    def test_signature_is_skipped_without_public_key(self):
        config = KeyConfig(sign_type="RSA", private_key=PRIVATE_KEY)
        @fin_request(sign_type="RSA", anti_replay=False, key_config=config)
        def test_func(response):
            return response

        response = test_func(FakeResponse(_signed({"amount": "100.50"})))
        assert response._fintest.signature_valid is None
        assert response._fintest.problems == []

    def test_timestamp_is_checked_when_present(self):
        fresh = add_timestamp_nonce({"amount": "100.50"})
        stale = {"amount": "100.50", "timestamp": str(int(time.time()) - 3600)}
        assert _response_decorator()(FakeResponse(fresh))._fintest.timestamp_valid is True
        assert _response_decorator()(FakeResponse(stale))._fintest.timestamp_valid is False
        assert _response_decorator()(FakeResponse({"amount": "100.50"}))._fintest.timestamp_valid is None

    def test_strict_raises_on_stale_timestamp(self):
        stale = {"amount": "100.50", "timestamp": str(int(time.time()) - 3600)}
        with pytest.raises(FinTestVerificationError, match="时间戳"):
            _response_decorator(strict=True)(FakeResponse(stale))


class TestResponseDecryption:
    """返回 HTTP 响应时的字段解密。"""

    def _decorator(self, key_config=TEST_KEY_CONFIG, **options):
        @fin_request(sign_type="RSA", encrypt=True, anti_replay=False, key_config=key_config, **options)
        def test_func(response):
            return response

        return test_func

    def test_encrypted_fields_are_decrypted(self):
        payload = {"amount": _encrypted("100.50"), "status": "OK"}
        response = self._decorator()(FakeResponse(payload))
        assert response._fintest_data["amount"] == "100.50"
        assert response._fintest_data["status"] == "OK"
        assert response._fintest.decrypted_fields == ["amount"]
        assert response._fintest.problems == []

    def test_wrong_key_is_reported(self, caplog):
        wrong = KeyConfig(
            sign_type="RSA", encrypt_type="AES",
            private_key=PRIVATE_KEY, public_key=PUBLIC_KEY, secret_key=generate_test_aes_key(),
        )
        with caplog.at_level(logging.WARNING, logger="fintest"):
            response = self._decorator(key_config=wrong)(FakeResponse({"amount": _encrypted("100.50")}))
        assert response._fintest.decrypted_fields == []
        assert response._fintest.undecrypted_fields == ["amount"]
        assert "请确认密钥是否正确" in caplog.text

    def test_strict_raises_when_nothing_decrypts(self):
        wrong = KeyConfig(
            sign_type="RSA", encrypt_type="AES",
            private_key=PRIVATE_KEY, public_key=PUBLIC_KEY, secret_key=generate_test_aes_key(),
        )
        with pytest.raises(FinTestVerificationError, match="请确认密钥是否正确"):
            self._decorator(key_config=wrong, strict=True)(FakeResponse({"amount": _encrypted("100.50")}))

    def test_hex_plaintext_next_to_decrypted_field_is_kept(self, caplog):
        """哈希、流水号这类 hex 明文解不开是正常的：只要有字段解开了，就不算问题。"""
        tx_hash = "ab" * 32
        payload = {"amount": _encrypted("100.50"), "tx_hash": tx_hash}
        with caplog.at_level(logging.WARNING, logger="fintest"):
            response = self._decorator()(FakeResponse(payload))
        assert response._fintest_data["tx_hash"] == tx_hash
        assert response._fintest.decrypted_fields == ["amount"]
        assert response._fintest.undecrypted_fields == ["tx_hash"]
        assert response._fintest.problems == []
        assert "fintest" not in caplog.text

    def test_plain_response_is_left_alone(self):
        response = self._decorator()(FakeResponse({"status": "OK", "code": 0}))
        assert response._fintest_data == {"status": "OK", "code": 0}
        assert response._fintest.problems == []


class TestPassthrough:
    """不是「带 JSON 的响应」时，原样返回。"""

    def test_non_json_response(self):
        class ErrorPage:
            def json(self):
                raise ValueError("Expecting value: line 1 column 1 (char 0)")

        response = _response_decorator(strict=True)(ErrorPage())
        assert response._fintest.problems == []

    def test_non_dict_json(self):
        response = _response_decorator(strict=True)(FakeResponse([1, 2, 3]))
        assert response._fintest.problems == []

    def test_plain_values(self):
        assert _response_decorator()(None) is None
        assert _response_decorator()({"amount": "100.50"}) == {"amount": "100.50"}


class TestAsyncFunction:
    def test_async_function_gets_the_same_treatment(self):
        @fin_request(sign_type="RSA", encrypt=True, anti_replay=True, key_config=TEST_KEY_CONFIG)
        async def test_func(payload):
            # 模拟服务端把请求里的加密字段原样返回
            return FakeResponse({"amount": payload["amount"]})

        response = asyncio.run(test_func(payload={"amount": "100.50"}))
        assert response._fintest_data["amount"] == "100.50"


class TestMissingKeys:
    def test_missing_keys_are_logged_and_request_still_sent(self, caplog):
        """没有密钥时不签名、不加密（保持原有行为），但要留下痕迹。"""
        @fin_request(sign_type="RSA", encrypt=True, anti_replay=False, key_config=KeyConfig(sign_type="RSA"))
        def test_func(payload):
            return payload

        with caplog.at_level(logging.WARNING, logger="fintest"):
            result = test_func(payload={"amount": "100.50"})
        assert result == {"amount": "100.50"}
        assert "未配置私钥" in caplog.text
        assert "未配置对称密钥" in caplog.text
