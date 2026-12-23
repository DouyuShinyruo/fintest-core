# FinTest-Core

[![CI](https://github.com/DouyuShinyruo/fintest-core/actions/workflows/ci.yml/badge.svg)](https://github.com/DouyuShinyruo/fintest-core/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](pyproject.toml)

> 让金融自动化测试更安全、更精准、更合规。

基于 **Pytest** 的金融领域测试增强插件库，专为金额计算、敏感数据保护和安全通信设计。

---

## Before / After

### Before: 金融测试的三大痛点

```python
# 痛点 1：浮点精度噩梦
assert 0.1 + 0.2 == 0.3  # False! IEEE 754 精度问题

# 痛点 2：敏感数据明文打印，合规风险
print(f"Transfer to card: {card_number}")  # 日志中卡号明文暴露

# 痛点 3：每个接口都要手动加签、加密，代码充斥加密逻辑
import rsa
payload["timestamp"] = str(int(time.time()))
payload["nonce"] = uuid.uuid4().hex()
sign_content = "&".join(f"{k}={v}" for k, v in sorted(payload.items()))
payload["sign"] = rsa.sign(sign_content, private_key)
```

### After: 声明式、安全、精准

```python
from fintest import assert_money_equal, fin_request

# 精度断言，自动处理浮点问题
assert_money_equal(0.1 + 0.2, 0.3, tolerance=0.0001)  # Pass

# 日志自动脱敏
# pytest --fintest-mask
# 日志输出：Transfer to card: 622202******7890

# 一行装饰器搞定加签 + 防重放
@fin_request(sign_type="RSA", anti_replay=True)
def test_transfer(payload):
    return requests.post("/transfer", json=payload)
```

---

## 安装

环境要求：Python 3.9+，pytest 7.4+。

```bash
# 基础安装（精度断言 + 脱敏）
pip install fintest-core

# 完整安装（+ 国际标准加密 + 国密）
pip install fintest-core[crypto]
```

> FinTest-Core 还没有发布到 PyPI，发布前请从源码安装：
>
> ```bash
> git clone https://github.com/DouyuShinyruo/fintest-core.git
> cd fintest-core
> pip install ".[crypto]"
> ```

---

## 快速上手

### 1. 金融精度断言

```python
from fintest import assert_money_equal

def test_transfer_amount():
    """支持 int / float / str / Decimal，自动避免浮点精度问题。"""
    actual = 0.1 + 0.2
    expected = "0.3"
    assert_money_equal(actual, expected, tolerance=0.0001)  # Pass
```

失败时输出清晰的差异信息：
```
Money values not equal:
  Actual:   0.30000000000000004
  Expected: 0.3
  Diff:     0.00000000000000004 (tolerance: 0.0001)
```

### 2. 敏感数据脱敏

```python
# 代码中直接调用
from fintest.security import mask_data

masked = mask_data("卡号 6222021234567890，手机 13812345678")
# "卡号 622202******7890，手机 138****5678"
```

```bash
# pytest 命令行启用，自动脱敏测试失败信息
pytest --fintest-mask
```

开启后，pytest 打印出来的信息里这些位置都会被脱敏：

- 断言失败的解释（`assert '6222******7890' == ...`）和异常消息（带 `[MASKED]` 前缀）
- traceback 里的源码行（写在代码里的字面量）
- `--showlocals` 显示的局部变量
- 捕获到的 stdout / stderr / log，包括 `-rP`、`-rA` 打印的通过用例的输出
- `--junitxml` 生成的报告

两点限制：`-s` 直接输出到终端的内容和 `--log-cli-level` 的实时日志不经过测试报告，不会被脱敏；脱敏基于正则匹配，只覆盖下面列出的几类数据。

脱敏规则：
- 银行卡号（16-19位）：保留前6后4
- 身份证号（15/18位）：保留前3后4
- 手机号（11位）：保留前3后4
- CVV（可选）：完全掩码

### 3. 安全通信装饰器

```python
import os
os.environ["FINTEST_PRIVATE_KEY_PATH"] = "tests/keys/private.pem"
os.environ["FINTEST_PUBLIC_KEY_PATH"] = "tests/keys/public.pem"
os.environ["FINTEST_SECRET_KEY"] = "base64-encoded-aes-key"

from fintest import fin_request

# RSA 签名 + 防重放
@fin_request(sign_type="RSA", anti_replay=True)
def test_transfer(payload):
    # payload 自动添加 timestamp、nonce、sign
    return requests.post("/api/transfer", json=payload)

# 国密 SM2 签名 + SM4 加密
@fin_request(sign_type="SM2", encrypt=True, anti_replay=True)
def test_sensitive_query(payload):
    # payload 自动加密 + 签名 + 防重放
    return requests.post("/api/query", json=payload)
```

函数返回 HTTP 响应时，装饰器还会校验响应的签名和时间戳、按需解密响应字段，结果挂在响应上：

```python
response = test_transfer(payload={"amount": "100.50"})

response._fintest.signature_valid   # True / False；没有可校验的签名时为 None
response._fintest.timestamp_valid   # True / False；响应里没有时间戳时为 None
response._fintest.decrypted_fields  # 已解密的字段名
response._fintest_data              # 解密后的响应 JSON
```

默认发现问题不强制失败，只记 warning 日志（测试失败时能在 "Captured log" 里看到）。加 `strict=True` 则直接抛出 `FinTestVerificationError`：

```python
@fin_request(sign_type="RSA", strict=True)
def test_transfer(payload):
    return requests.post("/api/transfer", json=payload)
```

---

## API 参考

### assert_money_equal(actual, expected, tolerance=0)

金融精度断言，基于 `decimal.Decimal`。

| 参数 | 类型 | 说明 |
|------|------|------|
| actual | int/float/str/Decimal | 实际金额 |
| expected | int/float/str/Decimal | 期望金额 |
| tolerance | int/float/str/Decimal | 允许的误差，默认 0 |

### mask_data(text, rules=None)

脱敏文本中的敏感信息。

### fin_request(sign_type="RSA", encrypt=False, anti_replay=True, ...)

安全通信装饰器。

| 参数 | 默认值 | 说明 |
|------|--------|------|
| sign_type | "RSA" | 签名算法："RSA" 或 "SM2" |
| encrypt | False | 是否加密请求体 |
| anti_replay | True | 是否添加时间戳+Nonce防重放 |
| sign_fields | None | 参与签名的字段，None=全部 |
| encrypt_fields | None | 需要加密的字段，None=全部 |
| key_config | None | 密钥配置，None=从环境变量加载 |
| strict | False | 发现问题时是否直接抛出 `FinTestVerificationError` |

### 命令行选项

| 选项 | 说明 |
|------|------|
| `--fintest-mask` | 启用敏感信息自动脱敏 |
| `--fintest-mask-cvv` | 额外启用 CVV 脱敏（默认关闭，可能误判） |

### 密钥配置（环境变量）

| 变量 | 说明 |
|------|------|
| `FINTEST_SIGN_TYPE` | 签名类型：RSA 或 SM2 |
| `FINTEST_PRIVATE_KEY` | 私钥 PEM 内容 |
| `FINTEST_PRIVATE_KEY_PATH` | 私钥文件路径 |
| `FINTEST_PUBLIC_KEY` | 公钥 PEM 内容 |
| `FINTEST_PUBLIC_KEY_PATH` | 公钥文件路径 |
| `FINTEST_SECRET_KEY` | 对称加密密钥（Base64） |

### pytest fixtures

安装后自动可用，密钥按上面的环境变量加载：

| Fixture | 说明 |
|------|------|
| `fintest_keys` | `KeyConfig`：按环境变量加载的密钥配置 |
| `fintest_signer` | 与签名类型对应的加密提供者，提供 `sign` / `verify` / `encrypt` / `decrypt` / `hash` |

---

## 项目结构

```
fintest-core/
├── src/fintest/
│   ├── plugin.py              # pytest 插件入口
│   ├── decorators.py          # @fin_request 装饰器
│   ├── assertions/
│   │   └── money.py           # assert_money_equal
│   ├── security/
│   │   ├── masking.py         # 敏感数据脱敏
│   │   ├── crypto.py          # RSA/AES/SHA256 + 防重放
│   │   ├── gm_crypto.py       # SM2/SM4/SM3 国密
│   │   └── keys.py            # 密钥管理
│   └── fixtures/
│       └── __init__.py        # pytest fixtures
├── tests/                     # 单元测试 + 插件测试（pytester）
├── .github/workflows/         # CI（多 Python / pytest 版本）+ 发布到 PyPI
└── pyproject.toml
```

---

## 安全说明

AES 和 SM4 都是 **CBC 模式、不带认证**，这是为了和现有金融接口的报文格式保持一致。代价是：用错密钥时，解密大约有 1/16 的概率不报错而是解出乱码；密文被篡改也无法可靠地发现。需要完整性保证时，请在业务层另外校验（MAC 或验签）。

## 免责声明

本工具仅用于**测试环境**，严禁用于生产交易。

## License

MIT License
