# FinTest-Core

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

```bash
# 基础安装（精度断言 + 脱敏）
pip install fintest-core

# 完整安装（+ 国际标准加密 + 国密）
pip install fintest-core[crypto]
```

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
├── tests/                     # 105 个测试用例
└── pyproject.toml
```

---

## 免责声明

本工具仅用于**测试环境**，严禁用于生产交易。

## License

MIT License
