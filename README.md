# FinTest-Core

> 让金融自动化测试更安全、更精准、更合规。

基于 **Pytest** 的金融领域测试增强插件库，专为金额计算和敏感数据保护设计。

---

## Before / After

### Before: 浮点精度噩梦

```python
# 永远不要这样写！
assert 0.1 + 0.2 == 0.3  # False! IEEE 754 精度问题

# 敏感数据明文打印，合规风险
print(f"Transfer to card: {card_number}")  # 日志中 6222021234567890 明文暴露
```

### After: 简洁且安全

```python
from fintest import assert_money_equal

# 精度断言，自动处理浮点问题
assert_money_equal(0.1 + 0.2, 0.3, tolerance=0.0001)  # Pass

# 自动脱敏，无需手动处理
# pytest --fintest-mask
# 日志自动变成：Transfer to card: 622202******7890
```

---

## 5 分钟快速上手

### 1. 安装

```bash
pip install fintest-core
```

### 2. 基本使用

```python
# test_payment.py
from fintest import assert_money_equal

def test_transfer_amount():
    """测试转账金额精度。"""
    actual = calculate_transfer()  # 返回 float/Decimal/str 都可以
    expected = "100.50"
    assert_money_equal(actual, expected, tolerance=0.01)
```

### 3. 启用日志脱敏

```bash
# 运行测试时启用脱敏
pytest --fintest-mask
```

脱敏效果：
- 银行卡号 `6222021234567890` -> `622202******7890`
- 身份证号 `110101199001011234` -> `110***********1234`
- 手机号 `13812345678` -> `138****5678`

---

## 核心功能

### 1. 金融精度断言

```python
from fintest import assert_money_equal

# 精确匹配
assert_money_equal(100.50, "100.50")

# 带容忍度
assert_money_equal(100.501, 100.50, tolerance=0.01)  # Pass

# 支持多种输入类型
assert_money_equal(100, Decimal("100"), 0)
assert_money_equal("100.50", 100.50, 0)
```

### 2. 敏感数据脱敏

```python
from fintest.security import mask_data

# 直接调用
text = "User card: 6222021234567890, phone: 13812345678"
masked = mask_data(text)
# "User card: 622202******7890, phone: 138****5678"

# 通过 pytest hook 自动脱敏
# pytest --fintest-mask
```

---

## 命令行选项

| 选项 | 说明 |
|------|------|
| `--fintest-mask` | 启用敏感信息脱敏 |
| `--fintest-mask-cvv` | 额外启用 CVV 脱敏（可能误判） |

---

## 项目结构

```
fintest-core/
├── src/fintest/
│   ├── plugin.py          # pytest 插件入口
│   ├── assertions/
│   │   └── money.py       # assert_money_equal
│   └── security/
│       └── masking.py     # 脱敏规则
├── tests/                 # 插件自身的测试
└── pyproject.toml
```

---

## 免责声明

本工具仅用于**测试环境**，严禁用于生产交易。

---

## License

MIT License
