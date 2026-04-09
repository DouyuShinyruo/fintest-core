"""FinTest-Core 测试配置。"""
import pytest
from fintest.assertions.money import assert_money_equal, MoneyAssertionError


# 测试辅助函数
def pytest_assertrepr_compare(op, left, right):
    """自定义断言失败时的错误信息显示。"""
    if isinstance(left, (int, float, str)) and isinstance(right, (int, float, str)):
        # 对于涉及金额的比较，提供更友好的提示
        return [
            "Money comparison failed:",
            f"  Left:  {left}",
            f"  Right: {right}",
            f"  Hint:  Use assert_money_equal() for decimal precision"
        ]
    return None
