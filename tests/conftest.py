"""FinTest-Core 测试配置。"""

from decimal import Decimal


def pytest_assertrepr_compare(op, left, right):
    """金额（Decimal）直接用 == 比较失败时，提示改用 assert_money_equal。

    只在操作数里有 Decimal 时介入，其它比较保持 pytest 默认的显示。
    """
    if op == "==" and (isinstance(left, Decimal) or isinstance(right, Decimal)):
        return [
            "Money comparison failed:",
            f"  Left:  {left}",
            f"  Right: {right}",
            "  Hint:  Use assert_money_equal() for decimal precision",
        ]
    return None
