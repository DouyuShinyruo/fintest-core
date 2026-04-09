"""
金融精度断言。

基于 decimal.Decimal 避免浮点精度问题，提供带容忍度的金额比较。
"""

from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Union


Number = Union[int, float, str, Decimal]


class MoneyAssertionError(AssertionError):
    """金额断言失败错误。"""
    pass


def _to_decimal(value: Number) -> Decimal:
    """将输入值转换为 Decimal。

    支持 int, float, str, Decimal 类型。
    """
    if isinstance(value, Decimal):
        return value
    if isinstance(value, int):
        return Decimal(str(value))
    if isinstance(value, float):
        # float 先转 string 避免 IEEE 754 精度问题
        return Decimal(str(value))
    if isinstance(value, str):
        try:
            return Decimal(value.strip())
        except InvalidOperation as e:
            raise ValueError(f"Cannot convert '{value}' to Decimal: {e}")
    raise TypeError(f"Unsupported type for money comparison: {type(value).__name__}")


def assert_money_equal(actual: Number, expected: Number, tolerance: Number = 0) -> None:
    """断言两个金额相等，支持精度容忍度。

    Args:
        actual: 实际金额
        expected: 期望金额
        tolerance: 允许的误差范围（默认 0，即精确相等）

    Raises:
        MoneyAssertionError: 当金额差异超过容忍度时

    Examples:
        >>> assert_money_equal(100.50, 100.50)
        >>> assert_money_equal(100.501, 100.50, tolerance=0.01)
        >>> assert_money_equal("100.50", Decimal("100.50"))
    """
    try:
        actual_dec = _to_decimal(actual)
        expected_dec = _to_decimal(expected)
        tolerance_dec = _to_decimal(tolerance)
    except (ValueError, TypeError) as e:
        raise MoneyAssertionError(f"Invalid input: {e}")

    diff = abs(actual_dec - expected_dec)

    if diff > tolerance_dec:
        # 格式化：保留至少 2 位小数，最多 10 位
        def fmt(d: Decimal) -> str:
            return str(d.quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)) if d == d.quantize(Decimal('0.01')) else str(d)

        raise MoneyAssertionError(
            f"Money values not equal:\n"
            f"  Actual:   {fmt(actual_dec)}\n"
            f"  Expected: {fmt(expected_dec)}\n"
            f"  Diff:     {fmt(diff)} (tolerance: {fmt(tolerance_dec)})"
        )
