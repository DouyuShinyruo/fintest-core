"""
测试 assert_money_equal 断言功能。
"""

from decimal import Decimal

import pytest

from fintest.assertions.money import MoneyAssertionError, assert_money_equal


class TestAssertMoneyEqual:
    """测试金额断言。"""

    def test_exact_match_int(self):
        """整数精确匹配。"""
        assert_money_equal(100, 100)

    def test_exact_match_float(self):
        """浮点数精确匹配。"""
        assert_money_equal(100.50, 100.50)

    def test_exact_match_decimal(self):
        """Decimal 精确匹配。"""
        assert_money_equal(Decimal("100.50"), Decimal("100.50"))

    def test_exact_match_string(self):
        """字符串精确匹配。"""
        assert_money_equal("100.50", "100.50")

    def test_mixed_types(self):
        """混合类型比较。"""
        assert_money_equal(100.50, Decimal("100.50"))
        assert_money_equal("100.50", 100.50)
        assert_money_equal(100, Decimal("100"))

    def test_tolerance_within_range(self):
        """在容忍度范围内的差异应该通过。"""
        assert_money_equal(100.51, 100.50, tolerance=0.01)
        assert_money_equal(100.505, 100.50, tolerance=0.01)
        assert_money_equal(99.50, 100.50, tolerance=1.0)

    def test_tolerance_exactly_at_boundary(self):
        """差异正好等于容忍度边界。"""
        assert_money_equal(100.51, 100.50, tolerance=0.01)
        assert_money_equal(100.49, 100.50, tolerance=0.01)

    def test_tolerance_exceeded(self):
        """超过容忍度应该失败。"""
        with pytest.raises(MoneyAssertionError) as exc_info:
            assert_money_equal(100.52, 100.50, tolerance=0.01)

        assert "Money values not equal" in str(exc_info.value)
        assert "100.52" in str(exc_info.value)
        assert "100.50" in str(exc_info.value)
        assert "0.02" in str(exc_info.value)

    def test_no_tolerance_default(self):
        """默认容忍度为 0，必须精确匹配。"""
        assert_money_equal(100.50, 100.50)
        with pytest.raises(MoneyAssertionError):
            assert_money_equal(100.501, 100.50)

    def test_float_precision_issue(self):
        """测试浮点精度问题。"""
        # 这个测试用例展示 float 的精度问题
        # 0.1 + 0.2 在 IEEE 754 中不等于 0.3
        float_result = 0.1 + 0.2
        # 直接比较会失败
        assert float_result != 0.3
        # 但 assert_money_equal 可以处理
        assert_money_equal(float_result, 0.3, tolerance=0.0001)

    def test_large_numbers(self):
        """大额金额测试。"""
        assert_money_equal(1_000_000_000, 1_000_000_000)
        assert_money_equal("999999999.99", "999999999.99")

    def test_negative_numbers(self):
        """负数金额测试。"""
        assert_money_equal(-100, -100)
        assert_money_equal(-100.50, Decimal("-100.50"))
        assert_money_equal(-100.51, -100.50, tolerance=0.01)

    def test_zero_values(self):
        """零值测试。"""
        assert_money_equal(0, 0)
        assert_money_equal(0.0, 0)
        assert_money_equal("0", Decimal("0"))

    def test_invalid_string_input(self):
        """无效字符串输入。"""
        with pytest.raises(MoneyAssertionError):
            assert_money_equal("abc", 100)

    def test_unsupported_type(self):
        """不支持的类型。"""
        with pytest.raises(MoneyAssertionError):
            assert_money_equal(None, 100)

        with pytest.raises(MoneyAssertionError):
            assert_money_equal([100], 100)

    def test_error_message_format(self):
        """测试错误信息格式。"""
        with pytest.raises(MoneyAssertionError) as exc_info:
            assert_money_equal(123.456, 100.00, tolerance=0.01)

        error_msg = str(exc_info.value)
        assert "Actual:" in error_msg
        assert "Expected:" in error_msg
        assert "Diff:" in error_msg
        assert "tolerance:" in error_msg

    def test_scientific_notation_string(self):
        """科学计数法字符串。"""
        assert_money_equal("1.5E+2", "150")
        assert_money_equal("1.23e-1", "0.123")

    def test_leading_trailing_zeros(self):
        """前导零和尾随零。"""
        assert_money_equal("0100.500", "100.5")
        assert_money_equal(00100.500, 100.5)

    def test_very_small_tolerance(self):
        """非常小的容忍度。"""
        assert_money_equal(100.0001, 100.0002, tolerance=0.001)

    def test_exactly_equal_with_tolerance(self):
        """完全相等时，容忍度不影响结果。"""
        assert_money_equal(100.50, 100.50, tolerance=0)
        assert_money_equal(100.50, 100.50, tolerance=100)
