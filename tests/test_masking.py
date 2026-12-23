"""
测试敏感数据脱敏功能。
"""

import pytest

from fintest.security.masking import MaskingRules, mask_data


class TestBankCardMasking:
    """测试银行卡号脱敏。"""

    def test_16_digit_card(self):
        """16 位银行卡号。"""
        assert mask_data("Card: 6222021234567890") == "Card: 622202******7890"

    def test_19_digit_card(self):
        """19 位银行卡号。"""
        assert mask_data("Card: 6222021234567890123") == "Card: 622202*********0123"

    def test_multiple_cards_in_text(self):
        """文本中有多个卡号。"""
        text = "Pay from 6222021234567890 to 6222087654321098"
        result = mask_data(text)
        assert "622202******7890" in result
        assert "622208******1098" in result

    def test_card_without_context(self):
        """单独的卡号。"""
        assert mask_data("6222021234567890") == "622202******7890"


class TestIdCardMasking:
    """测试身份证号脱敏。"""

    def test_18_digit_id(self):
        """18 位身份证号。"""
        assert mask_data("ID: 110101199001011234") == "ID: 110***********1234"

    def test_15_digit_id(self):
        """15 位身份证号（旧版）。"""
        assert mask_data("ID: 110101900101123") == "ID: 110********1123"

    def test_id_in_sentence(self):
        """身份证号在句子中。"""
        text = "User Zhang San, ID: 110101199001011234, verified"
        result = mask_data(text)
        assert "110***********1234" in result


class TestPhoneMasking:
    """测试手机号脱敏。"""

    def test_11_digit_phone(self):
        """11 位手机号。"""
        assert mask_data("Phone: 13812345678") == "Phone: 138****5678"

    def test_multiple_phones(self):
        """多个手机号。"""
        text = "Call 13812345678 or 13987654321"
        result = mask_data(text)
        assert "138****5678" in result
        assert "139****4321" in result

    def test_phone_with_country_code(self):
        """带国家码的手机号（国家码不会脱敏）。"""
        # 目前只匹配 11 位手机号
        text = "+86 13812345678"
        result = mask_data(text)
        assert "138****5678" in result


class TestCombinedMasking:
    """测试多种敏感信息混合脱敏。"""

    def test_all_types_together(self):
        """同时包含银行卡、身份证、手机号。"""
        text = """
        User: Zhang San
        Phone: 13812345678
        ID: 110101199001011234
        Card: 6222021234567890
        """
        result = mask_data(text)
        assert "138****5678" in result
        assert "110***********1234" in result
        assert "622202******7890" in result

    def test_selective_masking(self):
        """选择性启用脱敏规则。"""
        rules = MaskingRules(enabled={"phone": False})
        text = "Phone: 13812345678, Card: 6222021234567890"
        result = rules.apply(text)
        # 手机号不脱敏，卡号脱敏
        assert "13812345678" in result
        assert "622202******7890" in result


class TestMaskingRulesClass:
    """测试 MaskingRules 类。"""

    def test_default_rules_enabled(self):
        """默认规则启用状态。"""
        rules = MaskingRules()
        assert rules._is_enabled("bank_card", True) is True
        assert rules._is_enabled("id_card", True) is True
        assert rules._is_enabled("phone", True) is True
        assert rules._is_enabled("cvv", False) is False  # CVV 默认关闭

    def test_custom_rule(self):
        """添加自定义规则。"""
        rules = MaskingRules(enabled={"bank_card": False, "id_card": False, "phone": False})
        rules.add_rule("email", r'\b[\w.]+@[\w.]+\b', '***@***.***')
        result = rules.apply("Contact: user@example.com")
        assert "Contact: ***@***.***" == result

    def test_cvv_masking_when_enabled(self):
        """启用 CVV 脱敏。"""
        rules = MaskingRules(enabled={"cvv": True, "bank_card": False, "id_card": False, "phone": False})
        result = rules.apply("CVV: 123")
        assert result == "CVV: ***"


class TestEdgeCases:
    """测试边界情况。"""

    def test_empty_string(self):
        """空字符串。"""
        assert mask_data("") == ""

    def test_no_sensitive_data(self):
        """没有敏感数据的文本。"""
        text = "Hello, world! This is a normal message."
        assert mask_data(text) == text

    def test_partial_match(self):
        """部分匹配（边界检查）。"""
        # 只有完整的 16 位数字才会被匹配
        text = "Numbers: 1234567890123456 and 12345"
        result = mask_data(text)
        assert "123456******3456" in result
        assert "12345" in result  # 短数字不被脱敏

    def test_overlapping_patterns(self):
        """重叠的模式。"""
        # 银行卡模式优先
        text = "6222021234567890"  # 既像卡号又够长
        result = mask_data(text)
        # 应该被银行卡规则匹配
        assert "622202******7890" == result


class TestMaskDataFunction:
    """测试 mask_data 便捷函数。"""

    def test_default_rules(self):
        """使用默认规则。"""
        result = mask_data("Phone: 13812345678")
        assert result == "Phone: 138****5678"

    def test_custom_rules(self):
        """传入自定义规则。"""
        custom_rules = MaskingRules(enabled={"bank_card": False, "id_card": False, "phone": False})
        result = mask_data("Phone: 13812345678", rules=custom_rules)
        assert result == "Phone: 13812345678"
