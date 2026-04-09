"""
敏感数据脱敏。

自动识别并掩码日志中的敏感信息：银行卡号、身份证号、手机号。
符合 PCI-DSS 及个人信息保护法要求。
"""

import re
from typing import Dict, List, Optional, Pattern


class MaskingRule:
    """单个脱敏规则。"""

    def __init__(self, name: str, pattern: Pattern[str], repl):
        self.name = name
        self.pattern = pattern
        self.repl = repl  # str or callable

    def mask(self, text: str) -> str:
        """应用脱敏规则到文本。"""
        return self.pattern.sub(self.repl, text)


class MaskingRules:
    """脱敏规则集合。

    规则应用顺序很重要：更具体的规则先应用，避免被宽泛规则误匹配。
    手机号（11位，以1开头）→ 18位身份证 → 15位身份证 → 银行卡（16-19位）
    """

    # 手机号：精确匹配 11 位，以 1[3-9] 开头，保留前 3 后 4
    PHONE_PATTERN = re.compile(r'\b(1[3-9]\d)\d{4}(\d{4})\b')

    # 身份证 18 位：精确 18 位数字，保留前 3 后 4
    ID_CARD_18_PATTERN = re.compile(r'\b(\d{3})\d{11}(\d{4})\b')

    # 身份证 15 位：精确 15 位数字，保留前 3 后 4
    ID_CARD_15_PATTERN = re.compile(r'\b(\d{3})\d{8}(\d{4})\b')

    # 银行卡号：16-19 位数字，保留前 6 后 4
    BANK_CARD_PATTERN = re.compile(r'\b(\d{6})\d{6,9}(\d{4})\b')

    # CVV：3 位数字，完全掩码（默认关闭，可能误判）
    CVV_PATTERN = re.compile(r'\b\d{3}(?!\d)\b')

    @staticmethod
    def _bank_card_repl(m):
        """银行卡号替换：根据实际长度动态生成星号。"""
        total_len = len(m.group(0))
        middle_len = total_len - 10  # 减去前 6 后 4
        return f"{m.group(1)}{'*' * middle_len}{m.group(2)}"

    def __init__(self, enabled: Optional[Dict[str, bool]] = None):
        """初始化脱敏规则。

        Args:
            enabled: 控制哪些规则启用，如 {"bank_card": True, "phone": False}
                    None 表示全部启用默认规则
        """
        self._rules: List[MaskingRule] = []
        self._enabled = enabled or {}

        # 按从具体到宽泛的顺序添加规则，避免误匹配
        if self._is_enabled("phone", True):
            self._rules.append(MaskingRule(
                "phone",
                self.PHONE_PATTERN,
                r'\1****\2'
            ))

        if self._is_enabled("id_card", True):
            self._rules.append(MaskingRule(
                "id_card_18",
                self.ID_CARD_18_PATTERN,
                r'\1***********\2'
            ))
            self._rules.append(MaskingRule(
                "id_card_15",
                self.ID_CARD_15_PATTERN,
                r'\1********\2'
            ))

        if self._is_enabled("bank_card", True):
            self._rules.append(MaskingRule(
                "bank_card",
                self.BANK_CARD_PATTERN,
                self._bank_card_repl
            ))

        if self._is_enabled("cvv", False):
            self._rules.append(MaskingRule(
                "cvv",
                self.CVV_PATTERN,
                '***'
            ))

    def _is_enabled(self, name: str, default: bool) -> bool:
        """检查规则是否启用。"""
        return self._enabled.get(name, default)

    def apply(self, text: str) -> str:
        """应用所有启用的脱敏规则。"""
        result = text
        for rule in self._rules:
            result = rule.mask(result)
        return result

    def add_rule(self, name: str, pattern: str, repl) -> None:
        """添加自定义规则。"""
        self._rules.append(MaskingRule(
            name,
            re.compile(pattern),
            repl
        ))


# 默认全局实例
_default_rules = MaskingRules()


def mask_data(text: str, rules: Optional[MaskingRules] = None) -> str:
    """脱敏文本中的敏感信息。

    Args:
        text: 原始文本
        rules: 自定义规则，None 使用默认规则

    Returns:
        脱敏后的文本

    Examples:
        >>> mask_data("Card: 6222021234567890")
        'Card: 622202******7890'
        >>> mask_data("Phone: 13812345678")
        'Phone: 138****5678'
    """
    rules = rules or _default_rules
    return rules.apply(text)
