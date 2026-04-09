"""
FinTest-Core Pytest 插件入口。

通过 pytest hooks 实现日志脱敏、自定义 marker 等功能。
"""

import pytest

from .security.masking import MaskingRules, mask_data


class FintestPlugin:
    """FinTest-Core 主插件类。"""

    def __init__(self):
        self._masking_rules: MaskingRules = None

    def pytest_addoption(self, parser):
        """注册命令行选项。"""
        parser.addoption(
            "--fintest-mask",
            action="store_true",
            default=False,
            help="启用敏感信息自动脱敏（银行卡、身份证、手机号）"
        )
        parser.addoption(
            "--fintest-mask-cvv",
            action="store_true",
            default=False,
            help="启用 CVV 脱敏（可能误判，默认关闭）"
        )

    @pytest.hookimpl(tryfirst=True)
    def pytest_configure(self, config):
        """插件初始化：注册 marker。"""
        config.addinivalue_line(
            "markers",
            "fintest_secure: 标记涉及敏感数据的测试"
        )
        config.addinivalue_line(
            "markers",
            "fintest_precision(precision): 标记有精度要求的测试"
        )

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_call(self, item):
        """包装测试执行：捕获日志并应用脱敏。"""
        config = item.config

        # 检查是否启用脱敏
        enable_mask = config.getoption("--fintest-mask", default=False)
        enable_cvv = config.getoption("--fintest-mask-cvv", default=False)

        if enable_mask or enable_cvv:
            # 初始化脱敏规则
            enabled_rules = {"bank_card": True, "id_card": True, "phone": True}
            if enable_cvv:
                enabled_rules["cvv"] = True
            self._masking_rules = MaskingRules(enabled=enabled_rules)

        # 执行测试
        outcome = yield

        # 测试执行后的处理
        if outcome.excinfo is not None and self._masking_rules:
            # 测试失败时，脱敏异常信息中的敏感数据
            exc_type, exc_value, tb = outcome.excinfo
            if exc_value:
                # 获取异常消息并脱敏
                original_msg = str(exc_value)
                masked_msg = self._masking_rules.apply(original_msg)
                if masked_msg != original_msg:
                    # 创建新的异常对象（保留原有类型）
                    new_exc = exc_type(f"[MASKED] {masked_msg}")
                    outcome.force_exception(new_exc)

    @pytest.hookimpl(trylast=True)
    def pytest_terminal_summary(self, terminalreporter, exitstatus, config):
        """测试结束后输出脱敏提示。"""
        if config.getoption("--fintest-mask", default=False):
            terminalreporter.write_line("")
            terminalreporter.write_sep("=", "FinTest-Core", yellow=True)
            terminalreporter.write_line("Sensitive data masking is ENABLED")


