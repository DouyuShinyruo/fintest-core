"""
FinTest-Core Pytest 插件入口。

通过 pytest hooks 实现：命令行选项、自定义 marker、测试失败信息脱敏。

pyproject.toml 的 pytest11 入口点指向的是这个模块。pytest 只会收集模块级的
hook 函数，写在类里却没有把实例注册进 pluginmanager 的 hook 方法不会生效，
所以这里的 hook 全部是模块级函数，状态存在 config.stash 里。
"""

import copy
from typing import Optional

import pytest

from .security.masking import MaskingRules

MASKING_RULES: pytest.StashKey[Optional[MaskingRules]] = pytest.StashKey()

# 让 fintest_keys / fintest_signer 这两个 fixture 随插件一起可用
pytest_plugins = ["fintest.fixtures"]


def pytest_addoption(parser):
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


def pytest_configure(config):
    """插件初始化：注册 marker，并按命令行选项构建脱敏规则。"""
    config.addinivalue_line(
        "markers",
        "fintest_secure: 标记涉及敏感数据的测试"
    )
    config.addinivalue_line(
        "markers",
        "fintest_precision(precision): 标记有精度要求的测试"
    )

    config.stash[MASKING_RULES] = _build_masking_rules(config)


def _build_masking_rules(config) -> Optional[MaskingRules]:
    """根据命令行选项构建脱敏规则，未启用时返回 None。"""
    enable_mask = config.getoption("--fintest-mask", default=False)
    enable_cvv = config.getoption("--fintest-mask-cvv", default=False)

    if not (enable_mask or enable_cvv):
        return None

    enabled_rules = {"bank_card": True, "id_card": True, "phone": True}
    if enable_cvv:
        enabled_rules["cvv"] = True
    return MaskingRules(enabled=enabled_rules)


@pytest.hookimpl(wrapper=True)
def pytest_runtest_call(item):
    """执行测试：失败时把异常里的敏感数据替换掉。

    这里改的是异常本身，所以在 pytest_runtest_makereport 里读取 excinfo 的插件
    拿到的也是脱敏后的内容。
    """
    masked_exc = None
    try:
        return (yield)
    except Exception as exc:
        rules = item.config.stash[MASKING_RULES]
        if rules is None:
            raise
        masked_exc = _mask_exception(exc, rules)
        if masked_exc is None:
            raise

    # 已经离开 except 块：这时 raise 不会把未脱敏的原异常挂到 __context__ 上
    raise masked_exc


def _mask_exception(exc: Exception, rules: MaskingRules) -> Optional[Exception]:
    """返回脱敏后的异常副本；没有敏感数据或无法安全复制时返回 None。"""
    original_msg = str(exc)
    masked_msg = rules.apply(original_msg)
    if masked_msg == original_msg:
        return None
    masked_msg = f"[MASKED] {masked_msg}"

    # 首选：复制原异常，只替换 args 里的字符串，保留属性和类自己的 __str__ 格式。
    # 不行再用消息重建一个同类型的异常。
    candidates = []
    try:
        copied = copy.copy(exc)
        copied.args = _mask_args(exc.args, rules, masked_msg)
        candidates.append(copied)
    except Exception:
        pass
    try:
        candidates.append(type(exc)(masked_msg))
    except Exception:
        pass

    for candidate in candidates:
        text = str(candidate)
        # 改完之后仍含敏感数据（比如 __str__ 用了 args 以外的属性）就不能用
        if text != original_msg and rules.apply(text) == text:
            candidate.__traceback__ = exc.__traceback__
            candidate.__cause__ = exc.__cause__
            candidate.__context__ = exc.__context__
            candidate.__suppress_context__ = exc.__suppress_context__
            return candidate
    return None


def _mask_args(args: tuple, rules: MaskingRules, masked_msg: str) -> tuple:
    """逐个脱敏 args 里的字符串；第一个字符串参数加上 [MASKED] 前缀。"""
    if not args:
        return (masked_msg,)
    new_args = [rules.apply(arg) if isinstance(arg, str) else arg for arg in args]
    if isinstance(new_args[0], str):
        new_args[0] = f"[MASKED] {new_args[0]}"
    return tuple(new_args)


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtest_makereport(item, call):
    """生成测试报告后对报告脱敏。

    tryfirst 让这个 wrapper 位于最外层，等 capture / logging 插件把捕获到的
    stdout、stderr、log 挂到报告上之后再处理。
    """
    report = yield
    rules = item.config.stash[MASKING_RULES]
    if rules is not None:
        _mask_report(report, rules)
    return report


def _mask_report(report, rules: MaskingRules) -> None:
    """脱敏报告里所有会被打印出来的文本。

    覆盖 traceback（含源码行和 --showlocals 输出）、异常信息，以及捕获到的
    stdout / stderr / log。捕获输出对通过的测试也会处理，因为 -rP / -rA
    会把它们打印出来。
    """
    longrepr = report.longrepr
    if isinstance(longrepr, str):
        report.longrepr = rules.apply(longrepr)
    elif isinstance(longrepr, tuple) and len(longrepr) == 3:
        report.longrepr = (longrepr[0], longrepr[1], rules.apply(longrepr[2]))
    elif longrepr is not None:
        residual = _mask_longrepr(longrepr, rules)
        if residual is not None:
            report.longrepr = residual

    report.sections = [
        (title, rules.apply(content)) for title, content in report.sections
    ]


def _mask_longrepr(longrepr, rules: MaskingRules) -> Optional[str]:
    """就地脱敏结构化的异常表示（pytest 的 ExceptionRepr）。

    返回值：如果结构化处理之后渲染出来仍有残留（比如其它插件往报告里加了
    自定义内容），返回整体脱敏后的文本，由调用方替换掉原对象；否则返回 None。
    """
    _mask_location(getattr(longrepr, "reprcrash", None), rules)

    for entry in getattr(getattr(longrepr, "reprtraceback", None), "reprentries", ()):
        entry.lines = [
            rules.apply(line) if isinstance(line, str) else _mask_location(line, rules)
            for line in entry.lines
        ]
        _mask_location(getattr(entry, "reprfileloc", None), rules)

        # --tb=long 时参数会显示成 name = value
        func_args = getattr(getattr(entry, "reprargs", None), "args", None)
        if func_args:
            entry.reprargs.args = [
                (name, rules.apply(value) if isinstance(value, str) else value, explicit)
                for name, value, explicit in func_args
            ]

    sections = getattr(longrepr, "sections", None)
    if sections:
        longrepr.sections = [
            (title, rules.apply(content)) for title, content in sections
        ]

    rendered = str(longrepr)
    masked = rules.apply(rendered)
    return masked if masked != rendered else None


def _mask_location(location, rules: MaskingRules) -> None:
    """脱敏 ReprFileLocation.message（终端上以 E 开头的那几行）。"""
    message = getattr(location, "message", None)
    if message:
        location.message = rules.apply(message)


@pytest.hookimpl(trylast=True)
def pytest_terminal_summary(terminalreporter, exitstatus, config):
    """测试结束后输出脱敏提示。"""
    if config.stash[MASKING_RULES] is not None:
        terminalreporter.write_line("")
        terminalreporter.write_sep("=", "FinTest-Core", yellow=True)
        terminalreporter.write_line("Sensitive data masking is ENABLED")
