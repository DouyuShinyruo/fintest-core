"""测试 pytest 插件：命令行选项与 --fintest-mask 失败信息脱敏。"""

import re

import pytest

pytest_plugins = ["pytester"]

CARD = "6222021234567890"
MASKED_CARD = "622202******7890"
PLUGIN_ARGS = ("-p", "fintest.plugin")

# 一个覆盖各种泄露途径的测试文件：断言解释、源码里的字面量、异常消息、
# 捕获的 stdout / log、--showlocals、嵌套异常、通过的测试的输出
LEAKY_TEST_FILE = f'''
import logging

CARD = "{CARD}"
logger = logging.getLogger(__name__)


def test_assertion():
    assert CARD == "6222021234567891"


def test_source_literal():
    assert "{CARD}" == "x"


def test_raised():
    raise ValueError(f"card {{CARD}} rejected")


def test_captured_stdout():
    print(f"transfer to card {{CARD}}")
    assert False


def test_captured_log(caplog):
    logger.warning("transfer to card %s", CARD)
    assert False


def test_showlocals():
    expected = CARD
    assert CARD == expected and False


def test_nested():
    try:
        raise KeyError("lookup failed")
    except KeyError:
        raise ValueError(f"card {{CARD}} rejected after lookup")


def test_passing():
    print(f"card {{CARD}} on a passing test")
'''


@pytest.fixture(autouse=True)
def _isolate_inner_pytest(monkeypatch):
    """进程内再跑一次 pytest 时，不自动加载本机全局环境里的第三方插件。"""
    monkeypatch.setenv("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")


def _run(pytester, *args, test_file=None):
    pytester.makepyfile(test_leaky=test_file if test_file is not None else LEAKY_TEST_FILE)
    return pytester.runpytest_inprocess(*PLUGIN_ARGS, *args)


class TestMasking:
    """开启 --fintest-mask 后的输出。"""

    @pytest.mark.parametrize("tb_style", ["long", "short", "native"])
    def test_no_raw_sensitive_data_in_output(self, pytester, tb_style):
        """各种 traceback 风格下，输出里都不应出现裸的卡号。"""
        result = _run(pytester, "--fintest-mask", f"--tb={tb_style}", "--showlocals", "-rA")
        output = result.stdout.str()
        assert CARD not in output
        assert MASKED_CARD in output

    def test_assertion_explanation_is_masked(self, pytester):
        result = _run(pytester, "--fintest-mask")
        assert (
            "AssertionError: [MASKED] assert '622202******7890' == '622202******7891'"
            in result.stdout.str()
        )

    def test_source_line_is_masked(self, pytester):
        """源码里的字面量会出现在 traceback 里，也要脱敏。"""
        result = _run(pytester, "--fintest-mask")
        assert '>       assert "622202******7890" == "x"' in result.stdout.str()

    def test_captured_stdout_is_masked(self, pytester):
        result = _run(pytester, "--fintest-mask")
        assert "transfer to card 622202******7890" in result.stdout.str()

    def test_captured_log_is_masked(self, pytester):
        result = _run(pytester, "--fintest-mask")
        assert "WARNING  test_leaky:test_leaky.py:25 transfer to card 622202******7890" in (
            result.stdout.str()
        )

    def test_showlocals_is_masked(self, pytester):
        result = _run(pytester, "--fintest-mask", "--showlocals")
        # 多个局部变量时 pytest 会把变量名对齐填充
        assert re.search(r"expected\s+= '622202\*\*\*\*\*\*7890'", result.stdout.str())

    def test_nested_exception_keeps_context_without_leaking(self, pytester):
        """脱敏后的异常不能把原异常当作 __context__ 带出来。"""
        result = _run(pytester, "--fintest-mask")
        output = result.stdout.str()
        assert "During handling of the above exception, another exception occurred" in output
        assert "KeyError: 'lookup failed'" in output
        assert "[MASKED] card 622202******7890 rejected after lookup" in output

    def test_output_of_passing_test_is_masked(self, pytester):
        """-rA 会打印通过的测试的捕获输出，同样不能泄露。"""
        result = _run(pytester, "--fintest-mask", "-rA")
        assert "card 622202******7890 on a passing test" in result.stdout.str()

    def test_junitxml_is_masked(self, pytester):
        """CI 里的 junitxml 报告也不应带出敏感数据。"""
        junitxml = pytester.path / "junit.xml"
        _run(pytester, "--fintest-mask", f"--junitxml={junitxml}")
        xml = junitxml.read_text(encoding="utf-8")
        assert CARD not in xml
        assert MASKED_CARD in xml

    def test_exception_with_custom_str_is_masked(self, pytester):
        """自定义了 __str__ 的异常类，改 args 不起作用，要能退回用消息重建。"""
        result = _run(
            pytester,
            "--fintest-mask",
            test_file=f'''
            CARD = "{CARD}"


            class MyError(Exception):
                def __str__(self):
                    return "custom: " + self.args[0]


            def test_custom():
                raise MyError(f"card {{CARD}} rejected")
            ''',
        )
        output = result.stdout.str()
        assert CARD not in output
        assert "custom: [MASKED] card 622202******7890 rejected" in output
        result.assert_outcomes(failed=1)


class TestWithoutMasking:
    """不开启脱敏时，行为应与原版 pytest 一致。"""

    def test_raw_data_is_kept(self, pytester):
        result = _run(pytester, "-rA")
        output = result.stdout.str()
        assert CARD in output
        assert MASKED_CARD not in output

    def test_no_banner(self, pytester):
        result = _run(pytester, test_file="def test_ok():\n    pass")
        output = result.stdout.str()
        assert "Sensitive data masking is ENABLED" not in output
        result.assert_outcomes(passed=1)


class TestOptions:
    """命令行选项与 marker 注册。"""

    PASSING_FILE = "def test_ok():\n    pass"

    def test_options_are_registered(self, pytester):
        result = _run(pytester, "--help", test_file=self.PASSING_FILE)
        output = result.stdout.str()
        assert "--fintest-mask " in output
        assert "--fintest-mask-cvv " in output

    def test_markers_are_registered(self, pytester):
        result = _run(pytester, "--markers", test_file=self.PASSING_FILE)
        output = result.stdout.str()
        assert "@pytest.mark.fintest_secure" in output
        assert "@pytest.mark.fintest_precision(precision)" in output

    def test_no_unknown_marker_warning(self, pytester):
        result = _run(
            pytester,
            "-W",
            "error::pytest.PytestUnknownMarkWarning",
            test_file='''
            import pytest


            @pytest.mark.fintest_secure
            @pytest.mark.fintest_precision(precision=2)
            def test_marked():
                assert True
            ''',
        )
        result.assert_outcomes(passed=1)

    def test_banner_is_shown(self, pytester):
        result = _run(pytester, "--fintest-mask", test_file=self.PASSING_FILE)
        assert "Sensitive data masking is ENABLED" in result.stdout.str()
        result.assert_outcomes(passed=1)

    def test_cvv_flag_masks_cvv(self, pytester):
        result = _run(
            pytester,
            "--fintest-mask-cvv",
            test_file='''
            def test_cvv():
                cvv = "123"
                assert cvv == "456", f"wrong cvv {cvv}"
            ''',
        )
        output = result.stdout.str()
        assert "wrong cvv 123" not in output
        assert "wrong cvv ***" in output


class TestFixtures:
    """插件自带的 fixture。"""

    def test_fixtures_are_available(self, pytester):
        """fintest_keys / fintest_signer 定义在 fintest.fixtures 里，要随插件一起可用。"""
        result = _run(
            pytester,
            test_file='''
            from fintest.security.keys import KeyConfig


            def test_fixtures(fintest_keys, fintest_signer):
                assert isinstance(fintest_keys, KeyConfig)
                assert fintest_keys.sign_type == "RSA"
                assert hasattr(fintest_signer, "sign")
            ''',
        )
        result.assert_outcomes(passed=1)


class TestOutcomes:
    """脱敏不应改变 skip / xfail 等结果。"""

    def test_skip_and_xfail_still_work(self, pytester):
        """skip / xfail 用的是 BaseException 子类，不应被脱敏逻辑影响。"""
        result = _run(
            pytester,
            "--fintest-mask",
            test_file='''
            import pytest


            def test_skipped():
                pytest.skip("not applicable")


            @pytest.mark.xfail
            def test_xfailed():
                assert False
            ''',
        )
        result.assert_outcomes(skipped=1, xfailed=1)
