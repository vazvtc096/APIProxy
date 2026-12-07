# -*- coding: utf-8 -*-
"""按输入长度分档计价（pricing.resolve_price_by_length / 两条计费路径接入）。"""
import pytest

from APIProxy import configs, pricing, core_billing


TIERS = [
    {"max_input": 4000, "input_multiplier": 1.0},
    {"max_input": 32000, "input_multiplier": 1.5},
    {"max_input": None, "input_multiplier": 2.0},
]


@pytest.fixture
def with_tiers(monkeypatch):
    """临时给测试模型装长度分档，结束后完整还原 configs.PRICING。"""
    pricing_cfg = dict(configs.PRICING or {})
    models = dict(pricing_cfg.get("models") or {})
    models["tier-model"] = {"input": 2.0, "output": 4.0, "length_tiers": TIERS}
    pricing_cfg["models"] = models
    monkeypatch.setattr(configs, "PRICING", pricing_cfg)
    return pricing_cfg


def test_no_tiers_returns_base_price():
    # 未配置 length_tiers 的模型：行为与 resolve_price 完全一致
    base = pricing.resolve_price("deepseek", None)
    got = pricing.resolve_price_by_length("deepseek", None, input_len=999999)
    assert got == base


def test_tier_boundaries(with_tiers):
    assert pricing.resolve_price_by_length("tier-model", None, 4000) == (2.0, 4.0)
    assert pricing.resolve_price_by_length("tier-model", None, 4001) == (3.0, 4.0)
    assert pricing.resolve_price_by_length("tier-model", None, 32000) == (3.0, 4.0)
    assert pricing.resolve_price_by_length("tier-model", None, 32001) == (4.0, 4.0)


def test_output_price_never_scaled(with_tiers):
    # 输出价不受输入长度分档影响
    for n in (1, 5000, 100000):
        assert pricing.resolve_price_by_length("tier-model", None, n)[1] == 4.0


def test_zero_and_none_input_len(with_tiers):
    assert pricing.resolve_price_by_length("tier-model", None, 0) == (2.0, 4.0)
    assert pricing.resolve_price_by_length("tier-model", None, None) == (2.0, 4.0)


def test_malformed_tiers_ignored(monkeypatch):
    pricing_cfg = dict(configs.PRICING or {})
    models = dict(pricing_cfg.get("models") or {})
    models["bad-tier"] = {"input": 2.0, "output": 4.0,
                          "length_tiers": "not-a-list"}
    pricing_cfg["models"] = models
    monkeypatch.setattr(configs, "PRICING", pricing_cfg)
    assert pricing.resolve_price_by_length("bad-tier", None, 100000) == (2.0, 4.0)


def test_chars_to_tokens():
    """字符→token 估算口径：1 token ≈ 3 字符，向上取整。"""
    assert pricing.chars_to_tokens(0) == 0
    assert pricing.chars_to_tokens(1) == 1
    assert pricing.chars_to_tokens(3) == 1
    assert pricing.chars_to_tokens(4) == 2
    assert pricing.chars_to_tokens(12000) == 4000


def test_char_billing_uses_token_length_tier(with_tiers):
    """字符计费路径：按估算 token 数（字符/3）分档，不是按字符数直接分档。"""
    # 12000 字符 = 4000 token，正好落在第一档上限（×1.0）
    # 12003 字符 = 4001 token，落入第二档（×1.5）
    at_edge = core_billing._calculate_cost("a" * 12000, "tier-model", "input")
    over_edge = core_billing._calculate_cost("a" * 12003, "tier-model", "input")
    # 长度只多 3 字符（权重相同），但因跨档费用应跳约 1.5 倍
    ratio = over_edge / at_edge
    assert 1.4 < ratio < 1.6


def test_char_billing_output_not_scaled(with_tiers):
    text = "a" * 5000
    out = core_billing._calculate_cost(text, "tier-model", "output")
    # 输出价固定 4/百万；字符权重查表与源码同款（ASCII 'a' 权重非 1）
    total = sum(core_billing.CHAR_PRICE_LOOKUP[ord(ch)] for ch in text)
    assert out == round(total / 1_000_000 * 4.0, 6)


def test_token_billing_uses_length_tier(with_tiers, monkeypatch):
    """真实 token 对账路径：按实测输入 token 数分档（与字符路径口径统一为 token）。"""
    tb = dict(configs.TOKEN_BILLING or {})
    tb["enabled"] = True
    monkeypatch.setattr(configs, "TOKEN_BILLING", tb)
    short = core_billing._token_based_cost("tier-model", None, 1000, 0, 0)
    long = core_billing._token_based_cost("tier-model", None, 10000, 0, 0)
    # 1000 落 ×1.0 档: 1000*2/1e6=0.002；10000 落 ×1.5 档(3.0): 10000*3/1e6=0.03
    assert short == pytest.approx(0.002)
    assert long == pytest.approx(0.03)
