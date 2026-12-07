"""资金类操作的二次验证契约。

历史教训（保留为回归背景）：`/api/chat/transfer`、`/api/chat/redpacket`、
`/api/user/delete` 曾经拿**登录密码**当资金口令，前端还出现过「完全没有密码输入框」
却要求后端密码的情况（点确认永远失败）。现在改为独立支付密码 + 三因子 step-up：

前端契约
  * 资金调用必须走 `window.apxStepUpFetch(...)`（遇到 428 自动弹统一验证框）；
  * 不得再把明文 `password` 塞进资金请求体。

后端契约
  * 资金端点必须调用 `pay_password.web_step_up`；
  * 资金端点内不得再调用 `verify_password`（登录密码不能当资金因子）。
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES = ROOT / "templates"

MONEY_ENDPOINTS = ("/api/chat/transfer", "/api/chat/redpacket")


def _pages_calling(endpoint: str):
    for path in TEMPLATES.rglob("*.html"):
        text = path.read_text(encoding="utf-8", errors="replace")
        if endpoint in text:
            yield path, text


def test_money_pages_use_step_up_fetch():
    offenders = []
    for endpoint in MONEY_ENDPOINTS:
        for path, text in _pages_calling(endpoint):
            if "apxStepUpFetch" not in text:
                offenders.append(f"{path.name} -> {endpoint} 未使用 apxStepUpFetch")
            seg = text[text.find(endpoint): text.find(endpoint) + 400]
            if re.search(r"password\s*:", seg):
                offenders.append(f"{path.name} -> {endpoint} 仍在请求体里传 password")
    assert offenders == [], "; ".join(offenders)


def _func_body(src: str, name: str) -> str:
    """截取一个 async def 的近似函数体（到下一个顶层装饰器/定义）。"""
    m = re.search(rf"\nasync def {re.escape(name)}\(", src)
    if not m:
        return ""
    rest = src[m.end():]
    nxt = re.search(r"\n(@\w+_bp\.route|async def |def )", rest)
    return rest[: nxt.start()] if nxt else rest


def test_money_endpoints_use_pay_password_step_up():
    social = (ROOT / "routes" / "social.py").read_text(encoding="utf-8")
    for fn in ("send_transfer", "send_redpacket"):
        body = _func_body(social, fn)
        assert body, f"{fn} 未找到"
        assert "web_step_up" in body, f"{fn} 未走统一 step-up"
        assert "verify_password" not in body, f"{fn} 仍在校验登录密码"

    user = (ROOT / "routes" / "user.py").read_text(encoding="utf-8")
    body = _func_body(user, "delete_account")
    assert body, "delete_account 未找到"
    assert "web_step_up" in body, "注销账号未走统一 step-up"
    assert "verify_password" not in body, "注销账号仍在校验登录密码"


def test_step_up_entry_has_no_password_factor():
    """step_up 的签名里不能出现 password 因子（登录密码不得当资金口令）。"""
    src = (ROOT / "pay_password.py").read_text(encoding="utf-8")
    seg = src.split("def step_up(", 1)[1].split(")", 1)[0]
    assert "pay_password" in seg
    assert "totp_code" in seg
    # 不能有独立的 password 形参（pay_password / passkey_ok 里的子串不算）
    assert not re.search(r"(?<![_\w])password\s*:", seg), seg
