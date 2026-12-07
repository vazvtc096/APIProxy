"""资金类前端调用必须携带登录密码确认。

回归背景：后端 `/api/chat/transfer`、`/api/chat/redpacket`、`/api/user/delete`
都对密码做了强制校验（缺失直接 400 "Password required for confirmation"），
但多个前端页面曾经完全没有密码输入框、也没在请求体里带 password——
表现为用户点"确认转账"永远只看到这句英文提示，功能彻底不可用。

这里不跑浏览器，只做静态契约检查：任何 fetch 到这些端点的请求体里必须有 password。
"""
import re
from pathlib import Path

TEMPLATES = Path(__file__).resolve().parent.parent / "templates"

# 需要在请求体中携带 password 的资金类「发送」端点。
# 注意："/api/chat/redpacket/<id>/claim"（领取）是另一条路径，不需要密码，
# 所以匹配时必须锚定引号收尾，避免把 claim 也算进来。
ENDPOINTS = (
    ("/api/chat/transfer", r"/api/chat/transfer['\"`]"),
    ("/api/chat/redpacket", r"/api/chat/redpacket['\"`]"),
)


def _call_blocks(text: str, endpoint: str):
    """返回每个 fetch(endpoint) 之后的请求体片段（到大括号闭合为止的近似窗口）。"""
    for m in re.finditer(endpoint, text):
        start = m.end()
        # 截取到下一个 800 字符内，足够覆盖 JSON.stringify({...}) 块
        yield text[start:start + 800]


def test_money_endpoints_carry_password():
    offenders = []
    for path in TEMPLATES.rglob("*.html"):
        text = path.read_text(encoding="utf-8", errors="replace")
        for label, pattern in ENDPOINTS:
            if label not in text:
                continue
            for block in _call_blocks(text, pattern):
                # 只检查本次调用自己的请求体：取到第一个 ")" 结束的 fetch 配置
                body = block.split("});", 1)[0]
                if "password" not in body:
                    offenders.append(f"{path.name} -> {label}")
                    break
    assert offenders == [], "以下前端调用未携带 password: " + "; ".join(offenders)


def test_transfer_and_redpacket_pages_have_password_inputs():
    """出现过资金调用的页面，必须存在对应的密码输入框。"""
    required = {
        "transferPassword": ["transfer"],
        "redpacketPassword": ["redpacket"],
    }
    offenders = []
    for path in TEMPLATES.rglob("*.html"):
        text = path.read_text(encoding="utf-8", errors="replace")
        for input_id, endpoints in required.items():
            hit = any(f"/api/chat/{e}" in text for e in endpoints)
            if hit and input_id not in text:
                offenders.append(f"{path.name} 缺 {input_id}")
    assert offenders == [], "缺失密码输入框: " + "; ".join(offenders)
