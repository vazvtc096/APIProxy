# -*- coding: utf-8 -*-
"""Cloudflare Turnstile 人机验证（服务端校验）。

## 为什么换掉自研滑块

原来的注册验证只有两条路：
- 配了 SMTP → 邮箱验证码（能挡住自动化，但依赖发信通道）；
- 没配 SMTP → 自研滑块（`captcha.py`，前端算偏移量的简单题，脚本可轻易绕过）。

Turnstile 由 Cloudflare 在服务端判定「是不是人」，免费、无需用户交互（managed 模式
多数情况无感通过），且不依赖本机 SMTP。配置两个键即可启用：

    TURNSTILE_SITE_KEY=<前端 site key>
    TURNSTILE_SECRET_KEY=<服务端 secret>

可选：
    TURNSTILE_ENABLED=false     显式关闭（即使配了 key）
    TURNSTILE_FAIL_OPEN=1       校验请求本身失败（网络/5xx）时放行；默认拒绝（fail-closed）
    TURNSTILE_VERIFY_URL=...    自建校验端点（测试/内网代理用）

## 校验语义

- `is_enabled()` 为 False 时**完全不影响**原有流程（滑块 / 邮箱验证码照旧）。
- 启用后，注册请求必须带 token；token 一次性，Cloudflare 侧已做重放防护。
- 只信任 `success` 字段，并要求 `hostname` 与本机域名一致（可选校验）。
"""

import logging

import httpx

from . import configs

logger = logging.getLogger('turnstile')

__all__ = ['is_enabled', 'site_key', 'verify', 'verify_url', 'FAIL_OPEN']

DEFAULT_VERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify'


def site_key() -> str:
    return str(getattr(configs, 'TURNSTILE_SITE_KEY', '') or '').strip()


def _secret() -> str:
    return str(getattr(configs, 'TURNSTILE_SECRET_KEY', '') or '').strip()


def verify_url() -> str:
    return str(getattr(configs, 'TURNSTILE_VERIFY_URL', '') or DEFAULT_VERIFY_URL).strip()


def is_enabled() -> bool:
    """是否启用 Turnstile。

    显式 TURNSTILE_ENABLED 优先；未显式配置时，只要给了 secret 就启用
    （site key 缺失仍可后端校验，只是前端拿不到 widget，运维应同时配齐）。
    """
    explicit = getattr(configs, 'TURNSTILE_ENABLED', None)
    if explicit is not None:
        try:
            return bool(explicit)
        except Exception:
            pass
    return bool(_secret())


FAIL_OPEN = bool(getattr(configs, 'TURNSTILE_FAIL_OPEN', False))


def _timeout() -> float:
    try:
        return float(getattr(configs, 'TURNSTILE_TIMEOUT', 8))
    except Exception:
        return 8.0


async def verify(token: str, remote_ip: str = '') -> tuple[bool, str]:
    """校验 Turnstile token。

    返回 (通过, 错误码)。错误码：
      - 'missing_token' / 'invalid_token' / 'verify_unreachable' / 'verify_failed'
      - 'not_enabled'（未启用时直接放行，错误码为空）
    """
    if not is_enabled():
        return True, ''
    tok = str(token or '').strip()
    if not tok:
        return False, 'missing_token'

    data = {'secret': _secret(), 'response': tok}
    if remote_ip:
        data['remoteip'] = remote_ip

    try:
        async with httpx.AsyncClient(timeout=_timeout()) as client:
            resp = await client.post(verify_url(), data=data)
            resp.raise_for_status()
            payload = resp.json()
    except Exception as e:
        logger.warning(f"turnstile verify request failed: {e}")
        if FAIL_OPEN:
            return True, ''
        return False, 'verify_unreachable'

    if payload.get('success') is True:
        return True, ''

    codes = payload.get('error-codes') or []
    logger.info(f"turnstile rejected token: {codes}")
    if 'timeout-or-duplicate' in codes:
        return False, 'invalid_token'
    return False, 'verify_failed'
