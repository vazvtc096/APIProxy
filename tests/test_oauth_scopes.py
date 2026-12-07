"""OAuth 权限收紧：敏感 scope 分类与默认安全基线。"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from APIProxy import oauth


def test_sensitive_scopes_defined():
    assert set(oauth.SENSITIVE_SCOPES) == {
        'user:write', 'transactions:write', 'apikeys:write'
    }


def test_default_safe_scopes_exclude_sensitive():
    safe = set(oauth.DEFAULT_SAFE_SCOPES.split())
    assert safe.isdisjoint(set(oauth.SENSITIVE_SCOPES))
    # 安全基线应保留身份与只读类 scope
    assert {'api', 'openid', 'profile', 'email', 'user:read', 'transactions:read'} <= safe


def test_categorize_scopes_flags_sensitive():
    cats = oauth.categorize_scopes('api user:write profile')
    by_scope = {c['scope']: c for c in cats}
    assert by_scope['api']['sensitive'] is False
    assert by_scope['profile']['sensitive'] is False
    assert by_scope['user:write']['sensitive'] is True


def test_categorize_dedup_and_order():
    cats = oauth.categorize_scopes('api api profile')
    scopes = [c['scope'] for c in cats]
    assert scopes == ['api', 'profile']  # 去重、保序


def test_debug_console_never_grantable_via_oauth():
    # 服务器级权限必须彻底移出 OAuth 作用域体系：作用域目录里根本没有它，
    # 也不为它保留黑名单位 —— 靠「闭合白名单」兜住：未在 SCOPES 登记的项一律拒绝。
    assert 'debug_console' not in oauth.SCOPES
    assert 'debug_console' not in oauth.SENSITIVE_SCOPES
    # 作用域体系里不再出现该名字（既非可授予项、也非敏感项）
    assert not hasattr(oauth, 'FORBIDDEN_SCOPES')
    # 白名单判定的效果：任何未定义 scope 都会被识别出来
    assert oauth.unknown_scopes('debug_console') == ['debug_console']
    assert oauth.unknown_scopes('api profile debug_console') == ['debug_console']
    assert oauth.unknown_scopes('api profile') == []
    # 动态注册同样拿不到
    assert 'debug_console' not in oauth._clamp_dynamic_scopes('api debug_console').split()


def test_every_defined_scope_passes_whitelist():
    # 反向护栏：白名单与目录必须自洽，不能把合法 scope 误判为未定义
    assert oauth.unknown_scopes(' '.join(oauth.SCOPES)) == []
