"""运维 WebUI 运行时配置：计价 / 调度 / 网关策略 / 对话治理 / 集群权重 / 支付。

覆盖两条容易出错的路径：
- 字典 section 保存后原地更新 configs（消费方每次重读，热生效）；
- 标量 section 没有可原地更新的字典，必须逐个 setattr，并同步 i18n 副本、
  PAYMENT_ENABLED 这类启动期算出的派生标量。
"""
import asyncio

import pytest
from conftest import CSRF_TOKEN

from APIProxy import configs, i18n, ops_settings


class _FakeConn:
    """save() 的 DB 写入在单测里不需要真连接。"""

    def cursor(self):
        return self

    def execute(self, *a, **kw):
        return None

    def commit(self):
        return None

    def close(self):
        return None


@pytest.fixture
def offline_db(monkeypatch):
    monkeypatch.setattr(ops_settings, 'get_overrides', lambda: {})
    monkeypatch.setattr(ops_settings, 'ensure_table', lambda: None)
    from APIProxy import db as _db
    monkeypatch.setattr(_db, 'get_conn', lambda: _FakeConn())


def test_three_sections_are_registered():
    assert set(ops_settings._SCHEMA['media_pricing']) == {
        'image_per_unit', 'audio_per_kb', 'video_per_unit', 'rerank_per_doc'}
    assert set(ops_settings._SCHEMA['routing']) == {
        'affinity_ttl_seconds', 'cooldown_max_seconds'}
    assert ops_settings._SECTION_TARGET['media_pricing'] == 'MEDIA_PRICING'
    assert ops_settings._SECTION_TARGET['routing'] == 'ROUTING'
    assert 'gateway_policy' in ops_settings._SCALAR_TARGET


def test_locale_coerce_keeps_canonical_case():
    """enum 会 .lower()，语言标签必须用独立类型保住 zh-CN / en-US。"""
    assert ops_settings._coerce('locale', 'zh', None) == 'zh-CN'
    assert ops_settings._coerce('locale', 'EN-us', None) == 'en-US'
    with pytest.raises(ValueError):
        ops_settings._coerce('locale', 'fr-FR', None)


def test_media_pricing_save_updates_runtime_dict(offline_db, monkeypatch):
    old = dict(configs.MEDIA_PRICING)
    try:
        ok, err = ops_settings.save('media_pricing', {'image_per_unit': 0.42,
                                                      'video_per_unit': 3.5})
        assert ok, err
        assert configs.MEDIA_PRICING['image_per_unit'] == 0.42
        assert configs.MEDIA_PRICING['video_per_unit'] == 3.5
        assert configs.MEDIA_PRICING['audio_per_kb'] == old['audio_per_kb']
    finally:
        configs.MEDIA_PRICING.clear()
        configs.MEDIA_PRICING.update(old)


def test_routing_save_updates_runtime_dict(offline_db, monkeypatch):
    old = dict(configs.ROUTING)
    try:
        ok, err = ops_settings.save('routing', {'affinity_ttl_seconds': 0,
                                                'cooldown_max_seconds': 120})
        assert ok, err
        assert configs.ROUTING['affinity_ttl_seconds'] == 0
        assert configs.ROUTING['cooldown_max_seconds'] == 120
    finally:
        configs.ROUTING.clear()
        configs.ROUTING.update(old)


def test_range_validation_rejects_out_of_range(offline_db):
    ok, err = ops_settings.save('routing', {'cooldown_max_seconds': 10})
    assert not ok
    assert 'cooldown_max_seconds' in err


def test_gateway_policy_save_syncs_scalars_and_i18n(offline_db, monkeypatch):
    keys = ops_settings._SCALAR_TARGET['gateway_policy']
    old = {f: getattr(configs, a) for f, a in keys.items()}
    monkeypatch.setattr(i18n, 'DEFAULT_LOCALE', i18n.DEFAULT_LOCALE)
    try:
        ok, err = ops_settings.save('gateway_policy', {
            'default_locale': 'en-us',
            'health_detail_internal_only': False,
            'metrics_allow_private': False,
            'websearch_backend': 'brave',
        })
        assert ok, err
        assert configs.DEFAULT_LOCALE == 'en-US'          # 规范大小写
        assert i18n.DEFAULT_LOCALE == 'en-US'             # 下游副本同步
        assert configs.HEALTH_DETAIL_INTERNAL_ONLY is False
        assert configs.METRICS_ALLOW_PRIVATE is False
        assert configs.WEBSEARCH_BACKEND == 'brave'
    finally:
        for f, a in keys.items():
            setattr(configs, a, old[f])
        i18n.reload_default_locale(old['default_locale'])


def test_current_reads_scalar_group():
    cur = ops_settings.current('gateway_policy')
    assert set(cur) == {'default_locale', 'health_detail_internal_only',
                        'metrics_allow_private', 'websearch_backend'}
    assert cur['default_locale'] == configs.DEFAULT_LOCALE


def test_apply_overrides_restores_scalars(monkeypatch):
    keys = ops_settings._SCALAR_TARGET['gateway_policy']
    old = {f: getattr(configs, a) for f, a in keys.items()}
    monkeypatch.setattr(i18n, 'DEFAULT_LOCALE', i18n.DEFAULT_LOCALE)
    monkeypatch.setattr(ops_settings, 'get_overrides', lambda: {
        'gateway_policy': {'default_locale': 'en-US', 'websearch_backend': 'serpapi'}})
    try:
        ops_settings.apply_overrides()
        assert configs.DEFAULT_LOCALE == 'en-US'
        assert configs.WEBSEARCH_BACKEND == 'serpapi'
    finally:
        for f, a in keys.items():
            setattr(configs, a, old[f])
        i18n.reload_default_locale(old['default_locale'])


@pytest.mark.asyncio
async def test_websearch_backend_reads_configs(monkeypatch):
    """搜索工具不能再只读环境变量，否则 WebUI 改了不生效。"""
    from APIProxy.tools import websearch as ws
    called = []

    async def _fake(query, num):
        called.append((query, num))
        return []

    monkeypatch.setattr(configs, 'WEBSEARCH_BACKEND', 'brave')
    monkeypatch.setitem(ws._BACKENDS, 'brave', _fake)
    monkeypatch.delenv('WEBSEARCH_BACKEND', raising=False)
    result = await ws.WebSearchTool().run('hello')
    assert called == [('hello', 5)]
    assert result is not None


@pytest.mark.asyncio
async def test_admin_api_exposes_new_sections(admin_client):
    resp = await admin_client.get('/api/admin/ops-settings')
    assert resp.status_code == 200
    data = await resp.get_json()
    assert data['media_pricing']['image_per_unit'] == configs.MEDIA_PRICING['image_per_unit']
    assert data['routing']['affinity_ttl_seconds'] == configs.ROUTING['affinity_ttl_seconds']
    assert data['gateway_policy']['websearch_backend'] == configs.WEBSEARCH_BACKEND
    for key in ('media_pricing', 'routing', 'gateway_policy'):
        assert key in data['overridden']


@pytest.mark.asyncio
async def test_put_returns_mapped_current_values(admin_client):
    """PUT 响应不能再 getattr(configs, section.upper()) —— 名字对不上会返回 {}。"""
    resp = await admin_client.put(
        '/api/admin/ops-settings',
        json={'section': 'oauth', 'values': {'grant_ttl_days': 7}},
        headers={'X-CSRF-Token': CSRF_TOKEN})
    assert resp.status_code == 200, await resp.get_data(as_text=True)
    data = await resp.get_json()
    assert data['oauth']['grant_ttl_days'] == 7


@pytest.mark.asyncio
async def test_put_new_section_validates_and_returns_current(admin_client):
    """端到端：新 section 走同一条 PUT 通道，范围校验与响应映射都生效。"""
    hdr = {'X-CSRF-Token': CSRF_TOKEN}
    bad = await admin_client.put(
        '/api/admin/ops-settings',
        json={'section': 'routing', 'values': {'cooldown_max_seconds': 5}},
        headers=hdr)
    assert bad.status_code == 400

    ok = await admin_client.put(
        '/api/admin/ops-settings',
        json={'section': 'routing', 'values': {'affinity_ttl_seconds': 300,
                                               'cooldown_max_seconds': 3600}},
        headers=hdr)
    assert ok.status_code == 200, await ok.get_data(as_text=True)
    data = await ok.get_json()
    assert data['routing']['affinity_ttl_seconds'] == 300
    assert data['routing']['cooldown_max_seconds'] == 3600


# --------------------------------------------------------------------------
# 第二批：对话治理 / 集群权重 / 在线支付
# --------------------------------------------------------------------------
def test_runtime_sections_are_registered():
    assert set(ops_settings._SCHEMA['playground']) == {'context_limit', 'msg_max_len'}
    assert set(ops_settings._SCHEMA['cluster_weights']) == {'cpu', 'mem', 'conn'}
    assert set(ops_settings._SCHEMA['payment']) == {'enabled', 'callback_base'}
    assert ops_settings._SECTION_TARGET['playground'] == 'PLAYGROUND'
    assert ops_settings._SECTION_TARGET['cluster_weights'] == 'CLUSTER_WEIGHTS'
    assert ops_settings._SECTION_TARGET['payment'] == 'PAYMENT'


def test_playground_save_is_hot(offline_db):
    old = dict(configs.PLAYGROUND)
    try:
        ok, err = ops_settings.save('playground', {'context_limit': 12,
                                                   'msg_max_len': 4000})
        assert ok, err
        assert configs.PLAYGROUND['context_limit'] == 12
        assert configs.PLAYGROUND['msg_max_len'] == 4000
    finally:
        configs.PLAYGROUND.clear()
        configs.PLAYGROUND.update(old)


def test_cluster_weights_save_is_hot(offline_db):
    old = dict(configs.CLUSTER_WEIGHTS)
    try:
        ok, err = ops_settings.save('cluster_weights', {'cpu': 0.6, 'mem': 0.3})
        assert ok, err
        assert configs.CLUSTER_WEIGHTS['cpu'] == 0.6
        assert configs.CLUSTER_WEIGHTS['conn'] == old['conn']   # 未传字段不动
    finally:
        configs.CLUSTER_WEIGHTS.clear()
        configs.CLUSTER_WEIGHTS.update(old)


def test_payment_save_syncs_derived_flag(offline_db):
    old_enabled = configs.PAYMENT.get('enabled')
    old_base = configs.PAYMENT.get('callback_base')
    old_flag = configs.PAYMENT_ENABLED
    try:
        ok, err = ops_settings.save('payment', {
            'enabled': False, 'callback_base': 'https://example.com/apiproxy'})
        assert ok, err
        assert configs.PAYMENT['enabled'] is False
        assert configs.PAYMENT['callback_base'] == 'https://example.com/apiproxy'
        assert configs.PAYMENT_ENABLED is False       # 派生标量必须跟着变
        assert 'methods' in configs.PAYMENT          # 渠道配置没被抹掉
    finally:
        configs.PAYMENT['enabled'] = old_enabled
        configs.PAYMENT['callback_base'] = old_base
        configs.PAYMENT_ENABLED = old_flag


@pytest.mark.asyncio
async def test_payment_get_never_exposes_provider_secrets(admin_client):
    """/api/admin/ops-settings 的 payment 只能回开关和回调基址。"""
    resp = await admin_client.get('/api/admin/ops-settings')
    assert resp.status_code == 200
    data = await resp.get_json()
    assert set(data['payment']) == {'enabled', 'callback_base'}
    assert 'methods' not in data['payment']
    for key in ('playground', 'cluster_weights', 'payment'):
        assert key in data and key in data['overridden']


def test_current_payment_never_returns_methods():
    """current() 是 GET 与 PUT 共用的出口，脱敏必须在这里做。"""
    cur = ops_settings.current('payment')
    assert set(cur) == {'enabled', 'callback_base'}
    assert 'methods' not in cur


@pytest.mark.asyncio
async def test_put_payment_response_has_no_provider_secrets(admin_client):
    old = dict(configs.PAYMENT)
    try:
        resp = await admin_client.put(
            '/api/admin/ops-settings',
            json={'section': 'payment', 'values': {'enabled': True}},
            headers={'X-CSRF-Token': CSRF_TOKEN})
        assert resp.status_code == 200, await resp.get_data(as_text=True)
        data = await resp.get_json()
        assert set(data['payment']) == {'enabled', 'callback_base'}
        assert 'methods' not in data['payment']
    finally:
        configs.PAYMENT.clear()
        configs.PAYMENT.update(old)


# --------------------------------------------------------------------------
# 第三批：支付渠道明细（payment_<channel> section：热生效 + 密钥打码）
# --------------------------------------------------------------------------
def test_payment_channels_are_registered():
    assert set(ops_settings.PAYMENT_CHANNELS) == {
        'epay', 'wechatpay', 'alipay', 'stripe', 'paypal'}
    assert set(ops_settings._SCHEMA['payment_alipay']) == {
        'enabled', 'app_id', 'private_key', 'alipay_public_key', 'mode'}
    assert 'private_key' in ops_settings.PAYMENT_SECRET_FIELDS['alipay']
    assert 'api_key' in ops_settings.PAYMENT_SECRET_FIELDS['wechatpay']
    # 渠道 schema 必须并入 _SCHEMA，走同一条 save() 校验通道
    for ch in ops_settings.PAYMENT_CHANNELS:
        assert f'payment_{ch}' in ops_settings._SCHEMA


def _snapshot_payment_methods():
    return {ch: dict(cfg) for ch, cfg in
            (configs.PAYMENT.get('methods') or {}).items()}


def _restore_payment_methods(snap, flag):
    configs.PAYMENT['methods'] = {ch: dict(cfg) for ch, cfg in snap.items()}
    configs.PAYMENT_ENABLED = flag


def test_payment_channel_save_is_hot(offline_db):
    snap = _snapshot_payment_methods()
    old_flag = configs.PAYMENT_ENABLED
    old_enabled = configs.PAYMENT.get('enabled')
    configs.PAYMENT['enabled'] = True
    try:
        ok, err = ops_settings.save('payment_alipay', {
            'enabled': True, 'app_id': '2026001',
            'private_key': 'test-private-key', 'mode': 'sandbox'})
        assert ok, err
        m = configs.PAYMENT['methods']['alipay']
        assert m['enabled'] is True
        assert m['app_id'] == '2026001'
        assert m['private_key'] == 'test-private-key'
        assert m['mode'] == 'sandbox'
        assert configs.PAYMENT_ENABLED is True      # 渠道启用 → 派生总开关重算
    finally:
        configs.PAYMENT['enabled'] = old_enabled
        _restore_payment_methods(snap, old_flag)


def test_payment_channel_secret_masked_and_sentinel_skipped(offline_db):
    snap = _snapshot_payment_methods()
    old_flag = configs.PAYMENT_ENABLED
    try:
        ok, err = ops_settings.save('payment_wechatpay', {
            'appid': 'wx123', 'mch_id': '1900001', 'api_key': 'real-32-bytes-key'})
        assert ok, err
        # current() 出口：密钥打码为占位值，非密钥字段明文返回
        cur = ops_settings.current('payment_wechatpay')
        assert cur['api_key'] == ops_settings.SECRET_MASK
        assert cur['appid'] == 'wx123'
        # 占位值 / 留空 = 不修改，绝不能把掩码当真值写回
        ok, err = ops_settings.save('payment_wechatpay', {'api_key': '******'})
        assert ok, err
        assert configs.PAYMENT['methods']['wechatpay']['api_key'] == 'real-32-bytes-key'
        ok, err = ops_settings.save('payment_wechatpay', {'api_key': ''})
        assert ok, err
        assert configs.PAYMENT['methods']['wechatpay']['api_key'] == 'real-32-bytes-key'
        # 日志脱敏：明文密钥不落日志
        assert 'real-32-bytes-key' not in str(ops_settings._mask(
            'payment_wechatpay', {'api_key': 'real-32-bytes-key'}))
    finally:
        _restore_payment_methods(snap, old_flag)


def test_payment_channel_enum_rejects_unknown(offline_db):
    ok, err = ops_settings.save('payment_epay', {'channel': 'btc'})
    assert not ok
    assert 'channel' in err
    ok, err = ops_settings.save('payment_stripe', {'currency': 'x' * 50})
    assert not ok


@pytest.mark.asyncio
async def test_admin_api_payment_channels_masked(admin_client):
    hdr = {'X-CSRF-Token': CSRF_TOKEN}
    snap = _snapshot_payment_methods()
    old_flag = configs.PAYMENT_ENABLED
    try:
        put = await admin_client.put(
            '/api/admin/ops-settings',
            json={'section': 'payment_stripe',
                  'values': {'enabled': True, 'secret_key': 'sk_live_abc'}},
            headers=hdr)
        assert put.status_code == 200, await put.get_data(as_text=True)
        data = await put.get_json()
        assert data['payment_stripe']['secret_key'] == ops_settings.SECRET_MASK

        resp = await admin_client.get('/api/admin/ops-settings')
        assert resp.status_code == 200
        data = await resp.get_json()
        assert set(ops_settings.PAYMENT_CHANNELS) <= set(data['payment_methods'])
        assert data['payment_methods']['stripe']['secret_key'] == ops_settings.SECRET_MASK
        for ch in ops_settings.PAYMENT_CHANNELS:
            assert f'payment_{ch}' in data['overridden']
        # 原始密钥绝不能出现在任何管理端响应里
        assert 'sk_live_abc' not in await resp.get_data(as_text=True)
    finally:
        _restore_payment_methods(snap, old_flag)
