"""地域限制（国家黑白名单）：解析、判定矩阵、豁免与中间件接入。"""
import pytest

from APIProxy import configs, geo_restriction as geo, ops_settings


def _cfg(**kw):
    base = {'enabled': True, 'mode': 'blacklist', 'countries': [], 'regions': [],
            'cities': [], 'unknown': 'allow'}
    base.update(kw)
    return base


# ---------- 国家代码规整 ----------
def test_normalize_countries_variants():
    assert geo.normalize_countries('cn, us，JP') == ['CN', 'US', 'JP']
    assert geo.normalize_countries(['CN', 'cn', ' US ']) == ['CN', 'US']
    assert geo.normalize_countries('CN;US JP') == ['CN', 'US', 'JP']
    assert geo.normalize_countries(None) == []


def test_normalize_regions():
    assert geo.normalize_regions('cn-zj, us-ca') == ['CN-ZJ', 'US-CA']
    assert geo.normalize_regions(['CN_ZJ', 'CN/ZJ', 'cn-zj']) == ['CN-ZJ']
    assert geo.normalize_regions('ZJ, CN-, CN-ZJXXXX, 中国-浙江') == []


def test_normalize_cities():
    assert geo.normalize_cities('Hangzhou, hangzhou , Shanghai') == ['Hangzhou', 'Shanghai']
    assert geo.normalize_cities(['San  Francisco']) == ['San Francisco']


def test_normalize_drops_invalid():
    assert geo.normalize_countries('CHN, U1, , X, 中国') == []


# ---------- 判定矩阵 ----------
def test_disabled_always_allows(monkeypatch):
    monkeypatch.setattr(configs, 'GEO_RESTRICTION', _cfg(enabled=False, countries=['CN']))
    assert geo.check('1.2.3.4', '/login', country='CN')['allowed'] is True


def test_blacklist_blocks_listed(monkeypatch):
    monkeypatch.setattr(configs, 'GEO_RESTRICTION', _cfg(mode='blacklist', countries=['CN']))
    hit = geo.check('1.2.3.4', '/login', country='CN')
    assert hit['allowed'] is False and hit['reason'] == 'blacklisted'
    miss = geo.check('1.2.3.4', '/login', country='US')
    assert miss['allowed'] is True


def test_whitelist_only_allows_listed(monkeypatch):
    monkeypatch.setattr(configs, 'GEO_RESTRICTION', _cfg(mode='whitelist', countries=['CN']))
    assert geo.check('1.2.3.4', '/login', country='CN')['allowed'] is True
    blocked = geo.check('1.2.3.4', '/login', country='US')
    assert blocked['allowed'] is False and blocked['reason'] == 'not_in_whitelist'


def test_unknown_country_policy(monkeypatch):
    monkeypatch.setattr(configs, 'GEO_RESTRICTION', _cfg(mode='whitelist', countries=['CN'],
                                                         unknown='block'))
    v = geo.check('1.2.3.4', '/login', country='')
    assert v['allowed'] is False and v['reason'] == 'unknown'

    monkeypatch.setattr(configs, 'GEO_RESTRICTION', _cfg(mode='whitelist', countries=['CN'],
                                                         unknown='allow'))
    assert geo.check('1.2.3.4', '/login', country='')['allowed'] is True


def test_xx_and_t1_treated_as_unknown(monkeypatch):
    monkeypatch.setattr(configs, 'GEO_RESTRICTION', _cfg(mode='whitelist', countries=['XX'],
                                                         unknown='block'))
    # XX（Cloudflare 无法判定）/ T1（Tor）都按未知处理，不参与名单匹配
    assert geo.check('1.2.3.4', '/login', country='XX')['allowed'] is False
    assert geo.check('1.2.3.4', '/login', country='T1')['allowed'] is False


@pytest.mark.parametrize('path', [
    '/static/app.js', '/health', '/healthz', '/api/health',
    '/internal/cache', '/ip-audit', '/api/console/exec', '/favicon.ico',
])
def test_exempt_paths_always_allowed(monkeypatch, path):
    monkeypatch.setattr(configs, 'GEO_RESTRICTION', _cfg(mode='blacklist', countries=['CN']))
    v = geo.check('1.2.3.4', path, country='CN')
    assert v['allowed'] is True and v['reason'] == 'exempt_path'


@pytest.mark.parametrize('ip', ['127.0.0.1', '::1', '10.0.0.5', '192.168.1.2', '169.254.1.1'])
def test_local_ips_exempt(monkeypatch, ip):
    monkeypatch.setattr(configs, 'GEO_RESTRICTION', _cfg(mode='blacklist', countries=['CN']))
    v = geo.check(ip, '/login', country='CN')
    assert v['allowed'] is True and v['reason'] == 'local_ip'


def test_public_ip_not_exempt(monkeypatch):
    monkeypatch.setattr(configs, 'GEO_RESTRICTION', _cfg(mode='blacklist', countries=['CN']))
    assert geo.is_local_ip('8.8.8.8') is False


def test_region_rule_matches(monkeypatch):
    monkeypatch.setattr(configs, 'GEO_RESTRICTION', _cfg(regions=['CN-ZJ']))
    loc = {'country': 'CN', 'region': 'CN-ZJ', 'city': 'Hangzhou'}
    v = geo.check('1.2.3.4', '/login', location=loc)
    assert v['allowed'] is False and v['rule'] == 'region'
    # 同国不同省 → 不命中
    v2 = geo.check('1.2.3.4', '/login',
                   location={'country': 'CN', 'region': 'CN-GD', 'city': 'Shenzhen'})
    assert v2['allowed'] is True and v2['rule'] == ''


def test_city_rule_is_case_insensitive(monkeypatch):
    monkeypatch.setattr(configs, 'GEO_RESTRICTION', _cfg(cities=['Hangzhou']))
    for city in ('Hangzhou', 'hangzhou', 'HANGZHOU'):
        v = geo.check('1.2.3.4', '/login',
                      location={'country': 'CN', 'region': 'CN-ZJ', 'city': city})
        assert v['allowed'] is False and v['rule'] == 'city'


def test_country_rule_takes_priority(monkeypatch):
    monkeypatch.setattr(configs, 'GEO_RESTRICTION',
                        _cfg(countries=['CN'], regions=['CN-ZJ']))
    v = geo.check('1.2.3.4', '/login',
                  location={'country': 'CN', 'region': 'CN-ZJ', 'city': 'Hangzhou'})
    assert v['rule'] == 'country'


def test_whitelist_region_only(monkeypatch):
    monkeypatch.setattr(configs, 'GEO_RESTRICTION',
                        _cfg(mode='whitelist', regions=['CN-ZJ']))
    inside = geo.check('1.2.3.4', '/login',
                       location={'country': 'CN', 'region': 'CN-ZJ', 'city': ''})
    assert inside['allowed'] is True and inside['rule'] == 'region'
    outside = geo.check('1.2.3.4', '/login',
                        location={'country': 'CN', 'region': 'CN-GD', 'city': ''})
    assert outside['allowed'] is False and outside['reason'] == 'not_in_whitelist'


def test_region_without_data_does_not_match(monkeypatch):
    """没拿到省州（未开 CF 位置头 / Country 库）时，省州规则不命中。"""
    monkeypatch.setattr(configs, 'GEO_RESTRICTION', _cfg(regions=['CN-ZJ']))
    v = geo.check('1.2.3.4', '/login', location={'country': 'CN', 'region': '', 'city': ''})
    assert v['allowed'] is True and v['rule'] == ''


# ---------- 在线兜底查询 ----------
def _lookup_cfg(**kw):
    base = {'enabled': True, 'provider': 'ip-api', 'url_template': '', 'token': '',
            'timeout': 1.5, 'cache_ttl_hours': 24}
    base.update(kw)
    return base


def test_online_url_for_providers(monkeypatch):
    monkeypatch.setattr(configs, 'GEO_LOOKUP', _lookup_cfg(provider='ip-api'))
    assert geo._online_url('1.2.3.4').startswith('http://ip-api.com/json/1.2.3.4')
    monkeypatch.setattr(configs, 'GEO_LOOKUP', _lookup_cfg(provider='ipapi'))
    assert geo._online_url('1.2.3.4') == 'https://ipapi.co/1.2.3.4/json/'
    monkeypatch.setattr(configs, 'GEO_LOOKUP',
                        _lookup_cfg(provider='custom',
                                    url_template='https://x.test/{ip}?k={token}', token='T'))
    assert geo._online_url('1.2.3.4') == 'https://x.test/1.2.3.4?k=T'
    # 非 http(s) 模板被拒绝
    monkeypatch.setattr(configs, 'GEO_LOOKUP',
                        _lookup_cfg(provider='custom', url_template='file:///{ip}'))
    assert geo._online_url('1.2.3.4') == ''


@pytest.mark.parametrize('payload,expect', [
    ({'status': 'success', 'countryCode': 'CN', 'region': 'ZJ', 'city': 'Hangzhou'},
     {'country': 'CN', 'region': 'CN-ZJ', 'city': 'Hangzhou'}),
    ({'country_code': 'US', 'region_code': 'CA', 'city': 'San Jose'},
     {'country': 'US', 'region': 'US-CA', 'city': 'San Jose'}),
    ({'country_code': 'DE', 'region': 'Bavaria', 'city': 'Munich'},
     {'country': 'DE', 'region': 'DE-BY', 'city': 'Munich'}),   # 已收录：Bavaria → BY
    ({'country_code': 'CH', 'region': 'Zurich', 'city': 'Zurich'},
     {'country': 'CH', 'region': '', 'city': 'Zurich'}),        # 未收录国家的省名 → 丢弃
    ({'status': 'fail', 'message': 'private range'}, {'country': '', 'region': '', 'city': ''}),
    ({'success': False, 'message': 'invalid'}, {'country': '', 'region': '', 'city': ''}),
    ({'country_code': 'XX'}, {'country': '', 'region': '', 'city': ''}),
    # ipinfo.io：region 是省州名称，靠内置映射表转代码
    ({'ip': '1.2.3.4', 'city': 'Mountain View', 'region': 'California',
      'country': 'US'}, {'country': 'US', 'region': 'US-CA', 'city': 'Mountain View'}),
    ({'ip': '1.2.3.4', 'city': 'Hangzhou', 'region': 'Zhejiang', 'country': 'CN'},
     {'country': 'CN', 'region': 'CN-ZJ', 'city': 'Hangzhou'}),
    ({'ip': '1.2.3.4', 'city': 'Toronto', 'region': 'Ontario', 'country': 'CA'},
     {'country': 'CA', 'region': 'CA-ON', 'city': 'Toronto'}),
    ({'ip': '1.2.3.4', 'city': 'Sydney', 'region': 'New South Wales', 'country': 'AU'},
     {'country': 'AU', 'region': 'AU-NSW', 'city': 'Sydney'}),
    # 未收录的州名 → 只保留国家与城市
    ({'city': 'Zurich', 'region': 'Zurich', 'country': 'CH'},
     {'country': 'CH', 'region': '', 'city': 'Zurich'}),
    # 私有地址
    ({'ip': '10.0.0.1', 'bogon': True}, {'country': '', 'region': '', 'city': ''}),
])
def test_parse_online_payload(payload, expect):
    assert geo.parse_online_payload(payload) == expect


def test_region_name_to_code_suffixes():
    assert geo._region_name_to_code('US', 'California') == 'CA'
    assert geo._region_name_to_code('US', 'State of California') == ''   # 前缀不处理
    assert geo._region_name_to_code('CA', 'Ontario Province') == 'ON'
    assert geo._region_name_to_code('CN', 'Inner Mongolia Autonomous Region') == 'NM'
    assert geo._region_name_to_code('CH', 'Zurich') == ''


def test_ipinfo_url_token_handling(monkeypatch):
    monkeypatch.setattr(configs, 'GEO_LOOKUP', _lookup_cfg(provider='ipinfo', token=''))
    assert geo._online_url('1.2.3.4') == 'https://ipinfo.io/1.2.3.4/json'
    monkeypatch.setattr(configs, 'GEO_LOOKUP', _lookup_cfg(provider='ipinfo', token='T'))
    assert geo._online_url('1.2.3.4') == 'https://ipinfo.io/1.2.3.4/json?token=T'


@pytest.mark.asyncio
async def test_lookup_online_disabled_skips_network(monkeypatch):
    monkeypatch.setattr(configs, 'GEO_LOOKUP', _lookup_cfg(enabled=False))
    called = []
    monkeypatch.setattr(geo, '_http_get_json', lambda *a: called.append(1) or {})
    assert (await geo.lookup_online('1.2.3.4'))['country'] == ''
    assert called == []


@pytest.mark.asyncio
async def test_lookup_online_skips_private_ip(monkeypatch):
    monkeypatch.setattr(configs, 'GEO_LOOKUP', _lookup_cfg())
    called = []
    monkeypatch.setattr(geo, '_http_get_json', lambda *a: called.append(1) or {})
    assert (await geo.lookup_online('10.0.0.1'))['country'] == ''
    assert called == []


@pytest.mark.asyncio
async def test_lookup_online_uses_cache(monkeypatch):
    monkeypatch.setattr(configs, 'GEO_LOOKUP', _lookup_cfg())
    monkeypatch.setattr(geo, '_cache_get',
                        lambda ip: {'country': 'CN', 'region': 'CN-ZJ', 'city': 'Hangzhou'})
    called = []
    monkeypatch.setattr(geo, '_http_get_json', lambda *a: called.append(1) or {})
    loc = await geo.lookup_online('1.2.3.4')
    assert loc['country'] == 'CN' and loc['source'] == 'online'
    assert called == []


@pytest.mark.asyncio
async def test_lookup_online_fetch_and_cache(monkeypatch):
    monkeypatch.setattr(configs, 'GEO_LOOKUP', _lookup_cfg())
    monkeypatch.setattr(geo, '_cache_get', lambda ip: None)
    stored = {}
    monkeypatch.setattr(geo, '_cache_set',
                        lambda ip, val, ttl: stored.update({'v': val, 'ttl': ttl}))
    monkeypatch.setattr(geo, '_http_get_json',
                        lambda url, timeout: {'status': 'success', 'countryCode': 'CN',
                                              'region': 'ZJ', 'city': 'Hangzhou'})
    loc = await geo.lookup_online('1.2.3.4')
    assert loc == {'country': 'CN', 'region': 'CN-ZJ', 'city': 'Hangzhou',
                   'source': 'online'}
    assert stored['ttl'] == 24 * 3600


@pytest.mark.asyncio
async def test_lookup_online_failure_negative_cached(monkeypatch):
    monkeypatch.setattr(configs, 'GEO_LOOKUP', _lookup_cfg())
    monkeypatch.setattr(geo, '_cache_get', lambda ip: None)
    stored = {}
    monkeypatch.setattr(geo, '_cache_set', lambda ip, val, ttl: stored.update({'ttl': ttl}))

    def boom(url, timeout):
        raise OSError('network down')

    monkeypatch.setattr(geo, '_http_get_json', boom)
    loc = await geo.lookup_online('1.2.3.4')
    assert loc['country'] == ''
    assert stored['ttl'] == 600          # 失败/查不到：10 分钟后再试


@pytest.mark.asyncio
async def test_resolve_for_check_falls_back_online(monkeypatch):
    monkeypatch.setattr(geo, 'resolve_location',
                        lambda ip='': {'country': '', 'region': '', 'city': '',
                                       'source': ''})
    monkeypatch.setattr(configs, 'GEO_LOOKUP', _lookup_cfg())
    monkeypatch.setattr(geo, '_cache_get',
                        lambda ip: {'country': 'CN', 'region': 'CN-ZJ', 'city': 'Hangzhou'})
    loc = await geo.resolve_location_for_check('1.2.3.4')
    assert loc['country'] == 'CN' and loc['source'] == 'online'


@pytest.mark.asyncio
async def test_resolve_for_check_local_hit_skips_online(monkeypatch):
    monkeypatch.setattr(geo, 'resolve_location',
                        lambda ip='': {'country': 'JP', 'region': '', 'city': '',
                                       'source': 'cloudflare'})
    monkeypatch.setattr(configs, 'GEO_LOOKUP', _lookup_cfg())
    called = []

    async def fake_online(ip):
        called.append(1)
        return {'country': '', 'region': '', 'city': '', 'source': ''}

    monkeypatch.setattr(geo, 'lookup_online', fake_online)
    loc = await geo.resolve_location_for_check('1.2.3.4')
    assert loc['country'] == 'JP' and called == []


# ---------- 通配符规则 ----------
def test_normalize_regions_keeps_wildcards():
    assert geo.normalize_regions('us-*, CN-ZJ*') == ['US-*', 'CN-ZJ*']
    assert geo.normalize_regions('*-CA') == []          # 国家部分不允许通配
    assert geo.normalize_regions('US-******') == []     # 过长


def test_region_wildcard_matches_any_state(monkeypatch):
    monkeypatch.setattr(configs, 'GEO_RESTRICTION', _cfg(regions=['US-*']))
    for region in ('US-CA', 'US-NY', 'US-TX'):
        v = geo.check('1.2.3.4', '/login',
                      location={'country': 'US', 'region': region, 'city': ''})
        assert v['allowed'] is False and v['rule'] == 'region'
    # 其他国家不受影响
    v2 = geo.check('1.2.3.4', '/login',
                   location={'country': 'CA', 'region': 'CA-ON', 'city': ''})
    assert v2['allowed'] is True


def test_city_wildcard_prefix_and_suffix(monkeypatch):
    monkeypatch.setattr(configs, 'GEO_RESTRICTION', _cfg(cities=['San*', '*zhou']))
    for city in ('San Francisco', 'San Jose', 'Hangzhou', 'Guangzhou', 'SUZHOU'):
        v = geo.check('1.2.3.4', '/login',
                      location={'country': 'CN', 'region': '', 'city': city})
        assert v['allowed'] is False and v['rule'] == 'city', city
    for city in ('Los Angeles', 'Shanghai', 'Chengdu'):
        v = geo.check('1.2.3.4', '/login',
                      location={'country': 'CN', 'region': '', 'city': city})
        assert v['allowed'] is True, city


def test_city_question_mark_wildcard(monkeypatch):
    monkeypatch.setattr(configs, 'GEO_RESTRICTION', _cfg(cities=['S?n Francisco']))
    hit = geo.check('1.2.3.4', '/login',
                    location={'country': 'US', 'region': '', 'city': 'San Francisco'})
    assert hit['allowed'] is False
    miss = geo.check('1.2.3.4', '/login',
                     location={'country': 'US', 'region': '', 'city': 'Sann Francisco'})
    assert miss['allowed'] is True


def test_wildcard_in_whitelist(monkeypatch):
    monkeypatch.setattr(configs, 'GEO_RESTRICTION',
                        _cfg(mode='whitelist', regions=['CN-*']))
    inside = geo.check('1.2.3.4', '/login',
                       location={'country': 'CN', 'region': 'CN-ZJ', 'city': ''})
    assert inside['allowed'] is True and inside['rule'] == 'region'
    outside = geo.check('1.2.3.4', '/login',
                        location={'country': 'US', 'region': 'US-CA', 'city': ''})
    assert outside['allowed'] is False


def test_compiled_cache_refreshes_on_config_change(monkeypatch):
    monkeypatch.setattr(configs, 'GEO_RESTRICTION', _cfg(regions=['US-CA']))
    loc = {'country': 'US', 'region': 'US-NY', 'city': ''}
    assert geo.check('1.2.3.4', '/login', location=loc)['allowed'] is True
    # 热改配置（同一 dict 原地更新也要生效）
    monkeypatch.setattr(configs, 'GEO_RESTRICTION', _cfg(regions=['US-*']))
    assert geo.check('1.2.3.4', '/login', location=loc)['allowed'] is False


def test_countries_do_not_accept_wildcards(monkeypatch):
    monkeypatch.setattr(configs, 'GEO_RESTRICTION', _cfg(countries=['*', 'U*']))
    v = geo.check('1.2.3.4', '/login',
                  location={'country': 'US', 'region': '', 'city': ''})
    assert v['allowed'] is True and v['rule'] == ''


# ---------- ops_settings 校验 ----------
def test_ops_settings_csv_coerce():
    assert ops_settings._coerce('csv_country', 'cn, us,CN', (0, 500)) == ['CN', 'US']
    assert ops_settings._coerce('csv_country', ['JP', 'jp'], (0, 500)) == ['JP']
    assert ops_settings._coerce('csv_region', 'cn-zj, US-CA', (0, 1000)) == ['CN-ZJ', 'US-CA']
    assert ops_settings._coerce('csv_city', 'Hangzhou, shanghai', (0, 2000)) == ['Hangzhou', 'shanghai']


def test_ops_settings_enum_coerce():
    assert ops_settings._coerce('enum', 'WHITELIST', ('blacklist', 'whitelist')) == 'whitelist'
    with pytest.raises(ValueError):
        ops_settings._coerce('enum', 'nope', ('blacklist', 'whitelist'))


def test_ops_settings_section_registered():
    assert 'geo_restriction' in ops_settings._SCHEMA
    assert ops_settings._SECTION_TARGET['geo_restriction'] == 'GEO_RESTRICTION'


# ---------- WS 场景的国家解析 ----------
def test_resolve_country_ws_trusts_only_trusted_remote(monkeypatch):
    headers = {'CF-IPCountry': 'cn'}
    monkeypatch.setattr(geo, '_trusted_remote', lambda remote: False)
    assert geo.resolve_country_ws(headers, '1.2.3.4') == ''      # 非受信代理 → 忽略头
    monkeypatch.setattr(geo, '_trusted_remote', lambda remote: True)
    assert geo.resolve_country_ws(headers, '1.2.3.4') == 'CN'    # 受信代理 → 采信
    assert geo.resolve_country_ws({'CF-IPCountry': 'XX'}, '1.2.3.4') == ''  # XX = 未知


# ---------- 中间件接入 ----------
@pytest.mark.asyncio
async def test_middleware_blocks_and_allows(client, monkeypatch):
    from APIProxy import geo_restriction as _geo
    monkeypatch.setattr(configs, 'GEO_RESTRICTION',
                        _cfg(mode='blacklist', countries=['CN']))
    # 测试客户端来源是 127.0.0.1，先关掉内网豁免，模拟公网请求
    monkeypatch.setattr(_geo, 'is_local_ip', lambda ip: False)
    monkeypatch.setattr(_geo, 'resolve_location',
                        lambda ip='': {'country': 'CN', 'region': 'CN-ZJ',
                                       'city': 'Hangzhou', 'source': 'cloudflare'})

    # 浏览器导航 → 静态提示页
    resp = await client.get('/login')
    assert resp.status_code == 403
    body = await resp.get_data(as_text=True)
    assert 'not available in your region' in body.lower()

    # API 路径 → JSON（带机器可读 code）
    resp_api = await client.get('/api/models')
    assert resp_api.status_code == 403
    data = await resp_api.get_json()
    assert data['code'] == 'geo_blocked' and data['country'] == 'CN'

    # 白名单放行
    monkeypatch.setattr(configs, 'GEO_RESTRICTION',
                        _cfg(mode='whitelist', countries=['CN']))
    ok = await client.get('/login')
    assert ok.status_code == 200


@pytest.mark.asyncio
async def test_middleware_exempt_static(client, monkeypatch):
    from APIProxy import geo_restriction as _geo
    monkeypatch.setattr(configs, 'GEO_RESTRICTION',
                        _cfg(mode='blacklist', countries=['CN']))
    monkeypatch.setattr(_geo, 'is_local_ip', lambda ip: False)
    monkeypatch.setattr(_geo, 'resolve_location',
                        lambda ip='': {'country': 'CN', 'region': 'CN-ZJ',
                                       'city': 'Hangzhou', 'source': 'cloudflare'})
    resp = await client.get('/static/vendor/purify.min.js')
    assert resp.status_code == 200


# ---------- 后台设置页 / 接口 ----------
@pytest.mark.asyncio
async def test_admin_page_and_api_expose_geo(admin_client):
    page = await admin_client.get('/admin/settings')
    assert page.status_code == 200
    html = await page.get_data(as_text=True)
    for needle in ('geo-enabled', 'geo-mode', 'geo-countries', 'geo-regions',
                   'geo-cities', 'gl-enabled', 'gl-provider', 'gl-url',
                   'saveGeoRestriction'):
        assert needle in html

    api = await admin_client.get('/api/admin/ops-settings')
    assert api.status_code == 200
    data = await api.get_json()
    assert 'geo_restriction' in data
    assert 'geo_restriction' in (data.get('overridden') or {})
