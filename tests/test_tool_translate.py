# -*- coding: utf-8 -*-
"""工具调用双向翻译层（tool_translate）测试。

覆盖：能力判定、结构化工具提示词、请求侧字段翻译/剥离、历史消息翻译、
响应侧动作 JSON 解析（多种写法 + 白名单）、流式状态机（分流/补发/usage）。
"""
import json

import pytest

from APIProxy import tool_translate as tt
from APIProxy import configs, upstreams


TOOLS = [{'type': 'function', 'function': {
    'name': 'get_weather', 'description': '查询天气',
    'parameters': {'type': 'object', 'properties': {'city': {'type': 'string'}},
                   'required': ['city']}}}]
WEAK = [{'name': 'weak', 'tool_calls': False, 'model_configs': {},
         'tool_prompt_placement': 'system'}]


def _req(**extra):
    base = {'model': 'm', 'messages': [{'role': 'user', 'content': '北京天气？'}],
            'tools': TOOLS}
    base.update(extra)
    return base


def _chunk(content=None, **extra):
    d = {'id': 'c1', 'object': 'chat.completion.chunk', 'created': 1, 'model': 'm'}
    if content is not None:
        d['choices'] = [{'index': 0, 'delta': {'content': content}, 'finish_reason': None}]
    else:
        d['choices'] = [{'index': 0, 'delta': {}, 'finish_reason': 'stop'}]
    d.update(extra)
    return d


# ---------- 能力判定 ----------

def test_plan_default_off():
    """默认认为上游支持原生 FC：不声明就是零影响。"""
    assert tt.plan_for(_req(), 'strong', 'm',
                       [{'name': 'strong', 'model_configs': {}}]) is None


def test_plan_no_translatable_fields():
    """没有工具/相关字段时，即使上游声明不支持也不改写。"""
    assert tt.plan_for({'model': 'm', 'messages': []}, 'weak', 'm', WEAK) is None


def test_plan_upstream_level_off():
    p = tt.plan_for(_req(), 'weak', 'm', WEAK)
    assert p is not None and p.placement == 'system'
    assert p.tools[0]['name'] == 'get_weather'


def test_plan_model_level_off():
    ups = [{'name': 'u', 'tool_calls': True,
            'model_configs': {'m': {'tool_calls': False,
                                    'tool_prompt_placement': 'user'}}}]
    p = tt.plan_for(_req(), 'u', 'm', ups)
    assert p is not None and p.placement == 'user'


def test_plan_mapped_model_name():
    """模型映射后名字不同，也能命中按模型配置。"""
    ups = [{'name': 'u', 'tool_calls': True,
            'model_configs': {'real-model': {'tool_calls': False}}}]
    assert tt.plan_for(_req(), 'u', 'alias', ups, mapped_model='real-model') is not None


def test_plan_model_override_upstream():
    """上游整体不支持，但某模型明确支持 -> 该模型不启用翻译。"""
    ups = [{'name': 'u', 'tool_calls': False,
            'model_configs': {'m': {'tool_calls': True}}}]
    assert tt.plan_for(_req(), 'u', 'm', ups) is None


def test_plan_explicit_force():
    ups = [{'name': 'u', 'tool_calls': True, 'model_configs': {'m': {'tool_translate': True}}}]
    assert tt.plan_for(_req(), 'u', 'm', ups) is not None
    ups2 = [{'name': 'u', 'tool_calls': False, 'model_configs': {'m': {'tool_translate': False}}}]
    assert tt.plan_for(_req(), 'u', 'm', ups2) is None


def test_plan_unknown_upstream():
    assert tt.plan_for(_req(), 'missing', 'm', WEAK) is None


# ---------- 结构化工具提示词 ----------

def test_protocol_prompt_contains_definition_and_markers():
    p = tt.plan_for(_req(), 'weak', 'm', WEAK)
    s = tt.build_protocol_prompt(p)
    assert tt._MARK_BEGIN in s and tt._MARK_END in s
    assert 'get_weather' in s and '"action"' in s
    assert 'AVAILABLE TOOLS' in s


def test_fields_only_prompt_when_no_tools():
    """只有字段约束、没有 tools 时不套用工具调用协议。"""
    req = {'model': 'm', 'messages': [], 'response_format': {'type': 'json_object'}}
    p = tt.plan_for(req, 'weak', 'm', WEAK)
    assert p is not None and p.tools == []
    s = tt.build_protocol_prompt(p)
    assert 'AVAILABLE TOOLS' not in s and 'JSON object' in s


# ---------- 请求侧翻译 ----------

@pytest.mark.parametrize('placement,expect_sys,expect_user', [
    ('system', True, False),
    ('user', False, True),
    ('both', True, True),
])
def test_apply_request_placement(placement, expect_sys, expect_user):
    ups = [{'name': 'w', 'tool_calls': False, 'tool_prompt_placement': placement,
            'model_configs': {}}]
    p = tt.plan_for(_req(), 'w', 'm', ups)
    out = tt.apply_request(_req(), p)
    sys_text = '\n'.join(str(m.get('content')) for m in out['messages']
                         if m.get('role') == 'system')
    user_text = '\n'.join(str(m.get('content')) for m in out['messages']
                          if m.get('role') == 'user')
    has_sys = tt._MARK_BEGIN in sys_text
    has_user = tt._MARK_BEGIN in user_text or tt._REMINDER[:20] in user_text
    assert bool(has_sys) == expect_sys
    assert bool(has_user) == expect_user


def test_apply_request_strips_unsafe_keeps_safe():
    req = _req(tool_choice='required', parallel_tool_calls=False,
               response_format={'type': 'json_object'}, reasoning_effort='high',
               temperature=0.5, max_tokens=800, stop=['END'], seed=7,
               user='u1', metadata={'a': 1})
    p = tt.plan_for(req, 'weak', 'm', WEAK)
    out = tt.apply_request(req, p)
    for k in ('tools', 'tool_choice', 'parallel_tool_calls', 'response_format',
              'reasoning_effort', 'user', 'metadata'):
        assert k not in out, f'{k} 应剥离'
    for k in ('temperature', 'max_tokens', 'stop', 'seed'):
        assert k in out, f'{k} 应保留透传'


def test_apply_request_field_notes():
    req = _req(tool_choice='required', parallel_tool_calls=False,
               response_format={'type': 'json_object'}, seed=7, stop=['END'],
               n=2, frequency_penalty=0.3)
    p = tt.plan_for(req, 'weak', 'm', WEAK)
    notes = '\n'.join(p.notes)
    assert 'MUST call at least one tool' in notes
    assert 'at most ONE tool' in notes
    assert 'valid JSON object' in notes
    assert 'seed' in notes.lower() and '7' in notes
    assert 'stop sequence' in notes
    assert '2 alternatives' in notes
    assert 'frequency penalty' in notes


def test_apply_request_max_completion_tokens_normalized():
    req = _req(max_completion_tokens=900)
    p = tt.plan_for(req, 'weak', 'm', WEAK)
    out = tt.apply_request(req, p)
    assert 'max_completion_tokens' not in out
    assert out['max_tokens'] == 900


def test_apply_request_strict_tool_note():
    tools = [{'type': 'function', 'function': {
        'name': 'fx', 'strict': True, 'parameters': {}}}]
    req = _req(tools=tools)
    p = tt.plan_for(req, 'weak', 'm', WEAK)
    assert any('strict' in n for n in p.notes)


def test_apply_request_keeps_existing_system():
    req = _req(messages=[{'role': 'system', 'content': '你是助手'},
                         {'role': 'user', 'content': '北京天气？'}])
    p = tt.plan_for(req, 'weak', 'm', WEAK)
    out = tt.apply_request(req, p)
    assert out['messages'][0]['content'].startswith('你是助手')
    assert tt._MARK_BEGIN in out['messages'][0]['content']


def test_apply_request_translates_history_tool_messages():
    req = _req(messages=[
        {'role': 'user', 'content': '天气'},
        {'role': 'assistant', 'content': '', 'tool_calls': [
            {'id': 'call_1', 'type': 'function',
             'function': {'name': 'get_weather', 'arguments': '{"city":"北京"}'}}]},
        {'role': 'tool', 'tool_call_id': 'call_1', 'content': '晴 25℃'},
    ])
    p = tt.plan_for(req, 'weak', 'm', WEAK)
    out = tt.apply_request(req, p)
    # 上游不该再看到 tool_calls / role=tool
    assert all('tool_calls' not in m for m in out['messages'])
    assert all(m.get('role') != 'tool' for m in out['messages'])
    joined = '\n'.join(str(m.get('content')) for m in out['messages'])
    assert '[Previous tool call]' in joined and '[Tool result]' in joined
    assert '晴 25℃' in joined


def test_apply_request_legacy_functions_and_function_call():
    req = {'model': 'm', 'messages': [{'role': 'user', 'content': 'x'}],
           'functions': [{'name': 'fx', 'parameters': {}}],
           'function_call': {'name': 'fx'}}
    p = tt.plan_for(req, 'weak', 'm', WEAK)
    assert p is not None and p.tools[0]['name'] == 'fx'
    out = tt.apply_request(req, p)
    assert 'functions' not in out and 'function_call' not in out
    assert any('fx' in n for n in p.notes)


def test_apply_request_does_not_mutate_original():
    req = _req()
    p = tt.plan_for(req, 'weak', 'm', WEAK)
    tt.apply_request(req, p)
    assert 'tools' in req and len(req['messages']) == 1


# ---------- 响应侧解析 ----------

@pytest.mark.parametrize('text', [
    '{"action":"tool_call","calls":[{"name":"get_weather","arguments":{"city":"北京"}}]}',
    '```json\n{"action":"tool_call","calls":[{"name":"get_weather","arguments":{"city":"北京"}}]}\n```',
    '{"tool_calls":[{"function":{"name":"get_weather","arguments":"{\\"city\\":\\"北京\\"}"}}]}',
    '{"tool":"get_weather","arguments":{"city":"北京"}}',
    '{"name":"get_weather","arguments":{"city":"北京"}}',
    '[{"name":"get_weather","arguments":{"city":"北京"}}]',
])
def test_parse_action_variants(text):
    calls = tt._parse_action(text, {'get_weather'})
    assert calls and calls[0][0] == 'get_weather'
    assert calls[0][1]['city'] == '北京'


def test_parse_action_whitelist_rejects_unknown():
    assert tt._parse_action(
        '{"action":"tool_call","calls":[{"name":"unknown","arguments":{}}]}',
        {'get_weather'}) is None


def test_parse_action_ignores_final_action():
    assert tt._parse_action('{"action":"final","content":"hi"}', {'get_weather'}) is None


def test_extract_json_from_surrounding_text():
    assert tt._extract_json_object('前缀 {"a":1} 后缀') == {'a': 1}


def test_strip_fence_does_not_harm_markdown():
    s = '示例：\n```python\nprint(1)\n```'
    assert tt._strip_fence(s) == s


def test_text_without_action_keeps_prose():
    s = '好的\n{"action":"tool_call","calls":[{"name":"get_weather","arguments":{}}]}\n以上'
    assert '好的' in tt._text_without_action(s)
    assert '以上' in tt._text_without_action(s)


# ---------- 非流式响应翻译 ----------

def test_apply_response_tool_calls():
    p = tt.plan_for(_req(), 'weak', 'm', WEAK)
    r = {'choices': [{'index': 0, 'finish_reason': 'stop', 'message': {
        'role': 'assistant',
        'content': '{"action":"tool_call","calls":[{"name":"get_weather","arguments":{"city":"北京"}}]}'}}]}
    out = tt.apply_response(r, p)
    m = out['choices'][0]['message']
    assert m['content'] is None
    assert out['choices'][0]['finish_reason'] == 'tool_calls'
    tc = m['tool_calls'][0]
    assert tc['type'] == 'function' and tc['id'].startswith('call_')
    assert tc['function']['name'] == 'get_weather'
    assert json.loads(tc['function']['arguments']) == {'city': '北京'}


def test_apply_response_plain_text_untouched():
    p = tt.plan_for(_req(), 'weak', 'm', WEAK)
    r = {'choices': [{'index': 0, 'finish_reason': 'stop',
                      'message': {'role': 'assistant', 'content': '北京今天晴。'}}]}
    assert tt.apply_response(r, p)['choices'][0]['message']['content'] == '北京今天晴。'


def test_apply_response_unknown_tool_not_translated():
    p = tt.plan_for(_req(), 'weak', 'm', WEAK)
    r = {'choices': [{'index': 0, 'finish_reason': 'stop', 'message': {
        'role': 'assistant',
        'content': '{"action":"tool_call","calls":[{"name":"nope","arguments":{}}]}'}}]}
    out = tt.apply_response(r, p)
    assert 'tool_calls' not in out['choices'][0]['message']


def test_apply_response_json_answer_not_harmed():
    """普通 JSON 回答（response_format）不该被当成动作。"""
    p = tt.plan_for(_req(), 'weak', 'm', WEAK)
    r = {'choices': [{'index': 0, 'finish_reason': 'stop',
                      'message': {'role': 'assistant', 'content': '```json\n{"result":"ok"}\n```'}}]}
    assert tt.apply_response(r, p)['choices'][0]['message']['content'] == '{"result":"ok"}'


# ---------- 流式状态机 ----------

def test_stream_plain_text_zero_latency():
    p = tt.plan_for(_req(), 'weak', 'm', WEAK)
    s = tt.StreamToolTranslator(p, 'm')
    c = _chunk('这是一段普通回答')
    assert s.feed_chunk(c) == [c]          # 首个字块立即透传
    assert s.feed_chunk(_chunk('，继续说')) == [_chunk('，继续说')]
    assert s.flush_chunks() == []


def test_stream_action_translated():
    p = tt.plan_for(_req(), 'weak', 'm', WEAK)
    s = tt.StreamToolTranslator(p, 'm')
    parts = ['{"action":"tool_call"', ',"calls":[{"name":"get_weather",',
             '"arguments":{"city":"北京"}}]}']
    emitted = []
    for x in parts:
        emitted += s.feed_chunk(_chunk(x))
    assert emitted == []                   # 动作 JSON 整段缓冲
    emitted += s.feed_chunk(_chunk())
    emitted += s.flush_chunks()
    tc_chunks = [c for c in emitted
                 if 'tool_calls' in ((c.get('choices') or [{}])[0].get('delta') or {})]
    assert len(tc_chunks) == 1
    tc = tc_chunks[0]['choices'][0]['delta']['tool_calls'][0]
    assert tc['function']['name'] == 'get_weather'
    fr = [c['choices'][0]['finish_reason'] for c in emitted
          if (c.get('choices') or [{}])[0].get('finish_reason')]
    assert 'tool_calls' in fr


def test_stream_usage_chunk_preserved():
    p = tt.plan_for(_req(), 'weak', 'm', WEAK)
    s = tt.StreamToolTranslator(p, 'm')
    s.feed_chunk(_chunk('{"action":"tool_call","calls":[{"name":"get_weather","arguments":{}}]}'))
    usage = {'id': 'c1', 'choices': [], 'usage': {'completion_tokens': 20}}
    assert s.feed_chunk(usage) == []
    assert any('usage' in c for c in s.flush_chunks())


def test_stream_parse_failure_replays_original():
    """缓冲了但解析失败：原文必须一字不丢地补发。"""
    p = tt.plan_for(_req(), 'weak', 'm', WEAK)
    s = tt.StreamToolTranslator(p, 'm')
    first, second = _chunk('{"not_an_action":'), _chunk(' 123}')
    assert s.feed_chunk(first) == []
    assert s.feed_chunk(second) == []
    out = s.flush_chunks()
    assert first in out and second in out


def test_stream_giveup_long_plain_json():
    """以 { 开头但很长且无动作关键字 -> 退回透传，不整段憋住。"""
    p = tt.plan_for(_req(), 'weak', 'm', WEAK)
    s = tt.StreamToolTranslator(p, 'm')
    long_json = '{"data":"' + ('x' * 600) + '"}'
    out = s.feed_chunk(_chunk(long_json))
    assert out, '超过放弃阈值应退回透传'
    assert s.flush_chunks() == []


def test_stream_no_tools_never_buffers():
    req = {'model': 'm', 'messages': [], 'response_format': {'type': 'json_object'}}
    p = tt.plan_for(req, 'weak', 'm', WEAK)
    s = tt.StreamToolTranslator(p, 'm')
    c = _chunk('{"a":1}')
    assert s.feed_chunk(c) == [c]
    assert s.flush_chunks() == []


def test_stream_whitespace_prefix_then_action():
    p = tt.plan_for(_req(), 'weak', 'm', WEAK)
    s = tt.StreamToolTranslator(p, 'm')
    assert s.feed_chunk(_chunk('\n  ')) == []
    s.feed_chunk(_chunk('{"action":"tool_call","calls":[{"name":"get_weather","arguments":{}}]}'))
    out = s.flush_chunks()
    assert any('tool_calls' in ((c.get('choices') or [{}])[0].get('delta') or {}) for c in out)


# ---------- 配置透传 ----------

def test_normalize_model_configs_preserves_tool_fields():
    out = configs._normalize_model_configs({
        'm': {'modalities': ['text'], 'tool_calls': False,
              'tool_prompt_placement': 'user', 'tool_translate': True}})
    assert out['m']['tool_calls'] is False
    assert out['m']['tool_prompt_placement'] == 'user'
    assert out['m']['tool_translate'] is True


def test_normalize_model_configs_defaults_untouched():
    out = configs._normalize_model_configs({'m': {'thinking': True}})
    assert 'tool_calls' not in out['m']


def test_normalize_upstreams_tool_fields():
    out = configs._normalize_upstreams([{
        'name': 'u', 'base_url': 'https://x', 'api_key': 'k',
        'tool_calls': False, 'tool_prompt_placement': 'both'}])
    assert out[0]['tool_calls'] is False
    assert out[0]['tool_prompt_placement'] == 'both'
    assert out[0]['raw_mode'] is False


def test_normalize_upstream_payload_tool_fields():
    from APIProxy import core
    norm, err = core._normalize_upstream_payload({
        'name': 'u', 'base_url': 'x', 'api_key': 'k',
        'tool_calls': False, 'tool_prompt_placement': 'user'})
    assert err is None
    assert norm['tool_calls'] is False
    assert norm['tool_prompt_placement'] == 'user'
    norm2, _ = core._normalize_upstream_payload({'name': 'u', 'base_url': 'x', 'api_key': 'k'})
    assert norm2['tool_calls'] is True


def test_reload_from_db_reads_tool_columns(monkeypatch, tmp_path):
    """存量库没有新列时，补列后默认视为支持 FC，绝不误启用翻译。"""
    import sqlite3
    from APIProxy import db as db_mod
    dbfile = str(tmp_path / 'upstreams.db')

    def _conn():
        c = sqlite3.connect(dbfile)
        c.row_factory = sqlite3.Row
        return c

    c = _conn()
    c.execute("""CREATE TABLE upstreams (
        name TEXT PRIMARY KEY, base_url TEXT, api_key TEXT, api_keys TEXT,
        priority INTEGER, weight INTEGER, enabled INTEGER,
        disabled_models TEXT, model_configs TEXT, raw_mode INTEGER)""")
    c.execute("INSERT INTO upstreams (name, base_url, api_key, priority) "
              "VALUES ('old', 'https://x', 'k', 1)")
    c.commit()
    c.close()

    # ensure_upstream_columns 会 close 连接，故每次给一个新连接（共享同一个文件）
    monkeypatch.setattr(db_mod, 'get_conn', _conn)
    monkeypatch.setattr(db_mod, 'is_postgres', lambda: False)
    # 该函数会覆写全局 UPSTREAMS / 客户端注册表，占位以便 monkeypatch 自动恢复
    monkeypatch.setattr(configs, 'UPSTREAMS', configs.UPSTREAMS)
    monkeypatch.setattr(upstreams, '_CLIENTS', upstreams._CLIENTS)
    monkeypatch.setattr(upstreams, '_KEY_CLIENTS', upstreams._KEY_CLIENTS)

    n = upstreams.reload_upstreams_from_db()
    assert n == 1
    u = [x for x in configs.UPSTREAMS if x['name'] == 'old'][0]
    assert u['tool_calls'] is True
    assert u['tool_prompt_placement'] == 'system'
