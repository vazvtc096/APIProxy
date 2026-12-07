# -*- coding: utf-8 -*-
"""双向翻译层产出的 tool_calls 在各兼容出口不丢失。"""
import json

from APIProxy import core_proxy_utils as cu
from APIProxy import tool_translate as tt
from APIProxy.routes import claude_compat as cc
from APIProxy.routes import chat_proxy as cp
from APIProxy.routes import playground as pg


def _result_with_tool_calls():
    return {
        'choices': [{
            'index': 0, 'finish_reason': 'tool_calls',
            'message': {'role': 'assistant', 'content': None, 'tool_calls': [{
                'id': 'call_abc', 'type': 'function',
                'function': {'name': 'get_weather', 'arguments': '{"city":"北京"}'}}]},
        }],
        'usage': {'prompt_tokens': 10, 'completion_tokens': 20, 'total_tokens': 30},
        'created': 1, 'model': 'm',
    }


# ---------- tool_calls 文本化 ----------

def test_tool_calls_as_text_roundtrip():
    s = tt.tool_calls_as_text(_result_with_tool_calls()['choices'][0]['message']['tool_calls'])
    assert json.loads(s)['calls'][0]['arguments'] == {'city': '北京'}
    # 能被解析回动作
    assert tt._parse_action(s, {'get_weather'}) == [('get_weather', {'city': '北京'})]


def test_tool_calls_as_text_empty():
    assert tt.tool_calls_as_text(None) == ''
    assert tt.tool_calls_as_text([{'function': {}}]) == ''


# ---------- Responses 出口 ----------

def test_chat_to_responses_emits_function_call():
    out = cu._chat_to_responses(_result_with_tool_calls(), 'm')
    fc = [o for o in out['output'] if o['type'] == 'function_call']
    assert len(fc) == 1
    assert fc[0]['name'] == 'get_weather'
    assert json.loads(fc[0]['arguments']) == {'city': '北京'}
    assert fc[0]['call_id'] == 'call_abc'


def test_chat_to_responses_plain_text_unchanged():
    r = {'choices': [{'message': {'content': '你好'}, 'finish_reason': 'stop'}],
         'usage': {'prompt_tokens': 1, 'completion_tokens': 1, 'total_tokens': 2}}
    out = cu._chat_to_responses(r, 'm')
    assert len(out['output']) == 1
    assert out['output'][0]['content'][0]['text'] == '你好'


# ---------- Claude 出口 ----------

def test_openai_to_anthropic_emits_tool_use():
    out = cc._openai_to_anthropic(_result_with_tool_calls(), 'm', 10)
    tu = [b for b in out['content'] if b['type'] == 'tool_use']
    assert len(tu) == 1
    assert tu[0]['name'] == 'get_weather'
    assert tu[0]['input'] == {'city': '北京'}
    assert out['stop_reason'] == 'tool_use'


def test_openai_to_anthropic_plain_text_unchanged():
    r = {'choices': [{'message': {'content': '你好'}, 'finish_reason': 'stop'}], 'usage': {}}
    out = cc._openai_to_anthropic(r, 'm', 2)
    assert out['content'] == [{'type': 'text', 'text': '你好'}]
    assert out['stop_reason'] == 'end_turn'


def test_anthropic_history_tool_blocks_to_openai():
    body = {'messages': [
        {'role': 'assistant', 'content': [
            {'type': 'text', 'text': '我来查一下'},
            {'type': 'tool_use', 'id': 'tu_1', 'name': 'get_weather',
             'input': {'city': '北京'}}]},
        {'role': 'user', 'content': [
            {'type': 'tool_result', 'tool_use_id': 'tu_1', 'content': '晴 25℃'}]},
    ]}
    msgs = cc._anthropic_to_openai_messages(body)
    assert any(m.get('tool_calls') for m in msgs)
    tool_msg = [m for m in msgs if m.get('role') == 'tool']
    assert tool_msg and tool_msg[0]['tool_call_id'] == 'tu_1'
    assert '晴 25℃' in tool_msg[0]['content']


def test_anthropic_history_plain_unchanged():
    msgs = cc._anthropic_to_openai_messages({'messages': [
        {'role': 'user', 'content': '你好'}]})
    assert len(msgs) == 1
    assert msgs[0]['content'] == [{'type': 'text', 'text': '你好'}]


# ---------- playground / chat_proxy 落库 ----------

def test_extract_delta_text_handles_tool_calls():
    chunk = {'choices': [{'delta': {'tool_calls': [{
        'type': 'function', 'function': {'name': 'fx', 'arguments': '{"a":1}'}}]}}]}
    for mod in (cp, pg):
        s = mod._extract_delta_text(chunk)
        assert 'fx' in s and 'a' in s, mod.__name__


def test_extract_delta_text_content_wins():
    chunk = {'choices': [{'delta': {'content': '正文', 'tool_calls': [
        {'type': 'function', 'function': {'name': 'fx', 'arguments': '{}'}}]}}]}
    assert cp._extract_delta_text(chunk) == '正文'


def test_playground_extract_full_text_handles_tool_calls():
    s = pg._extract_full_text(_result_with_tool_calls())
    assert 'get_weather' in s
