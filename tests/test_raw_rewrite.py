# -*- coding: utf-8 -*-
"""原始数据改写（raw_rewrite）测试。

覆盖：非流式拆分、整段思考、上游截断未闭合、误伤防护（1 < 2）、
流式标签跨 chunk、流式普通文本尾部单个 '<'、chunk 骨架兜底、开关判定。
"""
import pytest

from APIProxy import raw_rewrite as rw
from APIProxy import upstreams


# ---------- 非流式 ----------

def test_rewrite_text_basic():
    content, thinking = rw.rewrite_text('<think>先算 3+4</think>答案是 7')
    assert content == '答案是 7'
    assert thinking == '先算 3+4'


def test_rewrite_text_multiple_blocks():
    content, thinking = rw.rewrite_text(
        'A<think>t1</think>B<thinking>t2</thinking>C')
    assert content == 'ABC'
    assert thinking == 't1t2'


def test_rewrite_text_no_tag_untouched():
    src = '普通回答，没有思考块'
    assert rw.rewrite_text(src) == (src, '')


def test_rewrite_text_math_not_harmed():
    """正文里的 1 < 2 不能被当成标签。"""
    src = '当 1 < 2 时成立'
    assert rw.rewrite_text(src) == (src, '')


def test_rewrite_text_unclosed_think_goes_to_thinking():
    """上游被截断（<think> 不闭合）时，剩余内容算思考，绝不漏进正文。"""
    content, thinking = rw.rewrite_text('回答开头 <think>还没想完')
    assert content == '回答开头 '
    assert thinking == '还没想完'


def test_rewrite_text_only_thinking_yields_empty_content():
    assert rw.rewrite_text('<think>只有思考</think>') == ('', '只有思考')


def test_rewrite_text_case_insensitive_and_spaces():
    content, thinking = rw.rewrite_text('< THINK >a</ Think >B')
    assert content == 'B'
    assert thinking == 'a'


@pytest.mark.parametrize('tag', ['think', 'thinking', 'reasoning', 'analysis'])
def test_rewrite_text_supported_tags(tag):
    content, thinking = rw.rewrite_text(f'<{tag}>t</{tag}>c')
    assert (content, thinking) == ('c', 't')


def test_rewrite_message_merges_existing_reasoning():
    payload = {'choices': [{'message': {
        'role': 'assistant', 'content': '<think>t</think>c',
        'reasoning_content': '已有'}}]}
    msg = rw.rewrite_message(payload)['choices'][0]['message']
    assert msg['content'] == 'c'
    assert msg['reasoning_content'] == '已有t'


def test_rewrite_message_ignores_non_str_content():
    payload = {'choices': [{'message': {'content': [{'type': 'text', 'text': '<think>x'}]}}]}
    assert rw.rewrite_message(payload) == payload


def test_rewrite_message_empty_choices_safe():
    assert rw.rewrite_message({'choices': []}) == {'choices': []}
    assert rw.rewrite_message({}) == {}


def test_rewrite_message_swallows_error():
    """structure 异常也不能抛：改写只是增强。"""
    assert rw.rewrite_message({'choices': [{'message': None}]}) is not None


# ---------- 流式 ----------

def test_stream_split_across_chunks():
    r = rw.StreamRewriter()
    out = [r.feed(x) for x in ['<thi', 'nk>', '思考中', '</thi', 'nk>', '回答']]
    content = ''.join(c for c, _t in out)
    thinking = ''.join(t for _c, t in out)
    assert content == '回答'
    assert thinking == '思考中'
    assert r.flush() == ('', '')


def test_stream_plain_text_tail_lt():
    """普通文本尾部的单个 '<' 要先扣住，下一块确认不是标签后放行。"""
    r = rw.StreamRewriter()
    assert r.feed('a <') == ('a ', '')
    assert r.feed('3 b') == ('<3 b', '')
    assert r.flush() == ('', '')


def test_stream_flush_releases_partial_tag():
    """流在半个标签处结束时，残余必须吐出，不能吞字。"""
    r = rw.StreamRewriter()
    assert r.feed('正文<thi') == ('正文', '')
    assert r.flush() == ('<thi', '')


def test_stream_truncated_think_tail_is_thinking():
    """未闭合思考：内容随 feed 立即归入思考，flush 无残留。"""
    r = rw.StreamRewriter()
    assert r.feed('<think>半截思考') == ('', '半截思考')
    assert r.flush() == ('', '')


def test_stream_truncated_think_with_partial_close():
    """未闭合思考且尾部是半个闭合标签：残余在 flush 时仍归思考。"""
    r = rw.StreamRewriter()
    assert r.feed('<think>思考</thi') == ('', '思考')
    assert r.flush() == ('', '</thi')


def test_stream_chunk_shapes():
    r = rw.StreamRewriter()
    c1 = {'id': 'c1', 'object': 'chat.completion.chunk', 'created': 9,
          'model': 'm', 'choices': [{'index': 0, 'delta': {'content': '<think>x'}}]}
    d1 = r.feed_chunk(c1)['choices'][0]['delta']
    assert d1['content'] == ''
    assert d1['reasoning_content'] == 'x'
    c2 = {'id': 'c1', 'object': 'chat.completion.chunk', 'created': 9,
          'model': 'm', 'choices': [{'index': 0, 'delta': {'content': '</think>y'}}]}
    d2 = r.feed_chunk(c2)['choices'][0]['delta']
    assert d2['content'] == 'y'


def test_stream_feed_chunk_no_choices_passthrough():
    """仅带 usage 的尾块（choices 为空）必须原样通过。"""
    r = rw.StreamRewriter()
    c = {'id': 'c1', 'choices': [], 'usage': {'prompt_tokens': 1}}
    assert r.feed_chunk(c) == c


def test_stream_feed_chunk_non_str_delta():
    r = rw.StreamRewriter()
    c = {'choices': [{'delta': {'tool_calls': [{'id': 'x'}]}}]}
    assert r.feed_chunk(c) == c


def test_flush_chunk_carries_skeleton():
    r = rw.StreamRewriter()
    r.feed_chunk({'id': 'abc', 'object': 'chat.completion.chunk', 'created': 7,
                  'model': 'mm', 'choices': [{'delta': {'content': 'x<thi'}}]})
    tail = r.flush_chunk('mm')
    assert tail is not None
    assert tail['id'] == 'abc'
    assert tail['model'] == 'mm'
    assert tail['created'] == 7
    assert tail['choices'][0]['delta']['content'] == '<thi'


def test_flush_chunk_none_when_clean():
    r = rw.StreamRewriter()
    r.feed_chunk({'choices': [{'delta': {'content': '<think>a</think>b'}}]})
    assert r.flush_chunk('m') is None


def test_rewrite_text_stray_closing_tag_dropped():
    """上游漏发开标签时，孤立的 </think> 不能留在正文里。"""
    assert rw.rewrite_text('答案</think>更多') == ('答案更多', '')


def test_stream_stray_closing_tag_dropped():
    r = rw.StreamRewriter()
    content = ''.join(c for c, _t in [r.feed('答案</thi'), r.feed('nk>更多')])
    assert content == '答案更多'


# ---------- 上游开关判定 ----------

def test_is_raw_mode_reads_config(monkeypatch):
    monkeypatch.setattr(upstreams.configs, 'UPSTREAMS', [
        {'name': 'raw-up', 'raw_mode': True},
        {'name': 'normal-up'},
    ])
    assert upstreams.is_raw_mode('raw-up') is True
    assert upstreams.is_raw_mode('normal-up') is False
    assert upstreams.is_raw_mode('missing') is False
    assert upstreams.is_raw_mode('') is False
