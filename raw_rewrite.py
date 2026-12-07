# -*- coding: utf-8 -*-
"""原始数据改写：把「未经处理的上游原始输出」转成标准 OpenAI 形状。

## 背景

标准做法是思考内容走 `delta.reasoning_content`（DeepSeek 等），正文走
`delta.content`。但相当一部分上游（自建、中转、逆向、部分国产模型）不做这个
区分，直接把思考内联在正文里：

    <think>先算一下 3+4……</think>答案是 7

客户端按标准语义解析时，`<think>` 标签会被当成正文原样显示出来。开启本模块的
「原始模式」后，网关在出口处把内联思考块搬到 `reasoning_content`，正文只留
真正的回答，下游（Web 前端 / Claude 兼容层 / Responses 层）拿到的就是标准形状。

## 两种入口

- `rewrite_message(payload)`：非流式，一次性拆完整 message。
- `StreamRewriter`：流式，逐 chunk 增量改写，且有跨块缓冲——标签会被上游切在
  两个 chunk 里（`"<thi"` + `"nk>"`），必须扣住可疑前缀等下一块再判。

## 容错原则

1. 绝不因为改写失败而丢掉响应：所有对外入口都包了异常兜底，出错就原样返回。
2. 上游截断（`<think>` 始终不闭合）时，剩余文本按思考内容处理，绝不把半截
   思考漏进正文。
3. 只认「整块标签」：`<think>` / `<thinking>` / `<reasoning>` / `<analysis>`
   （大小写不敏感、标签内允许空白）。不认的尖括号原样保留，避免误伤正文里的
   `1 < 2` 这类正常文本。
"""
import re

# 认可的思考块标签名（开/闭各一份，统一由下面两条正则匹配）
_TAG_NAMES = ('think', 'thinking', 'reasoning', 'analysis')
_NAMES_ALT = '|'.join(_TAG_NAMES)

_OPEN_RE = re.compile(r'<\s*(?:' + _NAMES_ALT + r')\s*>', re.IGNORECASE)
_CLOSE_RE = re.compile(r'<\s*/\s*(?:' + _NAMES_ALT + r')\s*>', re.IGNORECASE)

# 拼接后用于「是否是某个合法标签的前缀」判定（小写、无内部空白）
_TAGS = tuple('<' + n + '>' for n in _TAG_NAMES) + tuple('</' + n + '>' for n in _TAG_NAMES)


def _partial_tag_len(s: str) -> int:
    """返回 s 末尾「可能是标签前缀」的长度（0 = 没有可疑尾巴）。

    例：'abc <thi' -> 5（'<thi' 可能是 '<think>' 的开头）
        'abc <3'   -> 0（不会再补成任何标签，直接放行）
        'abc <'    -> 1
    """
    i = s.rfind('<')
    if i < 0:
        return 0
    tail = s[i:]
    if '>' in tail:
        return 0                      # 已闭合，不是残标签
    norm = re.sub(r'\s+', '', tail.lower())
    for tag in _TAGS:
        if tag.startswith(norm):
            return len(tail)
    return 0


def rewrite_text(text: str):
    """把内联思考块拆成 (正文, 思考)。无标签时原样返回。"""
    if not text or '<' not in text:
        return text, ''
    content_parts, think_parts = [], []
    pos = 0
    in_think = False
    while True:
        if in_think:
            m = _CLOSE_RE.search(text, pos)
            if not m:
                # 未闭合：截断的上游，剩余整体算思考，不漏进正文
                think_parts.append(text[pos:])
                break
            think_parts.append(text[pos:m.start()])
            pos = m.end()
            in_think = False
        else:
            m = _OPEN_RE.search(text, pos)
            mc = _CLOSE_RE.search(text, pos)
            if mc and (m is None or mc.start() < m.start()):
                # 只有孤立闭合标签（上游漏发开标签）：直接丢弃，别让 </think> 进正文
                content_parts.append(text[pos:mc.start()])
                pos = mc.end()
                continue
            if not m:
                content_parts.append(text[pos:])
                break
            content_parts.append(text[pos:m.start()])
            pos = m.end()
            in_think = True
    content = ''.join(content_parts)
    thinking = ''.join(think_parts)
    # 正文只剩空白（例如整段都是思考）时归一为空串，避免客户端渲染空行
    if not content.strip():
        content = ''
    return content, thinking


def rewrite_message(payload: dict) -> dict:
    """改写非流式响应（chat.completions 形状）里的 message，原地修改并返回。"""
    try:
        choices = payload.get('choices') or []
        if not choices:
            return payload
        first = choices[0] or {}
        msg = first.get('message')
        if not isinstance(msg, dict):
            return payload
        raw = msg.get('content')
        if not isinstance(raw, str) or '<' not in raw:
            return payload
        content, thinking = rewrite_text(raw)
        msg['content'] = content
        if thinking:
            prev = msg.get('reasoning_content')
            prev = prev if isinstance(prev, str) else ''
            msg['reasoning_content'] = prev + thinking
        return payload
    except Exception:
        # 改写只做增强，任何异常都不该影响响应本身
        return payload


class StreamRewriter:
    """流式增量改写器（每条请求一个实例，持有跨 chunk 状态）。

    用法：
        rw = StreamRewriter()
        for chunk in stream:
            data = rw.feed_chunk(chunk.model_dump())
            ...
        tail = rw.flush_chunk()      # 流结束，吐出缓冲残余（可能为 None）
    """

    def __init__(self):
        self._buf = ''
        self._in_think = False
        self._skel = {}              # 最近一个 chunk 的骨架（id/created/model…）

    # ---------- 核心文本状态机 ----------

    def feed(self, text: str):
        """吃进一段增量文本，返回 (正文增量, 思考增量)。"""
        if not text:
            return '', ''
        self._buf += text
        out_c, out_t = [], []
        while self._buf:
            if self._in_think:
                m = _CLOSE_RE.search(self._buf)
                if m:
                    out_t.append(self._buf[:m.start()])
                    self._buf = self._buf[m.end():]
                    self._in_think = False
                    continue
                hold = _partial_tag_len(self._buf)
                if hold:
                    cut = len(self._buf) - hold
                    if cut > 0:
                        out_t.append(self._buf[:cut])
                        self._buf = self._buf[cut:]
                    break            # 剩余全是可疑前缀，等下一块
                out_t.append(self._buf)
                self._buf = ''
            else:
                m = _OPEN_RE.search(self._buf)
                mc = _CLOSE_RE.search(self._buf)
                if mc and (m is None or mc.start() < m.start()):
                    # 孤立闭合标签：丢弃（与 rewrite_text 同语义）
                    out_c.append(self._buf[:mc.start()])
                    self._buf = self._buf[mc.end():]
                    continue
                if m:
                    out_c.append(self._buf[:m.start()])
                    self._buf = self._buf[m.end():]
                    self._in_think = True
                    continue
                hold = _partial_tag_len(self._buf)
                if hold:
                    cut = len(self._buf) - hold
                    if cut > 0:
                        out_c.append(self._buf[:cut])
                        self._buf = self._buf[cut:]
                    break
                out_c.append(self._buf)
                self._buf = ''
        return ''.join(out_c), ''.join(out_t)

    def flush(self):
        """流结束：吐出被扣住的残余 (正文, 思考)。"""
        left, self._buf = self._buf, ''
        if not left:
            return '', ''
        if self._in_think:
            self._in_think = False
            return '', left
        return left, ''

    # ---------- chunk 级封装 ----------

    def feed_chunk(self, data: dict) -> dict:
        """改写单个 chat.completion.chunk，原地修改并返回。"""
        try:
            if not isinstance(data, dict):
                return data
            choices = data.get('choices') or []
            if choices:
                # 记住骨架，flush 时用同一 id/model 伪造尾块，避免客户端困惑
                for k in ('id', 'created', 'model', 'object', 'system_fingerprint'):
                    if k in data:
                        self._skel[k] = data[k]
            if not choices:
                return data
            first = choices[0] or {}
            delta = first.get('delta')
            if not isinstance(delta, dict):
                return data
            raw = delta.get('content')
            if not isinstance(raw, str) or raw == '':
                return data
            content, thinking = self.feed(raw)
            delta['content'] = content
            if thinking:
                prev = delta.get('reasoning_content')
                prev = prev if isinstance(prev, str) else ''
                delta['reasoning_content'] = prev + thinking
            return data
        except Exception:
            return data

    def flush_chunk(self, model: str = ''):
        """流结束时若有缓冲残余，构造一个补发 chunk；无需补发返回 None。"""
        content, thinking = self.flush()
        if not content and not thinking:
            return None
        delta = {'content': content}
        if thinking:
            delta['reasoning_content'] = thinking
        chunk = {
            'id': self._skel.get('id') or 'chatcmpl-raw-rewrite-tail',
            'object': self._skel.get('object') or 'chat.completion.chunk',
            'created': self._skel.get('created') or 0,
            'model': self._skel.get('model') or model or '',
            'choices': [{'index': 0, 'delta': delta, 'finish_reason': None}],
        }
        if 'system_fingerprint' in self._skel:
            chunk['system_fingerprint'] = self._skel['system_fingerprint']
        return chunk
