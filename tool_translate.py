# -*- coding: utf-8 -*-
"""工具调用双向翻译层（Function Calling polyfill）。

## 要解决的问题

标准 OpenAI 客户端会发 `tools` / `tool_choice` / 历史 `tool_calls` / `role=tool`
等字段，但相当一部分上游（自建、中转、小模型、某些国产模型）**根本不认识
Function Calling**：轻则忽略工具定义，重则直接 400。

本层在网关侧做「双向翻译」，让这类上游也能被标准客户端当作支持工具调用来用：

  * **请求侧（正向）**：把工具定义与调用约定写成**结构化工具提示词**，注入
    system / user 消息；把上游不认识的标准字段从转发参数里剥离；把历史里的
    `tool_calls` / `role=tool` 消息翻译成纯文本，避免上游因未知角色报错。
  * **响应侧（反向）**：模型按约定输出**结构化动作 JSON**，网关解析后翻译回
    标准的 `message.tool_calls` / `delta.tool_calls` + `finish_reason=tool_calls`。
    流式用有状态缓冲器，整段判定为动作 JSON 时才改写，普通回答零延迟透传。

## 结构化动作 JSON（模型输出约定）

    {"action":"tool_call","calls":[{"name":"get_weather","arguments":{"city":"北京"}}]}

同时兼容几种常见「模型自作主张」的写法（见 `_parse_action`）：
`{"tool":...,"arguments":...}`、`{"name":...,"arguments":...}`、
`{"tool_calls":[...]}`、OpenAI 形状 `{"tool_calls":[{"function":{...}}]}`、
以及 markdown ```json 代码块 / 前后带少量文字。

## 开关（按模型 > 按上游，默认全部不启用）

`model_configs[model]` 或上游配置里：

    tool_calls: false            # 声明不支持原生 FC -> 启用翻译层
    tool_prompt_placement: system | user | both   # 提示词注入位置，默认 system
    tool_translate: true|false   # 可选，显式强制覆盖上面的推断

开启前行为与未加本层时完全一致（零影响）。

## 设计约束

1. 纯函数 + 局部状态机，零第三方依赖，可单测。
2. 绝不丢内容：流式缓冲判定失败会把原文补发；解析失败按普通文本返回。
3. 绝不因为翻译异常阻断请求：所有对外入口由调用方 try/except 兜底。
4. 计费不变：改写只发生在转发给上游的参数与出口响应上，计费仍按原始请求/输出。
"""
import json
import re
import secrets

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

ACTION_NAME = 'tool_call'

# 请求侧：由本层接管、写成提示词附注的标准字段（「翻译的支持字段」清单）。
# 其中只有 _DROP_KEYS 里的才真正从转发参数中剥离；stop/seed/n 等上游普遍认识，
# 保留透传更安全，附注只是补充语义。
_TRANSLATED_KEYS = (
    'tools',            # 新版工具定义
    'functions',        # 旧版函数定义
    'tool_choice',      # auto / none / required / 指定函数
    'function_call',    # 旧版函数调用控制
    'parallel_tool_calls',
    'response_format',  # json_object / json_schema
    'reasoning_effort',
    'stop',
    'seed',
    'n',
    'logprobs',
    'top_logprobs',
    # 以下为「只写提示词附注、不剥离」的补充字段
    'max_completion_tokens',
    'frequency_penalty',
    'presence_penalty',
    'top_k',
    'repetition_penalty',
    'min_p',
)
# 上游不认识时容易直接 400 的字段：必须剥离（改由提示词承载语义）
_UNSAFE_DROP_KEYS = (
    'tools', 'functions', 'tool_choice', 'function_call',
    'parallel_tool_calls', 'response_format', 'reasoning_effort',
)
# 纯元数据：上游多半不认，静默剥离，不写进提示词（避免噪音）
_SILENT_DROP_KEYS = (
    'user', 'metadata', 'store', 'service_tier', 'prediction', 'modalities',
    'audio', 'logit_bias', 'stream_options',
    'max_completion_tokens',  # 归一为 max_tokens，见 apply_request
)
_DROP_KEYS = frozenset(_UNSAFE_DROP_KEYS + _SILENT_DROP_KEYS)

# 注入提示词的分隔标记（便于排障时识别，也避免与用户内容混淆）
_MARK_BEGIN = '===== [APX TOOL PROTOCOL] ====='
_MARK_END = '===== [/APX TOOL PROTOCOL] ====='

# 提示词主体。英文指令对各类模型更稳定；工具定义直接内嵌 JSON。
_PROTOCOL_TEMPLATE = """{mark_begin}
You do NOT have native function calling. Follow this protocol exactly.

WHEN YOU NEED A TOOL, respond with NOTHING ELSE but one JSON object:
{{"action":"{action}","calls":[{{"name":"<tool_name>","arguments":{{<json object>}}}}]}}
Rules for the JSON:
  - Output raw JSON only. No markdown code fences, no prose before or after.
  - "name" MUST exactly match one of the tool names listed below.
  - "arguments" MUST be a JSON object matching that tool's parameters schema.
  - You may output several objects in "calls" when several tools are needed.

WHEN YOU DO NOT NEED A TOOL, respond normally in plain text (no JSON wrapper).
Do NOT mix prose and the action JSON in the same reply.

AVAILABLE TOOLS (JSON array):
{tools_json}
{field_notes}{mark_end}"""

# 没有 tools 时的退化模板：只翻译「上游不认识的字段」，不引入工具调用协议
_FIELDS_ONLY_TEMPLATE = """{mark_begin}
Obey the following output constraints from the API request:
{field_notes}{mark_end}"""

# 放在 user 消息末尾的简短提醒（placement=user / both 时使用）
_REMINDER = ('[Protocol reminder] If you need a tool, reply with ONLY the action JSON '
             'object described in the system instructions. Otherwise answer in plain text.')


# ---------------------------------------------------------------------------
# 能力判定
# ---------------------------------------------------------------------------

class ToolPlan:
    """一次请求的翻译计划（不可变语义，仅承载配置与工具清单）。"""

    def __init__(self, placement='system', tools=None, notes=None, model=''):
        self.placement = placement if placement in ('system', 'user', 'both') else 'system'
        self.tools = tools or []
        self.notes = notes or []
        self.model = model

    def __bool__(self):
        return True


def plan_for(req_data: dict, upstream_name: str, model: str, upstreams_cfg=None,
             mapped_model: str = None) -> ToolPlan | None:
    """判断该请求是否需要走翻译层，返回计划；不需要返回 None。

    upstreams_cfg: 上游配置列表（默认从 configs.UPSTREAMS 读，便于单测注入）。
    mapped_model:  模型映射后的上游实际模型名（model_configs 两种写法都兼容）。
    优先级：请求里根本没有可翻译字段 -> None（哪怕上游声明不支持，也无需改写）。
    """
    if not isinstance(req_data, dict):
        return None
    has_tools = bool(req_data.get('tools') or req_data.get('functions'))
    has_other = any(k in req_data for k in _TRANSLATED_KEYS if k not in ('tools', 'functions'))
    if not has_tools and not has_other:
        return None

    if upstreams_cfg is None:
        from . import configs
        upstreams_cfg = getattr(configs, 'UPSTREAMS', None) or []

    enabled = False
    placement = None
    for u in upstreams_cfg:
        if not isinstance(u, dict) or u.get('name') != upstream_name:
            continue
        # 上游级声明（对该上游所有模型生效）
        enabled = not bool(u.get('tool_calls', True))
        placement = u.get('tool_prompt_placement') or None
        # 按模型声明（粒度更细，可覆盖上游级）：请求模型名 / 映射后的模型名都认
        cfgs = (u.get('model_configs') or {})
        for key in (model, mapped_model):
            cfg = cfgs.get(key) if isinstance(cfgs, dict) else None
            if not isinstance(cfg, dict):
                continue
            if 'tool_calls' in cfg:
                enabled = not bool(cfg['tool_calls'])
            if cfg.get('tool_prompt_placement'):
                placement = cfg['tool_prompt_placement']
        # 显式强制开关，优先级最高
        if 'tool_translate' in u:
            enabled = bool(u['tool_translate'])
        for key in (model, mapped_model):
            cfg = cfgs.get(key) if isinstance(cfgs, dict) else None
            if isinstance(cfg, dict) and 'tool_translate' in cfg:
                enabled = bool(cfg['tool_translate'])
        break
    if not enabled:
        return None

    tools = _normalize_tools(req_data.get('tools'), req_data.get('functions'))
    notes = _build_field_notes(req_data)
    # 既没有工具、也没有任何字段约束可读时，改写只会注入一段空模板，直接跳过
    if not tools and not notes:
        return None
    return ToolPlan(placement=placement or 'system', tools=tools, notes=notes, model=model)


def _normalize_tools(tools, functions) -> list:
    """把新版 tools / 旧版 functions 统一成 [{name, description, parameters}]。"""
    out = []
    for t in (tools or []):
        if not isinstance(t, dict):
            continue
        fn = t.get('function') or {}
        if t.get('type') == 'function' or fn:
            name = str(fn.get('name') or '').strip()
            if not name:
                continue
            out.append({'name': name,
                        'description': str(fn.get('description') or ''),
                        'parameters': fn.get('parameters') or {}})
        else:
            # 非 function 类型（如自定义），保留原样供提示词展示
            out.append(t)
    for fn in (functions or []):
        if not isinstance(fn, dict):
            continue
        name = str(fn.get('name') or '').strip()
        if name:
            out.append({'name': name,
                        'description': str(fn.get('description') or ''),
                        'parameters': fn.get('parameters') or {}})
    return out


def _build_field_notes(req_data: dict) -> list:
    """把「上游不认识但语义重要」的参数翻译成提示词附注。"""
    notes = []
    tc = req_data.get('tool_choice') or req_data.get('function_call')
    if tc is not None:
        if tc == 'none':
            notes.append('Tool use is DISABLED for this request: answer in plain text only.')
        elif tc == 'required':
            notes.append('You MUST call at least one tool in this reply.')
        elif isinstance(tc, dict):
            fn = (tc.get('function') or {})
            nm = fn.get('name') or tc.get('name')
            if nm:
                notes.append(f'You MUST call the tool named "{nm}" in this reply.')
        elif tc == 'auto':
            notes.append('Decide yourself whether a tool is needed.')
    if req_data.get('parallel_tool_calls') is False:
        notes.append('Call at most ONE tool per reply.')
    rf = req_data.get('response_format')
    if isinstance(rf, dict):
        kind = rf.get('type')
        if kind == 'json_object':
            notes.append('When NOT calling a tool, your plain-text reply must be a valid JSON object.')
        elif kind == 'json_schema':
            schema = (rf.get('json_schema') or {}).get('schema')
            if schema:
                notes.append('When NOT calling a tool, your reply must be a JSON object matching this schema: '
                             + json.dumps(schema, ensure_ascii=False))
    if req_data.get('reasoning_effort'):
        notes.append(f'Reasoning effort requested: {req_data["reasoning_effort"]}.')
    if req_data.get('stop'):
        notes.append('Do not emit the following stop sequence(s): '
                     + json.dumps(req_data['stop'], ensure_ascii=False))
    if req_data.get('seed') is not None:
        notes.append(f'Random seed hint: {req_data["seed"]} (be deterministic where possible).')
    if req_data.get('n') not in (None, 1):
        notes.append(f'The caller requested {req_data["n"]} alternatives; only one can be produced.')
    if req_data.get('logprobs') or req_data.get('top_logprobs'):
        notes.append('Token log-probabilities were requested but are not available; ignore.')
    # 补充字段：数值型偏好写成自然语言附注（参数本身仍透传给上游）
    if req_data.get('frequency_penalty'):
        notes.append(f'Avoid repeating the same wording (frequency penalty {req_data["frequency_penalty"]}).')
    if req_data.get('presence_penalty'):
        notes.append(f'Prefer introducing new topics (presence penalty {req_data["presence_penalty"]}).')
    if req_data.get('top_k'):
        notes.append(f'Top-k sampling hint: {req_data["top_k"]}.')
    if req_data.get('min_p'):
        notes.append(f'Min-p sampling hint: {req_data["min_p"]}.')
    if req_data.get('repetition_penalty'):
        notes.append(f'Repetition penalty hint: {req_data["repetition_penalty"]}.')
    if any(isinstance(t, dict) and ((t.get('function') or {}).get('strict') or t.get('strict'))
           for t in (req_data.get('tools') or [])):
        notes.append('Some tools are marked strict: arguments MUST conform exactly to their schema.')
    return notes


# ---------------------------------------------------------------------------
# 请求侧（正向）翻译
# ---------------------------------------------------------------------------

def build_protocol_prompt(plan: ToolPlan) -> str:
    """生成结构化工具提示词（system 段）。

    没有工具定义时退化为「字段约束提示词」，避免给模型套一个用不上的调用协议。
    """
    notes = ''
    if plan.notes:
        notes = '\n'.join('- ' + n for n in plan.notes) + '\n'
    if not plan.tools:
        return _FIELDS_ONLY_TEMPLATE.format(
            mark_begin=_MARK_BEGIN, mark_end=_MARK_END,
            field_notes=notes or '- (no extra constraints)\n')
    tools_json = json.dumps(plan.tools, ensure_ascii=False, indent=2)
    return _PROTOCOL_TEMPLATE.format(
        mark_begin=_MARK_BEGIN,
        mark_end=_MARK_END,
        action=ACTION_NAME,
        tools_json=tools_json,
        field_notes=('\nADDITIONAL CONSTRAINTS:\n' + notes) if notes else '',
    )


def _as_text(content) -> str:
    """把 str / 多模态 parts 归一为纯文本（无法表达的做占位）。"""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        out = []
        for p in content:
            if isinstance(p, dict):
                if p.get('type') == 'text' and p.get('text'):
                    out.append(str(p['text']))
                elif p.get('type') == 'image_url':
                    out.append('[image]')
            elif isinstance(p, str):
                out.append(p)
        return ''.join(out)
    return '' if content is None else str(content)


def _translate_history_message(m: dict) -> dict:
    """把历史里上游不认识的工具相关消息翻译成纯文本。"""
    role = m.get('role')
    if role == 'assistant' and (m.get('tool_calls') or m.get('function_call')):
        calls = m.get('tool_calls') or []
        text = _as_text(m.get('content'))
        parts = [text] if text else []
        for c in calls:
            fn = (c.get('function') or {}) if isinstance(c, dict) else {}
            parts.append('[Previous tool call] ' + json.dumps(
                {'id': c.get('id'), 'name': fn.get('name'), 'arguments': fn.get('arguments')},
                ensure_ascii=False))
        fc = m.get('function_call')
        if fc and isinstance(fc, dict):
            parts.append('[Previous tool call] ' + json.dumps(
                {'name': fc.get('name'), 'arguments': fc.get('arguments')}, ensure_ascii=False))
        return {'role': 'assistant', 'content': '\n'.join(p for p in parts if p)}
    if role in ('tool', 'function'):
        label = '[Tool result]' if role == 'tool' else '[Function result]'
        tid = m.get('tool_call_id') or m.get('name') or ''
        return {'role': 'user',
                'content': f'{label} (id={tid})\n{_as_text(m.get("content"))}'}
    # content 为 parts 且含文本：转成纯字符串，避免上游不认 content 数组
    if not isinstance(m.get('content'), str) and m.get('content') is not None:
        nm = dict(m)
        nm['content'] = _as_text(m['content'])
        return nm
    return m


def apply_request(req_data: dict, plan: ToolPlan) -> dict:
    """请求侧翻译：注入提示词、翻译历史、剥离上游不认识的字段。返回新 dict。"""
    out = {k: v for k, v in req_data.items() if k not in _DROP_KEYS}
    messages = [_translate_history_message(dict(m)) if isinstance(m, dict) else m
                for m in (req_data.get('messages') or [])]

    prompt = build_protocol_prompt(plan)
    if plan.placement in ('system', 'both'):
        # 追加到已有 system 之后（保持用户 system 的优先级），没有则插到最前
        last_sys = -1
        for i, m in enumerate(messages):
            if isinstance(m, dict) and m.get('role') == 'system':
                last_sys = i
        if last_sys >= 0:
            m = dict(messages[last_sys])
            m['content'] = (_as_text(m.get('content')) + '\n\n' + prompt).strip()
            messages[last_sys] = m
        else:
            messages.insert(0, {'role': 'system', 'content': prompt})
    if plan.placement in ('user', 'both'):
        if plan.placement == 'user':
            # 只有 user 模式时，协议正文也要给到模型
            messages.append({'role': 'user', 'content': prompt + '\n\n' + _REMINDER})
        else:
            last_user = -1
            for i, m in enumerate(messages):
                if isinstance(m, dict) and m.get('role') == 'user':
                    last_user = i
            if last_user >= 0:
                m = dict(messages[last_user])
                m['content'] = (_as_text(m.get('content')) + '\n\n' + _REMINDER).strip()
                messages[last_user] = m
            else:
                messages.append({'role': 'user', 'content': _REMINDER})
    out['messages'] = messages
    # 新版 max_completion_tokens 很多上游不认：归一成通用 max_tokens
    if 'max_completion_tokens' in req_data and 'max_tokens' not in out:
        out['max_tokens'] = req_data['max_completion_tokens']
    return out


# ---------------------------------------------------------------------------
# 响应侧（反向）：结构化动作 JSON -> 标准 tool_calls
# ---------------------------------------------------------------------------

# 只匹配「整段被 json 代码块包裹」的情况，绝不触碰正文里的普通 markdown 代码块
_JSON_FENCE_RE = re.compile(r'^\s*```(?:json|JSON)?\s*(.*?)\s*```\s*$', re.S)


def _strip_fence(text: str) -> str:
    s = text or ''
    m = _JSON_FENCE_RE.match(s)
    return (m.group(1) if m else s).strip()


def _find_json_span(s: str):
    """返回 (start, end) 表示 s 里第一个完整 JSON 对象的范围；找不到返回 None。"""
    start = s.find('{')
    if start < 0:
        return None
    depth, in_str, esc = 0, False, False
    for i in range(start, len(s)):
        ch = s[i]
        if in_str:
            if esc:
                esc = False
            elif ch == '\\':
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == '{':
            depth += 1
        elif ch == '}':
            depth -= 1
            if depth == 0:
                return (start, i + 1)
    return None


def _extract_json_object(text: str):
    """从可能带前后文字/代码块的文本里抽出一个完整 JSON 对象。"""
    s = _strip_fence(text)
    if not s:
        return None
    try:
        obj = json.loads(s)
        return obj if isinstance(obj, (dict, list)) else None
    except Exception:
        pass
    span = _find_json_span(s)
    if not span:
        return None
    try:
        return json.loads(s[span[0]:span[1]])
    except Exception:
        return None


def _text_without_action(text: str) -> str:
    """去掉动作 JSON（及其代码块围栏）后剩余的文字，用于不丢内容。"""
    s = (text or '').strip()
    m = _JSON_FENCE_RE.match(s)
    if m:
        inner = m.group(1)
        # 整段被围栏包裹：围栏里若全是动作 JSON，剩余为空
        return '' if _extract_json_object(inner) is not None else s
    span = _find_json_span(s)
    if span:
        return (s[:span[0]] + s[span[1]:]).strip()
    return s


def _arguments_to_str(args) -> str:
    """arguments 统一成 OpenAI 规范里的「JSON 字符串」。"""
    if isinstance(args, str):
        return args
    if args is None:
        return '{}'
    try:
        return json.dumps(args, ensure_ascii=False)
    except Exception:
        return '{}'


def _parse_action(text: str, allowed_names=None):
    """解析结构化动作 JSON -> [(name, arguments_dict)]；不是动作返回 None。

    allowed_names: 本次请求里登记的工具名集合。给了就只接受这些名字，
    避免把普通回答里恰好出现的 JSON 误判成一次工具调用。
    """
    obj = _extract_json_object(text)
    if obj is None:
        return None
    if isinstance(obj, list):
        obj = {'calls': obj}
    if not isinstance(obj, dict):
        return None

    action = obj.get('action')
    # 明确的非工具动作（如 {"action":"final","content":...}）
    if action and action not in (ACTION_NAME, 'tool_calls', 'tool', 'call', 'function_call'):
        return None

    raw_calls = None
    for key in ('calls', 'tool_calls', 'tools', 'actions'):
        if isinstance(obj.get(key), list):
            raw_calls = obj[key]
            break
    if raw_calls is None:
        # 单调用简写：{"tool": "x", "arguments": {...}} / {"name": "x", ...}
        name = obj.get('tool') or obj.get('name') or obj.get('function')
        if isinstance(name, dict):
            name = name.get('name')
        if name:
            raw_calls = [{'name': name, 'arguments': obj.get('arguments') or obj.get('args') or {}}]
    if not raw_calls:
        return None

    allowed = set(str(x) for x in allowed_names) if allowed_names else None
    calls = []
    for c in raw_calls:
        if not isinstance(c, dict):
            continue
        fn = c.get('function') or {}
        name = c.get('name') or fn.get('name') or c.get('tool')
        if not name:
            continue
        name = str(name)
        if allowed is not None and name not in allowed:
            continue
        args = c.get('arguments')
        if args is None:
            args = c.get('args')
        if args is None:
            args = fn.get('arguments')
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except Exception:
                args = {}
        if not isinstance(args, dict):
            args = {}
        calls.append((name, args))
    return calls or None


def tool_calls_as_text(tool_calls) -> str:
    """把标准 tool_calls 还原成可读的动作 JSON 文本。

    供只支持纯文本的出口（playground 会话落库、Claude / Responses 兼容层）
    复用，避免翻译层产出的工具调用在这些出口变成空内容。
    """
    out = []
    for c in (tool_calls or []):
        if not isinstance(c, dict):
            continue
        fn = c.get('function') or {}
        name = fn.get('name') or c.get('name')
        if not name:
            continue
        args = fn.get('arguments') or c.get('arguments') or {}
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except Exception:
                args = {}
        out.append({'name': str(name), 'arguments': args if isinstance(args, dict) else {}})
    if not out:
        return ''
    return json.dumps({'action': ACTION_NAME, 'calls': out}, ensure_ascii=False)


def _build_tool_calls(calls) -> list:
    return [{
        'id': 'call_' + secrets.token_hex(8),
        'type': 'function',
        'function': {'name': name, 'arguments': _arguments_to_str(args)},
    } for name, args in calls]


def _clean_content(text: str) -> str:
    """非动作输出：去掉 markdown 代码围栏（response_format=json 时常见）。"""
    return _strip_fence(text)


def _allowed_tool_names(plan: ToolPlan) -> set:
    return {str(t.get('name')) for t in (plan.tools or [])
            if isinstance(t, dict) and t.get('name')}


def apply_response(result: dict, plan: ToolPlan) -> dict:
    """非流式响应翻译：动作 JSON -> message.tool_calls + finish_reason。"""
    if not isinstance(result, dict):
        return result
    choices = result.get('choices') or []
    if not choices or not isinstance(choices[0], dict):
        return result
    c0 = choices[0]
    msg = c0.get('message')
    if not isinstance(msg, dict):
        return result
    text = _as_text(msg.get('content'))
    # 有工具定义时才尝试解析动作，且解析带工具名白名单 -> 普通回答不会被误判
    calls = (_parse_action(text, _allowed_tool_names(plan))
             if text and plan.tools else None)
    if calls:
        # OpenAI 允许 tool_calls 消息同时带正文：把动作 JSON 之外的文字保留下来
        rest = _text_without_action(text)
        msg['content'] = rest or None
        msg['tool_calls'] = _build_tool_calls(calls)
        c0['finish_reason'] = 'tool_calls'
    elif text:
        msg['content'] = _clean_content(text)
        # 上游可能乱给 finish_reason；工具协议下「纯文本」统一为 stop
        if c0.get('finish_reason') in ('tool_calls', 'function_call'):
            c0['finish_reason'] = 'stop'
    return result


# ---------------------------------------------------------------------------
# 响应侧：流式状态机
# ---------------------------------------------------------------------------

# 判定「看起来是动作 JSON」的前导字符数（够短以避免长回答被误缓冲）
_PROBE_LEN = 96
# 动作缓冲的放弃阈值：超过此长度仍未出现动作关键字，就当作普通 JSON 回答透传
_ACTION_GIVEUP_LEN = 512
_ACTION_KEYWORD_RE = re.compile(r'"(?:action|tool_calls|calls|name|tool)"\s*:', re.I)


def _action_verdict(text: str):
    """三态判定：'action'（缓冲解析） / 'text'（立即透传） / None（信息不足）。"""
    t = (text or '').lstrip()
    if not t:
        return None
    if t[0] in ('{', '[', '`'):
        return 'action'
    head = t[:_PROBE_LEN].lower()
    if ('"action"' in head or '"tool_calls"' in head) and ('tool' in head or 'call' in head):
        return 'action'
    return 'text'


class StreamToolTranslator:
    """流式双向翻译器。

    - 前导字符像动作 JSON -> 进入缓冲，整段收完再解析并翻译成 tool_calls chunk；
      解析失败则把缓冲原文补发，绝不丢内容。
    - 否则 -> 普通文本逐块原样透传（零延迟、零改写）。
    """

    def __init__(self, plan: ToolPlan, model: str = ''):
        self.plan = plan
        self.model = model
        self._state = 'probe'      # probe | action | text
        self._probe = ''
        self._buf = ''
        self._buffered_chunks = []
        self._skel = {}
        self._finish = None

    def _remember_skeleton(self, data: dict):
        for k in ('id', 'created', 'model', 'object', 'system_fingerprint'):
            if k in data:
                self._skel[k] = data[k]

    @staticmethod
    def _delta_content(data: dict) -> str:
        try:
            ch = (data.get('choices') or [{}])[0] or {}
            d = ch.get('delta') or {}
            return d.get('content') or ''
        except Exception:
            return ''

    def feed_chunk(self, data: dict) -> list:
        """吃一个上游 chunk，返回应向下游发送的 chunk 列表（可能为空）。"""
        if not isinstance(data, dict):
            return [data]
        self._remember_skeleton(data)
        # 没有工具定义 -> 不会有动作 JSON，直接透传（只可能用到字段约束提示词）
        if not self.plan.tools:
            return [data]
        choices = data.get('choices') or []
        # usage-only / 空 choices 尾块：原样保留（在 action 模式下也要发出）
        if not choices:
            if self._state == 'action':
                self._buffered_chunks.append(data)
                return []
            return [data]
        c0 = choices[0] or {}
        if c0.get('finish_reason'):
            self._finish = c0['finish_reason']
        text = self._delta_content(data)
        if not text:
            # role 块 / tool_calls 块（上游原生给了就不该启用本层，原样透传）
            if self._state == 'action':
                self._buffered_chunks.append(data)
                return []
            return [data]

        if self._state == 'text':
            return [data]
        if self._state == 'action':
            self._buf += text
            self._buffered_chunks.append(data)
            # 普通 JSON 回答也会以 { 开头：缓冲过长且始终没出现动作关键字时，
            # 退回透传模式，把已缓冲的内容补发，避免整段回答失去流式效果。
            if len(self._buf) > _ACTION_GIVEUP_LEN and not _ACTION_KEYWORD_RE.search(self._buf):
                self._state = 'text'
                pending, self._buffered_chunks = self._buffered_chunks, []
                self._buf = ''
                return pending
            return []

        # probe 阶段：首字符即可判定，普通文本零延迟透传
        self._probe += text
        self._buffered_chunks.append(data)
        verdict = _action_verdict(self._probe)
        if verdict == 'action':
            self._state = 'action'
            self._buf = self._probe
            # 首块就超长且无动作关键字：立即退回透传
            if len(self._buf) > _ACTION_GIVEUP_LEN and not _ACTION_KEYWORD_RE.search(self._buf):
                self._state = 'text'
                pending, self._buffered_chunks = self._buffered_chunks, []
                self._buf = ''
                return pending
            return []
        if verdict is None and self._finish is None:
            return []   # 目前只有空白，继续等下一个字块
        # 'text' 或流已结束：把之前缓冲的全部原样补发，转入透传
        pending, self._buffered_chunks = self._buffered_chunks, []
        self._state = 'text'
        return pending

    def _make_chunk(self, delta: dict, finish_reason=None) -> dict:
        chunk = {
            'id': self._skel.get('id') or 'chatcmpl-apx-tool',
            'object': self._skel.get('object') or 'chat.completion.chunk',
            'created': self._skel.get('created') or 0,
            'model': self._skel.get('model') or self.model or '',
            'choices': [{'index': 0, 'delta': delta, 'finish_reason': finish_reason}],
        }
        if 'system_fingerprint' in self._skel:
            chunk['system_fingerprint'] = self._skel['system_fingerprint']
        return chunk

    def flush_chunks(self) -> list:
        """流结束：产出翻译后的 chunk 列表。"""
        if self._state == 'text':
            pending, self._buffered_chunks = self._buffered_chunks, []
            return pending
        if self._state != 'action':
            # probe 未完成（流很短）：按普通文本补发
            pending, self._buffered_chunks = self._buffered_chunks, []
            return pending

        text = self._buf
        usage_chunks = [c for c in self._buffered_chunks if not (c.get('choices') or [])]
        calls = _parse_action(text, _allowed_tool_names(self.plan))
        if calls:
            rest = _text_without_action(text)
            out = []
            if rest:
                out.append(self._make_chunk({'role': 'assistant', 'content': rest}))
            out.append(self._make_chunk({'role': 'assistant', 'content': None,
                                         'tool_calls': _build_tool_calls(calls)}))
            out.append(self._make_chunk({}, finish_reason='tool_calls'))
            return out + usage_chunks
        # 解析失败：原文补发（保留 finish_reason，避免客户端一直等）
        pending = []
        for c in self._buffered_chunks:
            if not (c.get('choices') or []):
                continue
            pending.append(c)
        return pending + usage_chunks
