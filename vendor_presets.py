# -*- coding: utf-8 -*-
"""厂商预设模板：新增上游时一键填入 base_url 与文档。

设计取舍：
  - 仅作「填写辅助」，不会自动创建上游；用户确认后仍走原有 POST /api/admin/upstreams。
  - **不内置模型列表**：模型名随厂商迭代变化很快，写死必然过期。保存后由上游
    `/models` 自动发现真实模型；模型能力（模态 / 思考）在管理端「模型能力」按需配置。
  - base_url 可能随厂商调整，使用前以 docs 为准。
"""

VENDOR_PRESETS = [
    {"key": "openai", "label": "OpenAI", "base_url": "https://api.openai.com/v1",
     "docs": "https://platform.openai.com/docs"},
    {"key": "deepseek", "label": "DeepSeek", "base_url": "https://api.deepseek.com/v1",
     "docs": "https://api-docs.deepseek.com"},
    {"key": "moonshot", "label": "月之暗面 Kimi", "base_url": "https://api.moonshot.cn/v1",
     "docs": "https://platform.moonshot.cn/docs"},
    {"key": "zhipu", "label": "智谱 GLM", "base_url": "https://open.bigmodel.cn/api/paas/v4",
     "docs": "https://open.bigmodel.cn/dev/api"},
    {"key": "dashscope", "label": "阿里云百炼（通义）",
     "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
     "docs": "https://help.aliyun.com/zh/model-studio"},
    {"key": "siliconflow", "label": "硅基流动 SiliconFlow", "base_url": "https://api.siliconflow.cn/v1",
     "docs": "https://docs.siliconflow.cn"},
    {"key": "volcengine", "label": "火山方舟（豆包）", "base_url": "https://ark.cn-beijing.volces.com/api/v3",
     "docs": "https://www.volcengine.com/docs/82379"},
    {"key": "hunyuan", "label": "腾讯混元", "base_url": "https://api.hunyuan.cloud.tencent.com/v1",
     "docs": "https://cloud.tencent.com/document/product/1729"},
    {"key": "minimax", "label": "MiniMax", "base_url": "https://api.minimax.chat/v1",
     "docs": "https://platform.minimaxi.com/document"},
    {"key": "lingyi", "label": "零一万物 01.AI", "base_url": "https://api.lingyiwanwu.com/v1",
     "docs": "https://platform.lingyiwanwu.com/docs"},
    {"key": "stepfun", "label": "阶跃星辰 StepFun", "base_url": "https://api.stepfun.com/v1",
     "docs": "https://platform.stepfun.com/docs"},
    {"key": "baichuan", "label": "百川智能", "base_url": "https://api.baichuan-ai.com/v1",
     "docs": "https://platform.baichuan-ai.com/docs"},
    {"key": "openrouter", "label": "OpenRouter（聚合）", "base_url": "https://openrouter.ai/api/v1",
     "docs": "https://openrouter.ai/docs"},
    {"key": "groq", "label": "Groq", "base_url": "https://api.groq.com/openai/v1",
     "docs": "https://console.groq.com/docs"},
    {"key": "mistral", "label": "Mistral AI", "base_url": "https://api.mistral.ai/v1",
     "docs": "https://docs.mistral.ai"},
    {"key": "xai", "label": "xAI Grok", "base_url": "https://api.x.ai/v1",
     "docs": "https://docs.x.ai"},
    {"key": "together", "label": "Together AI", "base_url": "https://api.together.xyz/v1",
     "docs": "https://docs.together.ai"},
    {"key": "ollama", "label": "Ollama（本地）", "base_url": "http://127.0.0.1:11434/v1",
     "docs": "https://ollama.com"},
    {"key": "vllm", "label": "vLLM / LM Studio（本地）", "base_url": "http://127.0.0.1:8000/v1",
     "docs": "https://docs.vllm.ai"},
]


def get_presets() -> list:
    """返回厂商预设（深拷贝，避免调用方修改常量）。"""
    import copy
    return copy.deepcopy(VENDOR_PRESETS)
