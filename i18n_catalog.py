# -*- coding: utf-8 -*-
"""整页文案词典：msgid = 中文原文，value = en-US 译文。

约定（详见 ``i18n.apply_catalog``）：
- key 必须是模板源码里**逐字符一致**的片段，替换按最长匹配优先；
- 只收 >=2 字的条目。单字条目（"一"/"日"/"条"/"元"）会误伤"每日""一条"
  等复合词，宁可漏翻也不可错翻；
- 带 ``${...}`` 的条目是 JS 模板字符串，占位符必须原样保留；
- 值里出现 ``\\n`` 表示源码里的字面换行转义，不要改成真换行。
"""
from __future__ import annotations

PAIRS = {
    # ------------------------------------------------------------------
    # 通用 / 跨页共用
    # ------------------------------------------------------------------
    "操作失败": "Operation failed",
    "操作失败，请重试": "Operation failed, please retry",
    "操作失败:": "Operation failed:",
    "操作失败：": "Operation failed:",
    "加载中...": "Loading...",
    "加载中…": "Loading…",
    "加载失败": "Failed to load",
    "加载失败，请重试": "Failed to load, please retry",
    "加载失败，请刷新重试": "Failed to load, please refresh and retry",
    "加载失败，请刷新页面": "Failed to load, please refresh the page",
    "网络错误": "Network error",
    "网络错误，请稍后重试": "Network error, please try again later",
    "保存": "Save",
    "保存失败": "Failed to save",
    "保存失败：": "Failed to save:",
    "保存失败:": "Failed to save:",
    "删除": "Delete",
    "删除失败": "Failed to delete",
    "删除失败：": "Failed to delete:",
    "取消": "Cancel",
    "确认": "Confirm",
    "编辑": "Edit",
    "刷新": "Refresh",
    "查询": "Query",
    "搜索": "Search",
    "搜索...": "Search...",
    "筛选": "Filter",
    "启用": "Enable",
    "停用": "Disable",
    "禁用": "Disabled",
    "开启": "On",
    "关闭": "Close",
    "全部": "All",
    "状态": "Status",
    "时间": "Time",
    "操作": "Actions",
    "用户": "User",
    "用户名": "Username",
    "密码": "Password",
    "邮箱": "Email",
    "模型": "Model",
    "上游": "Upstream",
    "备注": "Note",
    "备注（可选）": "Note (optional)",
    "说明": "Description",
    "设置": "Settings",
    "退出登录": "Log out",
    "加载用户信息失败:": "Failed to load user info:",
    "加载用户信息失败：": "Failed to load user info:",
    "分钟前": "minutes ago",
    "小时前": "hours ago",
    "天前": "days ago",
    "刚刚": "Just now",
    "周一": "Mon",
    "周二": "Tue",
    "周三": "Wed",
    "周四": "Thu",
    "周五": "Fri",
    "周六": "Sat",
    "周日": "Sun",
    "Cloud LLM API 代理": "Cloud LLM API Proxy",

    # ------------------------------------------------------------------
    # dashboard（仪表板 / 用户中心 / 管理面板）
    # ------------------------------------------------------------------
    "Dashboard - Cloud LLM API 代理": "Dashboard - Cloud LLM API Proxy",
    "查看您的账户余额、使用情况和 API Keys":
        "View your balance, usage and API Keys",
    "管理您的 API Keys，请勿泄露给他人":
        "Manage your API Keys. Never share them with anyone.",
    "查看您的 API 使用情况和消耗明细":
        "Inspect your API usage and spending breakdown",
    "管理所有用户账户": "Manage all user accounts",
    "平台整体数据统计": "Platform-wide statistics",
    "管理上游 API Key，改动即时生效":
        "Manage upstream API Keys; changes take effect immediately",
    "账户余额": "Account balance",
    "余额": "Balance",
    "总余额": "Total balance",
    "初始余额": "Initial balance",
    "本月消费": "Spent this month",
    "本月已消费：加载中...": "Spent this month: loading...",
    "本月已消费：加载失败": "Spent this month: failed to load",
    "月度消费预算": "Monthly budget",
    "超支限额": "Overdraft limit",
    "超支权限": "Overdraft permission",
    "设置超支限额": "Set overdraft limit",
    "关闭超支": "Disable overdraft",
    "超支限额设置成功": "Overdraft limit updated",
    "本月消费上限，如 20.00（0=不限）":
        "Monthly spend cap, e.g. 20.00 (0 = unlimited)",
    "设置本月消费上限（¥），达到上限后新请求将被拒绝（400）；0 = 不限制。跨月自动清零重新累计。":
        "Monthly spend cap in ¥. New requests are rejected with 400 once the cap is hit; "
        "0 = unlimited. Resets automatically at the start of each month.",
    "今日请求数": "Requests today",
    "今日 Token 消耗": "Tokens consumed today",
    "今日消耗": "Today's spend",
    "请求次数": "Requests",
    "请求数": "Requests",
    "调用数": "Calls",
    "字符量": "Characters",
    "缓存命中率": "Cache hit rate",
    "推理占比": "Reasoning share",
    "总用户数": "Total users",
    "总 API Keys": "Total API Keys",
    "API Keys 数量": "API Keys",
    "数据统计": "Statistics",
    "使用统计": "Usage stats",
    "使用记录": "Usage log",
    "详细使用数据": "Detailed usage data",
    "费用消耗趋势": "Spend trend",
    "每日消耗趋势（费用）": "Daily spend trend (cost)",
    "平台每日费用 (¥)": "Platform daily cost (¥)",
    "平台每日费用（近 30 天）": "Platform daily cost (last 30 days)",
    "用户增长趋势": "User growth",
    "用户用量排行 TOP10（近 30 天，按费用）":
        "Top 10 users by usage (last 30 days, by cost)",
    "模型用量分布（近 30 天费用）": "Spend by model (last 30 days)",
    "上游延迟分位（进程累计，P50 / P95 / P99）":
        "Upstream latency percentiles (process cumulative, P50 / P95 / P99)",
    "计费校准（字符估算 vs 上游真实 token，近 30 天）":
        "Billing calibration (character estimate vs real upstream tokens, last 30 days)",
    "估算 token（字符/3）": "Estimated tokens (chars / 3)",
    "真实 token": "Real tokens",
    "偏差率": "Deviation",
    "均值": "Average",
    "费用 (¥)": "Cost (¥)",
    "费用": "Cost",
    "合计: ¥": "Total: ¥",
    "30 天": "30 days",
    "90 天": "90 days",
    "7 天": "7 days",
    "近 30 天暂无调用记录": "No requests in the last 30 days",
    "暂无使用记录": "No usage records",
    "服务重启后暂无上游调用": "No upstream calls since the service restarted",
    "快速操作": "Quick actions",
    "概览": "Overview",
    "查看统计": "View statistics",
    "管理后台": "Admin console",
    "仪表板": "Dashboard",

    # ---- API Keys ----
    "我的 API Keys": "My API Keys",
    "管理 API Keys": "Manage API Keys",
    "创建、查看、删除 API Key": "Create, view and delete API Keys",
    "创建新 Key": "Create new key",
    "API Key 创建成功": "API Key created",
    "API Key 已删除": "API Key deleted",
    "确定要删除这个 API Key 吗？删除后无法恢复。":
        "Delete this API Key? This cannot be undone.",
    "删除 API Key": "Delete API Key",
    "加载 API Keys 失败:": "Failed to load API Keys:",
    "加载 API Keys 失败：": "Failed to load API Keys:",
    "暂无 API Key，点击上方按钮创建":
        "No API Keys yet — click the button above to create one",
    "为每个 Key 单独设置额度上限、过期时间、模型白名单与 IP 白名单（留空 = 不限制）":
        "Set per-key quota, expiry, model allowlist and IP allowlist "
        "(leave blank = unlimited)",
    "额度上限（元，留空=不限）": "Quota cap (¥, blank = unlimited)",
    "过期时间 YYYY-MM-DD HH:MM:SS（留空=永久）":
        "Expiry YYYY-MM-DD HH:MM:SS (blank = never)",
    "模型白名单，逗号分隔，支持 deepseek-*（留空=不限）":
        "Model allowlist, comma separated, supports deepseek-* (blank = unlimited)",
    "IP 白名单，逗号分隔，支持 CIDR（留空=不限）":
        "IP allowlist, comma separated, CIDR supported (blank = unlimited)",
    "RPM 每分钟请求数上限（0=不限）": "RPM limit (requests/min, 0 = unlimited)",
    "TPM 每分钟字符量上限（0=不限）": "TPM limit (chars/min, 0 = unlimited)",
    "· 限速 ${t.rpm_limit ? t.rpm_limit +": "· Rate limit ${t.rpm_limit ? t.rpm_limit +",
    "· 模型 ${t.allowed_models ||": "· Models ${t.allowed_models ||",
    "· 过期 ${t.expires_at ? esc(t.expires_at) :": "· Expires ${t.expires_at ? esc(t.expires_at) :",
    "永不过期": "Never expires",
    "未命名令牌": "Unnamed token",
    "创建于: 未知": "Created: unknown",
    "令牌策略": "Token policy",
    "保存策略": "Save policy",
    "暂无令牌": "No tokens",
    "显示/隐藏": "Show / hide",
    "已复制到剪贴板": "Copied to clipboard",
    "复制": "Copy",
    "复制失败": "Copy failed",
    "次 /": "times / ",
    "次请求": "requests",
    "次/分": "req/min",
    "字符/分": "chars/min",

    # ---- 充值 / 支付 ----
    "充值余额": "Top up",
    "余额充值": "Balance top-up",
    "充值": "Top up",
    "充值记录": "Top-up records",
    "暂无充值记录": "No top-up records",
    "加载充值记录失败:": "Failed to load top-up records:",
    "加载充值记录失败：": "Failed to load top-up records:",
    "提交充值申请": "Submit top-up request",
    "提交申请": "Submit request",
    "输入充值金额（元）": "Top-up amount (¥)",
    "请输入有效的充值金额": "Please enter a valid top-up amount",
    "请输入有效的金额": "Please enter a valid amount",
    "请输入有效的金额（不能为负）": "Please enter a valid amount (cannot be negative)",
    "请输入非负数字": "Please enter a non-negative number",
    "充值申请已提交，请等待管理员审核":
        "Top-up request submitted, pending admin approval",
    "提交失败": "Submit failed",
    "审核用户的充值申请": "Review users' top-up requests",
    "确定要通过这个充值申请吗？用户余额将相应增加。":
        "Approve this top-up request? The user's balance will increase accordingly.",
    "确定要拒绝这个充值申请吗？": "Reject this top-up request?",
    "请输入拒绝原因（可选）：": "Reason for rejection (optional):",
    "通过充值申请": "Approve top-up",
    "拒绝充值申请": "Reject top-up",
    "已通过充值申请": "Top-up request approved",
    "已拒绝充值申请": "Top-up request rejected",
    "待审核请求": "Pending requests",
    "充值请求队列": "Top-up request queue",
    "加载充值请求失败:": "Failed to load top-up requests:",
    "加载充值请求失败：": "Failed to load top-up requests:",
    "暂无充值请求": "No top-up requests",
    "申请时间": "Requested at",
    "处理时间": "Processed at",
    "充值审核": "Top-up review",
    "在线支付": "Pay online",
    "选择支付方式，跳转收银台完成付款后余额自动到账":
        "Pick a payment method; the balance is credited automatically after checkout",
    "提交充值金额，管理员审核通过后余额自动到账":
        "Submit an amount; the balance is credited once an admin approves it",
    "提交充值金额，管理员审核后到账":
        "Submit an amount; it is credited after admin approval",
    "加载支付方式失败:": "Failed to load payment methods:",
    "加载支付方式失败：": "Failed to load payment methods:",
    "请选择支付方式": "Please select a payment method",
    "网关未返回支付地址": "Gateway did not return a payment URL",
    "下单失败": "Failed to create order",
    "正在创建订单…": "Creating order…",
    "请使用对应 App 扫描二维码完成支付：":
        "Scan the QR code with the corresponding app to pay:",
    "或复制支付链接：": "Or copy the payment link:",
    "支付二维码": "Payment QR code",
    "去支付": "Go to payment",
    "微信支付": "WeChat Pay",
    "支付宝": "Alipay",
    "易支付": "E-Pay",
    "已到账": "Credited",
    "待支付/待审核": "Pending payment / review",
    "审核通过": "Approved",
    "审核未通过": "Not approved",
    "最小金额": "Minimum",
    "最大金额": "Maximum",
    "兑换码充值": "Redeem code",
    "输入管理员发放的兑换码，余额即时到账":
        "Enter a redemption code issued by an admin; the balance is credited instantly",
    "请输入兑换码": "Please enter a redemption code",
    "兑换成功": "Redeemed successfully",
    "兑换失败": "Redemption failed",
    "兑换": "Redeem",

    # ---- 用户管理 ----
    "用户管理": "Users",
    "用户列表": "User list",
    "创建用户": "Create user",
    "新增用户": "Add user",
    "创建新用户": "Create new user",
    "用户创建成功": "User created",
    "加载用户列表失败:": "Failed to load user list:",
    "加载用户列表失败：": "Failed to load user list:",
    "暂无用户": "No users",
    "按用户名或 UID 搜索": "Search by username or UID",
    "按 UID 搜索": "Search by UID",
    "请输入用户名": "Please enter a username",
    "请输入密码": "Please enter a password",
    "请输入有效的邮箱地址": "Please enter a valid email address",
    "请输入邮箱（可选）": "Email (optional)",
    "请输入新邮箱：": "New email address:",
    "确定要将该用户的邮箱修改为「${email ||":
        "Change this user's email to \"${email ||",
    "}」吗？": "\"}?",
    "邮箱修改成功": "Email updated",
    "修改邮箱": "Change email",
    "修改失败": "Failed to update",
    "确定要修改该用户的密码吗？修改后用户会被强制下线。":
        "Change this user's password? They will be forced to log out.",
    "请输入新密码（至少6位，包含字母和数字）：":
        "New password (at least 6 chars, letters and digits):",
    "至少6位，包含字母和数字": "At least 6 chars, with letters and digits",
    "密码至少6位": "Password must be at least 6 characters",
    "密码必须包含字母": "Password must contain a letter",
    "密码必须包含数字": "Password must contain a digit",
    "密码修改成功": "Password changed",
    "修改密码": "Change password",
    "请输入调整金额（正数增加，负数减少）：":
        "Adjustment amount (positive to add, negative to deduct):",
    "确定要将该用户的余额${numAmount": "Adjust this user's balance by ${numAmount",
    "} ¥${Math.abs(numAmount).toFixed(2)} 吗？": "} ¥${Math.abs(numAmount).toFixed(2)}?",
    "余额调整成功": "Balance adjusted",
    "调整余额": "Adjust balance",
    "确定要删除用户「${username}」吗？此操作不可恢复。":
        "Delete user \"${username}\"? This cannot be undone.",
    "用户已删除": "User deleted",
    "删除用户": "Delete user",
    "确定要封禁该用户吗？": "Ban this user?",
    "请输入封禁天数（0 表示永久）：": "Ban duration in days (0 = permanent):",
    "请输入封禁原因（可选）：": "Reason (optional):",
    "用户已封禁": "User banned",
    "封禁用户": "Ban user",
    "确定要解封该用户吗？": "Unban this user?",
    "用户已解封": "User unbanned",
    "解封用户": "Unban user",
    "已封禁": "Banned",
    "违反规定": "Violation",
    "设为管理员": "Grant admin",
    "注册时间": "Registered at",
    "当前时间": "Current time",
    "正常": "Normal",
    "已${action}超支权限": "Overdraft ${action}",
    "确定要${action}该用户的超支权限吗？":
        "${action} overdraft permission for this user?",
    "确定要将用户「${username}」的超支限额${actionText}吗？":
        "${actionText} the overdraft limit of user \"${username}\"?",
    "请输入用户「${username}」的超支限额（元，0 表示关闭）：":
        "Overdraft limit for \"${username}\" in ¥ (0 = disabled):",
    "设置为 ¥${numAmount.toFixed(2)}": "Set to ¥${numAmount.toFixed(2)}",
    "确定要执行此操作吗？": "Are you sure you want to perform this action?",
    "确认操作": "Confirm action",

    # ---- 用户组 ----
    "用户组": "User group",
    "用户分组：": "Group:",
    "用户组加载失败": "Failed to load user groups",
    "暂无用户组": "No user groups",
    "请输入组名": "Please enter a group name",
    "新增 / 更新组：": "Add / update group:",
    "确定要删除用户组「${name}」吗？组内用户将回退到 default 组。":
        "Delete group \"${name}\"? Its members fall back to the default group.",
    "用户组已保存": "User group saved",
    "用户组已删除": "User group deleted",
    "删除用户组": "Delete group",
    "请选择用户与用户组": "Select a user and a group",
    "请选择用户与组": "Select a user and a group",
    "已把 ${u} 划入 ${g}": "Moved ${u} into group ${g}",
    "划入": "Assign",
    "组名": "Group name",
    "价格倍率": "Price multiplier",
    "可调用模型 a,b,前缀*（留空 = 全部）":
        "Allowed models a,b,prefix* (blank = all)",
    "可调用模型（空 = 全部）": "Allowed models (blank = all)",
    "所有用户默认属于 default 组（可调用全部模型，按原价计费）。组内「可调用模型」留空表示不限制，支持「前缀*」通配；价格倍率作用于该组全部计费。":
        "All users belong to the default group by default (all models, list price). "
        "An empty \"allowed models\" list means no restriction and supports prefix* "
        "wildcards; the price multiplier applies to every charge in the group.",
    "所有用户默认属于 default 组（可调全部模型、原价）。组内「可调模型」逗号分隔、留空 = 不限制；支持「前缀*」通配；价格倍率作用于该组全部计费。":
        "All users belong to the default group by default (all models, list price). "
        "Group \"allowed models\" is comma separated; blank = unrestricted and "
        "supports prefix* wildcards; the price multiplier applies to every charge.",
    "内置": "Built-in",
    "（全部）": "(all)",
    "（空）": "(empty)",

    # ---- 上游管理 ----
    "上游管理": "Upstreams",
    "上游列表": "Upstream list",
    "新增上游": "Add upstream",
    "编辑上游": "Edit upstream",
    "暂无上游，点击「新增上游」添加":
        "No upstreams yet — click \"Add upstream\" to create one",
    "名称和 Base URL 必填": "Name and Base URL are required",
    "确认删除上游「": "Delete upstream \"",
    "备用 Key 池（逗号分隔，可多把轮换；留空不修改，填空串清空）":
        "Backup key pool (comma separated, rotated; blank = keep, empty string = clear)",
    "名称（唯一）": "Name (unique)",
    "禁用模型（逗号分隔）": "Disabled models (comma separated)",
    "模型能力（可选：按模型配置模态 / 思考）":
        "Model capabilities (optional: per-model modalities / thinking)",
    "厂商模板（可选，自动填充名称/地址）":
        "Vendor preset (optional: auto-fills name / base URL)",
    "— 自定义 —": "— Custom —",
    "保存后自动拉取该厂商模型列表":
        "fetches this vendor's model list after saving",
    "> 文本</label>": "> Text</label>",
    "> 图片</label>": "> Image</label>",
    "> 音频</label>": "> Audio</label>",
    "> 视频</label>": "> Video</label>",
    "> 文件</label>": "> File</label>",
    "> 思考</label>": "> Thinking</label>",
    ">删</button>": ">Del</button>",
    "'低'": "'Low'",
    "'中'": "'Medium'",
    "'高'": "'High'",
    "'超高'": "'Ultra'",
    "'极致'": "'Extreme'",
    ": '无'": ": 'None'",
    "优先级（数字越小越优先）": "Priority (lower runs first)",
    "留空则不修改": "Leave blank to keep unchanged",
    "（留空不修改）": "(leave blank to keep)",
    "添加失败：": "Failed to add:",
    "添加": "Add",
    "备用": "Backup",
    # 原始模式（上游把思考内联在正文，出口改写为标准 reasoning_content）
    "原始模式（改写原始数据）": "Raw mode (rewrite raw data)",
    "原始模式": "Raw mode",
    "勾选后：该上游返回的是未经处理的原始文本，思考内容与回答混在正文里，形如 ":
        "When enabled, this upstream returns unprocessed raw text: the thinking is mixed "
        "into the body, for example ",
    "网关会在返回前把思考拆到标准字段 ":
        "The gateway splits the thinking into the standard field ",
    "，正文只留回答。": ", leaving only the answer in the body.",
    "若上游本身已按标准返回（思考走独立字段），请勿勾选。":
        "Do not enable this if the upstream already returns standard output "
        "(thinking in a separate field).",
    "<think>思考</think>回答": "<think>reasoning</think>answer",
    # 工具调用双向翻译层（上游能力）
    "工具翻译": "Tool translation",
    "不支持 Function Calling（启用工具调用翻译）":
        "No native Function Calling (enable tool translation)",
    "勾选后：把请求里的工具定义与约束写成结构化工具提示词发给模型，模型按约定输出结构化动作 JSON，网关再翻译回标准的 ":
        "When enabled, the gateway writes the tool definitions and constraints into a structured "
        "tool prompt; the model replies with a structured action JSON, which is translated back "
        "into the standard ",
    "适用于不认识 ": "Use this for upstreams that do not understand ",
    " 的上游。支持原生函数调用时请勿勾选。":
        ". Do not enable this if the upstream supports native function calling.",
    "工具提示词位置 ": "Tool prompt placement ",
    "用户提示词": "User prompt",
    "两者": "Both",
    # 上游表单分区标题（宽幅两列改版）
    "基础信息": "Basic info",
    "密钥与调度": "Keys & scheduling",
    "模型能力（按模型配置模态 / 思考）":
        "Model capabilities (per-model modalities / thinking)",
    "协议兼容": "Protocol compatibility",

    # ---- 模型 / 价格 ----
    "可用模型": "Available models",
    "模型列表": "Model list",
    "暂无可用模型": "No models available",
    "暂无模型": "No models",
    "模型价格": "Model pricing",
    "价格表": "Price list",
    "元/百万 tokens": "¥ / million tokens",
    "标准价": "Standard price",
    "时段价": "Time-of-use price",
    "峰价": "Peak price",
    "谷价": "Off-peak price",
    "输入价": "Input price",
    "输出价": "Output price",
    "/ 输出": "/ output",
    "已定价": "Priced",
    "未定价": "Unpriced",
    "各模型每百万 tokens 单价（元）。含基础价与按时段峰/谷价。":
        "Price per million tokens (¥) for each model, including base and "
        "peak / off-peak time-of-use pricing.",
    "由后台自动从上游（BASEURL）拉取，每 5 分钟刷新一次。":
        "Pulled automatically from the upstream (BASEURL) and refreshed every 5 minutes.",
    "当前计费时段：加载中...": "Current billing window: loading...",
    "当前计费时段：加载失败": "Current billing window: failed to load",
    "当前计费时段：无权限查看": "Current billing window: no permission to view",
    "计费档位：": "Billing tier: ",
    "确认删除该时段计费规则？": "Delete this time-of-use pricing rule?",
    "+ 时段：": "+ Window: ",
    "请填写完整时段信息": "Please fill in the full window",
    "标准": "Standard",

    # ------------------------------------------------------------------
    # admin_announcements
    # ------------------------------------------------------------------
    "向用户发布公告；所有用户默认拥有与 admin 的好友关系，公告将以系统消息形式投递到「消息」。":
        "Publish announcements to users. Every user is friends with admin by default, "
        "so announcements are delivered as system messages into \"Messages\".",
    "确定撤回该公告？将一并删除已投递的消息副本。":
        "Recall this announcement? Delivered message copies are deleted as well.",
    "目标 UID（多个用逗号或换行分隔）": "Target UIDs (comma or newline separated)",
    "严重 (critical)": "Critical",
    "请填写至少一个目标 UID": "Enter at least one target UID",
    "公告管理 - 管理员后台": "Announcements - Admin",
    "警告 (warning)": "Warning",
    "标题与正文不能同时为空": "Title and body cannot both be empty",
    "普通 (info)": "Info",
    "公告标题（可选）": "Announcement title (optional)",
    "公告已发布，投递": "Announcement published, delivered to",
    "指定 UID": "Specific UIDs",
    "公告正文内容": "Announcement body",
    "发布新公告": "New announcement",
    "仅普通用户": "Regular users only",
    "(无标题)": "(untitled)",
    "公告已撤回": "Announcement recalled",
    "公告管理": "Announcements",
    "全体用户": "All users",
    "仅管理员": "Admins only",
    "发布公告": "Publish announcement",
    "公告列表": "Announcement list",
    "投递人数": "Recipients",
    "普通用户": "Regular users",
    "发布失败": "Failed to publish",
    "暂无公告": "No announcements",
    "管理员": "Admin",
    "标题": "Title",
    "级别": "Level",
    "受众": "Audience",
    "置顶": "Pinned",
    "正文": "Body",
    "全体": "Everyone",
    "指定": "Specific",

    # ------------------------------------------------------------------
    # admin_audit
    # ------------------------------------------------------------------
    "管理员操作统一收口（audit_log 表）：所有管理端写操作自动留痕，失败操作同样记录":
        "All admin operations funnel through the audit_log table: every admin-side "
        "write is recorded automatically, failed ones included.",
    "事件（POST /api/...）": "Event (POST /api/...)",
    "审计日志 - 管理员后台": "Audit log - Admin",
    "分类（admin）": "Category (admin)",
    "近 7 天统计": "Last 7 days",
    "近 24 小时": "Last 24 hours",
    "近 30 天": "Last 30 days",
    "近 7 天": "Last 7 days",
    "导出 CSV": "Export CSV",
    "统计加载失败": "Failed to load statistics",
    "来源 IP": "Source IP",
    "无匹配记录": "No matching records",
    "查询失败:": "Query failed:",
    "查询失败：": "Query failed:",
    "审计日志": "Audit log",
    "审计事件": "Audit event",
    "全部级别": "All levels",
    "全部时间": "All time",
    "加载更多": "Load more",
    "操作人": "Operator",
    "详情": "Details",
    "总量": "Total",
    "显示": "Showing",
    "事件": "Event",

    # ------------------------------------------------------------------
    # admin_bans
    # ------------------------------------------------------------------
    "IP 封禁、用户封禁与登录安全事件审计":
        "IP bans, user bans and login security event auditing",
    "封禁管理 - 管理员后台": "Bans - Admin",
    "例如 1.2.3.4 或 2001:db8::/32": "e.g. 1.2.3.4 or 2001:db8::/32",
    "Top 违规 IP（被 WAF 拦截最多）": "Top offending IPs (most WAF blocks)",
    "近期 WAF / 行为监测事件": "Recent WAF / behavior monitoring events",
    "IP 地址 / CIDR": "IP address / CIDR",
    "时长（小时，留空=永久）": "Duration in hours (blank = permanent)",
    "概览（近 24 小时）": "Overview (last 24 hours)",
    "当前 IP 封禁列表": "Current IP bans",
    "近 24 小时无拦截": "No blocks in the last 24 hours",
    "WAF 与行为监测": "WAF and behavior monitoring",
    "运行中（全站生效）": "Running (site-wide)",
    "新增 IP 封禁": "Add IP ban",
    "封禁原因（可选）": "Reason (optional)",
    "行为监测自动封禁": "Automatic bans by behavior monitoring",
    "暂无 IP 封禁": "No IP bans",
    "要封禁的用户名": "Username to ban",
    "用户名（可选）": "Username (optional)",
    "WAF 拦截数": "WAF blocks",
    "暂无被封禁用户": "No banned users",
    "安全事件审计": "Security event audit",
    "按用户名封禁": "Ban by username",
    "WAF 状态": "WAF status",
    "请填写 IP": "Please enter an IP",
    "IP 已封禁": "IP banned",
    "请填写用户名": "Please enter a username",
    "暂无安全事件": "No security events",
    "IP 封禁": "IP ban",
    "已封禁用户": "Banned users",
    "已解除封禁": "Ban lifted",
    "用户不存在": "User not found",
    "封禁管理": "Bans",
    "用户封禁": "User bans",
    "到期时间": "Expires at",
    "风险等级": "Risk level",
    "安全事件": "Security events",
    "拦截次数": "Blocks",
    "暂无事件": "No events",
    "风险分": "Risk score",
    "生效中": "Active",
    "已过期": "Expired",
    "已解封": "Unbanned",
    "原因": "Reason",
    "永久": "Permanent",
    "封禁": "Ban",
    "用户": "User",
    "数量": "Count",
    "类型": "Type",
    "等级": "Level",
    "设备": "Device",
    "明细": "Details",
    "解除": "Lift",
    "解封": "Unban",

    # ------------------------------------------------------------------
    # admin_hooks
    # ------------------------------------------------------------------
    "配置「事件 + 条件 + 动作」自动化规则。事件触发时按优先级求值条件，命中后顺序执行动作。":
        "Configure \"event + condition + action\" automation rules. On an event, "
        "conditions are evaluated by priority and matched actions run in order.",
    "条件（留空表示始终成立；输入时自动联想常量 / 成员 / 函数）":
        "Condition (blank = always true; constants / members / functions autocomplete)",
    "动作（分号或换行分隔多个，输入时自动联想；如":
        "Actions (separate multiple with ; or newline; autocompletes; e.g.",
    "沙箱测试（dry-run，不产生真实副作用）":
        "Sandbox test (dry run, no real side effects)",
    "暂无钩子，去「新建 / 编辑」创建一个。":
        "No hooks yet — create one under \"New / Edit\".",
    "动态内置常量（条件 / 动作可用）":
        "Dynamic built-in constants (available in conditions / actions)",
    "事件名称（逗号分隔，可多个；如": "Event names (comma separated; e.g.",
    "钩子管理 - 管理员后台": "Hooks - Admin",
    "触发用户 UID（可选）": "Triggering user UID (optional)",
    "目标用户 UID（可选）": "Target user UID (optional)",
    "优先级（越小越先执行）": "Priority (lower runs first)",
    "欢迎！赠送 1 元额度": "Welcome! Here is ¥1 of credit",
    "静态内置方法（动作）": "Static built-in methods (actions)",
    "例如：新用户欢迎语": "e.g. new user welcome message",
    "请填写至少一个事件": "Enter at least one event",
    "确定删除该钩子？": "Delete this hook?",
    "新建 / 编辑": "New / Edit",
    "留空用模拟用户": "Leave blank to use a mock user",
    "已配置的钩子": "Configured hooks",
    "条件（摘要）": "Condition (summary)",
    "仅校验+解析": "Validate and parse only",
    "用户对象成员": "User object members",
    "暂无执行日志": "No execution logs",
    "安全内置函数": "Safe built-in functions",
    "你好 %s": "Hello %s",
    "(无条件)": "(no condition)",
    "请填写名称": "Please enter a name",
    "状态已切换": "Status toggled",
    "钩子管理": "Hooks",
    "钩子列表": "Hook list",
    "执行日志": "Execution log",
    "新建钩子": "New hook",
    "规则说明": "Rule reference",
    "事件名称": "Event name",
    "运行测试": "Run test",
    "触发用户": "Triggering user",
    "事件目录": "Event catalog",
    "测试中…": "Testing…",
    "优先级": "Priority",
    "编辑：": "Editing: ",
    "已更新": "Updated",
    "已创建": "Created",
    "的成员": "members of",
    "测试": "Test",
    "名称": "Name",
    "钩子": "Hook",
    "结果": "Result",
    "条件": "Condition",
    "动作": "Action",
    "重置": "Reset",
    "可用变量：${escapeHtml((e.vars||[]).join(":
        "Available variables: ${escapeHtml((e.vars||[]).join(",
    "共 ${items.length} 项，继续输入以缩小范围":
        "${items.length} matches — keep typing to narrow down",

    # ------------------------------------------------------------------
    # admin_ip_audit
    # ------------------------------------------------------------------
    "裸 IP 直接访问的审批放行（IP_ACCESS_MODE=audit）":
        "Approve direct bare-IP access (IP_ACCESS_MODE=audit)",
    "当前 IP_ACCESS_MODE 不是 audit，本页仅作查看。切换方法：config.yaml 中":
        "IP_ACCESS_MODE is not audit, so this page is read-only. To switch it, set",
    "IP_ACCESS_MODE 改为": "IP_ACCESS_MODE to",
    "后重启（或经控制台热改）。": "in config.yaml and restart (or hot-reload from the console).",
    "IP 访问审计 - 管理员后台": "IP access audit - Admin",
    "（每 5 秒自动刷新）": "(auto-refreshes every 5 seconds)",
    "Token 有效期": "Token TTL",
    "IP 访问审计": "IP access audit",
    "暂无访问申请": "No access requests",
    "申请有效期": "Request TTL",
    "拒绝/吊销": "Reject / revoke",
    "访问申请": "Access request",
    "申请时间": "Requested at",
    "审批人": "Reviewer",
    "待审批": "Pending approval",
    "已批准": "Approved",
    "？已批准的会立即吊销其访问 Token。":
        "? Approved ones get their access token revoked immediately.",
    "剩余": "Remaining",
    "批准": "Approve",
    "有效": "Valid",
    "${st.pending_ttl_hours ?? 1} 小时": "${st.pending_ttl_hours ?? 1} hours",
    "${st.token_ttl_hours ?? 24} 小时": "${st.token_ttl_hours ?? 24} hours",
    "${Math.floor(r.expires_in / 3600)}时${String(Math.floor(r.expires_in % 3600 / 60)).padStart(2,":
        "${Math.floor(r.expires_in / 3600)}h${String(Math.floor(r.expires_in % 3600 / 60)).padStart(2,",
    ")}分": ")}m",

    # ------------------------------------------------------------------
    # admin_playground
    # ------------------------------------------------------------------
    "在网页端直接发起一次模型调用，完整经过模型映射、负载均衡与计费链路（按当前账号正常扣费）":
        "Send a model call straight from the web UI. It goes through the full model "
        "mapping, load balancing and billing chain (charged to your account as usual).",
    "选择端点后自动填入对应模板，body 为 OpenAI 兼容 JSON（model 会经映射后发给上游）。":
        "Picking an endpoint fills in the matching template. The body is "
        "OpenAI-compatible JSON (the model is mapped before hitting the upstream).",
    "填写下方参数后点击「生成请求体」，会自动填充到下方请求区；熟悉接口的用户也可以直接手写 JSON。":
        "Fill in the fields below and click \"Build request body\" to populate the "
        "request area; you can also hand-write the JSON if you know the API.",
    "原始 JSON 响应 + 最近一条用量日志（计费明细）。":
        "Raw JSON response plus the latest usage log (billing breakdown).",
    "0 = 确定性输出，2 = 最随机": "0 = deterministic, 2 = most random",
    "你好，请用一句话介绍你自己。": "Hello — introduce yourself in one sentence.",
    "可选，设定模型的角色与行为": "Optional; sets the model's role and behavior",
    "一句话介绍 Python：": "Describe Python in one sentence:",
    "对话 - 管理员后台": "Chat - Admin",
    "最大输出 Token：": "Max output tokens: ",
    "你要发送给模型的内容": "The content you send to the model",
    "JSON 解析失败：": "Failed to parse JSON:",
    "请填写 model": "Please enter a model",
    "这是一段测试文本": "This is a test piece of text",
    "请填写用户消息": "Please enter a user message",
    "系统提示词：": "System prompt: ",
    "（尚未发送）": "(not sent yet)",
    "请求体已生成": "Request body generated",
    "请求构建器": "Request builder",
    "用户消息：": "User message: ",
    "生成请求体": "Build request body",
    "请求失败：": "Request failed:",
    "快速构建": "Quick build",
    "发送请求": "Send request",
    "请求中…": "Requesting…",
    "温度：": "Temperature: ",
    "端点：": "Endpoint: ",
    "模型：": "Model: ",
    "请求": "Request",
    "响应": "Response",
    "输入": "Input",
    "输出": "Output",
    "字符": "chars",

    # ------------------------------------------------------------------
    # admin_posts
    # ------------------------------------------------------------------
    "帖子审核 - 管理后台": "Post moderation - Admin",
    "审核用户发布的帖子": "Moderate posts published by users",
    "拒绝原因（可选）": "Rejection reason (optional)",
    "暂无待审核的帖子": "No posts pending review",
    "暂无已通过的帖子": "No approved posts",
    "暂无已拒绝的帖子": "No rejected posts",
    "请输入拒绝原因": "Please enter a rejection reason",
    "加载帖子失败:": "Failed to load posts:",
    "加载帖子失败：": "Failed to load posts:",
    "审核备注：": "Moderation note: ",
    "已通过审核": "Approved",
    "帖子审核": "Post moderation",
    "拒绝帖子": "Reject post",
    "确认拒绝": "Confirm rejection",
    "待审核": "Pending review",
    "已通过": "Approved",
    "通过": "Approve",

    # ------------------------------------------------------------------
    # admin_pricing
    # ------------------------------------------------------------------
    "模型基础单价 / 时段峰谷计费（以数据库为准，保存后即时生效，无需重启服务）":
        "Base model prices / time-of-use peak & off-peak billing "
        "(database is the source of truth; saves apply immediately, no restart)",
    "每百万 token 的人民币单价；未配置时段的请求按此计费（计费链路兜底顺序：上游专属价 → 模型时段价 → 此表 → 全局 default）。":
        "Price in CNY per million tokens. Requests outside any configured window are "
        "billed at this price (fallback chain: upstream-specific price → model "
        "time-of-use price → this table → global default).",
    "命中时段的价格覆盖基础单价；「生效星期」不勾任何一天 = 每天生效；支持跨午夜（如 22:00:00-06:00:00）。节假日列表中的日期全天按基础价（谷价）计。":
        "A matching window overrides the base price. Leaving \"active weekdays\" "
        "unselected means every day; windows may cross midnight (e.g. 22:00:00-06:00:00). "
        "Dates in the holiday list use the base (off-peak) price all day.",
    "每行一条。YYYY-MM-DD = 一次性（如 2026-10-01）；MM-DD = 每年循环（如 01-01）。命中的日期所有时段规则不生效，全天按基础单价（谷价）计。峰时规则按惯例需排除法定节假日。":
        "One per line. YYYY-MM-DD = one-off (e.g. 2026-10-01); MM-DD = yearly "
        "(e.g. 01-01). On a matching date no window applies and the base (off-peak) "
        "price is used all day. Peak windows conventionally exclude public holidays.",
    "计费规则 - 管理员后台": "Billing rules - Admin",
    "模型名（如 deepseek-flash）": "Model name (e.g. deepseek-flash)",
    "暂无时段规则（当前全部按基础单价计费）":
        "No time-of-use windows (everything is billed at the base price)",
    "模型名 / 开始 / 结束 不能为空": "Model / start / end cannot be empty",
    "开始 HH:MM:SS": "Start HH:MM:SS",
    "结束 HH:MM:SS": "End HH:MM:SS",
    "不勾 = 每天生效": "Unchecked = every day",
    "节假日（全天谷价）": "Holidays (off-peak all day)",
    "模型名不能为空": "Model name cannot be empty",
    "模型基础单价": "Base model price",
    "新增/覆盖：": "Add / overwrite: ",
    "时段峰谷计费": "Time-of-use billing",
    "编辑时段 #": "Edit window #",
    "保存基础价": "Save base price",
    "保存节假日": "Save holidays",
    "暂无基础价": "No base prices",
    "计费规则": "Billing rules",
    "生效星期": "Active weekdays",
    "新增时段": "Add window",
    "保存时段": "Save window",
    "取消编辑": "Cancel editing",
    "（模型：": "(model: ",
    "更新时段": "Update window",
    "条节假日": "holidays",
    "模型名": "Model name",
    "已保存": "Saved",
    "已新增": "Added",
    "已启用": "Enabled",
    "已停用": "Disabled",
    "的时段": "window of",
    "时段": "Window",
    "每天": "Every day",
    "当前": "Current",

    # ------------------------------------------------------------------
    # admin_redeem
    # ------------------------------------------------------------------
    "批量生成充值兑换码，用户在「充值」页自助兑换":
        "Generate top-up redemption codes in bulk; users redeem them on the "
        "\"Top up\" page themselves",
    "面额为每个码的入账金额（元）；单次最多 500 个":
        "Denomination is the amount credited per code (¥); 500 codes max per batch",
    "兑换码管理 - APIProxy": "Redemption codes - APIProxy",
    "删除该未使用兑换码？": "Delete this unused code?",
    "兑换码管理": "Redemption codes",
    "面额（元）": "Denomination (¥)",
    "兑换码列表": "Code list",
    "生成失败：": "Failed to generate:",
    "暂无兑换码": "No codes",
    "批量生成": "Generate in bulk",
    "未使用": "Unused",
    "已使用": "Used",
    "创建人": "Created by",
    "兑换人": "Redeemed by",
    "已生成": "Generated",
    "个面额": "codes of denomination",
    "数量": "Quantity",
    "可选": "Optional",
    "生成": "Generate",
    "面额": "Denomination",
    "${Number(c.amount).toFixed(2)} 元": "¥${Number(c.amount).toFixed(2)}",
    "元的兑换码：\\n": "¥ redemption codes:\\n",

    # ------------------------------------------------------------------
    # admin_routing
    # ------------------------------------------------------------------
    "把请求模型【A】映射到上游【B】的【C】模型。B 为空 = 任意可用上游（按优先级与健康度挑选）；B 多个 = 候选集合。pattern 支持「前缀*」通配，先精确后通配。":
        "Map requested model [A] to model [C] on upstream [B]. Empty B = any healthy "
        "upstream (picked by priority and health); multiple B = a candidate set. "
        "pattern supports prefix* wildcards; exact matches win over wildcards.",
    "模型映射 / 上游健康（保存后即时生效，无需重启服务）":
        "Model mapping / upstream health (saves apply immediately, no restart)",
    "（config.yaml 的 upstream_health 段可改，改后重启生效）":
        "(configurable in the upstream_health section of config.yaml; restart to apply)",
    "尚无探测数据（等待定时探测或真实请求）":
        "No probe data yet (waiting for a scheduled probe or a real request)",
    "」？组内用户将回退到 default。": "\"? Its members fall back to the default group.",
    "上游 (B，逗号分隔，空=任意)": "Upstream (B, comma separated, empty = any)",
    "上游 B1,B2（留空=任意）": "Upstream B1,B2 (blank = any)",
    "请求模型 A（支持 前缀*）": "Requested model A (supports prefix*)",
    "模型路由 - 管理员后台": "Model routing - Admin",
    "可调模型（空=全部）": "Allowed models (blank = all)",
    "定时探测配置读取中…": "Loading probe configuration…",
    "请求数 / 失败数": "Requests / failures",
    "请求模型 (A)": "Requested model (A)",
    "目标模型 (C)": "Target model (C)",
    "A 与 C 必填": "A and C are required",
    "确认删除该映射？": "Delete this mapping?",
    "新增/更新组：": "Add / update group: ",
    "配置读取失败：": "Failed to read configuration:",
    "目标模型 C": "Target model C",
    "上游健康状态": "Upstream health",
    "延迟 EMA": "Latency EMA",
    "新增映射：": "Add mapping: ",
    "用户划组：": "Assign to group: ",
    "映射已添加": "Mapping added",
    "定时探测：": "Scheduled probe: ",
    "模型路由": "Model routing",
    "模型映射": "Model mapping",
    "添加映射": "Add mapping",
    "连续失败": "Consecutive failures",
    "冷却剩余": "Cooldown left",
    "（任意）": "(any)",
    "暂无映射": "No mappings",
    "组名必填": "Group name is required",
    "组已保存": "Group saved",
    "删除组「": "Delete group \"",
    "保存组": "Save group",
    "不健康": "Unhealthy",
    "暂无组": "No groups",
    "，间隔": ", interval",
    "健康": "Health",
    "已把": "Moved",

    # ------------------------------------------------------------------
    # admin_tasks
    # ------------------------------------------------------------------
    "管理系统定时任务，支持多种任务类型和执行频率":
        "Manage scheduled tasks with multiple task types and frequencies",
    "可用动作：send_message, add_balence, sub_balence, ban_user, unban_user, "
    "send_announcement, notify_admin, block_ip, log 等。":
        "Available actions: send_message, add_balence, sub_balence, ban_user, "
        "unban_user, send_announcement, notify_admin, block_ip, log, etc.",
    "可用函数：hour(), weekday(), now(), len(), 算术与比较运算。":
        "Available functions: hour(), weekday(), now(), len(), plus arithmetic "
        "and comparison operators.",
    "5 字段：分 时 日 月 周（也接受 6 字段含秒）。支持 * , - / 与 ?；":
        "5 fields: minute hour day month weekday (6 fields with seconds also "
        "accepted). Supports * , - / and ?;",
    "Cron 表达式需为 5 或 6 个字段（分 时 日 月 周）":
        "Cron expression must have 5 or 6 fields (minute hour day month weekday)",
    "周 0 或 7 表示周日；": "0 or 7 means Sunday;",
    "分 时 日 月 周，例如 0 9 * * *": "minute hour day month weekday, e.g. 0 9 * * *",
    "= 每天 9-18 点每 30 分钟": "= every 30 minutes from 09:00 to 18:00 daily",
    "= 工作日 9:00，": "= weekdays at 09:00; ",
    "确定要删除此任务吗？此操作不可恢复。":
        "Delete this task? This cannot be undone.",
    "定时任务管理 - 管理员后台": "Scheduled tasks - Admin",
    "请填写 Cron 表达式": "Please enter a cron expression",
    "确定要立即执行此任务吗？": "Run this task right now?",
    "DSL 动作（可编程）": "DSL actions (programmable)",
    "条件（留空 = 恒真）": "Condition (blank = always true)",
    "动作（; 分隔多个）": "Actions (; separated)",
    "确定要暂停此任务吗？": "Pause this task?",
    "无（DSL 自动）": "None (DSL managed)",
    "Cron 表达式": "Cron expression",
    "Cron表达式": "Cron expression",
    "封禁天数（可选）": "Ban duration in days (optional)",
    "请输入用户UID": "Please enter a user UID",
    "如 hour()": "e.g. hour()",
    "请输入任务名称": "Please enter a task name",
    "指定用户时必填": "Required when a user is specified",
    "留空为永久封禁": "Leave blank for a permanent ban",
    "请输入封禁原因": "Please enter a ban reason",
    "请输入公告内容": "Please enter the announcement body",
    "定时任务已执行": "Task executed",
    "请选择开始时间": "Please select a start time",
    "定时任务管理": "Scheduled tasks",
    "创建定时任务": "Create scheduled task",
    "增加用户余额": "Increase user balance",
    "扣除用户余额": "Deduct user balance",
    "审核通过帖子": "Approve post",
    "任务执行日志": "Task execution log",
    "暂无定时任务": "No scheduled tasks",
    "DSL 动作": "DSL actions",
    "任务创建成功": "Task created",
    "自定义命令": "Custom command",
    "金额（元）": "Amount (¥)",
    "请输入金额": "Please enter an amount",
    "用户UID": "User UID",
    "任务已暂停": "Task paused",
    "任务已恢复": "Task resumed",
    "任务已删除": "Task deleted",
    "创建任务": "Create task",
    "全部状态": "All statuses",
    "任务名称": "Task name",
    "下次执行": "Next run",
    "行为类型": "Action type",
    "封禁用户": "Ban user",
    "解禁用户": "Unban user",
    "拒绝帖子": "Reject post",
    "系统公告": "Announcement",
    "影响范围": "Scope",
    "所有用户": "All users",
    "指定用户": "Specific user",
    "所有帖子": "All posts",
    "指定帖子": "Specific post",
    "执行频率": "Frequency",
    "开始时间": "Start time",
    "增加余额": "Increase balance",
    "扣除余额": "Deduct balance",
    "审核帖子": "Moderate post",
    "封禁原因": "Ban reason",
    "拒绝原因": "Rejection reason",
    "公告内容": "Announcement body",
    "系统维护": "System maintenance",
    "创建失败": "Failed to create",
    "执行成功": "Executed successfully",
    "执行失败": "Execution failed",
    "运行中": "Running",
    "已暂停": "Paused",
    "已完成": "Completed",
    "一次性": "One-off",
    "每分钟": "Every minute",
    "每小时": "Hourly",
    "每天": "Daily",
    "每周": "Weekly",
    "每月": "Monthly",
    "类型": "Type",
    "频率": "Frequency",
    "错误": "Error",
    "提醒": "Notice",
    "成功": "Success",
    "失败": "Failed",
    "ID: ${task.id} | 执行次数: ${task.run_count || 0}":
        "ID: ${task.id} | runs: ${task.run_count || 0}",
    "${formatTime(log.executed_at)} | 耗时: ${log.duration_ms || 0}ms":
        "${formatTime(log.executed_at)} | took ${log.duration_ms || 0}ms",
    "如 send_announcement(": "e.g. send_announcement(",

    # ------------------------------------------------------------------
    # admin_settings
    # ------------------------------------------------------------------
    "系统设置 - 管理员后台": "System settings - Admin",
    "余额预警 / 数据备份（保存后即时生效，无需重启；WebUI 保存值优先于 config.yaml）":
        "Balance alerts / data backup (saves apply immediately, no restart; values "
        "saved from the web UI override config.yaml)",
    "用户扣费后余额低于阈值时自动发站内通知（可选邮件）。同一用户在冷却期内只提醒一次。邮件依赖 SMTP 已配置。":
        "Send an in-app notification (optionally by email) when a charge drops the "
        "balance below the threshold. Each user is alerted at most once per cooldown. "
        "Email requires SMTP to be configured.",
    "pg_dump 每日定时全库备份到 backups/ 目录，自动清理过期文件。备份目录（db_backup.dir）仅在 config.yaml 中配置。":
        "pg_dump performs a daily full backup into backups/ and prunes expired files "
        "automatically. The backup directory (db_backup.dir) is only configurable in "
        "config.yaml.",
    "每日定时分批删除超期日志，防止 usage_logs / audit_log 无限膨胀。保留天数填 0 = 不清理该表。保存后即时生效。":
        "Expired logs are deleted in daily batches so usage_logs / audit_log do not "
        "grow forever. 0 retention days = never prune that table. Applies immediately.",
    "对 chat / responses / Claude / completions 入口的请求参数做上限校验，超限直接 400 拒绝，防单请求刷爆计费。":
        "Validate request parameter limits on the chat / responses / Claude / "
        "completions endpoints and reject violations with 400, so a single request "
        "cannot blow up the bill.",
    "注册验证码 / 密码重置 / 余额预警邮件的发送通道。保存后即时生效；密码仅写入，读取时以 ****** 显示。":
        "Delivery channel for signup codes, password resets and balance alerts. "
        "Applies immediately; passwords are write-only and displayed as ******.",
    "默认关闭 = 按字符口径计费（1 token ≈ 3 字符近似）。开启后每次响应完成时按上游返回的真实 usage 多退少补（预扣估算、结算真实），输入输出单价仍用「模型定价」表（含时段价）。缓存命中输入按折扣计价（DeepSeek 缓存命中约为未命中 1/10）。上游未返回 usage 的请求自动回落字符口径。保存后即时生效。":
        "Off by default = character-based billing (1 token ≈ 3 characters). When "
        "enabled, each response is reconciled against the usage returned by the "
        "upstream (estimated pre-charge, real settlement); input / output prices "
        "still come from the model pricing table (time-of-use included). Cached input "
        "is discounted (a DeepSeek cache hit costs about 1/10 of a miss). Requests "
        "without usage data fall back to character-based billing. Applies immediately.",
    "定时用小请求探测各上游，连续失败自动冷却、恢复自动摘除冷却。改后下一轮探测即生效，无需重启。":
        "Probe each upstream with a small request on a schedule; consecutive failures "
        "trigger a cooldown and recovery clears it. Changes apply on the next probe "
        "round, no restart needed.",
    "通过 NapCat（OneBot 11）把余额预警、上游故障/恢复实时推送到 QQ。按服务地址协议头自动选通道：http(s):// 走 HTTP API，ws(s):// 走正向 WebSocket（跨公网用 wss:// 加密，证书配在 NapCat 侧）。access token 与 NapCat 侧网络配置保持一致。保存后即时生效。":
        "Push balance alerts and upstream failure / recovery events to QQ in real time "
        "via NapCat (OneBot 11). The transport follows the service URL scheme: "
        "http(s):// uses the HTTP API, ws(s):// uses an outbound WebSocket (use wss:// "
        "over the public internet; the certificate belongs to NapCat). The access "
        "token must match NapCat's network config. Applies immediately.",
    "NapCat QQ 推送": "NapCat QQ push",
    "NapCat 推送设置已保存，即时生效": "NapCat push settings saved, applied immediately",
    "私聊接收，逗号分隔，如 10001,10002":
        "Private recipients, comma separated, e.g. 10001,10002",
    "群聊接收，逗号分隔": "Group recipients, comma separated",
    "测试消息已投递": "Test message delivered",
    "条，请到 QQ 查收": " messages queued, check QQ",
    "发送中...": "Sending...",
    "发送测试消息": "Send test message",
    "保存推送设置": "Save push settings",
    "启用推送": "Enable push",
    "服务地址": "Service URL",
    "QQ 号": "QQ number",
    "群号": "Group ID",
    "邮件服务（SMTP）": "Mail (SMTP)",
    "邮件设置已保存，即时生效": "Mail settings saved, applied immediately",
    "SMTP 服务器": "SMTP server",
    "密码 / 授权码": "Password / app password",
    "发件人名称": "Sender name",
    "SSL 直连（465）": "Direct SSL (465)",
    "未配置（走滑块验证码）": "Not configured (falls back to slider captcha)",
    "已配置可用": "Configured and usable",
    "保存邮件设置": "Save mail settings",
    "端口": "Port",
    "账号": "Account",
    "余额预警": "Balance alerts",
    "余额预警设置已保存，即时生效": "Alert settings saved, applied immediately",
    "余额阈值（¥）": "Balance threshold (¥)",
    "冷却时间（小时）": "Cooldown (hours)",
    "同时发邮件": "Also send email",
    "启用预警": "Enable alerts",
    "保存余额预警设置": "Save alert settings",
    "数据备份（PostgreSQL）": "Data backup (PostgreSQL)",
    "后端: PostgreSQL": "Backend: PostgreSQL",
    "后端:": "Backend: ",
    "（备份不可用）": "(backup unavailable)",
    "启用定时备份": "Enable scheduled backup",
    "每日备份时刻": "Daily backup time",
    "点（服务器本地时间）": "o'clock (server local time)",
    "天（超期自动删除）": "days (auto-deleted when expired)",
    "立即备份一次": "Back up now",
    "保存备份设置": "Save backup settings",
    "已排队": "Queued",
    "日志保留策略": "Log retention policy",
    "日志保留设置已保存，即时生效": "Retention settings saved, applied immediately",
    "用量日志保留": "Usage log retention",
    "审计日志保留": "Audit log retention",
    "天（usage_logs，0=不清）": "days (usage_logs, 0 = never)",
    "天（audit_log，0=不清）": "days (audit_log, 0 = never)",
    "保留天数": "Retention days",
    "单批删除行数": "Rows per batch",
    "每日执行时刻": "Daily run time",
    "启用清理": "Enable pruning",
    "保存日志保留设置": "Save retention settings",
    "计费口径（真实 token 计费）": "Billing basis (real token billing)",
    "计费口径设置已保存，即时生效": "Billing basis saved, applied immediately",
    "启用真实 token 计费": "Enable real token billing",
    "（命中输入价 / 未命中价，0.1 = 一折）":
        "(cached input price / uncached price, 0.1 = 90% off)",
    "缓存命中折扣": "Cache hit discount",
    "保存计费口径设置": "Save billing basis",
    "上游健康探测": "Upstream health probe",
    "探测设置已保存，下一轮生效": "Probe settings saved, applied on the next round",
    "探测间隔（秒）": "Probe interval (seconds)",
    "探测 max_tokens": "Probe max_tokens",
    "探测模型": "Probe model",
    "留空 = 用各上游默认模型": "Leave blank to use each upstream's default model",
    "启用探测": "Enable probing",
    "保存探测设置": "Save probe settings",
    "请求参数治理": "Request parameter governance",
    "参数治理设置已保存，即时生效": "Governance settings saved, applied immediately",
    "max_tokens 上限": "max_tokens limit",
    "temperature 范围": "temperature range",
    "top_p 范围": "top_p range",
    "0 = 不限制": "0 = unlimited",
    "0 = 关闭触发（等价于停用）": "0 = disable the trigger (same as off)",
    "启用治理": "Enable governance",
    "保存治理设置": "Save governance settings",
    "系统设置": "System settings",
    # ---- 地域限制（按国家黑白名单） ----
    "地域限制": "Region restrictions",
    "按国家 / 省州 / 城市限制访问，可选黑名单或白名单。位置来源：Cloudflare 的 CF-IPCountry / CF-Region-Code / CF-IPCity（仅 Cloudflare 链路采信，防伪造头；后两个需在 Cloudflare 开启「Add visitor location headers」）；未接入 Cloudflare 时可配置本地 MaxMind City 库。静态资源、健康检查、内部端点、控制台应急接口与回环/内网来源永不限制。":
        "Restrict access by country / state-province / city, as a blacklist or whitelist. "
        "Location comes from Cloudflare's CF-IPCountry / CF-Region-Code / CF-IPCity headers "
        "(trusted only on Cloudflare connections so they cannot be spoofed; the latter two "
        "require enabling \"Add visitor location headers\" in Cloudflare); without Cloudflare "
        "you can point to a local MaxMind City database. Static assets, health checks, internal "
        "endpoints, the emergency console and loopback/private sources are never restricted.",
    "省/州代码": "State/province codes",
    "城市": "Cities",
    "ISO 3166-2，形如 CN-ZJ；支持通配符 US-*；需位置头或本地 City 库才有数据":
        "ISO 3166-2, e.g. CN-ZJ; wildcards like US-* allowed; needs location headers "
        "or a local City DB",
    "英文城市名，大小写不敏感；支持通配符，如 San*、*zhou":
        "English city names, case-insensitive; wildcards like San*, *zhou allowed",
    "在线兜底查询": "Online fallback lookup",
    "本地拿不到国家时调用第三方 IP 库；客户端 IP 会发给该服务，结果按缓存时长复用（失败/查不到缓存 10 分钟）。":
        "Calls a third-party IP database when the country cannot be resolved locally. "
        "The client IP is sent to that service; results are cached (failures/no-match for 10 min).",
    "启用在线查询": "Enable online lookup",
    "服务商": "Provider",
    "ip-api.com（HTTP，45 次/分钟）": "ip-api.com (HTTP, 45 req/min)",
    "ipapi.co（HTTPS）": "ipapi.co (HTTPS)",
    "ipwho.is（HTTPS，免密钥）": "ipwho.is (HTTPS, no key)",
    "ipinfo.io（HTTPS，建议配 token）": "ipinfo.io (HTTPS, token recommended)",
    "自定义 URL": "Custom URL",
    "仅「自定义」时生效，支持 {ip} 与 {token}": "Used only with Custom; supports {ip} and {token}",
    "超时（秒）": "Timeout (s)",
    "缓存（小时）": "Cache (hours)",
    "启用限制": "Enable restriction",
    "模式": "Mode",
    "黑名单（名单内拒绝）": "Blacklist (reject listed)",
    "白名单（仅名单内放行）": "Whitelist (allow listed only)",
    "国家代码": "Country codes",
    "逗号分隔，如 CN,US,JP": "Comma separated, e.g. CN,US,JP",
    "未知国家": "Unknown country",
    "放行（拿不到国家时按放行处理）": "Allow (when the country cannot be resolved)",
    "拒绝（拿不到国家时按拒绝处理）": "Block (when the country cannot be resolved)",
    "保存地域限制": "Save region restrictions",
    "国家来源: 本地库优先": "Country source: local DB first",
    "国家来源: Cloudflare 头": "Country source: Cloudflare header",
    "地域限制设置已保存，即时生效": "Region restriction settings saved and applied",
    "已由 WebUI 覆盖": "Overridden by web UI",
    "留空 = 不修改": "Leave blank to keep unchanged",
    "加载失败:": "Failed to load:",
    "测试失败:": "Test failed:",
    "测试失败": "Test failed",

    # ------------------------------------------------------------------
    # settings（账户设置 / TOTP / 通行密钥）
    # ------------------------------------------------------------------
    "设置 - Cloud LLM API 代理": "Settings - Cloud LLM API Proxy",
    "管理你的账户设置和安全选项": "Manage your account settings and security options",
    "账户信息": "Account",
    "安全设置加载失败": "Failed to load security settings",
    "两步验证与通行密钥": "Two-factor auth and passkeys",
    "动态验证码（TOTP）": "Authenticator app (TOTP)",
    "使用 Windows Hello、Touch ID、Face ID 或硬件安全密钥登录，无需输入密码。":
        "Sign in with Windows Hello, Touch ID, Face ID or a hardware security key — "
        "no password required.",
    "当前浏览器或环境不支持通行密钥（需 HTTPS 或 localhost，且不能被 iframe 嵌入）。":
        "This browser or environment does not support passkeys (HTTPS or localhost is "
        "required, and the page must not be embedded in an iframe).",
    "当前浏览器不支持通行密钥": "This browser does not support passkeys",
    "通行密钥（Passkey）": "Passkeys",
    "通行密钥": "Passkey",
    "确定删除这把通行密钥？删除后需要重新绑定。":
        "Delete this passkey? You will need to register it again.",
    "给这把通行密钥起个名字（便于区分设备）：":
        "Give this passkey a name (to tell your devices apart):",
    "新的名称：": "New name: ",
    "通行密钥已添加": "Passkey added",
    "通行密钥已删除": "Passkey deleted",
    "通行密钥注册失败": "Passkey registration failed",
    "未获取到凭据（可能已取消）": "No credential received (maybe cancelled)",
    "添加通行密钥": "Add passkey",
    "暂无通行密钥": "No passkeys",
    "· 添加于": "· Added on ",
    "最近使用": "Last used",
    "尚未使用": "Never used",
    "重命名": "Rename",
    "重命名失败": "Rename failed",
    "用验证器 App 扫描下方二维码，或手动输入密钥：":
        "Scan the QR code with your authenticator app, or enter the key manually:",
    "输入 6 位动态码完成绑定": "Enter the 6-digit code to finish setup",
    "请输入 6 位数字动态码": "Enter the 6-digit code",
    "动态验证码已启用。\\n请立即保存以下恢复码（每个只能用一次）：\\n\\n":
        "Authenticator app enabled.\\nSave these recovery codes now "
        "(each can be used once):\\n\\n",
    "动态验证码已启用，恢复码已在弹窗中给出":
        "Authenticator app enabled; recovery codes are shown in the dialog",
    "关闭两步验证需要验证身份，请输入当前动态码或任一恢复码：":
        "Turning off 2FA requires verification. Enter the current code or any "
        "recovery code:",
    "重置恢复码需要验证身份，请输入当前动态码或旧恢复码：":
        "Resetting recovery codes requires verification. Enter the current code or "
        "an old recovery code:",
    "新的恢复码（每个只能用一次）：\\n\\n":
        "New recovery codes (each can be used once):\\n\\n",
    "剩余恢复码": "Remaining recovery codes",
    "已关闭动态验证码": "Authenticator app disabled",
    "绑定动态验证码": "Set up authenticator app",
    "关闭动态验证码": "Turn off authenticator app",
    "确认启用": "Confirm setup",
    "待确认绑定": "Pending confirmation",
    "重置恢复码": "Reset recovery codes",
    "恢复码已重置": "Recovery codes reset",
    "获取挑战失败": "Failed to get challenge",
    "绑定失败": "Setup failed",
    "启用失败": "Failed to enable",
    "关闭失败": "Failed to disable",
    "重置失败": "Failed to reset",
    "注册失败": "Registration failed",
    "已启用": "Enabled",
    "未启用": "Disabled",
    "未绑定": "Not set up",
    "危险操作": "Danger zone",
    "注销账户后，你的所有数据将被永久删除，且无法恢复。":
        "After closing your account, all of your data is permanently deleted and "
        "cannot be recovered.",
    "确定要注销账户吗？此操作不可撤销！":
        "Close your account? This cannot be undone!",
    "请输入你的密码以确认注销账户：": "Enter your password to confirm account closure:",
    "账户已注销": "Account closed",
    "注销账户": "Close account",
    "注销失败": "Failed to close account",
    "当前密码": "Current password",
    "请输入当前密码": "Please enter your current password",
    "请输入新密码": "Please enter a new password",
    "请再次输入新密码": "Please re-enter the new password",
    "确认新密码": "Confirm new password",
    "两次输入的密码不一致": "The two passwords do not match",
    "至少 6 位，必须包含字母和数字": "At least 6 characters, with letters and digits",
    "密码至少 6 位": "Password must be at least 6 characters",
    "新密码": "New password",

    # ------------------------------------------------------------------
    # 消息 / 聊天
    # ------------------------------------------------------------------
    "消息 - Cloud LLM API 代理": "Messages - Cloud LLM API Proxy",
    "聊天 - 社区": "Chat - Community",
    "领取成功，获得 ¥${data.amount.toFixed(2)}":
        "Claimed ¥${data.amount.toFixed(2)}",
    "领取成功，获得 ¥": "Claimed ¥",
    "消息内容已复制到输入框，请选择好友发送":
        "Message copied into the input box — pick a friend to send it",
    "单笔转账最大 1000 元": "1000 ¥ max per transfer",
    "单个红包最大 200 元": "200 ¥ max per red packet",
    "确定要撤回这条消息吗？": "Recall this message?",
    "选择一个会话开始聊天": "Select a conversation to start chatting",
    "需要输入密码确认身份": "Enter your password to confirm your identity",
    "恭喜发财，大吉大利": "Best wishes and great fortune",
    "请输入登录密码确认": "Enter your login password to confirm",
    "请输入密码确认": "Enter your password to confirm",
    "请先选择一个好友": "Please select a friend first",
    "领取失败，请重试": "Failed to claim, please retry",
    "输入消息...": "Type a message...",
    "请输入红包金额": "Please enter the red packet amount",
    "请输入转账金额": "Please enter the transfer amount",
    "请输入有效金额": "Please enter a valid amount",
    "开始聊天吧": "Start chatting",
    "消息已撤回": "Message recalled",
    "红包金额": "Red packet amount",
    "红包金额（元）": "Red packet amount (¥)",
    "支付密码": "Payment password",
    "转账金额": "Transfer amount",
    "转账金额（元）": "Transfer amount (¥)",
    "转账说明": "Transfer note",
    "转账备注": "Transfer note",
    "祝福语（可选）": "Blessing (optional)",
    "暂无会话": "No conversations",
    "未知用户": "Unknown user",
    "等待领取": "Waiting to be claimed",
    "点击领取": "Tap to claim",
    "领取红包": "Claim red packet",
    "撤回失败": "Failed to recall",
    "领取失败": "Failed to claim",
    "发红包": "Send red packet",
    "已领取": "Claimed",
    "已发送": "Sent",
    "消息": "Messages",
    "在线": "Online",
    "转发": "Forward",
    "系统": "System",
    "[系统消息]": "[System message]",
    "已读": "Read",
    "去添加好友开始聊天吧": "Add a friend to start chatting",
    "渲染消息失败:": "Failed to render messages:",
    "加载消息失败:": "Failed to load messages:",
    "加载消息失败": "Failed to load messages",
    "撤回消息失败:": "Failed to recall message:",
    "好友": "Friends",

    # ------------------------------------------------------------------
    # 社区（帖子 / 收藏 / 好友 / 交易 / 转账）
    # ------------------------------------------------------------------
    "社区 - Cloud LLM API 代理": "Community - Cloud LLM API Proxy",
    "社区广场": "Community",
    "帖子广场": "Feed",
    "帖子广场 - 社区": "Feed - Community",
    "发现有趣的内容，与社区成员交流":
        "Discover interesting posts and talk to the community",
    "确定要删除这个帖子吗？删除后无法恢复。":
        "Delete this post? This cannot be undone.",
    "帖子发布后需要管理员审核通过才能显示":
        "Posts become visible once an admin approves them",
    "请输入帖子内容...": "Write your post...",
    "帖子已提交，等待审核": "Post submitted, pending review",
    "加载帖子失败": "Failed to load posts",
    "已添加到收藏": "Added to favorites",
    "发布新帖子": "New post",
    "帖子已删除": "Post deleted",
    "请输入标题": "Please enter a title",
    "请输入内容": "Please enter some content",
    "全部帖子": "All posts",
    "我的帖子": "My posts",
    "我的收藏": "My favorites",
    "我的收藏 - 社区": "My favorites - Community",
    "返回列表": "Back to list",
    "暂无帖子": "No posts",
    "删除帖子": "Delete post",
    "分享你的想法和经验，帖子需要审核后才能显示":
        "Share your thoughts and experience; posts appear after review",
    "按回车添加标签，最多 5 个": "Press Enter to add a tag, 5 at most",
    "内容最多 10000 个字符": "Content is limited to 10000 characters",
    "输入标签后按回车添加...": "Type a tag and press Enter...",
    "标题最多 200 个字符": "Title is limited to 200 characters",
    "帖子发布成功，等待审核": "Post published, pending review",
    "请输入帖子标题...": "Post title...",
    "发布帖子 - 社区": "New post - Community",
    "请输入帖子标题": "Please enter a post title",
    "请输入帖子内容": "Please enter post content",
    "标签（可选）": "Tags (optional)",
    "帖子标题": "Post title",
    "帖子内容": "Post content",
    "确定删除这篇帖子？此操作不可撤销。":
        "Delete this post? This cannot be undone.",
    "帖子不存在，或尚未通过审核": "This post does not exist or is not approved yet",
    "帖子详情 - 社区": "Post - Community",
    "帖子详情功能开发中": "Post detail is not available yet",
    "已删除，正在返回…": "Deleted, going back…",
    "返回帖子广场": "Back to the feed",
    "审核意见：": "Moderation note: ",
    "匿名用户": "Anonymous",
    "匿名": "Anonymous",
    "收藏成功": "Added to favorites",
    "未通过": "Not approved",
    "收藏": "Favorite",
    "评论": "Comment",
    "分享": "Share",
    "上一页": "Previous",
    "下一页": "Next",
    "返回": "Back",
    "去帖子广场看看有什么有趣的内容吧": "Head to the feed to find something interesting",
    "你收藏的所有帖子": "Everything you favorited",
    "还没有收藏的帖子": "No favorites yet",
    "加载收藏失败:": "Failed to load favorites:",
    "取消收藏": "Remove from favorites",
    "已收藏": "Favorited",
    "搜索帖子标题或内容...": "Search post titles or content...",
    "好友 - Cloud LLM API 代理": "Friends - Cloud LLM API Proxy",
    "好友列表 - 社区": "Friends - Community",
    "输入用户名或 UID 搜索（至少 2 个字符）":
        "Search by username or UID (at least 2 characters)",
    "输入关键词搜索用户（至少 2 个字符）":
        "Search users by keyword (at least 2 characters)",
    "输入关键词搜索用户": "Search users by keyword",
    "确定要删除好友 ${name} 吗？": "Delete friend ${name}?",
    "已向 ${name} 发送好友请求": "Friend request sent to ${name}",
    "可以通过用户名或 UID 搜索": "You can search by username or UID",
    "暂无好友，快去添加吧": "No friends yet — go add some",
    "还没有好友，快去添加吧": "No friends yet — go add some",
    "搜索失败，请重试": "Search failed, please retry",
    "搜索好友...": "Search friends...",
    "暂无收到的请求": "No incoming requests",
    "暂无发出的请求": "No outgoing requests",
    "暂无收到的好友请求": "No incoming friend requests",
    "暂无发出的好友请求": "No outgoing friend requests",
    "已接受好友请求": "Friend request accepted",
    "已拒绝好友请求": "Friend request rejected",
    "未找到相关用户": "No matching users",
    "收到的请求": "Incoming",
    "发出的请求": "Outgoing",
    "好友请求": "Friend requests",
    "好友请求 - 社区": "Friend requests - Community",
    "管理收到的和发出的好友请求": "Manage incoming and outgoing friend requests",
    "管理你的好友和聊天": "Manage your friends and chats",
    "已删除好友": "Friend removed",
    "删除好友": "Delete friend",
    "添加好友": "Add friend",
    "发送请求": "Send request",
    "好友请求已发送": "Friend request sent",
    "好友列表": "Friends",
    "我的好友": "My friends",
    "搜索用户": "Search users",
    "发消息": "Send message",
    "等待中": "Pending",
    "等待对方处理": "Waiting for the other side",
    "请输入好友 UID 或用户名": "Friend's UID or username",
    "输入好友 UID": "Friend's UID",
    "加载好友列表失败:": "Failed to load friend list:",
    "加载好友请求失败:": "Failed to load friend requests:",
    "接受": "Accept",
    "查看你的余额变动明细": "Review your balance history",
    "交易记录 - 社区": "Transactions - Community",
    "交易记录": "Transactions",
    "加载交易记录失败:": "Failed to load transactions:",
    "API 调用扣费": "API usage charge",
    "暂无交易记录": "No transactions",
    "给好友发红包": "Red packet to a friend",
    "向好友转账": "Transfer to a friend",
    "管理员调整": "Admin adjustment",
    "管理员操作": "Admin operation",
    "当前余额": "Current balance",
    "聊天消费": "Chat spending",
    "账户充值": "Account top-up",
    "转账转出": "Transfer out",
    "转账转入": "Transfer in",
    "好友转账": "Friend transfer",
    "发出红包": "Red packet sent",
    "领取红包": "Red packet claimed",
    "好友红包": "Friend red packet",
    "转账/红包 - 社区": "Transfer / red packet - Community",
    "转账 / 红包": "Transfer / red packet",
    "给好友转账或发红包": "Transfer money or send a red packet to a friend",
    "最低转账金额 0.01 元": "Minimum transfer is 0.01 ¥",
    "最低红包金额 0.01 元": "Minimum red packet is 0.01 ¥",
    "请选择好友": "Please select a friend",
    "选择好友": "Select a friend",
    "加载好友列表失败：": "Failed to load friend list:",

    # ------------------------------------------------------------------
    # 通知
    # ------------------------------------------------------------------
    "通知中心 - Cloud LLM API 代理": "Notifications - Cloud LLM API Proxy",
    "公告、系统消息与安全提醒都会汇总在这里":
        "Announcements, system messages and security alerts all land here",
    "新的公告与系统消息会出现在这里":
        "New announcements and system messages will show up here",
    "没有未读通知": "No unread notifications",
    "请刷新重试": "Please refresh and retry",
    "通知中心": "Notifications",
    "全部已读": "Mark all as read",
    "暂无通知": "No notifications",
    "查看详情": "View details",
    "未读": "Unread",
    "通知": "Notifications",
    "通知面板": "Notifications",
    "查看全部通知": "View all notifications",
    "条未读": "unread",

    # ------------------------------------------------------------------
    # playground（对话）
    # ------------------------------------------------------------------
    "对话": "Chat",
    "对话 - Cloud LLM API 代理": "Chat - Cloud LLM API Proxy",
    "（可选）系统提示词 System Prompt：设定模型的角色与行为规则，随每次请求自动携带。":
        "(Optional) System prompt: sets the model's role and behavior and is sent "
        "with every request.",
    "选择模型后发送消息；完整链路（映射/负载均衡/计费）与正式 API 一致，照常扣费。":
        "Pick a model then send a message. The full chain (mapping / load balancing / "
        "billing) is identical to the production API and is charged as usual.",
    "上下文 = 系统提示词 + 本对话最近 60 条消息；用量与费用随每条回复显示。":
        "Context = system prompt + the latest 60 messages of this conversation; "
        "usage and cost are shown with every reply.",
    "上下文持久保存在服务端，切换页面/设备后仍可继续。":
        "Context is persisted on the server, so you can continue after switching "
        "pages or devices.",
    "输入消息，Enter 发送，Shift+Enter 换行":
        "Type a message — Enter to send, Shift+Enter for a new line",
    "清空当前对话的全部上下文？（对话与设置保留）":
        "Clear all context of this conversation? (the conversation and settings stay)",
    "确定删除该对话？其全部上下文将一并删除。":
        "Delete this conversation? All of its context is deleted too.",
    "保存在当前对话上，仅对本对话生效。":
        "Saved on the current conversation and applies only to it.",
    "暂无可用模型，请先在管理端配置上游":
        "No models available — configure an upstream in the admin console first",
    "（暂无可用模型）": "(no models available)",
    "模型列表加载失败：": "Failed to load the model list:",
    "请等待当前回复完成": "Wait for the current reply to finish",
    "系统提示词已保存": "System prompt saved",
    "开始与模型对话": "Start talking to the model",
    "新建对话失败：": "Failed to create a conversation:",
    "上下文已清空": "Context cleared",
    "（思考内容）": "(thinking)",
    "（思考中）": "(thinking)",
    "（空响应）": "(empty response)",
    "清空失败：": "Failed to clear:",
    "系统提示词": "System prompt",
    "清空上下文": "Clear context",
    "对话列表": "Conversations",
    "新建对话": "New conversation",
    "删除对话": "Delete conversation",
    "新对话": "New chat",
    "上下文": "Context",

    # ------------------------------------------------------------------
    # OAuth / OIDC
    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    # 系统设置页：注册式 OAuth 配置卡片（整句词条，避免被短词条切碎）
    # ------------------------------------------------------------------
    "第三方应用授权的有效期、应用图标体积上限、每人可创建的应用数，以及是否开放动态注册端点（无论开关如何，注册都必须先登录）。保存后即时生效；已发出的授权仍按原有效期计算。":
        "Grant validity, app logo size limit, per-user app cap, and whether the dynamic registration "
        "endpoint is enabled (login is always required). Changes take effect immediately; "
        "existing grants keep their original expiry.",
    "注册式 OAuth": "Registered OAuth Apps",
    "授权有效期（天）": "Grant validity (days)",
    "图标上限（KB）": "Logo limit (KB)",
    "每人应用上限": "Apps per user",
    "开放动态注册端点（仍需登录）": "Enable dynamic registration (login still required)",
    "保存 OAuth 设置": "Save OAuth settings",
    "OAuth 设置已保存，即时生效": "OAuth settings saved, effective immediately",

    # ------------------------------------------------------------------
    # 系统设置页：多媒体计价 / 渠道调度 / 网关策略（长句优先，避免被「保存」「设置」等短词条切碎）
    # ------------------------------------------------------------------
    "图片 / 音频 / 视频 / rerank 的单价（¥），扣费时按实际用量计算。保存后即时生效，无需重启。":
        "Unit prices (CNY) for images / audio / video / rerank, charged by actual usage. "
        "Changes take effect immediately; no restart needed.",
    "渠道亲和让同一用户与模型在一段时间内粘住同一上游；冷却上限控制连续失败后的指数退避封顶。保存后下一次调度即生效。":
        "Channel affinity keeps the same user and model on one upstream for a period; the "
        "cooldown cap limits exponential backoff after repeated failures. Applies to the next routing decision.",
    "默认语言、健康明细与指标端点的可见范围、联网搜索后端。保存后即时生效；探针地址 /health 与 /ready 始终公开。":
        "Default language, visibility of health details and metrics, and the web-search backend. "
        "Changes take effect immediately; /health and /ready remain public.",
    "多媒体计价": "Media pricing",
    "每张图片": "Per image",
    "每 KB 音频": "Per KB audio",
    "每段视频": "Per video",
    "rerank 每文档": "Per rerank doc",
    "保存计价设置": "Save pricing settings",
    "渠道调度": "Channel routing",
    "亲和有效期（秒）": "Affinity TTL (seconds)",
    "冷却上限（秒）": "Cooldown cap (seconds)",
    "保存调度设置": "Save routing settings",
    "网关策略": "Gateway policy",
    "默认语言": "Default language",
    "简体中文": "Simplified Chinese",
    "搜索后端": "Search backend",
    "DuckDuckGo（无需密钥）": "DuckDuckGo (no API key)",
    "健康明细仅内网可见": "Health details internal only",
    "放行私网访问 /metrics": "Allow private networks on /metrics",
    "保存网关策略": "Save gateway policy",
    "计价设置已保存，即时生效": "Pricing settings saved, effective immediately",
    "调度设置已保存，即时生效": "Routing settings saved, effective immediately",
    "网关策略已保存，即时生效": "Gateway policy saved, effective immediately",

    # ------------------------------------------------------------------
    # 系统设置页：对话治理 / 集群负载权重 / 在线支付（整句优先）
    # ------------------------------------------------------------------
    "限制对话随请求携带的历史消息条数与单条消息落库长度。填 0 表示不限制，保存后下一次对话即生效。":
        "Cap the history messages sent with each chat request and the length stored per message. "
        "Use 0 for unlimited. Applies to the next conversation.",
    "LB 选主时按 CPU / 内存 / 连接数打分，得分越低越空闲。三项建议合计为 1，保存后下一次打分即生效。":
        "The LB scores nodes by CPU / memory / connection count; lower means idler. "
        "The three weights should sum to 1. Applies to the next scoring round.",
    "全局开关与回调地址基址。渠道密钥仍只在配置文件的 payments.methods 段配置，不在此处展示；挂在子路径时回调基址需带上挂载点前缀。":
        "Global toggle and callback base URL. Provider secrets stay in the config file's "
        "payments.methods section and are never shown here. Include the mount path prefix when deployed under a subpath.",
    "对话治理": "Chat governance",
    "历史消息条数上限": "History message cap",
    "单条消息最大字符数": "Max characters per message",
    "保存对话设置": "Save chat settings",
    "集群负载权重": "Cluster load weights",
    "内存": "Memory",
    "连接数": "Connections",
    "保存权重设置": "Save weight settings",
    "在线支付": "Online payments",
    "启用在线支付": "Enable online payments",
    "回调地址基址": "Callback base URL",
    "保存支付设置": "Save payment settings",
    "对话设置已保存，即时生效": "Chat settings saved, effective immediately",
    "权重设置已保存，即时生效": "Weight settings saved, effective immediately",
    "支付设置已保存，即时生效": "Payment settings saved, effective immediately",
    # 支付渠道明细（payment_<channel>；整句优先，含 JS 拼接片段）
    "全局开关与回调地址基址；下方可逐渠道配置商户参数与密钥，保存即时生效（registry 下单/回调时现读）。密钥类字段只写不读——回显为 ******，留空或保持 ****** 表示不修改；清除密钥请改配置文件的 payments.methods 段。挂在子路径时回调基址需带上挂载点前缀。":
        "Global toggle and callback base URL. Configure each channel's merchant parameters and keys "
        "below; changes apply immediately (the registry re-reads config on every order/callback). "
        "Secret fields are write-only and echoed as ****** - blank or ****** means keep unchanged; "
        "to remove a key, edit the payments.methods section of the config file. "
        "Include the mount path prefix when deployed under a subpath.",
    "支付渠道「": "Payment channel \"",
    "」已保存，即时生效": "\" saved, effective immediately",
    "支付渠道": "Channel",
    "启用渠道": "Enable channel",
    "网关地址": "Gateway URL",
    "商户 ID": "Merchant ID",
    "商户号": "Merchant number",
    "商户密钥": "Merchant key",
    "APIv2 密钥": "APIv2 key",
    "下单方式": "Order mode",
    "下单类型": "Order type",
    "应用 ID": "App ID",
    "应用私钥": "App private key",
    "支付宝公钥": "Alipay public key",
    "运行模式": "Mode",
    "币种": "Currency",

    # ------------------------------------------------------------------
    # 设置页：登录设备 / 活跃会话（含 JS 里的文案，整句优先）
    # ------------------------------------------------------------------
    "这里是当前账号的活跃登录会话。发现陌生设备请立即移除，必要时顺手改密码。":
        "Active sign-in sessions for this account. Remove any unfamiliar device immediately "
        "and consider changing your password.",
    "移除后该设备会立即退出登录，确定继续？":
        "That device will be signed out immediately. Continue?",
    "登录设备": "Signed-in devices",
    "刷新列表": "Refresh list",
    "活跃会话：": "Active sessions: ",
    "活跃会话": "Active sessions",
    "上限": "Limit",
    "暂无活跃会话": "No active sessions",
    "未知设备": "Unknown device",
    "当前设备 · ": "This device - ",
    "最后活跃": "Last active",
    "移除": "Remove",
    "移除失败": "Failed to remove",
    "已移除该设备": "Device removed",

    # ------------------------------------------------------------------
    # 管理员：外部登录（OIDC）提供方配置
    # ------------------------------------------------------------------
    "外部登录（OIDC） - 管理员后台": "External login (OIDC) - Admin",
    "外部登录（OIDC）": "External login (OIDC)",
    "配置第三方身份提供方，让用户用外部账号登录。密钥只写不读，列表里只显示是否已设置；端点留空时按 Issuer 自动发现。":
        "Configure third-party identity providers so users can sign in with external accounts. "
        "Secrets are write-only; the list only shows whether one is set. Endpoints are auto-discovered from the Issuer when left blank.",
    "已配置提供方": "Configured providers",
    "添加提供方": "Add provider",
    "编辑提供方": "Edit provider",
    "标识": "Key",
    "自动建号": "Auto-create users",
    "排序": "Order",
    "内部标识（必填，创建后不可改）": "Internal key (required, cannot be changed later)",
    "Issuer（填写后可自动发现端点）": "Issuer (endpoints are auto-discovered)",
    "Client Secret": "Client secret",
    "授权端点（可选）": "Authorization endpoint (optional)",
    "令牌端点（可选）": "Token endpoint (optional)",
    "用户信息端点（可选）": "Userinfo endpoint (optional)",
    "首次登录自动创建账号": "Create an account automatically on first sign-in",
    "应用凭证": "App credentials",
    "端点（留空按 Issuer 自动发现）": "Endpoints (blank = auto-discover from Issuer)",
    "行为": "Behavior",
    "（留空表示不修改）": " (leave blank to keep unchanged)",
    "还没有配置任何提供方": "No providers configured yet",
    "请填写内部标识": "Please enter an internal key",
    "删除「": "Delete ",
    "」后该登录方式立即不可用，确定继续？": "? This sign-in method will stop working immediately. Continue?",
    "已更新": "Updated",
    "已删除": "Deleted",
    "已保存": "Saved",

    # ------------------------------------------------------------------
    # 封禁管理：自动封禁规则面板
    # ------------------------------------------------------------------
    "触发次数、观察窗口与封禁时长均可单独调整。时长表达式支持变量 n（第 n 次触发），例如 n * 10 表示按分钟递增；保存后即时生效。":
        "Trigger count, observation window and ban duration can each be tuned independently. "
        "The duration expression supports the variable n (the n-th trigger), e.g. n * 10 "
        "increases by minutes. Changes take effect immediately.",
    "自动封禁规则": "Auto-ban rules",
    "保存规则": "Save rules",
    "已保存，即时生效": "Saved, effective immediately",
    "触发次数": "Trigger count",
    "观察窗口（秒）": "Window (seconds)",
    "观察窗口": "Window",
    "时长表达式": "Duration expression",
    "最短": "Minimum",
    "最长": "Maximum",
    "即时生效": "Effective immediately",

    # ------------------------------------------------------------------
    # 管理员：订阅套餐配置
    # ------------------------------------------------------------------
    "套餐配置 - 管理员后台": "Plan management - Admin",
    "套餐配置": "Plan management",
    "管理订阅套餐的价格、周期与赠送额度。下架只停止新订阅，已有订阅不受影响；赠送额度扣费时优先使用，退款只退额度不退余额。":
        "Manage plan price, period and granted quota. Unpublishing only stops new subscriptions; "
        "existing ones are unaffected. Granted quota is consumed before balance and refunds "
        "restore quota, never cash.",
    "全部套餐": "All plans",
    "新建套餐": "New plan",
    "编辑套餐": "Edit plan",
    "套餐标识（必填，创建后不可改）": "Plan ID (required, cannot be changed later)",
    "套餐名称（必填）": "Plan name (required)",
    "简介": "Description",
    "价格（¥）": "Price (CNY)",
    "价格": "Price",
    "周期（天）": "Period (days)",
    "周期": "Period",
    "每周期赠送额度（¥）": "Granted quota per period (CNY)",
    "赠送额度": "Granted quota",
    "权益（逗号分隔）": "Benefits (comma-separated)",
    "权益": "Benefits",
    "更高优先级, 更长上下文": "Higher priority, longer context",
    "上架（可新订阅）": "Published (open for new subscriptions)",
    "还没有套餐": "No plans yet",
    "已上架": "Published",
    "已下架": "Unpublished",
    "下架": "Unpublish",
    "上架": "Publish",
    "下架后不能再新订阅，已有订阅不受影响。确定继续？":
        "No new subscriptions after unpublishing; existing ones are unaffected. Continue?",
    "请填写套餐名称": "Please enter a plan name",
    "请填写套餐标识": "Please enter a plan ID",
    " 天": " days",

    # 充值记录：查单兜底按钮
    "查单": "Recheck payment",
    "已确认到账": "Payment confirmed, balance credited",
    "支付尚未完成，请稍后再试": "Payment not completed yet, please try again later",
    "查单失败": "Failed to recheck payment",
    "查单兜底：支付回调丢失时，由用户主动触发向网关查单并补入账":
        "Recheck fallback: when the payment callback is lost, the user can trigger "
        "an order query to credit the balance",
    "授权 {{ client.client_name }}": "Authorize {{ client.client_name }}",
    "请求访问你的账号（当前登录：": "wants to access your account (signed in as ",
    "以下权限为高危权限，授予后应用可对你账号执行敏感操作（如修改密码、转账、管理 API Key）。请确认你完全信任该应用后再授权。":
        "The scopes below are high risk. Once granted, the app can perform sensitive "
        "actions on your account (change your password, transfer money, manage API "
        "Keys). Only authorize apps you fully trust.",
    "授权确认": "Authorization",
    "应用标识": "Application ID",
    "权限范围": "Permissions",
    "授权未完成": "Authorization not completed",
    "应用": "Application",
    "授权": "Authorize",
    "请求访问你的账号，请先登录。": "wants to access your account. Please sign in first.",
    "登录以授权": "Sign in to authorize",
    "登录并继续": "Sign in and continue",
    "你已成功授权，访问令牌已通过 OAuth 2.0 授权码 + PKCE 流程获取。":
        "Authorization successful — the access token was obtained through the "
        "OAuth 2.0 authorization code flow with PKCE.",
    "缺少授权码 code，授权未完成。": "Missing authorization code; authorization is incomplete.",
    "缺少 PKCE verifier（发起授权时需将 code_verifier 与 redirect_uri 存入 sessionStorage 键 oauth_pkce）。无法换取令牌。":
        "Missing PKCE verifier (when starting authorization, store code_verifier and "
        "redirect_uri in sessionStorage key oauth_pkce). No token can be issued.",
    "正在用授权码换取访问令牌。": "Exchanging the authorization code for an access token.",
    "正在完成授权…": "Completing authorization…",
    "换取令牌失败：": "Token exchange failed:",
    "请求异常：": "Request error:",
    "查看访问令牌（调试用）": "View access token (for debugging)",
    "授权成功": "Authorization successful",
    "设备授权 - Cloud LLM API 代理": "Device authorization - Cloud LLM API Proxy",
    "登录以授权设备": "Sign in to authorize the device",
    "请输入你的账号并填写设备显示的用户码。":
        "Sign in and enter the user code shown on the device.",
    "。请输入设备上显示的用户码并确认。":
        ". Enter the user code shown on the device and confirm.",
    "设备已授权，你可以返回原设备继续。":
        "Device authorized — you can go back to your device and continue.",
    "你已拒绝该设备的授权请求。": "You rejected this device's authorization request.",
    "用户码（设备上显示）": "User code (shown on the device)",
    "用户码": "User code",
    "当前登录：": "Signed in as ",
    "授权设备": "Authorize device",
    "允许": "Allow",
    "使用 {{ p.display_name or p.name }} 登录":
        "Continue with {{ p.display_name or p.name }}",
    "外部账号登录 - Cloud LLM API 代理": "External login - Cloud LLM API Proxy",
    "选择一个已启用的身份提供方继续。": "Pick an enabled identity provider to continue.",
    "暂未配置可用的外部登录提供方。": "No external login provider is configured.",
    "使用外部账号登录": "Sign in with an external account",
    "返回账号密码登录": "Back to password login",

    # ------------------------------------------------------------------
    # 文档
    # ------------------------------------------------------------------
    "文档中心": "Docs",
    "本站提供的文档如下：": "Documentation available on this site:",
    "点击查看文档。": "Click to read.",
    "本页目录": "On this page",
    "文档": "Docs",
    "公开": "Public",

    # ------------------------------------------------------------------
    # 补齐：首轮漏收的通用词条与抽查发现的残余
    # ------------------------------------------------------------------
    "发送": "Send",
    "发送失败": "Failed to send",
    "发送失败，请重试": "Failed to send, please retry",
    "已拒绝": "Rejected",
    "拒绝": "Reject",
    "撤回": "Recall",
    "红包": "Red packet",
    "转账": "Transfer",
    "确认转账": "Confirm transfer",
    "转账成功": "Transfer succeeded",
    "转账失败": "Transfer failed",
    "转账失败，请重试": "Transfer failed, please retry",
    "红包发送成功": "Red packet sent",
    "塞钱进红包": "Put money into the red packet",
    "暂无消息": "No messages",
    "[红包]": "[Red packet]",
    "[转账]": "[Transfer]",
    "发布帖子": "Publish post",
    "发布": "Publish",
    "发布失败，请重试": "Failed to publish, please retry",
    "已删除": "Deleted",
    "删除失败，请重试": "Failed to delete, please retry",
    "已取消收藏": "Removed from favorites",
    "内容": "Content",
    "金额": "Amount",
    "创建": "Create",
    "增加": "Increase",
    "减少": "Decrease",
    "不限": "Unlimited",
    "使用": "Usage",
    "登录": "Sign in",
    "已捕获": "Captured",
    "未开通": "Not enabled",
    "语法参考": "Syntax reference",
    "备注名": "Note name",
    "（无标题）": "(untitled)",
    "条（limit": " records (limit",
    "已将 ${u} 划入 ${g}": "Moved ${u} into group ${g}",
    "加载统计数据失败:": "Failed to load statistics:",
    "加载统计数据失败：": "Failed to load statistics:",
    "加载图表数据失败:": "Failed to load chart data:",
    "加载图表数据失败：": "Failed to load chart data:",
    "加载会话列表失败:": "Failed to load conversations:",
    "确定要退出登录吗？": "Log out now?",
    "提交充值申请，管理员审核后到账":
        "Submit a top-up request; it is credited after admin approval",
    "可调模型 a,b,前缀*（留空=全部）": "Allowed models a,b,prefix* (blank = all)",
    "Chart.js 未加载，跳过图表渲染:": "Chart.js not loaded, skipping chart rendering:",
    "Chart.js 未加载，跳过图表渲染: adminUserGrowthChart":
        "Chart.js not loaded, skipping chart rendering: adminUserGrowthChart",
    "用量 ${Number(t.used || 0).toFixed(4)} / ${t.quota != null ? Number(t.quota).toFixed(4) :":
        "Used ${Number(t.used || 0).toFixed(4)} / ${t.quota != null ? Number(t.quota).toFixed(4) :",
    "本月已消费：¥${Number(j.budget_spent || 0).toFixed(4)} /":
        "Spent this month: ¥${Number(j.budget_spent || 0).toFixed(4)} /",

    # 下面两条是**整段上下文**条目：单字"一/二/三"会误伤"每日""一条""统一"等
    # 复合词（源码里 一 出现 100+ 次），所以只精确替换它属于数组/字符串字面量的形态。
    "['一', '二', '三', '四', '五', '六', '日']":
        "['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']",
    "'我'": "'Me'",

    # ------------------------------------------------------------------
    # 支付密码（独立于登录密码）与敏感操作二次验证
    # ------------------------------------------------------------------
    "支付密码是独立于登录密码的资金口令，用于转账、发红包、注销账号等敏感操作。两者不能相同；修改登录密码不会影响支付密码。":
        "The payment password is a funds credential separate from your login password. It "
        "guards transfers, red packets and account deletion. They must differ; changing your "
        "login password never affects the payment password.",
    "支付密码": "Payment password",
    "检查中…": "Checking…",
    "状态：已设置": "Status: set",
    "状态：未设置": "Status: not set",
    "当前支付密码": "Current payment password",
    "当前密码（可留空）": "Current password (optional)",
    "外部登录账号可留空": "Leave blank for external-login accounts",
    "该账号通过外部登录创建，尚无本地登录密码；留空即可设置第一个密码。":
        "This account was created via external sign-in and has no local password yet. "
        "Leave it blank to set your first password.",
    "登录密码（首次设置需再确认一次身份）": "Login password (confirm identity for the first setup)",
    "请输入当前口令": "Enter the current credential",
    "也可以改用动态验证码或通行密钥确认": "You can also confirm with an authenticator code or a passkey",
    "新支付密码": "New payment password",
    "至少 6 位": "At least 6 characters",
    "不要与登录密码相同": "Must differ from your login password",
    "确认新支付密码": "Confirm new payment password",
    "再次输入": "Enter it again",
    "保存支付密码": "Save payment password",
    "用通行密钥确认": "Confirm with passkey",
    "支付密码至少 6 位": "The payment password must be at least 6 characters",
    "两次输入的新支付密码不一致": "The two payment passwords do not match",
    "请先填写新支付密码（至少 6 位）":
        "Enter the new payment password first (at least 6 characters)",
    "支付密码已保存": "Payment password saved",
    "保存失败": "Save failed",
    "确认身份": "Confirm identity",
    "选择通行密钥（或动态验证码）完成身份确认。":
        "Use a passkey (or an authenticator code) to confirm your identity.",
    "注销账户": "Delete account",
    "注销后账号数据不可恢复，请先完成身份验证。":
        "Deleting the account is irreversible. Verify your identity first.",
    "最后确认：真要注销这个账户吗？": "Final check: really delete this account?",
    "安全确认": "Security check",
    "提交后将弹出验证：支付密码 / 动态验证码 / 通行密钥，任选其一。":
        "Submitting opens a verification prompt: payment password, authenticator code or "
        "passkey — any one of them.",
    "提交后弹出验证：支付密码 / 动态验证码 / 通行密钥，任选其一。":
        "A verification prompt appears after submitting: payment password, authenticator "
        "code or passkey — any one of them.",
    "确认转账": "Confirm transfer",
    "确认发送红包": "Confirm red packet",
    "请输入支付密码": "Enter payment password",
}
