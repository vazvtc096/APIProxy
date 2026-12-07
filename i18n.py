# -*- coding: utf-8 -*-
"""轻量国际化（i18n）：服务端文案双语（zh-CN / en-US）+ 前端文案桥。

设计取舍（对齐"尽量不加新依赖"的项目约定）：
- 纯 dict + contextvars，不引 babel / gettext / 任何第三方 i18n 库；
- 语言解析优先级：``?lang=`` > cookie > session > ``Accept-Language`` > 配置默认；
- 回退链：目标语言 -> 默认语言(zh-CN) -> key 自身。任一环节缺失都**不抛异常**，
  保证 i18n 永远不会成为页面 500 的来源；
- 占位符用 ``{name}`` + ``t(key, name=...)`` 做纯字符串替换（不用 ``str.format``，
  避免文案里的花括号 / 属性访问变成可利用的面）；
- ``js.*`` 命名空间的文案会通过 HTML 注入桥下发到前端，供 JS 动态渲染使用。

服务端用法::

    from . import i18n
    i18n.set_locale("en-US")
    i18n.t("nav.dashboard")            # -> 'Dashboard'
    i18n.t("js.resend_after", n=30)    # -> 'Resend in 30s'

模板用法::

    {{ t('nav.dashboard') }}
    {{ t('sidebar.overview') }}
"""
from __future__ import annotations

import contextvars
import json
import logging
import re

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# 语言常量
# ---------------------------------------------------------------------------

ZH = "zh-CN"
EN = "en-US"

#: 支持的语言（顺序即语言切换器的展示顺序）
SUPPORTED_LOCALES = (ZH, EN)

#: cookie / session 键名
COOKIE_NAME = "apx_locale"
SESSION_KEY = "locale"
QUERY_KEY = "lang"

#: 语言显示名（用于切换器；各语言用自己的名字，符合惯例）
LOCALE_NAMES = {
    ZH: "简体中文",
    EN: "English",
}

#: 默认语言（可被 configs.DEFAULT_LOCALE 覆盖，见模块底部 _reload_default）
DEFAULT_LOCALE = ZH

# 默认值留空：DEFAULT_LOCALE 可能在 configs 加载后被 reload_default_locale()
# 改写，ContextVar 的 default 是创建时固定的，故由 get_locale() 动态兜底。
_current: contextvars.ContextVar = contextvars.ContextVar(
    "apx_i18n_locale", default=None
)


# ---------------------------------------------------------------------------
# 文案表
# ---------------------------------------------------------------------------

_TRANSLATIONS: dict = {
    ZH: {
        "app.brand": "Cloud LLM API 代理",
        "app.copyright": "© 2026 Cloud LLM API 代理. 保留所有权利。",

        "lang.switch": "语言",

        # 顶部导航 / 用户菜单
        "nav.user": "用户",
        "nav.uid": "UID",
        "nav.dashboard": "仪表板",
        "nav.posts": "帖子广场",
        "nav.friends": "好友",
        "nav.messages": "消息",
        "nav.plans": "套餐订阅",
        "nav.models": "模型广场",
        "nav.settings": "设置",
        "nav.logout": "退出登录",

        # 侧边栏
        "sidebar.password_banner": "出于安全考虑，请先<a href=\"/settings?pw=1\">修改初始密码</a>后再继续操作。",
        "sidebar.main": "主菜单",
        "sidebar.overview": "概览",
        "sidebar.apikeys": "API Keys",
        "sidebar.usage": "使用统计",
        "sidebar.recharge": "充值",
        "sidebar.playground": "对话",
        "sidebar.apps": "我的应用",
        "sidebar.tasks": "异步任务",
        "sidebar.social": "社交",
        "sidebar.collections": "收藏",
        "sidebar.friend_requests": "好友请求",
        "sidebar.transfer": "转账",
        "sidebar.transactions": "交易记录",
        "sidebar.admin": "管理",
        "sidebar.recharge_audit": "充值审核",
        "sidebar.post_audit": "帖子审核",
        "sidebar.users": "用户管理",
        "sidebar.stats": "数据统计",
        "sidebar.billing_rules": "计费规则",
        "sidebar.plans_admin": "套餐配置",
        "sidebar.redeem": "兑换码",
        "sidebar.request_builder": "请求构建器",
        "sidebar.model_routing": "模型路由",
        "sidebar.bans": "封禁管理",
        "sidebar.ip_audit": "IP 访问审计",
        "sidebar.announcements": "公告管理",
        "sidebar.hooks": "钩子管理",
        "sidebar.system_settings": "系统设置",
        "sidebar.oidc": "外部登录",
        "sidebar.audit_log": "审计日志",
        "sidebar.scheduled_tasks": "定时任务",
        "sidebar.upstreams": "上游管理",
        "sidebar.others": "其他",
        "sidebar.model_prices": "模型价格",
        "sidebar.api_docs": "API 文档",
        "sidebar.available_models": "可用模型",

        # 登录 / 注册 / 找回密码
        "auth.login_title": "登录 - Cloud LLM API 代理",
        "auth.register_title": "注册 - Cloud LLM API 代理",
        "auth.forgot_title": "找回密码 - Cloud LLM API 代理",
        "auth.welcome_back": "欢迎回来，请登录",
        "auth.create_account": "创建账户",
        "auth.register_subtitle": "注册开始使用 API 代理服务",
        "auth.username": "用户名",
        "auth.username_ph": "请输入用户名",
        "auth.password": "密码",
        "auth.password_ph": "请输入密码",
        "auth.confirm_password": "确认密码",
        "auth.confirm_password_ph": "请再次输入密码",
        "auth.password_hint": "至少 6 位，包含字母和数字",
        "auth.email": "邮箱",
        "auth.email_ph": "请输入邮箱地址",
        "auth.code": "验证码",
        "auth.code_ph": "请输入 6 位验证码",
        "auth.get_code": "获取验证码",
        "auth.two_factor": "两步验证",
        "auth.two_factor_ph": "输入动态验证码或恢复码",
        "auth.login": "登录",
        "auth.login_passkey": "使用通行密钥登录",
        "auth.verify_and_login": "验证并登录",
        "auth.forgot_password": "忘记密码？",
        "auth.or_external": "或使用外部账号登录",
        "auth.no_account": "还没有账户？",
        "auth.has_account": "已有账户？",
        "auth.register_now": "立即注册",
        "auth.login_now": "立即登录",
        "auth.captcha_label": "请拖动滑块完成验证",
        "auth.captcha_text": "拖动滑块到缺口位置",
        "auth.captcha_no_mail": "未配置邮件服务，已启用滑块验证",
        "auth.captcha_refresh": "刷新",
        "auth.register": "注册",
        "auth.forgot_title": "忘记密码 - Cloud LLM API 代理",
        "auth.reset_password": "重置密码",
        "auth.reset_subtitle": "通过邮箱验证重置你的密码",
        "auth.username_ph2": "请输入你的用户名",
        "auth.send_code": "发送验证码",
        "auth.back_to_login": "← 返回登录",
        "auth.code_hint": "验证码已发送到你的邮箱，5 分钟内有效",
        "auth.new_password": "新密码",
        "auth.new_password_ph": "请输入新密码（至少 6 位，包含字母和数字）",
        "auth.confirm_new_password": "确认新密码",
        "auth.confirm_new_password_ph": "请再次输入新密码",
        "auth.resend_code": "← 重新发送验证码",
        "auth.reset_success_title": "密码重置成功",
        "auth.reset_success_desc": "你的密码已成功重置，请使用新密码登录",
        "auth.go_login": "去登录",

        # 套餐页
        "plans.title": "套餐订阅",
        "plans.page_title": "套餐订阅 - Cloud LLM API 代理",
        "plans.subtitle": "订阅从你的账户余额扣费，立即生效。当前余额：",
        "plans.back": "← 返回仪表板",

        # 模型广场
        "models.title": "模型广场",
        "models.page_title": "模型广场 - Cloud LLM API 代理",
        "models.subtitle": "全部可用模型与价格一览。价格单位：每百万 token（¥），实际计费以调用时的定价规则为准。",
        "models.search_ph": "搜索模型名…",
        "models.search_label": "搜索模型",
        "models.sort_by_name": "按名称",
        "models.sort_by_input": "输入价从低到高",
        "models.sort_by_output": "输出价从低到高",
        "models.col_model": "模型",
        "models.col_input": "输入价",
        "models.col_output": "输出价",
        "models.col_status": "状态",
        "models.col_upstreams": "可用渠道",
        "models.note": "「待定价」表示管理员尚未单独定价，调用将按默认价计费；「可用」至少需要一个健康渠道在线。渠道数为该模型当前可服务的上游数量（负载均衡自动故障转移）。",
        "models.back": "← 返回仪表板",

        # ---- 前端（js.*）：经 HTML 桥下发到 window.APX_T ----
        "js.login": "登录",
        "js.register": "注册",
        "js.login_passkey": "使用通行密钥登录",
        "js.verify_and_login": "验证并登录",
        "js.plan_days": "天",
        "js.loading": "加载中…",
        "js.load_fail": "加载失败",
        "js.load_fail_retry": "加载失败，请刷新重试",
        "js.network_error": "网络错误",
        "js.network_error_retry": "网络错误，请稍后重试",
        "js.no_match_model": "没有匹配的模型",
        "js.available": "可用",
        "js.pending_price": "待定价",
        "js.online": "在线",
        "js.no_upstream": "暂无渠道",
        "js.per_million": "/百万",
        "js.plan_current": "当前套餐",
        "js.plan_subscribed": "已订阅",
        "js.plan_subscribe": "订阅（扣 ¥{price}）",
        "js.plan_quota_include": "含 ¥{quota} 调用额度（优先于余额消耗）",
        "js.plan_quota_left": "本期剩余额度 ¥{left} / ¥{granted}",
        "js.plan_mine": "我的生效订阅",
        "js.plan_no_active": "暂无生效订阅。订阅多个套餐可同时生效，赠送额度会叠加。",
        "js.plan_pool": "共 {n} 个生效订阅 · 合计剩余额度 ¥{left} / ¥{granted}（优先于余额消耗）",
        "js.plan_expires": "到期 {date}",
        "js.plan_sub_left": "剩余 ¥{left} / ¥{granted}",
        "js.plan_cancel": "取消",
        "js.plan_cancel_confirm": "确定取消这条订阅吗？已付周期权益保留至到期，不退款。",
        "js.plan_cancel_ok": "已取消该订阅",
        "js.plan_cancel_fail": "取消失败",
        "js.plan_renew": "续期（扣 ¥{price}）",
        "js.subscribe_ok": "订阅成功",
        "js.subscribe_fail": "订阅失败",
        "js.login_success": "登录成功，正在跳转...",
        "js.need_username_password": "请输入用户名和密码",
        "js.passkey_window": "请在弹出的验证窗口中完成通行密钥验证",
        "js.passkey_no_cred": "未获取到通行密钥凭据",
        "js.passkey_verify_fail": "通行密钥验证失败",
        "js.need_otp_login": "请输入动态验证码完成登录",
        "js.login_fail": "登录失败",
        "js.need_otp_or_recovery": "请输入动态验证码或恢复码",
        "js.verify_fail": "验证失败",
        "js.passkey_unsupported": "当前浏览器或环境不支持通行密钥（需 HTTPS 或 localhost）",
        "js.passkey_start_fail": "无法开始通行密钥登录",
        "js.passkey_login_fail": "通行密钥登录失败",
        "js.enter_email": "请输入邮箱地址",
        "js.email_invalid": "请输入有效的邮箱地址",
        "js.code_sent": "验证码已发送",
        "js.send_fail": "发送失败",
        "js.resend_after": "{n}s 后重发",
        "js.get_code": "获取验证码",
        "js.enter_username": "请输入用户名",
        "js.pwd_min": "密码至少 6 位",
        "js.pwd_letter": "密码必须包含字母",
        "js.pwd_digit": "密码必须包含数字",
        "js.pwd_mismatch": "两次输入的密码不一致",
        "js.need_captcha": "请先拖动滑块完成验证",
        "js.enter_email_short": "请输入邮箱",
        "js.enter_code": "请输入验证码",
        "js.register_success": "注册成功，正在跳转到登录页...",
        "js.register_fail": "注册失败",
        "js.captcha_load_fail": "验证码加载失败，请点击刷新",
        "js.captcha_ok": "验证成功",
        "js.captcha_miss": "未对准，请重新拖动",
        "js.sending": "发送中",
        "js.resetting": "重置中",
        "js.code_sent_email": "验证码已发送，请查收邮箱",
        "js.reset_fail": "重置失败",
        "js.send_code": "发送验证码",
        "js.reset_password": "重置密码",

        # ---- UI Kit（全局注入的增强层，经 window.apxT 取用） ----
        "js.ui.otp_digit": "第",
        "js.ui.otp_unit": "位",
        "js.ui.otp_hint": "可直接粘贴完整验证码，自动分格填入",
        "js.ui.pw_prefix": "强度",
        "js.ui.pw_0": "未输入",
        "js.ui.pw_1": "很弱",
        "js.ui.pw_2": "一般",
        "js.ui.pw_3": "良好",
        "js.ui.pw_4": "很强",
        "js.ui.pw_tip0": "建议 10 位以上，混合大小写、数字与符号",
        "js.ui.pw_tip1": "再加长一些，并加入不同类型字符",
        "js.ui.pw_tip2": "加入大写字母或符号会更安全",
        "js.ui.pw_tip3": "再增加长度即可达到很强",
        "js.ui.pw_tip4": "密码强度足够",
        "js.ui.pg_sample1": "用一句话解释什么是 LLM 网关",
        "js.ui.pg_sample2": "帮我写一个 Python 快速排序",
        "js.ui.pg_sample3": "对比 REST 和 GraphQL 的取舍",
        "js.ui.pg_copy": "复制",
        "js.ui.pg_copied": "已复制",
        "js.ui.hol_add": "添加日期",
        "js.ui.hol_yearly": "每年循环",
        "js.ui.hol_today": "今天",
        "js.ui.hol_clear": "清空",
        "js.ui.hol_remove": "移除",
        "js.ui.hol_empty": "暂无节假日，添加后将全天按基础价计费",
        "js.ui.hol_advanced": "文本批量编辑（每行一条）",
        "js.ui.hol_every": "每年",
        "js.ui.hol_once": "一次性",
        "js.ui.hol_dup": "该日期已存在",
        "js.ui.hol_added": "已添加",
        "js.ui.sch_start": "开始时间",
        "js.ui.sch_end": "结束时间",
    },
    EN: {
        "app.brand": "Cloud LLM API Proxy",
        "app.copyright": "© 2026 Cloud LLM API Proxy. All rights reserved.",

        "lang.switch": "Language",

        "nav.user": "User",
        "nav.uid": "UID",
        "nav.dashboard": "Dashboard",
        "nav.posts": "Feed",
        "nav.friends": "Friends",
        "nav.messages": "Messages",
        "nav.plans": "Plans",
        "nav.models": "Models",
        "nav.settings": "Settings",
        "nav.logout": "Sign out",

        "sidebar.password_banner": "For security, please <a href=\"/settings?pw=1\">change the initial password</a> before continuing.",
        "sidebar.main": "Main",
        "sidebar.overview": "Overview",
        "sidebar.apikeys": "API Keys",
        "sidebar.usage": "Usage",
        "sidebar.recharge": "Recharge",
        "sidebar.playground": "Chat",
        "sidebar.apps": "My apps",
        "sidebar.tasks": "Async tasks",
        "sidebar.social": "Social",
        "sidebar.collections": "Collections",
        "sidebar.friend_requests": "Friend requests",
        "sidebar.transfer": "Transfer",
        "sidebar.transactions": "Transactions",
        "sidebar.admin": "Admin",
        "sidebar.recharge_audit": "Recharge review",
        "sidebar.post_audit": "Post review",
        "sidebar.users": "Users",
        "sidebar.stats": "Statistics",
        "sidebar.billing_rules": "Billing rules",
        "sidebar.plans_admin": "Plan management",
        "sidebar.redeem": "Redeem codes",
        "sidebar.request_builder": "Request builder",
        "sidebar.model_routing": "Model routing",
        "sidebar.bans": "Bans",
        "sidebar.ip_audit": "IP audit",
        "sidebar.announcements": "Announcements",
        "sidebar.hooks": "Hooks",
        "sidebar.system_settings": "System settings",
        "sidebar.oidc": "External login",
        "sidebar.audit_log": "Audit log",
        "sidebar.scheduled_tasks": "Scheduled tasks",
        "sidebar.upstreams": "Upstreams",
        "sidebar.others": "Others",
        "sidebar.model_prices": "Model prices",
        "sidebar.api_docs": "API docs",
        "sidebar.available_models": "Available models",

        "auth.login_title": "Sign in - Cloud LLM API Proxy",
        "auth.register_title": "Sign up - Cloud LLM API Proxy",
        "auth.forgot_title": "Reset password - Cloud LLM API Proxy",
        "auth.welcome_back": "Welcome back, please sign in",
        "auth.create_account": "Create account",
        "auth.register_subtitle": "Sign up to start using the API proxy",
        "auth.username": "Username",
        "auth.username_ph": "Enter your username",
        "auth.password": "Password",
        "auth.password_ph": "Enter your password",
        "auth.confirm_password": "Confirm password",
        "auth.confirm_password_ph": "Re-enter your password",
        "auth.password_hint": "At least 6 chars, letters and digits",
        "auth.email": "Email",
        "auth.email_ph": "Enter your email address",
        "auth.code": "Verification code",
        "auth.code_ph": "Enter the 6-digit code",
        "auth.get_code": "Send code",
        "auth.two_factor": "Two-factor",
        "auth.two_factor_ph": "Enter the TOTP or recovery code",
        "auth.login": "Sign in",
        "auth.login_passkey": "Sign in with a passkey",
        "auth.verify_and_login": "Verify and sign in",
        "auth.forgot_password": "Forgot password?",
        "auth.or_external": "or continue with an external account",
        "auth.no_account": "No account yet?",
        "auth.has_account": "Already have an account?",
        "auth.register_now": "Sign up now",
        "auth.login_now": "Sign in now",
        "auth.captcha_label": "Drag the slider to verify",
        "auth.captcha_text": "Drag the slider to the gap",
        "auth.captcha_no_mail": "Mail service not configured; slider verification enabled",
        "auth.captcha_refresh": "Refresh",
        "auth.register": "Sign up",
        "auth.forgot_title": "Forgot password - Cloud LLM API Proxy",
        "auth.reset_password": "Reset password",
        "auth.reset_subtitle": "Verify by email to reset your password",
        "auth.username_ph2": "Enter your username",
        "auth.send_code": "Send code",
        "auth.back_to_login": "← Back to sign in",
        "auth.code_hint": "The code was sent to your email and is valid for 5 minutes",
        "auth.new_password": "New password",
        "auth.new_password_ph": "Enter a new password (at least 6 chars, letters and digits)",
        "auth.confirm_new_password": "Confirm new password",
        "auth.confirm_new_password_ph": "Re-enter the new password",
        "auth.resend_code": "← Resend code",
        "auth.reset_success_title": "Password reset",
        "auth.reset_success_desc": "Your password has been reset. Please sign in with the new password.",
        "auth.go_login": "Go to sign in",

        "plans.title": "Plans",
        "plans.page_title": "Plans - Cloud LLM API Proxy",
        "plans.subtitle": "Subscriptions are charged from your balance and take effect immediately. Current balance: ",
        "plans.back": "← Back to dashboard",

        "models.title": "Models",
        "models.page_title": "Models - Cloud LLM API Proxy",
        "models.subtitle": "All available models and prices. Price unit: per million tokens (¥); the actual charge follows the pricing rule in effect at call time.",
        "models.search_ph": "Search model name…",
        "models.search_label": "Search model",
        "models.sort_by_name": "By name",
        "models.sort_by_input": "Input price: low to high",
        "models.sort_by_output": "Output price: low to high",
        "models.col_model": "Model",
        "models.col_input": "Input",
        "models.col_output": "Output",
        "models.col_status": "Status",
        "models.col_upstreams": "Upstreams",
        "models.note": "\"Pending price\" means the admin has not set a dedicated price yet, so calls are billed at the default rate; \"Available\" requires at least one healthy upstream online. Upstream count is the number of upstreams that can currently serve the model (load balancing fails over automatically).",
        "models.back": "← Back to dashboard",

        "js.login": "Sign in",
        "js.register": "Sign up",
        "js.login_passkey": "Sign in with a passkey",
        "js.verify_and_login": "Verify and sign in",
        "js.plan_days": "days",
        "js.loading": "Loading…",
        "js.load_fail": "Failed to load",
        "js.load_fail_retry": "Failed to load, please refresh and retry",
        "js.network_error": "Network error",
        "js.network_error_retry": "Network error, please try again later",
        "js.no_match_model": "No matching model",
        "js.available": "Available",
        "js.pending_price": "Pending price",
        "js.online": "Online",
        "js.no_upstream": "No upstream",
        "js.per_million": "/M",
        "js.plan_current": "Current plan",
        "js.plan_subscribed": "Subscribed",
        "js.plan_subscribe": "Subscribe (¥{price})",
        "js.plan_quota_include": "Includes ¥{quota} credit (consumed before balance)",
        "js.plan_quota_left": "Remaining credit ¥{left} / ¥{granted}",
        "js.plan_mine": "My active subscriptions",
        "js.plan_no_active": "No active subscriptions. Multiple plans can be active at once and their credits add up.",
        "js.plan_pool": "{n} active subscriptions · total remaining credit ¥{left} / ¥{granted} (used before balance)",
        "js.plan_expires": "Expires {date}",
        "js.plan_sub_left": "Remaining ¥{left} / ¥{granted}",
        "js.plan_cancel": "Cancel",
        "js.plan_cancel_confirm": "Cancel this subscription? Paid benefits stay until expiry; no refund.",
        "js.plan_cancel_ok": "Subscription cancelled",
        "js.plan_cancel_fail": "Failed to cancel",
        "js.plan_renew": "Renew (¥{price})",
        "js.subscribe_ok": "Subscribed",
        "js.subscribe_fail": "Subscription failed",
        "js.login_success": "Signed in, redirecting...",
        "js.need_username_password": "Please enter username and password",
        "js.passkey_window": "Complete the passkey verification in the popup window",
        "js.passkey_no_cred": "No passkey credential received",
        "js.passkey_verify_fail": "Passkey verification failed",
        "js.need_otp_login": "Enter the TOTP code to finish signing in",
        "js.login_fail": "Sign-in failed",
        "js.need_otp_or_recovery": "Enter the TOTP or recovery code",
        "js.verify_fail": "Verification failed",
        "js.passkey_unsupported": "This browser or environment does not support passkeys (HTTPS or localhost required)",
        "js.passkey_start_fail": "Could not start passkey sign-in",
        "js.passkey_login_fail": "Passkey sign-in failed",
        "js.enter_email": "Please enter your email address",
        "js.email_invalid": "Please enter a valid email address",
        "js.code_sent": "Verification code sent",
        "js.send_fail": "Failed to send",
        "js.resend_after": "Resend in {n}s",
        "js.get_code": "Send code",
        "js.enter_username": "Please enter your username",
        "js.pwd_min": "Password must be at least 6 characters",
        "js.pwd_letter": "Password must contain a letter",
        "js.pwd_digit": "Password must contain a digit",
        "js.pwd_mismatch": "The two passwords do not match",
        "js.need_captcha": "Please complete the slider verification first",
        "js.enter_email_short": "Please enter your email",
        "js.enter_code": "Please enter the verification code",
        "js.register_success": "Registered, redirecting to sign-in...",
        "js.register_fail": "Registration failed",
        "js.captcha_load_fail": "Failed to load captcha, click refresh",
        "js.captcha_ok": "Verified",
        "js.captcha_miss": "Not aligned, please drag again",
        "js.sending": "Sending",
        "js.resetting": "Resetting",
        "js.code_sent_email": "Code sent, please check your email",
        "js.reset_fail": "Reset failed",
        "js.send_code": "Send code",
        "js.reset_password": "Reset password",

        # ---- UI Kit (globally injected enhancement layer) ----
        "js.ui.otp_digit": "Digit",
        "js.ui.otp_unit": "",
        "js.ui.otp_hint": "Paste the whole code and it will fill the boxes automatically",
        "js.ui.pw_prefix": "Strength",
        "js.ui.pw_0": "Empty",
        "js.ui.pw_1": "Very weak",
        "js.ui.pw_2": "Fair",
        "js.ui.pw_3": "Good",
        "js.ui.pw_4": "Strong",
        "js.ui.pw_tip0": "Use 10+ characters with mixed case, digits and symbols",
        "js.ui.pw_tip1": "Make it longer and mix different character types",
        "js.ui.pw_tip2": "Add uppercase letters or symbols",
        "js.ui.pw_tip3": "A little longer makes it strong",
        "js.ui.pw_tip4": "Strong enough",
        "js.ui.pg_sample1": "Explain what an LLM gateway is in one sentence",
        "js.ui.pg_sample2": "Write a quicksort in Python",
        "js.ui.pg_sample3": "Compare REST and GraphQL trade-offs",
        "js.ui.pg_copy": "Copy",
        "js.ui.pg_copied": "Copied",
        "js.ui.hol_add": "Add date",
        "js.ui.hol_yearly": "Repeat yearly",
        "js.ui.hol_today": "Today",
        "js.ui.hol_clear": "Clear all",
        "js.ui.hol_remove": "Remove",
        "js.ui.hol_empty": "No holidays yet; added dates use the base price all day",
        "js.ui.hol_advanced": "Bulk text edit (one per line)",
        "js.ui.hol_every": "Yearly",
        "js.ui.hol_once": "One-time",
        "js.ui.hol_dup": "This date already exists",
        "js.ui.hol_added": "Added",
        "js.ui.sch_start": "Start time",
        "js.ui.sch_end": "End time",

        # ---- 敏感操作二次验证弹窗（支付密码 / 动态码 / 通行密钥） ----
        "js.su_title": "Confirm action",
        "js.su_sub_default": "Confirm it is you. Choose one of the methods below.",
        "js.su_tab_pay": "Payment password",
        "js.su_tab_totp": "Authenticator code",
        "js.su_tab_pk": "Passkey",
        "js.su_pay_ph": "Enter payment password",
        "js.su_pay_hint": "The payment password is separate from your login password. 5 wrong attempts lock it for 5 minutes.",
        "js.su_need_pay": "Payment password required",
        "js.su_totp_ph": "TOTP or recovery code",
        "js.su_totp_hint": "Open your authenticator app and enter the 6-digit code, or use a one-time recovery code.",
        "js.su_need_totp": "Authenticator code required",
        "js.su_use_passkey": "Verify with passkey",
        "js.su_pk_hint": "Your device will prompt for fingerprint, face or PIN. No password needed.",
        "js.su_pk_cancelled": "Cancelled or timed out",
        "js.su_pk_fail": "Passkey verification failed",
        "js.su_cancel": "Cancel",
        "js.su_confirm": "Confirm",
        "js.su_need_setup_title": "Set a payment password first",
        "js.su_need_setup_sub": "The payment password protects transfers, red packets and account deletion. It is independent of your login password.",
        "js.su_go_setup": "Go to settings",
    },
}


# ---------------------------------------------------------------------------
# 语言解析
# ---------------------------------------------------------------------------

_JS_PREFIX = "js."
_SAFE_LOCALE_RE = re.compile(r"^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})?$")


_UNSET = object()


def normalize_locale(raw, default=_UNSET):
    """把任意输入规整成受支持的语言标签；无法识别时回退 ``default``。

    接受 ``zh`` / ``zh-CN`` / ``zh_CN`` / ``ZH-HANS`` 等常见写法，大小写不敏感。
    ``default`` 缺省时取当前 ``DEFAULT_LOCALE``（运行时可被配置改写，故不在
    签名里固化）；显式传 ``None`` 表示"未识别就返回 None"（供解析链逐级回退）。
    """
    if default is _UNSET:
        default = DEFAULT_LOCALE
    if not raw:
        return default
    s = str(raw).strip().replace("_", "-")
    if not s or not _SAFE_LOCALE_RE.match(s):
        return default
    # 精确匹配
    for loc in SUPPORTED_LOCALES:
        if s.lower() == loc.lower():
            return loc
    # 主语言匹配（zh-Hans-CN -> zh -> zh-CN）
    primary = s.split("-")[0].lower()
    for loc in SUPPORTED_LOCALES:
        if loc.split("-")[0].lower() == primary:
            return loc
    return default


def parse_accept_language(header, default=None):
    """按 q 值从 ``Accept-Language`` 头里挑第一个受支持的语言。

    不做完整 RFC 解析（够用即可，且绝不抛异常）：按逗号切分、取 ``;q=`` 权重，
    权重相同时保持出现顺序。
    """
    if not header:
        return default
    candidates = []
    for part in str(header).split(","):
        piece = part.strip()
        if not piece:
            continue
        tag, _, params = piece.partition(";")
        q = 1.0
        for kv in params.split(";"):
            k, _, v = kv.partition("=")
            if k.strip().lower() == "q":
                try:
                    q = float(v.strip())
                except (TypeError, ValueError):
                    q = 1.0
        candidates.append((q, tag.strip()))
    candidates.sort(key=lambda x: -x[0])
    for _q, tag in candidates:
        s = str(tag).strip().replace("_", "-")
        if not s:
            continue
        primary = s.split("-")[0].lower()
        for loc in SUPPORTED_LOCALES:
            if loc.lower() == s.lower() or loc.split("-")[0].lower() == primary:
                return loc
    return default


def resolve_locale(query=None, cookie=None, session_value=None, header=None,
                   default=None):
    """按优先级解析语言：query > cookie > session > Accept-Language > 默认。"""
    fallback = default or DEFAULT_LOCALE
    for raw in (query, cookie, session_value):
        loc = normalize_locale(raw, None)
        if loc:
            return loc
    loc = parse_accept_language(header, None)
    if loc:
        return loc
    return fallback


def get_locale():
    """当前请求（或当前上下文）的语言。"""
    return _current.get() or DEFAULT_LOCALE


def set_locale(loc):
    """设置当前上下文语言，返回最终生效值。"""
    _current.set(normalize_locale(loc, DEFAULT_LOCALE))
    return _current.get()


def reset_locale():
    """重置为默认语言（测试用）。"""
    _current.set(None)


# ---------------------------------------------------------------------------
# 翻译
# ---------------------------------------------------------------------------

def translate(key, locale=None, **kwargs):
    """取一条文案；缺失时按 目标语言 -> 默认语言 -> key 逐级回退。"""
    loc = normalize_locale(locale or get_locale(), DEFAULT_LOCALE)
    table = _TRANSLATIONS.get(loc) or {}
    text = table.get(key)
    if text is None and loc != DEFAULT_LOCALE:
        text = (_TRANSLATIONS.get(DEFAULT_LOCALE) or {}).get(key)
    if text is None:
        return key
    if kwargs:
        for k, v in kwargs.items():
            text = text.replace("{" + str(k) + "}", str(v))
    return text


#: ``t()`` 是 ``translate()`` 的短别名（模板里用 ``t``）
t = translate


def js_strings(locale=None):
    """返回 ``js.*`` 命名空间文案，供前端桥下发（不含其他命名空间，控制体积）。"""
    loc = normalize_locale(locale or get_locale(), DEFAULT_LOCALE)
    table = _TRANSLATIONS.get(loc) or {}
    fallback = _TRANSLATIONS.get(DEFAULT_LOCALE) or {}
    out = {}
    for k, v in table.items():
        if k.startswith(_JS_PREFIX):
            out[k] = v
    # 目标语言缺失的 key 用默认语言补齐，避免前端出现裸 key
    for k, v in fallback.items():
        if k.startswith(_JS_PREFIX) and k not in out:
            out[k] = v
    return out


def locale_options():
    """语言切换器用：``[{'code','name','active'}]``。"""
    cur = get_locale()
    return [
        {"code": loc, "name": LOCALE_NAMES.get(loc, loc), "active": loc == cur}
        for loc in SUPPORTED_LOCALES
    ]


# ---------------------------------------------------------------------------
# 前端桥（注入到每个 HTML 页的 <head>）
# ---------------------------------------------------------------------------

def bridge_script(nonce="", locale=None):
    """生成注入 HTML 的 i18n 桥脚本（同步执行，早于页面脚本）。

    只暴露 ``js.*`` 文案，不含任何服务端/会话数据；``apxT`` 缺失 key 时返回
    传入的兜底值，前端永远不会渲染出裸 key。
    """
    payload = json.dumps(js_strings(locale), ensure_ascii=False,
                         separators=(",", ":"))
    # 纵深防御：JSON 不转义 '<'，若将来某条文案含 "</script>" 会提前闭合脚本块
    # 并可注入后续 HTML。这里统一转义（当前文案不含，但字典是长期维护的）。
    payload = payload.replace("</", "<\\/")
    loc = json.dumps(get_locale())
    n = ' nonce="%s"' % nonce if nonce else ""
    return (
        "<script%s>"
        "window.APX_LOCALE=%s;"
        "window.APX_T=%s;"
        "window.apxT=function(k,fb){var d=window.APX_T||{};"
        "return Object.prototype.hasOwnProperty.call(d,k)?d[k]:(fb===undefined?k:fb);};"
        "</script>" % (n, loc, payload)
    )


# ---------------------------------------------------------------------------
# 请求绑定（由 __main__.create_app 注册为 before_request）
# ---------------------------------------------------------------------------

def bind_request_locale(request, session=None):
    """从请求里解析并绑定语言，返回生效语言。

    ``session`` 可传 Quart session（缺省时跳过 session 维度）。解析失败一律
    回退默认语言，绝不抛异常。
    """
    try:
        query = request.args.get(QUERY_KEY)
    except Exception:
        query = None
    try:
        cookie = request.cookies.get(COOKIE_NAME)
    except Exception:
        cookie = None
    sess_val = None
    if session is not None:
        try:
            sess_val = session.get(SESSION_KEY)
        except Exception:
            sess_val = None
    try:
        header = request.headers.get("Accept-Language")
    except Exception:
        header = None
    loc = resolve_locale(query=query, cookie=cookie, session_value=sess_val,
                         header=header)
    _current.set(loc)
    return loc


def persist_locale(response, loc, request=None):
    """把语言写回 cookie（1 年）；仅供显式切换（?lang= / API）调用。

    平时不写 cookie —— 否则会把「浏览器首选语言」固化成一个值，
    用户后续改浏览器语言就失效了。
    """
    try:
        response.set_cookie(
            COOKIE_NAME,
            normalize_locale(loc, DEFAULT_LOCALE),
            max_age=365 * 24 * 3600,
            httponly=False,   # 前端切换器需要可读（无敏感信息）
            samesite="Lax",
            path="/",
        )
    except Exception as e:  # pragma: no cover - 防御性
        logger.warning("persist locale cookie failed: %s", e)
    return response


def reload_default_locale(value):
    """运行时覆盖默认语言（configs.DEFAULT_LOCALE 加载后调用）。"""
    global DEFAULT_LOCALE
    loc = normalize_locale(value, ZH)
    if loc:
        DEFAULT_LOCALE = loc


# ---------------------------------------------------------------------------
# 整页文案词典（msgid = 中文原文）
# ---------------------------------------------------------------------------
#
# 语义 key（``nav.dashboard`` 这类）只覆盖了少量重构过的页面，剩下 30+ 个模板
# （dashboard 180KB、大量内嵌 JS）手工抽 key 既不现实也极易改坏语法。
# 这里采用 gettext 的经典模型：**源语言原文即 msgid**，非默认语言渲染时按
# 「最长匹配优先」替换模板**源码**（不是渲染结果）。
#
# 为什么是源码级而不是响应级：渲染结果里混着运行时数据（用户昵称、公告标题、
# 帖子正文），响应级替换会把用户数据一起翻掉。源码级替换碰到的是模板里的静态
# 文案，数据一个字节都不会动。
#
# 风险与约束：
# - 替换只发生在非源语言（zh-CN）下，源语言走零开销直通分支；
# - 条目按长度降序编译成单条正则，长条目优先命中，避免短条目切碎长文案；
# - 只收录 >=2 字的条目：单字（"一"/"日"/"条"）会误伤"每日""一条"等复合词；
# - 缺失条目 = 保持中文，永远不会因为词典不全而报错。

#: 源语言（模板里写的就是它，不需要任何替换）
SOURCE_LOCALE = ZH

_CJK_RE = re.compile(r"[一-鿿]")
_CATALOG_RE: dict = {}
_catalog_ready = False


def _merge_catalog():
    """把 ``i18n_catalog.PAIRS`` 并进文案表（zh-CN 侧为恒等映射）。"""
    global _catalog_ready
    if _catalog_ready:
        return
    _catalog_ready = True
    try:
        from .i18n_catalog import PAIRS
    except Exception as exc:  # pragma: no cover - 词典缺失不应拖垮启动
        logger.warning("i18n catalog unavailable: %s", exc)
        return
    zh = _TRANSLATIONS.setdefault(ZH, {})
    en = _TRANSLATIONS.setdefault(EN, {})
    for src, dst in PAIRS.items():
        if not src or not dst:
            continue
        zh.setdefault(src, src)
        en[src] = dst


def catalog_size(locale=None):
    """返回该语言可用于源码替换的条目数（含中文的 key 才算）。"""
    _merge_catalog()
    loc = normalize_locale(locale or get_locale(), None)
    if not loc or loc == SOURCE_LOCALE:
        return 0
    return sum(1 for k in (_TRANSLATIONS.get(loc) or {}) if _CJK_RE.search(k))


def _catalog_regex(locale):
    pat = _CATALOG_RE.get(locale)
    if pat is None:
        _merge_catalog()
        table = _TRANSLATIONS.get(locale) or {}
        keys = [k for k in table if _CJK_RE.search(k)]
        # 长条目优先：否则"删除"会把"删除用户"切碎
        keys.sort(key=len, reverse=True)
        pat = re.compile("|".join(re.escape(k) for k in keys)) if keys else None
        _CATALOG_RE[locale] = pat
    return pat


def apply_catalog(source, locale=None):
    """按当前语言替换模板源码里的中文文案。

    源语言直接原样返回（热路径零开销）；词典未命中则保留原文。
    """
    if not source:
        return source
    loc = normalize_locale(locale or get_locale(), None)
    if not loc or loc == SOURCE_LOCALE:
        return source
    table = _TRANSLATIONS.get(loc)
    if not table:
        return source
    pat = _catalog_regex(loc)
    if pat is None:
        return source
    return pat.sub(lambda m: table.get(m.group(0), m.group(0)), source)


def invalidate_catalog(locale=None):
    """清空编译好的替换正则（词典热更新 / 测试用）。"""
    if locale is None:
        _CATALOG_RE.clear()
    else:
        _CATALOG_RE.pop(locale, None)


class LocalizedLoader:
    """包装 Jinja loader：加载模板源码时按 locale 做词典替换。

    只实现 Jinja 真正用到的 loader 协议（``get_source`` / ``list_templates``），
    其余转发给被包装的 loader，避免和 Quart 的 Jinja 环境抢职责。
    """

    def __init__(self, base):
        self.base = base

    def get_source(self, environment, template):
        src, filename, uptodate = self.base.get_source(environment, template)
        return apply_catalog(src), filename, uptodate

    def load(self, environment, name, globals=None):
        """必须自己实现 ``load``。

        Jinja 的 ``Environment._load_template`` 调的是 ``loader.load()`` 而不是
        ``get_source()``。若只覆盖 ``get_source`` 而把 ``load`` 转发给被包装的
        loader，替换会被整段绕过（模板照常加载，只是永远不翻译）。
        实现与 ``BaseLoader.load`` 一致，唯一区别是源码来自本类的 get_source。
        """
        if globals is None:
            globals = {}
        source, filename, uptodate = self.get_source(environment, name)
        code = None
        bcc = environment.bytecode_cache
        if bcc is not None:
            bucket = bcc.get_bucket(environment, name, filename, source)
            code = bucket.code
        if code is None:
            code = environment.compile(source, name, filename)
        if bcc is not None and bucket.code is None:
            bucket.code = code
            bcc.set_bucket(bucket)
        return environment.template_class.from_code(
            environment, code, globals, uptodate
        )

    def list_templates(self):
        return self.base.list_templates()

    def __getattr__(self, item):  # 其余协议方法转发
        return getattr(self.base, item)


class LocaleAwareCache:
    """给 Jinja 的模板缓存键加上 locale。

    Jinja 的缓存键是 ``(weakref(loader), name)``——**不含语言**。同一个模板名在
    不同语言下源码不同，共用键会互相命中，导致用户切到英文却渲染出中文（或者
    反过来）。这里把当前 locale 并进键，两个语言各自缓存一份。
    """

    def __init__(self, inner):
        self._inner = inner

    @staticmethod
    def _key(key):
        return (key[0], key[1], get_locale())

    def get(self, key, default=None):
        return self._inner.get(self._key(key), default)

    def __getitem__(self, key):
        return self._inner[self._key(key)]

    def __setitem__(self, key, value):
        self._inner[self._key(key)] = value

    def __contains__(self, key):
        return self._key(key) in self._inner

    def __len__(self):
        return len(self._inner)

    def clear(self):
        self._inner.clear()


def install_jinja_hooks(app):
    """把 LocaleAware 的 loader / cache 装到 Quart 的 Jinja 环境上。

    必须在任何模板渲染之前调用（``__main__.py`` 建 app 时）。
    """
    env = app.jinja_env
    if not isinstance(env.loader, LocalizedLoader):
        env.loader = LocalizedLoader(env.loader)
    if getattr(env, "cache", None) is not None and not isinstance(
        env.cache, LocaleAwareCache
    ):
        env.cache = LocaleAwareCache(env.cache)
    return env


# configs 可能在 i18n 之后完成加载，这里做一次兜底同步
try:  # pragma: no cover - 配置缺失时保持内置默认
    from . import configs as _configs
    reload_default_locale(getattr(_configs, "DEFAULT_LOCALE", None))
except Exception:  # pragma: no cover
    pass
