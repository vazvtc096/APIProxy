"""全站 UI 增强层（纯静态 CSS / JS 文本，经 middleware/security_middleware.py 注入每个 HTML 响应）。

设计目标：不逐个改 36 个模板，而是在唯一的 HTML 注入点挂载一层「设计系统 + 行为增强」：

* UI_CSS      —— 注入 ``</head>`` 前，亮色/暗色共用；定义设计变量、连续曲线、浮动标签、
                 OTP 块、密码强度条、3D 卡片、对话页视觉、日期选择器芯片、全局排版优化。
* UI_DARK_CSS —— 追加进 ``_THEME_DARK_CSS``（adoptedStyleSheets）。暗色样式源里带
                 ``!important`` 的宽泛规则（如 ``html[data-theme=dark] label``）会盖掉组件
                 颜色，因此组件级暗色覆盖必须放在同一张后置 sheet 里，且用更高特异性。
* UI_JS       —— 注入 ``</body>`` 前。全部行为均为「渐进增强」：找不到目标元素就静默跳过，
                 已增强的元素打标记保证幂等；MutationObserver 负责后续动态插入的模态框表单。

实现要点（勿随意改动）：
1. 浮动标签用 JS 包一层 ``.apx-field``，靠 ``:placeholder-shown`` 纯 CSS 切换，不改 value、
   不拦截输入事件，因此原有校验/提交逻辑零改动。
2. OTP 块**保留原 input**（隐藏但可写），所有 cell 输入实时回写它的 value。页面原有代码
   ``document.getElementById('regCode').value`` 依然能拿到完整验证码。
3. 注入内容不经过 Jinja / i18n 词典替换，所以新增文案一律走 ``window.apxT(key, 中文兜底)``。
4. 全局样式一律不覆盖业务脚本依赖的 display / position 关键属性，只做视觉增强。
"""

# ---------------------------------------------------------------------------
# 全局样式（亮色为默认，暗色变量在下方被 adopted sheet 里的同名块覆盖）
# ---------------------------------------------------------------------------

UI_CSS = r"""
/* ==========================================================================
   APIProxy UI Kit —— 全站设计系统
   ========================================================================== */
:root {
  --apx-accent: #667eea;
  --apx-accent-2: #764ba2;
  --apx-ink: #151a26;
  --apx-ink-2: #4b5563;
  --apx-muted: #8b93a5;
  --apx-line: rgba(17, 24, 39, .085);
  --apx-line-strong: rgba(17, 24, 39, .14);
  --apx-surface: #ffffff;
  --apx-surface-2: #f7f8fc;
  --apx-field: #fafbfe;
  --apx-shadow-1: 0 1px 2px rgba(16,24,40,.045), 0 8px 24px rgba(16,24,40,.055);
  --apx-shadow-2: 0 18px 48px rgba(16,24,40,.13), 0 2px 8px rgba(16,24,40,.05);
  --apx-glow: rgba(102, 126, 234, .16);
  --apx-r-xs: 10px;
  --apx-r-sm: 14px;
  --apx-r: 20px;
  --apx-r-lg: 26px;
  --apx-r-xl: 32px;
  --apx-ease: cubic-bezier(.22, .8, .28, 1);
  --apx-dur: .3s;
  /* 连续曲率（超椭圆）圆角遮罩：用于无溢出内容的实心块，等价于 iOS squircle */
  --apx-sq-svg: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100' preserveAspectRatio='none'%3E%3Cpath d='M28 0 C12 0 0 12 0 28 L0 72 C0 88 12 100 28 100 L72 100 C88 100 100 88 100 72 L100 28 C100 12 88 0 72 0 Z' fill='%23000'/%3E%3C/svg%3E");
}
html[data-theme="dark"] {
  --apx-ink: #e6ebf4;
  --apx-ink-2: #c2cbdc;
  --apx-muted: #8a94a8;
  --apx-line: rgba(255,255,255,.09);
  --apx-line-strong: rgba(255,255,255,.16);
  --apx-surface: #101624;
  --apx-surface-2: #0d1320;
  --apx-field: #131b2c;
  --apx-shadow-1: 0 1px 2px rgba(0,0,0,.38), 0 8px 24px rgba(0,0,0,.3);
  --apx-shadow-2: 0 20px 54px rgba(0,0,0,.55), 0 2px 8px rgba(0,0,0,.3);
  --apx-glow: rgba(129, 150, 245, .24);
}

/* ---------- 1. 全局排版 / 交互基调 ---------- */
html { -webkit-text-size-adjust: 100%; scroll-behavior: smooth; }
body { -webkit-font-smoothing: antialiased; -moz-osx-font-smoothing: grayscale; }
::selection { background: rgba(102,126,234,.22); color: var(--apx-ink); }
h1, h2, h3, h4, .page-title, .auth-title { letter-spacing: -.02em; }
a { -webkit-tap-highlight-color: transparent; }
button, input, select, textarea { font-family: inherit; -webkit-tap-highlight-color: transparent; }
:where(a, button, input, select, textarea, [tabindex]):focus-visible {
  outline: 2px solid var(--apx-accent);
  outline-offset: 2px;
}
:where(button, .btn, .btn-primary, .btn-secondary, .btn-danger, .page-btn,
       .pg-tool-btn, .pg-send, .recharge-btn, .sidebar-item, .dropdown-item) {
  transition: transform .22s var(--apx-ease), box-shadow .22s var(--apx-ease),
              background-color .18s ease, border-color .18s ease, color .18s ease;
}
:where(button, .btn, .btn-primary, .btn-secondary, .pg-send, .pg-tool-btn):active:not(:disabled) {
  transform: translateY(1px) scale(.985);
}
button:disabled, .btn:disabled { cursor: not-allowed !important; }
/* 滚动条 */
* { scrollbar-width: thin; scrollbar-color: rgba(120,132,158,.42) transparent; }
::-webkit-scrollbar { width: 9px; height: 9px; }
::-webkit-scrollbar-thumb { background: rgba(120,132,158,.38); border-radius: 999px; border: 2px solid transparent; background-clip: padding-box; }
::-webkit-scrollbar-thumb:hover { background: rgba(102,126,234,.62); background-clip: padding-box; }
::-webkit-scrollbar-track { background: transparent; }
/* 卡片 / 面板：统一连续圆角、细描边、层次阴影 */
:where(.card, .stat-card, .chart-card, .table-card, .apikey-card, .post-card,
       .notif-card, .empty-state, .modal-content, .auth-card, .chart-placeholder) {
  border: 1px solid var(--apx-line);
  border-radius: var(--apx-r-lg);
  box-shadow: var(--apx-shadow-1);
}
:where(.card, .stat-card, .chart-card, .table-card, .post-card, .apikey-card):hover {
  box-shadow: var(--apx-shadow-2);
}
/* 顶栏：轻毛玻璃 */
.navbar {
  -webkit-backdrop-filter: saturate(160%) blur(18px);
  backdrop-filter: saturate(160%) blur(18px);
  border-bottom: 1px solid var(--apx-line) !important;
}
/* 按钮统一连续圆角 + 更好的按压反馈 */
:where(.btn, .btn-primary, .btn-secondary, .btn-danger, .btn-sm, .btn-code,
       .page-btn, .recharge-btn, .pg-tool-btn, .pg-send, .oidc-btn, .sched-add-btn) {
  border-radius: var(--apx-r-sm);
}
:where(.btn-primary, .pg-send):hover:not(:disabled) {
  transform: translateY(-2px);
  box-shadow: 0 10px 26px rgba(102,126,234,.38);
}
/* 输入框聚焦光晕（全局统一） */
:where(input[type=text], input[type=email], input[type=password], input[type=number],
       input[type=search], input[type=url], input[type=time], input[type=date],
       select, textarea):focus {
  border-color: var(--apx-accent) !important;
  box-shadow: 0 0 0 3px var(--apx-glow) !important;
  outline: none !important;
}
/* 表格行 / 徽章 / 提示条 */
:where(td, th) { border-bottom-color: var(--apx-line) !important; }
:where(.badge, .tier-tag, .tier-pill, .sys-tag, .post-tag, .sidebar-badge) { border-radius: 999px; }
:where(.toast) { box-shadow: var(--apx-shadow-2); border-radius: var(--apx-r-sm); }
:where(.modal) { -webkit-backdrop-filter: blur(6px); backdrop-filter: blur(6px); }
/* 加载进度条 */
#apx-progress-bar { box-shadow: 0 0 12px rgba(102,126,234,.7); }

/* ---------- 2. 连续曲线圆角（需求 5） ---------- */
/* 现代浏览器：corner-shape 给出真正的超椭圆连续曲率，圆角不再是一段突兀的圆弧 */
@supports (corner-shape: squircle) {
  :where(.card, .stat-card, .chart-card, .table-card, .apikey-card, .post-card,
         .notif-card, .empty-state, .modal-content, .auth-card, .user-dropdown,
         .balence-display, .btn, .btn-primary, .btn-secondary, .btn-danger, .btn-sm,
         .btn-code, .oidc-btn, .pg-tool-btn, .pg-send, .pg-inputbar textarea,
         .badge, .tier-tag, .tier-pill, .day-chk, .apx-otp-cell, .apx-field > input,
         .apx-field > select, .apx-field > textarea) {
    corner-shape: squircle;
  }
}
/* 兼容层：纯背景实心块用超椭圆 SVG 遮罩，肉眼可见的「连续曲线」。
   注意不要给带边框的输入框/正圆头像加遮罩：遮罩会把边框在圆角处切断。 */
.apx-sq, .stat-icon, .card-icon, .pg-newbtn {
  -webkit-mask-image: var(--apx-sq-svg);
  mask-image: var(--apx-sq-svg);
  -webkit-mask-size: 100% 100%;
  mask-size: 100% 100%;
  -webkit-mask-repeat: no-repeat;
  mask-repeat: no-repeat;
}

/* ---------- 3. 浮动标签（需求 1） ---------- */
.apx-field { position: relative; display: block; flex: 1 1 auto; min-width: 0; }
.apx-field > input, .apx-field > select, .apx-field > textarea {
  width: 100%;
  padding: 21px 14px 7px !important;
  min-height: 50px;
  border-radius: var(--apx-r-sm) !important;
  background: var(--apx-field) !important;
  color: var(--apx-ink) !important;
  border: 1.5px solid var(--apx-line-strong) !important;
  transition: border-color .2s ease, box-shadow .2s ease, background-color .2s ease;
  font-size: 14px;
}
.apx-field > textarea { padding-top: 25px !important; min-height: 78px; line-height: 1.6; }
.apx-field > input[type=date], .apx-field > input[type=time] { padding-right: 34px !important; }
.apx-field > .apx-fl-label {
  position: absolute;
  left: 15px; top: 50%;
  transform: translateY(-50%);
  transform-origin: left center;
  color: var(--apx-muted) !important;
  font-size: 14px; font-weight: 400;
  line-height: 1;
  pointer-events: none;
  white-space: nowrap;
  max-width: calc(100% - 30px);
  overflow: hidden; text-overflow: ellipsis;
  transition: top .2s var(--apx-ease), transform .2s var(--apx-ease),
              font-size .2s var(--apx-ease), color .2s ease;
  z-index: 1;
}
.apx-field > input:focus ~ .apx-fl-label,
.apx-field > input:not(:placeholder-shown) ~ .apx-fl-label,
.apx-field > textarea:focus ~ .apx-fl-label,
.apx-field > textarea:not(:placeholder-shown) ~ .apx-fl-label,
.apx-field.apx-field--always > .apx-fl-label,
.apx-field.apx-field--area > .apx-fl-label {
  top: 8px; transform: none; font-size: 11px; font-weight: 600; letter-spacing: .02em;
  color: var(--apx-accent) !important;
}
.apx-field > input:not(:focus) ~ .apx-fl-label,
.apx-field > textarea:not(:focus) ~ .apx-fl-label { color: var(--apx-muted) !important; }
.apx-field > input:disabled ~ .apx-fl-label { opacity: .55; }
/* 带按钮的输入组：wrapper 吃掉剩余宽度，按钮保持兄弟节点 */
.input-group > .apx-field { flex: 1 1 auto; min-width: 0; }
.apx-field-hidden-label { display: none !important; }

/* ---------- 4. 块式验证码（需求 2） ---------- */
.apx-otp-source {
  position: absolute !important; width: 1px !important; height: 1px !important;
  opacity: 0 !important; pointer-events: none !important; overflow: hidden !important;
  left: -9999px !important;
}
.apx-otp { display: flex; gap: 10px; align-items: center; flex-wrap: nowrap; margin-top: 2px; }
.apx-otp-full { grid-column: 1 / -1; }
.apx-otp-full ~ .form-group { grid-column: 1 / -1; }
/* 防止长提示文字把 grid 的 1fr 列撑成不等宽（min-content 陷阱） */
.form-row > * { min-width: 0; }
.apx-pw, .apx-pw-meta, .apx-pw-tip { min-width: 0; }
.apx-otp-cell {
  width: 46px; height: 56px; flex: 0 1 46px; min-width: 0;
  text-align: center; font-size: 22px; font-weight: 650;
  font-family: 'Inter', ui-monospace, Consolas, monospace;
  color: var(--apx-ink) !important;
  background: var(--apx-field) !important;
  border: 1.5px solid var(--apx-line-strong) !important;
  border-radius: var(--apx-r-sm);
  outline: none !important;
  transition: border-color .18s ease, box-shadow .18s ease, transform .18s var(--apx-ease), background-color .18s ease;
  -moz-appearance: textfield;
}
.apx-otp-cell::-webkit-outer-spin-button, .apx-otp-cell::-webkit-inner-spin-button { -webkit-appearance: none; margin: 0; }
.apx-otp-cell:focus {
  border-color: var(--apx-accent) !important;
  box-shadow: 0 0 0 3px var(--apx-glow) !important;
  transform: translateY(-2px);
}
.apx-otp-cell.apx-filled { background: var(--apx-surface) !important; border-color: rgba(102,126,234,.5) !important; }
.apx-otp-cell.apx-error { animation: apxShake .32s ease; border-color: #ef4444 !important; }
@keyframes apxShake { 0%,100%{transform:translateX(0)} 25%{transform:translateX(-4px)} 75%{transform:translateX(4px)} }
.apx-otp-hint { font-size: 11.5px; color: var(--apx-muted); margin-top: 8px; line-height: 1.5; }
@media (max-width: 420px) { .apx-otp { gap: 6px; } .apx-otp-cell { height: 50px; font-size: 19px; } }

/* ---------- 5. 密码强度进度条（需求 4） ---------- */
.apx-pw { margin-top: 9px; }
.apx-pw-track {
  position: relative; height: 5px; border-radius: 999px; overflow: hidden;
  background: var(--apx-line-strong);
}
.apx-pw-fill {
  position: absolute; inset: 0 auto 0 0; width: 0%;
  border-radius: 999px;
  background: linear-gradient(90deg, #ef4444, #f59e0b 45%, #10b981 100%);
  transition: width .35s var(--apx-ease), filter .3s ease;
}
.apx-pw[data-level="0"] .apx-pw-fill { filter: saturate(.2); }
.apx-pw-meta { display: flex; justify-content: space-between; gap: 10px; margin-top: 6px; font-size: 11.5px; line-height: 1.4; min-width: 0; }
.apx-pw-label { font-weight: 600; color: var(--apx-muted); flex: 0 0 auto; }
.apx-pw[data-level="1"] .apx-pw-label { color: #ef4444; }
.apx-pw[data-level="2"] .apx-pw-label { color: #f59e0b; }
.apx-pw[data-level="3"] .apx-pw-label { color: #3b82f6; }
.apx-pw[data-level="4"] .apx-pw-label { color: #10b981; }
.apx-pw-tip { color: var(--apx-muted); text-align: right; min-width: 0; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

/* ---------- 6. 3D 倾斜卡片（需求 6） ---------- */
.apx-tilt-stage { perspective: 1200px; }
.apx-tilt {
  position: relative;
  transform-style: preserve-3d;
  will-change: transform;
  /* 不叠加入场动画：模板自带的 slideUp 已负责入场，且两层动画叠加会让
     transform 与 opacity 互相抢占，首帧可能被冻在透明态。 */
  transition: transform .4s var(--apx-ease), box-shadow .4s var(--apx-ease);
  box-shadow: var(--apx-shadow-2) !important;
  border: 1px solid var(--apx-line) !important;
}
.apx-tilt::after {
  content: ''; position: absolute; inset: 0; border-radius: inherit;
  pointer-events: none; opacity: 0; transition: opacity .35s ease;
  background: radial-gradient(420px circle at var(--apx-mx, 50%) var(--apx-my, 50%),
              rgba(255,255,255,.24), transparent 62%);
  z-index: 3;
}
.apx-tilt.apx-tilt-on::after { opacity: 1; }
.apx-tilt::before {
  content: ''; position: absolute; inset: -1px; border-radius: inherit;
  padding: 1px; pointer-events: none; opacity: .7;
  background: linear-gradient(135deg, rgba(102,126,234,.55), rgba(118,75,162,.12) 42%, transparent 70%);
  -webkit-mask: linear-gradient(#000 0 0) content-box, linear-gradient(#000 0 0);
  -webkit-mask-composite: xor; mask-composite: exclude;
  z-index: 2;
}
.apx-tilt > .auth-header, .apx-tilt > form, .apx-tilt > .auth-switch, .apx-tilt > .auth-footer {
  transform: translateZ(22px);
}
.apx-tilt .logo img { filter: drop-shadow(0 8px 14px rgba(102,126,234,.28)); }

/* ---------- 7. 数字滚动（需求 7） ---------- */
.apx-counting { font-variant-numeric: tabular-nums; font-feature-settings: 'tnum'; }

/* ---------- 8. 对话页视觉升级（需求 8） ---------- */
.pg-main {
  background-image:
    radial-gradient(circle at 18% 12%, rgba(102,126,234,.055), transparent 42%),
    radial-gradient(circle at 88% 78%, rgba(118,75,162,.05), transparent 45%),
    radial-gradient(rgba(100,110,140,.075) .7px, transparent .7px);
  background-size: auto, auto, 22px 22px;
}
.pg-convs { background: linear-gradient(180deg, var(--apx-surface) 0%, var(--apx-surface-2) 100%); }
.pg-convs-head { border-bottom: 1px solid var(--apx-line) !important; }
.pg-convs-head span { letter-spacing: .02em; }
.pg-conv { position: relative; border-radius: var(--apx-r-sm); margin: 3px 6px; padding: 11px 12px; border: 1px solid transparent; }
.pg-conv::before {
  content: ''; position: absolute; left: 0; top: 22%; bottom: 22%; width: 3px;
  border-radius: 999px; background: var(--apx-accent); opacity: 0; transition: opacity .2s ease;
}
.pg-conv:hover { transform: translateX(2px); border-color: var(--apx-line); }
.pg-conv.active { border-color: rgba(102,126,234,.22); box-shadow: 0 4px 14px rgba(102,126,234,.10); }
.pg-conv.active::before { opacity: 1; }
.pg-newbtn { width: 32px; height: 32px; font-size: 18px; box-shadow: 0 4px 12px rgba(102,126,234,.35); }
.pg-newbtn:hover { transform: rotate(90deg); }
.pg-toolbar, .pg-inputbar {
  -webkit-backdrop-filter: saturate(160%) blur(16px);
  backdrop-filter: saturate(160%) blur(16px);
  border-color: var(--apx-line) !important;
}
.pg-toolbar { box-shadow: 0 4px 18px rgba(16,24,40,.035); }
.pg-toolbar select { border-radius: var(--apx-r-sm); }
.pg-tool-btn { border-radius: var(--apx-r-sm); }
.pg-tool-btn:hover { transform: translateY(-1px); box-shadow: 0 4px 12px rgba(102,126,234,.14); }
.pg-messages { padding: 28px clamp(16px, 4vw, 44px); }
.pg-msg { gap: 14px; margin-bottom: 26px; }
.pg-msg.apx-in { animation: apxMsgIn .38s var(--apx-ease) both; }
@keyframes apxMsgIn { from { opacity: 0; transform: translateY(14px) scale(.985); } to { opacity: 1; transform: none; } }
.pg-msg .avatar {
  width: 38px; height: 38px; font-size: 16px;
  box-shadow: 0 6px 16px rgba(16,24,40,.16), inset 0 1px 0 rgba(255,255,255,.28);
  border: 2px solid var(--apx-surface);
}
.pg-msg.assistant .avatar { background: linear-gradient(140deg, #14b8a6, #0ea5e9); }
.pg-msg .bubble {
  border-radius: var(--apx-r) !important;
  padding: 14px 18px;
  box-shadow: var(--apx-shadow-1);
  border: 1px solid var(--apx-line);
  font-size: 14px; line-height: 1.75;
}
.pg-msg.user .bubble {
  background: linear-gradient(135deg, #eef0ff, #f4edff) !important;
  border-color: rgba(102,126,234,.20) !important;
  border-top-left-radius: 6px !important;
}
.pg-msg.assistant .bubble { border-top-right-radius: 6px !important; }
.pg-msg.user { flex-direction: row-reverse; }
.pg-msg.user > div:last-child { display: flex; flex-direction: column; align-items: flex-end; }
.pg-msg .meta {
  display: inline-block; padding: 3px 10px; border-radius: 999px;
  background: var(--apx-surface-2); color: var(--apx-muted);
  font-size: 11px; letter-spacing: .01em;
}
.pg-msg .bubble.md pre { border-radius: var(--apx-r-sm); box-shadow: inset 0 0 0 1px rgba(255,255,255,.06); }
.pg-msg .bubble.md pre::before {
  content: ''; display: block; height: 3px; width: 46px; margin: -4px 0 10px;
  border-radius: 999px; background: linear-gradient(90deg, #667eea, #764ba2);
}
.pg-msg .bubble.md blockquote { border-left-color: var(--apx-accent); background: var(--apx-surface-2); border-radius: 0 var(--apx-r-xs) var(--apx-r-xs) 0; padding: 8px 12px; }
.pg-msg .bubble.md table { border-radius: var(--apx-r-xs); overflow: hidden; }
.pg-reasoning { border-radius: var(--apx-r-sm); }
.pg-empty { padding: 68px 20px 40px; }
.pg-empty i {
  display: inline-flex; align-items: center; justify-content: center;
  width: 88px; height: 88px; font-size: 40px;
  border-radius: var(--apx-r-lg); color: #fff !important;
  background: linear-gradient(140deg, #667eea, #764ba2);
  box-shadow: 0 14px 34px rgba(102,126,234,.35);
  margin-bottom: 20px;
  -webkit-mask-image: none; mask-image: none;
}
.pg-empty .t { font-size: 19px; font-weight: 650; color: var(--apx-ink); letter-spacing: -.01em; }
.pg-empty .s { max-width: 460px; margin: 8px auto 0; line-height: 1.7; }
.apx-pg-suggest { display: flex; flex-wrap: wrap; gap: 10px; justify-content: center; margin: 26px auto 0; max-width: 620px; }
.apx-pg-suggest button {
  padding: 9px 16px; font-size: 12.5px; cursor: pointer;
  color: var(--apx-ink-2); background: var(--apx-surface);
  border: 1px solid var(--apx-line-strong); border-radius: 999px;
  box-shadow: var(--apx-shadow-1);
}
.apx-pg-suggest button:hover { color: var(--apx-accent); border-color: var(--apx-accent); transform: translateY(-2px); box-shadow: var(--apx-shadow-2); }
.pg-inputbar textarea { border-radius: var(--apx-r) !important; padding: 14px 18px; }
.pg-send { border-radius: var(--apx-r-sm); }
.pg-attach-btn { border-radius: var(--apx-r-sm); }
.pg-chip { border-radius: 999px; }
.pg-scroll-btn { box-shadow: var(--apx-shadow-2); }
.apx-msg-copy {
  margin-top: 6px; border: 1px solid var(--apx-line); background: var(--apx-surface);
  color: var(--apx-muted); font-size: 11px; padding: 3px 10px; border-radius: 999px;
  cursor: pointer; opacity: 0; transition: opacity .18s ease, color .18s ease;
}
.pg-msg:hover .apx-msg-copy { opacity: 1; }
.apx-msg-copy:hover { color: var(--apx-accent); border-color: var(--apx-accent); }

/* ---------- 9. 时段 / 节假日选择器（需求 3） ---------- */
.apx-picker-row { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; }
.apx-picker-row input[type=date], .apx-picker-row input[type=time] {
  padding: 10px 14px; font-size: 14px; min-height: 44px;
  border: 1.5px solid var(--apx-line-strong); border-radius: var(--apx-r-sm);
  background: var(--apx-field); color: var(--apx-ink); color-scheme: light;
}
html[data-theme="dark"] .apx-picker-row input[type=date],
html[data-theme="dark"] .apx-picker-row input[type=time] { color-scheme: dark; }
.sched-add-row input.sched-time[type=time] { width: 120px; min-width: 120px; }
.apx-picker-label { font-size: 12.5px; font-weight: 600; color: var(--apx-muted); white-space: nowrap; }
.apx-picker-check { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; color: var(--apx-ink-2); cursor: pointer; user-select: none; }
.apx-picker-check input { accent-color: var(--apx-accent); width: 16px; height: 16px; }
.apx-hol-chips { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 14px; min-height: 30px; }
.apx-hol-chip {
  display: inline-flex; align-items: center; gap: 8px;
  padding: 6px 8px 6px 12px; font-size: 12.5px;
  background: var(--apx-surface-2); color: var(--apx-ink-2);
  border: 1px solid var(--apx-line-strong); border-radius: 999px;
}
.apx-hol-chip b { font-weight: 600; color: var(--apx-ink); }
.apx-hol-chip .x {
  width: 18px; height: 18px; line-height: 16px; text-align: center;
  border: none; padding: 0; font: inherit; font-size: 14px;
  border-radius: 50%; cursor: pointer; color: var(--apx-muted); background: var(--apx-surface);
}
.apx-hol-chip .x:hover { color: #fff; background: #ef4444; }
.apx-hol-chip.yearly { border-color: rgba(102,126,234,.45); background: rgba(102,126,234,.09); }
.apx-hol-empty { font-size: 12.5px; color: var(--apx-muted); }
.apx-picker-details { margin-top: 12px; font-size: 12.5px; color: var(--apx-muted); }
.apx-picker-details summary { cursor: pointer; user-select: none; }
.apx-picker-details textarea { margin-top: 10px; }

/* ---------- 10. 无障碍 / 响应式 ---------- */
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { animation-duration: .01ms !important; animation-iteration-count: 1 !important;
    transition-duration: .01ms !important; scroll-behavior: auto !important; }
  .apx-tilt { transform: none !important; }
}
@media (max-width: 900px) {
  .pg-messages { padding: 20px 14px; }
  .pg-msg .bubble { max-width: 88%; }
}

/* ---------- 11. 覆盖优先级收口 ----------
   上面大量规则用 :where()（特异性 0），模板 <style> 里的同名规则会盖回来。
   这里用 html body 前缀把关键视觉属性统一收口；暗色样式源（adoptedStyleSheets）
   后置且带 !important，仍会正常接管颜色/背景，不冲突。 */
html body .card, html body .stat-card, html body .chart-card,
html body .table-card, html body .apikey-card, html body .post-card,
html body .notif-card, html body .empty-state, html body .modal-content,
html body .auth-card, html body .chart-placeholder, html body .user-dropdown {
  border-radius: var(--apx-r-lg) !important;
  border-color: var(--apx-line) !important;
  box-shadow: var(--apx-shadow-1) !important;
}
html body .btn, html body .btn-primary, html body .btn-secondary,
html body .btn-danger, html body .btn-code, html body .page-btn,
html body .recharge-btn, html body .pg-tool-btn, html body .oidc-btn,
html body .pg-send, html body .pg-attach-btn, html body .sched-add-btn {
  border-radius: var(--apx-r-sm) !important;
}
html body .btn-sm, html body .pg-newbtn { border-radius: var(--apx-r-xs) !important; }
html body .badge, html body .tier-tag, html body .tier-pill,
html body .sys-tag, html body .post-tag { border-radius: 999px !important; }
html body .navbar { background-color: rgba(255,255,255,.82) !important; }
html[data-theme="dark"] body .navbar { background-color: rgba(16,22,36,.86) !important; }
html body .balence-display { border-radius: 999px !important; }
"""

# ---------------------------------------------------------------------------
# 暗色组件级覆盖：必须进入 adoptedStyleSheets（后置 + !important）
# ---------------------------------------------------------------------------

UI_DARK_CSS = r"""
  /* ===== UI Kit 暗色覆盖（组件级，需压过上面的宽泛 !important 规则） ===== */
  html[data-theme="dark"] .apx-field > input,
  html[data-theme="dark"] .apx-field > select,
  html[data-theme="dark"] .apx-field > textarea,
  html[data-theme="dark"] .apx-otp-cell,
  html[data-theme="dark"] .apx-picker-row input[type=date],
  html[data-theme="dark"] .apx-picker-row input[type=time] {
    background: #131b2c !important;
    color: #e6ebf4 !important;
    border-color: #2a3650 !important;
  }
  html[data-theme="dark"] .apx-fl-label { color: #8a94a8 !important; }
  html[data-theme="dark"] .apx-field > input:focus ~ .apx-fl-label,
  html[data-theme="dark"] .apx-field > textarea:focus ~ .apx-fl-label { color: #a5b4fc !important; }
  html[data-theme="dark"] .apx-otp-cell.apx-filled { background: #1a2338 !important; border-color: rgba(129,150,245,.55) !important; }
  html[data-theme="dark"] .apx-pw-track { background: #2a3650 !important; }
  html[data-theme="dark"] .apx-tilt { background: #151d2e !important; box-shadow: 0 22px 60px rgba(0,0,0,.6) !important; }
  html[data-theme="dark"] .apx-tilt::after { background: radial-gradient(420px circle at var(--apx-mx,50%) var(--apx-my,50%), rgba(165,180,252,.13), transparent 62%); }
  html[data-theme="dark"] .pg-main {
    background-color: #0b0f19 !important;
    background-image:
      radial-gradient(circle at 18% 12%, rgba(102,126,234,.10), transparent 42%),
      radial-gradient(circle at 88% 78%, rgba(118,75,162,.09), transparent 45%),
      radial-gradient(rgba(180,195,230,.055) .7px, transparent .7px) !important;
  }
  html[data-theme="dark"] .pg-convs { background: linear-gradient(180deg, #101624, #0d1320) !important; }
  html[data-theme="dark"] .pg-toolbar, html[data-theme="dark"] .pg-inputbar,
  html[data-theme="dark"] .pg-syspanel { background: rgba(16,22,36,.92) !important; border-color: #232d42 !important; }
  html[data-theme="dark"] .pg-msg.user .bubble { background: linear-gradient(135deg, #232d42, #2a2c48) !important; color: #dbe3f2 !important; border-color: #34405c !important; }
  html[data-theme="dark"] .pg-msg.assistant .bubble { background: #0d1320 !important; color: #e6ebf4 !important; border-color: #232d42 !important; }
  html[data-theme="dark"] .pg-msg.error .bubble { background: #2a1418 !important; color: #ff9aa8 !important; border-color: #4a222c !important; }
  html[data-theme="dark"] .pg-msg .meta { background: #1b2434 !important; color: #8a94a8 !important; }
  html[data-theme="dark"] .pg-empty .t, html[data-theme="dark"] .apx-hol-chip b { color: #e6ebf4 !important; }
  html[data-theme="dark"] .apx-pg-suggest button,
  html[data-theme="dark"] .apx-msg-copy,
  html[data-theme="dark"] .apx-hol-chip { background: #1b2434 !important; color: #c2cbdc !important; border-color: #2a3650 !important; }
  html[data-theme="dark"] .apx-hol-chip .x { background: #101624 !important; color: #8a94a8 !important; }
  html[data-theme="dark"] .apx-hol-chip.yearly { background: rgba(102,126,234,.18) !important; border-color: rgba(129,150,245,.5) !important; }
  html[data-theme="dark"] ::-webkit-scrollbar-thumb { background: #2a3650 !important; }
"""

# ---------------------------------------------------------------------------
# 全局行为脚本
# ---------------------------------------------------------------------------

UI_JS = r"""
<script>
(function () {
  'use strict';
  if (window.__apxUIKitInstalled) return;
  window.__apxUIKitInstalled = true;

  var T = function (k, fb) {
    try { return window.apxT ? window.apxT(k, fb) : fb; } catch (e) { return fb; }
  };
  var reduceMotion = false;
  try { reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches; } catch (e) {}

  /* =====================================================================
     1. 浮动标签：包一层 .apx-field，纯 CSS 靠 :placeholder-shown 切换
     ===================================================================== */
  var FIELD_SKIP = ':is([data-apx-skip],[type=hidden],[type=checkbox],[type=radio],' +
                   '[type=submit],[type=button],[type=reset],[type=file],[type=range],' +
                   '[type=color],[type=image],[data-apx-otp-source],.apx-otp-cell,' +
                   '.num,.bp-in,.bp-out,.sched-time,.table-search,.recharge-input,' +
                   '.pg-toolbar select,#pgInput,#pgModel,#pgEffort,.apx-hol-date)';

  function findLabel(el) {
    var lab = null;
    if (el.id) {
      try { lab = document.querySelector('label[for="' + el.id.replace(/["\\]/g, '\\$&') + '"]'); } catch (e) {}
    }
    if (!lab) {
      // 向上找 .form-group / .modal-field 容器（支持 .input-group 等中间层），
      // 否则「邮箱 + 获取验证码」这类组合输入会找不到自己的标签。
      var node = el.parentElement;
      for (var i = 0; node && i < 3; i++, node = node.parentElement) {
        if (node.classList && (node.classList.contains('form-group') ||
                               node.classList.contains('modal-field'))) {
          var cand = node.querySelector(':scope > label');
          if (cand && !cand.querySelector('input')) { lab = cand; break; }
        }
      }
    }
    if (!lab && el.previousElementSibling && el.previousElementSibling.tagName === 'LABEL') {
      lab = el.previousElementSibling;
    }
    return lab;
  }

  function floatLabel(el) {
    if (!el || el.dataset.apxField === '1') return;
    if (el.closest('.apx-field') || el.closest('.apx-otp')) return;
    try { if (el.matches(FIELD_SKIP)) return; } catch (e) { return; }
    if (el.tagName === 'INPUT' && el.type === 'password' && el.closest('.pg-wrap')) return;
    // 无任何可用标签文本且无 placeholder：不动它（多为表格内联编辑框）
    var lab = findLabel(el);
    var text = lab ? (lab.textContent || '').trim() : (el.getAttribute('placeholder') || '').trim();
    if (!text) text = (el.getAttribute('title') || '').trim();
    if (!text) return;
    if (lab && lab.closest('.form-checkbox')) return;
    el.dataset.apxField = '1';
    if (lab) lab.classList.add('apx-field-hidden-label');
    // 原 placeholder 一律清成单个空格：既让 :placeholder-shown 生效，
    // 又避免浮动标签与原生 placeholder 叠在同一行显示两次。
    el.setAttribute('placeholder', ' ');
    var wrap = document.createElement('div');
    wrap.className = 'apx-field';
    if (el.tagName === 'SELECT' || el.type === 'date' || el.type === 'time' ||
        el.type === 'datetime-local' || el.type === 'month') {
      wrap.classList.add('apx-field--always');
    }
    if (el.tagName === 'TEXTAREA') wrap.classList.add('apx-field--area');
    try { el.parentNode.insertBefore(wrap, el); } catch (e) { return; }
    wrap.appendChild(el);
    var fl = document.createElement('label');
    fl.className = 'apx-fl-label';
    fl.textContent = text.replace(/\s*\*\s*$/, '');
    wrap.appendChild(fl);
  }

  /* =====================================================================
     2. 块式验证码：保留原 input 作为数据载体；支持一次粘贴/填充多位
     ===================================================================== */
  function buildOtp(src) {
    if (!src || src.dataset.apxOtpSource === '1') return;
    var len = parseInt(src.getAttribute('maxlength'), 10);
    if (!len || len < 4 || len > 8) return;
    if (!/code/i.test(src.id || '')) return;
    if (/redeem/i.test(src.id || '')) return;
    src.dataset.apxOtpSource = '1';
    src.classList.add('apx-otp-source');
    // 注册页把验证码塞在两列栅格里：六个格子会撑破半列，必须让整组跨满一行
    var grp = src.closest ? src.closest('.form-group, .modal-field') : null;
    if (grp && grp.parentElement &&
        /form-row|form-grid/.test(String(grp.parentElement.className || ''))) {
      grp.classList.add('apx-otp-full');
    }
    var box = document.createElement('div');
    box.className = 'apx-otp';
    box.setAttribute('role', 'group');
    var cells = [];
    for (var i = 0; i < len; i++) {
      var c = document.createElement('input');
      c.type = 'text';
      c.className = 'apx-otp-cell';
      c.inputMode = /totp|2fa|factor/i.test(src.id || '') ? 'numeric' : 'numeric';
      c.maxLength = 1;
      c.autocomplete = i === 0 ? 'one-time-code' : 'off';
      c.setAttribute('aria-label', T('js.ui.otp_digit', '第') + ' ' + (i + 1) + ' ' + T('js.ui.otp_unit', '位'));
      c.dataset.apxSkip = '1';
      box.appendChild(c);
      cells.push(c);
    }
    try { src.parentNode.insertBefore(box, src.nextSibling); } catch (e) { return; }
    var hint = document.createElement('div');
    hint.className = 'apx-otp-hint';
    hint.textContent = T('js.ui.otp_hint', '可直接粘贴完整验证码，自动分格填入');
    try { box.parentNode.insertBefore(hint, box.nextSibling); } catch (e) {}

    var syncing = false;
    function sync() {
      var v = cells.map(function (c) { return c.value; }).join('');
      if (src.value === v) return;
      syncing = true;
      src.value = v;
      try { src.dispatchEvent(new Event('input', { bubbles: true })); } catch (e) {}
      syncing = false;
      cells.forEach(function (c) { c.classList.toggle('apx-filled', !!c.value); });
      if (v.length === len && src.form) {
        // 不自动提交：避免用户还没确认内容就被提交
      }
    }
    function distribute(str, start) {
      var clean = String(str).replace(/[^0-9a-zA-Z]/g, '');
      if (!clean) return 0;
      if (clean.length >= len) start = 0;          // 完整验证码一律从第一格开始
      var n = 0;
      for (var j = 0; j < clean.length && start + j < len; j++) {
        cells[start + j].value = clean.charAt(j);
        n++;
      }
      sync();
      var focusIdx = Math.min(start + n, len - 1);
      try { cells[focusIdx].focus(); cells[focusIdx].select(); } catch (e) {}
      return n;
    }
    box.addEventListener('paste', function (e) {
      var txt = '';
      try { txt = (e.clipboardData || window.clipboardData).getData('text') || ''; } catch (err) {}
      if (!txt.replace(/[^0-9a-zA-Z]/g, '')) return;
      e.preventDefault();
      var idx = cells.indexOf(document.activeElement);
      if (idx < 0) idx = 0;
      distribute(txt, idx);
    });
    box.addEventListener('input', function (e) {
      var c = e.target;
      if (!c.classList || !c.classList.contains('apx-otp-cell')) return;
      var raw = c.value;
      if (raw.length > 1) {                        // 移动端/自动填充一次性塞入多位
        var idx = cells.indexOf(c);
        c.value = '';
        distribute(raw, idx);
        return;
      }
      c.value = raw.replace(/[^0-9a-zA-Z]/g, '').slice(-1);
      sync();
      if (c.value) {
        var next = cells[cells.indexOf(c) + 1];
        if (next) { try { next.focus(); next.select(); } catch (err) {} }
      }
    });
    box.addEventListener('keydown', function (e) {
      var c = e.target;
      var idx = cells.indexOf(c);
      if (idx < 0) return;
      if (e.key === 'Backspace') {
        if (!c.value && idx > 0) { e.preventDefault(); cells[idx - 1].value = ''; sync(); cells[idx - 1].focus(); }
      } else if (e.key === 'ArrowLeft' && idx > 0) { e.preventDefault(); cells[idx - 1].focus(); }
      else if (e.key === 'ArrowRight' && idx < len - 1) { e.preventDefault(); cells[idx + 1].focus(); }
      else if (e.key === 'Enter' && src.form) { e.preventDefault(); try { src.form.requestSubmit(); } catch (err) {} }
    });
    box.addEventListener('focusin', function (e) { if (e.target.select) { try { e.target.select(); } catch (err) {} } });
    // 页面脚本若直接给原 input 赋值（回填/重置），同步到格子
    src.addEventListener('input', function () {
      if (syncing) return;
      var v = (src.value || '').replace(/[^0-9a-zA-Z]/g, '').slice(0, len);
      for (var k = 0; k < len; k++) cells[k].value = v.charAt(k) || '';
      cells.forEach(function (c) { c.classList.toggle('apx-filled', !!c.value); });
    });
    box.addEventListener('dragover', function (e) { e.preventDefault(); });
  }

  /* =====================================================================
     3. 密码强度进度条
     ===================================================================== */
  function pwScore(v) {
    if (!v) return -1;
    var s = 0;
    if (v.length >= 6) s++;
    if (v.length >= 10) s++;
    if (v.length >= 14) s++;
    if (/[a-z]/.test(v) && /[A-Z]/.test(v)) s++;
    if (/\d/.test(v)) s++;
    if (/[^A-Za-z0-9]/.test(v)) s++;
    if (/(.)\1{2,}/.test(v)) s -= 2;
    if (/^(?:123456|12345678|password|qwerty|admin123|111111|000000|abc123|iloveyou)/i.test(v)) return 0;
    if (/^(?:[0-9]+|[a-z]+|[A-Z]+)$/.test(v)) s = Math.min(s, 1);
    return Math.max(0, Math.min(4, Math.round(s * 4 / 6)));
  }
  var PW_LABEL = [
    T('js.ui.pw_0', '未输入'), T('js.ui.pw_1', '很弱'), T('js.ui.pw_2', '一般'),
    T('js.ui.pw_3', '良好'), T('js.ui.pw_4', '很强')
  ];
  var PW_TIP = [
    T('js.ui.pw_tip0', '建议 10 位以上，混合大小写、数字与符号'),
    T('js.ui.pw_tip1', '再加长一些，并加入不同类型字符'),
    T('js.ui.pw_tip2', '加入大写字母或符号会更安全'),
    T('js.ui.pw_tip3', '再增加长度即可达到很强'),
    T('js.ui.pw_tip4', '密码强度足够')
  ];
  function buildStrength(el) {
    if (!el || el.dataset.apxPw === '1') return;
    var id = el.id || '';
    var auto = el.getAttribute('autocomplete') || '';
    if (!/^(regPassword|newPassword|password|regPwd|pwd)$/i.test(id) && auto !== 'new-password') return;
    if (/confirm|again|repeat|old|current|token|smtp|nap|redpacket|transfer|key|2$/i.test(id)) return;
    if (el.closest('.form-group') && el.closest('.form-group').querySelector('.password-strength')) return;
    if (el.closest('.pg-wrap')) return;
    el.dataset.apxPw = '1';
    var box = document.createElement('div');
    box.className = 'apx-pw';
    box.dataset.level = '0';
    box.innerHTML = '<div class="apx-pw-track"><div class="apx-pw-fill"></div></div>' +
                    '<div class="apx-pw-meta"><span class="apx-pw-label"></span><span class="apx-pw-tip"></span></div>';
    var anchor = el.closest('.apx-field') || el;
    try { anchor.parentNode.insertBefore(box, anchor.nextSibling); } catch (e) { return; }
    var fill = box.querySelector('.apx-pw-fill');
    var lab = box.querySelector('.apx-pw-label');
    var tip = box.querySelector('.apx-pw-tip');
    function render() {
      var s = pwScore(el.value || '');
      var lv = s < 0 ? 0 : s;
      box.dataset.level = String(lv);
      fill.style.width = (s < 0 ? 0 : (lv + 1) * 25) + '%';
      lab.textContent = (s < 0 ? '' : T('js.ui.pw_prefix', '强度') + ' · ') + PW_LABEL[lv];
      tip.textContent = s < 0 ? PW_TIP[0] : PW_TIP[lv];
    }
    el.addEventListener('input', render);
    el.addEventListener('change', render);
    render();
  }

  /* =====================================================================
     4. 登录 / 注册卡片 3D 倾斜
     ===================================================================== */
  function initTilt() {
    if (reduceMotion) return;
    try { if (!window.matchMedia('(pointer: fine)').matches) return; } catch (e) {}
    var cards = document.querySelectorAll('.auth-card');
    Array.prototype.forEach.call(cards, function (card) {
      if (card.dataset.apxTilt === '1') return;
      card.dataset.apxTilt = '1';
      var stage = card.closest('.auth-container') || card.parentElement;
      if (!stage) return;
      stage.classList.add('apx-tilt-stage');
      card.classList.add('apx-tilt');
      var raf = 0, pending = null;
      function apply() {
        raf = 0;
        if (!pending) return;
        // 用未旋转的 stage 计算相对位置，避免 card 自身的 transform 反过来影响 rect 导致抖动
        var r = stage.getBoundingClientRect();
        var px = (pending.x - r.left) / r.width;
        var py = (pending.y - r.top) / r.height;
        var rx = (0.5 - py) * 9;
        var ry = (px - 0.5) * 11;
        card.style.transform = 'rotateX(' + rx.toFixed(2) + 'deg) rotateY(' + ry.toFixed(2) + 'deg) scale(1.012)';
        card.style.setProperty('--apx-mx', (px * 100).toFixed(1) + '%');
        card.style.setProperty('--apx-my', (py * 100).toFixed(1) + '%');
        card.style.boxShadow = (ry > 0 ? -1 : 1) * 14 + 'px ' + (rx > 0 ? 26 : 20) + 'px 54px rgba(16,24,40,.18)';
      }
      stage.addEventListener('pointermove', function (e) {
        if (e.pointerType === 'touch') return;
        pending = { x: e.clientX, y: e.clientY };
        if (!raf) raf = requestAnimationFrame(apply);
      }, { passive: true });
      stage.addEventListener('pointerenter', function () { card.classList.add('apx-tilt-on'); }, { passive: true });
      stage.addEventListener('pointerleave', function () {
        pending = null;
        if (raf) { cancelAnimationFrame(raf); raf = 0; }
        card.classList.remove('apx-tilt-on');
        card.style.transform = '';
        card.style.boxShadow = '';
      }, { passive: true });
    });
  }

  /* =====================================================================
     5. 数字滚动（由快到慢，easeOutQuint）
     ===================================================================== */
  var NUM_SEL = '.balence-amount, .stat-value, [data-apx-count], #balanceAmount, .balance-value';
  var writing = new WeakSet();
  function parseNum(txt) {
    var s = String(txt == null ? '' : txt);
    var m = s.match(/(-?[\d][\d,]*(?:\.\d+)?)/);
    if (!m) return null;
    var raw = m[1];
    var value = parseFloat(raw.replace(/,/g, ''));
    if (!isFinite(value)) return null;
    var dot = raw.indexOf('.');
    return {
      value: value,
      prefix: s.slice(0, m.index),
      suffix: s.slice(m.index + raw.length),
      decimals: dot >= 0 ? raw.length - dot - 1 : 0,
      comma: raw.indexOf(',') >= 0
    };
  }
  function fmt(v, p) {
    var s = Math.abs(v).toFixed(p.decimals);
    if (p.comma) {
      var parts = s.split('.');
      parts[0] = parts[0].replace(/\B(?=(\d{3})+(?!\d))/g, ',');
      s = parts.join('.');
    }
    return (v < 0 ? '-' : '') + s;
  }
  function write(el, p, v) {
    writing.add(el);
    el.textContent = p.prefix + fmt(v, p) + p.suffix;
    setTimeout(function () { writing.delete(el); }, 0);
  }
  function animateNumber(el, txt, fromCurrent) {
    var p = parseNum(txt);
    if (!p) return;
    if (el.__apxAnim) cancelAnimationFrame(el.__apxAnim);
    var from = 0;
    if (fromCurrent && el.__apxLast != null) from = el.__apxLast;
    if (Math.abs(p.value - from) < 0.000001) { write(el, p, p.value); el.__apxLast = p.value; el.__apxSeen = true; return; }
    el.__apxSeen = true;
    el.classList.add('apx-counting');
    if (reduceMotion) { write(el, p, p.value); el.__apxLast = p.value; return; }
    var dur = 1150, t0 = 0;
    // 每次动画一个 token：旧动画的兜底定时器不能把新值覆盖回去
    var token = (el.__apxToken || 0) + 1;
    el.__apxToken = token;
    // 兜底：后台标签 / 无头环境里 rAF 可能完全不推进，不能让余额永远停在 0
    var guard = setTimeout(function () {
      if (el.__apxToken !== token || !el.__apxAnim) return;
      cancelAnimationFrame(el.__apxAnim);
      el.__apxAnim = 0;
      write(el, p, p.value);
      el.__apxLast = p.value;
    }, dur + 500);
    function step(ts) {
      if (el.__apxToken !== token) return;
      if (!t0) t0 = ts;
      var t = Math.min(1, (ts - t0) / dur);
      var e = 1 - Math.pow(1 - t, 5);           // 由快到慢
      var v = from + (p.value - from) * e;
      if (t >= 1) v = p.value;
      write(el, p, v);
      if (t < 1) el.__apxAnim = requestAnimationFrame(step);
      else { el.__apxAnim = 0; clearTimeout(guard); el.__apxLast = p.value; }
    }
    el.__apxAnim = requestAnimationFrame(step);
  }
  function initCounters() {
    var els = Array.prototype.slice.call(document.querySelectorAll(NUM_SEL));
    if (!els.length) return;
    function start(el) { if (el.__apxSeen) return; animateNumber(el, el.textContent, false); }
    if ('IntersectionObserver' in window) {
      var io = new IntersectionObserver(function (entries) {
        entries.forEach(function (en) {
          if (en.isIntersecting) { start(en.target); io.unobserve(en.target); }
        });
      }, { threshold: 0.01 });
      els.forEach(function (el) { el.__apxCountTracked = true; io.observe(el); });
      window.__apxCountIO = io;
    } else {
      els.forEach(start);
    }
  }
  function onCounterMutation(muts) {
    var seen = [];
    muts.forEach(function (m) {
      var node = m.target && m.target.nodeType === 3 ? m.target.parentElement : m.target;
      if (!node || !node.closest) return;
      var el = node.matches && node.matches(NUM_SEL) ? node : node.closest(NUM_SEL);
      if (!el || writing.has(el) || seen.indexOf(el) >= 0) return;
      seen.push(el);
      if (el.__apxSeen) animateNumber(el, el.textContent, true);
      else if (window.__apxCountIO) window.__apxCountIO.observe(el);
      else animateNumber(el, el.textContent, false);
    });
  }

  /* =====================================================================
     6. 对话页增强：空状态示例、消息入场、复制按钮
     ===================================================================== */
  function initPlayground() {
    var empty = document.getElementById('pgEmpty');
    if (empty && !empty.dataset.apxDone) {
      empty.dataset.apxDone = '1';
      var samples = [
        T('js.ui.pg_sample1', '用一句话解释什么是 LLM 网关'),
        T('js.ui.pg_sample2', '帮我写一个 Python 快速排序'),
        T('js.ui.pg_sample3', '对比 REST 和 GraphQL 的取舍')
      ];
      var box = document.createElement('div');
      box.className = 'apx-pg-suggest';
      samples.forEach(function (s) {
        var b = document.createElement('button');
        b.type = 'button';
        b.textContent = s;
        b.addEventListener('click', function () {
          var ta = document.getElementById('pgInput');
          if (!ta) return;
          ta.value = s;
          ta.focus();
          try { ta.dispatchEvent(new Event('input', { bubbles: true })); } catch (e) {}
        });
        box.appendChild(b);
      });
      empty.appendChild(box);
    }
    var msgBox = document.getElementById('pgMessages');
    if (msgBox && !msgBox.dataset.apxDone) {
      msgBox.dataset.apxDone = '1';
      var mo = new MutationObserver(function (muts) {
        muts.forEach(function (m) {
          Array.prototype.forEach.call(m.addedNodes || [], function (n) {
            if (!n || n.nodeType !== 1) return;
            var targets = n.matches && n.matches('.pg-msg') ? [n] : (n.querySelectorAll ? n.querySelectorAll('.pg-msg') : []);
            Array.prototype.forEach.call(targets, function (msg) {
              if (reduceMotion) return;
              msg.classList.add('apx-in');
              if (msg.querySelector('.apx-msg-copy')) return;
              var col = msg.children[1];
              if (!col) return;
              var btn = document.createElement('button');
              btn.type = 'button';
              btn.className = 'apx-msg-copy';
              btn.textContent = T('js.ui.pg_copy', '复制');
              btn.addEventListener('click', function () {
                var bub = msg.querySelector('.bubble');
                var text = bub ? (bub.innerText || bub.textContent || '') : '';
                try {
                  if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text);
                  else { var ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove(); }
                  btn.textContent = T('js.ui.pg_copied', '已复制');
                  setTimeout(function () { btn.textContent = T('js.ui.pg_copy', '复制'); }, 1600);
                } catch (e) {}
              });
              col.appendChild(btn);
            });
          });
        });
      });
      mo.observe(msgBox, { childList: true, subtree: false });
    }
  }

  /* =====================================================================
     7. 增强调度：首次全量 + 动态节点增量（模态框 / 异步渲染）
     ===================================================================== */
  function enhance(root) {
    var scope = root || document;
    var nodes;
    try {
      nodes = scope.querySelectorAll('input:not([data-apx-otp-source]), select, textarea');
    } catch (e) { return; }
    Array.prototype.forEach.call(nodes, function (el) {
      if (el.dataset.apxOtpSource === '1') return;
      if (/code/i.test(el.id || '') && el.getAttribute('maxlength') === '6' && !/redeem/i.test(el.id || '')) {
        buildOtp(el);
        return;
      }
      floatLabel(el);
      if (el.type === 'password') buildStrength(el);
    });
  }
  function enhanceCount(root) {
    var scope = root || document;
    var els = scope.querySelectorAll ? scope.querySelectorAll(NUM_SEL) : [];
    Array.prototype.forEach.call(els, function (el) {
      if (el.__apxCountTracked || window.__apxCountIO) { if (window.__apxCountIO) window.__apxCountIO.observe(el); return; }
      el.__apxCountTracked = true;
      animateNumber(el, el.textContent, false);
    });
  }

  var pendingRoots = [], debounce = 0;
  function scheduleEnhance(nodes) {
    pendingRoots = pendingRoots.concat(nodes);
    if (debounce) return;
    debounce = setTimeout(function () {
      debounce = 0;
      var batch = pendingRoots; pendingRoots = [];
      // 只处理真正包含表单控件/计数元素的子树，避免高频无意义扫描
      batch.forEach(function (n) {
        if (!n || n.nodeType !== 1 || !n.isConnected) return;
        enhance(n);
        enhanceCount(n);
      });
    }, 120);
  }

  function boot() {
    enhance(document);
    initTilt();
    initCounters();
    initPlayground();
    if (!document.body) return;
    var obs = new MutationObserver(function (muts) {
      var counterMuts = [], roots = [];
      muts.forEach(function (m) {
        if (m.type === 'characterData') counterMuts.push(m);
        if (m.type === 'childList' && m.addedNodes && m.addedNodes.length) {
          Array.prototype.forEach.call(m.addedNodes, function (n) {
            if (n && n.nodeType === 1) roots.push(n);
          });
          counterMuts.push(m);
        }
      });
      if (counterMuts.length) onCounterMutation(counterMuts);
      if (roots.length) scheduleEnhance(roots);
    });
    obs.observe(document.body, { childList: true, subtree: true, characterData: true });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
</script>
"""


# ============================================================================
# 挂载点（MOUNT_PATH）运行时兜底
#
# mount_path.MountPathMiddleware 在 HTML 文本层给站内绝对路径补前缀，
# 但它只能改「写死在源码里的字符串字面量」：模板字符串里的拼接、运行时
# 拼出来的 URL、以及注入脚本自身都绕不过去。这里再补一层运行时常量 +
# fetch / XHR / 链接 / 表单的统一前缀处理，两层叠加就不会漏。
#
# 前缀由 security_middleware 在注入时替换 __APX_MOUNT_PREFIX__。
# ============================================================================

UI_BASE_JS = r"""
<script>
(function () {
  'use strict';
  var B = __APX_MOUNT_PREFIX__;
  window.APX_BASE = B || '';

  function abs(u) {
    if (!B || typeof u !== 'string' || !u) return u;
    if (u.charAt(0) !== '/') return u;            // 相对路径 / 绝对 URL 不处理
    if (u.charAt(1) === '/') return u;            // 协议相对
    if (u === B || u.indexOf(B + '/') === 0) return u;   // 已有前缀，幂等
    return B + u;
  }
  window.apxUrl = abs;
  window.apxNav = function (u) { window.location.href = abs(u); };

  // fetch：字符串 URL 与 Request 对象都补前缀
  try {
    var of = window.fetch;
    if (of) {
      window.fetch = function (input, init) {
        try {
          if (typeof input === 'string') input = abs(input);
          else if (input && typeof Request !== 'undefined' && input instanceof Request) {
            var nu = abs(input.url);
            if (nu !== input.url) input = new Request(nu, input);
          }
        } catch (e) {}
        return of.call(this, input, init);
      };
    }
  } catch (e) {}

  // XMLHttpRequest
  try {
    var ox = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function (method, url) {
      try { arguments[1] = abs(url); } catch (e) {}
      return ox.apply(this, arguments);
    };
  } catch (e) {}

  // 链接与表单：捕获阶段改写，不依赖文本替换
  try {
    document.addEventListener('click', function (e) {
      var t = e.target;
      var a = (t && t.closest) ? t.closest('a[href]') : null;
      if (!a) return;
      var h = a.getAttribute('href');
      var n = abs(h);
      if (n !== h) a.setAttribute('href', n);
    }, true);
    document.addEventListener('submit', function (e) {
      var f = e.target;
      if (!f || !f.getAttribute) return;
      var act = f.getAttribute('action');
      if (!act) return;
      var n = abs(act);
      if (n !== act) f.setAttribute('action', n);
    }, true);
  } catch (e) {}

  // 兜底：EventSource / WebSocket 的站内路径同样补前缀
  try {
    var OE = window.EventSource;
    if (OE && B) {
      window.EventSource = function (u, o) { return new OE(abs(u), o); };
      window.EventSource.prototype = OE.prototype;
    }
  } catch (e) {}
})();
</script>
"""


# ============================================================================
# 敏感操作二次验证（step-up）弹窗
#
# 历史上转账 / 红包 / 注销账号只认「登录密码」，于是：
#   * 登录密码泄露 = 资金口令泄露；
#   * 启用通行密钥 / 动态验证码的用户在白名单里也派不上用场；
#   * OIDC 自动建号的用户拿到的是随机密码，根本没法确认。
#
# 这里提供全站统一的弹窗：支付密码 / 动态验证码 / 通行密钥 三选一，
# 页面只需换成 apxStepUpFetch()，遇到 428 自动弹窗并重试一次。
# ============================================================================

UI_STEPUP_CSS = r"""
/* ---------- 敏感操作二次验证弹窗 ---------- */
.apx-su-mask {
  position: fixed; inset: 0; z-index: 2147483000;
  display: flex; align-items: center; justify-content: center;
  padding: 20px; background: rgba(10, 14, 22, .5);
  -webkit-backdrop-filter: blur(6px); backdrop-filter: blur(6px);
  opacity: 0; transition: opacity .2s var(--apx-ease, ease);
}
.apx-su-mask.apx-su-in { opacity: 1; }
.apx-su-card {
  width: 100%; max-width: 420px; padding: 24px 24px 20px;
  background: var(--apx-surface, #fff); color: var(--apx-ink, #151a26);
  border: 1px solid var(--apx-line, rgba(17,24,39,.085));
  border-radius: var(--apx-r-lg, 26px);
  box-shadow: var(--apx-shadow-2, 0 18px 48px rgba(16,24,40,.13));
  transform: translateY(10px) scale(.985); opacity: 0;
  transition: transform .22s var(--apx-ease, ease), opacity .22s var(--apx-ease, ease);
}
.apx-su-mask.apx-su-in .apx-su-card { transform: none; opacity: 1; }
.apx-su-head { display: flex; align-items: flex-start; gap: 12px; }
.apx-su-icon {
  flex: none; width: 38px; height: 38px; border-radius: 12px;
  display: grid; place-items: center; color: #fff;
  background: linear-gradient(135deg, var(--apx-accent, #667eea), var(--apx-accent-2, #764ba2));
}
.apx-su-title { font-size: 16px; font-weight: 650; letter-spacing: -.01em; }
.apx-su-sub { margin-top: 4px; font-size: 13px; line-height: 1.5; color: var(--apx-muted, #8b93a5); }
.apx-su-tabs { display: flex; gap: 6px; margin: 16px 0 14px; padding: 4px;
  background: var(--apx-surface-2, #f7f8fc); border-radius: 14px; }
.apx-su-tab {
  flex: 1; padding: 8px 6px; border: 0; border-radius: 10px; cursor: pointer;
  font-size: 12.5px; font-weight: 600; color: var(--apx-ink-2, #4b5563);
  background: transparent; transition: background .18s, color .18s;
}
.apx-su-tab[aria-selected="true"] {
  background: var(--apx-surface, #fff); color: var(--apx-ink, #151a26);
  box-shadow: 0 1px 3px rgba(16,24,40,.1);
}
.apx-su-pane { display: none; }
.apx-su-pane.apx-su-active { display: block; }
.apx-su-input {
  width: 100%; padding: 12px 14px; font-size: 15px; font-family: inherit;
  color: var(--apx-ink, #151a26); background: var(--apx-field, #fafbfe);
  border: 1px solid var(--apx-line-strong, rgba(17,24,39,.14)); border-radius: 12px;
  letter-spacing: .18em; transition: border-color .18s, box-shadow .18s;
}
.apx-su-input:focus { outline: 0; border-color: var(--apx-accent, #667eea);
  box-shadow: 0 0 0 3px var(--apx-glow, rgba(102,126,234,.16)); }
.apx-su-hint { margin-top: 8px; font-size: 12px; color: var(--apx-muted, #8b93a5); }
.apx-su-err { margin-top: 10px; font-size: 12.5px; color: #d64545; min-height: 16px; }
.apx-su-actions { display: flex; gap: 10px; margin-top: 18px; }
.apx-su-btn {
  flex: 1; padding: 11px 14px; border-radius: 12px; border: 1px solid transparent;
  font-size: 13.5px; font-weight: 600; cursor: pointer;
  transition: transform .12s, box-shadow .18s, background .18s;
}
.apx-su-btn:active { transform: scale(.985); }
.apx-su-btn-primary { color: #fff;
  background: linear-gradient(135deg, var(--apx-accent, #667eea), var(--apx-accent-2, #764ba2));
  box-shadow: 0 8px 20px var(--apx-glow, rgba(102,126,234,.16)); }
.apx-su-btn-ghost { color: var(--apx-ink-2, #4b5563);
  background: var(--apx-surface-2, #f7f8fc);
  border-color: var(--apx-line, rgba(17,24,39,.085)); }
.apx-su-btn[disabled] { opacity: .6; cursor: not-allowed; }
.apx-su-pk {
  width: 100%; padding: 14px; border-radius: 14px; cursor: pointer;
  border: 1px dashed var(--apx-line-strong, rgba(17,24,39,.14));
  background: var(--apx-surface-2, #f7f8fc); color: var(--apx-ink, #151a26);
  font-size: 13.5px; font-weight: 600;
}
.apx-su-pk:hover { border-color: var(--apx-accent, #667eea); }
"""


UI_STEPUP_JS = r"""
<script>
(function () {
  'use strict';
  if (window.__apxStepUpInstalled) return;
  window.__apxStepUpInstalled = true;

  var T = function (k, fb) {
    try { return window.apxT ? window.apxT(k, fb) : fb; } catch (e) { return fb; }
  };

  function b64uToBuf(s) {
    s = String(s || '').replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var bin = atob(s), buf = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
    return buf.buffer;
  }
  function bufToB64u(buf) {
    var bytes = new Uint8Array(buf), bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function pkSupported() {
    return !!(window.PublicKeyCredential && navigator.credentials && navigator.credentials.get);
  }

  /* 拉取当前账号可用的二次验证因子 */
  function fetchSignals() {
    return fetch('/api/user/pay-password', { headers: { 'Accept': 'application/json' } })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) { return (d && d.signals) ? d.signals : {}; })
      .catch(function () { return {}; });
  }

  function el(tag, cls, txt) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (txt != null) n.textContent = txt;
    return n;
  }

  function passkeyAssert() {
    return fetch('/api/user/stepup/passkey/options', { method: 'POST' })
      .then(function (r) {
        if (r.status === 404) throw new Error(T('js.passkey_no_cred', '当前账号未绑定通行密钥'));
        if (!r.ok) throw new Error(T('js.passkey_start_fail', '无法开始通行密钥验证'));
        return r.json();
      })
      .then(function (d) {
        var o = d.options || {};
        return navigator.credentials.get({
          publicKey: {
            challenge: b64uToBuf(o.challenge),
            rpId: o.rpId,
            allowCredentials: (o.allowCredentials || []).map(function (c) {
              return { id: b64uToBuf(c.id), type: c.type || 'public-key',
                       transports: c.transports || [] };
            }),
            timeout: o.timeout || 60000,
            userVerification: o.userVerification || 'required'
          }
        });
      })
      .then(function (cred) {
        var r = cred.response;
        return {
          id: cred.id, rawId: bufToB64u(cred.rawId), type: cred.type,
          response: {
            clientDataJSON: bufToB64u(r.clientDataJSON),
            authenticatorData: bufToB64u(r.authenticatorData),
            signature: bufToB64u(r.signature),
            userHandle: r.userHandle ? bufToB64u(r.userHandle) : null
          }
        };
      });
  }

  /**
   * 弹出二次验证窗口。返回 Promise：
   *   成功 -> {pay_password} | {totp_code} | {passkey}
   *   取消 / 未设置 -> null
   */
  window.apxStepUp = function (opts) {
    opts = opts || {};
    return new Promise(function (resolve) {
      var goSetup = function () {
        resolve(null);
        try { window.location.href = '/settings#pay-password'; } catch (e) {}
      };

      var build = function (signals) {
        if (!signals.has_pay_password && !signals.can_totp && !signals.can_passkey) {
          var m0 = el('div', 'apx-su-mask');
          var c0 = el('div', 'apx-su-card');
          var h0 = el('div', 'apx-su-head');
          var i0 = el('div', 'apx-su-icon');
          i0.innerHTML = '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>';
          var t0 = el('div', '');
          t0.appendChild(el('div', 'apx-su-title', T('js.su_need_setup_title', '需要先设置支付密码')));
          t0.appendChild(el('div', 'apx-su-sub', T('js.su_need_setup_sub',
            '支付密码是独立于登录密码的资金口令，用于转账、发红包、注销账号等敏感操作。')));
          h0.appendChild(i0); h0.appendChild(t0);
          c0.appendChild(h0);
          var act0 = el('div', 'apx-su-actions');
          var b0 = el('button', 'apx-su-btn apx-su-btn-primary', T('js.su_go_setup', '去设置'));
          b0.addEventListener('click', goSetup);
          var b1 = el('button', 'apx-su-btn apx-su-btn-ghost', T('js.su_cancel', '取消'));
          b1.addEventListener('click', function () { close(); resolve(null); });
          act0.appendChild(b1); act0.appendChild(b0);
          c0.appendChild(act0);
          m0.appendChild(c0);
          document.body.appendChild(m0);
          requestAnimationFrame(function () { m0.classList.add('apx-su-in'); });
          return;
        }

        var tabs = [];
        if (signals.has_pay_password) tabs.push('pay');
        if (signals.can_totp) tabs.push('totp');
        if (signals.can_passkey && pkSupported()) tabs.push('pk');
        if (!tabs.length) tabs.push('pay');

        var mask = el('div', 'apx-su-mask');
        var card = el('div', 'apx-su-card');

        var head = el('div', 'apx-su-head');
        var icon = el('div', 'apx-su-icon');
        icon.innerHTML = '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3l7 4v5c0 4.4-2.9 8.3-7 9-4.1-.7-7-4.6-7-9V7z"/><path d="M9 12l2 2 4-4"/></svg>';
        var headText = el('div', '');
        headText.appendChild(el('div', 'apx-su-title', opts.title || T('js.su_title', '确认操作')));
        headText.appendChild(el('div', 'apx-su-sub', opts.message || T('js.su_sub_default',
          '这一步用于确认是本人操作，请选择一种方式完成验证。')));
        head.appendChild(icon); head.appendChild(headText);
        card.appendChild(head);

        var tabBar = null;
        if (tabs.length > 1) {
          tabBar = el('div', 'apx-su-tabs');
          tabBar.setAttribute('role', 'tablist');
        }

        var panes = {};
        var err = el('div', 'apx-su-err');

        function makePayPane() {
          var p = el('div', 'apx-su-pane');
          var inp = el('input', 'apx-su-input');
          inp.type = 'password';
          inp.autocomplete = 'off';
          inp.placeholder = T('js.su_pay_ph', '请输入支付密码');
          inp.maxLength = 64;
          p.appendChild(inp);
          p.appendChild(el('div', 'apx-su-hint',
            T('js.su_pay_hint', '支付密码与登录密码相互独立；输错 5 次将锁定 5 分钟。')));
          return { node: p, submit: function () {
            var v = inp.value;
            if (!v) { err.textContent = T('js.su_need_pay', '请输入支付密码'); return; }
            done({ pay_password: v });
          }, focus: function () { setTimeout(function () { inp.focus(); }, 30); } };
        }

        function makeTotpPane() {
          var p = el('div', 'apx-su-pane');
          var inp = el('input', 'apx-su-input');
          inp.type = 'text';
          inp.inputMode = 'numeric';
          inp.autocomplete = 'one-time-code';
          inp.placeholder = T('js.su_totp_ph', '动态验证码或恢复码');
          inp.maxLength = 16;
          p.appendChild(inp);
          p.appendChild(el('div', 'apx-su-hint',
            T('js.su_totp_hint', '打开身份验证器 App，输入当前 6 位动态码，或使用一次性恢复码。')));
          return { node: p, submit: function () {
            var v = inp.value.trim();
            if (!v) { err.textContent = T('js.su_need_totp', '请输入动态验证码'); return; }
            done({ totp_code: v });
          }, focus: function () { setTimeout(function () { inp.focus(); }, 30); } };
        }

        function makePkPane() {
          var p = el('div', 'apx-su-pane');
          var btn = el('button', 'apx-su-pk', T('js.su_use_passkey', '使用通行密钥验证'));
          var hint = el('div', 'apx-su-hint', T('js.su_pk_hint',
            '将弹出系统验证框（指纹 / 人脸 / PIN），无需输入任何口令。'));
          btn.addEventListener('click', function () {
            err.textContent = '';
            btn.disabled = true;
            passkeyAssert().then(function (assertion) {
              done({ passkey: assertion });
            }).catch(function (e) {
              btn.disabled = false;
              err.textContent = (e && e.name === 'NotAllowedError')
                ? T('js.su_pk_cancelled', '已取消或验证超时') : ((e && e.message) || T('js.su_pk_fail', '通行密钥验证失败'));
            });
          });
          p.appendChild(btn);
          p.appendChild(hint);
          return { node: p, submit: function () { btn.click(); }, focus: function () {} };
        }

        var makers = {
          pay: { label: T('js.su_tab_pay', '支付密码'), make: makePayPane },
          totp: { label: T('js.su_tab_totp', '动态码'), make: makeTotpPane },
          pk: { label: T('js.su_tab_pk', '通行密钥'), make: makePkPane }
        };
        var current = null;

        function select(key) {
          current = key;
          Object.keys(panes).forEach(function (k) {
            panes[k].node.classList.toggle('apx-su-active', k === key);
          });
          Array.prototype.forEach.call(tabBar ? tabBar.children : [], function (b) {
            b.setAttribute('aria-selected', b.dataset.k === key ? 'true' : 'false');
          });
          err.textContent = '';
          if (panes[key] && panes[key].focus) panes[key].focus();
        }

        tabs.forEach(function (k) {
          if (!makers[k]) return;
          var pane = makers[k].make();
          panes[k] = pane;
          card.appendChild(pane.node);
          if (tabBar) {
            var tb = el('button', 'apx-su-tab', makers[k].label);
            tb.type = 'button';
            tb.dataset.k = k;
            tb.setAttribute('role', 'tab');
            tb.addEventListener('click', function () { select(k); });
            tabBar.appendChild(tb);
          }
        });
        if (tabBar) card.insertBefore(tabBar, card.children[1]);
        card.appendChild(err);

        var actions = el('div', 'apx-su-actions');
        var cancel = el('button', 'apx-su-btn apx-su-btn-ghost', T('js.su_cancel', '取消'));
        cancel.type = 'button';
        cancel.addEventListener('click', function () { close(); resolve(null); });
        var submit = el('button', 'apx-su-btn apx-su-btn-primary', T('js.su_confirm', '确认'));
        submit.type = 'button';
        submit.addEventListener('click', function () {
          err.textContent = '';
          if (panes[current]) panes[current].submit();
        });
        actions.appendChild(cancel); actions.appendChild(submit);
        card.appendChild(actions);

        mask.appendChild(card);
        document.body.appendChild(mask);
        mask.addEventListener('click', function (e) {
          if (e.target === mask) { close(); resolve(null); }
        });

        function onKey(e) {
          if (e.key === 'Escape') { close(); resolve(null); }
          else if (e.key === 'Enter' && current && current !== 'pk') { e.preventDefault(); submit.click(); }
        }
        document.addEventListener('keydown', onKey);

        function close() {
          document.removeEventListener('keydown', onKey);
          mask.classList.remove('apx-su-in');
          setTimeout(function () { try { mask.remove(); } catch (e) {} }, 220);
        }

        function done(payload) {
          close();
          resolve(payload);
        }

        requestAnimationFrame(function () { mask.classList.add('apx-su-in'); });
        select(tabs[0]);
      };

      // 提前拉一次因子状态；失败则按「未设置」处理，弹窗里会给出去设置的入口
      fetchSignals().then(build).catch(function () { build({}); });
    });
  };

  /**
   * 敏感操作 POST 封装：正常返回原 Response；
   * 收到 428（需要二次验证）时弹窗，用户完成后再提交一次。
   */
  window.apxStepUpFetch = function (url, body, opts) {
    body = body || {};
    var post = function (extra) {
      var payload = {};
      Object.keys(body).forEach(function (k) { payload[k] = body[k]; });
      Object.keys(extra || {}).forEach(function (k) { payload[k] = extra[k]; });
      return fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
    };
    return post(null).then(function (r) {
      if (r.status !== 428) return r;
      return r.clone().json().catch(function () { return {}; }).then(function (d) {
        return window.apxStepUp({
          title: (opts && opts.title) || undefined,
          message: d.message || (opts && opts.message) || undefined,
          signals: d.signals || {}
        }).then(function (extra) {
          if (!extra) return r;
          return post(extra);
        });
      });
    });
  };
})();
</script>
"""
