# APIProxy 品牌规范（Brand Guide）

> 本文件是 APIProxy 视觉识别的唯一事实来源。新增页面、物料、README、发布页时请遵循本规范。

---

## 1. 标志理念：「盾形网关」

APIProxy 不是普通的转发代理，而是**带企业安全/合规纵深的 LLM 网关**。标志同时表达两件事：

- **六边形盾** → 安全 / 合规纵深（WAF、IDS-IPS、堡垒机、审计）
- **前向箭头（chevron）** → API 路由 / 流量转发
- **发光节点** → API 端点

---

## 2. 颜色

| 名称 | 色值 | 用途 |
|---|---|---|
| 深靛蓝 Deep Indigo | `#1E2238` | 主色 / 浅底标志盾体、字标 "API" |
| 靛蓝-深 Navy | `#161A2E` | 磁贴背景渐变终点 |
| 靛蓝-亮 Shield | `#33406B` / `#3A4570` | 磁贴内盾体 |
| 电光青 Electric Cyan | `#22D3EE` → `#38BDF8` | 强调色 / 箭头、节点、"Proxy" |
| 近白 Node | `#EAFBFF` | 节点高光 |
| 背景 Light | `#FFFFFF` | 浅色场景底色 |
| 背景 Dark | `#0F1226` | 深色场景底色 |

青色仅作**强调**（箭头/节点/字标后半段），不要大面积铺青。

---

## 3. 文件清单

### 营销 / 文档（`assets/logo/`）
| 文件 | 说明 | 用在 |
|---|---|---|
| `apiproxy-mark.svg` | 图标标记，深靛蓝盾（透明底） | **浅色背景** |
| `apiproxy-lockup.svg` | 图标 + 字标（"API"深蓝 + "Proxy"青） | **浅色背景**（文档/官网亮色区） |
| `apiproxy-mark-white.svg` / `.png` | 白色描边盾 + 青箭头 | **深色背景** |
| `apiproxy-lockup-dark.svg` | 白色字标版 lockup | **深色背景**（暗色主题/页脚） |
| `apiproxy-appicon.svg` / `.png` | 圆角磁贴（自带深底） | **跨场景统一**：favicon、App 图标、README 头图 |
| `apiproxy-appicon-180/-32/-16.png` | 多尺寸位图 | Apple-Touch / favicon |

### 站点（`static/`）
| 文件 | 说明 |
|---|---|
| `favicon.svg` | 主题自适应磁贴（16px 可读） |
| `favicon.ico` | 多尺寸（16/32/48/64） |
| `logo.svg` | 页面内 `<img>` 使用的磁贴（登录页 / 导航栏 / 设置页等） |

---

## 4. 用哪一版？（核心规则）

| 放置背景 | 用哪版 |
|---|---|
| 白底 / 浅灰 / 亮色 UI | `apiproxy-mark.svg`、`apiproxy-lockup.svg` |
| 深色 / 暗色主题 / 深色页脚 | `apiproxy-mark-white.*`、`apiproxy-lockup-dark.svg` |
| **不确定背景 / 需要跨场景统一** | `apiproxy-appicon`（自带深底磁贴） |

> 记忆口诀：**浅底用深蓝版，深底用白色版，拿不准用磁贴版。**

---

## 5. 留白与最小尺寸

- **清空区（clear space）**：四周留白 ≥ 盾高的 25%，不得有文字/图形侵入。
- **最小尺寸**：
  - 图标标记：≥ 24px（屏幕）/ ≥ 8mm（印刷）
  - lockup：≥ 120px 宽
  - 低于 24px 一律使用磁贴版（细节会糊）。

---

## 6. 禁用事项（Don'ts）

- ❌ 不要拉伸/压扁（必须等比缩放）
- ❌ 不要改变盾体、箭头、节点的相对比例或位置
- ❌ 不要把青色箭头改成其他色相；不要给标志加投影/发光特效（内置节点辉光除外）
- ❌ 不要在低对比背景上直接放浅色版（会"看不清"——这正是两版存在的原因）
- ❌ 不要旋转、倾斜、加描边或外框
- ❌ 不要把标志裁切到只剩部分盾体

---

## 7. 字体（字标建议）

- 字标使用无衬线粗体：**Inter / Segoe UI / system-ui**（`font-weight: 700`）。
- 字标 "API" 用深靛蓝，"Proxy" 用电光青（浅底版）；深底版整体转白、后半段青。
- 正式物料若需品牌字标，优先使用 `apiproxy-lockup*.svg` 内的矢量字形，勿自行重排。

---

## 8. 已接入位置

- `README.md` 头部：`apiproxy-appicon.png`
- `static/favicon.svg` / `static/favicon.ico`：浏览器标签页
- 登录 / 注册 / 忘记密码：`.logo` → `/static/logo.svg`（64px 磁贴）
- 导航栏 / 仪表盘 / 设置 / Playground：`.logo` → `/static/logo.svg`（36px 磁贴）
- OAuth 授权流程（授权确认 / 登录以授权 / 设备授权 / 授权完成）：`.oa-brand` →
  `/static/logo.svg`（34px 磁贴）+ 字标「API」深靛蓝 /「Proxy」电光青；
  全部配色集中在 `static/css/oauth.css` 的 `--oa-*` 变量，自带暗色变体
  （`html[data-theme="dark"]`）并已加「暗色防线」抵抗主题系统的通配 `!important`。
- 站内控制台页「我的应用」(`templates/oauth_apps.html`) 与「异步任务台」(`templates/tasks.html`)：
  复用 `oauth.css` 的 `--oa-*` 配色与 `.apx-*` 卡片，并接入 `_navbar.html` + `_sidebar.html`
  统一导航；宿主页面自行提供 `.sidebar` 的 240px / fixed 几何（侧边栏组件只管菜单内容）。
  暗色下靠各页内的 `html[data-theme="dark"] .apx-*` 规则保住灰阶层次与红色语义。
- 管理后台页（`/admin/settings`、`/admin/oidc`、`/admin/plans`、`/admin/bans`）：
  顶栏 logo 与侧边栏组件已统一到 `/static/logo.svg` 与 `_navbar.html`；
  **主按钮与卡片仍沿用旧后台的 `#667eea → #764ba2` 紫色渐变，尚未统一到 BRAND 主色**，
  记为已知视觉差异，后续如需统一应整体改造后台配色，不要只改单个页面。
