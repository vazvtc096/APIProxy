# APIProxy

一个 **OpenAI 兼容的 LLM API 代理服务**，基于 [Quart](https://quart.palletsprojects.com/)（异步 Web 框架）构建。将多个上游大模型 API Key 聚合为一个统一入口，提供按字符计价计费、用户与 API Key 体系、WAF、限流、集群、Debug Console 远程控制台、OAuth 2.0 授权服务器、社交与调度等完整的企业级能力。

---

## 目录

- [核心特性](#核心特性)
- [技术栈](#技术栈)
- [快速开始](#快速开始)
- [配置说明](#配置说明)
- [功能详解](#功能详解)
- [API 端点概览](#api-端点概览)
- [测试](#测试)
- [部署](#部署)
- [监控](#监控)

---

## 核心特性

| 类别 | 能力 |
|---|---|
| **代理** | OpenAI 兼容的 `/v1/chat/completions`、`/v1/responses`、`/v1/models`，流式与非流式 |
| **多上游** | 按优先级、启用状态、禁用模型自动挑选上游 Key |
| **计费** | 按字符估算 token 计价，支持时段价、上游专属价（`model@upstream`）、原子扣费防并发超支 |
| **用户体系** | 注册/登录、余额、充值审批、封禁/解封、多设备会话限制 |
| **API Key** | 独立 API Key 生成、吊销、余额绑定 |
| **安全** | WAF（SQLi/XSS/路径遍历/扫描器/恶意 UA）、CSRF 双校验、CSP nonce、设备指纹、审计表、限流 |
| **OAuth 2.0** | 授权码 + PKCE、客户端凭证、设备授权流、刷新令牌、吊销（RFC 7009）、内省（RFC 7662） |
| **Debug Console** | TCP 远程控制台 + Web 双重认证，25 个管理命令 |
| **集群** | 多 Worker + LB，PostgreSQL 强一致并发（`FOR UPDATE SKIP LOCKED`） |
| **社交** | 帖子、好友、聊天、转账、红包 |
| **可观测** | `/metrics`（Prometheus）、`/health`、`/ready`、结构化日志 |

---

## 技术栈

| 组件 | 用途 |
|---|---|
| Quart + hypercorn | 异步 Web 框架与 ASGI 服务器 |
| openai | 上游 LLM 客户端 |
| SQLite / PostgreSQL | 数据库双后端（PostgreSQL 支持集群强一致） |
| Redis | 可选：限流、会话缓存 |
| PyJWT | OAuth access token 签名（HS256） |
| bcrypt | 密码哈希 |
| prometheus-client | 指标暴露 |
| alembic + SQLAlchemy | 数据库迁移与 ORM |
| PyYAML | 配置解析 |

完整依赖见 [`requirements.txt`](requirements.txt)。

---

## 快速开始

### 1. 安装

```bash
pip install -r requirements.txt
```

### 2. 配置

两种方式任选其一，**都可以在没有 `config.yaml` 的情况下启动**：

```bash
cp .env.example .env                  # 方式 A：环境变量（容器 / 生产推荐）
cp config.yaml.example config.yaml    # 方式 B：配置文件（本地开发方便）
```

最小配置示例（`config.yaml`）：

```yaml
upstreams:
  - name: "deepseek-main"
    base_url: "https://api.deepseek.com/v1"
    api_key: ""              # 或环境变量 APIPROXY_UPSTREAM_DEEPSEEK_MAIN_API_KEY
    priority: 1
    enabled: true
    disabled_models: []

OAUTH_JWT_SECRET: ""         # 生产必须设置，否则 OAuth fail-closed 拒绝启动
```

> - 所有顶层标量键都可用环境变量 `APIPROXY_<大写键名>` 覆盖（如 `APIPROXY_OAUTH_JWT_SECRET`）。
>   环境变量**可以引入配置文件中不存在的键**，所以纯环境变量部署（不放 `config.yaml`）同样可启动。
> - 同目录下的 `.env` 会被自动加载（真实环境变量优先于 `.env`）。
> - 敏感密钥建议从环境变量注入，不要写进配置文件。

### 3. 启动

```bash
python -m APIProxy
```

默认监听 `0.0.0.0:5000`（HTTP）。启用 HTTPS 时（`SSL_ENABLED: true`）由 hypercorn 承载 TLS 1.2/1.3。

首次启动会自动：初始化数据库 schema（Alembic 迁移，失败回退幂等建表）、生成自签名证书（如启用 HTTPS）、生成 Debug Console 密钥。

### 3.1 运行环境（避免开发时打到真实数据）

```bash
python -m APIProxy -e dev      # development，隔离
python -m APIProxy -e prod     # production，真实配置
python -m APIProxy             # 未指定，等同以往行为
```

`-e` / `-env` / `--environment` 三种写法等价，环境名支持别名（`dev` / `devlop` / `devlopment` / `local`，`prod` / `prd` / `live`，`test` / `ci`）。

隔离环境（`development` / `testing`）与真实数据完全分开：

| 项目 | 隔离环境取值 |
|---|---|
| 配置文件 | 独立的 `config.<env>.yaml`（首次启动自动生成，不加载真实 `config.yaml` 的上游 Key / SMTP / 支付凭据） |
| 数据库 | 强制 sqlite `data/<env>/users.db` |
| Redis | 置空，回退本地实现 |
| 端口 | `development` 5002 / `testing` 5099（不占生产的 5000） |
| 实例锁 | `data/<env>/.apiproxy.lock`，可与生产实例同时运行 |
| Debug Console / 集群 | 关闭，不抢端口、不参与组播选举 |

`verify_loaded_config()` 在配置加载后二次校验：隔离环境若被外部 `DB_TYPE` / `DATABASE_URL` / `REDIS_URL` 指回真实库，直接拒启（exit 3）。

### 4. 验证

```bash
curl http://localhost:5000/health
curl http://localhost:5000/metrics
```

---

## 配置说明

配置文件支持 `config.toml > config.yaml > config.yml > config.json` 优先级。关键配置项：

| 键 | 默认 | 说明 |
|---|---|---|
| `upstreams` | — | 多上游列表（name/base_url/api_key/priority/enabled/disabled_models） |
| `DB_TYPE` | `sqlite` | `sqlite` 或 `postgres` |
| `DATABASE_URL` | — | PostgreSQL 连接串（`DB_TYPE: postgres` 时必填） |
| `SSL_ENABLED` | `false` | 是否启用 HTTPS |
| `DEBUG_CONSOLE_ENABLED` | `true` | 是否启用 Debug Console 远程控制台 |
| `WAF_ENABLED` | `true` | 是否启用 WAF |
| `WAF_ALLOWED_HOSTS` | 空 | 逗号分隔的合法 Host，空则不校验 |
| `WAF_GLOBAL_RPM` | 180 | 每 IP 每分钟请求上限 |
| `CLOUDFLARE_TRUSTED` | `auto` | 是否信任 Cloudflare 转发的真实 IP |
| `pricing` | — | 模型定价（default / models / schedules / `model@upstream`） |
| `OAUTH_JWT_SECRET` | 空 | OAuth JWT 签名密钥（**生产必填，fail-closed**） |
| `MOUNT_PATH` | 空 | 反代挂在子路径时填前缀（如 `/apiproxy`），HTML 与内联 JS 自动补前缀 |
| `SMTP_AUTH` | `auto` | SMTP 认证策略：`auto`（有账号密码就认证）/ `always` / `never` |
| `TURNSTILE_SITE_KEY` | 空 | Cloudflare Turnstile 前端 site key（与 secret 配齐即启用） |
| `TURNSTILE_SECRET_KEY` | 空 | Turnstile 服务端 secret |
| `TURNSTILE_FAIL_OPEN` | `false` | 校验请求本身失败时是否放行（默认拒绝） |
| `METRICS_TOKEN` | 空 | 配置后 `/metrics` 要求 Bearer；未配置仅放行回环/私网 |
| `HEALTH_DETAIL_INTERNAL_ONLY` | `true` | `/api/health/endpoints`、`/health/ui` 是否仅内网可访问 |

完整配置项与注释见 [`config.yaml.example`](config.yaml.example)（`config.yaml` 含密钥不入库）。

---

## 功能详解

### 代理与计费

- 请求进入 `/v1/chat/completions` 或 `/v1/responses` 后，按模型挑选「启用 + 未禁用该模型 + 优先级最高」的上游。
- 每个用户拥有独立队列与 Worker，串行处理该用户的请求，避免并发超支。
- 计费采用「查表法」按字符估算 token，再乘以每百万 token 单价（支持时段价与上游专属价）。
- 扣费为原子操作（`BEGIN IMMEDIATE` 锁定行），先预扣输入费用，输出产生后再强制扣输出费用，失败自动回退。
- **金额一律定点数**：内部用整数 micro 元（`1 元 = 1_000_000`，即 6 位小数），
  加减乘除与比较全在 int 上做，只在展示边界转成元。真相源列是
  `users.balance_micro` / `user_subscriptions.quota_*_micro`，旧的 `balence` /
  `quota_granted` / `quota_used` 降级为**只读镜像**（同事务同步写入，兼容未迁移
  读路径与模板）。所有写入必须走 `money.py`，裸写 `UPDATE users SET balence` 会被
  `tests/test_money.py` 的静态守卫拦住——镜像与真相源分叉就是「钱凭空消失」的根因。

### 安全

- **WAF**：对 SQL 注入、XSS、路径遍历、漏洞扫描器路径、恶意 UA 做特征匹配；请求体仅在非自由文本端点检查，避免误杀正常 prompt。
- **CSRF**：同步令牌 + Origin/Referer 双校验，配合 CSP nonce。
- **限流**：Redis 优先（原子 INCR + EXPIRE），SQLite 回退（事务写锁）。
- **封禁**：账号封禁（含到期时间）、IP 黑名单、行为违规自动封禁。
- **支付密码**：转账 / 红包 / 注销等资金操作使用**独立于登录密码**的支付密码，绝不复用登录密码；
  二次验证支持支付密码 / 动态验证码 / 通行密钥三选一（`pay_password.py`）。
- **注册人机验证**：可选 Cloudflare Turnstile（`TURNSTILE_*`）+ 蜜罐字段 + 保留用户名 + 单 IP 注册配额；
  未配置 Turnstile 时回退自研滑块 / 邮箱验证码。

### OAuth 2.0

实现 RFC 6749 授权码模式 + PKCE（RFC 7636）、客户端凭证模式、设备授权流（RFC 8628），以及刷新令牌、吊销（RFC 7009）、内省（RFC 7662）、动态客户端注册（RFC 7591）。access token 为 HS256 JWT（无状态校验），refresh token 为不透明随机串并落库。详见 [`docs/OAUTH_GUIDE.md`](docs/OAUTH_GUIDE.md)。

### 选择性模块加载与热重载

单体最容易失控的地方是「所有功能永远都在」：只对外提供 LLM 网关的部署，也照样加载
社交、充值、OAuth 授权服务器的全部代码与路由。代价是启动时间、内存和攻击面，而这三
样都不会因为「用不到」自动减少。

`module_registry.py` 把功能切成 17 个互相独立、可整体开关的模块，提供三层能力：

| 层级 | 触发 | 效果 |
|---|---|---|
| **冷加载** | 启动时 `ENABLED_MODULES` | 未启用的模块**连 import 都不发生**：蓝图不注册、路由不存在、后台线程不启动 |
| **热启停** | `apxctl module disable <name>` | 摘路由 + 停服务，下一个请求即 404；状态落 DB，重启后保持 |
| **热重载** | `apxctl module reload <name>` | 摘路由 → 清 `sys.modules` → 重新 import → 重新注册，改完代码不用重启进程 |

```bash
ENABLED_MODULES="proxy,billing"        # 白名单（依赖自动补齐：proxy → user → auth → core）
ENABLED_MODULES="!social, !oauth"      # 黑名单：在默认集合上减掉
ENABLED_MODULES="* !console"           # 混合
```

```bash
python -m APIProxy.apxctl module list          # 看启用状态
python -m APIProxy.apxctl module disable social
python -m APIProxy.apxctl module reload proxy
```

三个设计取舍值得说明：

- **门禁按 endpoint 判定**，不是按路径前缀猜。被禁用模块的请求在业务中间件之前就被
  `abort(404)`，返回结果与「路由根本不存在」完全一致——不给攻击面留探测反馈。
- **`core` / `auth` 锁定**：页面骨架、会话、健康探针是其它一切的前提，关掉它们等于
  把服务变成一堆 404。禁用被依赖的模块会**级联禁用**依赖者，而不是留下半死的组合。
- **模块开关没挂在 `admin` 模块上**：否则关掉 admin 就再也没法开回来。管理端点是
  一个不属于任何模块的独立蓝图，永远可达。

配置同样可以热重载：

```bash
python -m APIProxy.apxctl config reload     # 重读 config.yaml / .env
python -m APIProxy.apxctl config keys       # 哪些能热改、哪些必须重启
```

做法是用 `ast` 解析 `configs.py` 自身，把所有顶层 `NAME = <纯表达式>` 的右侧源码记下来，
reload 时按源码顺序重新求值：标量 `setattr`，dict/list **原地清空并更新**（否则在 import
期持有该字典引用的模块会永远读到旧值）。命令式逻辑（如 `BASEURL` 回落到第一个上游）单独
放在 `_post_process()` 里，跟在重算之后。

诚实的边界：DB 连接串、监听地址、密钥、挂载点、集群 socket 这些在启动期就固化了的项，
改了只会报 `needs_restart`，进程内值**保持不变**——宁可让人重启，也不制造「app 还在旧
端口监听、配置里已经写了新端口」的分裂状态。

#### 功能路径与批量选择

模块下面还能再细分到「功能」：`builtin.social.redpacket` 关掉红包，私信照常工作。
每项功能有自己的 `detail` 说明，可通过 `apxctl feature list social` 查看。

| 写法 | 含义 |
|---|---|
| `builtin.proxy.chat` | 精确一项 |
| `builtin.proxy.*` | 该模块所有直接子项 |
| `builtin.proxy.**` | 该模块所有子项及更深层级 |
| `*.*` | 所有 domain 下的所有 module（两层） |
| `**` | 全部（默认） |
| `!builtin.social.**` | 排除（反向优先） |

`a.*.b` 这类「中间通配」是**非法**的，会明确报错而不是静默匹配错东西。配置写在
`ENABLED_FEATURES`，运行时用 `apxctl feature enable|disable <pattern>` 改，状态落 DB。

某个模块下**没有任何功能启用**时，会被整体卸载：蓝图摘除、`sys.modules` 清理、
后台服务停止——不留空壳占内存。

#### 插件权限

插件不继承应用的全部权限。授权写在 `plugins.json`（见 `plugins.json.example`）：

```json
{
  "myplugin": {
    "permissions": [
      "ui.page.wrap",
      "ui.fragment.inject",
      "system.fs.file.read[Space=/123]",
      "system.fs.file.write[Space=/123]"
    ]
  }
}
```

* **分层路径**：`system.fs.file.read`，`*` 匹配一层、`**` 递归，规则和上面一致。
* **Space 隔离**：`Space=/123` 只允许访问 `data/plugin/<plugin_id>/workspace/123/`，
  默认 `/` = 整个 workspace。路径用 `realpath + commonpath` 校验，`..` 逃逸直接拒绝。
* **硬禁区**：`system.cmd.*`、`system.shell.*`、`system.process.*`、`system.config.*`、
  `system.code.exec` 一律不给。加载前还会 AST 扫描插件源码，`subprocess`/`os.system`/
  `eval`/`exec`/`ctypes`/写 `config.yaml` 一律拒绝加载——装插件不等于交出整机权限。
* **最小权限**：插件 `plugin.json` 里的 `requirment.min_permission`（也兼容正确拼写
  `requirement`）声明加载门槛，授予不满足时**直接拒绝加载**。
* **插件自查**：`self.permissions.has/list/require()` 获取已有权限；`self.fs.read/write/
  list_dir()` 是受 Space 约束的文件门面；`self.ui.wrap/inject/install_template()` 是
  修改页面的唯一合法通道。
* **页面不改源码**：插件只能包装**已渲染的 HTML 响应**（或注册内存模板片段），
  碰不到 `templates/`。包装器异常只跳过该 hook，绝不让页面 500；插件卸载时 hook
  与模板一并清理。
* **审计**：每次权限检查（含拒绝）都记入插件审计日志，管理端
  `GET /api/admin/plugins/<id>/permissions` 可查看授权、生效能力与近期审计。

插件本身也是一个功能项 `plugin.<id>.main`，可以用同一套批量语法整体关掉——被关掉的
插件根本不会加载、不会执行任何一行代码。

### 多域访问

一个进程可以同时服务多个域名，每个域名有自己的证书、签名身份和对外地址。配置见
`config.yaml.example` 的 `domains` 块；**不配该块 = 完全保持旧的单域行为**。

| 维度 | 每域可独立配置 | 生效点 |
|---|---|---|
| TLS | `cert` / `key` | `tls_front` 按 ClientHello 的 SNI 选证书，未知域名回退默认；证书 mtime 变化自动重载 |
| 签名 | `jwt_secret` / `issuer` | OAuth access token 按域签发；跨域 token 无法互相使用（共用密钥时也校验 `iss`） |
| 身份 | `webauthn.rp_id` / `origins` | Passkey 注册与验签，origin 只认服务端配置 |
| 回调 | `callback_base` | 支付 `notify_url` / `return_url`、OIDC 回调、文档 `{{BASE_URL}}` |
| 安全 | `hsts` / `cookie_domain` | 响应头按域覆盖；Cookie Domain 只改最终 `Set-Cookie`，不动全局配置 |
| 裁剪 | `features` | 显式配置时替代全局功能表达式，可按域收窄攻击面 |
| 标识 | `site_name` / `theme` | 文档宏、TOTP issuer |

主机名匹配支持精确域名、别名 `aliases` 和 `*.example.com` 子域通配（不匹配根域），
自动去端口、大小写归一。`strict: false`（默认）时未注册域名回落到 `default`；
`strict: true` 直接 404。

安全边界：`X-Forwarded-Host` 只在远端是回环/私网/Cloudflare IP 时采纳；若 `Host`
本身已是注册域名则优先 `Host`，防止客户端自带头覆盖真实域名。直连 `tls_front`
时伪造的域名头会被剥离，改为注入从 TLS 握手真实读到的 SNI。

运维：`python -m APIProxy.apxctl domain list` / `domain reload`，或管理端
`GET/POST /api/admin/domains[/reload]`。签名密钥不会出现在任何列表输出里。

### Debug Console 本地控制台

最高权限面（等价 SYSTEM/root：改余额、删用户、封号、强停进程），因此**默认不提供
任何网页或对外网络入口**，只在本机通过 IPC 暴露：

| 平台 | 传输 | 位置 |
|---|---|---|
| Linux/macOS | unix domain socket（0600） | `<数据目录>/debug-console.sock` |
| Windows | 回环 TCP（`127.0.0.1`） | `127.0.0.1:5001`（`DEBUG_CONSOLE_TCP_PORT` 可改） |

用客户端连接（端点与密钥自动发现，文件均为 0600）：

```bash
python -m APIProxy.apxctl            # 交互式
python -m APIProxy.apxctl status     # 单条命令
python -m APIProxy.apxctl "user list"
```

命令集覆盖用户管理、充值审批、会话与 API Key 管理、IP 白名单；强停 / 重启等高危
操作需二次确认（会截断在途请求与流式响应）。

**为什么不给网页**：这条链路一旦上网，就要同时扛住会话劫持、CSRF、XSS、反向代理
配错和「管理员忘了关」，任何一处失守就是整机权限；而它本来也不需要远程可用。
确需浏览器终端时显式设置 `DEBUG_CONSOLE_WEB_ENABLED=true`（默认 `false`），并自行
保证只在本机 / 内网可达。

**为什么 Windows 用回环 TCP 而不是命名管道**：`asyncio` 的服务端 API 里只有
`start_unix_server`（明确 Unix-only），Windows 命名管道的服务端要依赖 pywin32，
与「尽量不加依赖」的约定冲突。回环 TCP 不出主机，安全性由「只绑 127.0.0.1 +
一次性密钥」保证。

### 集群

支持单机、多 Worker + LB 两种模式。启用 PostgreSQL 后，调度器用 `FOR UPDATE SKIP LOCKED` 做跨进程互斥，多 Worker 抢同一任务不会重复执行。

**多 Worker 的前置条件**：注册 IP 配额、支付密码失败锁定这类保护需要跨进程一致，
走 `distributed_state`（Redis 优先）。若设了 `WEB_CONCURRENCY > 1` 但 Redis 不可用，
启动时会**强制压回 1 个 worker** 并记录 ERROR——宁可能力降级，也不让「5 次锁定」
变成「5×worker 次」而静默失效。

**时区**：PostgreSQL 连接强制 `timezone=UTC`（`db.py` 连接池参数），与 SQLite 的
`CURRENT_TIMESTAMP`（恒为 UTC）保持一致，避免同一列混入两种时区偏移。

**HSTS**：显式 `HSTS_ENABLED` > 源站 `SSL_ENABLED` > 「可信代理（Cloudflare/回环）
声明的 `X-Forwarded-Proto: https`」三者任一成立即下发。仅凭 `SSL_ENABLED` 会在
「Cloudflare 隧道 + 回源 HTTP」的部署里永远不发 STS 头。

---

## API 端点概览

| 路径 | 说明 |
|---|---|
| `/v1/chat/completions` | OpenAI 兼容聊天补全（流式 + 非流式） |
| `/v1/responses` | OpenAI Responses 兼容端点 |
| `/v1/models`、`/api/models` | 模型列表（合并所有上游，带缓存） |
| `/v1/audio/*`、`/v1/images/edits` | 语音转写 / 翻译 / 语音合成、图像编辑（multipart） |
| `/v1/videos/generations` | 视频生成 |
| `/v1beta/models/<m>:generateContent` | Gemini 兼容端点 |
| `/v1/tasks/{plugin_key}`、`/v1/tasks/<id>` | 异步任务提交与查询 |
| `/api/chat/*` | 会话内聊天（社交聊天） |
| `/register`、`/login`、`/login/oidc` | 注册 / 登录 / 外部 OIDC 登录 |
| `/api/user/*` | 用户信息、设置、API Key、通行密钥、支付密码 |
| `/api/admin/*` | 管理端（用户、充值、封禁、白名单、套餐、渠道） |
| `/api/recharge/*` | 充值请求与审批 |
| `/oauth/*` | OAuth 2.0 授权服务器（含应用自助注册 `/api/oauth/apps`） |
| `/oidc/*` | OIDC 依赖方（外部身份提供方登录） |
| `/api/debug-console/*` | Debug Console Web 管理端（**默认不注册**，需 `DEBUG_CONSOLE_WEB_ENABLED=true`；常规用 `python -m APIProxy.apxctl`） |
| `/health`、`/ready` | 存活 / 就绪探针 |
| `/metrics` | Prometheus 指标 |

完整 API 参考见 [`docs/api.md`](docs/api.md)。

---

## 测试

```bash
# 从项目父目录运行（包名 APIProxy 与目录同名，需将父目录加入 PYTHONPATH）
cd .. && PYTHONPATH=. python -m pytest APIProxy/tests/
```

共 **900+ 测试用例**（`pytest --collect-only -q | tail -1` 可查当前数量），覆盖：

- 计费、封禁、调度频率、内容净化、CIDR/OAuth 纯函数
- WAF 攻击特征正则、OAuth PKCE/JWT、WebAuthn 真实 P-256 验签
- 支付密码 / step-up 三因子、Turnstile、注册护栏、登录回跳防开放重定向
- 端到端集成：WAF 中间件拦截、OAuth 端点鉴权、资金端点二次验证契约
- 金额定点数（解析/精度/镜像一致性）、只读 SQL 守卫、跨 worker 共享状态

CI（`.github/workflows/ci.yml`）分四个 job：Python 语法+测试（SQLite）、
PostgreSQL 方言回归（advisory）、依赖漏洞审计、Java 侧翼编译。
用例里**不允许**出现本地绝对路径（历史上一批用例硬编码 `E:/Code`，
导致 CI 在 Linux runner 上 100% 失败却长期无人察觉）。

---

## 部署

### Docker

```bash
docker compose up -d
```

### 生产建议

- 设置 `OAUTH_JWT_SECRET`、`SESSION_SECRET`、`TOKEN_SECRET`（从环境变量注入，勿写入配置）。
- 生产关闭 `DEBUG`（默认已关闭），启用 HTTPS（`SSL_ENABLED: true`）。
- 使用 `WEB_CONCURRENCY` 控制 hypercorn worker 数，`GRACEFUL_TIMEOUT` 控制优雅停机时长。
- 反向代理参考 [`nginx_example.conf`](nginx_example.conf)。
- CI 模板见 [`.github/workflows/ci.yml`](.github/workflows/ci.yml)（compileall + pytest + pip-audit）。

---

## 监控

- **`/metrics`**：HTTP 指标（请求数、延迟、在途请求）+ 业务指标（上游延迟、令牌消耗、费用、上游错误）。
- **`/health`**：存活探针（进程 + 数据库连接）。
- **`/ready`**：就绪探针（数据库硬依赖、Redis 软依赖）。
- **告警规则**：见 [`prometheus_alerts.yml`](prometheus_alerts.yml)，覆盖 5xx/4xx 错误率、P95 延迟、请求积压、实例宕机。

---

## 许可

本项目基于 [MIT License](LICENSE) 开源。
