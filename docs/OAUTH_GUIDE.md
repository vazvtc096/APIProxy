# OAuth 2.0 接入指南

本代理采用**注册式 OAuth 2.0（授权码 + PKCE）**：第三方应用必须先在站内创建应用，取得
**App ID（`client_id`）** 与 **App Secret（`client_secret`）**，并登记回调地址白名单，才能发起授权。
应用的名称、图标、简介由服务端保存，授权页直接读取，调用方不需要每次传递。

> App Secret 只能在**应用服务端**使用，绝不能写进前端页面、URL 或提交到代码仓库。
> 浏览器只负责跳转授权页、接收授权码；换 Token 的动作必须由你的后端完成。

---

## 一、创建应用

登录本平台，进入侧边栏「**我的应用**」（`{{BASE_URL}}/oauth/apps`）：

1. 点「创建应用」，只需填**名称**（可选图标、简介），提交后立即得到 App ID 与 App Secret。
   Secret 只显示这一次，之后库里只存哈希，忘了只能重置。
2. 在应用卡片点「**配置**」，按需补：
   - **回调地址白名单**：每行一个，必须是 `https://`，或本机开发的 `http://localhost` /
     `http://127.0.0.1`。没配置白名单时无法发起授权。
   - **权限上限**：默认安全基线；需要高危权限时在此显式勾选。
3. 「我的应用」里可以重置密钥、删除应用（删除会连带吊销该应用的授权与令牌）。

**创建时不填回调地址和权限**——它们是授权请求时的参数，由第三方在发起授权时声明、
由用户在授权页确认；这里只设安全边界。每个用户可创建的应用数有上限（默认 20，管理员可调）。

---

## 二、发起授权

由应用服务端生成 PKCE 参数，并把 `code_verifier` 存在该用户的服务端会话里：

```js
function base64url(buf) {
  return Buffer.from(buf).toString('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
const verifier = base64url(crypto.randomBytes(32));
const challenge = base64url(crypto.createHash('sha256').update(verifier).digest());
req.session.oauth = { verifier, state: crypto.randomBytes(16).toString('hex') };
```

然后让浏览器跳转到：

```
{{BASE_URL}}/oauth/authorize
  ?response_type=code
  &client_id=<APP_ID>
  &redirect_uri=<白名单中已登记的回调，需 URL 编码>
  &scope=api%20profile
  &state=<随机数>
  &code_challenge=<challenge>
  &code_challenge_method=S256
```

| 参数 | 说明 |
| --- | --- |
| `response_type` | 固定 `code`。 |
| `client_id` | 你的 App ID。内置 `client_id=default` 只允许本站同源 / 回环回调，仅供演示，第三方不能用。 |
| `redirect_uri` | 必须**精确命中**应用配置里的回调白名单，否则 `400 invalid_redirect_uri`。 |
| `scope` | 本次申请的作用域，空格分隔。必须都在服务端作用域白名单内，且不超过应用配置的权限上限；否则 `invalid_scope`。不传则使用该应用的上限。 |
| `state` | 强烈建议携带，用于防 CSRF；服务端回调时校验。 |
| `code_challenge` / `code_challenge_method` | PKCE 必填，`S256` 或 `plain`。 |

### 授权页与有效期

授权页会展示应用自己的**图标、名称、简介**，以及本次申请的权限清单（高危权限标红警示），
由登录用户本人确认或拒绝。

- 同一用户 × 同一应用，确认一次后 **7 天内**再次发起授权且权限没有扩大时，直接发放授权码，
  不再弹确认页；超过 7 天或权限扩大时重新确认。
- 授权有效期、应用图标大小上限、单用户应用数、是否开放动态注册端点，都可在
  「系统设置 → 注册式 OAuth」里热改。
- 用户随时可以在「我的应用 → 已授权应用」撤销授权，撤销会连带吊销该应用为其签发的所有令牌。

---

## 三、用授权码换 Token

浏览器被重定向回你的回调地址，带上 `?code=...&state=...`。**由你的后端**校验 `state`，
从会话里取出 `code_verifier`，然后请求 Token 端点：

```http
POST {{BASE_URL}}/oauth/token
Authorization: Basic base64(APP_ID:APP_SECRET)
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code
&code=<回调拿到的 code>
&code_verifier=<服务端会话里的 verifier>
&redirect_uri=<与发起授权时完全一致的回调地址>
```

也可以把 `client_id` / `client_secret` 放在表单里代替 Basic Auth。响应：

```json
{
  "access_token": "...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "api profile",
  "refresh_token": "..."
}
```

注意：

- 授权码 10 分钟有效、一次性使用；`redirect_uri` 与发起授权时不一致会 `invalid_grant`。
- `refresh_token` 自身 30 天有效，但**刷新时仍要求用户授权在 7 天有效期内**——
  避免把刷新令牌变成绕过用户同意的长期通道。
- 服务端到服务端的场景可用 `grant_type=client_credentials`，签发的令牌绑定应用创建者的账号。

---

## 四、用 Token 访问接口

统一访问 OAuth 专用命名空间 `{{BASE_URL}}/api/oauth/<资源>`：

```
Authorization: Bearer <access_token>
```

- **只认 Bearer 令牌**，不接受浏览器 cookie 会话；缺少或无效令牌返回 `401 invalid_token`。
- **已开放跨域（CORS）**，任意来源的网页应用可直接 `fetch`。
- **不下发会话 cookie**，第三方始终只拿到 access_token，换不到浏览器会话。
- HTTP 方法区分读写：`GET` 需 `*:read`、`POST` 需 `*:write`、`DELETE` 需对应写权限；
  scope 不足返回 `403 insufficient_scope`，并列出缺少的权限。

先调 `GET {{BASE_URL}}/api/oauth` 可拿到资源目录，其中标注每个资源所需 scope 与当前令牌的授权情况：

```json
{
  "base": "/api/oauth",
  "scope": "profile posts:read ...",
  "resources": {
    "posts": {
      "path": "/api/oauth/posts",
      "methods": {
        "GET":  { "scope": "posts:read",  "granted": true },
        "POST": { "scope": "posts:write", "granted": false }
      }
    }
  }
}
```

---

## 五、作用域清单

作用域采用**闭合白名单**机制：任何未登记的作用域都会被拒绝（`invalid_scope`）。
下方为当前向第三方应用开放的作用域清单。

| 作用域 | 说明 | 访问地址 |
| --- | --- | --- |
| `api` | 调用 API 代理（聊天补全 / 模型列表） | `POST {{BASE_URL}}/api/chat/completions`、`GET {{BASE_URL}}/api/models` |
| `openid` | 返回用户标识 `sub` | `GET {{BASE_URL}}/api/oauth/userinfo` |
| `profile` | 基本资料（用户名 / UID / 注册时间） | `GET {{BASE_URL}}/api/oauth/userinfo` |
| `email` | 邮箱地址 | `GET {{BASE_URL}}/api/oauth/userinfo` |
| `posts:read` | 读取帖子、我的帖子与收藏 | `GET {{BASE_URL}}/api/oauth/posts` |
| `posts:write` | 发布 / 删除帖子、收藏帖子 | `POST {{BASE_URL}}/api/oauth/posts` |
| `friends:read` | 好友列表与好友请求 | `GET {{BASE_URL}}/api/oauth/friends` |
| `friends:write` | 发送 / 接受 / 拒绝好友请求 | `POST {{BASE_URL}}/api/oauth/friends` |
| `chat:read` | 会话、消息与未读 | `GET {{BASE_URL}}/api/oauth/chat` |
| `chat:write` | 发消息 / 转账 / 红包 | `POST {{BASE_URL}}/api/oauth/chat` |
| `transactions:read` | 交易记录与余额 | `GET {{BASE_URL}}/api/oauth/transactions` |
| `transactions:write` | 充值请求、转账 | `POST {{BASE_URL}}/api/oauth/transactions` |
| `apikeys:read` | API Key 列表 | `GET {{BASE_URL}}/api/oauth/apikeys` |
| `apikeys:write` | 创建 / 删除 API Key | `POST {{BASE_URL}}/api/oauth/apikeys` |
| `user:read` | 个人设置与会话 | `GET {{BASE_URL}}/api/oauth/settings` |
| `user:write` | 修改密码 / 设置 / 注销账号 | `POST {{BASE_URL}}/api/oauth/settings` |

**高危权限**（授权页标红、默认不在安全基线内，需应用显式配置上限并由用户逐项确认）：
`user:write`、`transactions:write`、`apikeys:write`。

> 兼容说明：仪表盘原有地址（`/api/posts`、`/apikeys` 等）同样接受 Bearer 令牌，
> 服务端到服务端调用仍可使用；但它们不开放跨域，浏览器里的第三方应用请走
> `/api/oauth/` 命名空间。

