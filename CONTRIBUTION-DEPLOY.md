# 软件数据贡献接口（ECS）

网站的 `/#/admin` 是公开的软件更新入口，使用 `/api/contribute/*`。它不使用维护后台 `/admin`、`/api/admin/*` 的账号、Cookie 或权限。贡献者的改动只写入自己 Fork 的独立分支；原仓库只接收 PR，不会直接修改 `main`。

## 部署

1. 部署 `ECS` 分支的 Go 服务，保留现有 API 域名的 HTTPS 反向代理。代理须透传外部 `Host` 到 Go 服务。API 域名和前台域名必须同站（例如 `https://api.classsoftwarehub.cn` 与 `https://classsoftwarehub.cn`）以便安全 Cookie 生效。
2. 在 GitHub 创建 [OAuth App](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/creating-an-oauth-app)。Homepage URL 填前台域名，Authorization callback URL 填 `https://<API 域名>/api/contribute/callback`。流程使用 PKCE 和 `public_repo`，不请求私有仓库权限；令牌不会返回给网页。建议 OAuth App 专用于此功能。退出本站清除当前会话 Cookie；如需撤销 OAuth 授权，应在 GitHub 账号设置中操作。
3. 通过 `csh-api.service` 的 systemd drop-in 加载单独的 `EnvironmentFile`，由 root 拥有并设置权限 `0600`。不要放进维护后台可编辑的 `/etc/csh-backend/csh-api.env`，也不要把密钥写进仓库。下面是服务端变量：

   | 名称 | 值 |
   | --- | --- |
   | `CSH_CONTRIB_SITE_ORIGIN` | 前台 HTTPS Origin（无尾部斜线） |
   | `CSH_CONTRIB_PUBLIC_ORIGIN` | API HTTPS Origin（无尾部斜线） |
   | `CSH_CONTRIB_GITHUB_CLIENT_ID` | OAuth App 的 Client ID |
   | `CSH_CONTRIB_GITHUB_CLIENT_SECRET` | OAuth App 的 Client Secret |
   | `CSH_CONTRIB_SESSION_KEY` | 独立 32 字节随机密钥的 64 位十六进制文本（如用 `openssl rand -hex 32` 生成） |

4. 在前台仓库的 GitHub Actions **Variables** 中配置 `VITE_ADMIN_API_ORIGIN` 为 API Origin、`VITE_ADMIN_SITE_ORIGIN` 为前台 Origin（默认 `https://classsoftwarehub.cn`），再部署前台。不要使用 `VITE_*` 传密钥。这会在指定的站点启用站内登录；其它镜像域仍通过 GitHub 网页手动编辑。
5. 确保反向代理的 OAuth 回调访问日志不写查询串，且不缓存贡献 API 响应。配置后，用供测试的普通 GitHub 账号打开页面并登录、提交一次经审核的测试改动。原仓库所有者不能 Fork 自己的仓库；测试请使用其他账号。首次 Fork 由 GitHub 异步准备，页面可能提示稍后重试。服务端测试：`go test ./internal/api -run 'Test(Contribution|Catalog)'`。

## 接口

| 方法与路径 | 行为 |
| --- | --- |
| `GET /api/contribute/login` | 发起 GitHub 授权；顶层跳转 |
| `GET /api/contribute/callback` | 校验 OAuth 返回并跳转回指定站点 |
| `GET /api/contribute/session` | `{ "login": "…" }`；未登录 `401` |
| `POST /api/contribute/logout` | 清除本站贡献会话 |
| `GET /api/contribute/apps/:id` | 返回当前上游的 `{ "sha": "…", "text": "…" }` |
| `POST /api/contribute/pull-requests` | 接收 `{id, sha, text, reason}`；成功返回 `201 { "url": "…" }` |

过期的数据返回 `409 stale`；Fork 仍在准备返回 `409 fork-pending`。提交完成后合并和发布仍由仓库维护者管理。
