# Gately Identity Gateway V1 开发预览

此分支不是正式发行版。仅使用隔离配置目录测试；在 CI、真实客户端验收和安全审查完成前不要替换生产服务或开放公网端口。原有 IP 敲门和 Web 认证在未选择新模式时仍按原有方式工作。

## 构建与部署

GitHub Actions 工作流 Identity preview 按上一次成功的预览流水线与当前提交之间的累计变更选择测试：Go 修改测试受影响的包和反向依赖（含测试依赖），翻译数据修改仅测试 i18n，前端修改测试前端，Windows 客户端或 Go 修改执行 Windows 注册测试。无法确定安全比较基准或遇到共享构建输入时回退全量；仅文档、CI 或 Windows 客户端修改不重新构建服务端镜像。服务端变更仍须构建并启动 amd64 镜像通过健康检查后才发布。手动运行 Identity preview 执行全量预览验证；草稿 PR 不重复执行正式 CI，转为 Ready for review 后恢复全量 CI。identity-dev 是可变开发标签，验收请记录 identity-<完整提交SHA> 或镜像 digest。首次发布可能需要在 GitHub Packages 将镜像设置为公开。

```sh
mkdir -p data
docker compose pull
docker compose up -d
curl -fsS 'http://127.0.0.1:16681/api/health?modules='
```

管理界面为 http://127.0.0.1:16681。首次登录应修改初始密码。此 Compose 仅用于本机测试，不需要 NET_ADMIN、特权模式或 Docker socket。NAS 部署时可改为独立 macvlan + 内部 bridge，检查未占用的 IP，使用独立配置目录。测试 HTTPS 需要可信服务器证书与实际 DNS 名称（可使用本地测试 DNS），不能用裸 IP 注册 Passkey。

## 管理入口

Web 服务页面顶部“身份与设备”。先创建设备、凭据与服务授权，再启用认证。设备 Owner 对于 Passkey 必须是 Gately 共享用户不可变 ID（不是显示名称）。其他协议的 Owner 为管理员登记的身份标识。策略通过 /api/webservice/identity/policy 管理，带 revision 防止陈旧配置覆盖撤销操作。授权到期必须明确设置 UTC RFC3339 时间。

| 模式 | 服务 ID | 验证 |
| --- | --- | --- |
| WebAuthn | site:监听key/站点key | 独立站点会话，15 分钟；每次请求检查设备、凭据和授权 |
| mTLS | listener:监听key | 专用 HTTPS 监听，TLS 客户端证书及逐请求授权 |
| SSH | ssh:服务ID | 原生 SSH 公钥签名、后端独立账号、固定主机公钥 |

WebAuthn 复用现有共享用户 Passkey 注册页面 /__gately_auth/passkey。管理员先启用共享用户 Passkey，创建普通 HTTPS 注册站点或在受保护站点进入 Passkey 管理页，以既有用户凭据注册，然后在身份管理中关联 Passkey ID、Owner 与设备，并授权目标站点。目标站点必须使用精确域名、HTTPS、共享用户与网页认证；启用“设备 Passkey”，关闭 Basic、后台免认证、转发认证、敲门准入和转发认证 Cookie。此模式不接受传统密码/SSO 会话作为访问凭据。浏览器 Cookie 是短期 bearer 会话，不保证物理设备绑定；需要强设备绑定时使用硬件保护的 mTLS 私钥。不同端口共享 Cookie 域，敏感服务建议使用独立可信域名。

## mTLS / Git HTTPS

推荐一键配置：新建专用 HTTPS 监听（已有服务需确认全部站点均应受保护），点击「使用网关客户端 CA」并保存，再在该监听卡片点击「注册 / 授权设备」。快速登记页面可同时创建或选择设备、授予一个或多个已启用 mTLS 的监听、选择本地到期时间并生成一次性注册码。可信 HTTPS 管理地址才允许生成注册码。Windows 直接运行 `register-device.ps1` 默认进入自动注册流程。已有配置及手工 CA / CSR 模式保留。未授权设备访问受保护端口应失败；删除授权后关闭原连接并发起新请求亦应失败。

客户端生成本地密钥与 CSR，私钥不得上传。示例：

```sh
openssl ecparam -name prime256v1 -genkey -noout -out device.key
chmod 600 device.key
openssl req -new -key device.key -out device.csr -subj '/CN=preview'
```

在管理界面为已登记设备上传 CSR 内容，保存返回的客户端证书为 device.crt。公开客户端 CA 填入专用 HTTPS 监听的 mTLS 客户端 CA。服务器 HTTPS 证书使用另一套受信任的服务端证书，不要将客户端 CA 误作服务端信任根。客户端证书有效期最长 90 天，网关以叶证书 SHA256 标识并检查策略。服务授权独立设置。

```sh
curl --cert device.crt --key device.key https://git.example.test:18855/
git -c http.sslCert="$PWD/device.crt" -c http.sslKey="$PWD/device.key" ls-remote https://git.example.test:18855/owner/repo.git
```

不使用 -k、不关闭 Git TLS 校验；Gogs 自身账户/令牌认证保持启用。测试 Git push/pull、未注册证书、撤销后同一 TLS 连接的后续请求。HTTP/3 与明文入口不支持此模式。当前 WebSocket 或已开始的长 HTTP 请求不保证撤销后主动中断。

## SSH / Git SSH

客户端正常生成 SSH 密钥，将公钥指纹登记为 ssh 凭据，授予 ssh:git 服务。每个设备与 SSH 登录名映射到独立后端用户和网关侧后端私钥文件。后端账号仍需自行授权最小仓库范围，后端私钥不得与设备私钥共用。

将后端密钥放在配置目录 identity-ssh-keys 下（权限 0600），固定并独立核实真实后端的主机公钥。不要使用未经确认的 ssh-keyscan 结果作为信任来源。示例 JSON：

```json
{
  "services": [{
    "id": "git",
    "listenAddress": "0.0.0.0:18857",
    "targetAddress": "gogs.internal:22",
    "backendHostKey": "ssh-ed25519 REPLACE_WITH_VERIFIED_BACKEND_HOST_KEY",
    "maxConnections": 16,
    "accounts": [{
      "deviceId": "dev-pc",
      "loginUser": "git",
      "backendUser": "git",
      "backendKeyFile": "git-dev-pc.key",
      "allowedCommands": [
        "git-upload-pack 'owner/repo.git'",
        "git-receive-pack 'owner/repo.git'"
      ]
    }]
  }]
}
```

保存 SSH 配置时重启身份 SSH 监听；失败时停止旧监听，不回退到透明转发。管理员先停用原来占用同一端口的普通端口转发。使用管理界面显示的网关主机公钥设置客户端 known_hosts 后测试：

```sh
git ls-remote ssh://git@git.example.test:18857/owner/repo.git
```

根据实际客户端发送的命令配置精确允许列表，不使用通配符。V1 仅支持单连接单 exec 会话；不支持交互 shell、PTY、SFTP、代理转发、端口隧道或 SSH 证书。需要时后续独立扩展并测试。SSH 连接每秒重新检查设备授权，撤销或到期关闭连接。

## 本地 AI 验收清单

1. 记录镜像 digest、Git commit、Docker 日志及健康检查。保留原版容器及配置。
2. 验证旧站点、IP 敲门、端口代理未受影响。
3. Passkey：两个同公网出口的浏览器互不共享新授权；密码 Cookie 拒绝；删除 Passkey、撤销设备、过期后新请求拒绝。
4. mTLS：未携带证书、其他设备证书、无服务授权、证书撤销均拒绝；有效证书可访问 Git HTTPS；完成真实 Gogs clone/push/pull。
5. SSH：正确公钥和命令允许；错误公钥、错误后端主机密钥、未授权命令及通道拒绝；撤销后新连接及已有连接拒绝；真实 Gogs Git SSH push/pull。
6. 管理界面：创建、撤销、删除设备，签发 CSR，重启持久化，陈旧 revision 保存被拒绝。
7. 确认没有其他公网或 IPv6 路径绕过网关，业务自身认证未关闭。记录问题，不要自动将认证失败降级成 IP 放行。
