# Gately 设备客户端（开发预览）

## 当前版本：Windows PowerShell 注册工具

本工具支持「一键注册」的一次性注册码，也兼容现有 Identity Gateway V1 的「客户端证书」手工签发流程。无需 OpenSSL，不会生成可复制的 device.key 文件。私钥由 Windows 当前用户的 CNG 软件密钥存储生成，设置为不可导出。它不是 TPM 强制绑定或物理设备证明。

### 准备

1. Gately 后台：Web 服务 → 创建专用 HTTPS 监听，配置反向代理站点。在编辑监听中点击「使用网关客户端 CA」，确认后保存。该操作自动创建或复用公开客户端 CA，并关闭该监听的明文入口与 HTTP/3；所有站点将要求设备证书及授权。
2. 在监听卡片点击「注册 / 授权设备」，或进入「身份与设备 → 一键注册」。选择新建或已有设备、所有者（新设备）、需授权的 mTLS 监听和本地有效期。
3. 在可信 HTTPS 管理端点击「保存并生成注册码」，同一操作完成设备登记与服务授权，再签发短期一次性注册码；HTTP 管理端仅允许保存设备与授权。
4. 在要使用服务的 Windows 用户下运行脚本，不需要提升为管理员。隔离测试容器和现有正式容器的端口、配置和 CA。

### 一键运行（推荐）

在 Gately 证书管理中配置受客户端信任的服务端 HTTPS 证书，并在系统设置中启用管理 HTTPS 监听（`httpsListen`）。例如监听容器内 `16682`，Docker 额外映射 `16682:16682`；使用证书 SAN 匹配的域名访问管理端，而不是现有纯 HTTP 地址。当前注册 API 仅接受直接在 Gately 终止的 TLS 1.2+，不信任客户端自行提供的反向代理头。不要绕过 TLS 校验或把客户端签发 CA 当作服务端信任根。

执行上述步骤后，直接运行脚本（默认 Auto，提示输入管理 HTTPS 地址和注册码）：

```powershell
.\register-device.ps1
```

也可以显式预填管理地址：

```powershell
.\register-device.ps1 -Mode Auto -ServerUrl https://gately.example:16682
```

将示例地址改为实际 HTTPS 管理地址。在脚本的隐藏输入提示中粘贴注册码；无需输入设备 ID、自行生成或复制 CSR、手工贴证书、登录管理后台、安装 OpenSSL 或提升权限。脚本自动提交 CSR、接收并安装证书。浏览器访问受保护的 HTTPS 服务时选择该设备证书。

注册码只显示一次、10 分钟有效、限一次成功兑换，单设备新码使旧码失效。重新保存身份策略或服务端重启会使尚未使用的码失效，已签发证书不受影响。注册失败时如已取得公开叶证书，可用相同注册码和地址重跑脚本从本地恢复；请求响应丢失且服务端已消费时，需管理员生成新码并检查旧凭据。

### 手工签发（兼容旧镜像）

```powershell
.\register-device.ps1 -DeviceId test-pc -ServerUrl http://192.168.0.121:16681
```

将示例 IP/端口替换成自己的后台地址；生产应使用可信 HTTPS。脚本将 CSR 复制至剪贴板，并打开后台。选择设备 → 粘贴 CSR → 签发客户端证书，复制返回的设备证书 PEM（不是 CA），返回脚本窗口按 Enter。也可以分两步操作：

```powershell
.\register-device.ps1 -Mode Prepare -DeviceId test-pc
.\register-device.ps1 -Mode Accept -DeviceId test-pc -CertificateFile D:\device.crt
```

若首次执行从 Internet 下载的脚本被策略阻止，请先查看源代码，确认可信后对该文件执行 `Unblock-File .\register-device.ps1`，不必全局关闭执行策略。

工作路径：`%LOCALAPPDATA%\Gately\Enrollment\<DeviceId>`。私钥不在该目录；CSR 与公开证书可保存。签发或安装失败时，保留原 CSR 再执行 Accept，避免重复生成密钥。已正确安装的设备证书会被脚本识别，不会重新生成 CSR。当前脚本不提供自动续期、TPM 强制保护或自动清理旧凭据。

### 验收

- 在 Edge/Chrome（同一 Windows 用户）访问受保护的 HTTPS 端口并选中设备证书。
- 使用同局域网的未注册设备访问，应在 TLS/认证阶段被拒绝。
- 后台撤销设备/凭据或删除服务授权，关闭原连接后再次访问，应被拒绝。
- 检查客户端证书存储：`certmgr.msc` → 个人 → 证书，证书应有关联私钥。
- 检查后端原始端口不能绕开 Gately。服务端 HTTPS 证书仍必须受客户端信任；不要将客户端签发 CA 无条件导入系统受信任根。

## 一键注册协议（已实现）

- 管理端（现有权限认证）：`POST /api/webservice/identity/enrollment-invites`，JSON `{"deviceId":"test-pc"}`；返回 `id`、`deviceId`、`expiresAt`、`code`。GET 仅列有效邀请元数据；DELETE `/.../{id}` 撤销。
- 客户端：`POST /api/webservice/public/identity/enroll`，`Authorization: Bearer <code>`，JSON `{"csr":"-----BEGIN CERTIFICATE REQUEST-----..."}`。返回 `id`、`certificate`、公开 `ca` 和 `expiresAt`。不接受客户端设备 ID 或权限字段，设备身份由邀请码确定。
- 注册码格式 `gately1.<deviceId>.<256-bit-base64url>`；仅内存保存 SHA-256 摘要，不保存原始码。最多 128 个待处理邀请、每码最多 5 次 CSR 提交、最多 8 个并发授权注册请求；请求体和证书大小有限制。
- 签发和指纹持久化在策略锁下完成，成功后消费邀请，阻止并发重放。公开入口仅通过有效邀请认证，并遵守现有安全入口、内网限制和封禁规则。客户端证书 CA 不会被加入 Windows 系统受信任根。
- Windows 自动注册工作目录：`%LOCALAPPDATA%\Gately\Enrollment\auto\<hash>`，仅保存公开 CSR 与证书；哈希包含服务器源及注册码，原始注册码不落盘。
- 证书续期与硬件密钥证明为后续功能；现有证书最长 90 天，以 CA 有效期为上限。证书/设备撤销与服务授权在 Gately 后台管理。自动注册成功不代表目标服务已连通，须再访问受保护端口验收。

## 第三阶段：正式客户端

- Windows EXE：原生 Windows 密钥/证书存储；增加可选 TPM 保护；支持配置多个服务地址和端口。
- Android APK：Android Keystore，优先硬件支持；App 内 mTLS 使用不可导出密钥。若需要系统浏览器使用身份，则另设计 Android KeyChain 证书安装、用户确认及兼容性流程，不应假定 App 私钥可自动共享给 Chrome。
- 统一功能页：服务、设备证书、敲门、日志、设置。敲门复用现有认证与服务放行协议，不得绕过启用 mTLS 的服务。客户端不保存管理员口令。
- GitHub Actions 分别构建 Windows EXE 与 Android APK，发布至 Release；分别处理签名密钥与发布权限。
- 客户端设备注册与敲门应独立工作：注册一次；敲门按需发起，有效期由服务端策略控制。
