# Gately 设备客户端（开发预览）

## 当前版本：Windows PowerShell 注册工具

本工具兼容现有 Identity Gateway V1 的「客户端证书」页面。此阶段仍由管理员签发 CSR；不需要 OpenSSL，也不会生成可复制的 device.key 文件。私钥由 Windows 当前用户的 CNG 软件密钥存储生成，设置为不可导出。它不是 TPM 强制绑定或物理设备证明。

### 准备

1. Gately 后台：Web 服务 → 身份与设备 → 设备，创建唯一设备 ID（例如 `test-pc`），指定所有者，保存身份策略。
2. 客户端证书：创建 / 获取公开客户端 CA。只需为该 CA 初始化一次。
3. 对测试 HTTPS 监听器启用 mTLS，填入该公开客户端 CA，保存配置。
4. 在服务授权中将当前设备授权给指定监听器（服务 ID 为 `listener:<监听器 key>`，认证方式 mTLS，设置有效期），保存策略。
5. 在要使用服务的 Windows 用户下运行脚本，不需要提升为管理员。隔离测试容器和现有正式容器的端口、配置和 CA。

### 运行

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

## 第二阶段：一键注册协议（待开发）

管理员创建设备、分配服务权限，生成短有效期、单次使用注册邀请。客户端仅需服务 HTTPS 地址/端口与注册码：

1. 本地生成不可导出的密钥和 CSR。
2. 通过已验证的 HTTPS 发送 CSR 和短期邀请。
3. 服务端检查邀请、设备状态、CSR 签名和公钥算法；签发证书并登记指纹；消费邀请。
4. 客户端安装或保存证书、验证私钥关联并连接已授权服务。
5. 续期时再以当前设备凭据认证，使用新密钥签发；安全切换后撤销旧凭据。

协议拟增加管理员创建/撤销邀请接口以及由一次性令牌保护的公开 enrollment 接口。令牌必须具备足够随机性，服务端仅保存哈希、有效期和设备范围，原子消费、限制请求速率及体积；不记录原始令牌。邀请不得授予客户端设置身份策略的能力。禁止 HTTP 注册、跳过证书校验、保存管理员口令或上传设备私钥。保留现有手工签发作为恢复路径。

## 第三阶段：正式客户端

- Windows EXE：原生 Windows 密钥/证书存储；增加可选 TPM 保护；支持配置多个服务地址和端口。
- Android APK：Android Keystore，优先硬件支持；App 内 mTLS 使用不可导出密钥。若需要系统浏览器使用身份，则另设计 Android KeyChain 证书安装、用户确认及兼容性流程，不应假定 App 私钥可自动共享给 Chrome。
- 统一功能页：服务、设备证书、敲门、日志、设置。敲门复用现有认证与服务放行协议，不得绕过启用 mTLS 的服务。客户端不保存管理员口令。
- GitHub Actions 分别构建 Windows EXE 与 Android APK，发布至 Release；分别处理签名密钥与发布权限。
- 客户端设备注册与敲门应独立工作：注册一次；敲门按需发起，有效期由服务端策略控制。
