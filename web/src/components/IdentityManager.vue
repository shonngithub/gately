<template>
  <el-dialog v-model="visible" title="身份与设备（开发预览）" width="min(1040px, 96vw)" destroy-on-close @closed="clearInvitation">
    <el-alert v-if="error" :title="error" type="error" show-icon :closable="false" />
    <el-alert title="身份策略默认拒绝。mTLS 认证作用于整个监听；请使用专用 HTTPS 监听。不要上传设备私钥。" type="warning" :closable="false" show-icon />
    <el-tabs v-model="tab" v-loading="busy">
      <el-tab-pane label="设备" name="devices">
        <el-button @click="addDevice">添加设备</el-button>
        <div v-for="(d, index) in policy.devices" :key="index" class="identity-row">
          <el-input v-model="d.id" placeholder="设备 ID（唯一）" />
          <el-input v-model="d.name" placeholder="设备名称" />
          <el-select v-model="d.owner" filterable allow-create default-first-option placeholder="用户 ID">
            <el-option v-for="u in users" :key="u.id" :value="u.id" :label="u.name + ' (' + u.id + ')'" />
          </el-select>
          <el-checkbox v-model="d.revoked">撤销</el-checkbox>
          <el-button type="danger" plain @click="removeDevice(index)">删除</el-button>
        </div>
      </el-tab-pane>
      <el-tab-pane label="凭据" name="credentials">
        <el-button @click="addCredential">添加凭据</el-button>
        <div v-for="(c, index) in policy.credentials" :key="index" class="identity-row">
          <el-select v-model="c.deviceId" placeholder="设备">
            <el-option v-for="d in policy.devices" :key="d.id" :value="d.id" :label="d.name || d.id" />
          </el-select>
          <el-select v-model="c.method" placeholder="认证方式">
            <el-option v-for="method in methods" :key="method" :value="method" :label="method" />
          </el-select>
          <el-select v-if="c.method === 'webauthn'" v-model="c.id" filterable allow-create default-first-option placeholder="Passkey 凭据 ID">
            <el-option v-for="pk in userPasskeys(c.deviceId)" :key="pk.id" :value="pk.id" :label="pk.name + ' (' + pk.id + ')'" />
          </el-select>
          <el-input v-else v-model="c.id" placeholder="证书 / SSH 公钥指纹" />
          <el-checkbox v-model="c.revoked">撤销</el-checkbox>
          <el-button type="danger" plain @click="policy.credentials.splice(index, 1)">删除</el-button>
        </div>
        <el-divider>SSH 公钥指纹计算</el-divider>
        <el-input v-model="publicKey" @input="fingerprintResult = ''" type="textarea" :rows="2" placeholder="ssh-ed25519 AAAA...（仅公钥）" />
        <el-button :disabled="busy || !publicKey" @click="fingerprint">计算 SHA256 指纹</el-button>
        <el-input v-if="fingerprintResult" :model-value="fingerprintResult" readonly />
      </el-tab-pane>
      <el-tab-pane label="服务授权" name="grants">
        <el-button @click="addGrant">添加授权</el-button>
        <div v-for="(g, index) in policy.grants" :key="index" class="identity-row">
          <el-select v-model="g.deviceId" placeholder="设备">
            <el-option v-for="d in policy.devices" :key="d.id" :value="d.id" :label="d.name || d.id" />
          </el-select>
          <el-select v-model="g.method" placeholder="认证方式" @change="(v: Method) => { if (!serviceMatches(v, g.serviceId)) g.serviceId = ''}">
            <el-option v-for="method in methods" :key="method" :value="method" :label="method" />
          </el-select>
          <el-select v-model="g.serviceId" filterable allow-create default-first-option placeholder="服务 ID">
            <el-option v-for="s in grantServices.filter(s => serviceMatches(g.method, s.id))" :key="s.id" :value="s.id" :label="s.name + ' (' + s.id + ')'" />
          </el-select>
          <div class="grant-expiry">
            <el-date-picker :model-value="identityDate(g.expiresAt)" type="datetime" :clearable="false" placeholder="本地到期时间" @update:model-value="(v: unknown) => updateExpiry(g, v)" />
            <el-select placeholder="快捷期限" :model-value="undefined" @change="(hours: number) => g.expiresAt = expiryAfter(hours)">
              <el-option v-for="p in grantPresets" :key="p.hours" :value="p.hours" :label="p.label" />
            </el-select>
            <el-tag v-if="Date.parse(g.expiresAt) <= Date.now()" type="danger" size="small">已过期</el-tag>
          </div>
          <el-button type="danger" plain @click="policy.grants.splice(index, 1)">删除</el-button>
        </div>
        <p>授权时间按当前浏览器本地时区显示，保存时自动转换为 UTC。mTLS 按监听授权；Passkey 按站点授权；SSH 按服务授权。</p>
      </el-tab-pane>
      <el-tab-pane label="一键注册" name="enrollment">
        <el-alert v-if="!secureOrigin" title="自动注册必须使用 Gately 直接提供的可信 HTTPS 管理地址；HTTP 不允许创建或兑换注册码。" type="warning" :closable="false" />
        <div class="quick-enrollment">
          <h3>快速登记并授权</h3>
          <p>选择已有设备或新建设备，分配 HTTPS 监听权限，再生成一次性注册码。保存策略会使此前未使用的注册码失效。</p>
          <el-alert v-if="!readyServices.length" title="暂无运行中的 mTLS 监听。先在 Web 服务中创建专用 HTTPS 监听，点击「使用网关客户端 CA」并保存，再打开本页。" type="info" :closable="false" />
          <el-form label-position="top">
            <el-form-item label="设备">
              <el-radio-group v-model="quickMode">
                <el-radio-button value="new">新建设备</el-radio-button>
                <el-radio-button value="existing" :disabled="!activeDevices.length">已有设备</el-radio-button>
              </el-radio-group>
            </el-form-item>
            <template v-if="quickMode === 'new'">
              <el-form-item label="设备名称"><el-input v-model="quickName" placeholder="例如 我的 Windows 电脑" /></el-form-item>
              <el-form-item label="所有者">
                <el-select v-model="quickOwner" filterable allow-create default-first-option placeholder="选择共享用户或输入所有者标识">
                  <el-option v-for="u in users" :key="u.id" :value="u.id" :label="u.name + ' (' + u.id + ')'" />
                </el-select>
              </el-form-item>
              <el-form-item label="设备 ID（自动生成，可修改）"><el-input v-model="quickId" /></el-form-item>
            </template>
            <el-form-item v-else label="已有设备">
              <el-select v-model="quickDevice" filterable placeholder="选择设备">
                <el-option v-for="d in activeDevices" :key="d.id" :value="d.id" :label="(d.name || d.id) + ' (' + d.id + ')'" />
              </el-select>
            </el-form-item>
            <el-form-item label="允许访问的 mTLS 监听">
              <el-select v-model="quickServices" multiple filterable placeholder="选择一个或多个已启用 mTLS 的监听">
                <el-option v-for="s in readyServices" :key="s.id" :value="s.id" :label="s.name" />
              </el-select>
              <div class="form-hint">选定监听下的全部站点均获得访问权限；已有相同授权会更新有效期，不影响其他服务。自动注册要求监听使用网关客户端 CA。</div>
            </el-form-item>
            <el-form-item label="授权有效期（本地时间）">
              <div class="enrollment-actions">
                <el-button v-for="p in grantPresets" :key="p.hours" size="small" @click="quickExpiry = expiryAfter(p.hours)">{{ p.label }}</el-button>
                <el-date-picker :model-value="identityDate(quickExpiry)" type="datetime" :clearable="false" @update:model-value="(v: unknown) => { if (v instanceof Date && Number.isFinite(v.getTime())) quickExpiry = v.toISOString() }" />
              </div>
            </el-form-item>
          </el-form>
          <div class="enrollment-actions">
            <el-button type="primary" :disabled="!quickReady || !secureOrigin" @click="quickEnroll(true)">保存并生成注册码</el-button>
            <el-button :disabled="!quickReady" @click="quickEnroll(false)">仅保存设备与授权</el-button>
          </div>
          <p v-if="policyDirty">其他标签有未保存修改，请先保存或重新加载。</p>
        </div>
        <el-divider>已登记设备的注册码</el-divider>
        <p>也可为已保存且拥有有效 mTLS 授权的设备直接生成注册码。注册码有效期 10 分钟，仅可使用一次；生成新码会使旧码失效。</p>
        <div class="enrollment-actions">
          <el-select v-model="inviteDevice" placeholder="已保存设备">
            <el-option v-for="d in policy.devices.filter(x => !x.revoked)" :key="d.id" :value="d.id" :label="d.name || d.id" />
          </el-select>
          <el-button type="primary" :disabled="busy || !secureOrigin || !inviteEligible || policyDirty" @click="createInvitation">生成注册码</el-button>
          <el-button :disabled="busy" @click="refreshInvitations">刷新</el-button>
        </div>
        <p v-if="policyDirty">存在未保存的身份策略，请先保存再生成注册码。</p>
        <template v-if="issuedInvitation">
          <p>注册码只在此显示一次，请交给目标设备，不要公开分享。</p>
          <el-input :model-value="issuedInvitation.code" readonly />
          <div class="enrollment-actions">
            <el-button type="primary" plain @click="copyInvitation">复制注册码</el-button>
            <el-button plain @click="clearInvitation">隐藏注册码</el-button>
          </div>
          <p>Windows：运行 <code>.\register-device.ps1</code>（默认一键注册），按提示输入 HTTPS 管理地址及注册码。也可使用下面的命令预填地址。</p>
          <el-input :model-value="windowsCommand" readonly /><el-button plain @click="copyCommand">复制 Windows 命令</el-button>
          <p>管理地址：{{ enrollmentOrigin }}（须使用 Gately 直接 HTTPS，且客户端信任其服务端证书）</p>
        </template>
        <el-table :data="invitations" empty-text="暂无有效注册码" size="small">
          <el-table-column prop="deviceId" label="设备 ID" />
          <el-table-column label="到期时间" min-width="170">
            <template #default="{ row }">{{ new Date(row.expiresAt).toLocaleString() }}</template>
          </el-table-column>
          <el-table-column label="操作" width="96">
            <template #default="{ row }"><el-button type="danger" plain size="small" :disabled="busy" @click="revokeInvitation(row.id)">撤销</el-button></template>
          </el-table-column>
        </el-table>
        <p>注册码只存在于服务端内存，重启或保存身份策略后失效。注册成功后刷新身份策略即可查看新证书凭据。</p>
      </el-tab-pane>
      <el-tab-pane label="客户端证书" name="ca">
        <el-button :disabled="busy" @click="getCA">创建 / 获取公开客户端 CA</el-button>
        <el-input v-model="ca" type="textarea" :rows="4" readonly />
        <p>客户端在本机生成私钥和 CSR。此处仅提交 CSR；签发后凭据自动登记，请再为设备分配服务授权。</p>
        <el-select v-model="enrollDevice" placeholder="已保存设备">
          <el-option v-for="d in policy.devices.filter(x => !x.revoked)" :key="d.id" :value="d.id" :label="d.name || d.id" />
        </el-select>
        <el-input v-model="csr" type="textarea" :rows="5" placeholder="-----BEGIN CERTIFICATE REQUEST-----" />
        <el-button :disabled="busy || !csr || !enrollDevice" @click="enroll">签发客户端证书</el-button>
        <el-input v-if="certificate" v-model="certificate" type="textarea" :rows="5" readonly />
        <p>将公开 CA PEM 填入对应 HTTPS 监听器的 mTLS 客户端 CA；客户端证书与本机私钥配合使用。</p>
      </el-tab-pane>
      <el-tab-pane label="SSH 代理" name="ssh">
        <div class="enrollment-actions">
          <el-button type="primary" plain @click="addSSHService">添加 SSH 服务</el-button>
          <el-button :disabled="busy" @click="getHostKey">查看网关 SSH 主机公钥</el-button>
        </div>
        <el-input v-if="hostKey" :model-value="hostKey" readonly type="textarea" :rows="2" />
        <p class="form-hint">独立 SSH 监听；客户端使用设备公钥，网关使用独立后端账号密钥。仅允许精确匹配的 exec 命令，不支持交互 shell、PTY 或隧道。</p>
        <div v-for="(svc, si) in sshConfig.services" :key="si" class="ssh-card">
          <div class="ssh-heading"><strong>{{ svc.id || '新 SSH 服务' }}</strong><el-button type="danger" plain @click="sshConfig.services.splice(si, 1)">删除服务</el-button></div>
          <el-form label-position="top">
            <div class="ssh-grid">
              <el-form-item label="服务 ID"><el-input v-model="svc.id" placeholder="git" /></el-form-item>
              <el-form-item label="监听地址及端口"><el-input v-model="svc.listenAddress" placeholder="0.0.0.0:18957" /></el-form-item>
              <el-form-item label="后端 SSH 地址及端口"><el-input v-model="svc.targetAddress" placeholder="192.168.0.121:22" /></el-form-item>
              <el-form-item label="最大并发（0 = 默认 32）"><el-input-number v-model="svc.maxConnections" :min="0" :max="256" /></el-form-item>
            </div>
            <el-form-item label="后端 SSH 主机公钥（必须通过可信渠道核对）"><el-input v-model="svc.backendHostKey" type="textarea" :rows="2" placeholder="ssh-ed25519 AAAA..." /></el-form-item>
            <div v-for="(acc, ai) in svc.accounts" :key="ai" class="ssh-account">
              <div class="ssh-heading"><strong>设备与后端账号</strong><el-button type="danger" text @click="svc.accounts.splice(ai, 1)">删除账号</el-button></div>
              <div class="ssh-grid">
                <el-form-item label="设备"><el-select v-model="acc.deviceId" filterable><el-option v-for="d in activeDevices" :key="d.id" :value="d.id" :label="d.name || d.id" /></el-select></el-form-item>
                <el-form-item label="连接网关的 SSH 用户"><el-input v-model="acc.loginUser" placeholder="git" /></el-form-item>
                <el-form-item label="后端 SSH 用户"><el-input v-model="acc.backendUser" placeholder="git" /></el-form-item>
                <el-form-item label="网关后端私钥文件名"><el-input v-model="acc.backendKeyFile" placeholder="backend-git.key" /></el-form-item>
              </div>
              <div class="enrollment-actions">
                <el-button :disabled="busy" @click="generateBackendKey(acc)">生成后端密钥</el-button>
                <el-button :disabled="busy || !acc.backendKeyFile || !svc.backendHostKey" @click="testBackend(svc, acc)">测试后端连接</el-button>
              </div>
              <el-input v-if="backendKeys[acc.backendKeyFile]" :model-value="backendKeys[acc.backendKeyFile]" type="textarea" :rows="2" readonly />
              <div v-if="backendKeys[acc.backendKeyFile]" class="form-hint">将上述公钥添加到后端账号的 authorized_keys，私钥保留在网关。</div>
              <el-form-item label="允许的精确命令（每条独立配置）">
                <div v-for="(_, ci) in acc.allowedCommands" :key="ci" class="ssh-command">
                  <el-input v-model="acc.allowedCommands[ci]" placeholder="git-upload-pack 'repo.git'" />
                  <el-button type="danger" text @click="acc.allowedCommands.splice(ci, 1)">删除</el-button>
                </div>
                <el-button text type="primary" @click="acc.allowedCommands.push('')">添加命令</el-button>
              </el-form-item>
              <div class="enrollment-actions">
                <el-input v-model="gitPath" placeholder="Git 仓库路径，如 repo.git" />
                <el-button :disabled="!gitPath" @click="addGitCommands(acc, false)">Git 只读</el-button>
                <el-button :disabled="!gitPath" @click="addGitCommands(acc, true)">Git 读写</el-button>
              </div>
            </div>
            <el-button plain @click="addSSHAccount(svc)">添加设备账号</el-button>
          </el-form>
        </div>
        <el-button type="primary" :disabled="busy" @click="saveSSH">保存并重启 SSH 监听</el-button>
      </el-tab-pane>
    </el-tabs>
    <template #footer>
      <el-button :disabled="busy" @click="reload()">重新加载（放弃未保存修改）</el-button>
      <el-button type="primary" :loading="busy" @click="save">保存身份策略</el-button>
      <el-button @click="visible = false">关闭</el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { api, errorText } from '../api'
import { grantPresets, expiryAfter, identityDate, serviceMatches, prepareMTLSEnrollment, type IdentityMethod as Method, type IdentityGrant as Grant, type IdentityPolicy as Policy } from '../identityEnrollment'

interface Invitation { id: string; deviceId: string; expiresAt: string }
interface IssuedInvitation extends Invitation { code: string }
interface User { id: string; name: string; passkeys?: { id: string; name: string }[] }
const props = defineProps<{ services: { id: string; name: string; mtlsReady?: boolean }[] }>()
const methods: Method[] = ['webauthn', 'mtls', 'ssh']
const base = '/api/webservice/identity'
const visible = ref(false)
const busy = ref(false)
const error = ref('')
const tab = ref('enrollment')
const policy = ref<Policy>({ revision: 0, devices: [], credentials: [], grants: [] })
const users = ref<User[]>([])
const publicKey = ref('')
const fingerprintResult = ref('')
const ca = ref('')
const csr = ref('')
const enrollDevice = ref('')
const certificate = ref('')
const enrollmentOrigin = window.location.origin
const secureOrigin = window.location.protocol === 'https:'
const inviteDevice = ref('')
const invitations = ref<Invitation[]>([])
const issuedInvitation = ref<IssuedInvitation | null>(null)
const savedPolicy = ref('')
const policyDirty = computed(() => JSON.stringify(policy.value) !== savedPolicy.value)
const activeDevices = computed(() => policy.value.devices.filter(d => !d.revoked))
const readyServices = computed(() => props.services.filter(s => s.mtlsReady && serviceMatches('mtls', s.id)))
const quickMode = ref<'new' | 'existing'>('new')
const quickDevice = ref('')
const quickId = ref('')
const quickName = ref('')
const quickOwner = ref('')
const quickServices = ref<string[]>([])
const quickExpiry = ref(expiryAfter(720))
const quickReady = computed(() => !busy.value && !policyDirty.value && !!quickServices.value.length &&
  (quickMode.value === 'new' ? !!quickName.value.trim() && !!quickOwner.value.trim() && !!quickId.value.trim() : !!quickDevice.value))
const inviteEligible = computed(() => activeDevices.value.some(d => d.id === inviteDevice.value) &&
  policy.value.grants.some(g => g.deviceId === inviteDevice.value && g.method === 'mtls' &&
    serviceMatches('mtls', g.serviceId) && Date.parse(g.expiresAt) > Date.now()))
const windowsCommand = computed(() => '.\\register-device.ps1 -Mode Auto -ServerUrl ' + enrollmentOrigin)
function updateExpiry(grant: Grant, value: unknown) {
  if (value instanceof Date && Number.isFinite(value.getTime())) grant.expiresAt = value.toISOString()
}
function resetQuick(serviceId?: string) {
  quickMode.value = activeDevices.value.length ? 'existing' : 'new'
  quickDevice.value = activeDevices.value.length === 1 ? activeDevices.value[0]?.id ?? '' : ''
  inviteDevice.value = quickDevice.value
  quickId.value = 'device-' + Array.from(crypto.getRandomValues(new Uint8Array(6)), n => n.toString(16).padStart(2, '0')).join('')
  quickName.value = ''
  quickOwner.value = ''
  quickServices.value = serviceId && readyServices.value.some(s => s.id === serviceId) ? [serviceId] :
    readyServices.value.length === 1 ? readyServices.value.map(s => s.id) : []
  quickExpiry.value = expiryAfter(720)
}
async function quickEnroll(generate: boolean) {
  if (!quickReady.value || (generate && !secureOrigin)) return
  await task(async () => {
    const create = quickMode.value === 'new'
    const device = create ? { id: quickId.value.trim(), name: quickName.value, owner: quickOwner.value, revoked: false } :
      policy.value.devices.find(d => d.id === quickDevice.value)
    if (!device) throw new Error('请选择设备')
    const next = prepareMTLSEnrollment(policy.value, device, create, quickServices.value, readyServices.value.map(s => s.id), quickExpiry.value)
    setPolicy(await api.put<Policy>(base + '/policy', next))
    invitations.value = []
    clearInvitation()
    quickMode.value = 'existing'
    quickDevice.value = device.id
    inviteDevice.value = device.id
    ElMessage.success('设备及服务授权已保存')
    if (generate) await issueInvitation()
  })
}
function setPolicy(p: Policy) {
  policy.value = normalize(p)
  savedPolicy.value = JSON.stringify(policy.value)
}
function clearInvitation() { issuedInvitation.value = null }
const hostKey = ref('')
interface SSHAccount { deviceId: string; loginUser: string; backendUser: string; backendKeyFile: string; allowedCommands: string[] }
interface SSHService { id: string; listenAddress: string; targetAddress: string; backendHostKey: string; maxConnections: number; accounts: SSHAccount[] }
interface SSHConfig { services: SSHService[] }
const sshConfig = ref<SSHConfig>({ services: [] })
const savedSSHServices = ref<{ id: string; name: string }[]>([])
const grantServices = computed(() => [...props.services, ...savedSSHServices.value])
const backendKeys = ref<Record<string, string>>({})
const gitPath = ref('')
function setSSH(config: SSHConfig) {
  sshConfig.value = { services: (config.services ?? []).map(s => ({ ...s, accounts: (s.accounts ?? []).map(a => ({ ...a, allowedCommands: a.allowedCommands ?? [] })) })) }
  savedSSHServices.value = sshConfig.value.services.map(s => ({ id: 'ssh:' + s.id, name: s.id + ' (' + s.listenAddress + ')' }))
}
function addSSHService() {
  sshConfig.value.services.push({ id: '', listenAddress: '0.0.0.0:18957', targetAddress: '', backendHostKey: '', maxConnections: 0, accounts: [] })
}
function addSSHAccount(svc: SSHService) {
  svc.accounts.push({ deviceId: '', loginUser: '', backendUser: '', backendKeyFile: '', allowedCommands: [] })
}
function addGitCommands(acc: SSHAccount, write: boolean) {
  const path = gitPath.value.trim()
  if (!/^[a-zA-Z0-9_./-]+$/.test(path) || path.startsWith('-')) { ElMessage.warning('请输入不含空格或特殊符号的仓库路径'); return }
  const commands = ["git-upload-pack '" + path + "'"]
  if (write) commands.push("git-receive-pack '" + path + "'")
  acc.allowedCommands = Array.from(new Set([...acc.allowedCommands, ...commands]))
}
async function generateBackendKey(acc: SSHAccount) {
  await task(async () => {
    const key = await api.post<{ file: string; publicKey: string }>(base + '/ssh/backend-key', {})
    acc.backendKeyFile = key.file
    backendKeys.value[key.file] = key.publicKey
    ElMessage.success('密钥已生成，请将公钥安装到后端账号')
  })
}
async function testBackend(svc: SSHService, acc: SSHAccount) {
  await task(async () => {
    await api.post(base + '/ssh/test-backend', { targetAddress: svc.targetAddress, backendHostKey: svc.backendHostKey, backendUser: acc.backendUser, backendKeyFile: acc.backendKeyFile })
    ElMessage.success('后端主机公钥验证与 SSH 账号认证成功')
  })
}
function normalize(p: Policy): Policy {
  return { revision: p.revision, devices: p.devices ?? [], credentials: p.credentials ?? [], grants: p.grants ?? [] }
}
async function task(fn: () => Promise<void>) {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try { await fn() } catch (e) { error.value = errorText(e) } finally { busy.value = false }
}
async function reload(serviceId?: string) {
  await task(async () => {
    const [p, settings, ssh, pending] = await Promise.all([
      api.get<Policy>(base + '/policy'),
      api.get<{ authUsers?: User[] }>('/api/webservice/settings'),
      api.get<SSHConfig>(base + '/ssh'),
      api.get<Invitation[]>(base + '/enrollment-invites'),
    ])
    setPolicy(p)
    invitations.value = pending
    clearInvitation()
    users.value = settings.authUsers ?? []
    setSSH(ssh)
    resetQuick(serviceId)
  })
}
function open(serviceId?: string) {
  visible.value = true
  tab.value = 'enrollment'
  void reload(serviceId)
}
defineExpose({ open })
function addDevice() {
  policy.value.devices.push({ id: '', name: '', owner: '', revoked: false })
}
function removeDevice(index: number) {
  const id = policy.value.devices[index]?.id
  policy.value.devices.splice(index, 1)
  policy.value.credentials = policy.value.credentials.filter(c => c.deviceId !== id)
  policy.value.grants = policy.value.grants.filter(g => g.deviceId !== id)
}
function addCredential() {
  policy.value.credentials.push({ id: '', deviceId: '', method: 'webauthn', revoked: false })
}
function addGrant() {
  policy.value.grants.push({ deviceId: '', serviceId: '', method: 'mtls', expiresAt: expiryAfter(720) })
}
function userPasskeys(deviceId: string) {
  const owner = policy.value.devices.find(d => d.id === deviceId)?.owner
  return users.value.find(u => u.id === owner)?.passkeys ?? []
}
async function save() {
  await task(async () => {
    setPolicy(await api.put<Policy>(base + '/policy', policy.value))
    invitations.value = []
    clearInvitation()
    ElMessage.success('身份策略已保存')
  })
}
async function fingerprint() {
  await task(async () => { fingerprintResult.value = (await api.post<{ id: string }>(base + '/ssh/fingerprint', { publicKey: publicKey.value })).id })
}
async function getCA() {
  await task(async () => { ca.value = (await api.post<{ certificate: string }>(base + '/ca', {})).certificate })
}
async function enroll() {
  await task(async () => {
    // Save the editable policy first; optimistic revision prevents stale overwrites.
    setPolicy(await api.put<Policy>(base + '/policy', policy.value))
    invitations.value = []
    clearInvitation()
    const result = await api.post<{ certificate: string; ca: string }>(base + '/certificates', { deviceId: enrollDevice.value, csr: csr.value })
    certificate.value = result.certificate
    ca.value = result.ca
    setPolicy(await api.get<Policy>(base + '/policy'))
  })
}
async function loadInvitations() {
  invitations.value = await api.get<Invitation[]>(base + '/enrollment-invites')
  if (issuedInvitation.value && !invitations.value.some(i => i.id === issuedInvitation.value?.id)) clearInvitation()
}
async function refreshInvitations() {
  await task(loadInvitations)
}
async function issueInvitation() {
  clearInvitation()
  issuedInvitation.value = await api.post<IssuedInvitation>(base + '/enrollment-invites', { deviceId: inviteDevice.value })
  await loadInvitations()
  ElMessage.success('注册码已生成')
}
async function createInvitation() {
  if (!inviteEligible.value || policyDirty.value || !secureOrigin) return
  await task(issueInvitation)
}
async function copyCommand() {
  try {
    await navigator.clipboard.writeText(windowsCommand.value)
    ElMessage.success('命令已复制')
  } catch { ElMessage.warning('请手动复制命令') }
}
async function revokeInvitation(id: string) {
  await task(async () => {
    await api.del(base + '/enrollment-invites/' + encodeURIComponent(id))
    await loadInvitations()
    ElMessage.success('注册码已撤销')
  })
}
async function copyInvitation() {
  if (!issuedInvitation.value) return
  try {
    await navigator.clipboard.writeText(issuedInvitation.value.code)
    ElMessage.success('注册码已复制')
  } catch {
    ElMessage.warning('请手动复制注册码')
  }
}
async function getHostKey() {
  await task(async () => { hostKey.value = (await api.post<{ publicKey: string }>(base + '/ssh/host-key', {})).publicKey })
}
async function saveSSH() {
  try { await ElMessageBox.confirm('保存会重启所有 SSH 代理监听，当前连接将断开。', '应用 SSH 配置', { type: 'warning' }) } catch { return }
  await task(async () => {
    setSSH(await api.put<SSHConfig>(base + '/ssh', sshConfig.value))
    ElMessage.success('SSH 配置已应用')
  })
}
</script>

<style scoped>
.ssh-card, .ssh-account { border: 1px solid var(--el-border-color); border-radius: 8px; padding: 14px; margin: 14px 0; }
.ssh-heading { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 12px; }
.ssh-grid { display: grid; grid-template-columns: repeat(2, minmax(0,1fr)); gap: 0 16px; }
.ssh-grid .el-select { width: 100%; }
.ssh-command { display: flex; gap: 8px; width: 100%; margin-bottom: 8px; }
.el-tab-pane > .el-input, .el-tab-pane > .el-button, .el-tab-pane > p { margin: 8px 0; }
@media (max-width: 700px) { .ssh-grid { grid-template-columns: 1fr; } }
.identity-row { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)) auto auto; align-items: center; gap: 8px; margin: 12px 0; }
.enrollment-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin: 12px 0; }
.enrollment-actions .el-select { min-width: 200px; flex: 1; }
.quick-enrollment { border: 1px solid var(--el-border-color); border-radius: 8px; padding: 16px; }
.quick-enrollment .el-select { width: 100%; }
.grant-expiry { display: flex; flex-direction: column; gap: 6px; min-width: 0; }
.grant-expiry .el-date-editor, .grant-expiry .el-select { width: 100%; }
.form-hint { color: var(--el-text-color-secondary); font-size: 12px; line-height: 1.6; }
.identity-row:has(.grant-expiry) { grid-template-columns: repeat(3,minmax(0,1fr)) minmax(180px,1.4fr) auto; }
@media (max-width: 700px) { .identity-row:has(.grant-expiry) { grid-template-columns: 1fr; } }
.el-alert, .el-textarea, .el-divider { margin-bottom: 10px; }
@media (max-width: 700px) { .identity-row { grid-template-columns: 1fr; } }
</style>
