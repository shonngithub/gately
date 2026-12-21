<template>
  <el-dialog v-model="visible" title="身份与设备（开发预览）" width="min(1040px, 96vw)" destroy-on-close @closed="clearInvitation">
    <el-alert v-if="error" :title="error" type="error" show-icon :closable="false" />
    <el-alert title="身份策略默认拒绝。请先保存设备与授权，再启用相应服务的身份认证。请勿粘贴设备私钥。" type="warning" :closable="false" show-icon />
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
        <el-input v-model="publicKey" type="textarea" :rows="2" placeholder="ssh-ed25519 AAAA...（仅公钥）" />
        <el-button :disabled="busy || !publicKey" @click="fingerprint">计算 SHA256 指纹</el-button>
        <el-input v-if="fingerprintResult" :model-value="fingerprintResult" readonly />
      </el-tab-pane>
      <el-tab-pane label="服务授权" name="grants">
        <el-button @click="addGrant">添加授权</el-button>
        <div v-for="(g, index) in policy.grants" :key="index" class="identity-row">
          <el-select v-model="g.deviceId" placeholder="设备">
            <el-option v-for="d in policy.devices" :key="d.id" :value="d.id" :label="d.name || d.id" />
          </el-select>
          <el-select v-model="g.method" placeholder="认证方式">
            <el-option v-for="method in methods" :key="method" :value="method" :label="method" />
          </el-select>
          <el-select v-model="g.serviceId" filterable allow-create default-first-option placeholder="服务 ID">
            <el-option v-for="s in services" :key="s.id" :value="s.id" :label="s.name + ' (' + s.id + ')'" />
          </el-select>
          <el-input v-model="g.expiresAt" placeholder="UTC RFC3339 到期时间" />
          <el-button type="danger" plain @click="policy.grants.splice(index, 1)">删除</el-button>
        </div>
        <p>服务 ID：mTLS 为 listener:监听ID；Passkey 为 site:监听ID/站点ID；SSH 为 ssh:服务ID。到期时间如 2027-01-01T00:00:00Z。</p>
      </el-tab-pane>
      <el-tab-pane label="一键注册" name="enrollment">
        <el-alert v-if="!secureOrigin" title="自动注册必须使用 Gately 直接提供的可信 HTTPS 管理地址；HTTP 不允许创建或兑换注册码。" type="warning" :closable="false" />
        <p>先在设备和服务授权页保存设备及有效 mTLS 授权。注册码有效期 10 分钟，仅可使用一次；再次生成会使该设备的旧码失效。</p>
        <div class="enrollment-actions">
          <el-select v-model="inviteDevice" placeholder="已保存设备">
            <el-option v-for="d in policy.devices.filter(x => !x.revoked)" :key="d.id" :value="d.id" :label="d.name || d.id" />
          </el-select>
          <el-button type="primary" :disabled="busy || !secureOrigin || !inviteDevice || policyDirty" @click="createInvitation">生成注册码</el-button>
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
          <p>Windows：运行 register-device.ps1 -Mode Auto -ServerUrl {{ enrollmentOrigin }}，按提示输入注册码。</p>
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
        <el-button :disabled="busy" @click="getHostKey">查看网关 SSH 主机公钥</el-button>
        <el-input v-if="hostKey" v-model="hostKey" type="textarea" :rows="2" readonly />
        <p>配置 SSH 服务与设备对应的独立后端账号。后端私钥文件放在配置目录 identity-ssh-keys 下。仅允许精确匹配的 exec 命令；不支持 shell、PTY 或隧道。</p>
        <el-input v-model="sshText" type="textarea" :rows="14" />
        <el-button type="primary" :disabled="busy" @click="saveSSH">保存并重启 SSH 监听</el-button>
      </el-tab-pane>
    </el-tabs>
    <template #footer>
      <el-button :disabled="busy" @click="reload">重新加载（放弃未保存修改）</el-button>
      <el-button type="primary" :loading="busy" @click="save">保存身份策略</el-button>
      <el-button @click="visible = false">关闭</el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { api, errorText } from '../api'

type Method = 'webauthn' | 'mtls' | 'ssh'
interface Device { id: string; name?: string; owner: string; revoked: boolean }
interface Credential { id: string; deviceId: string; method: Method; revoked: boolean; expiresAt?: string }
interface Grant { deviceId: string; serviceId: string; method: Method; expiresAt: string }
interface Policy { revision: number; devices: Device[]; credentials: Credential[]; grants: Grant[] }
interface Invitation { id: string; deviceId: string; expiresAt: string }
interface IssuedInvitation extends Invitation { code: string }
interface User { id: string; name: string; passkeys?: { id: string; name: string }[] }
defineProps<{ services: { id: string; name: string }[] }>()
const methods: Method[] = ['webauthn', 'mtls', 'ssh']
const base = '/api/webservice/identity'
const visible = ref(false)
const busy = ref(false)
const error = ref('')
const tab = ref('devices')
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
function setPolicy(p: Policy) {
  policy.value = normalize(p)
  savedPolicy.value = JSON.stringify(policy.value)
}
function clearInvitation() { issuedInvitation.value = null }
const hostKey = ref('')
const sshText = ref('{"services":[]}')
function normalize(p: Policy): Policy {
  return { revision: p.revision, devices: p.devices ?? [], credentials: p.credentials ?? [], grants: p.grants ?? [] }
}
async function task(fn: () => Promise<void>) {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try { await fn() } catch (e) { error.value = errorText(e) } finally { busy.value = false }
}
async function reload() {
  await task(async () => {
    const [p, settings, ssh, pending] = await Promise.all([
      api.get<Policy>(base + '/policy'),
      api.get<{ authUsers?: User[] }>('/api/webservice/settings'),
      api.get<unknown>(base + '/ssh'),
      api.get<Invitation[]>(base + '/enrollment-invites'),
    ])
    setPolicy(p)
    invitations.value = pending
    clearInvitation()
    users.value = settings.authUsers ?? []
    sshText.value = JSON.stringify(ssh, null, 2)
  })
}
function open() {
  visible.value = true
  tab.value = 'devices'
  void reload()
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
  policy.value.grants.push({ deviceId: '', serviceId: '', method: 'webauthn', expiresAt: new Date(Date.now() + 3600000).toISOString() })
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
async function createInvitation() {
  await task(async () => {
    clearInvitation()
    issuedInvitation.value = await api.post<IssuedInvitation>(base + '/enrollment-invites', { deviceId: inviteDevice.value })
    await loadInvitations()
    ElMessage.success('注册码已生成')
  })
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
  await task(async () => {
    sshText.value = JSON.stringify(await api.put<unknown>(base + '/ssh', JSON.parse(sshText.value)), null, 2)
    ElMessage.success('SSH 配置已应用')
  })
}
</script>

<style scoped>
.identity-row { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)) auto auto; align-items: center; gap: 8px; margin: 12px 0; }
.enrollment-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin: 12px 0; }
.enrollment-actions .el-select { min-width: 200px; flex: 1; }
.el-alert, .el-textarea, .el-divider { margin-bottom: 10px; }
@media (max-width: 700px) { .identity-row { grid-template-columns: 1fr; } }
</style>
