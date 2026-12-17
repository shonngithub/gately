<template>
  <el-dialog v-model="visible" title="身份与设备（开发预览）" width="min(1040px, 96vw)" destroy-on-close>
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
import { ref } from 'vue'
import { ElMessage } from 'element-plus'
import { api, errorText } from '../api'

type Method = 'webauthn' | 'mtls' | 'ssh'
interface Device { id: string; name?: string; owner: string; revoked: boolean }
interface Credential { id: string; deviceId: string; method: Method; revoked: boolean; expiresAt?: string }
interface Grant { deviceId: string; serviceId: string; method: Method; expiresAt: string }
interface Policy { revision: number; devices: Device[]; credentials: Credential[]; grants: Grant[] }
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
    const [p, settings, ssh] = await Promise.all([
      api.get<Policy>(base + '/policy'),
      api.get<{ authUsers?: User[] }>('/api/webservice/settings'),
      api.get<unknown>(base + '/ssh'),
    ])
    policy.value = normalize(p)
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
    policy.value = normalize(await api.put<Policy>(base + '/policy', policy.value))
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
    policy.value = normalize(await api.put<Policy>(base + '/policy', policy.value))
    const result = await api.post<{ certificate: string; ca: string }>(base + '/certificates', { deviceId: enrollDevice.value, csr: csr.value })
    certificate.value = result.certificate
    ca.value = result.ca
    policy.value = normalize(await api.get<Policy>(base + '/policy'))
  })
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
.el-alert, .el-textarea, .el-divider { margin-bottom: 10px; }
@media (max-width: 700px) { .identity-row { grid-template-columns: 1fr; } }
</style>
