export type IdentityMethod = 'webauthn' | 'mtls' | 'ssh'
export interface IdentityDevice { id: string; name?: string; owner: string; revoked: boolean }
export interface IdentityCredential { id: string; deviceId: string; method: IdentityMethod; revoked: boolean; expiresAt?: string }
export interface IdentityGrant { deviceId: string; serviceId: string; method: IdentityMethod; expiresAt: string }
export interface IdentityPolicy { revision: number; devices: IdentityDevice[]; credentials: IdentityCredential[]; grants: IdentityGrant[] }

export const grantPresets = [
  { label: '1 小时', hours: 1 }, { label: '1 天', hours: 24 },
  { label: '7 天', hours: 168 }, { label: '30 天', hours: 720 }, { label: '90 天', hours: 2160 },
]
export function expiryAfter(hours: number, now = Date.now()): string {
  return new Date(now + hours * 3600000).toISOString()
}
export function identityDate(value: string): Date | undefined {
  const date = new Date(value)
  return Number.isFinite(date.getTime()) ? date : undefined
}
export function serviceMatches(method: IdentityMethod, id: string) {
  return id.startsWith({ mtls: 'listener:', webauthn: 'site:', ssh: 'ssh:' }[method])
}

// Explicitly selected grants are renewed; never change unrelated grants/credentials.
export function prepareMTLSEnrollment(
  policy: IdentityPolicy, device: IdentityDevice, create: boolean,
  serviceIds: string[], readyServices: string[], expiresAt: string, now = Date.now(),
): IdentityPolicy {
  const id = device.id.trim()
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id)) throw new Error('设备 ID 不合法')
  const existing = policy.devices.find(d => d.id === id)
  if (create ? !!existing : !existing || existing.revoked) throw new Error('设备已存在、未保存或已撤销')
  if (create && (!device.name?.trim() || !device.owner.trim())) throw new Error('请填写设备名称和所有者')
  const ids = [...new Set(serviceIds)]
  if (!ids.length || ids.some(s => !serviceMatches('mtls', s) || !readyServices.includes(s))) {
    throw new Error('请选择已启用 mTLS 的监听')
  }
  if (!(Date.parse(expiresAt) > now)) throw new Error('授权到期时间必须晚于当前时间')
  return {
    ...policy,
    devices: create ? [...policy.devices, { id, name: device.name?.trim(), owner: device.owner.trim(), revoked: false }] : [...policy.devices],
    credentials: [...policy.credentials],
    grants: [
      ...policy.grants.filter(g => !(g.deviceId === id && g.method === 'mtls' && ids.includes(g.serviceId))),
      ...ids.map(serviceId => ({ deviceId: id, method: 'mtls' as const, serviceId, expiresAt })),
    ],
  }
}
