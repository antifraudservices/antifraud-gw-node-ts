type OpenBaoSignerConfig = Readonly<{
  origin: string
  mount: string
  keyName: string
  keyVersion: number
  keyId: string
  allowLoopbackTest?: true
}>

const routeSegment = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/u
const keyReference = /^[^\s\p{Cc}]{1,256}$/u
const issuerProfile = 'offline-invoice-issuer-status-v1'
const fulfillmentProfile = 'offline-invoice-fulfillment-trust-v1'
const maxResponseBytes = 16 * 1024
const signatureBytes = 3309

async function readSignature(response: Response, prefix: string): Promise<Buffer> {
  const stream = response.body?.getReader()
  if (!stream) throw new Error('OpenBao invoice status signing is unavailable.')
  const parts: Uint8Array[] = []
  let size = 0
  try {
    while (true) {
      const {done, value} = await stream.read()
      if (done) break
      size += value.byteLength
      if (size > maxResponseBytes) {
        await stream.cancel()
        throw new Error('OpenBao invoice status signing is unavailable.')
      }
      parts.push(value)
    }
  } finally {
    stream.releaseLock()
  }
  let signature: unknown
  try {
    signature = JSON.parse(Buffer.concat(parts, size).toString('utf8'))?.data?.signature
  } catch {
    throw new Error('OpenBao returned an invalid invoice status response.')
  }
  if (typeof signature !== 'string' || !signature.startsWith(prefix)) {
    throw new Error('OpenBao returned an unexpected invoice status key version.')
  }
  const encoded = signature.slice(prefix.length)
  const bytes = Buffer.from(encoded, 'base64')
  if (bytes.byteLength !== signatureBytes || bytes.toString('base64') !== encoded) {
    throw new Error('OpenBao returned an invalid invoice status signature.')
  }
  return bytes
}

/** Reuse the exact invoice status signer port with a separately administered ML-DSA-65 Transit key. */
export function createOpenBaoOfflineInvoiceSigner(
  config: OpenBaoSignerConfig,
  getCredential: () => Promise<string | undefined>,
) {
  const {origin, mount, keyName, keyVersion, keyId, allowLoopbackTest} = config
  const endpoint = new URL(origin)
  const loopback = allowLoopbackTest && ['127.0.0.1', '[::1]'].includes(endpoint.hostname)
  if ((endpoint.protocol !== 'https:' && !(loopback && endpoint.protocol === 'http:'))
    || endpoint.username || endpoint.password || endpoint.search || endpoint.hash || endpoint.pathname !== '/'
    || typeof mount !== 'string' || !routeSegment.test(mount) || typeof keyName !== 'string' || !routeSegment.test(keyName)
    || typeof keyId !== 'string' || !keyReference.test(keyId)
    || !Number.isSafeInteger(keyVersion) || keyVersion < 1) throw new TypeError('Invalid OpenBao invoice status signer configuration.')
  const url = new URL(`/v1/${mount}/sign/${keyName}`, endpoint.origin)
  const prefix = `vault:v${keyVersion}:`
  const header = Buffer.from(JSON.stringify({alg: 'ML-DSA-65', kid: keyId, b64: false, crit: ['b64']})).toString('base64url')
  const protectedPrefix = Buffer.from(header + '.')

  return async (requestedKeyId: string, bytes: Uint8Array): Promise<string> => {
    if (requestedKeyId !== keyId || !(bytes instanceof Uint8Array) || !bytes.byteLength || bytes.byteLength > 512 * 1024) {
      throw new TypeError('Invalid invoice status signing input.')
    }
    const payload = Buffer.from(bytes)
    let profile: unknown
    try {
      profile = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(payload))?.profile
    } catch {
      throw new TypeError('Invalid invoice status signing input.')
    }
    if ((profile !== issuerProfile && profile !== fulfillmentProfile)
      || (profile === issuerProfile && payload.byteLength > 16 * 1024)) throw new TypeError('Invalid invoice status signing input.')

    const token = await getCredential()
    if (!token) throw new Error('OpenBao invoice status signing is unavailable.')
    const transcript = Buffer.concat([protectedPrefix, payload])
    const response = await fetch(url, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(10_000),
      headers: {'x-vault-token': token, 'content-type': 'application/json', accept: 'application/json'},
      body: JSON.stringify({input: transcript.toString('base64'), key_version: keyVersion}),
    })
    if (!response.ok) {
      await response.body?.cancel()
      throw new Error('OpenBao invoice status signing is unavailable.')
    }
    const signed = await readSignature(response, prefix)
    return header + '..' + signed.toString('base64url')
  }
}
