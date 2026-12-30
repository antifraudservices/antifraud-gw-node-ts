import {createHash, createPublicKey, verify} from 'node:crypto'
import {GoogleAuth} from 'google-auth-library'
import {isJwkThumbprintSha256Urn, toJwkThumbprintSha256Urn} from 'antifraud-data-utils-ts/jwk-thumbprints'

type ManagedJwtKey = Readonly<{
  issuer: string
  kid: string
  keyVersion: string
  publicKeyThumbprint: string
}>

type KmsTransport = Readonly<{
  getAccessToken(): Promise<string | null | undefined>
  fetch?: typeof fetch
}>

const versionPattern = /^projects\/[A-Za-z0-9_-]+\/locations\/[a-z0-9-]+\/keyRings\/[A-Za-z0-9_-]+\/cryptoKeys\/[A-Za-z0-9_-]+\/cryptoKeyVersions\/[1-9][0-9]*$/u
const pkcs1Sha256Pattern = /^RSA_SIGN_PKCS1_(2048|3072|4096)_SHA256$/u

/** Signs short-lived approval receipts without loading or exporting the managed private key. */
export async function createKmsReviewedWalletReceiptSigner(config: ManagedJwtKey, suppliedTransport?: KmsTransport) {
  const {jwk, signJwt} = await openKmsJwtSigner(config, 'JWT', suppliedTransport)
  return {jwk, signReceipt: signJwt}
}

/** Sign RFC 9068 access tokens through a dedicated managed issuer key. */
export async function createKmsDocumentAccessTokenSigner(config: ManagedJwtKey, suppliedTransport?: KmsTransport) {
  const {jwk, signJwt} = await openKmsJwtSigner(config, 'at+jwt', suppliedTransport)
  return {jwk, signAccessToken: signJwt}
}

async function openKmsJwtSigner(config: ManagedJwtKey, typ: 'JWT' | 'at+jwt', suppliedTransport?: KmsTransport) {
  const {issuer, kid, keyVersion, publicKeyThumbprint} = config
  const purpose = typ === 'JWT' ? 'receipt' : 'access token'
  if (typeof issuer !== 'string' || !issuer || /\s/u.test(issuer) || typeof kid !== 'string' || !kid || /\s/u.test(kid)
    || !versionPattern.test(keyVersion) || !isJwkThumbprintSha256Urn(publicKeyThumbprint)) {
    throw new Error(`Invalid managed ${purpose} key configuration.`)
  }
  const auth = suppliedTransport ?? new GoogleAuth({scopes: ['https://www.googleapis.com/auth/cloudkms']})
  const fetchResponse = suppliedTransport?.fetch ?? fetch
  const versionUrl = 'https://cloudkms.googleapis.com/v1/' + keyVersion
  const request = async (operation: '/publicKey' | ':asymmetricSign', body?: object): Promise<Record<string, unknown>> => {
    const accessToken = await auth.getAccessToken()
    if (!accessToken) throw new Error(`Managed ${purpose} signing authorization is unavailable.`)
    const response = await fetchResponse(versionUrl + operation, {
      method: body ? 'POST' : 'GET', redirect: 'error', signal: AbortSignal.timeout(10_000),
      headers: {authorization: 'Bearer ' + accessToken, accept: 'application/json',
        ...(body && {'content-type': 'application/json'})},
      ...(body && {body: JSON.stringify(body)}),
    })
    if (!response.ok) throw new Error(`Managed ${purpose} signing service is unavailable.`)
    const result: unknown = await response.json()
    if (!result || typeof result !== 'object' || Array.isArray(result)) throw new Error(`Invalid managed ${purpose} signing response.`)
    return result as Record<string, unknown>
  }

  const publicResult = await request('/publicKey')
  const algorithm = typeof publicResult.algorithm === 'string' ? pkcs1Sha256Pattern.exec(publicResult.algorithm) : undefined
  if ((publicResult.name !== undefined && publicResult.name !== keyVersion) || !algorithm
    || typeof publicResult.pem !== 'string' || !publicResult.pem.startsWith('-----BEGIN PUBLIC KEY-----')) {
    throw new Error(`Managed ${purpose} public key or algorithm is invalid.`)
  }
  const publicKey = createPublicKey(publicResult.pem)
  const publicJwk = publicKey.export({format: 'jwk'})
  if (publicKey.asymmetricKeyType !== 'rsa' || publicKey.asymmetricKeyDetails?.modulusLength !== Number(algorithm[1])
    || toJwkThumbprintSha256Urn(publicJwk) !== publicKeyThumbprint) {
    throw new Error(`Managed ${purpose} public key does not match the configured pin.`)
  }
  const jwk = Object.freeze({...publicJwk, alg: 'RS256', kid, use: 'sig'})
  const header = Buffer.from(JSON.stringify({alg: jwk.alg, kid, typ})).toString('base64url')
  return {
    jwk,
    async signJwt(payload: Record<string, unknown>): Promise<string> {
      if (payload.iss !== issuer) throw new Error(`Managed ${purpose} issuer does not match its configured identity.`)
      const encodedPayload = Buffer.from(JSON.stringify(payload)).toString('base64url')
      const transcript = Buffer.from(header + '.' + encodedPayload)
      const digest = createHash('sha256').update(transcript).digest('base64')
      const result = await request(':asymmetricSign', {digest: {sha256: digest}})
      if (result.name !== keyVersion) throw new Error(`Managed ${purpose} signature does not match the pinned key version.`)
      const signature = typeof result.signature === 'string' ? Buffer.from(result.signature, 'base64') : undefined
      if (!signature?.length || !verify('sha256', transcript, publicKey, signature)) {
        throw new Error(`Invalid managed ${purpose} signature.`)
      }
      return transcript.toString() + '.' + signature.toString('base64url')
    },
  }
}
