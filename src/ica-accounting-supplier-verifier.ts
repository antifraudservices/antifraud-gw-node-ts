import {isDeepStrictEqual} from 'node:util'
import type {AccountingSupplierEnrollmentAuthority} from './firestore-accounting-supplier-admissions.js'
import type {ProofScope} from './invoice-proof-verification.js'

export type IcaSupplierBinding = Readonly<{
  domain: string
  jurisdiction: string
  sector: string
  organizationDid: string
  ublScheme?: string
  registryScheme: string
}>

type Configuration = Readonly<{
  origin: string
  network: 'test-network' | 'network'
  resolveBearer(): Promise<string | undefined>
  /** Resolve the enrolled ICA lookup for this exact buyer and verified invoice issuer. */
  resolveBinding(scope: ProofScope, issuerReference: string): Promise<IcaSupplierBinding | undefined>
  fetch?: typeof fetch
  now?: () => number
}>

const maximumLookupBytes = 4096

/** Use current ICA domain and registry evidence to check the supplier selected by the buyer. */
export function createIcaAccountingSupplierVerifier(config: Configuration): AccountingSupplierEnrollmentAuthority['verifySupplierIdentity'] {
  const base = new URL(config.origin)
  if (base.protocol !== 'https:' || base.username || base.password || base.pathname !== '/' || base.search || base.hash) {
    throw new TypeError('A dedicated HTTPS ICA origin is required.')
  }
  const url = new URL('/organization-domains/resolve', base)
  const request = config.fetch ?? fetch
  const now = config.now ?? Date.now

  return async (scope, issuerReference, supplier) => {
    try {
      const owner = {tenantId: scope.tenantId, organizationReference: scope.organizationReference}
      const enrolled = await config.resolveBinding({...owner}, issuerReference)
      if (!enrolled) return false
      const binding = {...enrolled}
      if (binding.ublScheme !== supplier.supplierIdScheme
        || !/^[A-Za-z][A-Za-z0-9._-]{0,47}$/u.test(binding.registryScheme)
        || !/^[A-Za-z0-9][A-Za-z0-9./:_-]{0,127}$/u.test(supplier.supplierId)
        || !/^did:web:[a-z0-9.:%_-]{1,240}$/iu.test(binding.organizationDid)) return false
      const {domain, jurisdiction, sector, organizationDid} = binding
      const identifier = {scheme: binding.registryScheme, value: supplier.supplierId}
      const bearer = await config.resolveBearer()
      if (!bearer || !/^[!-~]{1,4096}$/u.test(bearer)) return false
      const response = await request(url, {
        method: 'POST',
        headers: {'content-type': 'application/json', accept: 'application/json', authorization: `Bearer ${bearer}`},
        body: JSON.stringify({domain, jurisdiction, sector, identifier}),
        cache: 'no-store',
        redirect: 'error',
        signal: AbortSignal.timeout(8000),
      })
      const result = await readLookup(response)
      if (result?.organizationDid !== organizationDid || result.domain !== domain
        || result.jurisdiction !== jurisdiction || result.sector !== sector || result.network !== config.network
        || result.identifier?.scheme !== identifier.scheme || result.identifier.value !== identifier.value
        || typeof result.verifiedUntil !== 'string' || !(Date.parse(result.verifiedUntil) > now())) return false
      const current = await config.resolveBinding({...owner}, issuerReference)
      return isDeepStrictEqual(current, binding) && Date.parse(result.verifiedUntil) > now()
    } catch {
      return false
    }
  }
}

type LookupResponse = Readonly<{
  domain?: unknown
  jurisdiction?: unknown
  sector?: unknown
  organizationDid?: unknown
  network?: unknown
  identifier?: {scheme?: unknown; value?: unknown}
  verifiedUntil?: unknown
}>

async function readLookup(response: Response): Promise<LookupResponse | undefined> {
  const type = response.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase()
  if (response.status !== 200 || type !== 'application/json' || !response.body
    || Number(response.headers.get('content-length')) > maximumLookupBytes) {
    await response.body?.cancel()
    return undefined
  }
  const reader = response.body.getReader()
  const chunks: Uint8Array[] = []
  let length = 0
  try {
    while (true) {
      const next = await reader.read()
      if (next.done) break
      length += next.value.byteLength
      if (length > maximumLookupBytes) {
        await reader.cancel()
        return undefined
      }
      chunks.push(next.value)
    }
  } finally {
    reader.releaseLock()
  }
  return JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(Buffer.concat(chunks, length))) as LookupResponse
}
