import {invoiceSettlementReadCapability, invoiceSettlementRecordCapability} from './invoice-settlement.js'
import type {VerifiedInvoiceSender} from './addressed-invoice-intake.js'
import {createPublicKey, randomUUID, type JsonWebKey} from 'node:crypto'
import type {createFirestoreDocumentAccessAdmissions} from './firestore-document-access-admissions.js'
import {verifyPinnedJwt, type PinnedVerificationKeySet} from 'antifraud-data-utils-ts/clearing-house'
import {agreementInviteCapability, agreementOfflineExportCapability} from './agreement-proof-manager.js'
import {employmentEvidenceCapability} from './employment-evidence-communication.js'
import {standingInvoiceCapability} from './document-disclosure-manager.js'
import {normalizeDocumentRecipient, type DocumentDisclosureRecipient, type InvoiceWorkloadOperation} from './document-disclosure-principal.js'
import type {WorkforceActor} from './index.js'

type DocumentTokenTrust = Readonly<{
  issuer: string
  audience: string
  clients: readonly string[]
  jwks: PinnedVerificationKeySet
  algorithm?: 'RS256' | 'ES256'
}>

export type DocumentAccessTokenBinding = Readonly<{
  issuer: string
  subject: string
  clientId: string
  tokenId: string
}>

type AccessTokenDependencies = Readonly<{
  source: DocumentTokenTrust
  recipient: DocumentTokenTrust
  workload?: DocumentTokenTrust
  invoiceSender?: DocumentTokenTrust & Readonly<{
    /** Resolve a currently admitted service of a verified supplier. */
    resolveAdmission(binding: DocumentAccessTokenBinding): Promise<VerifiedInvoiceSender | undefined>
  }>
  /** Returns the current verified individual or employee assignment for the enrolled token binding. */
  resolveSource(binding: DocumentAccessTokenBinding): Promise<WorkforceActor | undefined>
  /** Returns the current verified accounting organization, employee, role and installation for the enrolled token binding. */
  resolveRecipient(binding: DocumentAccessTokenBinding): Promise<DocumentDisclosureRecipient | undefined>
  resolveWorkload?(binding: DocumentAccessTokenBinding): Promise<DocumentDisclosureRecipient | undefined>
  /** Unix time in seconds. */
  now?: () => number
}>

type AdmitPortalSource = ReturnType<typeof createFirestoreDocumentAccessAdmissions>['admitPortalSource']
export type PortalSourceAdmission = Parameters<AdmitPortalSource>[0]
export type PortalSourceSession = Readonly<{
  subject: string
  sessionReference: PortalSourceAdmission['sessionReference']
  identity: PortalSourceAdmission['identity']
  scopes: readonly string[]
  expiresAt: number
}>
type SourceTokenClaims = Readonly<{
  iss: string
  aud: string
  sub: string
  client_id: string
  jti: string
  iat: number
  exp: number
  scope: string
}>

const capabilitiesByScope: ReadonlyMap<string, readonly string[]> = new Map([
  [employmentEvidenceCapability, [employmentEvidenceCapability]],
  ['education:export-booklet', ['education:export-booklet']],
  ['agreement:sign', ['agreement:sign']],
  [agreementInviteCapability, [agreementInviteCapability]],
  [agreementOfflineExportCapability, [agreementOfflineExportCapability]],
  ['invoice:issue-proof', ['invoice:issue-proof']],
  [invoiceSettlementReadCapability, [invoiceSettlementReadCapability]],
  [invoiceSettlementRecordCapability, [invoiceSettlementRecordCapability]],
  ['fulfillment:request', ['fulfillment:request']],
  ['fulfillment:accept', ['fulfillment:accept']],
  ['document:register', ['linked-document:register', 'confidential-artifact:write']],
  ['document-section:read', ['document-section:read']],
  ['document-section:write', ['document-section:write']],
  ['document:read-own', ['confidential-artifact:read']],
  ['document:export-offline', ['document:export-offline']],
  ['document:disclose', ['document-disclosure:manage']],
  ['document:disclose-future', [standingInvoiceCapability]],
])
export function validDocumentPortalScopes(scopes: unknown): scopes is readonly string[] {
  return Array.isArray(scopes) && scopes.length > 0
    && Array.from(scopes).every(scope => capabilitiesByScope.has(scope))
    && [...new Set(scopes)].join(' ').length <= 256
}

const workloadScope: Readonly<Record<InvoiceWorkloadOperation, string>> = {
  discover: 'document:discover-invoices',
  verify: 'document:verify-invoices',
  download: 'document:retrieve-invoices',
}

const invoiceDeliveryCapabilities = new Map<string, VerifiedInvoiceSender['capabilities'][number]>([
  ['invoice:deliver-inline', 'confidential-artifact:write'],
  ['invoice:deliver-link', 'linked-document:register'],
])

export const maximumDocumentTokenLifetimeSeconds = 900

const accessTokenShape = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/u
const referenceShape = /^[^\s\p{Cc}]{1,256}$/u

type VerifiedDocumentToken = Readonly<{
  binding: DocumentAccessTokenBinding
  capabilities: readonly string[]
  scopes: readonly string[]
  expiresAt: number
  issuedAt: number
}>

type SourceAuthorization = Readonly<{
  binding: DocumentAccessTokenBinding
  actor: WorkforceActor
}>

export type InvoiceSenderAuthorization = Readonly<{binding: DocumentAccessTokenBinding; sender: VerifiedInvoiceSender}>

type RecipientAuthorization = Readonly<{
  binding: DocumentAccessTokenBinding
  recipient: DocumentDisclosureRecipient
}>

/** Authenticate a Gateway access token and intersect its scope with live enrollment authority. */
export function createDocumentAccessTokenResolvers(input: AccessTokenDependencies): Readonly<{
  resolveActor(credential: string): Promise<WorkforceActor | undefined>
  resolveSourceAuthorization(credential: string): Promise<SourceAuthorization | undefined>
  resolveInvoiceSenderAuthorization(credential: string): Promise<InvoiceSenderAuthorization | undefined>
  authenticateInvoiceSender(credential: string): Promise<VerifiedInvoiceSender | undefined>
  resolveRecipientAuthorization(credential: string, operation?: InvoiceWorkloadOperation): Promise<RecipientAuthorization | undefined>
  authenticateRecipient(credential: string, operation?: InvoiceWorkloadOperation): Promise<DocumentDisclosureRecipient | undefined>
}> {
  const now = input.now ?? (() => Math.floor(Date.now() / 1000))
  const sourceTrust = pinTrust(input.source)
  const recipientTrust = pinTrust(input.recipient)
  const workloadTrust = input.workload && pinTrust(input.workload)
  const invoiceSender = input.invoiceSender
  const invoiceSenderTrust = invoiceSender && pinTrust(invoiceSender)
  const audiences = [sourceTrust.audience, recipientTrust.audience, workloadTrust?.audience, invoiceSenderTrust?.audience]
    .filter(audience => audience !== undefined)
  if (new Set(audiences).size !== audiences.length) {
    throw new TypeError('Document access profiles require distinct audiences.')
  }
  if (workloadTrust && typeof input.resolveWorkload !== 'function') {
    throw new TypeError('Workload access requires an independent admission resolver.')
  }

  if (invoiceSender && typeof invoiceSender.resolveAdmission !== 'function') {
    throw new TypeError('Invoice sender access requires an independent admission resolver.')
  }

  async function resolveSourceAuthorization(credential: string): Promise<SourceAuthorization | undefined> {
    const verified = await verifyDocumentToken(credential, sourceTrust, now(), 'source')
    if (!verified) return undefined
    try {
      const current = await input.resolveSource(verified.binding)
      if (!current?.active || verified.expiresAt <= now() || !isReference(current.tenantId)
        || !isReference(current.organizationReference) || !isReference(current.employeeReference)
        || !isReference(current.assignmentReference) || !current.groupReferences.length
        || !current.groupReferences.every(isReference)) return undefined
      const capabilities = current.capabilities.filter(capability => verified.capabilities.includes(capability))
      if (!capabilities.length) return undefined
      const actor = Object.freeze({
        tenantId: current.tenantId, organizationReference: current.organizationReference,
        employeeReference: current.employeeReference, assignmentReference: current.assignmentReference,
        active: true, groupReferences: Object.freeze([...current.groupReferences]),
        capabilities: Object.freeze(capabilities),
      })
      return Object.freeze({binding: Object.freeze(verified.binding), actor})
    } catch {
      return undefined
    }
  }

  async function resolveRecipientAuthorization(credential: string, operation?: InvoiceWorkloadOperation): Promise<RecipientAuthorization | undefined> {
    const recipient = await verifyDocumentToken(credential, recipientTrust, now(), 'recipient')
    const workload = recipient || !workloadTrust || !operation
      ? undefined : await verifyDocumentToken(credential, workloadTrust, now(), 'workload')
    if (workload && (!operation || !workload.scopes.includes(workloadScope[operation]))) return undefined
    const verified = recipient ?? workload
    if (!verified) return undefined
    try {
      const current = recipient ? await input.resolveRecipient(verified.binding) : await input.resolveWorkload?.(verified.binding)
      if (!current || verified.expiresAt <= now()) return undefined
      const identity = normalizeDocumentRecipient(current)
      if (!identity || (identity.principalType === 'workload') !== !!workload) return undefined
      const binding = Object.freeze(verified.binding)
      if (identity.principalType !== 'workload') return {binding, recipient: Object.freeze(identity)}
      const operations = identity.operations.filter(action => verified.scopes.includes(workloadScope[action]))
      if (!operation || !operations.includes(operation)) return undefined
      return {binding, recipient: Object.freeze({...identity, operations: Object.freeze(operations)})}
    } catch {
      return undefined
    }
  }

  async function resolveInvoiceSenderAuthorization(credential: string): Promise<InvoiceSenderAuthorization | undefined> {
    if (!invoiceSender || !invoiceSenderTrust) return undefined
    const verified = await verifyDocumentToken(credential, invoiceSenderTrust, now(), 'invoice-sender')
    if (!verified) return undefined
    try {
      const admission = await invoiceSender.resolveAdmission(verified.binding)
      if (!admission || !isReference(admission.senderReference) || verified.expiresAt <= now()
        || (admission.serviceReference !== undefined && !isReference(admission.serviceReference))) return undefined
      const permitted = new Set(verified.scopes.map(scope => invoiceDeliveryCapabilities.get(scope)))
      const capabilities = [...new Set(admission.capabilities.filter(capability => permitted.has(capability)))]
      if (!capabilities.length) return undefined
      const sender = Object.freeze({
        senderReference: admission.senderReference,
        ...(admission.serviceReference ? {serviceReference: admission.serviceReference} : {}),
        capabilities: Object.freeze(capabilities),
      })
      return {binding: Object.freeze(verified.binding), sender}
    } catch {
      return undefined
    }
  }

  return Object.freeze({
    resolveInvoiceSenderAuthorization,
    async authenticateInvoiceSender(credential: string) {
      return (await resolveInvoiceSenderAuthorization(credential))?.sender
    },
    resolveSourceAuthorization,
    async resolveActor(credential: string): Promise<WorkforceActor | undefined> {
      return (await resolveSourceAuthorization(credential))?.actor
    },
    resolveRecipientAuthorization,
    async authenticateRecipient(credential: string, operation?: InvoiceWorkloadOperation) {
      return (await resolveRecipientAuthorization(credential, operation))?.recipient
    },
  })
}

/** Issue an explicitly admitted source token after the deployment verifies its browser session. */
export function createDocumentPortalSourceIssuer(input: Readonly<{
  source: DocumentTokenTrust
  clientId: string
  now?: () => number
  resolveSession(cookie: string): Promise<PortalSourceSession | undefined>
  signAccessToken(claims: SourceTokenClaims): Promise<string>
  admitPortalSource: AdmitPortalSource
}>) {
  const source = pinTrust(input.source)
  const {clientId} = input
  const now = input.now ?? (() => Math.floor(Date.now() / 1000))
  if (!source.clients.includes(clientId)) throw new TypeError('Unknown document portal client.')

  return async function issueDocumentSession(cookie: string) {
    if (!cookie) return undefined
    const session = await input.resolveSession(cookie)
    if (!session || !isReference(session.subject) || !isReference(session.sessionReference)
      || !Number.isSafeInteger(session.expiresAt) || !validDocumentPortalScopes(session.scopes)) return undefined
    const scope = [...new Set(session.scopes)].join(' ')
    const issuedAt = now()
    const expiresAt = Math.min(session.expiresAt, issuedAt + maximumDocumentTokenLifetimeSeconds)
    if (expiresAt <= issuedAt) return undefined

    const binding = {issuer: source.issuer, subject: session.subject, clientId, tokenId: randomUUID()}
    const claims = Object.freeze({
      iss: binding.issuer, aud: source.audience, sub: binding.subject, client_id: clientId,
      jti: binding.tokenId, iat: issuedAt, exp: expiresAt, scope,
    })
    const gatewayAccessToken = await input.signAccessToken(claims)
    const verified = await verifyDocumentToken(gatewayAccessToken, source, now(), 'source')
    if (!verified || verified.binding.subject !== binding.subject || verified.binding.clientId !== clientId
      || verified.binding.tokenId !== binding.tokenId || verified.issuedAt !== issuedAt || verified.expiresAt !== expiresAt
      || verified.scopes.join(' ') !== scope) return undefined

    const admitted = await input.admitPortalSource({
      binding, identity: session.identity, expiresAt, sessionReference: session.sessionReference,
    })
    if (!admitted || expiresAt <= now()) return undefined
    return {gatewayAccessToken, expiresAt}
  }
}

async function verifyDocumentToken(
  credential: string, trust: DocumentTokenTrust, now: number, kind: 'source' | 'recipient' | 'workload' | 'invoice-sender',
): Promise<VerifiedDocumentToken | undefined> {
  if (typeof credential !== 'string' || credential.length > 8192 || !accessTokenShape.test(credential)) return undefined
  try {
    const header: unknown = JSON.parse(Buffer.from(credential.split('.')[0], 'base64url').toString('utf8'))
    if (!header || typeof header !== 'object' || !('typ' in header)
      || (header.typ !== 'at+jwt' && header.typ !== 'application/at+jwt')) return undefined
    const claims = await verifyPinnedJwt(credential, trust.jwks, trust.issuer, now, {
      audience: trust.audience, allowedAlgorithms: new Set([trust.algorithm ?? 'RS256']),
    })
    const {sub, jti, iat, exp, client_id: clientId, scope} = claims
    if (!isReference(sub) || !isReference(jti) || !isReference(clientId) || !trust.clients.includes(clientId)
      || !(claims.aud === trust.audience || (Array.isArray(claims.aud) && claims.aud.length === 1 && claims.aud[0] === trust.audience))
      || typeof iat !== 'number' || !Number.isSafeInteger(iat) || iat > now
      || typeof exp !== 'number' || !Number.isSafeInteger(exp) || exp <= iat || exp - iat > maximumDocumentTokenLifetimeSeconds
      || typeof scope !== 'string' || scope.length > 256) return undefined
    const scopes = scope.split(' ')
    const capabilities = scopes.flatMap(value => capabilitiesByScope.get(value) ?? [])
    if (kind === 'source' && !capabilities.length) return undefined
    if (kind === 'recipient' && !scopes.includes('document:retrieve')) return undefined
    if (kind === 'workload' && !Object.values(workloadScope).some(value => scopes.includes(value))) return undefined
    if (kind === 'invoice-sender' && !scopes.some(value => invoiceDeliveryCapabilities.has(value))) return undefined
    return {binding: {issuer: trust.issuer, subject: sub, clientId, tokenId: jti}, capabilities, scopes, expiresAt: exp, issuedAt: iat}
  } catch {
    return undefined
  }
}

function isReference(value: unknown): value is string {
  return typeof value === 'string' && referenceShape.test(value)
}

function pinTrust(profile: DocumentTokenTrust): DocumentTokenTrust {
  const issuer = new URL(profile.issuer)
  if (issuer.protocol !== 'https:' || issuer.username || issuer.password || issuer.search || issuer.hash
    || !isReference(profile.audience) || !profile.clients.length || !profile.clients.every(isReference)
    || !profile.jwks.keys.length || (profile.algorithm !== undefined && !['RS256', 'ES256'].includes(profile.algorithm))) {
    throw new TypeError('Invalid document access token trust configuration.')
  }
  const algorithm = profile.algorithm ?? 'RS256'
  const jwks = pinDocumentVerificationKeys(profile.jwks, algorithm)
  return Object.freeze({...profile, algorithm, clients: Object.freeze([...profile.clients]), jwks})
}

function pinDocumentVerificationKeys(jwks: PinnedVerificationKeySet, algorithm: 'RS256' | 'ES256'): PinnedVerificationKeySet {
  const invalid = () => new TypeError('Invalid document access token verification keys.')
  const privateFields = ['d', 'k', 'priv', 'dBytes', 'p', 'q', 'dp', 'dq', 'qi', 'oth']
  if (!Array.isArray(jwks.keys) || jwks.keys.some(key => !key || typeof key !== 'object' || key.kty === 'oct'
    || privateFields.some(field => Object.hasOwn(key, field)))) throw invalid()

  const keyType = algorithm === 'RS256' ? 'RSA' : 'EC'
  const keys = jwks.keys.filter(key => (key.use === undefined || key.use === 'sig')
    && (key.alg === algorithm || (key.alg === undefined && key.kty === keyType))
    && (key.key_ops === undefined || (Array.isArray(key.key_ops) && key.key_ops.includes('verify'))))
  const identifiers = new Set(keys.map(key => key.kid))
  if (!keys.length || identifiers.size !== keys.length || !keys.every(key => isReference(key.kid))) throw invalid()
  try {
    for (const key of keys) {
      const parsed = createPublicKey({key: key as JsonWebKey, format: 'jwk'})
      const matches = algorithm === 'RS256'
        ? parsed.asymmetricKeyType === 'rsa' && (parsed.asymmetricKeyDetails?.modulusLength ?? 0) >= 2048
        : parsed.asymmetricKeyType === 'ec' && key.kty === 'EC' && key.crv === 'P-256'
      if (!matches) throw invalid()
    }
  } catch {
    throw invalid()
  }
  return {keys: structuredClone(keys)}
}
