import type {VerifiedInvoiceSender} from './addressed-invoice-intake.js'
import {isDeepStrictEqual} from 'node:util'
import type {Firestore} from '@google-cloud/firestore'
import {maximumDocumentTokenLifetimeSeconds, type DocumentAccessTokenBinding} from './document-access-token-resolver.js'
import {normalizeDocumentRecipient, sameDocumentRecipient, type DocumentDisclosureRecipient} from './document-disclosure-principal.js'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import type {WorkforceActor} from './index.js'

type SourceIdentity = Required<Pick<WorkforceActor, 'tenantId' | 'organizationReference' | 'employeeReference' | 'assignmentReference'>>
type AdmissionBase = Readonly<{binding: DocumentAccessTokenBinding; expiresAt: number}>
type SourceAdmission = AdmissionBase & Readonly<{identity: SourceIdentity}>
type RecipientAdmission = AdmissionBase & Readonly<{identity: DocumentDisclosureRecipient; connectionReference: string}>
type InvoiceSenderIdentity = VerifiedInvoiceSender & Readonly<{serviceReference: string}>
type InvoiceSenderAdmission = AdmissionBase & Readonly<{identity: InvoiceSenderIdentity}>
type PortalSession = Readonly<{sessionReference: string}>
type PortalAdmission = ((SourceAdmission & {kind: 'source'}) | (RecipientAdmission & {kind: 'recipient'})) & PortalSession
type Admission = (SourceAdmission & {kind: 'source'}) | (RecipientAdmission & {kind: 'recipient' | 'workload'})
  | (InvoiceSenderAdmission & {kind: 'invoice-sender'}) | PortalAdmission
type AdmissionKind = Admission['kind']
type IndexScope = Readonly<{kind: AdmissionKind; binding: DocumentAccessTokenBinding}>
type Revocation = Readonly<{tokenId: string; expiresAt: number}>

type AdmissionAuthority = Readonly<{
  /** Load the current assignment, verified organization and access groups from the designated authority. */
  resolveSourceAssignment(identity: SourceIdentity): Promise<WorkforceActor | undefined>
  /** Resolve the current verified accounting organization and its exact approved installation. */
  resolveDisclosureRecipient(reference: string): Promise<DocumentDisclosureRecipient | undefined>
  /** Resolve current verification and delivery privileges for the exact supplier service. */
  resolveInvoiceSender?(identity: Pick<InvoiceSenderIdentity, 'senderReference' | 'serviceReference'>): Promise<InvoiceSenderIdentity | undefined>
  /** Resolve the live portal session and its exact subject, client and document assignment from trusted state. */
  resolvePortalSession?(admission: PortalAdmission): Promise<boolean>
  /** Unix time in seconds. */
  now?: () => number
}>

const lastFirestoreSecond = 253402300799
const reference = /^[^\s\p{Cc}]{1,256}$/u

function isReference(value: unknown): value is string {
  return typeof value === 'string' && reference.test(value)
}

function safeBinding(binding: DocumentAccessTokenBinding): DocumentAccessTokenBinding {
  const {issuer, subject, clientId, tokenId} = binding
  if (![issuer, subject, clientId, tokenId].every(isReference)) throw new TypeError('Invalid document token binding.')
  const endpoint = new URL(issuer)
  if (endpoint.protocol !== 'https:' || endpoint.username || endpoint.password || endpoint.search || endpoint.hash) {
    throw new TypeError('Invalid document token issuer.')
  }
  return {issuer, subject, clientId, tokenId}
}

function identityOf(actor: Pick<WorkforceActor, keyof SourceIdentity>): SourceIdentity | undefined {
  const {tenantId, organizationReference, employeeReference, assignmentReference} = actor
  if (!assignmentReference || ![tenantId, organizationReference, employeeReference, assignmentReference].every(isReference)) return
  return {tenantId, organizationReference, employeeReference, assignmentReference}
}

function portalSessionReference(value: string): string {
  if (!isReference(value)) throw new TypeError('Invalid document portal session reference.')
  return value
}

/**
 * Persists short-lived issuer admissions. Its writer is for a trusted enrollment
 * or token lifecycle handler. Authority is checked again for every use.
 */
export function createFirestoreDocumentAccessAdmissions(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  prefix: string,
  keys: ProtectedDocumentIndexKeys,
  authority: AdmissionAuthority,
) {
  const now = authority.now ?? (() => Math.floor(Date.now() / 1000))
  const policy = {
    scope: ({kind, binding}: IndexScope) => [kind, binding.issuer, binding.subject, binding.clientId],
    pageSize: 1,
    invalidCursor: () => new Error('Invalid document admission cursor.'),
    deleteAfter: (entry: {expiresAt: number}) => new Date(entry.expiresAt * 1000),
  }
  const admissions = createFirestoreProtectedDocumentIndex<IndexScope, Admission>(firestore, prefix, keys, {
    ...policy, collection: 'document_token_admissions', domain: 'antifraud.document-token-admissions.v1',
    entryId: entry => entry.binding.tokenId,
  })
  const revocations = createFirestoreProtectedDocumentIndex<IndexScope, Revocation>(firestore, prefix, keys, {
    ...policy, collection: 'document_token_revocations', domain: 'antifraud.document-token-revocations.v1',
    entryId: entry => entry.tokenId,
  })

  function checkExpiry(expiresAt: number) {
    const current = now()
    if (!Number.isSafeInteger(expiresAt) || expiresAt <= current
      || expiresAt > Math.min(lastFirestoreSecond, current + maximumDocumentTokenLifetimeSeconds)) {
      throw new TypeError('Invalid document token admission expiry.')
    }
  }

  async function isRevoked(scope: IndexScope) {
    return !!await revocations.get(scope, scope.binding.tokenId)
  }

  async function isCurrentPortalSession(entry: Admission) {
    if (!('sessionReference' in entry)) return true
    return await authority.resolvePortalSession?.(structuredClone(entry)) === true
  }

  async function save(entry: Admission) {
    checkExpiry(entry.expiresAt)
    const scope = {kind: entry.kind, binding: entry.binding}
    if (await isRevoked(scope) || !await isCurrentPortalSession(entry)) return false
    const stored = await admissions.record(scope, entry)
    return isDeepStrictEqual(stored, entry) && await isCurrentPortalSession(entry) && !await isRevoked(scope) && entry.expiresAt > now()
  }

  async function currentAdmission(scope: IndexScope) {
    const entry = await admissions.get(scope, scope.binding.tokenId)
    if (!entry || await isRevoked(scope) || entry.expiresAt <= now()) return undefined
    return entry
  }

  function admitSource({binding, identity: supplied, expiresAt}: SourceAdmission, sessionReference?: string) {
    const identity = identityOf(supplied)
    if (!identity) throw new TypeError('Invalid source assignment binding.')
    return save({kind: 'source', binding: safeBinding(binding), identity, expiresAt,
      ...(sessionReference === undefined ? {} : {sessionReference})})
  }

  function admitAccounting(
    {binding, identity: supplied, connectionReference, expiresAt}: RecipientAdmission,
    kind: 'recipient' | 'workload', sessionReference?: string,
  ) {
    const identity = normalizeDocumentRecipient(supplied)
    if (!identity || !isReference(connectionReference) || (identity.principalType === 'workload') !== (kind === 'workload')) {
      throw new TypeError('Invalid recipient connection binding.')
    }
    const entry = {kind, binding: safeBinding(binding), identity, connectionReference, expiresAt}
    return save(kind === 'recipient' && sessionReference !== undefined ? {...entry, kind, sessionReference} : entry)
  }

  async function resolveAccounting(binding: DocumentAccessTokenBinding, kind: 'recipient' | 'workload') {
    const scope = {kind, binding: safeBinding(binding)}
    const entry = await currentAdmission(scope)
    if (entry?.kind !== kind) return undefined
    const live = await authority.resolveDisclosureRecipient(entry.connectionReference)
    if (!live || !await isCurrentPortalSession(entry) || await isRevoked(scope) || entry.expiresAt <= now()) return undefined
    const current = normalizeDocumentRecipient(live)
    if (!current || !sameDocumentRecipient(current, entry.identity)) return undefined
    if (current.principalType !== 'workload' || entry.identity.principalType !== 'workload') return current
    const admittedOperations = entry.identity.operations
    const operations = current.operations.filter(action => admittedOperations.includes(action))
    return operations.length ? {...current, operations} : undefined
  }

  return {
    admitSource: (admission: SourceAdmission) => admitSource(admission),
    admitRecipient: (admission: RecipientAdmission) => admitAccounting(admission, 'recipient'),
    admitPortalSource: (admission: SourceAdmission & PortalSession) =>
      admitSource(admission, portalSessionReference(admission.sessionReference)),
    async confirmPortalSourceBinding(binding: DocumentAccessTokenBinding, sessionReference: string) {
      const scope = {kind: 'source' as const, binding: safeBinding(binding)}
      const entry = await currentAdmission(scope)
      return entry?.kind === 'source' && 'sessionReference' in entry && entry.sessionReference === sessionReference
        && await isCurrentPortalSession(entry) && !await isRevoked(scope) && entry.expiresAt > now()
    },
    admitPortalRecipient: (admission: RecipientAdmission & PortalSession) =>
      admitAccounting(admission, 'recipient', portalSessionReference(admission.sessionReference)),
    admitWorkload: (admission: RecipientAdmission) => admitAccounting(admission, 'workload'),
    async admitInvoiceSender({binding, identity, expiresAt}: InvoiceSenderAdmission) {
      const {senderReference, serviceReference, capabilities} = identity
      if (typeof authority.resolveInvoiceSender !== 'function' || !isReference(senderReference) || !isReference(serviceReference)
        || !Array.isArray(capabilities) || !capabilities.length
        || capabilities.some(capability => capability !== 'confidential-artifact:write' && capability !== 'linked-document:register')) {
        throw new TypeError('Invalid supplier service binding.')
      }
      return save({kind: 'invoice-sender', binding: safeBinding(binding), expiresAt,
        identity: {senderReference, serviceReference, capabilities: [...new Set(capabilities)].sort()}})
    },
    async revoke(kind: AdmissionKind, binding: DocumentAccessTokenBinding) {
      if (kind !== 'source' && kind !== 'recipient' && kind !== 'workload' && kind !== 'invoice-sender') {
        throw new TypeError('Invalid document token admission kind.')
      }
      const scope = {kind, binding: safeBinding(binding)}
      const expiresAt = Math.min(lastFirestoreSecond, now() + maximumDocumentTokenLifetimeSeconds)
      await revocations.record(scope, {tokenId: scope.binding.tokenId, expiresAt})
    },
    async resolveSource(binding: DocumentAccessTokenBinding) {
      const scope = {kind: 'source' as const, binding: safeBinding(binding)}
      const entry = await currentAdmission(scope)
      if (entry?.kind !== 'source') return undefined
      const live = await authority.resolveSourceAssignment(structuredClone(entry.identity))
      if (!live || !await isCurrentPortalSession(entry) || await isRevoked(scope) || entry.expiresAt <= now()) return undefined
      const current = structuredClone(live)
      if (!current.active || !isDeepStrictEqual(identityOf(current), entry.identity)) return undefined
      return current
    },
    async resolveInvoiceSender(binding: DocumentAccessTokenBinding): Promise<VerifiedInvoiceSender | undefined> {
      const scope = {kind: 'invoice-sender' as const, binding: safeBinding(binding)}
      const entry = await currentAdmission(scope)
      if (entry?.kind !== 'invoice-sender') return undefined
      const {senderReference, serviceReference, capabilities: admitted} = entry.identity
      const live = await authority.resolveInvoiceSender?.({senderReference, serviceReference})
      if (!live || live.senderReference !== senderReference || live.serviceReference !== serviceReference
        || !Array.isArray(live.capabilities) || await isRevoked(scope) || entry.expiresAt <= now()) return undefined
      const capabilities = admitted.filter(capability => live.capabilities.includes(capability))
      if (capabilities.length) return {senderReference, serviceReference, capabilities}
    },
    resolveRecipient: (binding: DocumentAccessTokenBinding) => resolveAccounting(binding, 'recipient'),
    resolveWorkload: (binding: DocumentAccessTokenBinding) => resolveAccounting(binding, 'workload'),
  }
}
