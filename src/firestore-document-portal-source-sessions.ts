import type {Firestore} from '@google-cloud/firestore'
import {isDeepStrictEqual} from 'node:util'
import type {PortalSourceAdmission, PortalSourceSession} from './document-access-token-resolver.js'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import type {ProtectedDocumentIndexPolicy} from './protected-document-index-codec.js'
import {createVaultProtectedDocumentIndex, type ProtectedIndexVault} from './vault-protected-document-index.js'

type ApprovedSourceSession = PortalSourceSession & Readonly<{clientId: string}>
type StoredSourceSession = ApprovedSourceSession & Readonly<{revoked: boolean}>

export type DocumentPortalSourceSessionAuthority = Readonly<{
  /** Verify the portal's current browser login, independently of this document grant. */
  verifyBrowserSession(cookie: string, clientId: string): Promise<Readonly<Pick<PortalSourceSession, 'subject' | 'sessionReference'>
    & Partial<Pick<PortalSourceSession, 'expiresAt'>>> | undefined>
  /** Confirm the exact operator-approved session and its current document privileges. */
  authorizeSession(session: ApprovedSourceSession): Promise<boolean>
  authorizeWithdrawal(decisionReference: string, session: ApprovedSourceSession): Promise<boolean>
  now?: () => number
}>

const reference = /^[^\s\p{Cc}]{1,256}$/u
const lastFirestoreSecond = 253402300799
const isReference = (value: unknown): value is string => typeof value === 'string' && reference.test(value)

function sourceSessionOf(session: ApprovedSourceSession): ApprovedSourceSession {
  const {clientId, sessionReference, subject, identity, scopes, expiresAt} = session
  const {tenantId, organizationReference, employeeReference, assignmentReference} = identity
  return {clientId, sessionReference, subject, identity: {tenantId, organizationReference, employeeReference, assignmentReference},
    scopes: [...new Set(scopes)], expiresAt}
}

const sourceSessionPolicy: ProtectedDocumentIndexPolicy<string, StoredSourceSession> = {
  collection: 'document_portal_source_sessions', domain: 'antifraud.document-portal-source-sessions.v1',
  scope: clientId => [clientId], entryId: session => session.sessionReference,
  pageSize: 1, invalidCursor: () => new TypeError('Invalid document portal session cursor.'),
  deleteAfter: entry => new Date(entry.expiresAt * 1000),
}

export function createFirestoreDocumentPortalSourceSessions(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>, prefix: string, keys: ProtectedDocumentIndexKeys,
  authority: DocumentPortalSourceSessionAuthority, now?: () => number,
) {
  return createDocumentPortalSourceSessions(createFirestoreProtectedDocumentIndex(firestore, prefix, keys, sourceSessionPolicy),
    authority, now)
}

export function createVaultDocumentPortalSourceSessions(
  vault: ProtectedIndexVault, vaultScope: string, keys: ProtectedDocumentIndexKeys,
  authority: DocumentPortalSourceSessionAuthority, now?: () => number,
) {
  return createDocumentPortalSourceSessions(createVaultProtectedDocumentIndex(vault, vaultScope, keys, sourceSessionPolicy),
    authority, now)
}

/** Store document-session authority without retaining browser cookies or bearer tokens. */
function createDocumentPortalSourceSessions(
  sessions: Pick<ReturnType<typeof createVaultProtectedDocumentIndex<string, StoredSourceSession>>, 'get' | 'record' | 'replaceIf'>,
  authority: DocumentPortalSourceSessionAuthority,
  now = authority.now ?? (() => Math.floor(Date.now() / 1000)),
) {
  async function current(clientId: string, sessionReference: string, matches: (entry: StoredSourceSession) => boolean) {
    if (!isReference(clientId) || !isReference(sessionReference)) return undefined
    const entry = await sessions.get(clientId, sessionReference)
    if (!entry || entry.revoked || entry.expiresAt <= now() || !matches(entry)
      || !await authority.authorizeSession(sourceSessionOf(entry))) return undefined
    const latest = await sessions.get(clientId, sessionReference)
    return latest && latest.expiresAt > now() && isDeepStrictEqual(entry, latest) ? sourceSessionOf(latest) : undefined
  }

  return {
    async admit(input: ApprovedSourceSession) {
      if (!input.identity || ![input.clientId, input.sessionReference, input.subject, input.identity.tenantId,
        input.identity.organizationReference, input.identity.employeeReference, input.identity.assignmentReference].every(isReference)
        || !Array.isArray(input.scopes) || !input.scopes.length || !input.scopes.every(isReference)
        || !Number.isSafeInteger(input.expiresAt) || input.expiresAt <= now() || input.expiresAt > lastFirestoreSecond) return false
      const session = sourceSessionOf(input)
      if (!await authority.authorizeSession(structuredClone(session))) return false
      const entry = {...session, revoked: false}
      const stored = await sessions.record(session.clientId, entry)
      return isDeepStrictEqual(stored, entry)
        && !!await current(session.clientId, session.sessionReference, candidate => isDeepStrictEqual(candidate, entry))
    },
    async revoke(clientId: string, sessionReference: string, decisionReference: string) {
      if (![clientId, sessionReference, decisionReference].every(isReference)) return false
      const entry = await sessions.get(clientId, sessionReference)
      if (!entry || !await authority.authorizeWithdrawal(decisionReference, sourceSessionOf(entry))) return false
      if (entry.revoked) return true
      return !!await sessions.replaceIf(clientId, {...entry, revoked: true}, latest => isDeepStrictEqual(latest, entry))
    },
    /** Only call with a binding resolved from the verified exact browser cookie. */
    async endSession(clientId: string, {subject, sessionReference}: Pick<PortalSourceSession, 'subject' | 'sessionReference'>) {
      if (![clientId, subject, sessionReference].every(isReference)) return false
      const entry = await sessions.get(clientId, sessionReference)
      if (!entry) return true
      if (entry.subject !== subject) return false
      if (entry.revoked) return true
      if (await sessions.replaceIf(clientId, {...entry, revoked: true}, latest => isDeepStrictEqual(latest, entry))) return true
      const latest = await sessions.get(clientId, sessionReference)
      return latest?.subject === subject && latest.revoked
    },
    async resolveSession(cookie: string, clientId: string): Promise<PortalSourceSession | undefined> {
      if (!cookie || !isReference(clientId)) return undefined
      const login = await authority.verifyBrowserSession(cookie, clientId)
      if (!login) return undefined
      const session = await current(clientId, login.sessionReference, entry => entry.subject === login.subject)
      if (!session) return undefined
      const expiresAt = Math.min(session.expiresAt, login.expiresAt ?? session.expiresAt)
      return Number.isSafeInteger(expiresAt) && expiresAt > now() ? {...session, expiresAt} : undefined
    },
    async confirmAdmission({binding, identity, expiresAt, sessionReference}: PortalSourceAdmission) {
      return !!await current(binding.clientId, sessionReference, entry => entry.subject === binding.subject
        && entry.expiresAt >= expiresAt && isDeepStrictEqual(entry.identity, identity))
    },
  }
}
