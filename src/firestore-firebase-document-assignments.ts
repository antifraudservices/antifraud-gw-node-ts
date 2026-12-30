import {randomUUID} from 'node:crypto'
import {isDeepStrictEqual} from 'node:util'
import type {Firestore} from '@google-cloud/firestore'
import {validDocumentPortalScopes, type PortalSourceSession} from './document-access-token-resolver.js'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'

export type FirebaseDocumentAssignmentLogin = Readonly<{
  projectId: string
  tenantId?: string
  clientId: string
  uid: string
}>

type Assignment = Omit<PortalSourceSession, 'sessionReference'>
type Decision = Readonly<{expectedRevision: string | null; decisionReference: string; assignment: Assignment | null}>
export type FirebaseDocumentAssignmentChange = Decision & Readonly<{login: FirebaseDocumentAssignmentLogin}>
type Row = Readonly<{uid: string; revision: string; decision: Decision}>

export type FirebaseDocumentAssignmentAuthority = Readonly<{
  authorizeChange(command: FirebaseDocumentAssignmentChange): Promise<boolean>
  /** Resolve current verified subject, tenant, assignment and scopes from the provider's authoritative directory. */
  verifyAssignment(login: FirebaseDocumentAssignmentLogin, assignment: Assignment): Promise<boolean>
  now?: () => number
}>

const reference = /^[^\s\p{Cc}]{1,256}$/u
const isReference = (value: unknown): value is string => typeof value === 'string' && reference.test(value)

function normalizedLogin(login: FirebaseDocumentAssignmentLogin): FirebaseDocumentAssignmentLogin | undefined {
  if (!login || !isReference(login.uid) || !isReference(login.clientId) || typeof login.projectId !== 'string'
    || !/^[a-z][a-z0-9-]{0,127}$/u.test(login.projectId)
    || (login.tenantId !== undefined && !isReference(login.tenantId))) return undefined
  const {projectId, clientId, uid, tenantId} = login
  return {projectId, clientId, uid, ...(tenantId === undefined ? {} : {tenantId})}
}

function normalizedAssignment(value: Assignment): Assignment | undefined {
  if (!value?.identity || !isReference(value.subject) || !Number.isSafeInteger(value.expiresAt)
    || value.expiresAt <= 0 || !validDocumentPortalScopes(value.scopes)) return undefined
  const {tenantId, organizationReference, employeeReference, assignmentReference} = value.identity
  if (![tenantId, organizationReference, employeeReference, assignmentReference].every(isReference)) return undefined
  return {subject:value.subject, identity:{tenantId, organizationReference, employeeReference, assignmentReference},
    scopes:[...new Set(value.scopes)].sort(), expiresAt:value.expiresAt}
}

/** Trusted operator decisions for the exact Firebase login tuple. Browser tokens provide identity only. */
export function createFirestoreFirebaseDocumentAssignments(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  prefix: string,
  keys: ProtectedDocumentIndexKeys,
  authority: FirebaseDocumentAssignmentAuthority,
) {
  const now = authority.now ?? (() => Math.floor(Date.now()/1000))
  const index = createFirestoreProtectedDocumentIndex<FirebaseDocumentAssignmentLogin, Row>(firestore, prefix, keys, {
    collection:'firebase_document_assignments',
    domain:'antifraud.firebase-document-assignments.v1',
    scope:login => [login.projectId, login.tenantId ?? '', login.clientId],
    entryId:row => row.uid,
    pageSize:1,
    invalidCursor:() => new TypeError('Invalid Firebase document assignment cursor.'),
  })

  return {
    async resolve(candidate: FirebaseDocumentAssignmentLogin) {
      const login = normalizedLogin(candidate)
      if (!login) return undefined
      const row = await index.get(login, login.uid)
      const assignment = row?.decision.assignment && normalizedAssignment(row.decision.assignment)
      if (!row || !assignment || assignment.expiresAt <= now()
        || !await authority.verifyAssignment(structuredClone(login), structuredClone(assignment))) return undefined
      const latest = await index.get(login, login.uid)
      return latest?.revision === row.revision && assignment.expiresAt > now()
        ? {...assignment, revision:row.revision} : undefined
    },

    async change(command: FirebaseDocumentAssignmentChange): Promise<string | undefined> {
      const login = normalizedLogin(command.login)
      const {decisionReference, expectedRevision} = command
      const assignment = command.assignment === null ? null : normalizedAssignment(command.assignment)
      if (!login || !isReference(decisionReference) || (expectedRevision !== null && !isReference(expectedRevision))
        || assignment === undefined || (assignment === null && expectedRevision === null)) {
        throw new TypeError('Invalid Firebase document assignment change.')
      }
      const decision = {decisionReference, expectedRevision, assignment}
      if (!await authority.authorizeChange(structuredClone({...decision, login}))) return undefined
      const current = await index.get(login, login.uid)
      if (current && isDeepStrictEqual(current.decision, decision)) return current.revision
      if ((current?.revision ?? null) !== expectedRevision) return undefined
      if (assignment && (assignment.expiresAt <= now()
        || !await authority.verifyAssignment(structuredClone(login), structuredClone(assignment))
        || assignment.expiresAt <= now())) return undefined

      const row = {uid:login.uid, revision:randomUUID(), decision}
      const stored = await index.replaceIf(login, row, existing => (existing?.revision ?? null) === expectedRevision)
      if (stored) return stored.revision
      const winner = await index.get(login, login.uid)
      return winner && isDeepStrictEqual(winner.decision, decision) ? winner.revision : undefined
    },
  }
}
