import {randomUUID} from 'node:crypto'
import type {Firestore} from '@google-cloud/firestore'
import {canonicalRequestDigest} from 'antifraud-data-utils-ts/clearing-house'
import type {DocumentAccessTokenBinding} from './document-access-token-resolver.js'
import {normalizeDocumentRecipient, type DocumentDisclosureRecipient} from './document-disclosure-principal.js'
import type {RegisteredInvoiceCommunicationEnrollment} from './encrypted-invoice-communication-exchange.js'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import type {WorkforceActor} from './index.js'

type Client = Pick<DocumentAccessTokenBinding, 'issuer' | 'subject' | 'clientId'>
type Source = Required<Pick<WorkforceActor, 'tenantId' | 'organizationReference' | 'employeeReference' | 'assignmentReference'>>
type Principal = Readonly<{kind: 'source'; actor: Source} | {kind: 'disclosed'; recipient: DocumentDisclosureRecipient}>
type Selection = Readonly<{binding: Client; principal: Principal}>
type Change = Readonly<{selection: Selection; expectedRevision: string | null; custodyReference: string | null; decisionReference: string}>
type Admission = Readonly<Omit<Change, 'selection'> & {revision: string}>

export type InvoiceCommunicationAdmissionAuthority = Readonly<{
  authorizeChange(change: Change): Promise<boolean>
  openCustody(selection: Selection, custodyReference: string): Promise<RegisteredInvoiceCommunicationEnrollment | undefined>
}>

const reference = (value: unknown): value is string => typeof value === 'string' && /^[^\s\p{Cc}]{1,256}$/u.test(value)

function normalizeSelection(binding: Client, principal: Principal): Selection | undefined {
  const {issuer, subject, clientId} = binding
  if (![issuer, subject, clientId].every(reference)) return undefined
  const endpoint = URL.parse(issuer)
  if (!endpoint || endpoint.protocol !== 'https:' || endpoint.username || endpoint.password || endpoint.search || endpoint.hash) return undefined
  const client = {issuer, subject, clientId}
  if (principal.kind === 'disclosed') {
    const recipient = normalizeDocumentRecipient(principal.recipient)
    return recipient && {binding: client, principal: {kind: 'disclosed', recipient}}
  }
  const {tenantId, organizationReference, employeeReference, assignmentReference} = principal.actor
  if (![tenantId, organizationReference, employeeReference, assignmentReference].every(reference)) return undefined
  return {binding: client, principal: {kind: 'source', actor: {tenantId, organizationReference, employeeReference, assignmentReference}}}
}

function enrollmentScope({binding, principal}: Selection): string[] {
  if (principal.kind === 'disclosed' && principal.recipient.principalType === 'workload') {
    const {operations: _operations, ...identity} = principal.recipient
    return [canonicalRequestDigest({binding, kind: principal.kind, identity})]
  }
  return [canonicalRequestDigest({binding, principal})]
}

/** Bind current invoice custody to an admitted actor or installation without storing keys or bearer tokens. */
export function createFirestoreInvoiceCommunicationAdmissions(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  prefix: string,
  keys: ProtectedDocumentIndexKeys,
  authority: InvoiceCommunicationAdmissionAuthority,
) {
  const entryId = 'registered'
  const index = createFirestoreProtectedDocumentIndex<Selection, Admission>(firestore, prefix, keys, {
    collection: 'invoice_communication_admissions', domain: 'antifraud.invoice-communication-admissions.v1',
    scope: enrollmentScope, entryId: () => entryId, pageSize: 1,
    invalidCursor: () => new Error('Invalid Communication enrollment cursor.'),
  })

  async function resolve(selection: Selection | undefined): Promise<RegisteredInvoiceCommunicationEnrollment | undefined> {
    if (!selection) return undefined
    const record = await index.get(selection, entryId)
    if (!record?.custodyReference) return undefined
    const custody = await authority.openCustody(structuredClone(selection), record.custodyReference)
    if (!custody || !reference(custody.enrollmentVersion) || typeof custody.open !== 'function'
      || typeof custody.seal !== 'function' || (await index.get(selection, entryId))?.revision !== record.revision) return undefined
    return {
      enrollmentVersion: canonicalRequestDigest([record.revision, custody.enrollmentVersion]),
      open: custody.open.bind(custody), seal: custody.seal.bind(custody),
    }
  }

  return {
    resolveEnrollment(binding: DocumentAccessTokenBinding, actor: WorkforceActor) {
      if (!actor.active || !actor.assignmentReference) return Promise.resolve(undefined)
      return resolve(normalizeSelection(binding, {kind: 'source', actor: {...actor, assignmentReference: actor.assignmentReference}}))
    },
    resolveDisclosureEnrollment(binding: DocumentAccessTokenBinding, recipient: DocumentDisclosureRecipient) {
      return resolve(normalizeSelection(binding, {kind: 'disclosed', recipient}))
    },
    async change({selection: requested, expectedRevision, custodyReference, decisionReference}: Change) {
      const selection = normalizeSelection(requested.binding, requested.principal)
      if (!selection || !reference(decisionReference) || (expectedRevision !== null && !reference(expectedRevision))
        || (custodyReference !== null && !reference(custodyReference)) || (expectedRevision === null && custodyReference === null)) {
        throw new TypeError('Invalid registered invoice Communication change.')
      }
      const decision = {expectedRevision, custodyReference, decisionReference}
      if (!await authority.authorizeChange({selection: structuredClone(selection), ...decision})) return undefined
      const isReplay = (record: Admission | undefined) => record && record.expectedRevision === expectedRevision
        && record.custodyReference === custodyReference && record.decisionReference === decisionReference
        ? record.revision : undefined
      const current = await index.get(selection, entryId)
      const replay = isReplay(current)
      if (replay) return replay
      if ((current?.revision ?? null) !== expectedRevision) return undefined
      const next = {...decision, revision: randomUUID()}
      if (await index.replaceIf(selection, next, record => (record?.revision ?? null) === expectedRevision)) return next.revision
      return isReplay(await index.get(selection, entryId))
    },
  }
}
