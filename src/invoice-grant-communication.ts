import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import {createHash} from 'node:crypto'
import type {DocumentDisclosureManager} from './document-disclosure-manager.js'
import type {InvoiceDocumentIndex} from './invoice-document-index.js'
import {InvoiceIndexError} from './invoice-document-index.js'
import type {InvoiceCommunicationJobScope} from './invoice-communication-jobs.js'
import type {WorkforceActor} from './index.js'
import type {AdmittedInvoiceCommunicationBatch} from './invoice-communication-attachment.js'

export const invoiceGrantReadOperation = 'list-indexed-invoice-grants'
export const invoiceGrantCreateOperation = 'create-indexed-invoice-grant'
export const invoiceGrantRevokeOperation = 'revoke-indexed-invoice-grant'
const standingInvoiceGrantReadOperation = 'list-standing-invoice-grants'
const standingInvoiceGrantCreateOperation = 'create-standing-invoice-grant'
const standingInvoiceGrantRevokeOperation = 'revoke-standing-invoice-grant'
export const invoiceGrantOperations = new Set([invoiceGrantReadOperation, invoiceGrantCreateOperation, invoiceGrantRevokeOperation,
  standingInvoiceGrantReadOperation, standingInvoiceGrantCreateOperation, standingInvoiceGrantRevokeOperation])
export const invoiceGrantCapability = 'document-disclosure:manage'

export type RegisteredInvoiceGrants = Readonly<{
  index: Pick<InvoiceDocumentIndex, 'exactEntry'>
  manager: Pick<DocumentDisclosureManager, 'createRegisteredInvoiceGrant' | 'confirmRegisteredInvoiceGrant'
    | 'listForInvoice' | 'revokeForInvoice' | 'confirmInvoiceGrantRevocation'
    | 'listStandingInvoiceRules' | 'createStandingInvoiceRule' | 'confirmRegisteredStandingInvoiceRule'
    | 'revokeStandingInvoiceRule' | 'confirmStandingInvoiceRuleRevocation'>
}>

export async function executeInvoiceGrant(
  batch: AdmittedInvoiceCommunicationBatch, scope: InvoiceCommunicationJobScope,
  refresh: () => Promise<WorkforceActor>, {index, manager}: RegisteredInvoiceGrants, phase: 'submit' | 'retrieve',
) {
  const [entry] = batch.entries
  const job = entry?.operations[0]
  if (batch.entries.length !== 1 || !entry || entry.attachments.length || entry.operations.length !== 1
    || job?.type !== 'InvoiceIndex') throw new InvoiceIndexError('invalid')
  const artifactId = job.id
  try {assertSha3_384EvidenceContentId(artifactId)} catch {throw new InvoiceIndexError('invalid')}
  const {request, cursor, recipientReference, expiresAt, grantId} = job.meta
  const {communication} = entry
  const link = {inReplyTo: batch.messageId, threadId: batch.threadId}
  const actor = await refresh()
  // A previously granted rule can be withdrawn using its protected seed binding
  // even when the seed proof can no longer be checked.
  if (request.operation === standingInvoiceGrantReadOperation && request.method === 'GET'
    && Object.keys(job.meta).length === 1) {
    const entries = await manager.listStandingInvoiceRules(actor, artifactId)
    await refresh()
    return {...link, results: [{communicationId: communication.id, page: {entries}}]}
  }
  if (request.operation === standingInvoiceGrantCreateOperation && request.method === 'POST'
    && typeof recipientReference === 'string' && typeof expiresAt === 'number'
    && Object.keys(job.meta).every(key => ['request', 'recipientReference', 'expiresAt'].includes(key))) {
    const selection = {artifactId, recipientReference, expiresAt}
    const id = stableGrantId(scope, batch.messageId)
    const filed = phase === 'submit'
      ? await manager.createStandingInvoiceRule(actor, selection, refresh, id)
      : await manager.confirmRegisteredStandingInvoiceRule(actor, id, selection, refresh)
    await refresh()
    return {...link, results: [{communicationId: communication.id, entry: filed}]}
  }
  if (request.operation === standingInvoiceGrantRevokeOperation && request.method === 'DELETE'
    && typeof grantId === 'string' && Object.keys(job.meta).every(key => ['request', 'grantId'].includes(key))) {
    if (phase === 'submit') await manager.revokeStandingInvoiceRule(actor, artifactId, grantId, refresh)
    else await manager.confirmStandingInvoiceRuleRevocation(actor, artifactId, grantId)
    await refresh()
    return {...link, results: [{communicationId: communication.id, revocation: {grantId, artifactId, revoked: true as const}}]}
  }
  const invoice = await index.exactEntry(actor, artifactId)
  if (request.operation === invoiceGrantReadOperation && request.method === 'GET'
    && (cursor === undefined || (typeof cursor === 'string' && /^[A-Za-z0-9_-]{1,100}$/u.test(cursor)))
    && Object.keys(job.meta).every(key => ['request', 'cursor'].includes(key))) {
    const page = await manager.listForInvoice(await refresh(), artifactId, cursor)
    await refresh()
    return {...link, results: [{communicationId: communication.id, page}]}
  }
  if (request.operation === invoiceGrantCreateOperation && request.method === 'POST'
    && typeof recipientReference === 'string' && typeof expiresAt === 'number'
    && Object.keys(job.meta).every(key => ['request', 'recipientReference', 'expiresAt'].includes(key))) {
    const selection = {artifactId, recipientReference, expiresAt}
    const id = stableGrantId(scope, batch.messageId)
    const filed = phase === 'submit'
      ? await manager.createRegisteredInvoiceGrant(await refresh(), id, selection, invoice.origin, refresh)
      : await manager.confirmRegisteredInvoiceGrant(await refresh(), id, selection, refresh)
    await refresh()
    return {...link, results: [{communicationId: communication.id, entry: filed}]}
  }
  if (request.operation === invoiceGrantRevokeOperation && request.method === 'DELETE'
    && typeof grantId === 'string' && Object.keys(job.meta).every(key => ['request', 'grantId'].includes(key))) {
    if (phase === 'submit') await manager.revokeForInvoice(await refresh(), artifactId, grantId, refresh)
    else await manager.confirmInvoiceGrantRevocation(await refresh(), artifactId, grantId)
    await refresh()
    return {...link, results: [{communicationId: communication.id, revocation: {grantId, artifactId, revoked: true as const}}]}
  }
  throw new InvoiceIndexError('invalid')
}

// UUIDv8 derived from the authenticated job scope and signed message ID. Job lease recovery uses the same grant.
function stableGrantId(scope: InvoiceCommunicationJobScope, messageId: string): string {
  const fields = [scope.tenantId, scope.organizationReference, scope.employeeReference,
    scope.assignmentReference, scope.clientId, messageId]
  const bytes = createHash('sha256').update('invoice-disclosure/v1\0').update(JSON.stringify(fields)).digest()
  bytes[6] = (bytes[6] & 0x0f) | 0x80
  bytes[8] = (bytes[8] & 0x3f) | 0x80
  const hex = bytes.subarray(0, 16).toString('hex')
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join('-')
}
