import type {WorkforceActor} from './index.js'
import {communicationChunkSize, encodeCommunicationChunk, type AdmittedInvoiceCommunicationBatch} from './invoice-communication-attachment.js'
import {fulfillmentRequestCapability, type FulfillmentRequestManager} from './fulfillment-request-manager.js'
import {fulfillmentSignCapability, FulfillmentSigningError, type FulfillmentSigningManager} from './fulfillment-signing-manager.js'

const issue = 'issue-fulfillment-request'
export const fulfillmentOperations: ReadonlySet<string> = new Set([
  issue, 'list-fulfillment-requests', 'prepare-fulfillment-acceptance', 'read-fulfillment-original', 'submit-fulfillment-acceptance',
])
export const fulfillmentOperationCapability = (operations: ReadonlySet<string>) =>
  operations.has(issue) ? fulfillmentRequestCapability : fulfillmentSignCapability

export async function executeFulfillment(
  batch: AdmittedInvoiceCommunicationBatch, managers: {requests?: FulfillmentRequestManager; signing: FulfillmentSigningManager},
  refresh: () => Promise<WorkforceActor>, phase: 'submit' | 'retrieve',
) {
  const [entry] = batch.entries
  const job = entry?.operations[0]
  if (batch.entries.length !== 1 || !entry || entry.attachments.length || entry.operations.length !== 1
    || job?.type !== 'Fulfillment') throw new FulfillmentSigningError('invalid')
  const {request: {operation, method}, ...fields} = job.meta
  const fieldCount = Object.keys(fields).length
  const communicationId = entry.communication.id
  const response = {inReplyTo: batch.messageId, threadId: batch.threadId}
  if (operation === issue && method === 'POST' && fieldCount === 0) {
    if (!managers.requests) throw new FulfillmentSigningError('unavailable')
    const actor = await refresh()
    const issued = phase === 'submit'
      ? await managers.requests.issue(actor, job.id, refresh)
      : await managers.requests.confirmIssue(actor, job.id, refresh)
    return {...response, results: [{communicationId, entry: issued}]}
  }
  if (operation === 'list-fulfillment-requests' && method === 'GET' && job.id === 'requests'
    && (fieldCount === 0 || (fieldCount === 1 && typeof fields.cursor === 'string'))) {
    if (!managers.requests) throw new FulfillmentSigningError('unavailable')
    const cursor = typeof fields.cursor === 'string' ? fields.cursor : undefined
    const page = await managers.requests.list(await refresh(), cursor, refresh)
    return {...response, results: [{communicationId, page}]}
  }
  if (operation === 'prepare-fulfillment-acceptance' && method === 'GET' && fieldCount === 0) {
    const {originalBytes, signingPayload, ...review} = await managers.signing.prepare(await refresh(), job.id, refresh)
    return {...response, results: [{communicationId, review: {...review, totalBytes: originalBytes.byteLength,
      payload: Buffer.from(signingPayload).toString('base64')}}]}
  }
  const {offset, proof} = fields
  if (operation === 'read-fulfillment-original' && method === 'GET' && fieldCount === 1
    && typeof offset === 'number' && Number.isSafeInteger(offset) && offset >= 0 && offset % communicationChunkSize === 0) {
    const {originalBytes, contentId, mediaType} = await managers.signing.prepare(await refresh(), job.id, refresh)
    if (offset >= originalBytes.byteLength) throw new FulfillmentSigningError('invalid')
    return {...response, results: [{communicationId, original: {requestId: job.id, contentId, mediaType}}],
      ...encodeCommunicationChunk(communicationId, contentId, originalBytes, {offset, mediaType,
        representation: 'fulfillment-original', attachmentId: 'fulfillment-original-chunk'})}
  }
  if (operation === 'submit-fulfillment-acceptance' && method === 'POST' && fieldCount === 1 && typeof proof === 'string') {
    const actor = await refresh()
    const receipt = phase === 'submit'
      ? await managers.signing.submit(actor, job.id, proof, refresh)
      : await managers.signing.confirmSubmission(actor, job.id, proof, refresh)
    return {...response, results: [{communicationId, receipt}]}
  }
  throw new FulfillmentSigningError('invalid')
}
