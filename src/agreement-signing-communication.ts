import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import {agreementInviteCapability, agreementSignCapability, type AgreementProofManager} from './agreement-proof-manager.js'
import {communicationChunkSize, encodeCommunicationChunk, type AdmittedInvoiceCommunicationBatch} from './invoice-communication-attachment.js'
import {InvoiceIndexError} from './invoice-document-index.js'
import type {WorkforceActor} from './index.js'

export const agreementSigningOperations: ReadonlySet<string> = new Set([
  'prepare-agreement-signature', 'read-agreement-signing-original', 'submit-agreement-signature',
  'list-agreement-invitations', 'publish-agreement-invitations',
])

export function agreementOperationCapability(operations: ReadonlySet<string>, actor?: WorkforceActor) {
  if (operations.has('publish-agreement-invitations')
    || (operations.has('list-agreement-invitations') && actor?.capabilities.includes(agreementInviteCapability)
      && !actor.capabilities.includes(agreementSignCapability))) return agreementInviteCapability
  return agreementSignCapability
}

export async function executeAgreementSigning(
  batch: AdmittedInvoiceCommunicationBatch, manager: AgreementProofManager,
  refresh: () => Promise<WorkforceActor>, phase: 'submit' | 'retrieve',
) {
  const [entry] = batch.entries
  const job = entry?.operations[0]
  if (batch.entries.length !== 1 || !entry || entry.attachments.length || entry.operations.length !== 1
    || job?.type !== 'Agreement') throw new InvoiceIndexError('invalid')
  const version = job.id
  const {request: {method, operation}, ...fields} = job.meta
  const fieldCount = Object.keys(fields).length
  const communicationId = entry.communication.id
  const link = {inReplyTo: batch.messageId, threadId: batch.threadId}
  if (operation === 'list-agreement-invitations' && method === 'GET' && version === 'invitations'
    && (fieldCount === 0 || (fieldCount === 1 && typeof fields.cursor === 'string'))) {
    const cursor = typeof fields.cursor === 'string' ? fields.cursor : undefined
    return {...link, results: [{communicationId, page: await manager.listInvitations(await refresh(), cursor, refresh)}]}
  }
  try {assertSha3_384EvidenceContentId(version)} catch {throw new InvoiceIndexError('invalid')}
  if (operation === 'publish-agreement-invitations' && method === 'POST' && fieldCount === 0) {
    const receipt = await manager.publishRegisteredInvitations(await refresh(), version, phase, refresh)
    return {...link, results: [{communicationId, receipt}]}
  }
  if (operation === 'prepare-agreement-signature' && method === 'GET' && fieldCount === 0) {
    const {originalBytes, signingPayload, ...review} = await manager.prepare(await refresh(), version, refresh)
    return {...link, results: [{communicationId, review: {...review, totalBytes: originalBytes.byteLength,
      payload: Buffer.from(signingPayload).toString('base64')}}]}
  }
  const {offset, proof} = fields
  if (operation === 'read-agreement-signing-original' && method === 'GET' && fieldCount === 1
    && typeof offset === 'number' && Number.isSafeInteger(offset) && offset >= 0 && offset % communicationChunkSize === 0) {
    const {originalBytes, documentContentId} = await manager.prepare(await refresh(), version, refresh)
    if (offset >= originalBytes.byteLength) throw new InvoiceIndexError('invalid')
    return {...link, results: [{communicationId, original: {manifestVersion: version, documentContentId}}],
      ...encodeCommunicationChunk(communicationId, documentContentId, originalBytes, {offset,
        mediaType: 'application/octet-stream', representation: 'agreement-original', attachmentId: 'agreement-original-chunk'})}
  }
  if (operation === 'submit-agreement-signature' && method === 'POST' && fieldCount === 1 && typeof proof === 'string') {
    const actor = await refresh()
    const receipt = phase === 'submit' ? await manager.submit(actor, version, proof, refresh)
      : await manager.confirmSubmission(actor, version, proof, refresh)
    return {...link, results: [{communicationId, receipt}]}
  }
  throw new InvoiceIndexError('invalid')
}
