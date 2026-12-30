import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import type {WorkforceActor} from './index.js'
import {InvoiceIndexError} from './invoice-document-index.js'
import {communicationChunkSize, encodeCommunicationChunk, type AdmittedInvoiceCommunicationBatch} from './invoice-communication-attachment.js'
import type {InvoiceIssuingManager} from './invoice-issuing-manager.js'

export const invoiceIssuanceOperations: ReadonlySet<string> = new Set([
  'stage-invoice-issuance', 'list-invoice-issuance', 'prepare-invoice-issuance',
  'read-invoice-issuance-manifest', 'read-invoice-issuance-original', 'commit-invoice-issuance',
])

export async function executeInvoiceIssuance(
  batch: AdmittedInvoiceCommunicationBatch,
  manager: InvoiceIssuingManager,
  refresh: () => Promise<WorkforceActor>,
  phase: 'submit' | 'retrieve',
) {
  const [entry] = batch.entries
  const job = entry?.operations[0]
  if (batch.entries.length !== 1 || !entry || entry.attachments.length || entry.operations.length !== 1
    || job?.type !== 'InvoiceIndex') throw new InvoiceIndexError('invalid')
  const {request, ...fields} = job.meta
  const {operation, method} = request
  const keys = Object.keys(fields)
  const actor = await refresh()
  const communicationId = entry.communication.id
  const link = {inReplyTo: batch.messageId, threadId: batch.threadId}

  if (operation === 'stage-invoice-issuance' && method === 'POST' && keys.length === 0) {
    const staged = phase === 'submit' ? await manager.stage(actor, job.id, refresh)
      : await manager.confirmStage(actor, job.id, refresh)
    return {...link, results: [{communicationId, entry: staged}]}
  }
  if (operation === 'list-invoice-issuance' && method === 'GET' && job.id === 'issuance-requests'
    && keys.every(key => key === 'cursor') && (fields.cursor === undefined || typeof fields.cursor === 'string')) {
    return {...link, results: [{communicationId, page: await manager.list(actor, fields.cursor, refresh)}]}
  }
  if (operation === 'prepare-invoice-issuance' && method === 'GET' && keys.length === 0) {
    const {payload, ...review} = await manager.prepareManifest(actor, job.id, refresh)
    return {...link, results: [{communicationId, entry: {...review, manifestBytes: payload.byteLength}}]}
  }
  if (operation === 'commit-invoice-issuance' && method === 'POST' && keys.length === 2
    && typeof fields.proof === 'string' && typeof fields.manifestVersion === 'string') {
    const receipt = phase === 'submit' ? await manager.submit(actor, job.id, fields.manifestVersion, fields.proof, refresh)
      : await manager.confirmSubmission(actor, job.id, fields.manifestVersion, fields.proof, refresh)
    return {...link, results: [{communicationId, receipt}]}
  }
  const original = operation === 'read-invoice-issuance-original'
  if ((original || operation === 'read-invoice-issuance-manifest') && method === 'GET'
    && keys.length === (original ? 3 : 2) && typeof fields.manifestVersion === 'string'
    && typeof fields.offset === 'number' && Number.isSafeInteger(fields.offset) && fields.offset >= 0
    && fields.offset % communicationChunkSize === 0 && (!original || typeof fields.artifactId === 'string')) {
    const {manifestVersion, offset} = fields
    try {assertSha3_384EvidenceContentId(manifestVersion)} catch {throw new InvoiceIndexError('invalid')}
    let artifactId = manifestVersion
    let mediaType = 'application/json'
    let bytes
    if (original && typeof fields.artifactId === 'string') {
      artifactId = fields.artifactId
      try {assertSha3_384EvidenceContentId(artifactId)} catch {throw new InvoiceIndexError('invalid')}
      const document = await manager.readReviewOriginal(actor, job.id, {manifestVersion, artifactId}, refresh)
      bytes = document.bytes
      mediaType = document.mediaType
    } else {
      const review = await manager.prepareManifest(actor, job.id, refresh)
      if (review.manifestVersion !== manifestVersion) throw new InvoiceIndexError('unavailable')
      bytes = review.payload
    }
    if (offset >= bytes.byteLength) throw new InvoiceIndexError('invalid')
    return {...link, results: [{communicationId, original: {artifactId, manifestVersion, mediaType}}], ...encodeCommunicationChunk(communicationId, artifactId, bytes,
      {mediaType, offset, representation: original ? 'issuance-original' : 'issuance-manifest', attachmentId: 'issuance-review-chunk'})}
  }
  throw new InvoiceIndexError('invalid')
}
