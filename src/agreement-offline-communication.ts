import {createHash} from 'node:crypto'
import {assertSha3_384EvidenceContentId, buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {agreementOfflineMediaType, type AgreementProofManager} from './agreement-proof-manager.js'
import {encodeCommunicationSlice, type AdmittedInvoiceCommunicationBatch} from './invoice-communication-attachment.js'
import type {InvoiceCommunicationJobScope} from './invoice-communication-jobs.js'
import {InvoiceIndexError} from './invoice-document-index.js'
import {offlineExportChunkSize, type createInvoiceOfflineExports} from './invoice-offline-exports.js'
import type {WorkforceActor} from './index.js'

export const prepareAgreementOfflineOperation = 'prepare-agreement-offline'
export const readAgreementOfflineOperation = 'read-agreement-offline'
const maximumAgreementExportBytes = 12 * 1024 * 1024

export type RegisteredAgreementExports = ReturnType<typeof createInvoiceOfflineExports>

export async function executeAgreementOffline(
  batch: AdmittedInvoiceCommunicationBatch & {expiresAt: number},
  scope: InvoiceCommunicationJobScope & {enrollmentVersion: string}, refresh: () => Promise<WorkforceActor>,
  manager: AgreementProofManager, store: RegisteredAgreementExports, phase: 'submit' | 'retrieve', clock: () => number,
) {
  const [entry] = batch.entries
  const job = entry?.operations[0]
  if (batch.entries.length !== 1 || !entry || entry.attachments.length || entry.operations.length !== 1
    || job?.type !== 'Agreement') throw new InvoiceIndexError('invalid')
  const manifestVersion = job.id
  try {assertSha3_384EvidenceContentId(manifestVersion)} catch {throw new InvoiceIndexError('invalid')}
  const {request, format, paper, offset, exportHandle} = job.meta
  const annex = format === 'proof-annex'
  if (annex ? (paper !== 'a4' && paper !== 'letter') : (format !== 'package' || paper !== undefined)) {
    throw new InvoiceIndexError('invalid')
  }
  const baseKeys = annex ? ['request', 'format', 'paper'] : ['request', 'format']
  const preparing = request.operation === prepareAgreementOfflineOperation && request.method === 'POST'
    && Object.keys(job.meta).every(key => baseKeys.includes(key))
  const reading = request.operation === readAgreementOfflineOperation && request.method === 'GET'
    && typeof exportHandle === 'string' && /^[A-Za-z0-9_.:-]{1,128}$/u.test(exportHandle)
    && typeof offset === 'number' && Number.isSafeInteger(offset) && offset >= 0 && offset < maximumAgreementExportBytes
    && offset % offlineExportChunkSize === 0
    && Object.keys(job.meta).every(key => [...baseKeys, 'offset', 'exportHandle'].includes(key))
  if (!preparing && !reading) throw new InvoiceIndexError('invalid')
  const handle = preparing ? batch.messageId : exportHandle as string
  const selection = {handle, manifestVersion, artifactId: buildSha3_384EvidenceContentIdFromDigest(
    createHash('sha3-384').update(JSON.stringify([manifestVersion, format, paper ?? null])).digest())}
  const now = clock()
  const actor = await refresh()
  const creating = preparing && phase === 'submit'
  const source = await manager.buildRegisteredOfflineExport(actor, manifestVersion, refresh, clock,
    creating && annex ? 'proof-annex' : undefined, paper === 'a4' || paper === 'letter' ? paper : undefined)
  const part = reading ? await store.readChunk(scope, selection, offset as number, now) : undefined
  const descriptor = creating ? await store.prepare(scope, selection, now, batch.expiresAt, async () => source)
    : preparing ? await store.describe(scope, selection, now) : part?.descriptor
  if (!descriptor || descriptor.totalBytes > maximumAgreementExportBytes
    || descriptor.authorityDigest !== source.authorityDigest || descriptor.expiresAt > source.validUntil) {
    throw new InvoiceIndexError('unavailable')
  }
  await refresh()
  if (descriptor.expiresAt <= clock()) throw new InvoiceIndexError('unavailable')
  const communicationId = entry.communication.id
  const mediaType = annex ? 'application/pdf' : agreementOfflineMediaType
  const archive = {handle, manifestVersion, format, ...(annex && {paper}), mediaType, contentId: descriptor.contentId,
    totalBytes: descriptor.totalBytes, expiresAt: descriptor.expiresAt, chunkBytes: offlineExportChunkSize}
  return {inReplyTo: batch.messageId, threadId: batch.threadId, results: [{communicationId, archive}],
    ...(part ? encodeCommunicationSlice(communicationId, descriptor.contentId, part.bytes, descriptor.totalBytes,
      {representation: 'agreement-offline', offset: offset as number, mediaType, attachmentId: 'agreement-offline-chunk'}) : {})}
}
