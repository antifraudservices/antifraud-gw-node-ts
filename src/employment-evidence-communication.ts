import {createHash} from 'node:crypto'
import {assertSha3_384EvidenceContentId, buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {encodeCommunicationSlice, type AdmittedInvoiceCommunicationBatch} from './invoice-communication-attachment.js'
import type {InvoiceCommunicationJobScope} from './invoice-communication-jobs.js'
import {InvoiceIndexError} from './invoice-document-index.js'
import {offlineExportChunkSize, type createInvoiceOfflineExports} from './invoice-offline-exports.js'
import type {createReviewedEmploymentIssuer, EmploymentIssuanceRequest} from './reviewed-employment-issuance.js'
import type {WorkforceActor} from './index.js'

export const employmentEvidenceCapability = 'employment:export-evidence'
export const prepareEmploymentEvidenceOperation = 'prepare-employment-evidence'
export const readEmploymentEvidenceOperation = 'read-employment-evidence'
const mediaType = 'application/json'
const maximumEvidenceBytes = 2 * 1024 * 1024

export type RegisteredEmploymentEvidence = Readonly<{
  store: ReturnType<typeof createInvoiceOfflineExports>
  /** Resolve issuer, relationship, and holder key from the current registered wallet, never from request claims. */
  resolveSelection(actor: WorkforceActor, enrollment: Readonly<{clientId: string; enrollmentVersion: string}>,
    version: string): Promise<Readonly<{request: EmploymentIssuanceRequest;
    issuer: Pick<ReturnType<typeof createReviewedEmploymentIssuer>, 'authorizeOffline' | 'exportOffline'>}> | undefined>
}>

export async function executeEmploymentEvidence(batch: AdmittedInvoiceCommunicationBatch & {expiresAt: number},
  scope: InvoiceCommunicationJobScope & {enrollmentVersion: string}, refresh: () => Promise<WorkforceActor>,
  evidence: RegisteredEmploymentEvidence, phase: 'submit' | 'retrieve', clock: () => number) {
  const [entry] = batch.entries
  const job = entry?.operations[0]
  if (batch.entries.length !== 1 || !entry || entry.attachments.length || entry.operations.length !== 1
    || job?.type !== 'EmploymentAttestation') throw new InvoiceIndexError('invalid')
  const version = job.id
  try {assertSha3_384EvidenceContentId(version)} catch {throw new InvoiceIndexError('invalid')}
  const {request, paper, exportHandle, offset} = job.meta
  if (paper !== 'a4' && paper !== 'letter') throw new InvoiceIndexError('invalid')
  const keys = Object.keys(job.meta)
  const preparing = request.operation === prepareEmploymentEvidenceOperation && request.method === 'POST'
    && keys.every(key => ['request', 'paper'].includes(key))
  const reading = request.operation === readEmploymentEvidenceOperation && request.method === 'GET'
    && typeof exportHandle === 'string' && /^[A-Za-z0-9_.:-]{1,128}$/u.test(exportHandle)
    && typeof offset === 'number' && Number.isSafeInteger(offset) && offset >= 0 && offset < maximumEvidenceBytes
    && offset % offlineExportChunkSize === 0 && keys.every(key => ['request', 'paper', 'exportHandle', 'offset'].includes(key))
  if (!preparing && !reading) throw new InvoiceIndexError('invalid')
  const handle = preparing ? batch.messageId : exportHandle as string
  const selection = {handle, manifestVersion: version, artifactId: buildSha3_384EvidenceContentIdFromDigest(
    createHash('sha3-384').update(JSON.stringify([version, paper])).digest())}
  const enrollment = {clientId: scope.clientId, enrollmentVersion: scope.enrollmentVersion}
  const resolve = async () => evidence.resolveSelection(await refresh(), enrollment, version)
  const source = await resolve()
  const authorityDigest = source && await source.issuer.authorizeOffline(source.request, version)
  if (!source || !authorityDigest) throw new InvoiceIndexError('unavailable')

  const now = clock()
  const part = reading ? await evidence.store.readChunk(scope, selection, offset as number, now) : undefined
  const descriptor = preparing && phase === 'submit'
    ? await evidence.store.prepare(scope, selection, now, batch.expiresAt, async () => {
      const result = await source.issuer.exportOffline(source.request, version, paper)
      if (!result || result.version !== version || result.authorityDigest !== authorityDigest) throw new InvoiceIndexError('unavailable')
      const bytes = Buffer.from(JSON.stringify({version, attestation: Buffer.from(result.attestation).toString('base64'),
        qrParts: result.qrParts, snapshot: {bytes: Buffer.from(result.snapshot.bytes).toString('base64'), proof: result.snapshot.proof},
        annex: Buffer.from(result.annex).toString('base64')}))
      if (bytes.length > maximumEvidenceBytes) throw new InvoiceIndexError('unavailable')
      return {bytes, authorityDigest, validUntil: Math.floor(result.validUntil / 1000)}
    }) : preparing ? await evidence.store.describe(scope, selection, now) : part?.descriptor
  if (!descriptor || descriptor.authorityDigest !== authorityDigest || descriptor.totalBytes > maximumEvidenceBytes) {
    throw new InvoiceIndexError('unavailable')
  }
  const current = await resolve()
  if (!current || await current.issuer.authorizeOffline(current.request, version) !== authorityDigest
    || descriptor.expiresAt <= clock()) throw new InvoiceIndexError('unavailable')
  const communicationId = entry.communication.id
  const archive = {handle, version, paper, mediaType, contentId: descriptor.contentId,
    totalBytes: descriptor.totalBytes, expiresAt: descriptor.expiresAt, chunkBytes: offlineExportChunkSize}
  return {inReplyTo: batch.messageId, threadId: batch.threadId, results: [{communicationId, archive}],
    ...(part ? encodeCommunicationSlice(communicationId, descriptor.contentId, part.bytes, descriptor.totalBytes,
      {representation: 'employment-evidence', offset: offset as number, mediaType, attachmentId: 'employment-evidence-chunk'}) : {})}
}
