import {createHash} from 'node:crypto'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {EducationBookletExportError, educationBookletMediaType, requireEducationBookletSelection, type EducationBookletExportManager} from './education-booklet-export.js'
import {communicationChunkSize, encodeCommunicationChunk, encodeCommunicationSlice, type AdmittedInvoiceCommunicationBatch} from './invoice-communication-attachment.js'
import {maximumOfflineExportBytes, offlineExportChunkSize, type createInvoiceOfflineExports} from './invoice-offline-exports.js'
import type {InvoiceCommunicationJobScope} from './invoice-communication-jobs.js'
import type {WorkforceActor} from './index.js'

export const educationBookletListOperation = 'list-education-booklets'
export const educationBookletAnnexOperation = 'read-education-booklet-annex'
export const prepareBookletPackageOperation = 'prepare-education-booklet-package'
export const readBookletPackageOperation = 'read-education-booklet-package'
const maximumBookletAnnexBytes = 12 * 1024 * 1024

export async function executeEducationBookletList(batch: AdmittedInvoiceCommunicationBatch,
  manager: Pick<EducationBookletExportManager, 'list'>, refresh: () => Promise<WorkforceActor>) {
  const [entry] = batch.entries
  const operation = entry?.operations[0]
  if (batch.entries.length !== 1 || entry.attachments.length || entry.operations.length !== 1
    || operation?.type !== 'EducationBooklet' || operation.id !== 'booklets'
    || operation.meta.request.method !== 'GET'
    || Object.keys(operation.meta).some(key => key !== 'request' && key !== 'cursor')
    || (operation.meta.cursor !== undefined && typeof operation.meta.cursor !== 'string')) {
    throw new EducationBookletExportError('invalid')
  }
  const page = await manager.list(await refresh(), operation.meta.cursor, refresh)
  return {inReplyTo: batch.messageId, threadId: batch.threadId,
    results: [{communicationId: entry.communication.id, page}]}
}

export type RegisteredBookletPackages = Readonly<{
  manager: Pick<EducationBookletExportManager, 'authorizePackage' | 'export'>
  store: ReturnType<typeof createInvoiceOfflineExports>
}>

export async function executeEducationBookletPackage(batch: AdmittedInvoiceCommunicationBatch & {expiresAt: number},
  scope: InvoiceCommunicationJobScope & {enrollmentVersion: string}, refresh: () => Promise<WorkforceActor>,
  {manager, store}: RegisteredBookletPackages, phase: 'submit' | 'retrieve', clock: () => number) {
  const [entry] = batch.entries
  const operation = entry?.operations[0]
  if (batch.entries.length !== 1 || entry.attachments.length || entry.operations.length !== 1
    || operation?.type !== 'EducationBooklet' || operation.id !== 'booklets') throw new EducationBookletExportError('invalid')
  const {request, exportHandle, offset} = operation.meta
  const preparing = request.operation === prepareBookletPackageOperation && request.method === 'POST'
    && Object.keys(operation.meta).every(key => key === 'request' || key === 'credentialVersions')
  const reading = request.operation === readBookletPackageOperation && request.method === 'GET'
    && typeof exportHandle === 'string' && /^[A-Za-z0-9_.:-]{1,128}$/u.test(exportHandle)
    && typeof offset === 'number' && Number.isSafeInteger(offset) && offset >= 0
    && offset < maximumOfflineExportBytes && offset % offlineExportChunkSize === 0
    && Object.keys(operation.meta).every(key => ['request', 'credentialVersions', 'exportHandle', 'offset'].includes(key))
  if (!preparing && !reading) throw new EducationBookletExportError('invalid')
  const credentialVersions = requireEducationBookletSelection(operation.meta.credentialVersions)
  const actor = await refresh()
  const bookletVersion = await manager.authorizePackage(actor, credentialVersions, refresh)
  const binding = {handle: preparing ? batch.messageId : exportHandle as string, artifactId: bookletVersion, manifestVersion: bookletVersion}
  const now = clock()
  const part = reading ? await store.readChunk(scope, binding, offset as number, now) : undefined
  const descriptor = preparing && phase === 'submit'
    ? await store.prepare(scope, binding, now, batch.expiresAt, async () => {
      const bundle = await manager.export(actor, credentialVersions, refresh)
      if (bundle.bookletVersion !== bookletVersion) throw new EducationBookletExportError('unavailable')
      // These snapshots have already passed the manager's signature and trust checks.
      const validUntil = Math.min(...bundle.credentials.map(credential => snapshotDeadline(credential.snapshot.bytes)))
      if (!Number.isSafeInteger(validUntil) || validUntil <= clock()) throw new EducationBookletExportError('unavailable')
      return {bytes: Buffer.from(JSON.stringify(bundle)), validUntil, authorityDigest: bookletVersion}
    })
    : preparing ? await store.describe(scope, binding, now) : part?.descriptor
  if (!descriptor || descriptor.authorityDigest !== bookletVersion
    || await manager.authorizePackage(actor, credentialVersions, refresh) !== bookletVersion
    || descriptor.expiresAt <= clock()) throw new EducationBookletExportError('unavailable')
  const communicationId = entry.communication.id
  const mediaType = educationBookletMediaType
  const archive = {handle: binding.handle, bookletVersion, credentialVersions, contentId: descriptor.contentId,
    totalBytes: descriptor.totalBytes, expiresAt: descriptor.expiresAt, chunkBytes: offlineExportChunkSize, mediaType}
  return {inReplyTo: batch.messageId, threadId: batch.threadId, results: [{communicationId, archive}],
    ...(part ? encodeCommunicationSlice(communicationId, descriptor.contentId, part.bytes, descriptor.totalBytes, {
      representation: 'education-booklet-package', offset: offset as number, mediaType, attachmentId: 'education-booklet-package-chunk',
    }) : {}),
  }
}

function snapshotDeadline(encoded: string): number {
  try {
    const {validUntil} = JSON.parse(Buffer.from(encoded, 'base64').toString('utf8'))
    if (Number.isSafeInteger(validUntil) && validUntil > 0) return Math.floor(validUntil / 1000)
  } catch { /* Invalid snapshots are unavailable for a download. */ }
  throw new EducationBookletExportError('unavailable')
}

export async function executeEducationBookletAnnex(batch: AdmittedInvoiceCommunicationBatch,
  manager: Pick<EducationBookletExportManager, 'exportAnnex'>, refresh: () => Promise<WorkforceActor>) {
  const [entry] = batch.entries
  const operation = entry?.operations[0]
  if (batch.entries.length !== 1 || entry.attachments.length || entry.operations.length !== 1
    || operation?.type !== 'EducationBooklet' || operation.id !== 'booklets'
    || operation.meta.request.method !== 'GET' || operation.meta.request.operation !== educationBookletAnnexOperation
    || Object.keys(operation.meta).some(key => !['request', 'credentialVersions', 'paper', 'offset'].includes(key))) {
    throw new EducationBookletExportError('invalid')
  }
  const {paper, offset} = operation.meta
  if ((paper !== 'a4' && paper !== 'letter') || typeof offset !== 'number' || !Number.isSafeInteger(offset)
    || offset < 0 || offset >= maximumBookletAnnexBytes || offset % communicationChunkSize !== 0) {
    throw new EducationBookletExportError('invalid')
  }
  const credentialVersions = requireEducationBookletSelection(operation.meta.credentialVersions)
  const pdf = await manager.exportAnnex(await refresh(), credentialVersions, refresh, paper)
  if (pdf.byteLength <= offset || pdf.byteLength > maximumBookletAnnexBytes) throw new EducationBookletExportError('unavailable')
  const annexContentId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(pdf).digest())
  const communicationId = entry.communication.id
  const mediaType = 'application/pdf'
  return {inReplyTo: batch.messageId, threadId: batch.threadId,
    results: [{communicationId, annex: {credentialVersions, paper, mediaType, annexContentId}}],
    ...encodeCommunicationChunk(communicationId, annexContentId, pdf, {
      representation: 'education-booklet-annex', offset, mediaType, attachmentId: 'education-booklet-annex-chunk',
    }),
  }
}
