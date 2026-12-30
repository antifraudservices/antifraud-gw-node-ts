import {createHash} from 'node:crypto'
import {decodeProtectedHeader} from 'jose'
import {assertSha3_384EvidenceContentId, buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {canonicalRequestDigest} from 'antifraud-data-utils-ts/clearing-house'
import {type createFirestoreInvoiceOfflineExports, maximumOfflineExportBytes, offlineExportChunkSize} from './firestore-invoice-offline-exports.js'
import type {InvoiceCommunicationJobScope} from './firestore-invoice-communication-jobs.js'
import {encodeCommunicationSlice, type AdmittedInvoiceCommunicationBatch} from './invoice-communication-attachment.js'
import {InvoiceIndexError, type InvoiceDocumentIndex} from './invoice-document-index.js'
import {invoiceOfflineCapability, invoiceOfflineMediaType, type InvoiceProofVerification} from './invoice-proof-verification.js'
import type {WorkforceActor} from './index.js'

export const prepareOfflinePackageOperation = 'prepare-indexed-invoice-offline-package'
export const readOfflinePackageOperation = 'read-indexed-invoice-offline-package'

export type RegisteredOfflinePackages = Readonly<{
  index: Pick<InvoiceDocumentIndex, 'exactEntry'>
  proofs: Pick<InvoiceProofVerification, 'exportOffline'>
  store: ReturnType<typeof createFirestoreInvoiceOfflineExports>
}>

export async function executeInvoiceOfflinePackage(
  batch: AdmittedInvoiceCommunicationBatch & {expiresAt: number}, scope: InvoiceCommunicationJobScope & {enrollmentVersion: string},
  refresh: () => Promise<WorkforceActor>, {index, proofs, store}: RegisteredOfflinePackages,
  phase: 'submit' | 'retrieve', clock: () => number,
) {
  const [entry] = batch.entries
  const job = entry?.operations[0]
  if (batch.entries.length !== 1 || entry.attachments.length || entry.operations.length !== 1 || job?.type !== 'InvoiceIndex') {
    throw new InvoiceIndexError('invalid')
  }
  const {id: artifactId, meta: {request, manifestVersion, offset, exportHandle}} = job
  const preparing = request.operation === prepareOfflinePackageOperation && request.method === 'POST'
    && Object.keys(job.meta).every(key => key === 'request' || key === 'manifestVersion')
  const reading = request.operation === readOfflinePackageOperation && request.method === 'GET'
    && typeof exportHandle === 'string' && /^[A-Za-z0-9_.:-]{1,128}$/u.test(exportHandle)
    && typeof offset === 'number' && Number.isSafeInteger(offset) && offset >= 0 && offset < maximumOfflineExportBytes
    && offset % offlineExportChunkSize === 0
    && Object.keys(job.meta).every(key => ['request', 'manifestVersion', 'offset', 'exportHandle'].includes(key))
  if ((!preparing && !reading) || typeof manifestVersion !== 'string') throw new InvoiceIndexError('invalid')
  try {
    assertSha3_384EvidenceContentId(artifactId)
    assertSha3_384EvidenceContentId(manifestVersion)
  } catch {throw new InvoiceIndexError('invalid')}
  const handle = preparing ? batch.messageId : exportHandle as string
  const selection = {handle, artifactId, manifestVersion}
  const actor = await refresh()
  if (!actor.capabilities.includes(invoiceOfflineCapability)) throw new InvoiceIndexError('unavailable')
  const bundle = await proofs.exportOffline(actor, artifactId)
  if (contentId(Buffer.from(bundle.manifest, 'base64')) !== manifestVersion) throw new InvoiceIndexError('unavailable')
  const now = clock()
  const authority = packageAuthority(bundle, now)

  const part = reading ? await store.readChunk(scope, selection, offset as number, now) : undefined
  const descriptor = preparing && phase === 'submit'
    ? await store.prepare(scope, selection, now, batch.expiresAt, async () => ({
      bytes: Buffer.from(JSON.stringify(bundle)), ...authority,
    }))
    : preparing ? await store.describe(scope, selection, now) : part?.descriptor
  if (!descriptor || descriptor.authorityDigest !== authority.authorityDigest || descriptor.expiresAt > authority.validUntil) {
    throw new InvoiceIndexError('unavailable')
  }
  const current = await refresh()
  if (!current.capabilities.includes(invoiceOfflineCapability)) throw new InvoiceIndexError('unavailable')
  await index.exactEntry(current, artifactId)
  if (descriptor.expiresAt <= clock()) throw new InvoiceIndexError('unavailable')
  const {id: communicationId} = entry.communication
  const archive = {...selection, contentId: descriptor.contentId, totalBytes: descriptor.totalBytes,
    expiresAt: descriptor.expiresAt, chunkBytes: offlineExportChunkSize, mediaType: invoiceOfflineMediaType}
  return {inReplyTo: batch.messageId, threadId: batch.threadId,
    results: [{communicationId, archive}],
    ...(part ? encodeCommunicationSlice(communicationId, descriptor.contentId, part.bytes, descriptor.totalBytes, {
      representation: 'invoice-offline-package', offset: offset as number, mediaType: invoiceOfflineMediaType,
      attachmentId: 'invoice-offline-package-chunk',
    }) : {}),
  }
}

function packageAuthority(bundle: Awaited<ReturnType<InvoiceProofVerification['exportOffline']>>, now: number) {
  try {
    const snapshot = authorityClaims(bundle.snapshot, now)
    const accepted = 'fulfillment' in bundle ? bundle.fulfillment : undefined
    const fulfillment = accepted ? authorityClaims(accepted.snapshot, now) : undefined
    // A later snapshot can have a new signature and time window for the same current trust policy.
    const fingerprint = canonicalRequestDigest({manifest: bundle.manifest, proof: bundle.proof, issuer: snapshot.identity,
      ...(accepted && fulfillment && {fulfillment: fulfillment.identity, proofs: accepted.proofs})})
    return {authorityDigest: contentId(Buffer.from(fingerprint, 'hex')),
      validUntil: Math.floor(Math.min(snapshot.validUntil, fulfillment?.validUntil ?? Infinity) / 1000)}
  } catch {throw new InvoiceIndexError('unavailable')}
}

function authorityClaims(snapshot: {bytes: string; proof: string}, now: number) {
  const {issuedAt, validUntil, ...claims} = JSON.parse(Buffer.from(snapshot.bytes, 'base64').toString('utf8'))
  const header = decodeProtectedHeader(snapshot.proof)
  if (!Number.isSafeInteger(issuedAt) || !Number.isSafeInteger(validUntil) || issuedAt < 0
    || issuedAt > now * 1000 + 999 || validUntil <= Math.max(issuedAt, now * 1000)
    || typeof claims.scope !== 'string' || !Number.isSafeInteger(claims.revision) || !header.kid) {
    throw new Error('The offline authority window is unavailable.')
  }
  return {identity: {claims, signer: header.kid, algorithm: header.alg}, validUntil: validUntil as number}
}

function contentId(bytes: Uint8Array) {
  return buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
}
