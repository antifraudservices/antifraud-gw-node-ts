import {createHash, createHmac, createSecretKey, randomBytes, randomUUID} from 'node:crypto'
import type {NamespacedGatewayDocumentStore} from './demo-persistence.js'
import {assertSha3_384EvidenceContentId, buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {AesManager, type ProtectedDataAES} from 'antifraud-data-utils-ts/cryptography'
import type {InvoiceCommunicationJobScope} from './invoice-communication-jobs.js'

export const offlineExportChunkSize = 256 * 1024
export const maximumOfflineExportBytes = 45 * 1024 * 1024
const storagePartSize = offlineExportChunkSize
const partsPerBatch = 10
const maximumLifetimeSeconds = 120
const referenceShape = /^[^\s\p{Cc}]{1,256}$/u
const handleShape = /^[A-Za-z0-9_.:-]{1,128}$/u

type ExportScope = Omit<InvoiceCommunicationJobScope, 'recipientContext'> & {enrollmentVersion: string}
type ExportSelection = Readonly<{handle: string; artifactId: string; manifestVersion: string}>
type ExportDescription = Readonly<{contentId: string; authorityDigest: string; totalBytes: number; expiresAt: number}>
type ExportPublication = ExportDescription & Readonly<{generation: string}>
type ProtectionKeys = Readonly<{encryptionKey: Uint8Array; indexKey: Uint8Array}>
type ProtectedRow = ProtectedDataAES & Readonly<{deleteAfter: Date}>

export type OfflineExportDocumentStore = Pick<NamespacedGatewayDocumentStore, 'collectionPrefix' | 'createBatch' | 'read' | 'update'>

export function createInvoiceOfflineExports(documents: OfflineExportDocumentStore, keys: ProtectionKeys,
  family: 'invoice' | 'education_booklet' = 'invoice') {
  if (keys.encryptionKey.byteLength !== 32 || keys.indexKey.byteLength !== 32
    || Buffer.from(keys.encryptionKey).equals(Buffer.from(keys.indexKey))) {
    throw new TypeError('Offline exports require separate 32-byte protection keys.')
  }
  const encryptionKey = new Uint8Array(keys.encryptionKey)
  const indexKey = createSecretKey(keys.indexKey)
  const aes = new AesManager({getRandomBytes: async size => randomBytes(size)})
  const domain = family === 'invoice' ? 'antifraud.invoice-offline-export.v1' : 'antifraud.education-booklet-offline-export.v1'
  const publications = family + '_offline_exports'
  const parts = family + '_offline_export_parts'
  const publicationPath = documents.collectionPrefix + publications
  const partPath = documents.collectionPrefix + parts

  function exportId(scope: ExportScope, selection: ExportSelection) {
    const identity = [scope.tenantId, scope.organizationReference, scope.employeeReference,
      scope.assignmentReference, scope.clientId, scope.enrollmentVersion]
    if (identity.some(value => typeof value !== 'string' || !referenceShape.test(value))
      || typeof selection.handle !== 'string' || !handleShape.test(selection.handle)) {
      throw new TypeError('Invalid offline export scope.')
    }
    assertSha3_384EvidenceContentId(selection.artifactId)
    assertSha3_384EvidenceContentId(selection.manifestVersion)
    return blindIndex('publication', ...identity, selection.handle, selection.artifactId, selection.manifestVersion)
  }

  function blindIndex(purpose: string, ...fields: string[]) {
    return createHmac('sha256', indexKey).update(JSON.stringify([domain, publicationPath, purpose, ...fields])).digest('hex')
  }

  function partId(id: string, generation: string, offset: number) {
    return blindIndex('part', id, generation, String(offset))
  }

  function aad(collection: string, id: string) {
    return JSON.stringify([domain, collection, id])
  }

  async function seal(value: string, collection: string, id: string, expiresAt: number): Promise<ProtectedRow> {
    return {...await aes.encrypt(value, encryptionKey, aad(collection, id)), deleteAfter: new Date(expiresAt * 1000)}
  }

  async function openPublication(id: string, row: ProtectedRow | undefined) {
    if (!row) return
    const publication = JSON.parse(await aes.decrypt(row, encryptionKey, aad(publicationPath, id))) as ExportPublication
    assertSha3_384EvidenceContentId(publication.contentId)
    assertSha3_384EvidenceContentId(publication.authorityDigest)
    if (!Number.isSafeInteger(publication.totalBytes) || publication.totalBytes < 1 || publication.totalBytes > maximumOfflineExportBytes
      || !Number.isSafeInteger(publication.expiresAt) || !handleShape.test(publication.generation)) throw new Error('Invalid protected export publication.')
    return publication
  }

  function describe({contentId, authorityDigest, totalBytes, expiresAt}: ExportPublication): ExportDescription {
    return {contentId, authorityDigest, totalBytes, expiresAt}
  }

  async function livePublication(id: string, now: number) {
    if (!Number.isSafeInteger(now) || now < 0) throw new TypeError('Invalid offline export time.')
    const publication = await openPublication(id, await documents.read(publications, id) as ProtectedRow | undefined)
    if (publication && publication.expiresAt > now) return publication
  }

  return {
    async prepare(scope: ExportScope, selection: ExportSelection, now: number, expiresAt: number,
      build: () => Promise<Readonly<{bytes: Uint8Array; authorityDigest: string; validUntil: number}>>): Promise<ExportDescription> {
      if (!Number.isSafeInteger(expiresAt) || expiresAt <= now || expiresAt > now + maximumLifetimeSeconds) {
        throw new TypeError('Invalid offline export expiry.')
      }
      const id = exportId(scope, selection)
      const existing = await openPublication(id, await documents.read(publications, id) as ProtectedRow | undefined)
      if (!Number.isSafeInteger(now) || now < 0 || (existing && existing.expiresAt <= now)) throw new Error('Offline export expired.')
      if (existing) return describe(existing)

      const prepared = await build()
      const bytes = Buffer.from(prepared.bytes)
      assertSha3_384EvidenceContentId(prepared.authorityDigest)
      expiresAt = Math.min(expiresAt, prepared.validUntil)
      if (!Number.isSafeInteger(expiresAt) || expiresAt <= now) throw new Error('Prepared export authority has expired.')
      if (!bytes.byteLength || bytes.byteLength > maximumOfflineExportBytes) throw new Error('Offline export exceeds its byte limit.')
      const publication: ExportPublication = {generation: randomUUID(), expiresAt, authorityDigest: prepared.authorityDigest, totalBytes: bytes.byteLength,
        contentId: buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())}
      // Parts from an interrupted preparation remain unreachable and expire under the same TTL as the publication.
      for (let first = 0; first < bytes.byteLength; first += storagePartSize * partsPerBatch) {
        const batch = []
        for (let offset = first; offset < Math.min(bytes.byteLength, first + storagePartSize * partsPerBatch); offset += storagePartSize) {
          const key = partId(id, publication.generation, offset)
          const part = bytes.subarray(offset, offset + storagePartSize).toString('base64url')
          batch.push({collection: parts, id: key, value: await seal(part, partPath, key, expiresAt)})
        }
        await documents.createBatch(batch)
      }
      const protectedPublication = await seal(JSON.stringify(publication), publicationPath, id, expiresAt)
      const stored = await documents.update<ProtectedRow>(publications, id, current => current ?? protectedPublication)
      const committed = await openPublication(id, stored)
      if (!committed || committed.expiresAt <= now) throw new Error('Offline export expired.')
      return describe(committed)
    },

    async describe(scope: ExportScope, selection: ExportSelection, now: number): Promise<ExportDescription | undefined> {
      const publication = await livePublication(exportId(scope, selection), now)
      return publication && describe(publication)
    },

    async readChunk(scope: ExportScope, selection: ExportSelection, offset: number, now: number) {
      if (!Number.isSafeInteger(offset) || offset < 0 || offset % offlineExportChunkSize !== 0) {
        throw new TypeError('Invalid offline export chunk offset.')
      }
      const id = exportId(scope, selection)
      const publication = await livePublication(id, now)
      if (!publication || offset >= publication.totalBytes) return
      const boundary = Math.floor(offset / storagePartSize) * storagePartSize
      const key = partId(id, publication.generation, boundary)
      const row = await documents.read(parts, key) as ProtectedRow | undefined
      if (!row) throw new Error('Protected offline export part is missing.')
      const plaintext = await aes.decrypt(row, encryptionKey, aad(partPath, key))
      const bytes = Buffer.from(plaintext, 'base64url')
      if (bytes.byteLength !== Math.min(storagePartSize, publication.totalBytes - boundary)
        || bytes.toString('base64url') !== plaintext) throw new Error('Invalid protected export part.')
      return {descriptor: describe(publication), bytes: bytes.subarray(offset - boundary, offset - boundary + offlineExportChunkSize)}
    },
  }
}
