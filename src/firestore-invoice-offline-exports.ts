import {createHash, createHmac, createSecretKey, randomBytes, randomUUID} from 'node:crypto'
import type {Firestore} from '@google-cloud/firestore'
import {assertSha3_384EvidenceContentId, buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {AesManager, type ProtectedDataAES} from 'antifraud-data-utils-ts/cryptography'
import type {InvoiceCommunicationJobScope} from './firestore-invoice-communication-jobs.js'
import {communicationChunkSize} from './invoice-communication-attachment.js'

export const offlineExportChunkSize = communicationChunkSize
export const maximumOfflineExportBytes = 45 * 1024 * 1024
const storagePartSize = 256 * 1024
const partsPerBatch = 10
const maximumLifetimeSeconds = 120
const domain = 'antifraud.invoice-offline-export.v1'
const referenceShape = /^[^\s\p{Cc}]{1,256}$/u
const handleShape = /^[A-Za-z0-9_.:-]{1,128}$/u

type ExportScope = Omit<InvoiceCommunicationJobScope, 'recipientContext'> & {enrollmentVersion: string}
type ExportSelection = Readonly<{handle: string; artifactId: string; manifestVersion: string}>
type ExportDescription = Readonly<{contentId: string; authorityDigest: string; totalBytes: number; expiresAt: number}>
type ExportPublication = ExportDescription & Readonly<{generation: string}>
type ProtectionKeys = Readonly<{encryptionKey: Uint8Array; indexKey: Uint8Array}>
type ProtectedRow = ProtectedDataAES & Readonly<{deleteAfter: Date}>

export function createFirestoreInvoiceOfflineExports(
  firestore: Pick<Firestore, 'collection' | 'batch' | 'runTransaction'>, prefix: string, keys: ProtectionKeys,
) {
  if (!/^[a-z][a-z0-9_]{0,127}$/u.test(prefix)) throw new TypeError('Offline exports require a server-owned storage prefix.')
  if (keys.encryptionKey.byteLength !== 32 || keys.indexKey.byteLength !== 32
    || Buffer.from(keys.encryptionKey).equals(Buffer.from(keys.indexKey))) {
    throw new TypeError('Offline exports require separate 32-byte protection keys.')
  }
  const encryptionKey = new Uint8Array(keys.encryptionKey)
  const indexKey = createSecretKey(keys.indexKey)
  const aes = new AesManager({getRandomBytes: async size => randomBytes(size)})
  const publications = firestore.collection(prefix + 'invoice_offline_exports')
  const parts = firestore.collection(prefix + 'invoice_offline_export_parts')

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
    return createHmac('sha256', indexKey).update(JSON.stringify([domain, publications.path, purpose, ...fields])).digest('hex')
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
    const publication = JSON.parse(await aes.decrypt(row, encryptionKey, aad(publications.path, id))) as ExportPublication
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
    const publication = await openPublication(id, (await publications.doc(id).get()).data() as ProtectedRow | undefined)
    if (publication && publication.expiresAt > now) return publication
  }

  return {
    async prepare(scope: ExportScope, selection: ExportSelection, now: number, expiresAt: number,
      build: () => Promise<Readonly<{bytes: Uint8Array; authorityDigest: string; validUntil: number}>>): Promise<ExportDescription> {
      if (!Number.isSafeInteger(expiresAt) || expiresAt <= now || expiresAt > now + maximumLifetimeSeconds) {
        throw new TypeError('Invalid offline export expiry.')
      }
      const id = exportId(scope, selection)
      const reference = publications.doc(id)
      const existing = await openPublication(id, (await reference.get()).data() as ProtectedRow | undefined)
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
        const batch = firestore.batch()
        for (let offset = first; offset < Math.min(bytes.byteLength, first + storagePartSize * partsPerBatch); offset += storagePartSize) {
          const key = partId(id, publication.generation, offset)
          const part = bytes.subarray(offset, offset + storagePartSize).toString('base64url')
          batch.create(parts.doc(key), await seal(part, parts.path, key, expiresAt))
        }
        await batch.commit()
      }
      const protectedPublication = await seal(JSON.stringify(publication), publications.path, id, expiresAt)
      const committed = await firestore.runTransaction(async transaction => {
        const current = await openPublication(id, (await transaction.get(reference)).data() as ProtectedRow | undefined)
        if (current) {
          if (current.expiresAt <= now) throw new Error('Offline export expired.')
          return current
        }
        transaction.create(reference, protectedPublication)
        return publication
      })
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
      const row = (await parts.doc(key).get()).data() as ProtectedRow | undefined
      if (!row) throw new Error('Protected offline export part is missing.')
      const plaintext = await aes.decrypt(row, encryptionKey, aad(parts.path, key))
      const bytes = Buffer.from(plaintext, 'base64url')
      if (bytes.byteLength !== Math.min(storagePartSize, publication.totalBytes - boundary)
        || bytes.toString('base64url') !== plaintext) throw new Error('Invalid protected export part.')
      return {descriptor: describe(publication), bytes: bytes.subarray(offset - boundary, offset - boundary + offlineExportChunkSize)}
    },
  }
}
