import {createHmac, createSecretKey, randomBytes} from 'node:crypto'
import type {DocumentSnapshot, Firestore} from '@google-cloud/firestore'
import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import {AesManager, type ProtectedDataAES} from 'antifraud-data-utils-ts/cryptography'
import type {ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import type {WorkforceActor} from './index.js'

type UploadQuotaActor = Pick<WorkforceActor, 'tenantId' | 'organizationReference' | 'employeeReference'>
type UploadQuotaReservation = Readonly<{
  placement: 'organization' | 'section'
  artifactId: string
  byteCount: number
}>
type UploadQuotaLimits = Readonly<{files: number; bytes: number}>

export type ReserveDocumentUpload = (actor: UploadQuotaActor, request: UploadQuotaReservation) => Promise<void>
export type AdmitDocumentUpload = (
  actor: UploadQuotaActor, placement: UploadQuotaReservation['placement'], file: {artifactId: string; bytes: Uint8Array},
) => Promise<void>

export class DocumentUploadQuotaError extends Error {
  constructor(readonly code: 'invalid' | 'limit' | 'unavailable') {
    super({
      invalid: 'Invalid document upload.',
      limit: 'The document storage limit has been reached.',
      unavailable: 'Document upload admission is unavailable.',
    }[code])
  }
}

const reference = /^[^\s\p{Cc}]{1,256}$/u

/** Tenant-local capacity is shared across both upload routes. An ambiguous storage failure keeps its reservation. */
export function createFirestoreDocumentUploadQuota(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>, prefix: string, keys: ProtectedDocumentIndexKeys,
  limitsFor: (actor: UploadQuotaActor) => Promise<UploadQuotaLimits | undefined>,
): ReserveDocumentUpload {
  if (!/^[a-z][a-z0-9_-]{0,127}$/u.test(prefix) || keys.encryptionKey.byteLength !== 32 || keys.indexKey.byteLength !== 32
    || Buffer.from(keys.encryptionKey).equals(Buffer.from(keys.indexKey))) {
    throw new TypeError('Document upload quota requires a governed collection and separate protection keys.')
  }

  const collection = firestore.collection(prefix + 'document_upload_quota')
  const encryptionKey = new Uint8Array(keys.encryptionKey)
  const indexKey = createSecretKey(keys.indexKey)
  const aes = new AesManager({getRandomBytes: async length => randomBytes(length)})

  const index = (...parts: string[]) => createHmac('sha256', indexKey)
    .update(JSON.stringify(['antifraud.document-upload-quota.v1', collection.path, ...parts])).digest('hex')
  const context = (id: string) => JSON.stringify(['antifraud.document-upload-quota.v1', collection.path, id])

  const read = async <T>(snapshot: DocumentSnapshot): Promise<T | undefined> => {
    if (!snapshot.exists) return undefined
    const sealed = snapshot.data() as ProtectedDataAES | undefined
    if (!sealed) throw new DocumentUploadQuotaError('unavailable')
    return JSON.parse(await aes.decrypt(sealed, encryptionKey, context(snapshot.id))) as T
  }

  return async (actor, request) => {
    const {tenantId, organizationReference, employeeReference} = actor
    const {placement, artifactId, byteCount} = request
    if (![tenantId, organizationReference, employeeReference].every(value => typeof value === 'string' && reference.test(value))
      || (placement !== 'organization' && placement !== 'section') || typeof artifactId !== 'string'
      || artifactId.length > 80 || !Number.isSafeInteger(byteCount) || byteCount < 1) {
      throw new DocumentUploadQuotaError('invalid')
    }
    try {
      assertSha3_384EvidenceContentId(artifactId)
    } catch {
      throw new DocumentUploadQuotaError('invalid')
    }

    const scope = {tenantId, organizationReference, employeeReference}
    const counter = collection.doc(index('account', tenantId, organizationReference, employeeReference))
    const original = collection.doc(index('original', counter.id, placement, artifactId))
    try {
      const limits = await limitsFor(scope)
      if (!limits || !Number.isSafeInteger(limits.files) || limits.files < 0
        || !Number.isSafeInteger(limits.bytes) || limits.bytes < 0) throw new DocumentUploadQuotaError('unavailable')
      await firestore.runTransaction(async transaction => {
        const existing = await read<{byteCount: number}>(await transaction.get(original))
        if (existing) {
          if (existing.byteCount !== byteCount) throw new DocumentUploadQuotaError('invalid')
          return
        }
        const used = await read<UploadQuotaLimits>(await transaction.get(counter)) ?? {files: 0, bytes: 0}
        if (!Number.isSafeInteger(used.files) || used.files < 0
          || !Number.isSafeInteger(used.bytes) || used.bytes < 0) throw new DocumentUploadQuotaError('unavailable')
        if (used.files >= limits.files || byteCount > limits.bytes - used.bytes) throw new DocumentUploadQuotaError('limit')
        const next = {files: used.files + 1, bytes: used.bytes + byteCount}
        const sealedUsage = await aes.encrypt(JSON.stringify(next), encryptionKey, context(counter.id))
        const sealedUpload = await aes.encrypt(JSON.stringify({byteCount}), encryptionKey, context(original.id))
        transaction.set(counter, sealedUsage)
        transaction.create(original, sealedUpload)
      })
    } catch (error) {
      if (error instanceof DocumentUploadQuotaError) throw error
      throw new DocumentUploadQuotaError('unavailable')
    }
  }
}
