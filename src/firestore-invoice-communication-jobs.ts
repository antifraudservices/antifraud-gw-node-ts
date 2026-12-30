import {createHash, randomUUID} from 'node:crypto'
import type {Firestore} from '@google-cloud/firestore'

export type InvoiceCommunicationJobScope = Readonly<{
  tenantId: string
  organizationReference: string
  employeeReference: string
  assignmentReference: string
  clientId: string
  recipientContext?: string
}>

type EncryptedRequest = Readonly<{messageId: string; ciphertext: string; expiresAt: number; enrollmentVersion: string; sectionUpload?: boolean; invoiceUpload?: boolean; offlineChunk?: boolean}>
type EncryptedReply = Readonly<{ciphertext: string; resultDigest: string}>
type Job = Readonly<{
  requestDigest: string
  expiresAt: number
  deleteAfter: Date
  ciphertext?: string
  sectionUpload?: true
  invoiceUpload?: true
  offlineChunk?: true
  parts?: Readonly<{count: number; digest: string}>
  lease?: Readonly<{tokenDigest: string; until: number}>
  reply?: EncryptedReply
}>

export const maximumInvoiceCommunicationEnvelopeBytes = 128 * 1024
export const maximumSectionUploadCommunicationEnvelopeBytes = 2 * 1024 * 1024
export const maximumManualInvoiceUploadEnvelopeBytes = 6 * 1024 * 1024
const maximumOfflinePackageReplyEnvelopeBytes = 768 * 1024
const partSize = 512 * 1024
const lastFirestoreSecond = 253402300799
const sha256 = (text: string) => createHash('sha256').update(text).digest('hex')

function validTime(value: number): boolean {
  return Number.isSafeInteger(value) && value >= 0 && value <= lastFirestoreSecond
}

export function isEncryptedInvoiceCommunicationEnvelope(value: unknown, limit = maximumInvoiceCommunicationEnvelopeBytes): value is string {
  return typeof value === 'string' && value.length <= limit && /^(?:[A-Za-z0-9_-]+\.){4}[A-Za-z0-9_-]+$/u.test(value)
}

function validReply(reply: EncryptedReply | undefined, job: Pick<EncryptedRequest, 'offlineChunk'>): reply is EncryptedReply {
  const limit = job.offlineChunk ? maximumOfflinePackageReplyEnvelopeBytes : maximumInvoiceCommunicationEnvelopeBytes
  return !!reply && isEncryptedInvoiceCommunicationEnvelope(reply.ciphertext, limit) && typeof reply.resultDigest === 'string' && /^[0-9a-f]{64}$/u.test(reply.resultDigest)
}

function envelopeLimit(request: Pick<EncryptedRequest, 'sectionUpload' | 'invoiceUpload'>): number {
  if (request.invoiceUpload === true) return maximumManualInvoiceUploadEnvelopeBytes
  return request.sectionUpload === true ? maximumSectionUploadCommunicationEnvelopeBytes : maximumInvoiceCommunicationEnvelopeBytes
}

function requestDigest(request: EncryptedRequest) {
  const limit = envelopeLimit(request)
  if (!isEncryptedInvoiceCommunicationEnvelope(request.ciphertext, limit) || typeof request.enrollmentVersion !== 'string'
    || !request.enrollmentVersion || request.enrollmentVersion.length > 256) throw new TypeError('Invalid encrypted invoice Communication request.')
  const fields: Array<string | boolean> = [request.ciphertext, request.enrollmentVersion]
  if (request.sectionUpload === true) fields.push(true)
  if (request.invoiceUpload === true) fields.push('invoice-upload')
  if (request.offlineChunk === true) fields.push('offline-chunk')
  return sha256(JSON.stringify(fields))
}

function live(job: Job | undefined, now: number): job is Job {
  return job !== undefined && validTime(job.expiresAt) && job.expiresAt > now
}

/** Durable storage for verified invoice requests. Its caller owns authentication and current authorization. */
export class FirestoreInvoiceCommunicationJobs {
  readonly #collectionName: string

  constructor(private readonly firestore: Pick<Firestore, 'collection' | 'runTransaction'>, collectionPrefix: string) {
    if (typeof collectionPrefix !== 'string' || !/^[a-z][a-z0-9_-]{0,127}$/u.test(collectionPrefix)) {
      throw new TypeError('Invoice Communication jobs require a server-owned collection prefix.')
    }
    this.#collectionName = collectionPrefix + 'invoice_communication_jobs'
  }

  async admit(scope: InvoiceCommunicationJobScope, request: EncryptedRequest, now: number):
    Promise<'accepted' | 'duplicate' | 'conflict' | 'expired'> {
    const reference = this.#reference(scope, request.messageId, now)
    if (!validTime(request.expiresAt)) {
      throw new TypeError('Invalid encrypted invoice Communication request.')
    }
    if (request.expiresAt <= now) return 'expired'
    const digest = requestDigest(request)
    return this.firestore.runTransaction(async transaction => {
      const current = (await transaction.get(reference)).data() as Job | undefined
      if (current) {
        if (!live(current, now)) return 'expired'
        return current.requestDigest === digest && current.expiresAt === request.expiresAt ? 'duplicate' : 'conflict'
      }
      const deleteAfter = new Date(request.expiresAt * 1000)
      const job = {requestDigest: digest, expiresAt: request.expiresAt, deleteAfter}
      const upload = {...(request.sectionUpload === true ? {sectionUpload: true as const} : {}),
        ...(request.invoiceUpload === true ? {invoiceUpload: true as const} : {}),
        ...(request.offlineChunk === true ? {offlineChunk: true as const} : {})}
      if (request.ciphertext.length > partSize) {
        const count = Math.ceil(request.ciphertext.length / partSize)
        for (let part = 0; part < count; part++) {
          const offset = part * partSize
          transaction.create(this.#partReference(reference.id, part), {
            part, ciphertext: request.ciphertext.slice(offset, offset + partSize), deleteAfter,
          })
        }
        transaction.create(reference, { ...job, ...upload,
          parts: {count, digest: sha256(request.ciphertext)} } satisfies Job)
      } else {
        transaction.create(reference, { ...job, ...upload, ciphertext: request.ciphertext } satisfies Job)
      }
      return 'accepted'
    })
  }

  async claim(scope: InvoiceCommunicationJobScope, messageId: string, now: number, leaseSeconds: number):
    Promise<Readonly<{ciphertext: string; token: string}> | undefined> {
    const reference = this.#reference(scope, messageId, now)
    if (!Number.isSafeInteger(leaseSeconds) || leaseSeconds < 1) throw new TypeError('Invalid invoice Communication lease.')
    const token = randomUUID()
    return this.firestore.runTransaction(async transaction => {
      const current = (await transaction.get(reference)).data() as Job | undefined
      if (!live(current, now) || current.reply !== undefined
        || (current.lease && (!validTime(current.lease.until) || current.lease.until > now))) return undefined
      let ciphertext = current.ciphertext
      const limit = envelopeLimit(current)
      if (current.parts !== undefined) {
        if (!this.#validParts(current)) return undefined
        const references = Array.from({length: current.parts.count}, (_, part) => this.#partReference(reference.id, part))
        const rows = await transaction.getAll(...references)
        const segments: string[] = []
        for (const [part, snapshot] of rows.entries()) {
          const row = snapshot.data()
          if (row?.part !== part || typeof row.ciphertext !== 'string' || !row.ciphertext.length
            || row.ciphertext.length > partSize || (part < rows.length - 1 && row.ciphertext.length !== partSize)) return undefined
          segments.push(row.ciphertext)
        }
        ciphertext = segments.join('')
        if (sha256(ciphertext) !== current.parts.digest) return undefined
      }
      if (!isEncryptedInvoiceCommunicationEnvelope(ciphertext, limit)) return undefined
      transaction.update(reference, {lease: {tokenDigest: sha256(token), until: Math.min(now + leaseSeconds, current.expiresAt)}})
      return {ciphertext, token}
    })
  }

  async complete(scope: InvoiceCommunicationJobScope, messageId: string, token: string, reply: EncryptedReply, now: number): Promise<boolean> {
    const reference = this.#reference(scope, messageId, now)
    if (!validReply(reply, {offlineChunk: true}) || typeof token !== 'string' || token.length !== 36) {
      throw new TypeError('Invalid encrypted invoice Communication reply.')
    }
    return this.firestore.runTransaction(async transaction => {
      const current = (await transaction.get(reference)).data() as Job | undefined
      if (!live(current, now) || current.reply !== undefined || !current.lease || !validTime(current.lease.until)
        || current.lease.until <= now || current.lease.tokenDigest !== sha256(token)) return false
      if (!validReply(reply, current)) throw new TypeError('The encrypted invoice reply exceeds its admitted limit.')
      if (current.parts !== undefined) {
        if (!this.#validParts(current)) return false
        for (let part = 0; part < current.parts.count; part++) {
          transaction.delete(this.#partReference(reference.id, part))
        }
      }
      transaction.set(reference, {requestDigest: current.requestDigest, expiresAt: current.expiresAt,
        deleteAfter: new Date(current.expiresAt * 1000), reply} satisfies Job)
      return true
    })
  }

  async readReply(scope: InvoiceCommunicationJobScope, request: EncryptedRequest, now: number): Promise<EncryptedReply | undefined> {
    const digest = requestDigest(request)
    const current = (await this.#reference(scope, request.messageId, now).get()).data() as Job | undefined
    return live(current, now) && current.requestDigest === digest && current.expiresAt === request.expiresAt
      && validReply(current.reply, request) ? current.reply : undefined
  }

  #validParts(job: Job): job is Job & Required<Pick<Job, 'parts'>> {
    return (job.sectionUpload === true || job.invoiceUpload === true) && job.ciphertext === undefined && !!job.parts
      && Number.isInteger(job.parts.count) && job.parts.count >= 2
      && job.parts.count <= envelopeLimit(job) / partSize
      && /^[a-f0-9]{64}$/u.test(job.parts.digest)
  }

  #partReference(id: string, part: number) {
    return this.firestore.collection(this.#collectionName).doc(id + '-part-' + part)
  }

  #reference(scope: InvoiceCommunicationJobScope, messageId: string, now: number) {
    const fields = [scope.tenantId, scope.organizationReference, scope.employeeReference, scope.assignmentReference, scope.clientId, messageId]
    if (scope.recipientContext !== undefined) {
      if (!/^[a-f0-9]{64}$/u.test(scope.recipientContext)) throw new TypeError('Invalid invoice recipient job scope.')
      fields.push(scope.recipientContext)
    }
    if (!validTime(now) || fields.some(value => typeof value !== 'string' || !value.length || value.length > 256 || value !== value.trim())) {
      throw new TypeError('Invalid invoice Communication job scope.')
    }
    return this.firestore.collection(this.#collectionName).doc(sha256(JSON.stringify(fields)))
  }
}
