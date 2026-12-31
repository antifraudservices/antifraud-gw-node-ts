import {createHash, randomUUID} from 'node:crypto'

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
export type InvoiceCommunicationJob = Readonly<{
  requestDigest: string
  expiresAt: number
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
const maximumJobPartCount = maximumManualInvoiceUploadEnvelopeBytes / partSize
const lastJobSecond = 253402300799
const sha256 = (text: string) => createHash('sha256').update(text).digest('hex')

function validTime(value: number): boolean {
  return Number.isSafeInteger(value) && value >= 0 && value <= lastJobSecond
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

function live(job: InvoiceCommunicationJob | undefined, now: number): job is InvoiceCommunicationJob {
  return job !== undefined && validTime(job.expiresAt) && job.expiresAt > now
}

export type InvoiceCommunicationJobPart = Readonly<{part: number; ciphertext: string}>

export type InvoiceCommunicationJobTransaction = Readonly<{
  job: InvoiceCommunicationJob | undefined
  readParts(count: number): Promise<readonly (InvoiceCommunicationJobPart | undefined)[]>
  write(job: InvoiceCommunicationJob): void
  createPart(part: InvoiceCommunicationJobPart): void
  clearParts(count: number): void
}>

export type InvoiceCommunicationJobStorage = Readonly<{
  read(id: string): Promise<InvoiceCommunicationJob | undefined>
  transact<T>(id: string, partCount: number, apply: (transaction: InvoiceCommunicationJobTransaction) => Promise<T>): Promise<T>
}>

/** Admission, leasing and replies for verified invoice work. Callers own current authorization. */
export class InvoiceCommunicationJobs {
  constructor(private readonly storage: InvoiceCommunicationJobStorage) {}

  async admit(scope: InvoiceCommunicationJobScope, request: EncryptedRequest, now: number):
    Promise<'accepted' | 'duplicate' | 'conflict' | 'expired'> {
    const id = this.#address(scope, request.messageId, now)
    if (!validTime(request.expiresAt)) {
      throw new TypeError('Invalid encrypted invoice Communication request.')
    }
    if (request.expiresAt <= now) return 'expired'
    const digest = requestDigest(request)
    const partCount = request.ciphertext.length > partSize ? Math.ceil(request.ciphertext.length / partSize) : 0
    return this.storage.transact(id, partCount, async transaction => {
      const current = transaction.job
      if (current) {
        if (!live(current, now)) return 'expired'
        return current.requestDigest === digest && current.expiresAt === request.expiresAt ? 'duplicate' : 'conflict'
      }
      const job = {requestDigest: digest, expiresAt: request.expiresAt}
      const upload = {...(request.sectionUpload === true ? {sectionUpload: true as const} : {}),
        ...(request.invoiceUpload === true ? {invoiceUpload: true as const} : {}),
        ...(request.offlineChunk === true ? {offlineChunk: true as const} : {})}
      if (partCount > 0) {
        for (let part = 0; part < partCount; part++) {
          const offset = part * partSize
          transaction.createPart({part, ciphertext: request.ciphertext.slice(offset, offset + partSize)})
        }
        transaction.write({...job, ...upload, parts: {count: partCount, digest: sha256(request.ciphertext)}})
      } else {
        transaction.write({...job, ...upload, ciphertext: request.ciphertext})
      }
      return 'accepted'
    })
  }

  async claim(scope: InvoiceCommunicationJobScope, messageId: string, now: number, leaseSeconds: number):
    Promise<Readonly<{ciphertext: string; token: string}> | undefined> {
    const id = this.#address(scope, messageId, now)
    if (!Number.isSafeInteger(leaseSeconds) || leaseSeconds < 1) throw new TypeError('Invalid invoice Communication lease.')
    const token = randomUUID()
    return this.storage.transact(id, maximumJobPartCount, async transaction => {
      const current = transaction.job
      if (!live(current, now) || current.reply !== undefined
        || (current.lease && (!validTime(current.lease.until) || current.lease.until > now))) return undefined
      let ciphertext = current.ciphertext
      const limit = envelopeLimit(current)
      if (current.parts !== undefined) {
        if (!this.#validParts(current)) return undefined
        const rows = await transaction.readParts(current.parts.count)
        if (rows.length !== current.parts.count) return undefined
        const segments: string[] = []
        for (const [part, row] of rows.entries()) {
          if (row?.part !== part || typeof row.ciphertext !== 'string' || !row.ciphertext.length
            || row.ciphertext.length > partSize || (part < rows.length - 1 && row.ciphertext.length !== partSize)) return undefined
          segments.push(row.ciphertext)
        }
        ciphertext = segments.join('')
        if (sha256(ciphertext) !== current.parts.digest) return undefined
      }
      if (!isEncryptedInvoiceCommunicationEnvelope(ciphertext, limit)) return undefined
      transaction.write({...current, lease: {tokenDigest: sha256(token), until: Math.min(now + leaseSeconds, current.expiresAt)}})
      return {ciphertext, token}
    })
  }

  async complete(scope: InvoiceCommunicationJobScope, messageId: string, token: string, reply: EncryptedReply, now: number): Promise<boolean> {
    const id = this.#address(scope, messageId, now)
    if (!validReply(reply, {offlineChunk: true}) || typeof token !== 'string' || token.length !== 36) {
      throw new TypeError('Invalid encrypted invoice Communication reply.')
    }
    return this.storage.transact(id, maximumJobPartCount, async transaction => {
      const current = transaction.job
      if (!live(current, now) || current.reply !== undefined || !current.lease || !validTime(current.lease.until)
        || current.lease.until <= now || current.lease.tokenDigest !== sha256(token)) return false
      if (!validReply(reply, current)) throw new TypeError('The encrypted invoice reply exceeds its admitted limit.')
      if (current.parts !== undefined) {
        if (!this.#validParts(current)) return false
        transaction.clearParts(current.parts.count)
      }
      transaction.write({requestDigest: current.requestDigest, expiresAt: current.expiresAt, reply})
      return true
    })
  }

  async readReply(scope: InvoiceCommunicationJobScope, request: EncryptedRequest, now: number): Promise<EncryptedReply | undefined> {
    const digest = requestDigest(request)
    const current = await this.storage.read(this.#address(scope, request.messageId, now))
    return live(current, now) && current.requestDigest === digest && current.expiresAt === request.expiresAt
      && validReply(current.reply, request) ? current.reply : undefined
  }

  #validParts(job: InvoiceCommunicationJob): job is InvoiceCommunicationJob & Required<Pick<InvoiceCommunicationJob, 'parts'>> {
    return (job.sectionUpload === true || job.invoiceUpload === true) && job.ciphertext === undefined && !!job.parts
      && Number.isInteger(job.parts.count) && job.parts.count >= 2
      && job.parts.count <= envelopeLimit(job) / partSize
      && /^[a-f0-9]{64}$/u.test(job.parts.digest)
  }

  #address(scope: InvoiceCommunicationJobScope, messageId: string, now: number) {
    const fields = [scope.tenantId, scope.organizationReference, scope.employeeReference, scope.assignmentReference, scope.clientId, messageId]
    if (scope.recipientContext !== undefined) {
      if (!/^[a-f0-9]{64}$/u.test(scope.recipientContext)) throw new TypeError('Invalid invoice recipient job scope.')
      fields.push(scope.recipientContext)
    }
    if (!validTime(now) || fields.some(value => typeof value !== 'string' || !value.length || value.length > 256 || value !== value.trim())) {
      throw new TypeError('Invalid invoice Communication job scope.')
    }
    return sha256(JSON.stringify(fields))
  }
}
