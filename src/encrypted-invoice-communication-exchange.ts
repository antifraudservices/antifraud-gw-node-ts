import {canonicalRequestDigest} from 'antifraud-data-utils-ts/clearing-house'
import {assertSameActor} from './credential-presentation-verification.js'
import type {FirestoreInvoiceCommunicationJobs} from './firestore-invoice-communication-jobs.js'
import type {WorkforceActor} from './index.js'
import {InvoiceIndexError} from './invoice-document-index.js'
import type {InvoiceProofVerification} from './invoice-proof-verification.js'

export const invoiceCommunicationPath = '/v1/didcomm/communications'
export const invoiceCommunicationResultPath = invoiceCommunicationPath + '/_result'

type VerificationWorker = Pick<InvoiceProofVerification, 'executeCommunicationBatch'>
type Batch = Parameters<VerificationWorker['executeCommunicationBatch']>[1] & Readonly<{expiresAt: number}>
type Reply = Awaited<ReturnType<VerificationWorker['executeCommunicationBatch']>>
export type RegisteredInvoiceCommunicationEnrollment = Readonly<{
  /** Changes with registered keys or enrollment authority. */
  enrollmentVersion: string
  open(encrypted: string, now: number): Promise<Batch>
  seal(reply: Reply): Promise<string>
}>
type CurrentEnrollment = RegisteredInvoiceCommunicationEnrollment & Readonly<{
  actor: WorkforceActor
  clientId: string
}>

type ReadEnvelope = () => Promise<string>

export class EncryptedInvoiceCommunicationExchange {
  readonly #now: () => number

  constructor(private readonly ports: Readonly<{
    jobs: Pick<FirestoreInvoiceCommunicationJobs, 'admit' | 'claim' | 'complete' | 'readReply'>
    verification: VerificationWorker
    authenticate(credential: string): Promise<CurrentEnrollment | undefined>
    now?: () => number
  }>) {
    this.#now = ports.now ?? (() => Math.floor(Date.now() / 1000))
  }

  async submit(credential: string, read: ReadEnvelope): Promise<void> {
    const {scope, batch, request, refresh} = await this.#open(credential, read)
    await refresh()
    const admission = await this.ports.jobs.admit(scope, request, this.#now())
    if (admission === 'expired') throw new InvoiceIndexError('unavailable')
    if (admission === 'conflict') throw new InvoiceIndexError('conflict')

    const lease = await this.ports.jobs.claim(scope, batch.messageId, this.#now(), 30)
    if (!lease) return
    if (lease.ciphertext !== request.ciphertext) throw new InvoiceIndexError('unavailable')
    const result = await this.ports.verification.executeCommunicationBatch(await refresh(), batch, refresh)
    const resultDigest = canonicalRequestDigest(result)
    const enrollment = await this.#current(credential)
    await refresh(enrollment)
    const ciphertext = await enrollment.seal(result)
    await refresh()
    if (!await this.ports.jobs.complete(scope, batch.messageId, lease.token, {ciphertext, resultDigest}, this.#now())) {
      throw new InvoiceIndexError('unavailable')
    }
  }

  async retrieve(credential: string, read: ReadEnvelope): Promise<string> {
    const {scope, batch, request, refresh} = await this.#open(credential, read)
    const reply = await this.ports.jobs.readReply(scope, request, this.#now())
    if (!reply) throw new InvoiceIndexError('unavailable')
    // A stored encrypted reply does not extend the original's current access or issuer trust.
    const current = await this.ports.verification.executeCommunicationBatch(await refresh(), batch, refresh)
    await refresh()
    if (batch.expiresAt <= this.#now() || canonicalRequestDigest(current) !== reply.resultDigest) {
      throw new InvoiceIndexError('unavailable')
    }
    return reply.ciphertext
  }

  async #current(credential: string) {
    const current = await this.ports.authenticate(credential)
    if (!current?.actor.active || !current.actor.assignmentReference || !current.actor.groupReferences.length
      || !current.actor.capabilities.includes('confidential-artifact:read') || !current.clientId || !current.enrollmentVersion) {
      throw new InvoiceIndexError('unavailable')
    }
    return current
  }

  async #open(credential: string, read: ReadEnvelope) {
    const enrolled = await this.#current(credential)
    const {actor, clientId, enrollmentVersion} = enrolled
    const {tenantId, organizationReference, employeeReference, assignmentReference} = actor
    if (!assignmentReference) throw new InvoiceIndexError('unavailable')
    const scope = {tenantId, organizationReference, employeeReference, assignmentReference, clientId}
    const ciphertext = await read()
    const batch = await enrolled.open(ciphertext, this.#now()).catch(() => {throw new InvoiceIndexError('invalid')})
    const request = {messageId: batch.messageId, ciphertext, expiresAt: batch.expiresAt, enrollmentVersion}
    const refresh = async (resolved?: CurrentEnrollment) => {
      const current = resolved ?? await this.#current(credential)
      if (current.clientId !== clientId || current.enrollmentVersion !== enrollmentVersion) throw new InvoiceIndexError('unavailable')
      try {assertSameActor(current.actor, actor)} catch {throw new InvoiceIndexError('unavailable')}
      return current.actor
    }
    return {scope, batch, request, refresh}
  }
}
