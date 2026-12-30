import {isDeepStrictEqual} from 'node:util'
import {AddressedInvoiceIntakeError, addressedInvoiceIntakePath, type AddressedInvoiceIntake} from './addressed-invoice-intake.js'
import type {InvoiceSenderAuthorization} from './document-access-token-resolver.js'
import type {RegisteredInvoiceCommunicationEnrollment} from './encrypted-invoice-communication-exchange.js'
import {isEncryptedInvoiceCommunicationEnvelope, maximumManualInvoiceUploadEnvelopeBytes} from './firestore-invoice-communication-jobs.js'

export const addressedInvoiceIntakeResultPath = addressedInvoiceIntakePath + '/_result'
export const maximumAddressedInvoiceEnvelopeBytes = maximumManualInvoiceUploadEnvelopeBytes

type DeliveryReceipt = Awaited<ReturnType<AddressedInvoiceIntake['receive']>>
type DeliveryReply = Readonly<{inReplyTo: string; threadId: string; receipt: DeliveryReceipt}>

export type InvoiceIntakeCustody = Pick<RegisteredInvoiceCommunicationEnrollment, 'open' | 'enrollmentVersion'> & Readonly<{
  recipientReference: string
  seal(reply: DeliveryReply): Promise<string>
}>
export type ResolveInvoiceIntakeCustody = (
  binding: InvoiceSenderAuthorization['binding'], sender: InvoiceSenderAuthorization['sender'],
) => Promise<InvoiceIntakeCustody | undefined>

type ResolveSender = (credential: string) => Promise<InvoiceSenderAuthorization | undefined>

export class RegisteredAddressedInvoiceIntake {
  constructor(private readonly intake: AddressedInvoiceIntake,
    private readonly resolveSender: ResolveSender, private readonly resolveCustody: ResolveInvoiceIntakeCustody) {}

  async authorize(credential: string) {
    const authorization = await this.resolveSender(credential)
    if (!authorization?.sender.serviceReference) throw new AddressedInvoiceIntakeError('forbidden')
    const custody = await this.resolveCustody(authorization.binding, authorization.sender)
    if (!custody?.recipientReference || !custody.enrollmentVersion
      || typeof custody.open !== 'function' || typeof custody.seal !== 'function') {
      throw new AddressedInvoiceIntakeError('unavailable')
    }
    return {authorization, custody}
  }

  async receive(credential: string, {authorization, custody}: Awaited<ReturnType<RegisteredAddressedInvoiceIntake['authorize']>>,
    body: Record<string, unknown>, phase: 'submit' | 'result'): Promise<{response: string} | undefined> {
    const {request} = body
    if (Object.keys(body).length !== 1 || !isEncryptedInvoiceCommunicationEnvelope(request, maximumAddressedInvoiceEnvelopeBytes)) {
      throw new AddressedInvoiceIntakeError('invalid')
    }
    const now = Math.floor(Date.now() / 1000)
    const batch = await custody.open(request, now, maximumAddressedInvoiceEnvelopeBytes)
      .catch(() => {throw new AddressedInvoiceIntakeError('invalid')})
    const [entry] = batch.entries
    const operation = entry?.operations[0] as (NonNullable<typeof entry>['operations'][number] &
      {attributes?: {document?: {data?: readonly {id?: unknown}[]}}}) | undefined
    const graph = operation?.attributes?.document
    if (batch.entries.length !== 1 || entry.attachments.length !== 1 || entry.operations.length !== 1
      || operation?.type !== 'InvoiceDelivery' || operation.meta.request.method !== 'POST'
      || operation.meta.request.operation !== 'deliver-addressed-invoice' || Object.keys(operation.meta).length !== 1
      || !operation.attributes || Object.keys(operation.attributes).length !== 1
      || !Array.isArray(graph?.data) || graph.data[1]?.id !== operation.id) throw new AddressedInvoiceIntakeError('invalid')
    const [attachment] = entry.attachments
    const requireCurrentTransport = async () => {
      const current = await this.authorize(credential)
      if (batch.expiresAt <= Math.floor(Date.now() / 1000)
        || !isDeepStrictEqual(current.authorization, authorization)
        || current.custody.enrollmentVersion !== custody.enrollmentVersion
        || current.custody.recipientReference !== custody.recipientReference) throw new AddressedInvoiceIntakeError('unavailable')
    }
    const message = {id: batch.messageId, from: authorization.sender.senderReference, to: [custody.recipientReference],
      body: {document: graph}, attachments: [attachment]}
    const receipt = await this.intake.receive(credential, {kind: 'directory', ...authorization.sender}, message,
      false, requireCurrentTransport, phase)
    if (phase === 'submit') return undefined
    const response = await custody.seal({inReplyTo: batch.messageId, threadId: batch.threadId, receipt})
    if (!isEncryptedInvoiceCommunicationEnvelope(response)) throw new AddressedInvoiceIntakeError('unavailable')
    await requireCurrentTransport()
    return {response}
  }
}
