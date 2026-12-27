import {createHash, randomUUID} from 'node:crypto'
import {isDeepStrictEqual} from 'node:util'
import {
  buildDidCommInlineBinaryAttachment, buildSchemaOrgConfidentialDocumentGraph, buildSha3_384EvidenceContentIdFromDigest,
  type DidCommInlineBinaryAttachment,
} from 'antifraud-data-utils-ts'
import type {Firestore} from '@google-cloud/firestore'
import type {AdmitDocumentUpload} from './document-upload-quota.js'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import type {ConfidentialArtifactRepository, WorkforceActor} from './index.js'
import {readInlineDocumentAttachment} from './inline-document-attachment.js'
import {invoiceClassification, type InvoiceDocumentIndex} from './invoice-document-index.js'

type DeliveryScope = Readonly<{tenantId: string; organizationReference: string; senderReference: string; recipientReference: string}>
type Binding = Readonly<{messageId: string; fingerprint: string; artifactId: string; documentReference: string}>
type Receipt = Readonly<{deliveryReference: string; deliveredAt: string}>
type DeliveryRecord = Binding & Readonly<{senderReference: string; recipientReference: string; receipt?: Receipt}>

export type AddressedInvoiceAuthority = Readonly<{senderReference: string; recipientReference: string; actor: WorkforceActor}>
type AddressedInvoiceReceiptRepository = Readonly<{
  reserve(scope: DeliveryScope, binding: Binding): Promise<DeliveryRecord>
  finish(scope: DeliveryScope, binding: Binding): Promise<Receipt>
}>

export type AddressedInvoiceIntakeSource = Readonly<{
  authenticate(credential: string): Promise<AddressedInvoiceAuthority | undefined>
  repository: AddressedInvoiceReceiptRepository
}>

export const addressedInvoiceIntakePath = '/v1/didcomm/invoice-intake'
const reference = /^[^\s\p{Cc}]{1,256}$/u

export class AddressedInvoiceIntakeError extends Error {
  constructor(readonly code: 'invalid' | 'forbidden' | 'unavailable' | 'conflict') {
    super({
      invalid: 'Invalid addressed invoice.',
      forbidden: 'The sending service is not authorized.',
      unavailable: 'The addressed recipient is unavailable.',
      conflict: 'The delivered message already identifies a different document.',
    }[code])
  }
}

/** A pending binding survives an interrupted file/index write. Only a completed binding yields a receipt. */
export function createFirestoreAddressedInvoiceReceiptRepository(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>, prefix: string, keys: ProtectedDocumentIndexKeys,
): AddressedInvoiceReceiptRepository {
  const ledger = createFirestoreProtectedDocumentIndex<DeliveryScope, DeliveryRecord>(firestore, prefix, keys, {
    collection: 'addressed_invoice_receipts', domain: 'antifraud.addressed-invoice-receipt.v1',
    scope: scope => [scope.tenantId, scope.organizationReference, scope.senderReference, scope.recipientReference],
    entryId: row => row.messageId, pageSize: 1, invalidCursor: () => new AddressedInvoiceIntakeError('invalid'),
  })
  return {
    reserve: (scope, binding) => ledger.record(scope, {...binding, senderReference: scope.senderReference, recipientReference: scope.recipientReference}),
    async finish(scope, binding) {
      const receipt = {deliveryReference: 'urn:antifraud:delivery:' + randomUUID(), deliveredAt: new Date().toISOString()}
      const saved = await ledger.replaceIf(scope,
        {...binding, senderReference: scope.senderReference, recipientReference: scope.recipientReference, receipt},
        row => !!row && row.fingerprint === binding.fingerprint && !row.receipt)
      if (saved) return receipt
      const previous = await ledger.get(scope, binding.messageId)
      if (previous?.fingerprint === binding.fingerprint && previous.receipt) return previous.receipt
      throw new AddressedInvoiceIntakeError('unavailable')
    },
  }
}

export class AddressedInvoiceIntake {
  constructor(private readonly deps: AddressedInvoiceIntakeSource & Readonly<{
    artifactsForTenant(tenantId: string): ConfidentialArtifactRepository
    index: Pick<InvoiceDocumentIndex, 'validateUpload' | 'recordUploaded'>
    admitUpload?: AdmitDocumentUpload
  }>) {}

  async authorize(credential: string) {
    const authority = await this.deps.authenticate(credential)
    const actor = authority?.actor
    if (!authority || !actor?.active || !actor.groupReferences.length || !actor.capabilities.includes('confidential-artifact:write')
      || ![authority.senderReference, authority.recipientReference, actor.tenantId, actor.organizationReference,
        actor.employeeReference, actor.assignmentReference].every(isReference)) throw new AddressedInvoiceIntakeError('forbidden')
    return structuredClone(authority)
  }

  async receive(credential: string, authority: AddressedInvoiceAuthority, message: Record<string, unknown>) {
    if (message.from !== authority.senderReference || !isDeepStrictEqual(message.to, [authority.recipientReference])) {
      throw new AddressedInvoiceIntakeError('unavailable')
    }
    const file = readInvoiceDelivery(message)
    const {actor, senderReference, recipientReference} = authority
    this.deps.index.validateUpload(actor, file)
    const scope = {tenantId: actor.tenantId, organizationReference: actor.organizationReference, senderReference, recipientReference}
    const {messageId, fingerprint, artifactId, documentReference, bytes, mediaType, fileName} = file
    const binding = {messageId, fingerprint, artifactId, documentReference}
    await this.#assertAuthority(credential, authority)
    const recorded = await this.deps.repository.reserve(scope, binding)
    if (recorded.fingerprint !== binding.fingerprint) throw new AddressedInvoiceIntakeError('conflict')
    if (recorded.receipt) {
      await this.#assertAuthority(credential, authority)
      return recorded.receipt
    }

    await this.deps.admitUpload?.(actor, 'organization', {artifactId, bytes})
    await this.#assertAuthority(credential, authority)
    const artifacts = this.deps.artifactsForTenant(actor.tenantId)
    await artifacts.put({artifactId, bytes, mediaType, fileName, organizationReference: actor.organizationReference, retryExact: true})
    await this.#assertAuthority(credential, authority)
    await this.deps.index.recordUploaded(actor, artifactId, mediaType)
    await this.#assertAuthority(credential, authority)
    const receipt = await this.deps.repository.finish(scope, binding)
    await this.#assertAuthority(credential, authority)
    return receipt
  }

  async #assertAuthority(credential: string, expected: AddressedInvoiceAuthority) {
    const current = await this.authorize(credential)
    const actor = expected.actor
    if (current.senderReference !== expected.senderReference || current.recipientReference !== expected.recipientReference
      || current.actor.tenantId !== actor.tenantId || current.actor.organizationReference !== actor.organizationReference
      || current.actor.employeeReference !== actor.employeeReference || current.actor.assignmentReference !== actor.assignmentReference) {
      throw new AddressedInvoiceIntakeError('unavailable')
    }
  }
}

function isReference(value: unknown): value is string {
  return typeof value === 'string' && reference.test(value)
}

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new AddressedInvoiceIntakeError('invalid')
  return value as Record<string, unknown>
}

function descriptor(node: Record<string, unknown>) {
  const {name, version, additionalType} = object(node.attributes)
  const {id} = node
  if (!isReference(id) || typeof name !== 'string' || name.length > 256
    || !isReference(version) || !isReference(additionalType)) throw new AddressedInvoiceIntakeError('invalid')
  return {id, name, version, additionalType}
}

/** Rebuild the governed graph to verify its document, encoding and exact attachment relationship. */
function readInvoiceDelivery(message: Record<string, unknown>) {
  const {id: messageId, body, attachments} = message
  if (Object.keys(message).length !== 5 || !isReference(messageId)
    || !Array.isArray(attachments) || attachments.length !== 1) throw new AddressedInvoiceIntakeError('invalid')
  const payload = object(body)
  if (Object.keys(payload).length !== 1) throw new AddressedInvoiceIntakeError('invalid')
  const graph = object(payload.document)
  if (!Array.isArray(graph.data) || graph.data.length !== 3) throw new AddressedInvoiceIntakeError('invalid')
  const [manifestNode, documentNode, fileNode] = graph.data.map(object)
  const manifest = descriptor(manifestNode)
  const document = descriptor(documentNode)
  const media = object(fileNode.attributes)
  const {encodingFormat: mediaType, contentSize, contentUrl} = media
  if (document.additionalType !== invoiceClassification || (mediaType !== 'application/pdf' && mediaType !== 'application/xml')
    || !isReference(fileNode.id) || typeof contentSize !== 'string' || !/^[1-9][0-9]{0,8}$/u.test(contentSize)
    || !isReference(contentUrl)) throw new AddressedInvoiceIntakeError('invalid')
  const metadata = {id: fileNode.id, mediaType, contentSize: Number(contentSize), contentUrl}
  try {
    const attachment = attachments[0] as DidCommInlineBinaryAttachment
    const {bytes, digest} = readInlineDocumentAttachment(attachment, metadata)
    const artifactId = buildSha3_384EvidenceContentIdFromDigest(digest)
    const canonical = buildSchemaOrgConfidentialDocumentGraph({manifest, documents: [{
      ...document, attachment: {...metadata, contentId: artifactId, digest: digest.toString('base64'), digestAlgorithm: 'sha3-384'},
    }]})
    if (!isDeepStrictEqual(graph, canonical)
      || !isDeepStrictEqual(attachment, buildDidCommInlineBinaryAttachment({...metadata, bytes}))) {
      throw new AddressedInvoiceIntakeError('invalid')
    }
    const fingerprint = createHash('sha256').update(JSON.stringify(canonical)).digest('hex')
    return {messageId, artifactId, documentReference: document.id, fingerprint, bytes, mediaType,
      fileName: mediaType === 'application/pdf' ? 'invoice.pdf' : 'invoice.xml'}
  } catch {
    throw new AddressedInvoiceIntakeError('invalid')
  }
}
