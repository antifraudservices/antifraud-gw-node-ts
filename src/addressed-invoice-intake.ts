import {createHash, randomUUID} from 'node:crypto'
import {isDeepStrictEqual} from 'node:util'
import {
  assertSha3_384EvidenceContentId, buildDidCommInlineBinaryAttachment, buildDidCommLinkedBinaryAttachment,
  buildSchemaOrgConfidentialDocumentGraph, buildSha3_384EvidenceContentIdFromDigest,
  type DidCommInlineBinaryAttachment,
} from 'antifraud-data-utils-ts'
import {decodeBase58btc} from 'antifraud-data-utils-ts/encoding'
import type {Firestore} from '@google-cloud/firestore'
import type {AdmitDocumentUpload} from './document-upload-quota.js'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import type {ConfidentialArtifactRepository, WorkforceActor} from './index.js'
import {readInlineDocumentAttachment} from './inline-document-attachment.js'
import {invoiceClassification, invoicePdfLimit, validateInvoiceOriginal, type InvoiceDocumentIndex} from './invoice-document-index.js'

import type {LinkedDocumentManager} from './linked-document-manager.js'

type DeliveryScope = Readonly<{tenantId: string; organizationReference: string; senderReference: string; recipientReference: string}>
type Binding = Readonly<{messageId: string; fingerprint: string; artifactId: string; documentReference: string}>
type Receipt = Readonly<{deliveryReference: string; deliveredAt: string}>
type DeliveryCompletion = Readonly<{
  kind: 'inline' | 'linked'
  senderServiceReference?: string
  filingAccountReference: string
  filingAssignmentReference: string
}>
type DeliveryRecord = Binding & Readonly<{
  senderReference: string
  recipientReference: string
  receipt?: Receipt
  completion?: DeliveryCompletion
}>

type FilingActor = WorkforceActor & Readonly<{assignmentReference: string}>
export type AddressedInvoiceAuthority = Readonly<{senderReference: string; recipientReference: string; actor: WorkforceActor}>
type ResolvedAddressedAuthority = AddressedInvoiceAuthority & Readonly<{actor: FilingActor; senderServiceReference?: string}>
type RefreshAddressedAuthority = () => Promise<ResolvedAddressedAuthority>
type AddressedInvoiceReceiptRepository = Readonly<{
  reserve(scope: DeliveryScope, binding: Binding): Promise<DeliveryRecord>
  finish(scope: DeliveryScope, binding: Binding, completion: DeliveryCompletion): Promise<Receipt>
}>

type AddressedProviderLink = Readonly<{
  locator: string
  documentReference: string
  artifactId: string
  mediaType: string
  contentSize: number
}>
type ProviderSelection = Readonly<{providerReference: string; documentReference: string}>

type DeliveryCapability = 'confidential-artifact:write' | 'linked-document:register'
export type VerifiedInvoiceSender = Readonly<{
  senderReference: string
  serviceReference?: string
  capabilities: readonly DeliveryCapability[]
}>
export type InvoiceDeliveryDirectory = Readonly<{
  authenticateVerifiedSender(credential: string): Promise<VerifiedInvoiceSender | undefined>
  resolveVerifiedRecipient(recipientReference: string): Promise<Pick<AddressedInvoiceAuthority, 'recipientReference' | 'actor'> | undefined>
}>
type DeliveryAuthentication = Readonly<{kind: 'fixed'} & ResolvedAddressedAuthority>
  | Readonly<{kind: 'directory'} & VerifiedInvoiceSender>

export type AddressedInvoiceIntakeSource = Readonly<{
  repository: AddressedInvoiceReceiptRepository
  /** Map the exact protected locator to a previously approved provider selection. Never open the locator. */
  resolveProviderLink?(authority: AddressedInvoiceAuthority, link: AddressedProviderLink): Promise<ProviderSelection | undefined>
}> & (
  | Readonly<{authenticate(credential: string): Promise<AddressedInvoiceAuthority | undefined>; directory?: never}>
  | Readonly<{directory: InvoiceDeliveryDirectory; authenticate?: never}>
)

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
) {
  const ledger = createFirestoreProtectedDocumentIndex<DeliveryScope, DeliveryRecord>(firestore, prefix, keys, {
    collection: 'addressed_invoice_receipts', domain: 'antifraud.addressed-invoice-receipt.v1',
    scope: scope => [scope.tenantId, scope.organizationReference, scope.senderReference, scope.recipientReference],
    entryId: row => row.messageId, pageSize: 1, invalidCursor: () => new AddressedInvoiceIntakeError('invalid'),
  })
  return {
    reserve: (scope: DeliveryScope, binding: Binding) => ledger.record(scope, {...binding, senderReference: scope.senderReference, recipientReference: scope.recipientReference}),
    async finish(scope: DeliveryScope, binding: Binding, completion: DeliveryCompletion) {
      const receipt = {deliveryReference: 'urn:antifraud:delivery:' + randomUUID(), deliveredAt: new Date().toISOString()}
      const saved = await ledger.replaceIf(scope,
        {...binding, senderReference: scope.senderReference, recipientReference: scope.recipientReference, receipt, completion},
        row => !!row && row.fingerprint === binding.fingerprint && !row.receipt)
      if (saved) return receipt
      const previous = await ledger.get(scope, binding.messageId)
      if (previous?.fingerprint === binding.fingerprint && previous.receipt) return previous.receipt
      throw new AddressedInvoiceIntakeError('unavailable')
    },
    async readCompleted(scope: DeliveryScope, messageId: string) {
      const stored = await ledger.get(scope, messageId)
      if (stored?.receipt) return {
        artifactId: stored.artifactId, documentReference: stored.documentReference,
        receipt: stored.receipt, ...(stored.completion ? {completion: stored.completion} : {}),
      }
    },
  }
}

export class AddressedInvoiceIntake {
  constructor(private readonly deps: AddressedInvoiceIntakeSource & Readonly<{
    artifactsForTenant(tenantId: string): ConfidentialArtifactRepository
    index: Pick<InvoiceDocumentIndex, 'validateUpload' | 'recordUploaded' | 'recordLinked'>
    linkedDocuments: Pick<LinkedDocumentManager, 'register'>
    admitUpload?: AdmitDocumentUpload
  }>) {}

  async authorize(credential: string): Promise<DeliveryAuthentication> {
    if (this.deps.directory) {
      const sender = await this.deps.directory.authenticateVerifiedSender(credential)
      if (!sender || !isReference(sender.senderReference) || !hasDeliveryCapability(sender.capabilities)
        || (sender.serviceReference !== undefined && !isReference(sender.serviceReference))) {
        throw new AddressedInvoiceIntakeError('forbidden')
      }
      return {kind: 'directory', senderReference: sender.senderReference,
        serviceReference: sender.serviceReference, capabilities: [...sender.capabilities]}
    }
    const authority = await this.deps.authenticate(credential)
    if (!authority || !isReference(authority.senderReference) || !isReference(authority.recipientReference)
      || !isFilingActor(authority.actor)) throw new AddressedInvoiceIntakeError('forbidden')
    return {kind: 'fixed', senderReference: authority.senderReference, recipientReference: authority.recipientReference,
      actor: structuredClone(authority.actor)}
  }

  async #resolveAuthority(authentication: DeliveryAuthentication, recipient: string): Promise<ResolvedAddressedAuthority> {
    if (authentication.kind === 'fixed') {
      const {senderReference, recipientReference, actor} = authentication
      if (recipient !== recipientReference) throw new AddressedInvoiceIntakeError('unavailable')
      return {senderReference, recipientReference, actor}
    }
    const destination = await this.deps.directory?.resolveVerifiedRecipient(recipient)
    if (!destination || destination.recipientReference !== recipient || !isFilingActor(destination.actor)) {
      throw new AddressedInvoiceIntakeError('unavailable')
    }
    return {senderReference: authentication.senderReference, senderServiceReference: authentication.serviceReference,
      recipientReference: recipient, actor: structuredClone(destination.actor)}
  }

  async receive(
    credential: string, authentication: DeliveryAuthentication, message: Record<string, unknown>, extendedEnvelope: boolean,
  ) {
    if (message.from !== authentication.senderReference || !Array.isArray(message.to)
      || message.to.length !== 1 || !isReference(message.to[0])) throw new AddressedInvoiceIntakeError('unavailable')
    const authority = await this.#resolveAuthority(authentication, message.to[0])
    const delivery = readInvoiceDelivery(message, extendedEnvelope)
    const {actor, senderReference, recipientReference} = authority
    const scope = {tenantId: actor.tenantId, organizationReference: actor.organizationReference, senderReference, recipientReference}
    const capability = delivery.kind === 'linked' ? 'linked-document:register' : 'confidential-artifact:write'
    if (authentication.kind === 'directory' && !authentication.capabilities.includes(capability)) {
      throw new AddressedInvoiceIntakeError('forbidden')
    }
    const refreshAuthority = () => this.#assertAuthority(credential, authority, capability)
    const recorded = delivery.kind === 'linked'
      ? await this.#receiveLink(authority, scope, delivery, refreshAuthority)
      : await this.#receiveInline(authority, scope, delivery, refreshAuthority)
    const current = await refreshAuthority()
    if (recorded.receipt) return recorded.receipt
    const completion = {
      kind: delivery.kind,
      ...(current.senderServiceReference ? {senderServiceReference: current.senderServiceReference} : {}),
      filingAccountReference: current.actor.employeeReference,
      filingAssignmentReference: current.actor.assignmentReference,
    }
    const receipt = await this.deps.repository.finish(scope, recorded, completion)
    await refreshAuthority()
    return receipt
  }

  async #receiveInline(authority: AddressedInvoiceAuthority, scope: DeliveryScope,
    file: Binding & Readonly<{bytes: Uint8Array; fileName: string; mediaType: string}>, refreshAuthority: RefreshAddressedAuthority,
  ) {
    const {actor} = authority
    this.deps.index.validateUpload(actor, file)
    await refreshAuthority()
    const {messageId, artifactId, documentReference, fingerprint, bytes, mediaType, fileName} = file
    const recorded = await this.#reserve(scope, {messageId, artifactId, documentReference, fingerprint})
    if (recorded.receipt) return recorded
    await this.deps.admitUpload?.(actor, 'organization', {artifactId, bytes})
    await refreshAuthority()
    const artifacts = this.deps.artifactsForTenant(actor.tenantId)
    await artifacts.put({artifactId, bytes, mediaType, fileName, organizationReference: actor.organizationReference, retryExact: true})
    const current = await refreshAuthority()
    await this.deps.index.recordUploaded(current.actor, artifactId, mediaType)
    return recorded
  }

  async #reserve(scope: DeliveryScope, binding: Binding) {
    const recorded = await this.deps.repository.reserve(scope, binding)
    if (recorded.fingerprint !== binding.fingerprint) throw new AddressedInvoiceIntakeError('conflict')
    return recorded
  }

  async #receiveLink(authority: AddressedInvoiceAuthority, scope: DeliveryScope,
    link: AddressedProviderLink & Binding, refreshAuthority: RefreshAddressedAuthority,
  ) {
    if (!authority.actor.capabilities.includes('linked-document:register')) throw new AddressedInvoiceIntakeError('forbidden')
    const {locator, documentReference, artifactId, mediaType, contentSize} = link
    const descriptor = {locator, documentReference, artifactId, mediaType, contentSize}
    const initial = await refreshAuthority()
    const selection = await this.deps.resolveProviderLink?.(initial, descriptor)
    if (!selection) throw new AddressedInvoiceIntakeError('unavailable')
    const {providerReference, documentReference: providerDocumentReference} = selection
    const recheck = async () => {
      const current = await refreshAuthority()
      const currentSelection = await this.deps.resolveProviderLink?.(current, descriptor)
      if (currentSelection?.providerReference !== providerReference || currentSelection.documentReference !== providerDocumentReference) {
        throw new AddressedInvoiceIntakeError('unavailable')
      }
    }
    const fingerprint = createHash('sha256').update(JSON.stringify([link.fingerprint, providerReference, providerDocumentReference])).digest('hex')
    await recheck()
    const recorded = await this.#reserve(scope, {messageId: link.messageId, fingerprint, artifactId, documentReference})
    await this.deps.linkedDocuments.register(initial.actor,
      {providerReference, documentReference: providerDocumentReference, artifactId}, async original => {
        if (original.mediaType !== mediaType || original.bytes.byteLength !== contentSize) {
          throw new AddressedInvoiceIntakeError('unavailable')
        }
        validateInvoiceOriginal(original)
        await recheck()
      })
    if (!recorded.receipt) await this.deps.index.recordLinked(initial.actor, artifactId, recheck)
    await recheck()
    return recorded
  }

  async #assertAuthority(credential: string, expected: ResolvedAddressedAuthority, capability: DeliveryCapability) {
    const authentication = await this.authorize(credential)
    if (authentication.senderReference !== expected.senderReference
      || (authentication.kind === 'directory' && !authentication.capabilities.includes(capability))) {
      throw new AddressedInvoiceIntakeError('unavailable')
    }
    const current = await this.#resolveAuthority(authentication, expected.recipientReference)
    const actor = expected.actor
    if (current.senderServiceReference !== expected.senderServiceReference
      || current.actor.tenantId !== actor.tenantId || current.actor.organizationReference !== actor.organizationReference
      || current.actor.employeeReference !== actor.employeeReference || current.actor.assignmentReference !== actor.assignmentReference
      || !current.actor.capabilities.includes(capability)) {
      throw new AddressedInvoiceIntakeError('unavailable')
    }
    return current
  }
}

function hasDeliveryCapability(capabilities: readonly string[]): boolean {
  return Array.isArray(capabilities)
    && (capabilities.includes('confidential-artifact:write') || capabilities.includes('linked-document:register'))
}

function isFilingActor(actor: WorkforceActor): actor is FilingActor {
  return !!actor?.active && !!actor.groupReferences?.length && hasDeliveryCapability(actor.capabilities)
    && [actor.tenantId, actor.organizationReference, actor.employeeReference, actor.assignmentReference].every(isReference)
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
function readInvoiceDelivery(message: Record<string, unknown>, extendedEnvelope: boolean) {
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
    || typeof contentUrl !== 'string' || contentUrl.length > 2048) throw new AddressedInvoiceIntakeError('invalid')
  const metadata = {id: fileNode.id, mediaType, contentSize: Number(contentSize), contentUrl}
  try {
    const attachment = object(attachments[0])
    const data = object(attachment.data)
    const inline = Object.hasOwn(data, 'base64')
    const inlinePdf = inline && mediaType === 'application/pdf'
    if ((extendedEnvelope && !inlinePdf) || (inlinePdf && metadata.contentSize > invoicePdfLimit)) {
      throw new AddressedInvoiceIntakeError('invalid')
    }
    const decoded = inline ? readInlineDocumentAttachment(attachment as DidCommInlineBinaryAttachment, metadata) : undefined
    const artifactId = decoded ? buildSha3_384EvidenceContentIdFromDigest(decoded.digest) : object(media.identifier).value
    if (!isReference(artifactId)) throw new AddressedInvoiceIntakeError('invalid')
    assertSha3_384EvidenceContentId(artifactId)
    const digest = decoded?.digest ?? Buffer.from(decodeBase58btc(artifactId).subarray(-48))
    const encoding = {...metadata, contentId: artifactId, digest: digest.toString('base64'), digestAlgorithm: 'sha3-384' as const}
    const canonical = buildSchemaOrgConfidentialDocumentGraph({manifest, documents: [{...document, attachment: encoding}]})
    const canonicalAttachment = decoded ? buildDidCommInlineBinaryAttachment({...metadata, bytes: decoded.bytes})
      : buildDidCommLinkedBinaryAttachment(encoding)
    if (!decoded) {
      const url = new URL(contentUrl)
      if (url.protocol !== 'https:' || url.username || url.password || url.hash) throw new AddressedInvoiceIntakeError('invalid')
    }
    if (!isDeepStrictEqual(graph, canonical) || !isDeepStrictEqual(attachment, canonicalAttachment)) {
      throw new AddressedInvoiceIntakeError('invalid')
    }
    const fingerprint = createHash('sha256').update(JSON.stringify(canonical)).digest('hex')
    const binding = {messageId, artifactId, documentReference: document.id, fingerprint, mediaType}
    return decoded
      ? {...binding, kind: 'inline' as const, bytes: decoded.bytes, fileName: mediaType === 'application/pdf' ? 'invoice.pdf' : 'invoice.xml'}
      : {...binding, kind: 'linked' as const, locator: contentUrl, contentSize: metadata.contentSize}
  } catch {
    throw new AddressedInvoiceIntakeError('invalid')
  }
}
