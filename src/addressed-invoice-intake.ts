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
import {createVaultProtectedDocumentIndex, type ProtectedIndexVault, type ProtectedIndexVaultRow} from './vault-protected-document-index.js'
import type {ProtectedDocumentIndexPolicy} from './protected-document-index-codec.js'
import type {ConfidentialArtifactRepository, WorkforceActor} from './index.js'
import {readInlineDocumentAttachment} from './inline-document-attachment.js'
import {invoiceClassification, invoicePdfLimit, validateInvoiceOriginal, type InvoiceDocumentIndex} from './invoice-document-index.js'

import type {LinkedDocumentManager} from './linked-document-manager.js'

type InvoiceOwner = Readonly<{tenantId: string; organizationReference: string}>
type DeliveryScope = InvoiceOwner & Readonly<{senderReference: string; recipientReference: string}>
type InvoiceOriginals = Readonly<{pdfArtifactId: string; ublArtifactId: string}>
type Binding = Readonly<{
  messageId: string; fingerprint: string; artifactId: string; documentReference: string; invoiceOriginals?: InvoiceOriginals
}>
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
type CheckoutReceiptIndexEntry = InvoiceOriginals & Readonly<{
  scope: DeliveryScope; messageId: string; artifactId: string
}>
type AddressedInvoiceReceiptRepository = Readonly<{
  findCheckoutReceipt?(owner: InvoiceOwner, originals: InvoiceOriginals): Promise<string | undefined>
  reserve(scope: DeliveryScope, binding: Binding): Promise<DeliveryRecord>
  finish(scope: DeliveryScope, binding: Binding, completion: DeliveryCompletion): Promise<Receipt>
  readReceipt?(scope: DeliveryScope, binding: Binding, completion: DeliveryCompletion): Promise<Receipt | undefined>
  readCompleted?(scope: DeliveryScope, messageId: string): Promise<Pick<Binding, 'artifactId' | 'documentReference'> & {completion?: DeliveryCompletion} | undefined>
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
export const checkoutReceiptLimit = 4096
const digitalDocument = 'https://schema.org/DigitalDocument'
const invoiceSet = /^urn:invoice:set:([a-f0-9]{64})$/u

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

const deliveryPolicy: ProtectedDocumentIndexPolicy<DeliveryScope, DeliveryRecord> = {
  collection: 'addressed_invoice_receipts', domain: 'antifraud.addressed-invoice-receipt.v1',
  scope: scope => [scope.tenantId, scope.organizationReference, scope.senderReference, scope.recipientReference],
  entryId: row => row.messageId, pageSize: 1, invalidCursor: () => new AddressedInvoiceIntakeError('invalid'),
}
const checkoutPolicy: ProtectedDocumentIndexPolicy<InvoiceOwner, CheckoutReceiptIndexEntry> = {
  collection: 'addressed_checkout_receipts', domain: 'antifraud.addressed-checkout-receipt.v1',
  scope: owner => [owner.tenantId, owner.organizationReference],
  entryId: checkoutPairReference, pageSize: 1, invalidCursor: () => new AddressedInvoiceIntakeError('invalid'),
}

type DeliveryCommit = (scope: DeliveryScope, binding: Binding, completion: DeliveryCompletion) => Promise<Receipt>

function completeDelivery(scope: DeliveryScope, binding: Binding, completion: DeliveryCompletion,
  stored: DeliveryRecord | undefined, existing: CheckoutReceiptIndexEntry | undefined,
) {
  if (!stored || stored.fingerprint !== binding.fingerprint || stored.artifactId !== binding.artifactId
    || stored.documentReference !== binding.documentReference
    || !isDeepStrictEqual(stored.invoiceOriginals, binding.invoiceOriginals)) {
    throw new AddressedInvoiceIntakeError('unavailable')
  }
  const receipt = stored.receipt ?? {deliveryReference: 'urn:antifraud:delivery:' + randomUUID(), deliveredAt: new Date().toISOString()}
  const {tenantId, organizationReference, senderReference, recipientReference} = scope
  const association = stored.invoiceOriginals && {...stored.invoiceOriginals, artifactId: stored.artifactId,
    messageId: stored.messageId, scope: {tenantId, organizationReference, senderReference, recipientReference}}
  if (existing && !isDeepStrictEqual(existing, association)) throw new AddressedInvoiceIntakeError('conflict')
  return {receipt, record: stored.receipt ? undefined : {...stored, receipt, completion},
    association: existing ? undefined : association}
}

export function createFirestoreAddressedInvoiceReceiptRepository(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>, prefix: string, keys: ProtectedDocumentIndexKeys,
) {
  const ledger = createFirestoreProtectedDocumentIndex(firestore, prefix, keys, deliveryPolicy)
  const checkouts = createFirestoreProtectedDocumentIndex(firestore, prefix, keys, checkoutPolicy)
  return createAddressedInvoiceReceiptRepository(ledger, checkouts, (scope, binding, completion) =>
    firestore.runTransaction(async transaction => {
      const stored = await ledger.get(scope, binding.messageId, transaction)
      const existing = binding.invoiceOriginals && await checkouts.get(scope, checkoutPairReference(binding.invoiceOriginals), transaction)
      const result = completeDelivery(scope, binding, completion, stored, existing)
      if (result.record) await ledger.setInTransaction(transaction, scope, result.record)
      if (result.association) await checkouts.setInTransaction(transaction, scope, result.association)
      return result.receipt
    }))
}

export function createVaultAddressedInvoiceReceiptRepository(vault: ProtectedIndexVault, vaultScope: string,
  keys: ProtectedDocumentIndexKeys,
) {
  const ledger = createVaultProtectedDocumentIndex(vault, vaultScope, keys, deliveryPolicy)
  const checkouts = createVaultProtectedDocumentIndex(vault, vaultScope, keys, checkoutPolicy)
  return createAddressedInvoiceReceiptRepository(ledger, checkouts, (scope, binding, completion) => {
    const delivery = ledger.prepare(scope, binding.messageId)
    const checkout = binding.invoiceOriginals && checkouts.prepare(scope, checkoutPairReference(binding.invoiceOriginals))
    const addresses = checkout ? [delivery.address, checkout.address] : [delivery.address]
    return vault.transactVaultDocuments<ProtectedIndexVaultRow, Receipt>(vaultScope + '__documents', addresses, async transaction => {
      const result = completeDelivery(scope, binding, completion, await delivery.read(transaction), await checkout?.read(transaction))
      if (result.record) await delivery.write(transaction, result.record)
      if (result.association && checkout) await checkout.write(transaction, result.association)
      return result.receipt
    })
  })
}

/** Retry unfinished filing while exposing only an authoritative completed delivery and exact checkout binding. */
function createAddressedInvoiceReceiptRepository(
  ledger: {record(scope: DeliveryScope, entry: DeliveryRecord): Promise<DeliveryRecord>
    get(scope: DeliveryScope, id: string): Promise<DeliveryRecord | undefined>},
  checkouts: {get(owner: InvoiceOwner, id: string): Promise<CheckoutReceiptIndexEntry | undefined>},
  finish: DeliveryCommit,
) {
  return {
    reserve: (scope: DeliveryScope, binding: Binding) => ledger.record(scope,
      {...binding, senderReference: scope.senderReference, recipientReference: scope.recipientReference}),
    finish,
    async findCheckoutReceipt(owner: InvoiceOwner, originals: InvoiceOriginals) {
      const entry = await checkouts.get(owner, checkoutPairReference(originals))
      if (!entry) return undefined
      const completed = await ledger.get({...entry.scope, ...owner}, entry.messageId)
      if (completed?.receipt && completed.artifactId === entry.artifactId
        && isDeepStrictEqual(completed.invoiceOriginals, originals)) return entry.artifactId
    },
    async readReceipt(scope: DeliveryScope, binding: Binding, completion: DeliveryCompletion) {
      const completed = await ledger.get(scope, binding.messageId)
      if (!completed?.receipt || completed.fingerprint !== binding.fingerprint
        || completed.artifactId !== binding.artifactId || completed.documentReference !== binding.documentReference
        || !isDeepStrictEqual(completed.completion, completion)) return undefined
      if (completed.invoiceOriginals) {
        const association = await checkouts.get(scope, checkoutPairReference(completed.invoiceOriginals))
        if (!association || association.messageId !== binding.messageId || association.artifactId !== completed.artifactId
          || !isDeepStrictEqual(association.scope, scope)) return undefined
      }
      return completed.receipt
    },
    async readCompleted(scope: DeliveryScope, messageId: string) {
      const stored = await ledger.get(scope, messageId)
      if (stored?.receipt) return {
        artifactId: stored.artifactId, documentReference: stored.documentReference,
        receipt: stored.receipt, ...(stored.completion ? {completion: stored.completion} : {}),
        ...(stored.invoiceOriginals ? {invoiceOriginals: stored.invoiceOriginals} : {}),
      }
    },
  }
}

function checkoutPairReference({pdfArtifactId, ublArtifactId}: InvoiceOriginals): string {
  return JSON.stringify([pdfArtifactId, ublArtifactId])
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
    requireCurrentTransport?: () => Promise<void>, phase: 'submit' | 'result' = 'submit',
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
    const refreshAuthority = async () => {
      await requireCurrentTransport?.()
      return this.#assertAuthority(credential, authority, capability)
    }
    const completionFor = (current: ResolvedAddressedAuthority): DeliveryCompletion => ({
      kind: delivery.kind,
      ...(current.senderServiceReference ? {senderServiceReference: current.senderServiceReference} : {}),
      filingAccountReference: current.actor.employeeReference,
      filingAssignmentReference: current.actor.assignmentReference,
    })
    if (phase === 'result') {
      const current = await refreshAuthority()
      const receipt = await this.deps.repository.readReceipt?.(scope, delivery, completionFor(current))
      if (!receipt) throw new AddressedInvoiceIntakeError('unavailable')
      await refreshAuthority()
      return receipt
    }
    const recorded = delivery.kind === 'linked'
      ? await this.#receiveLink(authority, scope, delivery, refreshAuthority)
      : await this.#receiveInline(authority, scope, delivery, refreshAuthority)
    const current = await refreshAuthority()
    if (recorded.receipt && !recorded.invoiceOriginals) return recorded.receipt
    const receipt = await this.deps.repository.finish(scope, recorded, completionFor(current))
    await refreshAuthority()
    return receipt
  }

  async #receiveInline(authority: ResolvedAddressedAuthority, scope: DeliveryScope,
    file: Binding & Readonly<{bytes: Uint8Array; fileName: string; mediaType: string}>, refreshAuthority: RefreshAddressedAuthority,
  ) {
    const {actor} = authority
    const artifacts = this.deps.artifactsForTenant(actor.tenantId)
    const checkout = file.mediaType === 'application/json'
      ? await this.#bindCheckoutReceipt(scope, authority, file, artifacts) : undefined
    if (!checkout) this.deps.index.validateUpload(actor, file)
    await refreshAuthority()
    const {messageId, artifactId, documentReference, fingerprint, bytes, mediaType, fileName} = file
    const recorded = await this.#reserve(scope, {messageId, artifactId, documentReference, fingerprint,
      ...(checkout ? {invoiceOriginals: checkout} : {})})
    if (recorded.receipt) return recorded
    await this.deps.admitUpload?.(actor, 'organization', {artifactId, bytes})
    await refreshAuthority()
    await artifacts.put({artifactId, bytes, mediaType, fileName, organizationReference: actor.organizationReference, retryExact: true})
    const current = await refreshAuthority()
    if (!checkout) await this.deps.index.recordUploaded(current.actor, artifactId, mediaType)
    return recorded
  }

  async #bindCheckoutReceipt(
    scope: DeliveryScope, authority: ResolvedAddressedAuthority,
    file: Binding & Readonly<{bytes: Uint8Array}>,
    artifacts: ConfidentialArtifactRepository,
  ): Promise<InvoiceOriginals> {
    const match = /^urn:message:([a-f0-9]{64}):payment-receipt$/u.exec(file.messageId)
    if (!match) throw new AddressedInvoiceIntakeError('invalid')
    const [, setKey] = match
    const invoiceReference = readSandboxCheckoutReference(file.bytes)
    const related = await Promise.all((['pdf', 'ubl'] as const).map(async kind => {
      const id = `${setKey}:${kind}`
      const record = await this.deps.repository.readCompleted?.(scope, `urn:message:${id}`)
      if (record?.documentReference !== `urn:issued-invoice:${id}` || record.completion?.kind !== 'inline'
        || record.completion.senderServiceReference !== authority.senderServiceReference) {
        throw new AddressedInvoiceIntakeError('unavailable')
      }
      const original = await artifacts.get(record.artifactId, scope.organizationReference)
        .catch(() => { throw new AddressedInvoiceIntakeError('unavailable') })
      const mediaType = kind === 'pdf' ? 'application/pdf' : 'application/xml'
      if (!original || original.mediaType !== mediaType
        || buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(original.bytes).digest()) !== record.artifactId) {
        throw new AddressedInvoiceIntakeError('unavailable')
      }
      return record.artifactId
    }))
    const [pdfArtifactId, ublArtifactId] = related
    const expected = createHash('sha256').update(JSON.stringify([
      scope.senderReference, scope.recipientReference, invoiceReference, pdfArtifactId, ublArtifactId,
    ])).digest('hex')
    if (expected !== setKey) throw new AddressedInvoiceIntakeError('unavailable')
    return {pdfArtifactId, ublArtifactId}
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
  const set = invoiceSet.exec(manifest.id)?.[1]
  const checkout = mediaType === 'application/json' && !!set
    && manifest.additionalType === digitalDocument && manifest.version === '1'
    && document.additionalType === digitalDocument && document.version === '1'
    && messageId === `urn:message:${set}:payment-receipt` && document.id === `urn:issued-invoice:${set}:payment-receipt`
  const invoice = document.additionalType === invoiceClassification && (mediaType === 'application/pdf' || mediaType === 'application/xml')
  if ((!invoice && !checkout)
    || !isReference(fileNode.id) || typeof contentSize !== 'string' || !/^[1-9][0-9]{0,8}$/u.test(contentSize)
    || typeof contentUrl !== 'string' || contentUrl.length > 2048) throw new AddressedInvoiceIntakeError('invalid')
  const metadata = {id: fileNode.id, mediaType, contentSize: Number(contentSize), contentUrl}
  try {
    const attachment = object(attachments[0])
    const data = object(attachment.data)
    const inline = Object.hasOwn(data, 'base64')
    const inlinePdf = inline && mediaType === 'application/pdf'
    if ((extendedEnvelope && !inlinePdf) || (inlinePdf && metadata.contentSize > invoicePdfLimit)
      || (checkout && (!inline || metadata.contentSize > checkoutReceiptLimit))) {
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
      ? {...binding, kind: 'inline' as const, bytes: decoded.bytes, fileName: checkout ? 'payment-receipt.json' : inlinePdf ? 'invoice.pdf' : 'invoice.xml'}
      : {...binding, kind: 'linked' as const, locator: contentUrl, contentSize: metadata.contentSize}
  } catch {
    throw new AddressedInvoiceIntakeError('invalid')
  }
}

export function readSandboxCheckoutReference(bytes: Uint8Array): string {
  try {
    const payload = object(JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes)))
    const {receiptReference, invoiceReference, environment, paymentStatus, amountTotalMinor, currency, verifiedAt} = payload
    if (Object.keys(payload).length !== 7 || !isReference(invoiceReference)
      || receiptReference !== invoiceReference + '-payment-receipt' || environment !== 'sandbox'
      || typeof amountTotalMinor !== 'number' || !Number.isSafeInteger(amountTotalMinor) || amountTotalMinor < 0
      || paymentStatus !== (amountTotalMinor === 0 ? 'no-payment-required' : 'paid')
      || typeof currency !== 'string' || !['CAD', 'USD', 'EUR'].includes(currency)
      || typeof verifiedAt !== 'string' || !Number.isFinite(Date.parse(verifiedAt))) {
      throw new AddressedInvoiceIntakeError('invalid')
    }
    return invoiceReference
  } catch {
    throw new AddressedInvoiceIntakeError('invalid')
  }
}

/** Recognize the same receipt format admitted by addressed intake, including existing originals. */
export function isSandboxCheckoutReceipt(original: {mediaType: string; bytes: Uint8Array}): boolean {
  if (original.mediaType !== 'application/json' || original.bytes.byteLength > checkoutReceiptLimit) return false
  try {
    readSandboxCheckoutReference(original.bytes)
    return true
  } catch {
    return false
  }
}
