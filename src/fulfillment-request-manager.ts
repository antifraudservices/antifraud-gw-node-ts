import {createHash} from 'node:crypto'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import type {AgreementParticipant} from './agreement-proof-manager.js'
import {
  FulfillmentSigningError, requireFulfillmentParticipant, sameFulfillmentParticipant,
  type FulfillmentSigningDependencies, type FulfillmentSigningRequest,
} from './fulfillment-signing-manager.js'
import type {ProofScope} from './invoice-proof-verification.js'
import type {WorkforceActor} from './index.js'

export const fulfillmentRequestCapability = 'fulfillment:request'
export const fulfillmentRequestPageSize = 25
const reference = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/u
const cursorShape = /^[0-9a-f]{64}$/u
const binding = /^[^\s\p{Cc}]{1,256}$/u

export type GovernedFulfillmentOrder = Omit<FulfillmentSigningRequest, 'originalOwner' | 'mediaType'> & Readonly<{
  supplier: AgreementParticipant
  mediaType: 'application/pdf' | 'application/xml'
}>
export type AddressedFulfillmentRequest = Readonly<{
  requestId: string
  orderReference: string
  supplier: AgreementParticipant
  participant: AgreementParticipant
}>

export interface FulfillmentRequestRepository {
  record(participant: AgreementParticipant, entry: AddressedFulfillmentRequest): Promise<AddressedFulfillmentRequest>
  get(participant: AgreementParticipant, requestId: string): Promise<AddressedFulfillmentRequest | undefined>
  list(participant: AgreementParticipant, after?: string): Promise<Readonly<{
    entries: readonly AddressedFulfillmentRequest[]; nextCursor?: string
  }>>
}

export type FulfillmentRequestDependencies = Pick<FulfillmentSigningDependencies, 'readOriginal'> & Readonly<{
  /** Resolve current order and receiving authority under the enrolled supplier assignment. */
  resolveOrder(supplier: AgreementParticipant, orderReference: string): Promise<GovernedFulfillmentOrder | undefined>
  repository: FulfillmentRequestRepository
  now?: () => number
}>

export class FulfillmentRequestManager {
  constructor(private readonly deps: FulfillmentRequestDependencies) {}

  issue(actor: WorkforceActor, orderReference: string, reauthenticate: () => Promise<WorkforceActor | undefined>) {
    return this.#issue(actor, orderReference, reauthenticate, true)
  }

  confirmIssue(actor: WorkforceActor, orderReference: string, reauthenticate: () => Promise<WorkforceActor | undefined>) {
    return this.#issue(actor, orderReference, reauthenticate, false)
  }

  async #issue(actor: WorkforceActor, orderReference: string, reauthenticate: () => Promise<WorkforceActor | undefined>, commit: boolean) {
    const supplier = requireFulfillmentParticipant(actor, fulfillmentRequestCapability)
    if (typeof orderReference !== 'string' || !reference.test(orderReference)) throw new FulfillmentSigningError('invalid')
    const order = await this.#order(supplier, orderReference)
    if (!order) throw new FulfillmentSigningError('unavailable')
    const expected = orderId(orderReference, order)
    try {
      const original = await this.deps.readOriginal(owner(supplier), order.original)
      if (!(original instanceof Uint8Array) || !original.length || original.length > 8 * 1024 * 1024
        || buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(original).digest()) !== order.subject.contentId) {
        throw new Error('The exact approved original is unavailable.')
      }
    } catch {
      throw new FulfillmentSigningError('unavailable')
    }
    const live = await reauthenticate()
    if (!live || !sameFulfillmentParticipant(live, supplier)) throw new FulfillmentSigningError('unavailable')
    const currentSupplier = requireFulfillmentParticipant(live, fulfillmentRequestCapability)
    const current = await this.#order(currentSupplier, orderReference)
    if (!current || orderId(orderReference, current) !== expected) throw new FulfillmentSigningError('unavailable')
    const entry = commit ? await this.deps.repository.record(current.participant, {
      requestId: expected, orderReference, supplier: currentSupplier, participant: current.participant,
    }) : await this.deps.repository.get(current.participant, expected)
    if (!entry) throw new FulfillmentSigningError('unavailable')
    if (entry.requestId !== expected || entry.orderReference !== orderReference
      || !sameFulfillmentParticipant(entry.participant, current.participant)
      || !sameFulfillmentParticipant(entry.supplier, currentSupplier)) throw new FulfillmentSigningError('conflict')
    return summary(expected, current)
  }

  async list(actor: WorkforceActor, after: string | undefined, reauthenticate: () => Promise<WorkforceActor | undefined>) {
    const participant = requireFulfillmentParticipant(actor)
    if (after !== undefined && !cursorShape.test(after)) throw new FulfillmentSigningError('invalid')
    const page = await this.deps.repository.list(participant, after)
    const entries = []
    for (const entry of page.entries) {
      const order = await this.#live(entry, participant)
      if (order) entries.push(summary(entry.requestId, order))
    }
    const live = await reauthenticate()
    if (!live || !sameFulfillmentParticipant(requireFulfillmentParticipant(live), participant)) {
      throw new FulfillmentSigningError('unavailable')
    }
    return {entries, ...(page.nextCursor ? {nextCursor: page.nextCursor} : {})}
  }

  async resolveRequest(scope: ProofScope, requestId: string, participant: AgreementParticipant): Promise<FulfillmentSigningRequest | undefined> {
    if (scope.tenantId !== participant.tenantId || scope.organizationReference !== participant.organizationReference) return
    const entry = await this.deps.repository.get(participant, requestId)
    if (!entry || entry.requestId !== requestId) return
    const order = await this.#live(entry, participant)
    if (!order) return
    const {subject, original, mediaType, expiresAt} = order
    return {participant, subject, original, mediaType, expiresAt, originalOwner: owner(order.supplier)}
  }

  async #live(entry: AddressedFulfillmentRequest, participant: AgreementParticipant) {
    if (!sameFulfillmentParticipant(entry.participant, participant)) return
    const order = await this.#order(entry.supplier, entry.orderReference)
    return order && sameFulfillmentParticipant(order.participant, participant)
      && orderId(entry.orderReference, order) === entry.requestId ? order : undefined
  }

  async #order(supplier: AgreementParticipant, ref: string): Promise<GovernedFulfillmentOrder | undefined> {
    const approved = await this.deps.resolveOrder(supplier, ref)
    if (!approved) return
    const order = structuredClone(approved)
    const {subject, participant, expiresAt, original, mediaType} = order
    if (!sameFulfillmentParticipant(order.supplier, supplier)
      || !participantKey(participant).every(value => typeof value === 'string' && binding.test(value))
      || subject.supplierReference !== supplier.organizationReference
      || subject.receiverReference !== participant.organizationReference
      || subject.receiverReference === subject.supplierReference
      || subject.contentId !== original.artifactId
      || (subject.role !== 'receipt' && subject.role !== 'service-acceptance')
      || (mediaType !== 'application/pdf' && mediaType !== 'application/xml')
      || (original.origin !== 'uploaded' && original.origin !== 'linked') || typeof subject.documentReference !== 'string'
      || !subject.documentReference.trim() || subject.documentReference.length > 180
      || /[\p{Cc}\p{Cs}]/u.test(subject.documentReference)
      || !Number.isSafeInteger(expiresAt) || expiresAt <= (this.deps.now?.() ?? Date.now())) return
    return order
  }
}

function orderId(ref: string, order: GovernedFulfillmentOrder) {
  const {contentId, documentReference, role} = order.subject
  return 'request:' + createHash('sha256').update(JSON.stringify([
    'fulfillment-order-v1', ref, participantKey(order.supplier), participantKey(order.participant),
    contentId, documentReference, role, order.mediaType, order.original.origin, order.expiresAt,
  ])).digest('hex')
}

function summary(requestId: string, order: GovernedFulfillmentOrder) {
  return {requestId, documentReference: order.subject.documentReference, role: order.subject.role, expiresAt: order.expiresAt}
}

function owner(participant: AgreementParticipant): ProofScope {
  return {tenantId: participant.tenantId, organizationReference: participant.organizationReference}
}

export function participantKey({tenantId, organizationReference, employeeReference, assignmentReference}: AgreementParticipant): string[] {
  return [tenantId, organizationReference, employeeReference, assignmentReference]
}

export class InMemoryFulfillmentRequestRepository implements FulfillmentRequestRepository {
  readonly #entries = new Map<string, Map<string, AddressedFulfillmentRequest>>()

  async record(participant: AgreementParticipant, entry: AddressedFulfillmentRequest) {
    const key = JSON.stringify(participantKey(participant))
    const entries = this.#entries.get(key) ?? new Map<string, AddressedFulfillmentRequest>()
    const stored = entries.get(entry.requestId) ?? structuredClone(entry)
    entries.set(entry.requestId, stored)
    this.#entries.set(key, entries)
    return structuredClone(stored)
  }

  async get(participant: AgreementParticipant, requestId: string) {
    return structuredClone(this.#entries.get(JSON.stringify(participantKey(participant)))?.get(requestId))
  }

  async list(participant: AgreementParticipant, after = '') {
    const stored = this.#entries.get(JSON.stringify(participantKey(participant)))
    const keys = [...(stored?.keys() ?? [])].filter(key => key.slice('request:'.length) > after).sort()
    const page = keys.slice(0, fulfillmentRequestPageSize)
    return {entries: page.map(key => structuredClone(stored!.get(key)!)),
      ...(keys.length > page.length ? {nextCursor: page.at(-1)?.slice('request:'.length)} : {})}
  }
}
