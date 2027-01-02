import {isDeepStrictEqual} from 'node:util'
import {isSandboxCheckoutReceipt, readSandboxCheckoutReference} from './addressed-invoice-intake.js'
import type {InvoiceProofReceipt, InvoiceProofVerification} from './invoice-proof-verification.js'
import {createHash, createHmac, randomBytes, randomUUID, timingSafeEqual} from 'node:crypto'
import {
  assertSha3_384EvidenceContentId,
  buildSha3_384EvidenceContentIdFromDigest,
} from 'antifraud-data-utils-ts'
import type {ConfidentialArtifactRepository, WorkforceActor} from './index.js'
import {InvoiceIndexError, type IndexedInvoice} from './invoice-document-index.js'
import {encodeInvoiceCommunicationChunk, invoiceCommunicationMediaTypes, parseInvoiceChunkRequest,
  type AdmittedInvoiceCommunicationBatch} from './invoice-communication-attachment.js'
import type {LinkedDocumentManager} from './linked-document-manager.js'
import {
  canPerformInvoiceOperation, canReceiveFromSource, normalizeDocumentRecipient, sameDocumentRecipient as sameRecipient, type DocumentDisclosureRecipient, type InvoiceWorkloadOperation, type InvoiceWorkloadRecipient,
} from './document-disclosure-principal.js'
export type {DocumentDisclosureRecipient, EmployeeDocumentRecipient, InvoiceWorkloadOperation, InvoiceWorkloadRecipient} from './document-disclosure-principal.js'


type OrganizationScope = Readonly<{
  tenantId: string
  organizationReference: string
}>

export type InvoiceWorkloadAudit = Readonly<{
  actor: InvoiceWorkloadRecipient
  attemptedAt: number
}> & (Readonly<{action: 'discover'}>
  | Readonly<{action: 'verify' | 'download'; disclosureId: string; artifactId: string}>)

export type DocumentDisclosureEntry = Readonly<{
  id: string
  artifactId: string
  sourceOrganizationReference: string
  expiresAt: number
}>

export type DocumentDisclosureRecord = Readonly<{
  entry: DocumentDisclosureEntry
  source: OrganizationScope
  recipientReference: string
  recipient: DocumentDisclosureRecipient
  revoked: boolean
  origin?: 'linked'
  indexedInvoice?: true
  standingRule?: Readonly<{issuerReference: string; startsAt: number}>
  standingBinding?: Readonly<{ruleId: string; manifestVersion: string}>
}>

export const invoiceDisclosurePageSize = 25
export const standingInvoiceCapability = 'document-disclosure:authorize-future'
export const standingInvoiceRuleLimit = 25
const invoiceDisclosureMaxLifetimeMs = 30 * 24 * 60 * 60 * 1000

export type ManagedInvoiceDisclosure = DocumentDisclosureEntry & Readonly<{recipientReference: string}>
export type InvoiceDisclosurePage = Readonly<{records: readonly DocumentDisclosureRecord[]; nextCursor?: string}>

export interface DocumentDisclosureRepository {
  create(record: DocumentDisclosureRecord): Promise<void>
  /** Atomically store the first record or return the existing record without changing it. */
  createOnce?(record: DocumentDisclosureRecord): Promise<DocumentDisclosureRecord>
  get(id: string): Promise<DocumentDisclosureRecord | undefined>
  getMany?(ids: readonly string[]): Promise<readonly (DocumentDisclosureRecord | undefined)[]>
  listForInstallation(tenantId: string, installationReference: string): Promise<readonly DocumentDisclosureRecord[]>
  listInstallationPage?(tenantId: string, installationReference: string, cursor?: string): Promise<InvoiceDisclosurePage>
  listForInvoice(source: OrganizationScope, artifactId: string, after?: string): Promise<InvoiceDisclosurePage>
  /** Reserve one rule under the source and issuer capacity in the same transaction. */
  createStandingInvoiceRule?(record: DocumentDisclosureRecord): Promise<boolean>
  listStandingInvoiceRules?(source: OrganizationScope, issuerReference: string): Promise<readonly DocumentDisclosureRecord[]>
  /** Atomically install both immutable children once, with the active rule as the transaction parent. */
  createStandingInvoicePair?(rule: DocumentDisclosureRecord, children: readonly [DocumentDisclosureRecord, DocumentDisclosureRecord]): Promise<boolean>
  /** Atomically mark the record revoked only for the given source. Repeated revocation succeeds. */
  revoke(id: string, source: OrganizationScope): Promise<boolean>
}

export function readInstallationCursor(cursor: string | undefined, signature: (after: string) => string) {
  if (cursor === undefined) return undefined
  if (!/^[0-9a-f]{64}\.[0-9a-f]{64}$/u.test(cursor)) throw new DocumentDisclosureError('invalid')
  const [after, tag] = cursor.split('.')
  if (!timingSafeEqual(Buffer.from(tag, 'hex'), Buffer.from(signature(after), 'hex'))) throw new DocumentDisclosureError('invalid')
  return after
}

export class InMemoryDocumentDisclosureRepository implements DocumentDisclosureRepository {
  readonly #cursorKey = randomBytes(32)
  readonly #records = new Map<string, DocumentDisclosureRecord>()

  async create(record: DocumentDisclosureRecord): Promise<void> {
    if (this.#records.has(record.entry.id)) throw new Error('Document disclosure already exists.')
    this.#records.set(record.entry.id, record)
  }

  async createOnce(record: DocumentDisclosureRecord): Promise<DocumentDisclosureRecord> {
    const existing = this.#records.get(record.entry.id)
    if (existing) return existing
    this.#records.set(record.entry.id, record)
    return record
  }

  async get(id: string): Promise<DocumentDisclosureRecord | undefined> {
    return this.#records.get(id)
  }

  async getMany(ids: readonly string[]) {
    return ids.map(id => this.#records.get(id))
  }

  async listForInstallation(tenantId: string, installationReference: string): Promise<readonly DocumentDisclosureRecord[]> {
    return [...this.#records.values()].filter(record =>
      !record.revoked && !record.standingRule && record.recipient.tenantId === tenantId &&
      record.recipient.installationReference === installationReference,
    )
  }

  async listInstallationPage(tenantId: string, installationReference: string, cursor?: string): Promise<InvoiceDisclosurePage> {
    const signature = (after: string) => createHmac('sha256', this.#cursorKey)
      .update(JSON.stringify([tenantId, installationReference, after])).digest('hex')
    const after = readInstallationCursor(cursor, signature) ?? ''
    const ordered = (await this.listForInstallation(tenantId, installationReference))
      .map(record => ({record, order: createHash('sha256').update(record.entry.id).digest('hex')}))
      .filter(row => row.order > after).sort((left, right) => left.order.localeCompare(right.order))
    const page = ordered.slice(0, invoiceDisclosurePageSize)
    const last = page.at(-1)?.order
    return {records: page.map(row => row.record),
      ...(ordered.length > page.length && last ? {nextCursor: last + '.' + signature(last)} : {})}
  }

  async listForInvoice(source: OrganizationScope, artifactId: string, after = ''): Promise<InvoiceDisclosurePage> {
    const matches = [...this.#records.values()].filter(record =>
      record.indexedInvoice && !record.revoked && record.entry.artifactId === artifactId
      && sameOrganization(record.source, source) && record.entry.id > after,
    ).sort((left, right) => left.entry.id < right.entry.id ? -1 : 1)
    const records = matches.slice(0, invoiceDisclosurePageSize)
    return {
      records,
      ...(matches.length > records.length ? {nextCursor: records.at(-1)!.entry.id} : {}),
    }
  }

  async createStandingInvoiceRule(record: DocumentDisclosureRecord) {
    const policy = record.standingRule
    if (!policy || this.#records.has(record.entry.id)) return false
    const matches = [...this.#records.values()].filter(rule => !rule.revoked && sameOrganization(rule.source, record.source)
      && rule.standingRule?.issuerReference === policy.issuerReference)
    const active = matches.filter(rule => rule.entry.expiresAt > policy.startsAt)
    if (active.length >= standingInvoiceRuleLimit) return false
    for (const rule of matches) {
      if (rule.entry.expiresAt <= policy.startsAt) this.#records.set(rule.entry.id, {...rule, revoked: true})
    }
    this.#records.set(record.entry.id, record)
    return true
  }

  async listStandingInvoiceRules(source: OrganizationScope, issuerReference: string) {
    return [...this.#records.values()].filter(record => !record.revoked
      && record.standingRule?.issuerReference === issuerReference && sameOrganization(record.source, source))
  }

  async createStandingInvoicePair(rule: DocumentDisclosureRecord, children: readonly [DocumentDisclosureRecord, DocumentDisclosureRecord]) {
    const current = this.#records.get(rule.entry.id)
    if (!current?.standingRule || current.revoked) return false
    for (const child of children) {
      if (!this.#records.has(child.entry.id)) this.#records.set(child.entry.id, child)
    }
    return true
  }

  async revoke(id: string, source: OrganizationScope): Promise<boolean> {
    const record = this.#records.get(id)
    if (!record || !sameOrganization(record.source, source)) return false
    this.#records.set(id, Object.freeze({...record, revoked: true}))
    return true
  }
}

type CreateDocumentDisclosure = Readonly<{
  artifactId: string
  recipientReference: string
  expiresAt: number
}>

type DocumentDisclosureDependencies = Readonly<{
  repository: DocumentDisclosureRepository
  artifacts: Pick<ConfidentialArtifactRepository, 'get'>
  artifactsForTenant?(tenantId: string): Pick<ConfidentialArtifactRepository, 'get'>
  linkedDocuments?: Pick<LinkedDocumentManager, 'read'>
  /** Resolve the current verified organization, workforce assignment and approved installation. */
  resolveRecipient(reference: string): Promise<DocumentDisclosureRecipient | undefined>
  recordWorkloadAccess?(event: InvoiceWorkloadAudit): Promise<void>
  findCheckoutReceipt?(source: OrganizationScope, originals: {pdfArtifactId: string; ublArtifactId: string}): Promise<string | undefined>
  isIndexedInvoice?(source: OrganizationScope, artifactId: string): Promise<boolean>
  verifyWorkloadInvoice?: InvoiceProofVerification['checkForGrant']
  standingInvoices?: Readonly<{
    getIndexedInvoice(source: OrganizationScope, artifactId: string): Promise<Pick<IndexedInvoice, 'origin' | 'indexedAt'> | undefined>
    verifyForGrant: InvoiceProofVerification['checkForGrant']
    getRegisteredIssuer(source: OrganizationScope, artifactId: string): Promise<string | undefined>
  }>
  now?: () => number
}>

const opaqueReference = /^[^\s\p{Cc}]{1,256}$/u
const identifier = /^[a-f0-9-]{36}$/u
type ReauthenticateRecipient = () => Promise<DocumentDisclosureRecipient | undefined>
type ReauthenticateSource = () => Promise<WorkforceActor | undefined>

export class DocumentDisclosureError extends Error {
  constructor(readonly code: 'invalid' | 'forbidden' | 'unavailable') {
    super({
      invalid: 'Invalid document disclosure request.',
      forbidden: 'Document disclosure management is not authorized.',
      unavailable: 'Document disclosure unavailable.',
    }[code])
  }
}

export class DocumentDisclosureManager {
  readonly #dependencies: DocumentDisclosureDependencies
  readonly #now: () => number

  constructor(dependencies: DocumentDisclosureDependencies) {
    this.#dependencies = dependencies
    this.#now = dependencies.now ?? Date.now
  }

  create(actor: WorkforceActor, command: CreateDocumentDisclosure, reauthenticate?: ReauthenticateSource): Promise<DocumentDisclosureEntry> {
    return this.#create(actor, command, undefined, reauthenticate)
  }

  createForInvoice(
    actor: WorkforceActor,
    command: CreateDocumentDisclosure,
    origin: 'uploaded' | 'linked',
    reauthenticate?: ReauthenticateSource,
  ): Promise<DocumentDisclosureEntry> {
    return this.#create(actor, command, origin, reauthenticate)
  }

  async createRegisteredInvoiceGrant(actor: WorkforceActor, id: string, command: CreateDocumentDisclosure,
    origin: 'uploaded' | 'linked', reauthenticate: ReauthenticateSource): Promise<DocumentDisclosureEntry> {
    if (!identifier.test(id) || !this.#dependencies.repository.createOnce) throw new DocumentDisclosureError('unavailable')
    return this.#create(actor, command, origin, reauthenticate, id)
  }

  async confirmRegisteredInvoiceGrant(actor: WorkforceActor, id: string, command: CreateDocumentDisclosure,
    reauthenticate: ReauthenticateSource): Promise<DocumentDisclosureEntry> {
    const record = await this.#requireInvoiceGrant(actor, command.artifactId, id)
    if (record.revoked || record.entry.expiresAt !== command.expiresAt || record.entry.expiresAt <= this.#now()
      || record.recipientReference !== command.recipientReference) throw new DocumentDisclosureError('unavailable')
    await this.#requireCurrentRecipient(record.recipientReference, record.recipient)
    await this.#requireSourceSession(actor, reauthenticate)
    return record.entry
  }

  async confirmInvoiceGrantRevocation(actor: WorkforceActor, artifactId: string, id: string): Promise<void> {
    if (!(await this.#requireInvoiceGrant(actor, artifactId, id)).revoked) throw new DocumentDisclosureError('unavailable')
  }

  async createStandingInvoiceRule(
    actor: WorkforceActor, command: CreateDocumentDisclosure, reauthenticate?: ReauthenticateSource, jobRuleId?: string,
  ) {
    const source = requireSource(actor)
    if (!actor.assignmentReference || !actor.capabilities.includes(standingInvoiceCapability)
      || !actor.capabilities.includes('confidential-artifact:read')) {
      throw new DocumentDisclosureError('forbidden')
    }
    const {standingInvoices, repository} = this.#dependencies
    if (!standingInvoices || !repository.createStandingInvoiceRule || !repository.listStandingInvoiceRules || !repository.createStandingInvoicePair) {
      throw new DocumentDisclosureError('unavailable')
    }
    const {artifactId, recipientReference, expiresAt} = command
    const now = this.#now()
    if (!isReference(recipientReference) || !Number.isSafeInteger(expiresAt) || expiresAt <= now
      || expiresAt - now > invoiceDisclosureMaxLifetimeMs) throw new DocumentDisclosureError('invalid')
    try {assertSha3_384EvidenceContentId(artifactId)} catch {throw new DocumentDisclosureError('invalid')}
    if (jobRuleId && !identifier.test(jobRuleId)) throw new DocumentDisclosureError('invalid')
    if (jobRuleId && await repository.get(jobRuleId)) {
      return this.confirmRegisteredStandingInvoiceRule(actor, jobRuleId, command, reauthenticate)
    }
    const indexed = await standingInvoices.getIndexedInvoice(source, artifactId)
    if (!indexed) throw new DocumentDisclosureError('unavailable')
    const proof = await standingInvoices.verifyForGrant(source, artifactId, indexed.origin)
    if (proof.status !== 'verified' || proof.acceptedFulfillmentOriginals === undefined
      || !isReference(proof.issuerReference)) throw new DocumentDisclosureError('unavailable')
    const {issuerReference} = proof
    const resolvedRecipient = await this.#dependencies.resolveRecipient(recipientReference)
    const recipient = resolvedRecipient && normalizeDocumentRecipient(resolvedRecipient)
    if (!recipient || !this.#mayReceive(recipient, source, true)) throw new DocumentDisclosureError('unavailable')
    await this.#requireSourceSession(actor, reauthenticate, ['confidential-artifact:read', standingInvoiceCapability])
    await this.#requireCurrentRecipient(recipientReference, recipient)
    const startsAt = this.#now()
    if (expiresAt <= startsAt) throw new DocumentDisclosureError('unavailable')
    const entry = {id: jobRuleId ?? randomUUID(), artifactId, sourceOrganizationReference: source.organizationReference, expiresAt}
    const recorded = await repository.createStandingInvoiceRule({
      entry, source, recipientReference, recipient, revoked: false, standingRule: {issuerReference, startsAt},
    })
    if (!recorded) {
      if (!jobRuleId) throw new DocumentDisclosureError('unavailable')
      return this.confirmRegisteredStandingInvoiceRule(actor, jobRuleId, command, reauthenticate)
    }
    return {...entry, issuerReference, startsAt}
  }

  async confirmRegisteredStandingInvoiceRule(actor: WorkforceActor, id: string, command: CreateDocumentDisclosure,
    reauthenticate?: ReauthenticateSource) {
    const {entry, recipient, recipientReference, standingRule, revoked} = await this.#requireStandingRule(actor, command.artifactId, id)
    if (revoked || entry.expiresAt !== command.expiresAt || entry.expiresAt <= this.#now()
      || recipientReference !== command.recipientReference) throw new DocumentDisclosureError('unavailable')
    await this.#requireCurrentRecipient(recipientReference, recipient)
    await this.#requireSourceSession(actor, reauthenticate, ['confidential-artifact:read', standingInvoiceCapability])
    return {...entry, ...standingRule}
  }

  async listStandingInvoiceRules(actor: WorkforceActor, artifactId: string) {
    const source = requireSource(actor)
    if (!actor.capabilities.includes('confidential-artifact:read')) throw new DocumentDisclosureError('forbidden')
    const {repository, standingInvoices} = this.#dependencies
    if (!standingInvoices || !repository.listStandingInvoiceRules) throw new DocumentDisclosureError('unavailable')
    try {assertSha3_384EvidenceContentId(artifactId)} catch {throw new DocumentDisclosureError('invalid')}
    // Use the protected historical binding so an unavailable provider or withdrawn issuer key cannot hide a rule.
    const issuer = await standingInvoices.getRegisteredIssuer(source, artifactId)
    if (!issuer) return []
    const rows = await repository.listStandingInvoiceRules(source, issuer)
    if (rows.length > standingInvoiceRuleLimit) throw new DocumentDisclosureError('unavailable')
    const now = this.#now()
    return rows.flatMap(({entry, recipientReference, standingRule, revoked, source: owner}) =>
      !revoked && sameOrganization(owner, source) && standingRule?.issuerReference === issuer
      && entry.artifactId === artifactId && entry.expiresAt > now ? [{...entry, recipientReference, ...standingRule}] : [])
  }

  async #requireStandingRule(actor: WorkforceActor, artifactId: string, id: string) {
    const source = requireSource(actor)
    const {repository, standingInvoices} = this.#dependencies
    if (!standingInvoices) throw new DocumentDisclosureError('unavailable')
    const record = identifier.test(id) ? await repository.get(id) : undefined
    if (!record?.standingRule || record.entry.artifactId !== artifactId || !sameOrganization(record.source, source)) {
      throw new DocumentDisclosureError('unavailable')
    }
    return {...record, standingRule: record.standingRule}
  }

  async revokeStandingInvoiceRule(actor: WorkforceActor, artifactId: string, id: string,
    reauthenticate?: ReauthenticateSource): Promise<void> {
    const record = await this.#requireStandingRule(actor, artifactId, id)
    await this.#requireSourceSession(actor, reauthenticate)
    if (!await this.#dependencies.repository.revoke(id, record.source)) throw new DocumentDisclosureError('unavailable')
  }

  async confirmStandingInvoiceRuleRevocation(actor: WorkforceActor, artifactId: string, id: string): Promise<void> {
    if (!(await this.#requireStandingRule(actor, artifactId, id)).revoked) throw new DocumentDisclosureError('unavailable')
  }

  /** Called after durable issuer proof readback, with exact representations from that trusted manifest. */
  async applyStandingInvoiceRules(
    source: OrganizationScope, issuerReference: string, manifestVersion: string,
    originals: readonly Readonly<{artifactId: string; origin: IndexedInvoice['origin']}>[],
    requireCurrentIssuance?: () => Promise<void>,
  ): Promise<number> {
    const {standingInvoices, repository} = this.#dependencies
    if (!standingInvoices || !repository.listStandingInvoiceRules || !repository.createStandingInvoicePair || originals.length !== 2
      || originals[0].artifactId === originals[1].artifactId) return 0
    const rules = await repository.listStandingInvoiceRules(source, issuerReference)
    if (!rules.length) return 0
    if (rules.length > standingInvoiceRuleLimit) throw new DocumentDisclosureError('unavailable')
    const indexed = await Promise.all(originals.map(async original => {
      const row = await standingInvoices.getIndexedInvoice(source, original.artifactId)
      return row?.origin === original.origin ? Date.parse(row.indexedAt) : NaN
    }))
    let applied = 0
    for (const rule of rules) {
      const now = this.#now()
      const policy = rule.standingRule
      if (!policy || policy.issuerReference !== issuerReference || !sameOrganization(rule.source, source)
        || rule.revoked || rule.entry.expiresAt <= now || !indexed.every(time => time > policy.startsAt && time <= now)) continue
      const recipient = await this.#dependencies.resolveRecipient(rule.recipientReference)
      if (!recipient || !sameRecipient(recipient, rule.recipient)) continue
      const buildChild = ({artifactId, origin}: typeof originals[number]): DocumentDisclosureRecord => ({
        entry: {id: standingChildId(rule.entry.id, artifactId), artifactId,
          sourceOrganizationReference: source.organizationReference, expiresAt: rule.entry.expiresAt},
        source, recipientReference: rule.recipientReference, recipient: rule.recipient, revoked: false, indexedInvoice: true,
        ...(origin === 'linked' ? {origin} : {}), standingBinding: {ruleId: rule.entry.id, manifestVersion},
      })
      await requireCurrentIssuance?.()
      if (await repository.createStandingInvoicePair(rule, [buildChild(originals[0]), buildChild(originals[1])])) applied++
    }
    return applied
  }

  async #create(
    actor: WorkforceActor,
    command: CreateDocumentDisclosure,
    indexedOrigin?: 'uploaded' | 'linked',
    reauthenticate?: ReauthenticateSource,
    grantId?: string,
  ): Promise<DocumentDisclosureEntry> {
    const source = requireSource(actor)
    const {artifactId, recipientReference, expiresAt} = command
    const now = this.#now()
    if (!isReference(recipientReference) || !Number.isSafeInteger(expiresAt) || expiresAt <= now
      || (indexedOrigin && expiresAt - now > invoiceDisclosureMaxLifetimeMs)) {
      throw new DocumentDisclosureError('invalid')
    }
    try {
      assertSha3_384EvidenceContentId(artifactId)
    } catch {
      throw new DocumentDisclosureError('invalid')
    }

    const resolvedRecipient = await this.#dependencies.resolveRecipient(recipientReference)
    const recipient = resolvedRecipient && normalizeDocumentRecipient(resolvedRecipient)
    if (!recipient || !this.#mayReceive(recipient, source, !!indexedOrigin)) throw new DocumentDisclosureError('unavailable')
    const linkedOriginal = indexedOrigin === 'uploaded' ? undefined : await this.#readLinkedOriginal(artifactId, source)
    if (!linkedOriginal) {
      if (indexedOrigin === 'linked') throw new DocumentDisclosureError('unavailable')
      await this.#readOriginal(artifactId, source)
    }
    await this.#requireSourceSession(actor, reauthenticate)
    await this.#requireCurrentRecipient(recipientReference, recipient)
    if (expiresAt <= this.#now()) throw new DocumentDisclosureError('unavailable')
    const entry = Object.freeze({
      id: grantId ?? randomUUID(),
      artifactId,
      sourceOrganizationReference: source.organizationReference,
      expiresAt,
    })
    const record = Object.freeze({
      entry, source, recipientReference, recipient: Object.freeze({...recipient}), revoked: false,
      ...(linkedOriginal ? {origin: 'linked' as const} : {}),
      ...(indexedOrigin ? {indexedInvoice: true as const} : {}),
    })
    if (grantId) {
      const stored = await this.#dependencies.repository.createOnce?.(record)
      if (!isDeepStrictEqual(stored, record)) throw new DocumentDisclosureError('unavailable')
    } else {
      await this.#dependencies.repository.create(record)
    }
    return entry
  }

  async #requireSourceSession(
    actor: WorkforceActor, reauthenticate: ReauthenticateSource | undefined, capabilities: readonly string[] = [],
  ): Promise<void> {
    const current = reauthenticate ? await reauthenticate() : actor
    if (!current || !sameOrganization(requireSource(current), actor) || current.employeeReference !== actor.employeeReference
      || current.assignmentReference !== actor.assignmentReference
      || capabilities.some(capability => !current.capabilities.includes(capability))) {
      throw new DocumentDisclosureError('forbidden')
    }
  }

  async #requireCurrentRecipient(reference: string, expected: DocumentDisclosureRecipient): Promise<void> {
    const recipient = await this.#dependencies.resolveRecipient(reference)
    const current = recipient && normalizeDocumentRecipient(recipient)
    if (!isDeepStrictEqual(current, expected)) throw new DocumentDisclosureError('unavailable')
  }

  async list(
    principal: DocumentDisclosureRecipient,
    reauthenticate?: ReauthenticateRecipient,
  ): Promise<readonly DocumentDisclosureEntry[]> {
    if (!canPerformInvoiceOperation(principal, 'discover')) throw new DocumentDisclosureError('unavailable')
    const repository = this.#dependencies.repository
    const records = await repository.listForInstallation(principal.tenantId, principal.installationReference)
    return this.#discover(records, principal, reauthenticate)
  }

  async listPage(principal: DocumentDisclosureRecipient, cursor?: string, reauthenticate?: ReauthenticateRecipient) {
    if (!canPerformInvoiceOperation(principal, 'discover')) throw new DocumentDisclosureError('unavailable')
    const repository = this.#dependencies.repository
    if (!repository.listInstallationPage) throw new DocumentDisclosureError('unavailable')
    const page = await repository.listInstallationPage(principal.tenantId, principal.installationReference, cursor)
    const items = await this.#discover(page.records, principal, reauthenticate)
    return {items, ...(page.nextCursor ? {nextCursor: page.nextCursor} : {})}
  }

  async #discover(records: readonly DocumentDisclosureRecord[], principal: DocumentDisclosureRecipient,
    reauthenticate: ReauthenticateRecipient | undefined,
  ): Promise<readonly DocumentDisclosureEntry[]> {
    const eligible: DocumentDisclosureRecord[] = []
    for (const record of records) {
      const current = await this.#activeRecord(record.entry.id, principal, 'discover', record)
      if (current) eligible.push(current)
    }
    if (principal.principalType === 'workload') await this.#auditWorkload({actor: principal, action: 'discover', attemptedAt: this.#now()})
    await this.#requireSession(principal, reauthenticate, 'discover')
    return this.#currentEntries(eligible, 'discover')
  }

  async read(
    principal: DocumentDisclosureRecipient,
    id: string,
    reauthenticate?: ReauthenticateRecipient,
  ): ReturnType<ConfidentialArtifactRepository['get']> {
    return this.#readGrantedFile(principal, id, reauthenticate)
  }

  /** Compatibility file downloads cannot release an invoice through a generic grant. */
  async readUnindexed(
    principal: DocumentDisclosureRecipient,
    id: string,
    reauthenticate?: ReauthenticateRecipient,
  ): ReturnType<ConfidentialArtifactRepository['get']> {
    const {isIndexedInvoice} = this.#dependencies
    if (!isIndexedInvoice) throw new DocumentDisclosureError('unavailable')
    const file = await this.#readGrantedFile(principal, id, reauthenticate, async record => {
      if (record.indexedInvoice || await isIndexedInvoice(record.source, record.entry.artifactId)) {
        throw new DocumentDisclosureError('unavailable')
      }
    })
    if (isSandboxCheckoutReceipt(file)) throw new DocumentDisclosureError('unavailable')
    return file
  }

  #readGrantedFile(
    principal: DocumentDisclosureRecipient,
    id: string,
    reauthenticate: ReauthenticateRecipient | undefined,
    checkFile?: (record: DocumentDisclosureRecord) => Promise<void>,
  ): ReturnType<ConfidentialArtifactRepository['get']> {
    return this.#withActiveRecord(principal, id, reauthenticate, 'download', async record => {
      await checkFile?.(record)
      const original = record.origin === 'linked'
        ? await this.#readLinkedOriginal(record.entry.artifactId, record.source)
        : await this.#readOriginal(record.entry.artifactId, record.source)
      if (!original) throw new DocumentDisclosureError('unavailable')
      return original
    }, checkFile)
  }

  async readCheckoutReceipt(
    principal: DocumentDisclosureRecipient, pdfGrant: string, ublGrant: string, reauthenticate: ReauthenticateRecipient,
    verifier?: Pick<InvoiceProofVerification, 'checkForGrant'>,
    expected?: Readonly<{pdfArtifactId: string; manifestVersion: string}>,
  ): ReturnType<ConfidentialArtifactRepository['get']> {
    const findReceipt = this.#dependencies.findCheckoutReceipt
    if (!findReceipt || !verifier || pdfGrant === ublGrant) throw new DocumentDisclosureError('unavailable')
    const result = await this.#withActiveRecord(principal, pdfGrant, reauthenticate, 'download', pdf =>
      this.#withActiveRecord(principal, ublGrant, reauthenticate, 'download', async ubl => {
        if (!pdf.indexedInvoice || !ubl.indexedInvoice || !sameOrganization(pdf.source, ubl.source)) {
          throw new DocumentDisclosureError('unavailable')
        }
        const pdfArtifactId = pdf.entry.artifactId
        const ublArtifactId = ubl.entry.artifactId
        const verify = async () => {
          const [pdfProof, ublProof] = await Promise.all([
            verifier.checkForGrant(pdf.source, pdfArtifactId, pdf.origin ?? 'uploaded'),
            verifier.checkForGrant(ubl.source, ublArtifactId, ubl.origin ?? 'uploaded'),
          ])
          if (pdfProof.status !== 'verified' || ublProof.status !== 'verified'
            || pdfProof.representation !== 'invoice-pdf' || ublProof.representation !== 'invoice-ubl'
            || pdfProof.manifestVersion !== ublProof.manifestVersion || pdfProof.issuerReference !== ublProof.issuerReference
            || pdfProof.invoiceReference !== ublProof.invoiceReference) throw new DocumentDisclosureError('unavailable')
          return {manifestVersion: pdfProof.manifestVersion, invoiceReference: pdfProof.invoiceReference}
        }
        const proof = await verify()
        if (expected && (pdfArtifactId !== expected.pdfArtifactId || proof.manifestVersion !== expected.manifestVersion)) {
          throw new DocumentDisclosureError('unavailable')
        }
        const artifactId = await findReceipt(pdf.source, {pdfArtifactId, ublArtifactId})
        if (!artifactId) throw new DocumentDisclosureError('unavailable')
        const receipt = await this.#readOriginal(artifactId, pdf.source)
        let receiptInvoiceReference: string
        try {
          receiptInvoiceReference = readSandboxCheckoutReference(receipt.bytes)
        } catch {
          throw new DocumentDisclosureError('unavailable')
        }
        if (receipt.mediaType !== 'application/json' || receiptInvoiceReference !== proof.invoiceReference
          || !isDeepStrictEqual(await verify(), proof)) throw new DocumentDisclosureError('unavailable')
        return {receipt, records: [pdf, ubl]}
      }))
    await this.#requireSession(principal, reauthenticate, 'download')
    if ((await this.#currentEntries(result.records, 'download')).length !== 2) {
      throw new DocumentDisclosureError('unavailable')
    }
    return result.receipt
  }

  async executeInvoiceCommunicationBatch(principal: DocumentDisclosureRecipient, batch: AdmittedInvoiceCommunicationBatch,
    reauthenticate: ReauthenticateRecipient, verifier: Pick<InvoiceProofVerification, 'checkForGrant'>) {
    if (batch.entries.length !== 1) throw new InvoiceIndexError('invalid')
    const [entry] = batch.entries
    if (entry.attachments.length || entry.operations.length !== 1) throw new InvoiceIndexError('invalid')
    const [job] = entry.operations
    const {request, manifestVersion, grantId, ublGrantId, representation, offset, cursor} = job.meta
    if (request.operation === 'discover-disclosed-invoices') {
      if (job.type !== 'DigitalDocument' || job.id !== 'invoice-disclosure-index' || request.method !== 'GET'
        || (cursor !== undefined && typeof cursor !== 'string') || grantId !== undefined || ublGrantId !== undefined
        || manifestVersion !== undefined || representation !== undefined || offset !== undefined) throw new InvoiceIndexError('invalid')
      const page = await this.listPage(principal, cursor, reauthenticate)
      return {inReplyTo: batch.messageId, threadId: batch.threadId,
        results: [{communicationId: entry.communication.id, receipt: page}]}
    }
    if (job.type !== 'DigitalDocument' || request.method !== 'GET' || typeof grantId !== 'string' || !identifier.test(grantId)
      || (manifestVersion !== undefined && typeof manifestVersion !== 'string') || cursor !== undefined) {
      throw new InvoiceIndexError('invalid')
    }
    try {
      assertSha3_384EvidenceContentId(job.id)
      if (manifestVersion !== undefined) assertSha3_384EvidenceContentId(manifestVersion)
    } catch {
      throw new InvoiceIndexError('invalid')
    }
    const verifyOnly = request.operation === 'verify-disclosed-invoice'
    if (verifyOnly && (representation !== undefined || offset !== undefined || ublGrantId !== undefined)) {
      throw new InvoiceIndexError('invalid')
    }
    if (!verifyOnly && (request.operation !== 'read-disclosed-invoice-chunk' || typeof manifestVersion !== 'string')) {
      throw new InvoiceIndexError('invalid')
    }
    const chunk = verifyOnly ? undefined : parseInvoiceChunkRequest(representation, offset)
    const receiptDownload = chunk?.representation === 'checkout-receipt'
    if (receiptDownload ? typeof ublGrantId !== 'string' || !identifier.test(ublGrantId) || ublGrantId === grantId
      : ublGrantId !== undefined) throw new InvoiceIndexError('invalid')

    const proof = async () => {
      const checked = await this.checkInvoiceProof(principal, grantId, reauthenticate, verifier)
      const expectedRole = receiptDownload ? 'invoice-pdf' : chunk?.representation
      if (checked.status !== 'verified' || checked.artifactId !== job.id || !checked.representation
        || (manifestVersion !== undefined && checked.manifestVersion !== manifestVersion)
        || (expectedRole && checked.representation !== expectedRole)) throw new InvoiceIndexError('unavailable')
      return checked
    }
    const checked = await proof()
    let part
    let checkoutReceiptArtifactId: string | undefined
    if (chunk) {
      const original = receiptDownload
        ? await this.readCheckoutReceipt(principal, grantId, ublGrantId as string, reauthenticate, verifier,
          {pdfArtifactId: job.id, manifestVersion: checked.manifestVersion})
        : await this.read(principal, grantId, reauthenticate)
      if (original.mediaType !== invoiceCommunicationMediaTypes[chunk.representation]
        || !isDeepStrictEqual(await proof(), checked)) throw new InvoiceIndexError('unavailable')
      const artifactId = receiptDownload
        ? buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(original.bytes).digest()) : job.id
      part = encodeInvoiceCommunicationChunk(entry.communication.id, artifactId, original.bytes, chunk)
      if (receiptDownload) checkoutReceiptArtifactId = artifactId
    }
    return {inReplyTo: batch.messageId, threadId: batch.threadId,
      results: [{communicationId: entry.communication.id, receipt: {...checked,
        ...(checkoutReceiptArtifactId ? {checkoutReceiptArtifactId} : {})}}], ...part}
  }

  async checkInvoiceProof(
    principal: DocumentDisclosureRecipient,
    id: string,
    reauthenticate: ReauthenticateRecipient,
    verifier?: Pick<InvoiceProofVerification, 'checkForGrant'>,
  ): Promise<InvoiceProofReceipt> {
    return this.#withActiveRecord(principal, id, reauthenticate, 'verify', async record => {
      if (!record.indexedInvoice) throw new DocumentDisclosureError('unavailable')
      const {artifactId} = record.entry
      return verifier
        ? verifier.checkForGrant(record.source, artifactId, record.origin ?? 'uploaded')
        : {status: 'unavailable', artifactId}
    })
  }

  async #withActiveRecord<T>(
    principal: DocumentDisclosureRecipient,
    id: string,
    reauthenticate: ReauthenticateRecipient | undefined,
    operation: 'download' | 'verify',
    action: (record: DocumentDisclosureRecord) => Promise<T>,
    checkBeforeRelease?: (record: DocumentDisclosureRecord) => Promise<void>,
  ): Promise<T> {
    const record = await this.#activeRecord(id, principal, operation)
    if (!record) throw new DocumentDisclosureError('unavailable')
    if (principal.principalType === 'workload') {
      await this.#auditWorkload({actor: principal, action: operation, attemptedAt: this.#now(),
        disclosureId: record.entry.id, artifactId: record.entry.artifactId})
    }
    const result = await action(record)
    await checkBeforeRelease?.(record)
    await this.#requireSession(principal, reauthenticate, operation)
    if (!await this.#activeRecord(id, principal, operation, record)) throw new DocumentDisclosureError('unavailable')
    await this.#requireSession(principal, reauthenticate, operation)
    if (!(await this.#currentEntries([record], operation)).length) throw new DocumentDisclosureError('unavailable')
    return result
  }

  async listForInvoice(
    actor: WorkforceActor,
    artifactId: string,
    after?: string,
  ): Promise<Readonly<{entries: readonly ManagedInvoiceDisclosure[]; nextCursor?: string}>> {
    const source = requireSource(actor)
    const page = await this.#dependencies.repository.listForInvoice(source, artifactId, after)
    const now = this.#now()
    return {
      entries: page.records.filter(record => record.entry.expiresAt > now)
        .map(({entry, recipientReference}) => ({...entry, recipientReference})),
      ...(page.nextCursor ? {nextCursor: page.nextCursor} : {}),
    }
  }

  async #requireInvoiceGrant(actor: WorkforceActor, artifactId: string, id: string): Promise<DocumentDisclosureRecord> {
    const source = requireSource(actor)
    const record = identifier.test(id) ? await this.#dependencies.repository.get(id) : undefined
    if (!record?.indexedInvoice || record.entry.artifactId !== artifactId || !sameOrganization(record.source, source)) {
      throw new DocumentDisclosureError('unavailable')
    }
    return record
  }

  async revokeForInvoice(actor: WorkforceActor, artifactId: string, id: string, reauthenticate?: ReauthenticateSource): Promise<void> {
    const record = await this.#requireInvoiceGrant(actor, artifactId, id)
    await this.#requireSourceSession(actor, reauthenticate)
    if (!await this.#dependencies.repository.revoke(id, record.source)) throw new DocumentDisclosureError('unavailable')
  }

  async revoke(actor: WorkforceActor, id: string): Promise<void> {
    const source = requireSource(actor)
    const {repository} = this.#dependencies
    const record = identifier.test(id) ? await repository.get(id) : undefined
    if (!record || record.standingRule || !sameOrganization(record.source, source) || !await repository.revoke(id, source)) {
      throw new DocumentDisclosureError('unavailable')
    }
  }

  async #requireSession(principal: DocumentDisclosureRecipient, reauthenticate: ReauthenticateRecipient | undefined, operation: InvoiceWorkloadOperation): Promise<void> {
    if (!reauthenticate) return
    const current = await reauthenticate()
    if (!current || !sameRecipient(current, principal) || !canPerformInvoiceOperation(current, operation)) throw new DocumentDisclosureError('unavailable')
  }

  async #activeRecord(
    id: string,
    principal: DocumentDisclosureRecipient,
    operation: InvoiceWorkloadOperation,
    known?: DocumentDisclosureRecord,
  ): Promise<DocumentDisclosureRecord | undefined> {
    if (!identifier.test(id) || !canPerformInvoiceOperation(principal, operation)) return undefined
    const record = known ?? await this.#dependencies.repository.get(id)
    if (!record || record.revoked || record.standingRule || record.entry.expiresAt <= this.#now()
      || !this.#mayReceive(principal, record.source, !!record.indexedInvoice) || !sameRecipient(record.recipient, principal)
      || !canPerformInvoiceOperation(record.recipient, operation)) return undefined
    const live = await this.#dependencies.resolveRecipient(record.recipientReference)
    if (!live || !sameRecipient(live, principal) || !canPerformInvoiceOperation(live, operation)) return undefined
    if (record.standingBinding) {
      if (!await this.#standingProofEligible(record, operation)) return undefined
    } else if (principal.principalType === 'workload') {
      const proof = await this.#workloadVerifier()?.(record.source, record.entry.artifactId, record.origin ?? 'uploaded')
      if (proof?.status !== 'verified' || proof.acceptedFulfillmentOriginals === undefined) return undefined
    }
    const current = await this.#dependencies.repository.get(id)
    if (!current || current.revoked || current.entry.expiresAt <= this.#now()) return undefined
    return current
  }

  async #currentEntries(
    eligible: readonly DocumentDisclosureRecord[], operation: InvoiceWorkloadOperation,
  ): Promise<readonly DocumentDisclosureEntry[]> {
    if (!eligible.length) return []
    const repository = this.#dependencies.repository
    const ids = [...new Set(eligible.flatMap(record => record.standingBinding
      ? [record.entry.id, record.standingBinding.ruleId] : [record.entry.id]))]
    const latest = repository.getMany ? await repository.getMany(ids) : await Promise.all(ids.map(id => repository.get(id)))
    const byId = new Map(latest.flatMap(record => record ? [[record.entry.id, record] as const] : []))
    const now = this.#now()
    return eligible.flatMap(record => {
      const current = byId.get(record.entry.id)
      if (!current || current.revoked || current.entry.expiresAt <= now) return []
      if (record.standingBinding && !this.#activeStandingParent(byId.get(record.standingBinding.ruleId), record, operation)) return []
      return [current.entry]
    })
  }

  #workloadVerifier() {
    return this.#dependencies.verifyWorkloadInvoice ?? this.#dependencies.standingInvoices?.verifyForGrant
  }

  #mayReceive(principal: DocumentDisclosureRecipient, source: OrganizationScope, indexedInvoice: boolean): boolean {
    return canReceiveFromSource(principal, source, indexedInvoice)
      && (principal.principalType !== 'workload' || (!!this.#dependencies.recordWorkloadAccess && !!this.#workloadVerifier()))
  }

  async #auditWorkload(event: InvoiceWorkloadAudit): Promise<void> {
    try {
      if (this.#dependencies.recordWorkloadAccess) {
        await this.#dependencies.recordWorkloadAccess(event)
        return
      }
    } catch {
      // Withhold the result when protected audit storage is unavailable.
    }
    throw new DocumentDisclosureError('unavailable')
  }

  async #standingProofEligible(record: DocumentDisclosureRecord, operation: InvoiceWorkloadOperation) {
    const binding = record.standingBinding
    const verifier = this.#dependencies.standingInvoices
    if (!binding || !verifier) return false
    const proof = await verifier.verifyForGrant(record.source, record.entry.artifactId, record.origin ?? 'uploaded')
    if (proof.status !== 'verified' || proof.manifestVersion !== binding.manifestVersion
      || proof.acceptedFulfillmentOriginals === undefined) return false
    const parent = await this.#dependencies.repository.get(binding.ruleId)
    return parent?.standingRule?.issuerReference === proof.issuerReference && this.#activeStandingParent(parent, record, operation)
  }

  #activeStandingParent(parent: DocumentDisclosureRecord | undefined, record: DocumentDisclosureRecord, operation: InvoiceWorkloadOperation) {
    return !!parent?.standingRule && !parent.revoked && parent.entry.expiresAt > this.#now() && sameOrganization(parent.source, record.source)
      && parent.recipientReference === record.recipientReference && sameRecipient(parent.recipient, record.recipient)
      && canPerformInvoiceOperation(parent.recipient, operation)
  }

  async #readLinkedOriginal(artifactId: string, source: OrganizationScope) {
    try {
      return await this.#dependencies.linkedDocuments?.read(source, artifactId)
    } catch {
      throw new DocumentDisclosureError('unavailable')
    }
  }

  async #readOriginal(artifactId: string, source: OrganizationScope): ReturnType<ConfidentialArtifactRepository['get']> {
    try {
      const artifacts = this.#dependencies.artifactsForTenant?.(source.tenantId) ?? this.#dependencies.artifacts
      const artifact = await artifacts.get(artifactId, source.organizationReference)
      const computed = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(artifact.bytes).digest())
      if (computed === artifactId) return artifact
    } catch {
      // Storage errors and absent originals share the same external response.
    }
    throw new DocumentDisclosureError('unavailable')
  }
}

function isReference(value: unknown): value is string {
  return typeof value === 'string' && opaqueReference.test(value)
}

function requireSource(actor: WorkforceActor): OrganizationScope {
  if (!actor.active || !actor.groupReferences.length || !actor.capabilities.includes('document-disclosure:manage')
    || !isReference(actor.tenantId) || !isReference(actor.organizationReference) || !isReference(actor.employeeReference)) {
    throw new DocumentDisclosureError('forbidden')
  }
  return Object.freeze({tenantId: actor.tenantId, organizationReference: actor.organizationReference})
}

function sameOrganization(first: OrganizationScope, second: OrganizationScope): boolean {
  return first.tenantId === second.tenantId && first.organizationReference === second.organizationReference
}

function standingChildId(ruleId: string, artifactId: string): string {
  const hex = createHash('sha256').update(JSON.stringify(['antifraud.standing-invoice-grant.v1', ruleId, artifactId])).digest('hex')
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-8${hex.slice(13, 16)}-a${hex.slice(17, 20)}-${hex.slice(20, 32)}`
}
