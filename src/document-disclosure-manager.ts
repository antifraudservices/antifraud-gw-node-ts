import type {InvoiceProofReceipt, InvoiceProofVerification} from './invoice-proof-verification.js'
import {createHash, randomUUID} from 'node:crypto'
import {
  assertSha3_384EvidenceContentId,
  buildSha3_384EvidenceContentIdFromDigest,
} from 'antifraud-data-utils-ts'
import type {ConfidentialArtifactRepository, WorkforceActor} from './index.js'
import type {LinkedDocumentManager} from './linked-document-manager.js'

type OrganizationScope = Readonly<{
  tenantId: string
  organizationReference: string
}>

export type DocumentDisclosureRecipient = OrganizationScope & Readonly<{
  employeeReference: string
  assignmentReference: string
  roleReference: string
  installationReference: string
}>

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
}>

export const invoiceDisclosurePageSize = 25
const invoiceDisclosureMaxLifetimeMs = 30 * 24 * 60 * 60 * 1000

export type ManagedInvoiceDisclosure = DocumentDisclosureEntry & Readonly<{recipientReference: string}>
type InvoiceDisclosurePage = Readonly<{records: readonly DocumentDisclosureRecord[]; nextCursor?: string}>

export interface DocumentDisclosureRepository {
  create(record: DocumentDisclosureRecord): Promise<void>
  get(id: string): Promise<DocumentDisclosureRecord | undefined>
  listForInstallation(tenantId: string, installationReference: string): Promise<readonly DocumentDisclosureRecord[]>
  listForInvoice(source: OrganizationScope, artifactId: string, after?: string): Promise<InvoiceDisclosurePage>
  /** Atomically mark the record revoked only for the given source. Repeated revocation succeeds. */
  revoke(id: string, source: OrganizationScope): Promise<boolean>
}

export class InMemoryDocumentDisclosureRepository implements DocumentDisclosureRepository {
  readonly #records = new Map<string, DocumentDisclosureRecord>()

  async create(record: DocumentDisclosureRecord): Promise<void> {
    if (this.#records.has(record.entry.id)) throw new Error('Document disclosure already exists.')
    this.#records.set(record.entry.id, record)
  }

  async get(id: string): Promise<DocumentDisclosureRecord | undefined> {
    return this.#records.get(id)
  }

  async listForInstallation(tenantId: string, installationReference: string): Promise<readonly DocumentDisclosureRecord[]> {
    return [...this.#records.values()].filter(record =>
      !record.revoked && record.recipient.tenantId === tenantId &&
      record.recipient.installationReference === installationReference,
    )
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
  linkedDocuments?: Pick<LinkedDocumentManager, 'read'>
  /** Resolve the current verified organization, workforce assignment and approved installation. */
  resolveRecipient(reference: string): Promise<DocumentDisclosureRecipient | undefined>
  now?: () => number
}>

const opaqueReference = /^[^\s\p{Cc}]{1,256}$/u
const identifier = /^[a-f0-9-]{36}$/u
type ReauthenticateRecipient = () => Promise<DocumentDisclosureRecipient | undefined>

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

  create(actor: WorkforceActor, command: CreateDocumentDisclosure): Promise<DocumentDisclosureEntry> {
    return this.#create(actor, command)
  }

  createForInvoice(
    actor: WorkforceActor,
    command: CreateDocumentDisclosure,
    origin: 'uploaded' | 'linked',
  ): Promise<DocumentDisclosureEntry> {
    return this.#create(actor, command, origin)
  }

  async #create(
    actor: WorkforceActor,
    command: CreateDocumentDisclosure,
    indexedOrigin?: 'uploaded' | 'linked',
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

    const recipient = await this.#dependencies.resolveRecipient(recipientReference)
    if (!recipient) throw new DocumentDisclosureError('unavailable')
    const linkedOriginal = indexedOrigin === 'uploaded' ? undefined : await this.#readLinkedOriginal(artifactId, source)
    if (!linkedOriginal) {
      if (indexedOrigin === 'linked') throw new DocumentDisclosureError('unavailable')
      await this.#readOriginal(artifactId, source)
    }
    if (expiresAt <= this.#now()) throw new DocumentDisclosureError('unavailable')
    const entry = Object.freeze({
      id: randomUUID(),
      artifactId,
      sourceOrganizationReference: source.organizationReference,
      expiresAt,
    })
    await this.#dependencies.repository.create(Object.freeze({
      entry, source, recipientReference, recipient: Object.freeze({...recipient}), revoked: false,
      ...(linkedOriginal ? {origin: 'linked' as const} : {}),
      ...(indexedOrigin ? {indexedInvoice: true as const} : {}),
    }))
    return entry
  }

  async list(
    principal: DocumentDisclosureRecipient,
    reauthenticate?: ReauthenticateRecipient,
  ): Promise<readonly DocumentDisclosureEntry[]> {
    const records = await this.#dependencies.repository.listForInstallation(principal.tenantId, principal.installationReference)
    const entries: DocumentDisclosureEntry[] = []
    for (const record of records) {
      const current = await this.#activeRecord(record.entry.id, principal, record)
      if (current) entries.push(current.entry)
    }
    await this.#requireSession(principal, reauthenticate)
    return entries
  }

  async read(
    principal: DocumentDisclosureRecipient,
    id: string,
    reauthenticate?: ReauthenticateRecipient,
  ): ReturnType<ConfidentialArtifactRepository['get']> {
    return this.#withActiveRecord(principal, id, reauthenticate, async record => {
      const original = record.origin === 'linked'
        ? await this.#readLinkedOriginal(record.entry.artifactId, record.source)
        : await this.#readOriginal(record.entry.artifactId, record.source)
      if (!original) throw new DocumentDisclosureError('unavailable')
      return original
    })
  }

  async checkInvoiceProof(
    principal: DocumentDisclosureRecipient,
    id: string,
    reauthenticate: ReauthenticateRecipient,
    verifier?: Pick<InvoiceProofVerification, 'checkForGrant'>,
  ): Promise<InvoiceProofReceipt> {
    return this.#withActiveRecord(principal, id, reauthenticate, async record => {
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
    action: (record: DocumentDisclosureRecord) => Promise<T>,
  ): Promise<T> {
    const record = await this.#activeRecord(id, principal)
    if (!record) throw new DocumentDisclosureError('unavailable')
    const result = await action(record)
    await this.#requireSession(principal, reauthenticate)
    if (!await this.#activeRecord(id, principal, record)) throw new DocumentDisclosureError('unavailable')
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

  async revokeForInvoice(actor: WorkforceActor, artifactId: string, id: string): Promise<void> {
    const source = requireSource(actor)
    const record = identifier.test(id) ? await this.#dependencies.repository.get(id) : undefined
    if (!record?.indexedInvoice || record.entry.artifactId !== artifactId || !sameOrganization(record.source, source)
      || !await this.#dependencies.repository.revoke(id, source)) {
      throw new DocumentDisclosureError('unavailable')
    }
  }

  async revoke(actor: WorkforceActor, id: string): Promise<void> {
    const source = requireSource(actor)
    if (!identifier.test(id) || !await this.#dependencies.repository.revoke(id, source)) {
      throw new DocumentDisclosureError('unavailable')
    }
  }

  async #requireSession(principal: DocumentDisclosureRecipient, reauthenticate?: ReauthenticateRecipient): Promise<void> {
    if (!reauthenticate) return
    const current = await reauthenticate()
    if (!current || !sameRecipient(current, principal)) throw new DocumentDisclosureError('unavailable')
  }

  async #activeRecord(
    id: string,
    principal: DocumentDisclosureRecipient,
    known?: DocumentDisclosureRecord,
  ): Promise<DocumentDisclosureRecord | undefined> {
    if (!identifier.test(id)) return undefined
    const record = known ?? await this.#dependencies.repository.get(id)
    if (!record || record.revoked || !sameRecipient(record.recipient, principal)) return undefined
    const live = await this.#dependencies.resolveRecipient(record.recipientReference)
    if (!live || !sameRecipient(live, principal)) return undefined
    const current = await this.#dependencies.repository.get(id)
    if (!current || current.revoked || current.entry.expiresAt <= this.#now()) return undefined
    return current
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
      const artifact = await this.#dependencies.artifacts.get(artifactId, source.organizationReference)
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

function sameRecipient(first: DocumentDisclosureRecipient, second: DocumentDisclosureRecipient): boolean {
  return sameOrganization(first, second) && first.employeeReference === second.employeeReference
    && first.assignmentReference === second.assignmentReference && first.roleReference === second.roleReference
    && first.installationReference === second.installationReference
}
