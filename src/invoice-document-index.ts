import {createHash} from 'node:crypto'
import {SaxesParser} from 'saxes'
import {assertSha3_384EvidenceContentId, buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import type {ConfidentialArtifactRepository, WorkforceActor} from './index.js'
import type {LinkedDocumentManager, LinkedDocumentSource} from './linked-document-manager.js'

export const invoiceClassification = 'https://schema.org/Invoice'
export const invoicePdfLimit = 2 * 1024 * 1024

type Original = Awaited<ReturnType<ConfidentialArtifactRepository['get']>>
type IndexSource = LinkedDocumentSource

export type IndexedInvoice = Readonly<{
  artifactId: string
  classification: typeof invoiceClassification
  origin: 'uploaded' | 'linked'
  mediaType: 'application/pdf' | 'application/xml' | 'text/xml'
  indexedAt: string
}>

export type StoredIndexedInvoice = IndexedInvoice & Readonly<{tenantScopedUpload?: true}>

export type IndexedInvoicePage = Readonly<{entries: readonly IndexedInvoice[]; nextCursor?: string}>

const scopeReference = /^[^\s\p{Cc}]{1,256}$/u
const cursorReference = /^[A-Za-z0-9_-]{1,100}$/u
export const invoiceIndexPageSize = 25

export interface InvoiceDocumentIndexRepository {
  /** Return the existing or newly recorded entry in one atomic operation. */
  record(source: IndexSource, invoice: StoredIndexedInvoice): Promise<StoredIndexedInvoice>
  get(source: IndexSource, artifactId: string): Promise<StoredIndexedInvoice | undefined>
  list(source: IndexSource, after?: string): Promise<Readonly<{entries: readonly StoredIndexedInvoice[]; nextCursor?: string}>>
}

export class InMemoryInvoiceDocumentIndexRepository implements InvoiceDocumentIndexRepository {
  readonly #scopes = new Map<string, Map<string, StoredIndexedInvoice>>()

  async record(source: IndexSource, invoice: StoredIndexedInvoice): Promise<StoredIndexedInvoice> {
    const namespace = JSON.stringify([source.tenantId, source.organizationReference])
    const scope = this.#scopes.get(namespace) ?? new Map<string, StoredIndexedInvoice>()
    const previous = scope.get(invoice.artifactId)
    if (previous) return previous
    const entry = Object.freeze({...invoice})
    scope.set(invoice.artifactId, entry)
    this.#scopes.set(namespace, scope)
    return entry
  }

  async get(source: IndexSource, artifactId: string): Promise<StoredIndexedInvoice | undefined> {
    return this.#scopes.get(JSON.stringify([source.tenantId, source.organizationReference]))?.get(artifactId)
  }

  async list(source: IndexSource, after = '') {
    const scope = this.#scopes.get(JSON.stringify([source.tenantId, source.organizationReference]))
    if (!scope) return {entries: []}
    const keys = [...scope.keys()].filter(id => id > after).sort().slice(0, invoiceIndexPageSize + 1)
    const selected = keys.slice(0, invoiceIndexPageSize)
    const cursor = keys.length > selected.length ? selected.at(-1) : undefined
    return {entries: selected.map(id => scope.get(id)!), ...(cursor ? {nextCursor: cursor} : {})}
  }
}

export class InvoiceIndexError extends Error {
  constructor(readonly code: 'invalid' | 'forbidden' | 'unavailable' | 'conflict') {
    super({
      invalid: 'Invalid invoice index request.',
      forbidden: 'Invoice index operation is not authorized.',
      unavailable: 'The indexed invoice is unavailable.',
      conflict: 'The invoice version already has a different source.',
    }[code])
  }
}

type InvoiceIndexDependencies = Readonly<{
  repository: InvoiceDocumentIndexRepository
  artifacts: Pick<ConfidentialArtifactRepository, 'get'>
  artifactsForTenant?(tenantId: string): Pick<ConfidentialArtifactRepository, 'get'>
  linkedDocuments: Pick<LinkedDocumentManager, 'read'>
  now?: () => Date
}>

export class InvoiceDocumentIndex {
  constructor(private readonly deps: InvoiceIndexDependencies) {}

  validateUpload(actor: WorkforceActor, original: Original): void {
    requireScope(actor, 'confidential-artifact:write')
    validateInvoiceOriginal(original)
  }

  /** The upload route calls this only after the exact bytes have been committed. */
  async recordUploaded(actor: WorkforceActor, artifactId: string, mediaType: string): Promise<IndexedInvoice> {
    const source = requireScope(actor, 'confidential-artifact:write')
    requireInvoiceId(artifactId)
    return this.#record(source, artifactId, 'uploaded', requireInvoiceMediaType(mediaType))
  }

  async confirmUploaded(actor: WorkforceActor, artifactId: string, expected: Original): Promise<IndexedInvoice> {
    const source = requireScope(actor, 'confidential-artifact:write')
    requireInvoiceId(artifactId)
    const entry = await this.deps.repository.get(source, artifactId)
    if (entry?.origin !== 'uploaded' || entry.mediaType !== expected.mediaType) throw new InvoiceIndexError('unavailable')
    const original = await this.#original(source, artifactId, 'uploaded')
    if (original.mediaType !== expected.mediaType || !Buffer.from(original.bytes).equals(expected.bytes)) {
      throw new InvoiceIndexError('unavailable')
    }
    return publicInvoice(entry)
  }

  async recordLinked(actor: WorkforceActor, artifactId: string, beforeRecord?: () => Promise<void>): Promise<IndexedInvoice> {
    const source = requireScope(actor, 'linked-document:register')
    requireInvoiceId(artifactId)
    const original = await this.#original(source, artifactId, 'linked')
    const mediaType = validateInvoiceOriginal(original)
    await beforeRecord?.()
    return this.#record(source, artifactId, 'linked', mediaType)
  }

  async confirmLinked(actor: WorkforceActor, artifactId: string, mediaType: string): Promise<IndexedInvoice> {
    const source = requireScope(actor, 'linked-document:register')
    requireInvoiceId(artifactId)
    const entry = await this.deps.repository.get(source, artifactId)
    if (entry?.origin !== 'linked' || entry.mediaType !== mediaType) throw new InvoiceIndexError('unavailable')
    return publicInvoice(entry)
  }

  async list(actor: WorkforceActor, after?: string, refreshActor: () => Promise<WorkforceActor> = async () => actor): Promise<IndexedInvoicePage> {
    const source = requireScope(actor, 'confidential-artifact:read')
    if (after !== undefined && !cursorReference.test(after)) throw new InvoiceIndexError('invalid')
    const page = await this.deps.repository.list(source, after)
    requireScope(await refreshActor(), 'confidential-artifact:read')
    return {...page, entries: page.entries.map(publicInvoice)}
  }

  async contains(actor: WorkforceActor, artifactId: string): Promise<boolean> {
    return !!await this.#findEntry(actor, artifactId)
  }

  #findEntry(actor: WorkforceActor, artifactId: string) {
    const source = requireScope(actor, 'confidential-artifact:read')
    requireInvoiceId(artifactId)
    return this.deps.repository.get(source, artifactId)
  }

  async exactEntry(actor: WorkforceActor, artifactId: string): Promise<IndexedInvoice> {
    const entry = await this.#findEntry(actor, artifactId)
    if (!entry) throw new InvoiceIndexError('unavailable')
    return publicInvoice(entry)
  }

  async read(actor: WorkforceActor, artifactId: string, refreshActor: () => Promise<WorkforceActor> = async () => actor): Promise<Original> {
    const entry = await this.exactEntry(actor, artifactId)
    const source: IndexSource = {tenantId: actor.tenantId, organizationReference: actor.organizationReference}
    const original = await this.#original(source, artifactId, entry.origin)
    if (original.mediaType !== entry.mediaType) throw new InvoiceIndexError('unavailable')
    requireScope(await refreshActor(), 'confidential-artifact:read')
    return original
  }

  async #record(source: IndexSource, artifactId: string, origin: IndexedInvoice['origin'], mediaType: IndexedInvoice['mediaType']) {
    const entry = await this.deps.repository.record(source, Object.freeze({
      classification: invoiceClassification, artifactId, origin, mediaType,
      indexedAt: (this.deps.now?.() ?? new Date()).toISOString(),
      ...(origin === 'uploaded' && this.deps.artifactsForTenant ? {tenantScopedUpload: true as const} : {}),
    }))
    if (entry.origin !== origin || entry.mediaType !== mediaType) throw new InvoiceIndexError('conflict')
    return publicInvoice(entry)
  }

  async #original(source: IndexSource, artifactId: string, origin: IndexedInvoice['origin']): Promise<Original> {
    try {
      const artifacts = this.deps.artifactsForTenant?.(source.tenantId) ?? this.deps.artifacts
      const original = origin === 'linked'
        ? await this.deps.linkedDocuments.read(source, artifactId)
        : await artifacts.get(artifactId, source.organizationReference)
      if (original && buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(original.bytes).digest()) === artifactId) {
        return original
      }
    } catch {
      // An inaccessible original and a version mismatch have the same external result.
    }
    throw new InvoiceIndexError('unavailable')
  }
}

function publicInvoice({tenantScopedUpload: _scope, ...invoice}: StoredIndexedInvoice): IndexedInvoice {
  return invoice
}

function requireScope(actor: WorkforceActor, capability: string): IndexSource {
  if (!actor.active || !actor.groupReferences.length || !actor.capabilities.includes(capability)
    || !scopeReference.test(actor.tenantId) || !scopeReference.test(actor.organizationReference)) {
    throw new InvoiceIndexError('forbidden')
  }
  return {tenantId: actor.tenantId, organizationReference: actor.organizationReference}
}

function requireInvoiceId(artifactId: string): void {
  if (typeof artifactId !== 'string' || artifactId.length > 80) throw new InvoiceIndexError('invalid')
  try {
    assertSha3_384EvidenceContentId(artifactId)
  } catch {
    throw new InvoiceIndexError('invalid')
  }
}

function requireInvoiceMediaType(mediaType: string): IndexedInvoice['mediaType'] {
  if (mediaType !== 'application/pdf' && mediaType !== 'application/xml' && mediaType !== 'text/xml') {
    throw new InvoiceIndexError('invalid')
  }
  return mediaType
}

export function validateInvoiceOriginal(original: Original): IndexedInvoice['mediaType'] {
  const mediaType = requireInvoiceMediaType(original.mediaType)
  const isPdf = mediaType === 'application/pdf'
  const extension = isPdf ? '.pdf' : '.xml'
  if (!original.fileName.toLowerCase().endsWith(extension)) throw new InvoiceIndexError('invalid')
  if (isPdf) {
    if (!Buffer.from(original.bytes.subarray(0, 5)).equals(Buffer.from('%PDF-'))) {
      throw new InvoiceIndexError('invalid')
    }
    return mediaType
  }
  try {
    const parser = new SaxesParser({xmlns: true})
    let depth = 0
    parser.on('doctype', () => { throw new InvoiceIndexError('invalid') })
    parser.on('xmldecl', declaration => {
      if (declaration.version !== '1.0' || (declaration.encoding && declaration.encoding.toUpperCase() !== 'UTF-8')) {
        throw new InvoiceIndexError('invalid')
      }
    })
    parser.on('opentag', () => {
      if (++depth > 48) throw new InvoiceIndexError('invalid')
    })
    parser.on('closetag', () => { depth-- })
    parser.write(new TextDecoder('utf-8', {fatal: true}).decode(original.bytes)).close()
  } catch {
    throw new InvoiceIndexError('invalid')
  }
  return mediaType
}
