import type {AdmitDocumentUpload} from './document-upload-quota.js'
import {createHash} from 'node:crypto'
import {isDeepStrictEqual} from 'node:util'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import type {ConfidentialArtifactRepository, WorkforceActor} from './index.js'
import type {LinkedDocumentManager, LinkedDocumentSource} from './linked-document-manager.js'
import {invoiceClassification} from './invoice-document-index.js'

export type DocumentSection = Readonly<{
  id: string
  label?: string
  classifications: readonly Readonly<{id: string; label?: string; mediaTypes: readonly string[]}>[]
  read: boolean
  write: boolean
}>

type SectionScope = LinkedDocumentSource & Readonly<{section: string}>
type DocumentReference = Readonly<{documentReference: string; classification: string}>
type Original = Awaited<ReturnType<ConfidentialArtifactRepository['get']>>
type Upload = Original & DocumentReference & Readonly<{artifactId: string}>
type Link = DocumentReference & Readonly<{providerReference: string; providerDocumentReference: string}>
export type IndexedSectionDocument = DocumentReference & Readonly<{
  entryId: string
  artifactId: string
  origin: 'uploaded' | 'linked'
  mediaType: string
  indexedAt: string
}>
export type SectionDocumentPage = Readonly<{entries: readonly IndexedSectionDocument[]; nextCursor?: string}>
export interface SectionDocumentIndexRepository {
  record(scope: SectionScope, entry: IndexedSectionDocument): Promise<IndexedSectionDocument>
  get(scope: SectionScope, entryId: string): Promise<IndexedSectionDocument | undefined>
  list(scope: SectionScope, after?: string): Promise<SectionDocumentPage>
}

export class SectionDocumentError extends Error {
  constructor(readonly code: 'invalid' | 'forbidden' | 'unavailable' | 'conflict') {
    super({
      invalid: 'Invalid document section request.',
      forbidden: 'Document section operation is not authorized.',
      unavailable: 'The indexed document is unavailable.',
      conflict: 'The document version already has a different classification or source.',
    }[code])
  }
}

export type SectionIndexDependencies = Readonly<{
  repository: SectionDocumentIndexRepository
  linkedDocuments: Pick<LinkedDocumentManager, 'read' | 'registerInSection' | 'previewInSection' | 'confirmInSection'>
  artifactsForTenant(tenantId: string): ConfidentialArtifactRepository
  admitDocumentUpload?: AdmitDocumentUpload
  resolvePolicy(actor: WorkforceActor): Promise<readonly DocumentSection[]>
  now?: () => Date
}>

export const sectionIndexPageSize = 25

const referenceShape = /^[^\s\p{Cc}]{1,256}$/u
const sectionShape = /^[a-z][a-z0-9-]{0,63}$/u
const entryShape = /^[0-9a-f]{64}$/u
const safeFileName = /^[A-Za-z0-9_(). -]{1,160}$/u

export class SectionDocumentIndex {
  constructor(private readonly deps: SectionIndexDependencies) {}

  async catalog(actor: WorkforceActor, refreshActor?: () => Promise<WorkforceActor>): Promise<readonly DocumentSection[]> {
    const read = authorized(actor, 'read')
    const write = authorized(actor, 'write')
    if (!read && !write) throw new SectionDocumentError('forbidden')
    const groups = new Set(actor.groupReferences)
    const capabilities = new Set(actor.capabilities)
    const sections = await this.deps.resolvePolicy(actor)
    if (refreshActor) {
      const current = await refreshActor()
      if (!current.active || !isDeepStrictEqual(groups, new Set(current.groupReferences))
        || !isDeepStrictEqual(capabilities, new Set(current.capabilities))) throw new SectionDocumentError('unavailable')
    }
    return sections.map(section => ({
      id: section.id,
      ...(section.label === undefined ? {} : {label: section.label}),
      classifications: section.classifications.filter(type => type.id !== invoiceClassification),
      read: read && section.read, write: write && section.write,
    })).filter(section => sectionShape.test(section.id) && section.classifications.length && (section.read || section.write))
  }

  async upload(actor: WorkforceActor, section: string, request: Upload,
    refreshActor: () => Promise<WorkforceActor> = async () => actor): Promise<IndexedSectionDocument> {
    const policy = await this.#policy(await refreshActor(), section, 'write')
    const allowed = requireClassification(policy, request)
    if (!allowed.mediaTypes.includes(request.mediaType) || !safeFileName.test(request.fileName) || !request.fileName.trim()
      || !(request.bytes instanceof Uint8Array) || !request.bytes.byteLength || contentId(request.bytes) !== request.artifactId) {
      throw new SectionDocumentError('invalid')
    }
    await this.deps.admitDocumentUpload?.(actor, 'section', request)
    await this.#confirmFiling(await refreshActor(), section, request, 'uploaded')
    await this.deps.artifactsForTenant(actor.tenantId).put({
      artifactId: request.artifactId, organizationReference: actor.organizationReference,
      fileName: request.fileName, mediaType: request.mediaType, bytes: request.bytes, retryExact: true,
    })
    return this.#publish(actor, section, request, request, 'uploaded', refreshActor)
  }

  async readFiledUpload(section: string, request: Upload, refreshActor: () => Promise<WorkforceActor>) {
    const current = await refreshActor()
    const allowed = requireClassification(await this.#policy(current, section, 'write'), request)
    const source = scope(current, section)
    const entry = await this.deps.repository.get(source, indexedEntryId(request.documentReference, request.artifactId))
    if (!entry || entry.origin !== 'uploaded' || entry.artifactId !== request.artifactId
      || entry.documentReference !== request.documentReference || entry.classification !== request.classification
      || entry.mediaType !== request.mediaType || !allowed.mediaTypes.includes(entry.mediaType)) {
      throw new SectionDocumentError('unavailable')
    }
    const original = await this.deps.artifactsForTenant(source.tenantId).get(entry.artifactId, source.organizationReference)
      .catch(() => undefined)
    if (!original || original.mediaType !== entry.mediaType || contentId(original.bytes) !== entry.artifactId) throw new SectionDocumentError('unavailable')
    await this.#confirmFiling(await refreshActor(), section, entry, 'uploaded')
    return entry
  }

  async link(actor: WorkforceActor, section: string, request: Link,
    refreshActor: () => Promise<WorkforceActor> = async () => actor, expectedArtifactId?: string): Promise<IndexedSectionDocument> {
    const current = await refreshActor()
    const policy = await this.#policy(current, section, 'write')
    const allowed = requireClassification(policy, request)
    const original = await this.deps.linkedDocuments.registerInSection(current, {
      providerReference: request.providerReference, documentReference: request.providerDocumentReference,
    }, section, async receipt => {
      if (!allowed.mediaTypes.includes(receipt.mediaType)) throw new SectionDocumentError('invalid')
      await this.#confirmFiling(await refreshActor(), section, {...request, mediaType: receipt.mediaType}, 'linked')
    }, expectedArtifactId)
    return this.#publish(actor, section, request, original, 'linked', refreshActor)
  }

  async previewLink(section: string, request: Link, refreshActor: () => Promise<WorkforceActor>) {
    const current = await refreshActor()
    const allowed = requireClassification(await this.#policy(current, section, 'write'), request)
    const preview = await this.deps.linkedDocuments.previewInSection(current, {
      providerReference: request.providerReference, documentReference: request.providerDocumentReference,
    }, section)
    if (!allowed.mediaTypes.includes(preview.mediaType)) throw new SectionDocumentError('invalid')
    await this.#confirmFiling(await refreshActor(), section, {...request, mediaType: preview.mediaType}, 'linked')
    return preview
  }

  async readFiledLink(section: string, request: Link, artifactId: string, refreshActor: () => Promise<WorkforceActor>) {
    const current = await refreshActor()
    const allowed = requireClassification(await this.#policy(current, section, 'write'), request)
    const entry = await this.deps.repository.get(scope(current, section), indexedEntryId(request.documentReference, artifactId))
    if (!entry || entry.origin !== 'linked' || entry.artifactId !== artifactId || entry.documentReference !== request.documentReference
      || entry.classification !== request.classification || !allowed.mediaTypes.includes(entry.mediaType)) {
      throw new SectionDocumentError('unavailable')
    }
    const binding = await this.deps.linkedDocuments.confirmInSection(current, {
      providerReference: request.providerReference, documentReference: request.providerDocumentReference,
    }, section, artifactId)
    if (binding.mediaType !== entry.mediaType) throw new SectionDocumentError('unavailable')
    await this.#confirmFiling(await refreshActor(), section, entry, 'linked')
    return entry
  }

  async list(actor: WorkforceActor, section: string, after?: string,
    refreshActor: () => Promise<WorkforceActor> = async () => actor): Promise<SectionDocumentPage> {
    const policy = await this.#policy(actor, section, 'read')
    if (after !== undefined && !entryShape.test(after)) throw new SectionDocumentError('invalid')
    const page = await this.deps.repository.list(scope(actor, section), after)
    const currentPolicy = await this.#policy(await refreshActor(), section, 'read')
    return {...page, entries: page.entries.filter(entry => permits(policy, entry) && permits(currentPolicy, entry))}
  }

  async read(actor: WorkforceActor, section: string, entryId: string, expectedArtifactId?: string): Promise<Original> {
    const entry = await this.exactEntry(actor, section, entryId)
    if (expectedArtifactId !== undefined && entry.artifactId !== expectedArtifactId) throw new SectionDocumentError('unavailable')
    const source = scope(actor, section)
    let original: Original | undefined
    try {
      original = entry.origin === 'linked'
        ? await this.deps.linkedDocuments.read({tenantId: source.tenantId, organizationReference: source.organizationReference}, entry.artifactId, section)
        : await this.deps.artifactsForTenant(source.tenantId).get(entry.artifactId, source.organizationReference)
    } catch {
      throw new SectionDocumentError('unavailable')
    }
    if (!original || original.mediaType !== entry.mediaType || contentId(original.bytes) !== entry.artifactId) {
      throw new SectionDocumentError('unavailable')
    }
    if (!permits(await this.#policy(actor, section, 'read'), entry)) throw new SectionDocumentError('unavailable')
    return original
  }

  async exactEntry(actor: WorkforceActor, section: string, entryId: string): Promise<IndexedSectionDocument> {
    const policy = await this.#policy(actor, section, 'read')
    if (!entryShape.test(entryId)) throw new SectionDocumentError('invalid')
    const entry = await this.deps.repository.get(scope(actor, section), entryId)
    if (!entry || !permits(policy, entry)) throw new SectionDocumentError('unavailable')
    return entry
  }

  async #policy(actor: WorkforceActor, section: string, action: 'read' | 'write'): Promise<DocumentSection> {
    if (!authorized(actor, action)) throw new SectionDocumentError('forbidden')
    const policies = (await this.catalog(actor)).filter(policy => policy.id === section)
    const [policy] = policies
    if (policies.length !== 1 || !policy?.[action]) throw new SectionDocumentError('unavailable')
    return policy
  }

  async #confirmFiling(actor: WorkforceActor, section: string,
    file: Pick<IndexedSectionDocument, 'classification' | 'mediaType'>, origin: IndexedSectionDocument['origin']): Promise<void> {
    if (origin === 'linked' && !actor.capabilities.includes('linked-document:register')) {
      throw new SectionDocumentError('unavailable')
    }
    if (!permits(await this.#policy(actor, section, 'write'), file)) throw new SectionDocumentError('unavailable')
  }

  async #publish(actor: WorkforceActor, section: string, reference: DocumentReference,
    original: Readonly<{artifactId: string; mediaType: string}>, origin: IndexedSectionDocument['origin'],
    refreshActor: () => Promise<WorkforceActor>): Promise<IndexedSectionDocument> {
    const filing = {...reference, mediaType: original.mediaType}
    await this.#confirmFiling(await refreshActor(), section, filing, origin)
    const entryId = indexedEntryId(reference.documentReference, original.artifactId)
    const entry = await this.deps.repository.record(scope(actor, section), Object.freeze({
      entryId, documentReference: reference.documentReference, classification: reference.classification,
      artifactId: original.artifactId, mediaType: original.mediaType, origin,
      indexedAt: (this.deps.now?.() ?? new Date()).toISOString(),
    }))
    await this.#confirmFiling(await refreshActor(), section, filing, origin)
    if (entry.origin !== origin || entry.classification !== reference.classification || entry.mediaType !== original.mediaType) {
      throw new SectionDocumentError('conflict')
    }
    return entry
  }
}

function indexedEntryId(documentReference: string, artifactId: string): string {
  return createHash('sha256').update(JSON.stringify([documentReference, artifactId])).digest('hex')
}

function contentId(bytes: Uint8Array): string {
  return buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
}

function scope(actor: WorkforceActor, section: string): SectionScope {
  return {tenantId: actor.tenantId, organizationReference: actor.organizationReference, section}
}

function authorized(actor: WorkforceActor, action: 'read' | 'write'): boolean {
  return actor.active && !!actor.groupReferences.length && actor.capabilities.includes('document-section:' + action)
    && referenceShape.test(actor.tenantId) && referenceShape.test(actor.organizationReference)
}

function permits(policy: DocumentSection, entry: Pick<IndexedSectionDocument, 'classification' | 'mediaType'>): boolean {
  const allowed = policy.classifications.filter(type => type.id === entry.classification)
  return allowed.length === 1 && allowed[0].mediaTypes.includes(entry.mediaType)
}

function requireClassification(policy: DocumentSection, input: DocumentReference): DocumentSection['classifications'][number] {
  const types = policy.classifications.filter(type => type.id === input.classification)
  const [type] = types
  if (types.length !== 1 || !type || typeof input.documentReference !== 'string' || !referenceShape.test(input.documentReference)) {
    throw new SectionDocumentError('invalid')
  }
  return type
}

export class InMemorySectionDocumentIndexRepository implements SectionDocumentIndexRepository {
  readonly #rows = new Map<string, Map<string, IndexedSectionDocument>>()

  async record(scope: SectionScope, entry: IndexedSectionDocument): Promise<IndexedSectionDocument> {
    const key = this.#key(scope)
    const rows = this.#rows.get(key) ?? new Map<string, IndexedSectionDocument>()
    const existing = rows.get(entry.entryId)
    if (existing) return existing
    rows.set(entry.entryId, Object.freeze({...entry}))
    this.#rows.set(key, rows)
    return rows.get(entry.entryId)!
  }

  async get(scope: SectionScope, entryId: string): Promise<IndexedSectionDocument | undefined> {
    return this.#rows.get(this.#key(scope))?.get(entryId)
  }

  async list(scope: SectionScope, after = ''): Promise<SectionDocumentPage> {
    const rows = this.#rows.get(this.#key(scope))
    if (!rows) return {entries: []}
    const keys = [...rows.keys()].filter(key => key > after).sort().slice(0, sectionIndexPageSize + 1)
    const page = keys.slice(0, sectionIndexPageSize)
    return {entries: page.map(id => rows.get(id)!),
      ...(keys.length > page.length ? {nextCursor: page.at(-1)} : {})}
  }

  #key(scope: SectionScope): string {
    return JSON.stringify([scope.tenantId, scope.organizationReference, scope.section])
  }
}
