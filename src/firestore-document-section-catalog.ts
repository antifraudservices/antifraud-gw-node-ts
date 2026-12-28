import {randomUUID} from 'node:crypto'
import {isDeepStrictEqual} from 'node:util'
import type {Firestore} from '@google-cloud/firestore'
import type {WorkforceActor} from './index.js'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import {invoiceClassification} from './invoice-document-index.js'
import {SectionDocumentError, type DocumentSection} from './section-document-index.js'

type CatalogScope = Readonly<Pick<WorkforceActor, 'tenantId' | 'organizationReference'>>
type CatalogClassification = DocumentSection['classifications'][number]
type CatalogSection = Readonly<{
  id: string
  label: string
  classifications: readonly CatalogClassification[]
  readGroups: readonly string[]
  writeGroups: readonly string[]
}>

export type DocumentSectionCatalogRevision = Readonly<{
  revision: string
  sourceReference: string
  sections: readonly CatalogSection[]
}>

type CatalogReader = {
  get(scope: CatalogScope, revision: string): Promise<DocumentSectionCatalogRevision | undefined>
}

const reference = /^[^\s\p{Cc}]{1,256}$/u
const sectionId = /^[a-z][a-z0-9-]{0,63}$/u
const mediaType = /^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*$/u
const label = /^(?!\s*$)[^\p{Cc}]{1,180}$/u
const catalogLimitBytes = 64 * 1024

/** The trusted source module writes reviewed revisions and independently selects the active one. */
export function createFirestoreDocumentSectionCatalog(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>, prefix: string, keys: ProtectedDocumentIndexKeys,
) {
  const protectedIndex = createFirestoreProtectedDocumentIndex<CatalogScope, DocumentSectionCatalogRevision>(
    firestore, prefix, keys, {
      collection: 'document_section_catalog', domain: 'antifraud.document-section-catalog.v1',
      scope: owner => [owner.tenantId, owner.organizationReference],
      entryId: entry => entry.revision,
      pageSize: 1,
      invalidCursor: () => new SectionDocumentError('invalid'),
    },
  )
  return {
    get: protectedIndex.get,
    async record(owner: CatalogScope, candidate: DocumentSectionCatalogRevision): Promise<DocumentSectionCatalogRevision> {
      if (!matches(reference, owner.tenantId) || !matches(reference, owner.organizationReference)) {
        throw new SectionDocumentError('invalid')
      }
      const catalog = projectCatalog(candidate)
      const existing = await protectedIndex.record(owner, catalog)
      if (!isDeepStrictEqual(existing, catalog)) throw new SectionDocumentError('conflict')
      return existing
    },
  }
}

export type DocumentSectionCatalogApprovalChange = Readonly<{
  scope: CatalogScope
  expectedRevision: string | null
  catalogRevision: string | null
  decisionReference: string
}>

type CatalogApproval = Readonly<{
  revision: string
  decision: Omit<DocumentSectionCatalogApprovalChange, 'scope'>
}>

/** Only the trusted source changes the active catalog. Section readers see the current approved revision. */
export function createFirestoreDocumentSectionCatalogApprovals(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>, prefix: string, keys: ProtectedDocumentIndexKeys,
  authority: Readonly<{
    catalog: CatalogReader
    authorizeChange(command: DocumentSectionCatalogApprovalChange): Promise<boolean>
    isApprovalCurrent(command: DocumentSectionCatalogApprovalChange): Promise<boolean>
  }>,
) {
  const entryId = 'selection'
  const index = createFirestoreProtectedDocumentIndex<CatalogScope, CatalogApproval>(firestore, prefix, keys, {
    collection: 'document_section_catalog_approvals', domain: 'antifraud.document-section-catalog-approval.v1',
    scope: owner => [owner.tenantId, owner.organizationReference],
    entryId: () => entryId,
    pageSize: 1,
    invalidCursor: () => new SectionDocumentError('invalid'),
  })

  function validateScope(scope: CatalogScope): CatalogScope | undefined {
    if (!matches(reference, scope?.tenantId) || !matches(reference, scope.organizationReference)) return undefined
    return {tenantId: scope.tenantId, organizationReference: scope.organizationReference}
  }

  return {
    async readRevision(scope: CatalogScope): Promise<string | undefined> {
      const owner = validateScope(scope)
      return owner ? (await index.get(owner, entryId))?.revision : undefined
    },

    async resolveApprovedRevision(scope: CatalogScope): Promise<string | undefined> {
      const owner = validateScope(scope)
      if (!owner) return undefined
      const stored = await index.get(owner, entryId)
      if (!stored || stored.decision.catalogRevision === null
        || !await authority.isApprovalCurrent({...stored.decision, scope: {...owner}})) return undefined
      return (await index.get(owner, entryId))?.revision === stored.revision ? stored.decision.catalogRevision : undefined
    },

    async change(command: DocumentSectionCatalogApprovalChange): Promise<string | undefined> {
      const scope = validateScope(command.scope)
      const {expectedRevision, catalogRevision, decisionReference} = command
      if (!scope || !matches(reference, decisionReference)
        || (expectedRevision === null ? catalogRevision === null : !matches(reference, expectedRevision))
        || (catalogRevision !== null && !matches(reference, catalogRevision))) throw new SectionDocumentError('invalid')

      const decision = {expectedRevision, catalogRevision, decisionReference}
      const approvedCommand = {...decision, scope: {...scope}}
      if (!await authority.authorizeChange(approvedCommand)) return undefined
      const current = await index.get(scope, entryId)
      if (current && isDeepStrictEqual(current.decision, decision)) return current.revision
      if ((current?.revision ?? null) !== expectedRevision) return undefined
      if (catalogRevision !== null && ((await authority.catalog.get(scope, catalogRevision))?.revision !== catalogRevision
        || !await authority.isApprovalCurrent(approvedCommand))) return undefined

      const next = {revision: randomUUID(), decision}
      if (await index.replaceIf(scope, next, row => (row?.revision ?? null) === expectedRevision)) return next.revision
      const winner = await index.get(scope, entryId)
      return winner && isDeepStrictEqual(winner.decision, decision) ? winner.revision : undefined
    },
  }
}

export function createDocumentSectionPolicyResolver(
  catalog: CatalogReader, resolveApprovedRevision: (scope: CatalogScope) => Promise<string | undefined>,
): (actor: WorkforceActor) => Promise<readonly DocumentSection[]> {
  return async actor => {
    if (!actor.active || !actor.groupReferences.length || !matches(reference, actor.tenantId)
      || !matches(reference, actor.organizationReference)) return []
    const scope = {tenantId: actor.tenantId, organizationReference: actor.organizationReference}
    const revision = await resolveApprovedRevision(scope)
    if (!matches(reference, revision)) return []
    const approved = await catalog.get(scope, revision)
    if (!approved || approved.revision !== revision || await resolveApprovedRevision(scope) !== revision) return []
    const groups = new Set(actor.groupReferences)
    return approved.sections.map(section => ({
      id: section.id,
      label: section.label,
      classifications: section.classifications,
      read: section.readGroups.some(group => groups.has(group)),
      write: section.writeGroups.some(group => groups.has(group)),
    })).filter(section => section.read || section.write)
  }
}

function projectCatalog(candidate: DocumentSectionCatalogRevision): DocumentSectionCatalogRevision {
  if (!candidate || typeof candidate !== 'object') throw new SectionDocumentError('invalid')
  const {revision, sourceReference, sections} = candidate
  if (!matches(reference, revision) || !matches(reference, sourceReference) || !Array.isArray(sections)
    || !unique(sections.map(section => section?.id))) throw new SectionDocumentError('invalid')
  const projected = {revision, sourceReference, sections: sections.map(projectSection)}
  if (Buffer.byteLength(JSON.stringify(projected)) > catalogLimitBytes) throw new SectionDocumentError('invalid')
  return projected
}

function projectSection(input: CatalogSection): CatalogSection {
  if (!input || typeof input !== 'object') throw new SectionDocumentError('invalid')
  const {id, label: name, classifications, readGroups, writeGroups} = input
  if (!matches(sectionId, id) || !matches(label, name) || !Array.isArray(classifications) || !classifications.length
    || !unique(classifications.map(classification => classification?.id)) || !validList(readGroups, reference)
    || !validList(writeGroups, reference)) throw new SectionDocumentError('invalid')
  return {id, label: name, classifications: classifications.map(projectClassification),
    readGroups: [...readGroups], writeGroups: [...writeGroups]}
}

function projectClassification(input: CatalogClassification): CatalogClassification {
  if (!input || typeof input !== 'object') throw new SectionDocumentError('invalid')
  const {id, label: name, mediaTypes} = input
  if (!matches(reference, id) || id === invoiceClassification || (name !== undefined && !matches(label, name))
    || !validList(mediaTypes, mediaType) || !mediaTypes.length) throw new SectionDocumentError('invalid')
  return {id, mediaTypes: [...mediaTypes], ...(name === undefined ? {} : {label: name})}
}

function matches(pattern: RegExp, value: unknown): value is string {
  return typeof value === 'string' && pattern.test(value)
}

function unique(values: unknown[]): boolean {
  return new Set(values).size === values.length
}

function validList(values: unknown, pattern: RegExp): values is readonly string[] {
  return Array.isArray(values) && values.every(value => matches(pattern, value)) && unique(values)
}
