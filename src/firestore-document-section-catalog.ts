import {isDeepStrictEqual} from 'node:util'
import type {Firestore} from '@google-cloud/firestore'
import type {WorkforceActor} from './index.js'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import {invoiceClassification} from './invoice-document-index.js'
import {SectionDocumentError, type DocumentSection} from './section-document-index.js'

type CatalogScope = Readonly<Pick<WorkforceActor, 'tenantId' | 'organizationReference'>>
type CatalogClassification = DocumentSection['classifications'][number] & Readonly<{label?: string}>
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
      classifications: section.classifications.map(({id, mediaTypes}) => ({id, mediaTypes})),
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
