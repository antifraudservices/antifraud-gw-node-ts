import {randomUUID} from 'node:crypto'
import {isDeepStrictEqual} from 'node:util'
import type {WorkforceActor} from './index.js'
import type {ProtectedDocumentIndexPolicy} from './protected-document-index-codec.js'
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
  baseRevision?: string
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

export const documentSectionCatalogPolicy: ProtectedDocumentIndexPolicy<CatalogScope, DocumentSectionCatalogRevision> = {
  collection: 'document_section_catalog', domain: 'antifraud.document-section-catalog.v1',
  scope: owner => [owner.tenantId, owner.organizationReference],
  entryId: entry => entry.revision,
  pageSize: 1,
  invalidCursor: () => new SectionDocumentError('invalid'),
}

/** The trusted source module writes reviewed revisions and independently selects the active one. */
export function createDocumentSectionCatalog(protectedIndex: CatalogReader & Readonly<{
  record(scope: CatalogScope, revision: DocumentSectionCatalogRevision): Promise<DocumentSectionCatalogRevision>
}>) {
  async function record(owner: CatalogScope, candidate: DocumentSectionCatalogRevision): Promise<DocumentSectionCatalogRevision> {
    if (!matches(reference, owner.tenantId) || !matches(reference, owner.organizationReference)) {
      throw new SectionDocumentError('invalid')
    }
    const catalog = projectCatalog(candidate)
    const existing = await protectedIndex.record(owner, catalog)
    if (!isDeepStrictEqual(existing, catalog)) throw new SectionDocumentError('conflict')
    return existing
  }

  return {
    get: protectedIndex.get,
    record,
    async recordAdditions(owner: CatalogScope, baseRevision: string, additions: Omit<DocumentSectionCatalogRevision, 'baseRevision'>) {
      if (!matches(reference, owner.tenantId) || !matches(reference, owner.organizationReference)
        || !matches(reference, baseRevision)) throw new SectionDocumentError('invalid')
      const draft = projectCatalog({...additions, baseRevision})
      if (!draft.sections.length) throw new SectionDocumentError('invalid')
      const base = await protectedIndex.get(owner, baseRevision)
      if (!base || base.revision !== baseRevision) throw new SectionDocumentError('unavailable')
      return record(owner, {...draft, sections: mergeAdditions(base.sections, draft.sections)})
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

const approvalEntryId = 'selection'

export const documentSectionApprovalPolicy: ProtectedDocumentIndexPolicy<CatalogScope, CatalogApproval> = {
  collection: 'document_section_catalog_approvals', domain: 'antifraud.document-section-catalog-approval.v1',
  scope: owner => [owner.tenantId, owner.organizationReference],
  entryId: () => approvalEntryId,
  pageSize: 1,
  invalidCursor: () => new SectionDocumentError('invalid'),
}

export type DocumentSectionCatalogAuthority = Readonly<{
  authorizeChange(command: DocumentSectionCatalogApprovalChange): Promise<boolean>
  isApprovalCurrent(command: DocumentSectionCatalogApprovalChange): Promise<boolean>
}>

/** Only the trusted source changes the active catalog. Section readers see the current approved revision. */
export function createDocumentSectionCatalogApprovals(index: Readonly<{
  get(scope: CatalogScope, id: string): Promise<CatalogApproval | undefined>
  replaceIf(scope: CatalogScope, entry: CatalogApproval, matches: (previous: CatalogApproval | undefined) => boolean): Promise<CatalogApproval | undefined>
}>, authority: DocumentSectionCatalogAuthority & Readonly<{catalog: CatalogReader}>) {
  function validateScope(scope: CatalogScope): CatalogScope | undefined {
    if (!matches(reference, scope?.tenantId) || !matches(reference, scope.organizationReference)) return undefined
    return {tenantId: scope.tenantId, organizationReference: scope.organizationReference}
  }

  return {
    async readRevision(scope: CatalogScope): Promise<string | undefined> {
      const owner = validateScope(scope)
      return owner ? (await index.get(owner, approvalEntryId))?.revision : undefined
    },

    async resolveApprovedRevision(scope: CatalogScope): Promise<string | undefined> {
      const owner = validateScope(scope)
      if (!owner) return undefined
      const stored = await index.get(owner, approvalEntryId)
      if (!stored || stored.decision.catalogRevision === null
        || !await authority.isApprovalCurrent({...stored.decision, scope: {...owner}})) return undefined
      return (await index.get(owner, approvalEntryId))?.revision === stored.revision ? stored.decision.catalogRevision : undefined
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
      const current = await index.get(scope, approvalEntryId)
      if (current && isDeepStrictEqual(current.decision, decision)) return current.revision
      if ((current?.revision ?? null) !== expectedRevision) return undefined
      if (catalogRevision !== null) {
        const candidate = await authority.catalog.get(scope, catalogRevision)
        if (!candidate || candidate.revision !== catalogRevision) return undefined
        const selected = current?.decision.catalogRevision
        if (candidate.baseRevision !== undefined && selected !== candidate.baseRevision && selected !== catalogRevision) {
          return undefined
        }
        if (!await authority.isApprovalCurrent(approvedCommand)) return undefined
      }

      const next = {revision: randomUUID(), decision}
      if (await index.replaceIf(scope, next, row => (row?.revision ?? null) === expectedRevision)) return next.revision
      const winner = await index.get(scope, approvalEntryId)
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

function mergeAdditions(base: readonly CatalogSection[], additions: readonly CatalogSection[]): CatalogSection[] {
  const sections = new Map(base.map(section => [section.id, section]))
  for (const addition of additions) {
    const previous = sections.get(addition.id)
    if (!previous) {
      sections.set(addition.id, addition)
      continue
    }
    // An addendum must never change the policy or meaning of an existing identifier.
    const {classifications: extra, ...incomingPolicy} = addition
    const {classifications: originals, ...existingPolicy} = previous
    if (!isDeepStrictEqual(incomingPolicy, existingPolicy)) throw new SectionDocumentError('conflict')
    const classifications = new Map(originals.map(item => [item.id, item]))
    for (const item of extra) {
      const prior = classifications.get(item.id)
      if (prior && !isDeepStrictEqual(prior, item)) throw new SectionDocumentError('conflict')
      classifications.set(item.id, item)
    }
    sections.set(addition.id, {...previous, classifications: [...classifications.values()]})
  }
  return [...sections.values()]
}

function projectCatalog(candidate: DocumentSectionCatalogRevision): DocumentSectionCatalogRevision {
  if (!candidate || typeof candidate !== 'object') throw new SectionDocumentError('invalid')
  const {revision, sourceReference, baseRevision, sections} = candidate
  if (!matches(reference, revision) || !matches(reference, sourceReference) || !Array.isArray(sections)
    || (baseRevision !== undefined && (!matches(reference, baseRevision) || baseRevision === revision))
    || !unique(sections.map(section => section?.id))) throw new SectionDocumentError('invalid')
  const projected = {revision, sourceReference, ...(baseRevision === undefined ? {} : {baseRevision}),
    sections: sections.map(projectSection)}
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
