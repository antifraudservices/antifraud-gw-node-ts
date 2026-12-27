import type {WorkforceActor} from './index.js'
import {SectionDocumentError, type SectionDocumentIndex, type IndexedSectionDocument} from './section-document-index.js'

type FilingOwner = Readonly<{tenantId: string; organizationReference: string}>
export type FiledSectionOriginal = Readonly<FilingOwner & {section: string; entryId: string}>

export type SectionOriginalAccess = Readonly<{
  index: Pick<SectionDocumentIndex, 'exactEntry' | 'read'>
  resolveFilingActor(owner: FilingOwner): Promise<WorkforceActor | undefined>
}>

export const filingReference = /^[^\s\p{Cc}]{1,256}$/u
const sectionId = /^[a-z][a-z0-9-]{0,63}$/u
const entryId = /^[0-9a-f]{64}$/u

export function matches(pattern: RegExp, value: unknown): value is string {
  return typeof value === 'string' && pattern.test(value)
}

export function sameFilingOwner(left: FilingOwner, right: FilingOwner): boolean {
  return left.tenantId === right.tenantId && left.organizationReference === right.organizationReference
}

export function projectFiledSectionOriginal(input: FiledSectionOriginal): FiledSectionOriginal | undefined {
  if (!input) return undefined
  const {tenantId, organizationReference, section, entryId: id} = input
  if (!matches(filingReference, tenantId) || !matches(filingReference, organizationReference)
    || !matches(sectionId, section) || !matches(entryId, id)) return undefined
  return {tenantId, organizationReference, section, entryId: id}
}

export async function readFiledSectionOriginal(deps: SectionOriginalAccess, filing: FiledSectionOriginal,
  expected: Readonly<Pick<IndexedSectionDocument, 'documentReference' | 'artifactId'> & {mediaType?: string}>,
): Promise<Uint8Array | undefined> {
  const {tenantId, organizationReference, section, entryId} = filing
  const owner = {tenantId, organizationReference}
  const actor = await deps.resolveFilingActor(owner)
  if (!actor || !sameFilingOwner(actor, owner)) return undefined

  const matchesFiling = (entry: IndexedSectionDocument) =>
    entry.documentReference === expected.documentReference && entry.artifactId === expected.artifactId
    && (expected.mediaType === undefined || entry.mediaType === expected.mediaType)

  try {
    if (!matchesFiling(await deps.index.exactEntry(actor, section, entryId))) return undefined
    const original = await deps.index.read(actor, section, entryId)
    const live = await deps.resolveFilingActor(owner)
    if (!live || !sameFilingOwner(live, owner) || live.employeeReference !== actor.employeeReference
      || live.assignmentReference !== actor.assignmentReference) return undefined
    if (!matchesFiling(await deps.index.exactEntry(live, section, entryId))) return undefined
    return original.bytes
  } catch (error) {
    if (error instanceof SectionDocumentError) return undefined
    throw error
  }
}
