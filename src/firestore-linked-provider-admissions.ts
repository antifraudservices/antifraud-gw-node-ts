import {randomUUID} from 'node:crypto'
import type {Firestore} from '@google-cloud/firestore'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import type {LinkedDocumentBindingScope, LinkedDocumentProvider, LinkedDocumentSource} from './linked-document-manager.js'

export type LinkedProviderSelection = LinkedDocumentBindingScope & Readonly<{
  providerReference: string
  documentReference: string
}>

type Admission = Readonly<{
  documentReference: string
  revision: string
  readerReference: string | null
}>

type AdmissionsReader = Readonly<{
  get(selection: LinkedProviderSelection): Promise<Admission | undefined>
}>

const reference = /^[^\s\p{Cc}]{1,256}$/u
const providerReference = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/u
const sectionId = /^[a-z][a-z0-9-]{0,63}$/u

function matches(pattern: RegExp, value: unknown): value is string {
  return typeof value === 'string' && pattern.test(value)
}

function validSelection(selection: LinkedProviderSelection): boolean {
  return matches(reference, selection.tenantId) && matches(reference, selection.organizationReference)
    && matches(providerReference, selection.providerReference) && matches(providerReference, selection.documentReference)
    && (selection.section === undefined || matches(sectionId, selection.section))
}

/** Only the trusted enrollment process writes assignments. Revocation keeps its revision as a tombstone. */
export function createFirestoreLinkedProviderAdmissions(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>, prefix: string, keys: ProtectedDocumentIndexKeys,
) {
  const index = createFirestoreProtectedDocumentIndex<LinkedProviderSelection, Admission>(firestore, prefix, keys, {
    collection: 'linked_provider_admissions',
    domain: 'antifraud.linked-provider-admissions.v1',
    scope: source => [source.tenantId, source.organizationReference, source.section ?? '', source.providerReference],
    entryId: entry => entry.documentReference,
    pageSize: 1,
    invalidCursor: () => new Error('Invalid linked provider admission cursor.'),
  })

  return {
    async get(selection: LinkedProviderSelection) {
      if (validSelection(selection)) return index.get(selection, selection.documentReference)
    },
    async change(selection: LinkedProviderSelection, expectedRevision: string | null, readerReference: string | null) {
      if (!validSelection(selection) || (expectedRevision !== null && !matches(reference, expectedRevision))
        || (readerReference !== null && !matches(reference, readerReference))
        || (expectedRevision === null && readerReference === null)) {
        throw new TypeError('Invalid linked provider admission.')
      }
      const entry = {documentReference: selection.documentReference, revision: randomUUID(), readerReference}
      return index.replaceIf(selection, entry, current => (current?.revision ?? null) === expectedRevision)
    },
  }
}

export function createAdmittedLinkedProviderResolver(
  admissions: AdmissionsReader,
  openReader: (selection: LinkedProviderSelection, readerReference: string) =>
    Promise<Pick<LinkedDocumentProvider, 'read'> | undefined>,
) {
  return async (source: LinkedDocumentSource, providerReference: string, section: string | undefined, documentReference: string) => {
    const {tenantId, organizationReference} = source
    const selection = {tenantId, organizationReference, ...(section === undefined ? {} : {section}), providerReference, documentReference}
    const admission = await admissions.get(selection)
    if (!admission?.readerReference) return undefined
    const reader = await openReader(selection, admission.readerReference)
    if (!reader) return undefined
    return {
      authorizationRevision: admission.revision,
      async read(requestedReference: string) {
        if (requestedReference !== documentReference) throw new Error('Linked document unavailable.')
        return reader.read(documentReference)
      },
    }
  }
}
