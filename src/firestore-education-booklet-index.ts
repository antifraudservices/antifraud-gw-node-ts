import type {Firestore} from '@google-cloud/firestore'
import {
  EducationBookletExportError, educationBookletPageSize, projectEducationBookletItem,
  type EducationBookletHolder, type EducationBookletItem,
} from './education-booklet-export.js'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'

/** Stores holder discovery metadata. Source authorization and evidence verification remain live. */
export function createFirestoreEducationBookletIndex(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  prefix: string,
  keys: ProtectedDocumentIndexKeys,
) {
  const index = createFirestoreProtectedDocumentIndex<EducationBookletHolder, EducationBookletItem>(firestore, prefix, keys, {
    collection: 'education_booklet_index', domain: 'antifraud.education-booklet-index.v1',
    scope: holder => [holder.tenantId, holder.organizationReference, holder.subjectReference],
    entryId: item => item.credentialVersion,
    pageSize: educationBookletPageSize,
    invalidCursor: () => new EducationBookletExportError('invalid'),
  })
  return {
    ...index,
    async record(holder: EducationBookletHolder, input: EducationBookletItem) {
      const item = projectEducationBookletItem(input)
      const saved = await index.record(holder, item)
      if (saved.qualificationReference !== item.qualificationReference || saved.type !== item.type || saved.label !== item.label) {
        throw new EducationBookletExportError('unavailable')
      }
      return saved
    },
  }
}
