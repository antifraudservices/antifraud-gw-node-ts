import {createHash} from 'node:crypto'
import {isDeepStrictEqual} from 'node:util'
import type {Firestore} from '@google-cloud/firestore'
import {assertSha3_384EvidenceContentId, buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {
  EducationBookletExportError, educationBookletPageSize, projectEducationBookletItem,
  type EducationBookletExportDependencies, type EducationBookletHolder, type EducationBookletItem,
} from './education-booklet-export.js'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import {
  filingReference, matches, projectFiledSectionOriginal, readFiledSectionOriginal, sameFilingOwner,
  type FiledSectionOriginal, type SectionOriginalAccess,
} from './governed-section-original.js'

type Representation = Readonly<{contentId: string; mediaType: string}>
type CredentialManifest = Readonly<{
  qualificationReference: string
  subjectReference: string
  issuerReference: string
  type: string
  documents: readonly Representation[]
}>
type IndexedCredential = Readonly<{
  item: EducationBookletItem
  manifest: string
  issuerReference: string
  originals: readonly Readonly<Representation & {filing: FiledSectionOriginal}>[]
}>
type CredentialEvidence = NonNullable<Awaited<ReturnType<EducationBookletExportDependencies['readCredential']>>>
type BookletProof = Pick<CredentialEvidence, 'qrParts' | 'snapshot'>
type IndexedEducationDependencies = SectionOriginalAccess & Readonly<{
  decodeManifest(bytes: Uint8Array): CredentialManifest
  authorize(holder: EducationBookletHolder, version: string, issuerReference: string): Promise<boolean>
  resolveProof(holder: EducationBookletHolder, version: string, issuerReference: string): Promise<BookletProof | undefined>
}>

/** Trusted intake binds this holder's filed representations to the exact issuer manifest. */
export function createFirestoreIndexedEducationBookletSource(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>, prefix: string, keys: ProtectedDocumentIndexKeys,
  dependencies: IndexedEducationDependencies,
) {
  const index = createFirestoreProtectedDocumentIndex<EducationBookletHolder, IndexedCredential>(firestore, prefix, keys, {
    collection: 'indexed_education_booklet',
    domain: 'antifraud.indexed-education-booklet.v1',
    scope: holder => [holder.tenantId, holder.organizationReference, holder.subjectReference],
    entryId: row => row.item.credentialVersion,
    pageSize: educationBookletPageSize,
    invalidCursor: () => new EducationBookletExportError('invalid'),
  })

  function readOriginal(row: IndexedCredential, original: IndexedCredential['originals'][number]) {
    return readFiledSectionOriginal(dependencies, original.filing, {
      documentReference: row.item.qualificationReference, artifactId: original.contentId, mediaType: original.mediaType,
    })
  }

  return {
    async record(holder: EducationBookletHolder, input: Readonly<{
      manifest: Uint8Array; filings: readonly FiledSectionOriginal[]; label?: string
    }>): Promise<string> {
      const row = prepareCredential(holder, input, dependencies.decodeManifest)
      for (const original of row.originals) {
        if (!await readOriginal(row, original)) throw new EducationBookletExportError('unavailable')
      }
      const saved = await index.record(holder, row)
      if (!isDeepStrictEqual(saved, row)) throw new EducationBookletExportError('unavailable')
      return row.item.credentialVersion
    },
    async list(holder: EducationBookletHolder, after?: string) {
      const page = await index.list(holder, after)
      return {...page, entries: page.entries.map(row => row.item)}
    },
    async authorize(holder: EducationBookletHolder, version: string) {
      const row = await index.get(holder, version)
      return !!row && await dependencies.authorize(holder, version, row.issuerReference)
    },
    async readCredential(holder: EducationBookletHolder, version: string): Promise<CredentialEvidence | undefined> {
      const row = await index.get(holder, version)
      if (!row || !await dependencies.authorize(holder, version, row.issuerReference)) return undefined
      const originals = []
      for (const original of row.originals) {
        const bytes = await readOriginal(row, original)
        if (!bytes) return undefined
        originals.push({contentId: original.contentId, bytes})
      }
      const proof = await dependencies.resolveProof(holder, version, row.issuerReference)
      if (!proof || !await dependencies.authorize(holder, version, row.issuerReference)) return undefined
      return {manifest: Buffer.from(row.manifest, 'base64'), originals, qrParts: proof.qrParts, snapshot: proof.snapshot}
    },
  }
}

function prepareCredential(holder: EducationBookletHolder,
  input: Readonly<{manifest: Uint8Array; filings: readonly FiledSectionOriginal[]; label?: string}>,
  decodeManifest: IndexedEducationDependencies['decodeManifest'],
): IndexedCredential {
  if (![holder.tenantId, holder.organizationReference, holder.subjectReference].every(value => matches(filingReference, value))
    || !(input.manifest instanceof Uint8Array) || !input.manifest.byteLength || input.manifest.byteLength > 16384
    || !Array.isArray(input.filings)) throw new EducationBookletExportError('invalid')

  const bytes = Buffer.from(input.manifest)
  let manifest: CredentialManifest
  try {
    manifest = decodeManifest(bytes)
  } catch {
    throw new EducationBookletExportError('invalid')
  }
  if (!manifest || manifest.subjectReference !== holder.subjectReference || !matches(filingReference, manifest.issuerReference)
    || !Array.isArray(manifest.documents) || manifest.documents.length < 1 || manifest.documents.length > 2
    || input.filings.length !== manifest.documents.length) throw new EducationBookletExportError('invalid')

  const version = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
  const item = projectEducationBookletItem({credentialVersion: version, qualificationReference: manifest.qualificationReference,
    type: manifest.type, label: input.label})
  const originals = Array.from(manifest.documents, (document, position) => {
    const filing = projectFiledSectionOriginal(input.filings[position])
    if (!filing || !sameFilingOwner(filing, holder) || !document
      || (document.mediaType !== 'application/pdf' && document.mediaType !== 'application/json')) {
      throw new EducationBookletExportError('invalid')
    }
    try {
      assertSha3_384EvidenceContentId(document.contentId)
    } catch {
      throw new EducationBookletExportError('invalid')
    }
    return {filing, contentId: document.contentId, mediaType: document.mediaType}
  })
  return {item, manifest: bytes.toString('base64'), issuerReference: manifest.issuerReference, originals}
}
