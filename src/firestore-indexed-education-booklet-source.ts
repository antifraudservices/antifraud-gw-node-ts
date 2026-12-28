import {createHash} from 'node:crypto'
import {isDeepStrictEqual} from 'node:util'
import type {Firestore} from '@google-cloud/firestore'
import {assertSha3_384EvidenceContentId, buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {
  EducationBookletExportError, educationBookletPageSize, projectEducationBookletItem, verifyEducationBookletSelection,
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
  verifiedFiling?: true
  item: EducationBookletItem
  manifest: string
  issuerReference: string
  originals: readonly Readonly<Representation & {filing: FiledSectionOriginal}>[]
}>
type CredentialEvidence = NonNullable<Awaited<ReturnType<EducationBookletExportDependencies['readCredential']>>>
type BookletProof = Pick<CredentialEvidence, 'qrParts' | 'snapshot'>
type IndexedEducationDependencies = SectionOriginalAccess
  & Pick<EducationBookletExportDependencies, 'encodeIndex' | 'verify'> & Readonly<{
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

  async function readCandidate(holder: EducationBookletHolder, row: IndexedCredential): Promise<CredentialEvidence | undefined> {
    const {item: {credentialVersion: version}, issuerReference} = row
    if (!await dependencies.authorize(holder, version, issuerReference)) return undefined
    const originals = []
    for (const original of row.originals) {
      const bytes = await readOriginal(row, original)
      if (!bytes) return undefined
      originals.push({contentId: original.contentId, bytes})
    }
    const proof = await dependencies.resolveProof(holder, version, issuerReference)
    if (!proof || !await dependencies.authorize(holder, version, issuerReference)) return undefined
    return {manifest: Buffer.from(row.manifest, 'base64'), originals, qrParts: proof.qrParts, snapshot: proof.snapshot}
  }

  return {
    async record(holder: EducationBookletHolder, input: Readonly<{
      manifest: Uint8Array; filings: readonly FiledSectionOriginal[]; label?: string
    }>): Promise<string> {
      const scope = {...holder}
      const row = prepareCredential(scope, input, dependencies.decodeManifest)
      const version = row.item.credentialVersion
      const candidate = await readCandidate(scope, row)
      if (!candidate) throw new EducationBookletExportError('unavailable')
      await verifyEducationBookletSelection(dependencies, scope, [version], [candidate])
      for (const original of row.originals) {
        if (!await readOriginal(row, original)) throw new EducationBookletExportError('unavailable')
      }
      if (!await dependencies.authorize(scope, version, row.issuerReference)) throw new EducationBookletExportError('unavailable')
      const verifiedRow = {...row, verifiedFiling: true as const}
      const saved = await index.record(scope, verifiedRow)
      if (isDeepStrictEqual(saved, verifiedRow)) return version
      if (!isDeepStrictEqual(saved, row)) throw new EducationBookletExportError('unavailable')
      // Promote a legacy row only after verifying the same immutable filing.
      const promoted = await index.replaceIf(scope, verifiedRow, current => isDeepStrictEqual(current, row))
      if (!promoted && !isDeepStrictEqual(await index.get(scope, version), verifiedRow)) {
        throw new EducationBookletExportError('unavailable')
      }
      return version
    },
    async list(holder: EducationBookletHolder, after?: string) {
      const page = await index.list(holder, after)
      return {...page, entries: page.entries.filter(row => row.verifiedFiling === true).map(row => row.item)}
    },
    async authorize(holder: EducationBookletHolder, version: string) {
      const row = await index.get(holder, version)
      return row?.verifiedFiling === true && await dependencies.authorize(holder, version, row.issuerReference)
    },
    async readCredential(holder: EducationBookletHolder, version: string): Promise<CredentialEvidence | undefined> {
      const row = await index.get(holder, version)
      return row?.verifiedFiling === true ? readCandidate(holder, row) : undefined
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
