import {createHash} from 'node:crypto'
import {isDeepStrictEqual} from 'node:util'
import type {Firestore} from '@google-cloud/firestore'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {AgreementProofError, type AgreementParticipant, type AgreementProofDependencies} from './agreement-proof-manager.js'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import {
  filingReference as identifier, matches, projectFiledSectionOriginal, readFiledSectionOriginal, sameFilingOwner,
  type FiledSectionOriginal, type SectionOriginalAccess,
} from './governed-section-original.js'

type Owner = Pick<AgreementParticipant, 'tenantId' | 'organizationReference'>
type Approval = Readonly<{
  manifestBytes: Uint8Array
  participants: readonly AgreementParticipant[]
  filing: FiledSectionOriginal
}>
type IndexedApproval = Readonly<{
  version: string
  manifest: string
  documentContentId: string
  agreementReference: string
  participants: readonly AgreementParticipant[]
  filing: FiledSectionOriginal
}>

const contentId = (bytes: Uint8Array) => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())

/** Used by trusted agreement intake and by the approval Gateway, with the same scoped original reader. */
export function createFirestoreIndexedAgreementSource(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>, prefix: string, keys: ProtectedDocumentIndexKeys,
  dependencies: SectionOriginalAccess & Pick<AgreementProofDependencies, 'decodeManifest'>,
) {
  const approvals = createFirestoreProtectedDocumentIndex<undefined, IndexedApproval>(firestore, prefix, keys, {
    collection: 'indexed_agreement_approvals',
    domain: 'antifraud.indexed-agreement-approval.v1',
    scope: () => [],
    entryId: row => row.version,
    pageSize: 1,
    invalidCursor: () => new AgreementProofError('invalid'),
  })

  async function checkFiling(approval: IndexedApproval): Promise<Uint8Array> {
    const {filing, agreementReference, documentContentId} = approval
    const bytes = await readFiledSectionOriginal(dependencies, filing,
      {documentReference: agreementReference, artifactId: documentContentId})
    if (!bytes) throw new AgreementProofError('unavailable')
    return bytes
  }

  return {
    async record(candidate: Approval): Promise<string> {
      const approval = prepareApproval(candidate, dependencies.decodeManifest)
      await checkFiling(approval)
      const existing = await approvals.record(undefined, approval)
      if (!isDeepStrictEqual(existing, approval)) throw new AgreementProofError('conflict')
      return approval.version
    },
    async resolveAgreement(version: string) {
      const row = await approvals.get(undefined, version)
      if (!row) return undefined
      const {tenantId, organizationReference} = row.filing
      return {manifestBytes: Buffer.from(row.manifest, 'base64'), original: {tenantId, organizationReference}, participants: row.participants}
    },
    async readOriginal(owner: Owner, documentContentId: string, version: string): Promise<Uint8Array | undefined> {
      const row = await approvals.get(undefined, version)
      if (!row || !sameFilingOwner(row.filing, owner) || documentContentId !== row.documentContentId) return undefined
      try {
        return await checkFiling(row)
      } catch (error) {
        if (error instanceof AgreementProofError && error.code === 'unavailable') return undefined
        throw error
      }
    },
  }
}

function prepareApproval(input: Approval, decode: AgreementProofDependencies['decodeManifest']): IndexedApproval {
  const {manifestBytes, participants} = input
  const filing = projectFiledSectionOriginal(input.filing)
  if (!(manifestBytes instanceof Uint8Array) || !manifestBytes.byteLength || manifestBytes.byteLength > 16384
    || !filing
    || !Array.isArray(participants) || participants.length < 1 || participants.length > 16
    || participants.some(person => !person || ![person.tenantId, person.organizationReference,
      person.employeeReference, person.assignmentReference].every(value => matches(identifier, value)))) {
    throw new AgreementProofError('invalid')
  }
  const bytes = Buffer.from(manifestBytes)
  let manifest: ReturnType<AgreementProofDependencies['decodeManifest']>
  try { manifest = decode(bytes) } catch { throw new AgreementProofError('invalid') }
  if (!manifest || !matches(identifier, manifest.agreementReference) || !matches(identifier, manifest.documentContentId)
    || !Array.isArray(manifest.requiredSigners) || manifest.requiredSigners.length !== participants.length
    || (manifest.signing !== 'ordered' && manifest.signing !== 'independent')
    || !participants.every((person, index) => person.organizationReference === manifest.requiredSigners[index])) {
    throw new AgreementProofError('invalid')
  }
  return {
    version: contentId(bytes), manifest: bytes.toString('base64'),
    agreementReference: manifest.agreementReference, documentContentId: manifest.documentContentId,
    filing,
    participants: participants.map(({tenantId, organizationReference, employeeReference, assignmentReference}) =>
      ({tenantId, organizationReference, employeeReference, assignmentReference})),
  }
}
