import {createHash} from 'node:crypto'
import {isDeepStrictEqual} from 'node:util'
import type {Firestore} from '@google-cloud/firestore'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {AgreementProofError, type AgreementParticipant, type AgreementProofDependencies} from './agreement-proof-manager.js'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import type {WorkforceActor} from './index.js'
import {SectionDocumentError, type SectionDocumentIndex} from './section-document-index.js'

type Owner = Pick<AgreementParticipant, 'tenantId' | 'organizationReference'>
type Filing = Readonly<Owner & {section: string; entryId: string}>
type Approval = Readonly<{
  manifestBytes: Uint8Array
  participants: readonly AgreementParticipant[]
  filing: Filing
}>
type IndexedApproval = Readonly<{
  version: string
  manifest: string
  documentContentId: string
  agreementReference: string
  participants: readonly AgreementParticipant[]
  filing: Filing
}>

const identifier = /^[^\s\p{Cc}]{1,256}$/u
const sectionId = /^[a-z][a-z0-9-]{0,63}$/u
const entryId = /^[0-9a-f]{64}$/u
const contentId = (bytes: Uint8Array) => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
const matches = (pattern: RegExp, value: unknown): value is string => typeof value === 'string' && pattern.test(value)

/** Used by trusted agreement intake and by the approval Gateway, with the same scoped original reader. */
export function createFirestoreIndexedAgreementSource(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>, prefix: string, keys: ProtectedDocumentIndexKeys,
  dependencies: Readonly<{
    index: Pick<SectionDocumentIndex, 'exactEntry' | 'read'>
    decodeManifest: AgreementProofDependencies['decodeManifest']
    resolveFilingActor(owner: Owner): Promise<WorkforceActor | undefined>
  }>,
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
    const owner = {tenantId: filing.tenantId, organizationReference: filing.organizationReference}
    const actor = await dependencies.resolveFilingActor(owner)
    if (!actor || !sameOwner(actor, owner)) throw new AgreementProofError('unavailable')
    try {
      const entry = await dependencies.index.exactEntry(actor, filing.section, filing.entryId)
      if (entry.documentReference !== agreementReference || entry.artifactId !== documentContentId) {
        throw new AgreementProofError('unavailable')
      }
      const original = await dependencies.index.read(actor, filing.section, filing.entryId)
      const live = await dependencies.resolveFilingActor(owner)
      if (!live || !sameOwner(live, owner) || live.employeeReference !== actor.employeeReference
        || live.assignmentReference !== actor.assignmentReference) {
        throw new AgreementProofError('unavailable')
      }
      await dependencies.index.exactEntry(live, filing.section, filing.entryId)
      return original.bytes
    } catch (error) {
      if (error instanceof SectionDocumentError) throw new AgreementProofError('unavailable')
      throw error
    }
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
      if (!row || !sameOwner(row.filing, owner) || documentContentId !== row.documentContentId) return undefined
      try {
        return await checkFiling(row)
      } catch (error) {
        if (error instanceof AgreementProofError && error.code === 'unavailable') return undefined
        throw error
      }
    },
  }
}

function sameOwner(left: Owner, right: Owner): boolean {
  return left.tenantId === right.tenantId && left.organizationReference === right.organizationReference
}

function prepareApproval(input: Approval, decode: AgreementProofDependencies['decodeManifest']): IndexedApproval {
  const {manifestBytes, participants, filing} = input
  if (!(manifestBytes instanceof Uint8Array) || !manifestBytes.byteLength || manifestBytes.byteLength > 16384
    || !filing || !matches(identifier, filing.tenantId) || !matches(identifier, filing.organizationReference)
    || !matches(sectionId, filing.section) || !matches(entryId, filing.entryId)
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
    filing: {tenantId: filing.tenantId, organizationReference: filing.organizationReference, section: filing.section, entryId: filing.entryId},
    participants: participants.map(({tenantId, organizationReference, employeeReference, assignmentReference}) =>
      ({tenantId, organizationReference, employeeReference, assignmentReference})),
  }
}
