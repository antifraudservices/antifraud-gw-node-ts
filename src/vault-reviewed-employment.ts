import type {RecordBase} from 'antifraud-data-utils-ts/vault-repository'
import {isScopedVaultPrefix} from './demo-persistence.js'
import {createProtectedDocumentIndexCodec, type ProtectedDocumentIndexKeys, type ProtectedIndexEntry} from './protected-document-index-codec.js'
import {prepareApprovedEmployment, type EmploymentClaims, type EmploymentIssuanceRequest,
  type ReviewedEmployment, type ReviewedEmploymentSource} from './reviewed-employment-issuance.js'
import type {SectionalDocumentVault} from './sectional-document-vault.js'

type EmployerScope = Readonly<{tenantReference: string; issuerReference: string}>
type EmploymentDecision =
  | (Omit<ReviewedEmployment, 'issuerReference' | 'holderKeyId' | 'revision'> & Readonly<{holderKeyIds: readonly string[]}>)
  | Readonly<{state: 'withdrawn'; relationshipReference: string}>
type Review = Readonly<{
  kind: 'review'; id: string; revision: number; decision: EmploymentDecision; subjectReference?: string
}>
type Proof = Readonly<{kind: 'proof'; id: string; version: string; approvalDigest: string; detachedProof: string; attestation: string}>
type Entry = Review | Proof
type Row = RecordBase & Readonly<{content: ProtectedIndexEntry}>

const sectionId = 'reviewed_employment'
const reference = /^[^\s\p{Cc}]{1,256}$/u
const isReference = (value: unknown): value is string => typeof value === 'string' && reference.test(value)
const approvalId = /^[a-f0-9]{64}$/u

/** Employer enrollment and permission to record a decision are established by the trusted composition. */
export function createVaultReviewedEmploymentSource(
  vault: SectionalDocumentVault, vaultScope: string, keys: ProtectedDocumentIndexKeys, scope: EmployerScope,
  encodeAttestation: (claims: EmploymentClaims) => Uint8Array,
  sign: ReviewedEmploymentSource['signApprovedEmployment'],
) {
  const prefix = vaultScope + '__'
  const {tenantReference, issuerReference} = scope
  if (!isScopedVaultPrefix(prefix) || !isReference(tenantReference) || !isReference(issuerReference)) {
    throw new TypeError('Reviewed employment requires an enrolled employer and governed Vault scope.')
  }
  const vaultName = prefix + 'documents'
  const codec = createProtectedDocumentIndexCodec<EmployerScope, Entry>(prefix, vaultName + '/' + sectionId, keys, {
    collection: sectionId, domain: 'reviewed-employment-v1', scope: employer => [employer.tenantReference, employer.issuerReference],
    entryId: entry => entry.id, pageSize: 1, invalidCursor: () => new Error('Reviewed employment uses exact lookups.'),
  })
  const scopeIndex = codec.scopeIndex({tenantReference, issuerReference})
  const address = (id: string) => ({sectionId, documentId: codec.entryIndex(scopeIndex, id)})
  const reviewAddress = (relationship: string) => address('review:' + relationship)

  async function read(row: Row | undefined, documentId: string) {
    return row && codec.open(row.content, scopeIndex, documentId)
  }

  async function seal(entry: Entry, documentId: string): Promise<Row> {
    return {id: documentId, content: await codec.seal(entry, scopeIndex, documentId)}
  }

  function resolve(request: EmploymentIssuanceRequest, entry: Entry | undefined): ReviewedEmployment | undefined {
    if (entry?.kind !== 'review' || entry.decision.state !== 'approved' || request.issuerReference !== issuerReference
      || request.relationshipReference !== entry.decision.relationshipReference
      || request.subjectReference !== entry.decision.subjectReference
      || !entry.decision.holderKeyIds.includes(request.holderKeyId)) return undefined
    const {holderKeyIds: _devices, ...review} = entry.decision
    return {...review, issuerReference, holderKeyId: request.holderKeyId, revision: String(entry.revision)}
  }

  const readAuthorizedReview: ReviewedEmploymentSource['readAuthorizedReview'] = async request => {
    if (!validRequest(request)) return undefined
    const {documentId} = reviewAddress(request.relationshipReference)
    return resolve(request, await read(await vault.get<Row>(vaultName, documentId, sectionId), documentId))
  }

  function validRequest(request: EmploymentIssuanceRequest) {
    return request.issuerReference === issuerReference && [request.subjectReference, request.relationshipReference,
      request.holderKeyId].every(isReference)
  }

  const source: ReviewedEmploymentSource = {
    readAuthorizedReview,
    async signApprovedEmployment(input) {
      const approved = prepareApprovedEmployment(input.request, await readAuthorizedReview(input.request), encodeAttestation)
      if (approved?.approvalDigest !== input.approvalDigest || approved.key.kid !== input.signingKeyId
        || !Buffer.from(approved.attestation).equals(input.attestation)) throw new Error('The employment approval is unavailable.')
      return sign(input)
    },
    async readCommittedIfCurrent({request, approvalDigest}) {
      return transactProof(request, approvalDigest)
    },
    async commitIfCurrent({request, approvalDigest, artifact}) {
      return transactProof(request, approvalDigest, artifact)
    },
  }

  async function transactProof(request: EmploymentIssuanceRequest, approvalDigest: string,
    artifact?: Parameters<ReviewedEmploymentSource['commitIfCurrent']>[0]['artifact']) {
    if (!validRequest(request) || !approvalId.test(approvalDigest)) return undefined
    const review = reviewAddress(request.relationshipReference)
    const proofId = 'proof:' + approvalDigest
    const proof = address(proofId)
    return vault.transactVaultDocuments<Row, Awaited<ReturnType<ReviewedEmploymentSource['commitIfCurrent']>>>(
      vaultName, [review, proof], async tx => {
        const record = await read(tx.read(review), review.documentId)
        const approved = prepareApprovedEmployment(request, resolve(request, record), encodeAttestation)
        if (approved?.approvalDigest !== approvalDigest || (artifact && (artifact.version !== approved.version
          || !(artifact.attestation instanceof Uint8Array) || !Buffer.from(approved.attestation).equals(artifact.attestation)
          || typeof artifact.detachedProof !== 'string' || artifact.detachedProof.length > 16384))) return undefined
        const saved = await read(tx.read(proof), proof.documentId)
        if (saved) {
          if (saved.kind !== 'proof' || saved.version !== approved.version || saved.approvalDigest !== approvalDigest
            || !Buffer.from(approved.attestation).equals(Buffer.from(saved.attestation, 'base64'))) {
            throw new Error('The protected employment proof has an invalid binding.')
          }
          return {version: saved.version, approvalDigest, attestation: approved.attestation, detachedProof: saved.detachedProof}
        }
        if (!artifact) return undefined
        tx.write(proof, await seal({
          kind: 'proof', id: proofId, version: artifact.version, approvalDigest,
          attestation: Buffer.from(artifact.attestation).toString('base64'), detachedProof: artifact.detachedProof,
        }, proof.documentId))
        return {...artifact, approvalDigest}
      },
    )
  }

  return {
    source,
    async replaceReview(expectedRevision: number, input: EmploymentDecision): Promise<number | undefined> {
      if (!Number.isSafeInteger(expectedRevision) || expectedRevision < 0 || expectedRevision >= Number.MAX_SAFE_INTEGER
        || !isReference(input.relationshipReference)) return undefined
      const decision = normalizeDecision(input, issuerReference, encodeAttestation)
      if (!decision) return undefined
      const target = reviewAddress(decision.relationshipReference)
      return vault.transactVaultDocuments<Row, number | undefined>(vaultName, [target], async tx => {
        const current = await read(tx.read(target), target.documentId)
        if ((current && current.kind !== 'review') || (current?.revision ?? 0) !== expectedRevision
          || (!current && decision.state === 'withdrawn')) return undefined
        const boundSubject = current?.subjectReference
          ?? (current?.decision.state === 'approved' ? current.decision.subjectReference : undefined)
        if (current && (!boundSubject
          || (decision.state === 'approved' && decision.subjectReference !== boundSubject))) return undefined
        const subjectReference = decision.state === 'approved' ? decision.subjectReference : boundSubject
        const revision = expectedRevision + 1
        const next: Review = {kind: 'review', id: 'review:' + decision.relationshipReference, revision, decision, subjectReference}
        tx.write(target, await seal(next, target.documentId))
        return revision
      })
    },
  }
}

function normalizeDecision(input: EmploymentDecision, issuerReference: string, encode: (claims: EmploymentClaims) => Uint8Array): EmploymentDecision | undefined {
  if (input.state === 'withdrawn') return {state: 'withdrawn', relationshipReference: input.relationshipReference}
  if (input.state !== 'approved' || !input.issuerKey || !isReference(input.subjectReference)) return undefined
  const {subjectReference, relationshipReference, startDate, endDate, observedOn, authorizationReference, roleName} = input
  const {kty, alg, kid, pub} = input.issuerKey
  const holderKeyIds = input.holderKeyIds
  if (!Array.isArray(holderKeyIds) || !holderKeyIds.length || holderKeyIds.length > 16
    || new Set(holderKeyIds).size !== holderKeyIds.length || !holderKeyIds.every(isReference)) return undefined
  const decision = {state: 'approved' as const, subjectReference, relationshipReference, issuerKey: {kty, alg, kid, pub},
    holderKeyIds: [...holderKeyIds], startDate, endDate, observedOn, authorizationReference, roleName}
  const request = {issuerReference, subjectReference, relationshipReference, holderKeyId: holderKeyIds[0]}
  return prepareApprovedEmployment(request, {...decision, ...request, revision: '1'}, encode) ? decision : undefined
}
