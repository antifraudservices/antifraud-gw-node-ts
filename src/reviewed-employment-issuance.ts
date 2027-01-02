import {createHash} from 'node:crypto'
import {buildSha3_384EvidenceContentIdFromDigest, verifyDocumentProofSet} from 'antifraud-data-utils-ts'
import {decodeProtectedHeader} from 'jose'
import {canonicalRequestDigest, verifyPinnedDetachedJws, type PinnedVerificationKey} from 'antifraud-data-utils-ts/clearing-house'
import {encodePostQuantumDetachedProofQr, type ICryptography, type MldsaPublicJwk} from 'antifraud-data-utils-ts/cryptography'
import {renderEmploymentProofAnnex, type ProofAnnexPaper} from './document-proof-annex.js'

/** The caller supplies these bindings from enrolled issuer and wallet sessions. */
export type EmploymentIssuanceRequest = Readonly<{
  issuerReference: string
  subjectReference: string
  relationshipReference: string
  holderKeyId: string
}>

export type EmploymentClaims = Omit<EmploymentIssuanceRequest, 'holderKeyId'> & Readonly<{
  startDate: string
  endDate?: string
  observedOn: string
  roleName?: string
}>

export type ReviewedEmployment = EmploymentIssuanceRequest & EmploymentClaims & Readonly<{
  state: 'approved'
  revision: string
  authorizationReference: string
  issuerKey: MldsaPublicJwk & {kid: string}
}>

type EmploymentArtifact = Readonly<{version: string; attestation: Uint8Array; detachedProof: string}>
type CommittedEmployment = EmploymentArtifact & Readonly<{approvalDigest: string}>
type EmploymentApproval = Readonly<{request: EmploymentIssuanceRequest; approvalDigest: string}>
type EmploymentStatusClaims = Readonly<{
  scope: string
  issuerReference: string
  key: MldsaPublicJwk & {kid: string}
  status: 'active'
  revision: number
  issuedAt: number
  validUntil: number
}>

export type EmploymentOfflineStatusAuthority = Readonly<{
  scope: string
  key: PinnedVerificationKey & {kid: string}
  validForMs: number
  encodeStatus(version: string, claims: EmploymentStatusClaims): Uint8Array
  signStatus(bytes: Uint8Array): Promise<string>
  now?(): number
}>

export interface ReviewedEmploymentSource {
  /** Resolve the same employer, historical relationship, holder and current wallet enrollment. */
  readAuthorizedReview(request: EmploymentIssuanceRequest): Promise<ReviewedEmployment | undefined>
  signApprovedEmployment(input: Readonly<{
    request: EmploymentIssuanceRequest
    approvalDigest: string
    signingKeyId: string
    attestation: Uint8Array
  }>): Promise<string>
  /** Read the previously committed proof only while the exact approval remains current. */
  readCommittedIfCurrent(approval: EmploymentApproval): Promise<CommittedEmployment | undefined>
  /** Atomically check this approval and retain or recover the exact proof for this approved version. */
  commitIfCurrent(input: EmploymentApproval & Readonly<{artifact: EmploymentArtifact}>): Promise<CommittedEmployment | undefined>
}

const forbiddenReferenceCharacters = /[\s\p{Cc}]/u

export function prepareApprovedEmployment(
  request: EmploymentIssuanceRequest,
  review: ReviewedEmployment | undefined,
  encodeAttestation: (claims: EmploymentClaims) => Uint8Array,
) {
  if (review?.state !== 'approved'
    || review.issuerReference !== request.issuerReference || review.subjectReference !== request.subjectReference
    || review.relationshipReference !== request.relationshipReference || review.holderKeyId !== request.holderKeyId
    || !isReference(review.revision) || !isReference(review.authorizationReference)) return undefined

  const {kty, alg, kid, pub} = review.issuerKey ?? {}
  if (kty !== 'AKP' || alg !== 'ML-DSA-65' || !isReference(kid) || !isReference(pub, 4096)) return undefined
  const key = {kty, alg, kid, pub}
  const {issuerReference, subjectReference, relationshipReference, startDate, endDate, observedOn, roleName} = review
  let attestation: Uint8Array
  try {
    attestation = new Uint8Array(encodeAttestation({issuerReference, subjectReference, relationshipReference,
      startDate, endDate, observedOn, roleName}))
  } catch {
    return undefined
  }
  if (!attestation.length || attestation.length > 4096) return undefined
  const version = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(attestation).digest())
  const approvalDigest = canonicalRequestDigest({
    request, revision: review.revision, authorizationReference: review.authorizationReference, key, version,
  })
  return {key, version, attestation, approvalDigest, revision: review.revision, observedOn}
}

export function createReviewedEmploymentIssuer(
  authority: ReviewedEmploymentSource,
  encodeAttestation: (claims: EmploymentClaims) => Uint8Array,
  cryptography: ICryptography,
  offlineStatus?: EmploymentOfflineStatusAuthority,
) {
  const statusKey = offlineStatus && structuredClone(offlineStatus.key)
  if (offlineStatus && (!isReference(offlineStatus.scope) || !isReference(statusKey?.kid)
    || !Number.isSafeInteger(offlineStatus.validForMs) || offlineStatus.validForMs <= 0)) {
    throw new TypeError('Employment offline status requires a governed scope, trust key and lifetime.')
  }

  async function resolve(request: EmploymentIssuanceRequest) {
    return prepareApprovedEmployment(request, await authority.readAuthorizedReview(request), encodeAttestation)
  }

  async function verify(attestation: Uint8Array, proof: string, key: MldsaPublicJwk & {kid: string}) {
    if (typeof proof !== 'string' || proof.length > 16384) return false
    try {
      await verifyDocumentProofSet({policy: 'independent', manifestBytes: attestation,
        requiredSignerKeys: [key], detachedProofs: [proof]}, cryptography)
      return true
    } catch {
      return false
    }
  }

  async function confirmProof(request: EmploymentIssuanceRequest, approved: NonNullable<Awaited<ReturnType<typeof resolve>>>,
    committed: CommittedEmployment | undefined) {
    const {version, attestation, approvalDigest, key} = approved
    if (committed?.version !== version || committed.approvalDigest !== approvalDigest
      || !(committed.attestation instanceof Uint8Array) || !Buffer.from(attestation).equals(committed.attestation)) return undefined
    const {detachedProof} = committed
    if (await verify(attestation, detachedProof, key) && (await resolve(request))?.approvalDigest === approvalDigest) return detachedProof
  }

  async function openRequest(input: EmploymentIssuanceRequest) {
    const {issuerReference, subjectReference, relationshipReference, holderKeyId} = input
    if (![issuerReference, subjectReference, relationshipReference, holderKeyId].every(value => isReference(value))) return undefined
    const request = Object.freeze({issuerReference, subjectReference, relationshipReference, holderKeyId})
    const approved = await resolve(request)
    if (approved) return {request, approved}
  }

  async function readApprovedOffline(input: EmploymentIssuanceRequest, version: string) {
    if (!offlineStatus || !statusKey) return undefined
    const current = await openRequest(input)
    if (!current || current.approved.version !== version) return undefined
    const {request, approved} = current
    const revision = Number(approved.revision)
    if (!Number.isSafeInteger(revision) || revision < 1 || String(revision) !== approved.revision) return undefined
    const {approvalDigest} = approved
    const committed = await authority.readCommittedIfCurrent({request, approvalDigest})
    const retainedProof = await confirmProof(request, approved, committed)
    if (!retainedProof) return undefined
    const authorityDigest = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(
      canonicalRequestDigest({approvalDigest, scope: offlineStatus.scope, statusKey, validForMs: offlineStatus.validForMs}),
    ).digest())
    return {request, approved, revision, retainedProof, authorityDigest}
  }

  return {
    async authorizeOffline(input: EmploymentIssuanceRequest, version: string) {
      return (await readApprovedOffline(input, version))?.authorityDigest
    },

    async issue(input: EmploymentIssuanceRequest) {
      const current = await openRequest(input)
      if (!current) return undefined
      const {request, approved} = current
      const {key, version, attestation, approvalDigest} = approved
      let committed = await authority.readCommittedIfCurrent({request, approvalDigest})
      if (!committed) {
        const detachedProof = await authority.signApprovedEmployment({
          request, approvalDigest, signingKeyId: key.kid, attestation: new Uint8Array(attestation),
        })
        if (!await verify(attestation, detachedProof, key) || (await resolve(request))?.approvalDigest !== approvalDigest) return undefined
        committed = await authority.commitIfCurrent({
          request, approvalDigest, artifact: {version, attestation: new Uint8Array(attestation), detachedProof},
        })
      }
      const proof = await confirmProof(request, approved, committed)
      if (proof) return {version, attestation, qrParts: encodePostQuantumDetachedProofQr(proof)}
    },

    async exportOffline(input: EmploymentIssuanceRequest, version: string, paper: ProofAnnexPaper = 'a4') {
      if (!offlineStatus || !statusKey || (paper !== 'a4' && paper !== 'letter')) return undefined
      const current = await readApprovedOffline(input, version)
      if (!current) return undefined
      const {request, approved, revision, retainedProof, authorityDigest} = current
      const {approvalDigest, attestation, key} = approved
      const now = offlineStatus.now ?? Date.now
      const issuedAt = now()
      const validUntil = issuedAt + offlineStatus.validForMs
      if (!Number.isSafeInteger(issuedAt) || issuedAt < 0 || !Number.isSafeInteger(validUntil)
        || Date.parse(approved.observedOn) > issuedAt) return undefined

      const {scope} = offlineStatus
      const claims: EmploymentStatusClaims = {scope, issuerReference: request.issuerReference, key: {...key},
        status: 'active', revision, issuedAt, validUntil}
      try {
        const bytes = new Uint8Array(offlineStatus.encodeStatus(version, claims))
        if (!bytes.length || bytes.length > 16384) return undefined
        const proof = await offlineStatus.signStatus(new Uint8Array(bytes))
        if (typeof proof !== 'string' || proof.length > 16384 || decodeProtectedHeader(proof).kid !== statusKey.kid) return undefined
        await verifyPinnedDetachedJws(bytes, proof, statusKey, cryptography)
        const qrParts = encodePostQuantumDetachedProofQr(retainedProof)
        const annex = await renderEmploymentProofAnnex(version, qrParts, paper)
        if ((await resolve(request))?.approvalDigest !== approvalDigest) return undefined
        const finishedAt = now()
        if (!Number.isSafeInteger(finishedAt) || finishedAt < issuedAt || finishedAt >= validUntil) return undefined
        return {version, attestation, qrParts, snapshot: {bytes, proof}, annex, authorityDigest, validUntil}
      } catch {
        return undefined
      }
    },
  }
}

function isReference(value: unknown, maximum = 256): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= maximum
    && !forbiddenReferenceCharacters.test(value)
}
