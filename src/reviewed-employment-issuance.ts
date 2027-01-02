import {createHash} from 'node:crypto'
import {buildSha3_384EvidenceContentIdFromDigest, verifyDocumentProofSet} from 'antifraud-data-utils-ts'
import {canonicalRequestDigest} from 'antifraud-data-utils-ts/clearing-house'
import {encodePostQuantumDetachedProofQr, type ICryptography, type MldsaPublicJwk} from 'antifraud-data-utils-ts/cryptography'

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

export interface ReviewedEmploymentSource {
  /** Resolve the same employer, historical relationship, holder and current wallet enrollment. */
  readAuthorizedReview(request: EmploymentIssuanceRequest): Promise<ReviewedEmployment | undefined>
  signApprovedEmployment(input: Readonly<{
    request: EmploymentIssuanceRequest
    approvalDigest: string
    signingKeyId: string
    attestation: Uint8Array
  }>): Promise<string>
  /** Atomically check this approval and retain or recover the exact proof for this approved version. */
  commitIfCurrent(input: Readonly<{
    request: EmploymentIssuanceRequest
    approvalDigest: string
    artifact: EmploymentArtifact
  }>): Promise<(EmploymentArtifact & Readonly<{approvalDigest: string}>) | undefined>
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
  return {key, version, attestation, approvalDigest}
}

export function createReviewedEmploymentIssuer(
  authority: ReviewedEmploymentSource,
  encodeAttestation: (claims: EmploymentClaims) => Uint8Array,
  cryptography: ICryptography,
) {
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

  return {
    async issue({issuerReference, subjectReference, relationshipReference, holderKeyId}: EmploymentIssuanceRequest) {
      if (![issuerReference, subjectReference, relationshipReference, holderKeyId].every(value => isReference(value))) return undefined
      const request = Object.freeze({issuerReference, subjectReference, relationshipReference, holderKeyId})
      const approved = await resolve(request)
      if (!approved) return undefined
      const {key, version, attestation, approvalDigest} = approved
      const detachedProof = await authority.signApprovedEmployment({
        request, approvalDigest, signingKeyId: key.kid, attestation: new Uint8Array(attestation),
      })
      if (!await verify(attestation, detachedProof, key) || (await resolve(request))?.approvalDigest !== approvalDigest) return undefined
      const committed = await authority.commitIfCurrent({
        request, approvalDigest, artifact: {version, attestation: new Uint8Array(attestation), detachedProof},
      })
      if (committed?.version !== version || committed.approvalDigest !== approvalDigest
        || !(committed.attestation instanceof Uint8Array) || !Buffer.from(attestation).equals(committed.attestation)) return undefined
      const retainedProof = committed.detachedProof
      if (!await verify(attestation, retainedProof, key) || (await resolve(request))?.approvalDigest !== approvalDigest) {
        return undefined
      }
      return {version, attestation, qrParts: encodePostQuantumDetachedProofQr(retainedProof)}
    },
  }
}

function isReference(value: unknown, maximum = 256): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= maximum
    && !forbiddenReferenceCharacters.test(value)
}
