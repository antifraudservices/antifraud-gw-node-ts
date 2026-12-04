import {canonicalRequestDigest} from 'antifraud-data-utils-ts/clearing-house'
import {defineProfessionalQualification, QualificationAuthorityKind, QualificationVerificationStatus,
  type ProfessionalQualification} from 'antifraud-data-utils-ts/identity-assurance'
import type {AddressedReferenceIndex, ConfidentialEvidenceVault, QualificationAnchor, QualificationLedger} from './index.js'
import type {ReviewedIdentityAuthority, ReviewedIdentityEvidenceRequest} from './reviewed-workforce-identity.js'

export type ReviewedQualificationEvidenceProjection = Readonly<{
  qualificationReference: string
  issuerOrganizationReference: string
  issuerProofReference: string
  revision: string
  qualification?: ProfessionalQualification
}>

type IssuerProofLookup = Omit<ReviewedQualificationEvidenceProjection, 'revision' | 'qualification'> & Readonly<{
  employerOrganizationReference: string
  subjectReference: string
  evidenceId: string
  sourceDigest: string
}>

export type ReviewedQualificationEvidenceBinding = ReviewedIdentityEvidenceRequest & Readonly<{
  employmentReference: string
  subjectReference: string
  approvalDigest: string
}>

export interface ReviewedQualificationAuthority extends Pick<ReviewedIdentityAuthority, 'resolveEmployee'> {
  /** Returns claims from a verified proof after checking current issuer trust, authority and revocation. */
  readCurrentVerifiedIssuerProof(input: IssuerProofLookup): Promise<(IssuerProofLookup & Readonly<{revision: string; qualification?: ProfessionalQualification}>) | undefined>
}

/** Recomputable by an authority reviewing the ledger anchor and protected source. */
export function digestReviewedQualificationEvidenceSource(
  anchor: QualificationAnchor,
  protectedEvidence: Readonly<Record<string, unknown>>,
): string {
  return canonicalRequestDigest({
    evidenceId: anchor.evidenceId,
    subjectReference: anchor.subjectReference,
    employerOrganizationReference: anchor.employerOrganizationReference,
    issuerOrganizationReference: anchor.issuerOrganizationReference,
    qualificationReference: anchor.qualificationReference,
    documentCid: anchor.documentCid,
    employerProofReference: anchor.employerProofReference,
    recordedAt: anchor.recordedAt,
    protectedEvidence,
  })
}

function isReference(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && !/\s/u.test(value)
}

export function createReviewedQualificationEvidenceReader(
  ledger: Pick<QualificationLedger, 'read'>,
  index: Pick<AddressedReferenceIndex, 'routingFor' | 'findByEvidenceLocator'>,
  vault: Pick<ConfidentialEvidenceVault, 'get'>,
  authority: ReviewedQualificationAuthority,
) {
  async function current({employerOrganizationReference, holderReference, evidenceId}: ReviewedIdentityEvidenceRequest) {
    if (![employerOrganizationReference, holderReference, evidenceId].every(isReference)) return undefined
    const employee = await authority.resolveEmployee({employerOrganizationReference, holderReference})
    if (employee?.active !== true || employee.employerOrganizationReference !== employerOrganizationReference
        || employee.holderReference !== holderReference || !isReference(employee.employmentReference)
        || !isReference(employee.subjectReference)) return undefined

    const {employmentReference, subjectReference} = employee
    const routing = await index.routingFor(evidenceId)
    if (!routing || !routing.channel.startsWith('qualification-education-')) return undefined
    const anchor = await ledger.read(routing.channel, evidenceId)
    if (!anchor || anchor.status !== 'confirmed' || anchor.evidenceId !== evidenceId
        || anchor.subjectReference !== subjectReference || anchor.employerOrganizationReference !== employerOrganizationReference
        || !isReference(anchor.issuerProofReference) || !isReference(anchor.qualificationReference)
        || !isReference(anchor.issuerOrganizationReference)) return undefined
    const addressed = await index.findByEvidenceLocator(evidenceId)
    if (addressed?.channelFamily !== 'qualification-education' || addressed.evidenceLocator !== evidenceId
        || addressed.destinationOrganizationReference !== anchor.issuerOrganizationReference) return undefined

    const protectedEvidence = await vault.get(evidenceId)
    if (!protectedEvidence) return undefined
    const {issuerOrganizationReference, issuerProofReference, qualificationReference} = anchor
    const proofLookup: IssuerProofLookup = {
      evidenceId, employerOrganizationReference, subjectReference, issuerOrganizationReference, issuerProofReference, qualificationReference,
      sourceDigest: digestReviewedQualificationEvidenceSource(anchor, protectedEvidence),
    }
    const proof = await authority.readCurrentVerifiedIssuerProof(proofLookup)
    if (!proof || !isReference(proof.revision) || Object.entries(proofLookup).some(([field, value]) => proof[field as keyof IssuerProofLookup] !== value)) {
      return undefined
    }

    let qualification: ProfessionalQualification | undefined
    if (proof.qualification !== undefined) {
      try { qualification = defineProfessionalQualification(proof.qualification) } catch { return undefined }
      if (qualification.id !== qualificationReference || qualification.subjectReference !== subjectReference
        || qualification.issuer.organizationReference !== issuerOrganizationReference
        || !qualification.proofs.some(candidate => candidate.proofReference === issuerProofReference
          && candidate.authorityKind === QualificationAuthorityKind.QualificationIssuer
          && candidate.verificationStatus === QualificationVerificationStatus.Verified)) return undefined
    }
    const binding: ReviewedQualificationEvidenceBinding = Object.freeze({
      employerOrganizationReference, holderReference, evidenceId, employmentReference, subjectReference,
      approvalDigest: canonicalRequestDigest({proofLookup, revision: proof.revision, confirmedAt: anchor.updatedAt,
        ...(qualification && {qualification})}),
    })
    const projection: ReviewedQualificationEvidenceProjection = Object.freeze({
      qualificationReference, issuerOrganizationReference, issuerProofReference, revision: proof.revision,
      ...(qualification && {qualification}),
    })
    return {binding, projection}
  }

  return {
    async bind(input: ReviewedIdentityEvidenceRequest) {
      return (await current(input))?.binding
    },
    async read(binding: ReviewedQualificationEvidenceBinding) {
      const confirmed = await current(binding)
      if (!confirmed || confirmed.binding.employmentReference !== binding.employmentReference
          || confirmed.binding.subjectReference !== binding.subjectReference || confirmed.binding.approvalDigest !== binding.approvalDigest) {
        return undefined
      }
      return confirmed.projection
    },
  }
}
