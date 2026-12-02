import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import {canonicalRequestDigest} from 'antifraud-data-utils-ts/clearing-house'
import {SchemaOrgPersonClaim} from 'antifraud-data-utils-ts/schema-org-claims'
import type {ConfidentialEvidenceVault, IdentityEvidenceAnchor, IdentityEvidenceLedger} from './index.js'

const reviewedNameClaims = [SchemaOrgPersonClaim.GivenName, SchemaOrgPersonClaim.FamilyName, SchemaOrgPersonClaim.Name] as const

const allowedNameClaims = new Set<string>(reviewedNameClaims)

type EmployeeLookup = Readonly<{
  employerOrganizationReference: string
  holderReference: string
}>
type ReviewLookup = Readonly<{
  employerOrganizationReference: string
  subjectReference: string
  evidenceId: string
}>
export type ReviewedIdentityEvidenceRequest = EmployeeLookup & Readonly<{evidenceId: string}>
export type ReviewedIdentityEvidenceBinding = ReviewedIdentityEvidenceRequest & Readonly<{
  employmentReference: string
  subjectReference: string
  revision: string
  sourceDigest: string
  approvalDigest: string
}>

export type ReviewedIdentityEvidenceProjection = Readonly<{
  revision: string
  reviewerReference: string
  claims: Readonly<Partial<Record<typeof reviewedNameClaims[number], string>>>
}>

/** Server-owned reads. The review reader must check current review authority and status. */
export interface ReviewedIdentityAuthority {
  resolveEmployee(input: EmployeeLookup): Promise<(EmployeeLookup & Readonly<{
    active: boolean
    employmentReference: string
    subjectReference: string
  }>) | undefined>
  readCurrentApprovedReview(input: ReviewLookup): Promise<(ReviewLookup & Readonly<{
    status: 'approved'
    revision: string
    reviewerReference: string
    sourceDigest: string
    claims: Readonly<Record<string, unknown>>
  }>) | undefined>
}

/** Shared by the trusted review source and readback. A digest identifies evidence; it does not approve any claim. */
export function digestReviewedIdentityEvidenceSource(
  anchor: IdentityEvidenceAnchor,
  protectedEvidence: Readonly<Record<string, unknown>>,
): string | undefined {
  const {legacyEncryptedClaims, verifiedAttachmentContentIds} = protectedEvidence
  if (typeof legacyEncryptedClaims !== 'string' || !legacyEncryptedClaims.trim()
      || !Array.isArray(verifiedAttachmentContentIds) || !verifiedAttachmentContentIds.length) return undefined
  try {
    for (const id of verifiedAttachmentContentIds) assertSha3_384EvidenceContentId(id)
  } catch {
    return undefined
  }
  return canonicalRequestDigest({
    evidenceId: anchor.evidenceId,
    employerOrganizationReference: anchor.employerOrganizationReference,
    subjectReference: anchor.subjectReference,
    recorderReference: anchor.employeeReference,
    groupAuthorizationReference: anchor.groupAuthorizationReference,
    recordedAt: anchor.recordedAt,
    legacyEncryptedClaims,
    verifiedAttachmentContentIds,
  })
}

function isReference(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && !/\s/u.test(value)
}

function readReviewedNameClaims(input: Readonly<Record<string, unknown>>) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return undefined
  const entries = Object.entries(input)
  if (!entries.length || entries.some(([name, value]) => !allowedNameClaims.has(name)
    || typeof value !== 'string' || value.length === 0 || value.trim() !== value)) return undefined
  return Object.freeze(Object.fromEntries(entries) as Partial<Record<typeof reviewedNameClaims[number], string>>)
}

export function createReviewedIdentityEvidenceReader(
  ledger: Pick<IdentityEvidenceLedger, 'read'>,
  vault: Pick<ConfidentialEvidenceVault, 'get'>,
  authority: ReviewedIdentityAuthority,
) {
  async function current({employerOrganizationReference, holderReference, evidenceId}: ReviewedIdentityEvidenceRequest) {
    if (![employerOrganizationReference, holderReference, evidenceId].every(isReference)) return undefined
    const employee = await authority.resolveEmployee({employerOrganizationReference, holderReference})
    if (employee?.active !== true || employee.employerOrganizationReference !== employerOrganizationReference
        || employee.holderReference !== holderReference || !isReference(employee.employmentReference)
        || !isReference(employee.subjectReference)) return undefined

    const {subjectReference, employmentReference} = employee
    const anchor = await ledger.read('identity-global', evidenceId)
    if (anchor?.status !== 'recorded' || anchor.evidenceId !== evidenceId
        || anchor.subjectReference !== subjectReference || anchor.employerOrganizationReference !== employerOrganizationReference
        || !Array.isArray(anchor.targetKinds) || !anchor.targetKinds.includes('subject')) return undefined
    const evidence = await vault.get(evidenceId)
    const sourceDigest = evidence && digestReviewedIdentityEvidenceSource(anchor, evidence)
    if (!sourceDigest) return undefined

    const review = await authority.readCurrentApprovedReview({employerOrganizationReference, evidenceId, subjectReference})
    if (review?.status !== 'approved' || review.employerOrganizationReference !== employerOrganizationReference
        || review.evidenceId !== evidenceId || review.subjectReference !== subjectReference
        || review.sourceDigest !== sourceDigest || !isReference(review.revision) || !isReference(review.reviewerReference)) return undefined
    const claims = readReviewedNameClaims(review.claims)
    if (!claims) return undefined
    const {revision, reviewerReference} = review
    const binding: ReviewedIdentityEvidenceBinding = Object.freeze({
      employerOrganizationReference, holderReference, evidenceId, subjectReference, employmentReference, revision, sourceDigest,
      approvalDigest: canonicalRequestDigest({reviewerReference, claims}),
    })
    return {binding, projection: Object.freeze({revision, reviewerReference, claims})}
  }

  return {
    async bind(input: ReviewedIdentityEvidenceRequest) {
      return (await current(input))?.binding
    },
    async read(binding: ReviewedIdentityEvidenceBinding) {
      const approved = await current(binding)
      if (!approved || approved.binding.employmentReference !== binding.employmentReference
          || approved.binding.subjectReference !== binding.subjectReference || approved.binding.revision !== binding.revision
          || approved.binding.sourceDigest !== binding.sourceDigest || approved.binding.approvalDigest !== binding.approvalDigest) return undefined
      return approved.projection
    },
  }
}
