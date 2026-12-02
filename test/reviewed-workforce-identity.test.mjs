// Flow contract: issuance can bind only a current authorized review on the holder's exact protected employee evidence. Approval, employment, evidence and claims are reread at redemption.
import assert from 'node:assert/strict'
import {randomUUID} from 'node:crypto'
import test from 'node:test'
import {SchemaOrgPersonClaim, SyntheticConfidentialDocumentFixture} from 'antifraud-data-utils-ts'
import {
  digestReviewedIdentityEvidenceSource,
  EducationQualificationGateway,
  InMemoryAddressedReferenceIndex,
  InMemoryConfidentialEvidenceVault,
  InMemoryIdentityEvidenceLedger,
  InMemoryQualificationLedger,
  StaticIssuerDirectory,
} from '../dist/index.js'

async function reviewedEvidence() {
  const request = Object.freeze({employerOrganizationReference: randomUUID(), holderReference: randomUUID(), evidenceId: randomUUID()})
  const anchor = Object.freeze({
    evidenceId: request.evidenceId, employerOrganizationReference: request.employerOrganizationReference,
    subjectReference: randomUUID(), employeeReference: randomUUID(), groupAuthorizationReference: randomUUID(),
    targetKinds: ['subject'], status: 'recorded', employerProofReference: `proof:employer:${request.evidenceId}`,
    recordedAt: new Date().toISOString(),
  })
  const evidence = Object.freeze({
    legacyEncryptedClaims: 'test-sealed-evidence', verifiedAttachmentContentIds: [SyntheticConfidentialDocumentFixture.attachment.contentId],
  })
  const identityLedger = new InMemoryIdentityEvidenceLedger()
  const vault = new InMemoryConfidentialEvidenceVault()
  await identityLedger.create('identity-global', anchor)
  await vault.put(anchor.evidenceId, evidence)
  let employee = {
    employerOrganizationReference: anchor.employerOrganizationReference, holderReference: request.holderReference,
    employmentReference: randomUUID(), subjectReference: anchor.subjectReference, active: true,
  }
  let approvedReview = {
    employerOrganizationReference: anchor.employerOrganizationReference, evidenceId: anchor.evidenceId,
    subjectReference: anchor.subjectReference, status: 'approved', revision: randomUUID(), reviewerReference: randomUUID(),
    sourceDigest: digestReviewedIdentityEvidenceSource(anchor, evidence),
    claims: {[SchemaOrgPersonClaim.GivenName]: 'Review', [SchemaOrgPersonClaim.FamilyName]: 'Example'},
  }
  const createGateway = evidenceVault => new EducationQualificationGateway({
    identityLedger, vault: evidenceVault, ledger: new InMemoryQualificationLedger(), index: new InMemoryAddressedReferenceIndex(),
    directory: new StaticIssuerDirectory([]),
    reviewedIdentityAuthority: {
      resolveEmployee: async () => employee,
      readCurrentApprovedReview: async () => approvedReview,
    },
  })
  return {
    request, evidence, gateway: createGateway(vault), review: approvedReview,
    setEmployee: patch => { employee = {...employee, ...patch} },
    setApproval: patch => { approvedReview = patch ? {...approvedReview, ...patch} : undefined },
    async gatewayWithDifferentSource(newEvidence) {
      const otherVault = new InMemoryConfidentialEvidenceVault()
      await otherVault.put(anchor.evidenceId, newEvidence)
      return createGateway(otherVault)
    },
  }
}

test('binds only the exactly approved revision and reads current protected claims without exposing the upload', async () => {
  const {gateway, request, review} = await reviewedEvidence()
  const binding = await gateway.bindReviewedIdentityEvidence(request)
  assert.ok(binding)
  assert.equal(binding.revision, review.revision)
  assert.equal(binding.claims, undefined)
  assert.deepEqual(await gateway.readReviewedIdentityEvidence(binding), {
    revision: review.revision, reviewerReference: review.reviewerReference, claims: review.claims,
  })
})

test('rejects a wrong employer, wrong holder, inactive employee or different target', async () => {
  const {gateway, request, setEmployee} = await reviewedEvidence()
  const wrongEmployer = randomUUID()
  assert.equal(await gateway.bindReviewedIdentityEvidence({...request, employerOrganizationReference: wrongEmployer}), undefined)
  setEmployee({employerOrganizationReference: wrongEmployer})
  assert.equal(await gateway.bindReviewedIdentityEvidence({...request, employerOrganizationReference: wrongEmployer}), undefined)
  setEmployee({employerOrganizationReference: request.employerOrganizationReference})
  assert.equal(await gateway.bindReviewedIdentityEvidence({...request, holderReference: randomUUID()}), undefined)
  setEmployee({active: false})
  assert.equal(await gateway.bindReviewedIdentityEvidence(request), undefined)
  setEmployee({active: true, subjectReference: randomUUID()})
  assert.equal(await gateway.bindReviewedIdentityEvidence(request), undefined)
})

test('an upload and employer proof locator cannot stand in for approved claims', async () => {
  const {gateway, request, setApproval} = await reviewedEvidence()
  setApproval({revision: ''})
  assert.equal(await gateway.bindReviewedIdentityEvidence(request), undefined)
  setApproval(undefined)
  assert.equal(await gateway.bindReviewedIdentityEvidence(request), undefined)
})

test('rejects a changed employment, approval revision, approved claims or protected source at redemption', async () => {
  const {gateway, request, review, setEmployee, setApproval, gatewayWithDifferentSource, evidence} = await reviewedEvidence()
  const binding = await gateway.bindReviewedIdentityEvidence(request)
  assert.ok(binding)
  setEmployee({employmentReference: randomUUID()})
  assert.equal(await gateway.readReviewedIdentityEvidence(binding), undefined)
  setEmployee({employmentReference: binding.employmentReference})
  setApproval({revision: randomUUID()})
  assert.equal(await gateway.readReviewedIdentityEvidence(binding), undefined)
  setApproval({revision: review.revision, claims: {...review.claims, [SchemaOrgPersonClaim.Name]: 'Changed'}})
  assert.equal(await gateway.readReviewedIdentityEvidence(binding), undefined)
  setApproval({claims: review.claims})
  const replacedSource = await gatewayWithDifferentSource({...evidence, legacyEncryptedClaims: 'replacement-protected-evidence'})
  assert.equal(await replacedSource.readReviewedIdentityEvidence(binding), undefined)
})

test('the review can return evidence-backed names and cannot substitute the editable alternate name', async () => {
  const {gateway, request, review, setApproval} = await reviewedEvidence()
  setApproval({claims: {...review.claims, [SchemaOrgPersonClaim.AlternateName]: 'Editable'}})
  assert.equal(await gateway.bindReviewedIdentityEvidence(request), undefined)
})
