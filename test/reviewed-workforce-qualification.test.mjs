// Flow contract: wallet issuance binds the registered holder's current employment to a confirmed qualification and the exact verified issuer proof. Pending evidence, a locator without an independently verified proof, cross-employee evidence and changes to proof, protected evidence or employment cannot authorize issuance.
import assert from 'node:assert/strict'
import test from 'node:test'
import {SyntheticConfidentialDocumentFixture} from 'antifraud-data-utils-ts'
import {QualificationAuthorityKind, QualificationLifecycleStatus, QualificationType, QualificationVerificationStatus}
  from 'antifraud-data-utils-ts/identity-assurance'
import * as gatewayModule from '../dist/index.js'

const {
  EducationQualificationGateway, InMemoryAddressedReferenceIndex,
  InMemoryQualificationLedger, InMemoryConfidentialEvidenceVault, StaticIssuerDirectory,
} = gatewayModule
const employer = {
  tenantId: 'tenant:employer', organizationReference: 'org:employer', employeeReference: 'employee:reviewer',
  active: true, groupReferences: ['group:employer'], capabilities: ['qualification-evidence:create'],
}
const issuer = {
  tenantId: 'tenant:issuer', organizationReference: 'org:issuer', employeeReference: 'employee:issuer-reviewer',
  active: true, groupReferences: ['group:issuer'], capabilities: ['qualification-evidence:decide'],
}
const request = {
  employerOrganizationReference: 'org:employer', holderReference: 'holder:registered', evidenceId: 'evidence:qualification',
}
const employee = {...request, active: true, employmentReference: 'employment:current', subjectReference: 'person:employee'}
const proofReference = 'proof:verified-issuer'
const protectedClaims = {assertionKind: 'employer-attestation'}

async function prepare({enableAuthority = true} = {}) {
  const ledger = new InMemoryQualificationLedger()
  const vault = new InMemoryConfidentialEvidenceVault()
  const trust = {employee, verifiedProof: undefined, substituteProtectedRead: false}
  const gateway = new EducationQualificationGateway({
    ledger, index: new InMemoryAddressedReferenceIndex(),
    vault: {
      put: (id, claims) => vault.put(id, claims),
      has: id => vault.has(id),
      get: id => trust.substituteProtectedRead ? {assertionKind: 'changed'} : vault.get(id),
    },
    directory: new StaticIssuerDirectory([{
      legalIdentifier: 'UNIVERSITY-1', jurisdiction: 'ES', organizationReference: 'org:issuer',
      tenantId: 'tenant:issuer', confirmationService: 'https://issuer.invalid/confirm',
    }]),
    reviewedQualificationAuthority: enableAuthority ? {
      resolveEmployee: async () => trust.employee,
      readCurrentVerifiedIssuerProof: async () => trust.verifiedProof,
    } : undefined,
  })
  await gateway.recordEmployerEvidence({
    actor: employer, evidenceId: request.evidenceId, subjectReference: employee.subjectReference,
    issuer: {legalIdentifier: 'UNIVERSITY-1', jurisdiction: 'ES'},
    qualificationReference: 'qualification:recorded',
    documentCid: SyntheticConfidentialDocumentFixture.attachment.contentId,
    confidentialClaims: protectedClaims,
  })
  async function decide(decision) {
    return gateway.recordIssuerDecision({actor: issuer, evidenceLocator: request.evidenceId, decision, issuerProofReference: proofReference})
  }
  async function confirmWithProof({anchor} = {}) {
    anchor ??= (await decide('confirmed')).anchor
    const {evidenceId, employerOrganizationReference, issuerOrganizationReference, subjectReference, qualificationReference} = anchor
    trust.verifiedProof = {
      evidenceId, employerOrganizationReference, issuerOrganizationReference, subjectReference, qualificationReference,
      issuerProofReference: proofReference, revision: 'approval:current',
      sourceDigest: gatewayModule.digestReviewedQualificationEvidenceSource(anchor, protectedClaims),
    }
  }
  return {gateway, trust, decide, confirmWithProof}
}

test('issuer confirmation needs a current verified proof before it can bind an employer wallet offer', async () => {
  const {gateway, decide, confirmWithProof} = await prepare()
  assert.equal(await gateway.bindReviewedQualificationEvidence(request), undefined)
  const confirmed = await decide('confirmed')
  assert.equal(await gateway.bindReviewedQualificationEvidence(request), undefined)
  await confirmWithProof(confirmed)
  const binding = await gateway.bindReviewedQualificationEvidence(request)
  assert.equal(binding.employmentReference, employee.employmentReference)
  assert.deepEqual(await gateway.readReviewedQualificationEvidence(binding), {
    qualificationReference: 'qualification:recorded', issuerOrganizationReference: 'org:issuer',
    issuerProofReference: proofReference, revision: 'approval:current',
  })
})

test('cross-subject and mismatched proof or protected source are ineligible', async () => {
  const {gateway, trust, confirmWithProof} = await prepare()
  await confirmWithProof()
  const verifiedProof = trust.verifiedProof
  trust.employee = {...employee, subjectReference: 'person:another'}
  assert.equal(await gateway.bindReviewedQualificationEvidence(request), undefined)
  trust.employee = employee
  for (const [field, value] of Object.entries({
    subjectReference: 'person:another', issuerOrganizationReference: 'org:another',
    issuerProofReference: 'proof:another', qualificationReference: 'qualification:another',
    employerOrganizationReference: 'org:another', sourceDigest: 'wrong',
  })) {
    trust.verifiedProof = {...verifiedProof, [field]: value}
    assert.equal(await gateway.bindReviewedQualificationEvidence(request), undefined, field)
  }
  trust.verifiedProof = verifiedProof
  trust.substituteProtectedRead = true
  assert.equal(await gateway.bindReviewedQualificationEvidence(request), undefined)
})

test('offer readback rejects replacement employment, proof revision and issuer revocation', async () => {
  const {gateway, trust, decide, confirmWithProof} = await prepare()
  await confirmWithProof()
  const binding = await gateway.bindReviewedQualificationEvidence(request)
  trust.employee = {...employee, employmentReference: 'employment:replacement'}
  assert.equal(await gateway.readReviewedQualificationEvidence(binding), undefined)
  trust.employee = employee
  const proof = trust.verifiedProof
  trust.verifiedProof = {...proof, revision: 'approval:replacement'}
  assert.equal(await gateway.readReviewedQualificationEvidence(binding), undefined)
  trust.verifiedProof = proof
  await decide('revoked')
  assert.equal(await gateway.readReviewedQualificationEvidence(binding), undefined)
})

test('no host proof authority means no wallet qualification eligibility', async () => {
  const {gateway, confirmWithProof} = await prepare({enableAuthority: false})
  await confirmWithProof()
  assert.equal(await gateway.bindReviewedQualificationEvidence(request), undefined)
})

test('pins canonical qualification values and binds the projected subject and source proof', async () => {
  const {gateway, trust, confirmWithProof} = await prepare()
  await confirmWithProof()
  const sourceProof = trust.verifiedProof
  const organization = {organizationReference: sourceProof.issuerOrganizationReference, legalIdentifier: 'UNIVERSITY-1', jurisdiction: 'ES'}
  const qualification = {id: sourceProof.qualificationReference, subjectReference: sourceProof.subjectReference,
    type: QualificationType.Certificate, identifier: {value: sourceProof.qualificationReference},
    code: {system: 'https://example.invalid/qualifications', code: 'example-certificate'},
    issuer: organization, lifecycleStatus: QualificationLifecycleStatus.Active,
    proofs: [{...organization, id: proofReference, proofReference,
      authorityKind: QualificationAuthorityKind.QualificationIssuer, verificationStatus: QualificationVerificationStatus.Verified,
      verifiedAt: '2026-01-01T00:00:00.000Z'}],
  }
  trust.verifiedProof = {...sourceProof, qualification}
  const binding = await gateway.bindReviewedQualificationEvidence(request)
  assert.deepEqual((await gateway.readReviewedQualificationEvidence(binding)).qualification, qualification)
  trust.verifiedProof = {...sourceProof, qualification: {...qualification, code: {...qualification.code, code: 'replacement'}}}
  assert.equal(await gateway.readReviewedQualificationEvidence(binding), undefined)
  trust.verifiedProof = {...sourceProof, qualification: {...qualification, subjectReference: 'person:another'}}
  assert.equal(await gateway.bindReviewedQualificationEvidence(request), undefined)
})
