// Flow contract and journey: 1) enroll the loopback Gateway in a real local Fabric network; 2) record employer evidence through the SDK; 3) allow only the addressed issuer to read and confirm; 4) require its verified ML-DSA-65 proof for wallet eligibility; 5) revoke through the SDK and deny new and existing wallet bindings; 6) prove terminal readback and commit the identity anchor. Authorization and persistence invariants: actors come from the authenticated session, the channel is server-derived, confidential claims stay outside Fabric, and all successful ledger writes have authoritative readback and orderer transaction evidence.
// With the SOS composition enabled, verify the signed review receipt and redeem an OpenID4VCI offer with the enrolled holder key. Pending evidence, an unverified issuer proof and an unrelated employee cannot produce a receipt. A different wallet key and a committed revocation block redemption.
// Present the exact issued credential with the enrolled ML-DSA key and a fresh nonce. Consume the result once and deny a second pending presentation after Fabric commits the revocation.
// File the exact issued credential in the separate Personal index. Verify the source issuer's booklet proof after reopening protected storage and deny exports after the source qualification is revoked.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import {once} from 'node:events'
import {createServer} from 'node:http'
import {writeFile} from 'node:fs/promises'
import test from 'node:test'

import {CryptographyService, SyntheticConfidentialDocumentFixture} from 'antifraud-data-utils-ts'
import {QualificationAuthorityKind, QualificationLifecycleStatus, QualificationType, QualificationVerificationStatus}
  from 'antifraud-data-utils-ts/identity-assurance'
import {AntifraudGatewayClient} from 'antifraud-sdk-node-ts'
import {
  connectFabricGateway, createAntifraudGatewayHttpHandler, digestReviewedQualificationEvidenceSource,
  EducationQualificationGateway, FabricIdentityEvidenceLedger, FabricQualificationLedger,
  InMemoryAddressedReferenceIndex, InMemoryConfidentialEvidenceVault, StaticIssuerDirectory,
} from '../dist/index.js'
import {openSosQualificationHandoff} from './helpers/sos-reviewed-qualification-handoff.mjs'
import {openIssuedQualificationBooklet} from './helpers/issued-qualification-booklet.mjs'

const crypto = new CryptographyService({
  async getRandomBytes(count) {return randomBytes(count)},
  async digestString(value, algorithm) {return createHash(algorithm.replaceAll('-', '').toLowerCase()).update(value).digest('hex')},
  randomUUID,
})
const actor = (name, capabilities) => ({
  organizationReference: 'organization:' + name,
  tenantId: 'tenant:' + name,
  employeeReference: 'employee:' + name,
  active: true, groupReferences: ['group:qualification'], capabilities,
})

const required = name => {
  const value = process.env[name]?.trim()
  if (!value) throw new Error(`${name} is required for the unskipped local-network gate.`)
  return value
}

test('commits and reads the qualification lifecycle on the real local Fabric network', async t => {
  const connection = await connectFabricGateway({
    peerEndpoint: required('ANTIFRAUD_FABRIC_PEER_ENDPOINT'),
    peerHostAlias: required('ANTIFRAUD_FABRIC_PEER_HOST_ALIAS'),
    tlsRootCertificatePath: required('ANTIFRAUD_FABRIC_TLS_ROOT_CERT'),
    mspId: required('ANTIFRAUD_FABRIC_MSP_ID'),
    certificatePath: required('ANTIFRAUD_FABRIC_CERTIFICATE'),
    privateKeyPath: required('ANTIFRAUD_FABRIC_PRIVATE_KEY'),
    chaincodeName: 'qualification-evidence-sc',
  })
  const identityConnection = await connectFabricGateway({
    peerEndpoint: required('ANTIFRAUD_FABRIC_PEER_ENDPOINT'),
    peerHostAlias: required('ANTIFRAUD_FABRIC_PEER_HOST_ALIAS'),
    tlsRootCertificatePath: required('ANTIFRAUD_FABRIC_TLS_ROOT_CERT'),
    mspId: required('ANTIFRAUD_FABRIC_MSP_ID'),
    certificatePath: required('ANTIFRAUD_FABRIC_CERTIFICATE'),
    privateKeyPath: required('ANTIFRAUD_FABRIC_PRIVATE_KEY'),
    chaincodeName: 'identity-evidence-sc',
  })
  try {
    const ledger = new FabricQualificationLedger(connection.resolveContract)
    const evidenceId = `evidence:qualification:local-network:${Date.now()}`
    const employer = actor('local-employer', ['qualification-evidence:create'])
    const issuerCapabilities = ['qualification-inbox:list', 'qualification-evidence:decide']
    const issuer = actor('local-issuer', issuerCapabilities)
    const actors = new Map([['employer', employer], ['issuer', issuer], ['outsider', actor('outsider', issuerCapabilities)]])
    const request = {evidenceId, employerOrganizationReference: employer.organizationReference, holderReference: 'holder:local'}
    const employee = {...request, active: true, employmentReference: 'employment:local', subjectReference: 'person:opaque:local-network'}
    const confidentialClaims = {assertionKind: 'synthetic-employer-attestation'}
    const issuerKey = await crypto.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
    t.after(() => issuerKey.secretKeyBytes.fill(0))
    let verifiedProof
    let signedProof
    let signature
    const gateway = new EducationQualificationGateway({
      ledger, index: new InMemoryAddressedReferenceIndex(), vault: new InMemoryConfidentialEvidenceVault(),
      directory: new StaticIssuerDirectory([{
        legalIdentifier: 'SYNTHETIC-ISSUER', jurisdiction: 'CA',
        organizationReference: issuer.organizationReference, tenantId: issuer.tenantId,
        confirmationService: 'https://issuer.invalid/confirm',
      }]),
      reviewedQualificationAuthority: {
        resolveEmployee: async () => employee,
        readCurrentVerifiedIssuerProof: async () => {
          if (signature && await crypto.verifyBytes(signature, signedProof, issuerKey.publicJWKey)) return verifiedProof
        },
      },
    })
    const server = createServer(createAntifraudGatewayHttpHandler({
      gateway, resolveActor: async credential => actors.get(credential),
    }))
    t.after(() => server.close())
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const client = credential => new AntifraudGatewayClient({
      baseUrl: 'http://127.0.0.1:' + server.address().port,
      bearerCredential: async () => credential,
    })
    const issuerClient = client('issuer')
    const outsider = client('outsider')
    const sosModule = process.env.ANTIFRAUD_TEST_REVIEWED_WALLET_SOS_MODULE
    const sos = sosModule && await openSosQualificationHandoff(t, sosModule, {gateway, crypto, request, employee})
    const created = await client('employer').recordQualificationEvidence({
      evidenceId, subjectReference: employee.subjectReference,
      issuer: {legalIdentifier: 'SYNTHETIC-ISSUER', jurisdiction: 'CA'},
      qualificationReference: 'qualification:opaque:local-network',
      documentCid: SyntheticConfidentialDocumentFixture.attachment.contentId,
      confidentialClaims,
    })
    const channel = 'qualification-education-na'
    assert.equal(created.channel, channel)
    assert.equal(created.status, 'pending-issuer-confirmation')
    assert.deepEqual(await ledger.read(channel, evidenceId), created.anchor)
    assert.equal(Object.hasOwn(created.anchor, 'confidentialClaims'), false)
    assert.equal((await issuerClient.listClearingHouseInbox()).items[0].evidenceLocator, evidenceId)
    assert.deepEqual((await outsider.listClearingHouseInbox()).items, [])
    assert.deepEqual((await issuerClient.readClearingHouseEvidence(evidenceId)).confidentialClaims, confidentialClaims)
    await assert.rejects(outsider.readClearingHouseEvidence(evidenceId), /Invalid request/u)
    if (sos) assert.equal(await sos.readApproval(), undefined)

    const confirm = {decision: 'confirmed', issuerProofReference: 'proof:issuer:confirmation'}
    await assert.rejects(outsider.decideClearingHouseEvidence(evidenceId, confirm), /Invalid request/u)
    const updated = await issuerClient.decideClearingHouseEvidence(evidenceId, confirm)
    assert.equal(updated.status, 'confirmed')
    assert.deepEqual(await ledger.read(channel, evidenceId), updated.anchor)
    assert.equal(await gateway.bindReviewedQualificationEvidence(request), undefined)
    if (sos) assert.equal(await sos.readApproval(), undefined)
    const organization = {organizationReference: issuer.organizationReference,
      legalIdentifier: 'SYNTHETIC-ISSUER', jurisdiction: 'CA'}
    const qualification = {
      id: created.anchor.qualificationReference, subjectReference: employee.subjectReference,
      type: QualificationType.Certificate, identifier: {value: created.anchor.qualificationReference},
      code: {system: 'https://example.invalid/qualifications', code: 'training-certificate'},
      issuer: organization, lifecycleStatus: QualificationLifecycleStatus.Active,
      proofs: [{...organization, id: confirm.issuerProofReference, proofReference: confirm.issuerProofReference,
        authorityKind: QualificationAuthorityKind.QualificationIssuer, verificationStatus: QualificationVerificationStatus.Verified,
        verifiedAt: updated.anchor.updatedAt}],
    }
    verifiedProof = {
      evidenceId, employerOrganizationReference: employer.organizationReference, subjectReference: employee.subjectReference,
      issuerOrganizationReference: issuer.organizationReference, issuerProofReference: confirm.issuerProofReference,
      qualificationReference: created.anchor.qualificationReference, revision: 'approval:local',
      sourceDigest: digestReviewedQualificationEvidenceSource(updated.anchor, confidentialClaims), qualification,
    }
    signedProof = Buffer.from(JSON.stringify(verifiedProof))
    signature = await crypto.signBytes(signedProof, issuerKey.secretKeyBytes, 'ML-DSA-65')
    const binding = await gateway.bindReviewedQualificationEvidence(request)
    assert.equal(binding.employmentReference, employee.employmentReference)
    assert.equal((await gateway.readReviewedQualificationEvidence(binding)).revision, verifiedProof.revision)
    let redeemAfterRevocation
    let presentAfterRevocation
    let credential
    let booklet
    if (sos) {
      const receipt = await sos.readApproval()
      assert.equal(receipt.walletKeyThumbprint, sos.walletKeyThumbprint)
      assert.deepEqual(receipt.qualification, {...qualification, subjectReference: request.holderReference})
      assert.equal(await sos.readApproval({employeeId: 'employee:unrelated'}), undefined)
      await sos.checkDurableAdmission()
      const foreignWallet = await crypto.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
      t.after(() => foreignWallet.secretKeyBytes.fill(0))
      const redeemAsForeign = await sos.prepareRedemption(foreignWallet)
      const denied = await redeemAsForeign()
      assert.equal(denied.status, 400)
      assert.deepEqual(await denied.json(), {error: 'credential_request_denied'})
      const redeem = await sos.prepareRedemption()
      credential = await sos.verifyIssuedQualification(await redeem(), issuer.organizationReference)
      const present = await sos.preparePresentation(credential)
      const verified = await present()
      assert.equal(verified.status, 200)
      assert.deepEqual(await verified.json(), {outcome: 'verified'})
      assert.equal((await present()).status, 403)
      booklet = await openIssuedQualificationBooklet(t, {credential, qualification, holderReference: request.holderReference,
        issuerKey, crypto, localTls: sos.localTls,
        isCurrent: async () => Boolean(await gateway.readReviewedQualificationEvidence(binding))})
    }

    const revoke = {decision: 'revoked', issuerProofReference: 'proof:issuer:revocation'}
    await assert.rejects(outsider.decideClearingHouseEvidence(evidenceId, revoke), /Invalid request/u)
    let revoked
    const commitRevocation = async () => {
      if (sos) {
        redeemAfterRevocation = await sos.prepareRedemption()
        presentAfterRevocation = await sos.preparePresentation(credential)
      }
      revoked = await issuerClient.decideClearingHouseEvidence(evidenceId, revoke)
    }
    const portal = process.env.ANTIFRAUD_TEST_QUALIFICATION_PERSONAL_ROOT
    if (portal) {
      assert.ok(booklet, 'The Personal browser requires the exact issued SOS qualification.')
      await booklet.verifyInBrowser(portal, required('ANTIFRAUD_TEST_PLAYWRIGHT_MODULE'), commitRevocation)
    } else {
      assert.notEqual(process.env.ANTIFRAUD_TEST_QUALIFICATION_PRINTED_QR, 'true', 'Printed verification requires the Personal browser.')
      await commitRevocation()
    }
    assert.equal(revoked.status, 'revoked')
    assert.deepEqual(await ledger.read(channel, evidenceId), {
      ...updated.anchor, status: 'revoked', issuerProofReference: revoke.issuerProofReference,
      updatedAt: revoked.anchor.updatedAt,
    })
    assert.equal((await issuerClient.listClearingHouseInbox()).items[0].lifecycleStatus, 'revoked')
    assert.equal(await gateway.bindReviewedQualificationEvidence(request), undefined)
    assert.equal(await gateway.readReviewedQualificationEvidence(binding), undefined)
    if (sos) {
      assert.equal(await sos.readApproval(), undefined)
      const deniedCredential = await redeemAfterRevocation()
      assert.equal(deniedCredential.status, 400)
      assert.deepEqual(await deniedCredential.json(), {error: 'credential_request_denied'})
      const deniedPresentation = await presentAfterRevocation()
      assert.equal(deniedPresentation.status, 403)
      assert.deepEqual(await deniedPresentation.json(), {error: 'access_denied'})
      await booklet.verifyWithdrawal()
    }
    await assert.rejects(issuerClient.decideClearingHouseEvidence(evidenceId, confirm), /Invalid request/u)
    assert.equal((await ledger.read(channel, evidenceId)).status, 'revoked')

    const identityLedger = new FabricIdentityEvidenceLedger(identityConnection.resolveContract)
    const identityEvidenceId = `identity-evidence:local-network:${Date.now()}`
    const identityAnchor = {
      evidenceId: identityEvidenceId,
      subjectReference: 'person:opaque:local-network',
      employerOrganizationReference: 'organization:local-employer',
      employeeReference: 'employee:local-controller',
      groupAuthorizationReference: 'authorization:local-controller-evidence',
      targetKinds: ['predicate'], status: 'recorded',
      employerProofReference: `proof:employer:${identityEvidenceId}`,
      recordedAt: '2027-01-15T08:00:00.000Z',
    }
    const identityCreated = await identityLedger.create('identity-global', identityAnchor)
    assert.match(identityCreated.transactionId, /^[a-f0-9]{64}$/u)
    assert.deepEqual(await identityLedger.read('identity-global', identityEvidenceId), identityAnchor)
    const qualificationTransactions = [created.transactionId, updated.transactionId, revoked.transactionId]
    for (const id of qualificationTransactions) assert.match(id, /^[a-f0-9]{64}$/u)
    assert.equal(new Set([...qualificationTransactions, identityCreated.transactionId]).size, 4)
    const evidenceFile = process.env.ANTIFRAUD_FABRIC_TEST_EVIDENCE
    if (evidenceFile) {
      await writeFile(evidenceFile, JSON.stringify({
        [channel]: qualificationTransactions,
        'identity-global': [identityCreated.transactionId],
      }), {flag: 'wx', mode: 0o600})
    }
  } finally {
    identityConnection.close()
    connection.close()
  }
})
