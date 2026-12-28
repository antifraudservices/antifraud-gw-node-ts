// Flow contract and journey: 1) enroll the loopback Gateway in a real local Fabric network; 2) record employer evidence through the SDK; 3) allow only the addressed issuer to read and confirm; 4) require its verified ML-DSA-65 proof for wallet eligibility; 5) revoke through the SDK and deny new and existing wallet bindings; 6) prove terminal readback and commit the identity anchor. Authorization and persistence invariants: actors come from the authenticated session, the channel is server-derived, confidential claims stay outside Fabric, and all successful ledger writes have authoritative readback and orderer transaction evidence.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import {once} from 'node:events'
import {createServer} from 'node:http'
import {writeFile} from 'node:fs/promises'
import test from 'node:test'

import {CryptographyService, SyntheticConfidentialDocumentFixture} from 'antifraud-data-utils-ts'
import {AntifraudGatewayClient} from 'antifraud-sdk-node-ts'
import {
  connectFabricGateway, createAntifraudGatewayHttpHandler, digestReviewedQualificationEvidenceSource,
  EducationQualificationGateway, FabricIdentityEvidenceLedger, FabricQualificationLedger,
  InMemoryAddressedReferenceIndex, InMemoryConfidentialEvidenceVault, StaticIssuerDirectory,
} from '../dist/index.js'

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

    const confirm = {decision: 'confirmed', issuerProofReference: 'proof:issuer:confirmation'}
    await assert.rejects(outsider.decideClearingHouseEvidence(evidenceId, confirm), /Invalid request/u)
    const updated = await issuerClient.decideClearingHouseEvidence(evidenceId, confirm)
    assert.equal(updated.status, 'confirmed')
    assert.deepEqual(await ledger.read(channel, evidenceId), updated.anchor)
    assert.equal(await gateway.bindReviewedQualificationEvidence(request), undefined)
    verifiedProof = {
      evidenceId, employerOrganizationReference: employer.organizationReference, subjectReference: employee.subjectReference,
      issuerOrganizationReference: issuer.organizationReference, issuerProofReference: confirm.issuerProofReference,
      qualificationReference: created.anchor.qualificationReference, revision: 'approval:local',
      sourceDigest: digestReviewedQualificationEvidenceSource(updated.anchor, confidentialClaims),
    }
    signedProof = Buffer.from(JSON.stringify(verifiedProof))
    signature = await crypto.signBytes(signedProof, issuerKey.secretKeyBytes, 'ML-DSA-65')
    const binding = await gateway.bindReviewedQualificationEvidence(request)
    assert.equal(binding.employmentReference, employee.employmentReference)
    assert.equal((await gateway.readReviewedQualificationEvidence(binding)).revision, verifiedProof.revision)

    const revoke = {decision: 'revoked', issuerProofReference: 'proof:issuer:revocation'}
    await assert.rejects(outsider.decideClearingHouseEvidence(evidenceId, revoke), /Invalid request/u)
    const revoked = await issuerClient.decideClearingHouseEvidence(evidenceId, revoke)
    assert.equal(revoked.status, 'revoked')
    assert.deepEqual(await ledger.read(channel, evidenceId), {
      ...updated.anchor, status: 'revoked', issuerProofReference: revoke.issuerProofReference,
      updatedAt: revoked.anchor.updatedAt,
    })
    assert.equal((await issuerClient.listClearingHouseInbox()).items[0].lifecycleStatus, 'revoked')
    assert.equal(await gateway.bindReviewedQualificationEvidence(request), undefined)
    assert.equal(await gateway.readReviewedQualificationEvidence(binding), undefined)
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
