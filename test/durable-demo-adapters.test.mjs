// Flow contract: deployed Demo state survives a gateway runtime restart inside its governed Firestore-style namespace; ledger anchors, addressed references, controller state, sealed attachments and vault ciphertext never cross environment prefixes. A large object commits as one batch and an incomplete or different part cannot be read. A committed qualification revocation is terminal in both local ledger adapters.
import assert from 'node:assert/strict'
import test from 'node:test'

import {
  ConfidentialArtifactStore,
  GatewayDocumentAddressedReferenceIndex,
  GatewayDocumentConfidentialEvidenceVault,
  GatewayDocumentControllerAdministrationStore,
  GatewayDocumentIdentityEvidenceLedger,
  GatewayDocumentObjectBackend,
  GatewayDocumentQualificationLedger,
  InMemoryGatewayDocumentBackend,
  InMemoryQualificationLedger,
  NamespacedGatewayDocumentStore,
  OrganizationControllerGateway,
} from '../dist/index.js'

const actor = Object.freeze({
  tenantId: 'tenant:demo',
  organizationReference: 'organization:demo',
  employeeReference: 'employee:controller',
  active: true,
  groupReferences: ['group:controller'],
  capabilities: ['controller.organization.read', 'controller.structure.write'],
})

test('reloads virtual-ledger anchors, routing, vault and controller state after adapter reconstruction', async () => {
  const backend = new InMemoryGatewayDocumentBackend()
  const documents = new NamespacedGatewayDocumentStore(backend, 'antifraud_demo_')
  const qualification = new GatewayDocumentQualificationLedger(documents)
  const identity = new GatewayDocumentIdentityEvidenceLedger(documents)
  const index = new GatewayDocumentAddressedReferenceIndex(documents)
  const wallet = {
    async protectArtifact(_owner, bytes) { return `sealed:${Buffer.from(bytes).toString('base64url')}` },
    async unprotectArtifact(_owner, sealed) { return Buffer.from(sealed.slice(7), 'base64url') },
  }
  const vault = new GatewayDocumentConfidentialEvidenceVault(documents, wallet, 'host:demo')
  const controller = new OrganizationControllerGateway({
    store: new GatewayDocumentControllerAdministrationStore(documents),
  })
  const qualificationAnchor = {
    evidenceId: 'evidence:one', subjectReference: 'subject:one',
    employerOrganizationReference: 'organization:demo',
    issuerOrganizationReference: 'organization:issuer',
    qualificationReference: 'qualification:one', documentCid: 'zOpaque',
    status: 'pending-issuer-confirmation', employerProofReference: 'proof:employer:one',
    recordedAt: '2026-10-18T00:00:00.000Z', updatedAt: '2026-10-18T00:00:00.000Z',
  }
  const identityAnchor = {
    evidenceId: 'identity:one', subjectReference: 'subject:one',
    employerOrganizationReference: 'organization:demo', employeeReference: 'employee:controller',
    groupAuthorizationReference: 'authorization:one', targetKinds: ['predicate'],
    status: 'recorded', employerProofReference: 'proof:employer:identity',
    recordedAt: '2026-10-18T00:00:00.000Z',
  }
  const addressed = {
    destinationOrganizationReference: 'organization:issuer', evidenceLocator: 'evidence:one',
    sourceHostReference: 'host:demo', channelFamily: 'qualification-education',
    lifecycleStatus: 'pending-issuer-confirmation', deliveryState: 'queued',
    attemptCount: 0, queuedAt: '2026-10-18T00:00:00.000Z',
  }

  await qualification.create('qualification-education-na', qualificationAnchor)
  await identity.create('identity-global', identityAnchor)
  await index.put(addressed, {channel: 'qualification-education-na'})
  const confidentialClaims = {qualification: {classification: {system: 'urn:example:qualification', code: 'SECRET-CODE'}}}
  await vault.put('evidence:one', confidentialClaims)
  await controller.createDepartment({actor, name: 'Evidence review'})

  const restartedDocuments = new NamespacedGatewayDocumentStore(backend, 'antifraud_demo_')
  assert.deepEqual(
    await new GatewayDocumentQualificationLedger(restartedDocuments)
      .read('qualification-education-na', 'evidence:one'),
    qualificationAnchor,
  )
  assert.deepEqual(
    await new GatewayDocumentIdentityEvidenceLedger(restartedDocuments)
      .read('identity-global', 'identity:one'),
    identityAnchor,
  )
  assert.deepEqual(
    await new GatewayDocumentAddressedReferenceIndex(restartedDocuments)
      .listForDestination('organization:issuer'),
    [addressed],
  )
  const evidenceKey = Buffer.from('evidence:one').toString('base64url')
  const storedEvidence = await restartedDocuments.read('confidential_evidence', evidenceKey)
  assert.equal(JSON.stringify(storedEvidence).includes('SECRET-CODE'), false)
  const restartedVault = new GatewayDocumentConfidentialEvidenceVault(restartedDocuments, wallet, 'host:demo')
  assert.equal(await restartedVault.has('evidence:one'), true)
  assert.deepEqual(await restartedVault.get('evidence:one'), confidentialClaims)
  const restartedController = new OrganizationControllerGateway({
    store: new GatewayDocumentControllerAdministrationStore(restartedDocuments),
  })
  assert.equal((await restartedController.readWorkspace({actor})).departments[0]?.name, 'Evidence review')
})

test('commits one concurrent revocation and prevents reopening in both local qualification ledgers', async () => {
  const documents = new NamespacedGatewayDocumentStore(new InMemoryGatewayDocumentBackend(), 'antifraud_demo_')
  const channel = 'qualification-education-na'
  const evidenceId = 'evidence:revocation'
  const anchor = {
    evidenceId, status: 'pending-issuer-confirmation',
    updatedAt: '2026-10-18T00:00:00.000Z',
  }
  const confirm = {
    status: 'confirmed', issuerProofReference: 'proof:confirmation',
    updatedAt: '2026-10-19T00:00:00.000Z',
  }
  const revoke = {
    status: 'revoked', issuerProofReference: 'proof:revocation',
    updatedAt: '2026-10-20T00:00:00.000Z',
  }

  for (const ledger of [new InMemoryQualificationLedger(), new GatewayDocumentQualificationLedger(documents)]) {
    await ledger.create(channel, anchor)
    await ledger.update(channel, evidenceId, confirm)
    const results = await Promise.allSettled([
      ledger.update(channel, evidenceId, revoke),
      ledger.update(channel, evidenceId, revoke),
    ])
    assert.equal(results.filter(result => result.status === 'fulfilled').length, 1)
    assert.match(results.find(result => result.status === 'rejected').reason.message, /transition/u)
    await assert.rejects(ledger.update(channel, evidenceId, confirm), /transition/u)
    assert.deepEqual(await ledger.read(channel, evidenceId), {...anchor, ...revoke})
  }
})

test('reloads only wallet-sealed attachment content through the durable object adapter', async () => {
  const backend = new InMemoryGatewayDocumentBackend()
  const documents = new NamespacedGatewayDocumentStore(backend, 'antifraud_demo_')
  const wallet = {
    async protectArtifact(_owner, bytes) { return `sealed:${Buffer.from(bytes).toString('base64url')}` },
    async unprotectArtifact(_owner, sealed) { return Buffer.from(sealed.slice(7), 'base64url') },
  }
  const first = new ConfidentialArtifactStore({
    objects: new GatewayDocumentObjectBackend(documents), wallet, objectPrefix: 'attachments/',
  })
  const bytes = Buffer.from('%PDF-1.4\nsynthetic\n%%EOF')
  await first.put({
    artifactId: 'artifact:one', organizationReference: 'organization:demo',
    mediaType: 'application/pdf', fileName: 'synthetic.pdf', bytes,
  })

  const restarted = new ConfidentialArtifactStore({
    objects: new GatewayDocumentObjectBackend(documents), wallet, objectPrefix: 'attachments/',
  })
  assert.deepEqual(
    await restarted.get('artifact:one', 'organization:demo'),
    {mediaType: 'application/pdf', fileName: 'synthetic.pdf', bytes},
  )
})


test('commits large sealed objects atomically and refuses missing or altered parts', async () => {
  const documents = new NamespacedGatewayDocumentStore(new InMemoryGatewayDocumentBackend(), 'antifraud_demo_')
  const objects = new GatewayDocumentObjectBackend(documents)
  const chunkSize = 512 * 1024
  const large = '\uFEFF' + 'a'.repeat(chunkSize - 3) + 'b'
  const name = 'synthetic-sealed-object'
  const objectId = Buffer.from(name).toString('base64url')
  const part = offset => Buffer.from([objectId, String(offset)].join('\u0000')).toString('base64url')
  const chunkCollection = 'sealed_object_chunks'
  await documents.create(chunkCollection, part(chunkSize), {encoded: Buffer.from('b').toString('base64')})
  await assert.rejects(objects.put(name, large), /already exists/u)
  assert.equal(await objects.get(name), undefined)
  assert.equal(await documents.read(chunkCollection, part(0)), undefined)

  const savedName = 'independent-sealed-object'
  await objects.put(savedName, large)
  const reopened = new GatewayDocumentObjectBackend(documents)
  assert.equal(await reopened.get(savedName), large)
  const savedId = Buffer.from(savedName).toString('base64url')
  const lastPart = Buffer.from([savedId, String(chunkSize)].join('\u0000')).toString('base64url')
  await documents.write(chunkCollection, lastPart, {encoded: ''})
  await assert.rejects(reopened.get(savedName), /Invalid sealed object part/u)
  await documents.write(chunkCollection, lastPart, {encoded: Buffer.from('c').toString('base64')})
  await assert.rejects(reopened.get(savedName), /Invalid sealed object digest/u)
})
