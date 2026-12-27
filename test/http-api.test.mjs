// Flow contract: authenticated BFFs call the neutral evidence and controller APIs without supplying actor, organization, zone, channel or smart-contract authority; the server resolves authority, records evidence, maintains organization Place and Service state, publishes only a coherent public catalog, exposes only the addressed issuer inbox and persists decisions. Unknown credentials and browser-supplied authority fail closed. HTTP failures expose safe validation messages and keep internal exception details private. Identical confidential invoices uploaded by verified organizations remain independently retrievable. A separately authenticated ERP installation discovers and retrieves a disclosed original until the source revokes the grant.
import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import test from 'node:test'
import {
  SyntheticConfidentialDocumentFixture,
  buildDidCommInlineBinaryAttachment,
  buildSha3_384EvidenceContentIdFromDigest,
} from 'antifraud-data-utils-ts'
import { NodeManagedWallet } from 'antifraud-sdk-node-ts'
import {
  ConfidentialArtifactStore,
  DocumentDisclosureManager,
  InMemoryDocumentDisclosureRepository,
  EducationQualificationGateway,
  InMemoryAddressedReferenceIndex,
  InMemoryConfidentialEvidenceVault,
  InMemoryControllerAdministrationStore,
  InMemoryGatewayObjectBackend,
  InMemoryIdentityEvidenceLedger,
  InMemoryQualificationLedger,
  OrganizationControllerGateway,
  StaticIssuerDirectory,
  createAntifraudGatewayHttpHandler,
  parsePublicOrganizationCredentials,
} from '../dist/index.js'

const actors = new Map([
  ['employer-token', {
    tenantId: 'tenant-employer', organizationReference: 'org:employer', employeeReference: 'employee:reviewer',
    active: true, groupReferences: ['group:qualification-evidence'],
    capabilities: ['qualification-evidence:create', 'confidential-artifact:write', 'confidential-artifact:read'],
  }],
  ['issuer-token', {
    tenantId: 'tenant-issuer', organizationReference: 'org:issuer', employeeReference: 'employee:issuer-reviewer',
    active: true, groupReferences: ['group:qualification-decisions'], capabilities: ['qualification-inbox:list', 'qualification-evidence:decide'],
  }],
  ['identity-token', {
    tenantId: 'tenant-employer', organizationReference: 'org:employer', employeeReference: 'employee:identity-reviewer',
    assignmentReference: 'assignment:identity-reviewer', active: true,
    groupReferences: ['group:controller-created-identity-reviewers'], capabilities: ['identity.evidence.record'],
    groupAuthorization: {
      groupReference: 'group:controller-created-identity-reviewers',
      authorizationReference: 'authorization:controller:identity-reviewers',
      controllerReference: 'controller:employer', status: 'active', capabilities: ['identity.evidence.record'],
    },
  }],
  ['controller-token', {
    tenantId: 'tenant-employer', organizationReference: 'org:employer', employeeReference: 'employee:controller',
    active: true, groupReferences: ['group:controllers'],
    capabilities: ['controller.organization.read', 'controller.structure.write', 'controller.workforce.write', 'controller.catalog.publish'],
  }],
])

test('correlates an authentication rejection without logging credentials or URL parameters', async t => {
  const errorLog = t.mock.method(console, 'error', () => {})
  const server = createServer(createAntifraudGatewayHttpHandler({
    resolveActor: async () => undefined,
  }))
  t.after(() => server.close())
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const response = await fetch(`http://127.0.0.1:${server.address().port}/v1/identity/evidence?identifier=sensitive-example`, {
    method: 'POST',
    headers: { authorization: 'Bearer synthetic-unregistered-token' },
  })
  assert.equal(response.status, 401)
  assert.deepEqual(await response.json(), { error: 'Authentication is required.' })
  assert.equal(errorLog.mock.callCount(), 1)
  const line = errorLog.mock.calls[0].arguments[0]
  const event = JSON.parse(line)
  assert.equal(event.event, 'http_auth_rejected')
  assert.equal(event.reason, 'bearer_unrecognized')
  assert.equal(event.status, 401)
  assert.ok(event.requestId)
  assert.equal(response.headers.get('x-request-id'), event.requestId)
  assert.doesNotMatch(line, /synthetic-unregistered-token|sensitive-example/)
})

test('keeps internal exception details out of HTTP errors', async t => {
  const server = createServer(createAntifraudGatewayHttpHandler({
    resolveActor: async () => actors.get('issuer-token'),
    gateway: {
      listIssuerInbox: async () => { throw new Error('Internal lookup failed at private-repository/fixture-record') },
    },
  }))
  t.after(() => server.close())
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const response = await fetch(`http://127.0.0.1:${server.address().port}/v1/clearing-house/inbox`, {
    headers: { authorization: 'Bearer issuer-token' },
  })
  assert.equal(response.status, 400)
  assert.deepEqual(await response.json(), { error: 'Invalid request.' })
})

test('binds exact protected identity document bytes to an active employee in the attestor organization', async t => {
  const identityActor = actors.get('identity-token')
  const controllerActor = actors.get('controller-token')
  const controller = new OrganizationControllerGateway({store: new InMemoryControllerAdministrationStore()})
  const identityLedger = new InMemoryIdentityEvidenceLedger()
  const vault = new InMemoryConfidentialEvidenceVault()
  const wallet = new NodeManagedWallet()
  await wallet.provision(controllerActor.organizationReference)
  const artifacts = new ConfidentialArtifactStore({
    objects: new InMemoryGatewayObjectBackend(),
    objectPrefix: 'test:identity-artifacts:',
    wallet: {
      protectArtifact: (owner, bytes) => wallet.protectArtifactBytes(owner, bytes),
      unprotectArtifact: (owner, sealed) => wallet.unprotectArtifactBytes(owner, sealed),
    },
  })
  const gateway = new EducationQualificationGateway({
    identityLedger,
    vault,
    ledger: new InMemoryQualificationLedger(),
    index: new InMemoryAddressedReferenceIndex(),
    directory: new StaticIssuerDirectory([]),
  })
  const { invitation } = await controller.createInvitation({
    actor: controllerActor,
    email: 'identity.fixture@example.invalid',
    role: 'Reviewer',
    departmentReferences: [],
    groupReferences: [],
  })
  const { employee } = await controller.acceptInvitation({
    actor: controllerActor,
    invitationReference: invitation.reference,
    deviceReference: 'device:identity-fixture',
  })
  const server = createServer(createAntifraudGatewayHttpHandler({
    gateway,
    controller,
    artifacts,
    resolveActor: async bearer => {
      if (bearer === 'foreign-token') return { ...identityActor, organizationReference: 'org:foreign' }
      return actors.get(bearer)
    },
  }))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const origin = `http://127.0.0.1:${server.address().port}`
  const url = origin + '/v1/identity/evidence'
  const bytes = Buffer.from('%PDF-1.4\nSynthetic identity attachment\n%%EOF\n')
  const digest = createHash('sha3-384').update(bytes).digest()
  const attachment = {
    ...SyntheticConfidentialDocumentFixture.attachment,
    contentSize: bytes.byteLength,
    digest: digest.toString('base64'),
    contentId: buildSha3_384EvidenceContentIdFromDigest(digest),
  }
  const body = (operationId, descriptor = attachment) => ({
    operationId, subjectReference: employee.reference,
    targets: [{kind: 'subject'}],
    evidence: [{
      id: 'check:identity:attached',
      type: 'document',
      observedAt: '2026-10-17T20:00:00.000Z',
      checks: [{checkMethod: 'document-and-holder-review', checkId: 'review:identity:attached'}],
      attachments: [descriptor],
    }],
    encryptedClaims: 'jwe.identity.attached',
  })

  const foreign = await jsonRequest(url, 'POST', 'foreign-token', body('identity-evidence:attached:foreign'))
  assert.equal(foreign.response.status, 400)
  const unknown = await jsonRequest(url, 'POST', 'identity-token', {
    ...body('identity-evidence:attached:unknown'), subjectReference: 'employee:unknown',
  })
  assert.equal(unknown.response.status, 400)
  const missing = await jsonRequest(url, 'POST', 'identity-token', body('identity-evidence:attached:missing'))
  assert.equal(missing.response.status, 400)
  const uploaded = await jsonRequest(origin + '/v1/confidential-artifacts', 'POST', 'employer-token', {
    fileName: 'synthetic-identity.pdf',
    document: {
      manifest: SyntheticConfidentialDocumentFixture.manifest,
      documents: [{ ...SyntheticConfidentialDocumentFixture.document, attachment }],
    },
    attachment: buildDidCommInlineBinaryAttachment({ id: attachment.id, mediaType: attachment.mediaType, bytes }),
  })
  assert.equal(uploaded.response.status, 201)
  const wrongMetadata = await jsonRequest(url, 'POST', 'identity-token', body('identity-evidence:attached:size', {
    ...attachment, contentSize: attachment.contentSize + 1,
  }))
  assert.equal(wrongMetadata.response.status, 400)
  // Corrupt backend data cannot be anchored even under a syntactically valid CID/digest pair.
  await artifacts.put({
    artifactId: SyntheticConfidentialDocumentFixture.attachment.contentId,
    organizationReference: controllerActor.organizationReference,
    mediaType: attachment.mediaType,
    fileName: 'corrupt-synthetic-identity.pdf',
    bytes,
  })
  const wrongBytes = await jsonRequest(url, 'POST', 'identity-token', body('identity-evidence:attached:bytes', {
    ...SyntheticConfidentialDocumentFixture.attachment, contentSize: bytes.byteLength,
  }))
  assert.equal(wrongBytes.response.status, 400)
  const accepted = await jsonRequest(url, 'POST', 'identity-token', body('identity-evidence:attached:accepted'))
  assert.equal(accepted.response.status, 201)
  assert.equal(accepted.body.anchor.subjectReference, employee.reference)
  assert.equal(accepted.body.anchor.employerOrganizationReference, controllerActor.organizationReference)
  assert.deepEqual(await identityLedger.read('identity-global', accepted.body.anchor.evidenceId), accepted.body.anchor)
  assert.deepEqual((await vault.get(accepted.body.anchor.evidenceId)).verifiedAttachmentContentIds, [attachment.contentId])
  assert.equal(accepted.body.anchor.verifiedAttachmentContentIds, undefined)
  await controller.setEmployeeStatus({
    actor: controllerActor, employeeReference: employee.reference, status: 'inactive',
  })
  const inactive = await jsonRequest(url, 'POST', 'identity-token', body('identity-evidence:attached:inactive'))
  assert.equal(inactive.response.status, 400)
  for (const outcome of ['foreign', 'unknown', 'missing', 'size', 'bytes', 'inactive']) {
    assert.equal(await identityLedger.read('identity-global', 'identity-evidence:attached:' + outcome), undefined)
    assert.equal(await vault.get('identity-evidence:attached:' + outcome), undefined)
  }
})

test('completes the authenticated HTTP evidence and issuer-decision journey', async t => {
  const gateway = new EducationQualificationGateway({
    ledger: new InMemoryQualificationLedger(),
    index: new InMemoryAddressedReferenceIndex(),
    directory: new StaticIssuerDirectory([{
      legalIdentifier: 'EU-UNIVERSITY-1', jurisdiction: 'ES', organizationReference: 'org:issuer',
      tenantId: 'tenant-issuer', confirmationService: 'https://issuer.invalid/confirm',
    }]),
  })
  const handler = createAntifraudGatewayHttpHandler({
    gateway,
    controller: new OrganizationControllerGateway({
      store: new InMemoryControllerAdministrationStore(),
      catalog: {
        jurisdiction: 'CA-BC',
        sector: 'education',
        accessUrl: 'https://catalog.example.invalid/organization/services',
      },
    }),
    resolveActor: async bearer => actors.get(bearer),
  })
  const server = createServer(handler)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const address = server.address()
  assert.ok(address && typeof address === 'object')
  const baseUrl = `http://127.0.0.1:${address.port}`

  const health = await fetch(`${baseUrl}/healthz`)
  assert.equal(health.status, 200)
  assert.deepEqual(await health.json(), { status: 'ok' })

  const recorded = await jsonRequest(`${baseUrl}/v1/education/qualification-evidence`, 'POST', 'employer-token', {
    evidenceId: 'evidence:http:001', subjectReference: 'person:opaque-http',
    issuer: { legalIdentifier: 'EU-UNIVERSITY-1', jurisdiction: 'ES' },
    qualificationReference: 'qualification:opaque-http',
    documentCid: SyntheticConfidentialDocumentFixture.attachment.contentId,
    confidentialClaims: {
      qualification: {classification: {system: 'urn:example:qualification', version: '2026', code: 'BACHELOR-001'}},
      assertionKind: 'employer-attestation',
    },
  })
  assert.equal(recorded.response.status, 201)
  assert.equal(recorded.body.channel, 'qualification-education-eu')
  assert.match(recorded.body.transactionId, /^tx:/)

  const inbox = await jsonRequest(`${baseUrl}/v1/clearing-house/inbox`, 'GET', 'issuer-token')
  assert.equal(inbox.response.status, 200)
  assert.equal(inbox.body.items.length, 1)
  assert.equal(inbox.body.items[0].evidenceLocator, 'evidence:http:001')

  const detail = await jsonRequest(`${baseUrl}/v1/clearing-house/evidence/evidence%3Ahttp%3A001`, 'GET', 'issuer-token')
  assert.equal(detail.response.status, 200)
  assert.deepEqual(detail.body.confidentialClaims.qualification.classification, {
    system: 'urn:example:qualification', version: '2026', code: 'BACHELOR-001',
  })
  assert.equal(detail.body.confidentialClaims.assertionKind, 'employer-attestation')
  const wrongOrganizationDetail = await jsonRequest(`${baseUrl}/v1/clearing-house/evidence/evidence%3Ahttp%3A001`, 'GET', 'employer-token')
  assert.equal(wrongOrganizationDetail.response.status, 400)

  const decided = await jsonRequest(`${baseUrl}/v1/clearing-house/evidence/evidence%3Ahttp%3A001/decision`, 'POST', 'issuer-token', {
    decision: 'confirmed', issuerProofReference: 'proof:issuer:http:001',
  })
  assert.equal(decided.response.status, 200)
  assert.equal(decided.body.status, 'confirmed')

  const unauthenticated = await jsonRequest(`${baseUrl}/v1/clearing-house/inbox`, 'GET', 'unknown-token')
  assert.equal(unauthenticated.response.status, 401)
  const injected = await jsonRequest(`${baseUrl}/v1/education/qualification-evidence`, 'POST', 'employer-token', {
    evidenceId: 'evidence:http:002', subjectReference: 'person:opaque-http-2',
    issuer: { legalIdentifier: 'EU-UNIVERSITY-1', jurisdiction: 'ES' },
    qualificationReference: 'qualification:opaque-http-2',
    documentCid: SyntheticConfidentialDocumentFixture.attachment.contentId,
    encryptedClaims: 'jwe.http.payload.2', channel: 'identity-global',
  })
  assert.equal(injected.response.status, 400)

  const invalidCid = await jsonRequest(`${baseUrl}/v1/education/qualification-evidence`, 'POST', 'employer-token', {
    evidenceId: 'evidence:http:invalid-cid', subjectReference: 'person:opaque-http-3',
    issuer: { legalIdentifier: 'EU-UNIVERSITY-1', jurisdiction: 'ES' },
    qualificationReference: 'qualification:opaque-http-3', documentCid: 'z123',
    encryptedClaims: 'jwe.http.payload.3',
  })
  assert.equal(invalidCid.response.status, 400)
  assert.match(invalidCid.body.error, /CIDv1 raw with a SHA3-384 multihash/i)
  const unchangedInbox = await jsonRequest(`${baseUrl}/v1/clearing-house/inbox`, 'GET', 'issuer-token')
  assert.equal(unchangedInbox.body.items.length, 1)

  const identityEvidence = await jsonRequest(`${baseUrl}/v1/identity/evidence`, 'POST', 'identity-token', {
    operationId: 'identity-evidence:http:001', subjectReference: 'person:employee:http:001',
    targets: [{
      kind: 'predicate', predicate: 'age-over', sourceSubjectReference: 'person:employee:http:001',
      sourceClaimPath: 'org.schema.Person.birthDate', threshold: 18, result: true,
    }],
    evidence: [{
      id: 'check:http:001', type: 'document', observedAt: '2026-10-17T20:00:00.000Z',
      checks: [{ checkMethod: 'document-and-holder-review', checkId: 'review:http:001' }],
    }],
    encryptedClaims: 'jwe.identity.http.001',
  })
  assert.equal(identityEvidence.response.status, 201)
  assert.equal(identityEvidence.body.channel, 'identity-global')
  assert.equal(identityEvidence.body.anchor.targetKinds[0], 'predicate')

  const createdDepartment = await jsonRequest(`${baseUrl}/v1/controller/departments`, 'POST', 'controller-token', {name: 'Operations'})
  assert.equal(createdDepartment.response.status, 201)
  const state = await jsonRequest(`${baseUrl}/v1/controller/departments`, 'GET', 'controller-token')
  assert.equal(state.response.status, 200)
  assert.equal(state.body[0].name, 'Operations')
  const denied = await jsonRequest(`${baseUrl}/v1/controller/employees`, 'GET', 'employer-token')
  assert.equal(denied.response.status, 403)
  const invalid = await jsonRequest(`${baseUrl}/v1/controller/employees?organizationReference=other`, 'GET', 'controller-token')
  assert.equal(invalid.response.status, 400)
  const employees = await jsonRequest(`${baseUrl}/v1/controller/employees?email=missing%40example.invalid`, 'GET', 'controller-token')
  assert.equal(employees.response.status, 200)
  assert.deepEqual(employees.body, [])
  const createdPlace = await jsonRequest(`${baseUrl}/v1/controller/places`, 'POST', 'controller-token', {
    name: 'Public service point', departmentReference: createdDepartment.body.department.reference,
    geo: {latitude: 49.28, longitude: -123.12},
  })
  assert.equal(createdPlace.response.status, 201)
  const publishedPlace = await jsonRequest(
    `${baseUrl}/v1/controller/places/${encodeURIComponent(createdPlace.body.place.reference)}/catalog-publication`,
    'PUT', 'controller-token', {publishInCatalog: true},
  )
  assert.equal(publishedPlace.response.status, 200)
  const createdService = await jsonRequest(`${baseUrl}/v1/controller/services`, 'POST', 'controller-token', {
    name: 'Qualification assessment', serviceType: 'qualification-assessment',
    departmentReference: createdDepartment.body.department.reference,
    placeReferences: [createdPlace.body.place.reference],
  })
  assert.equal(createdService.response.status, 201)
  const publishedService = await jsonRequest(
    `${baseUrl}/v1/controller/services/${encodeURIComponent(createdService.body.service.reference)}/catalog-publication`,
    'PUT', 'controller-token', {publishInCatalog: true},
  )
  assert.equal(publishedService.response.status, 200)
  const publicCatalog = await fetch(`${baseUrl}/v1/public/organization-service-catalog/${encodeURIComponent('org:employer')}`)
  assert.equal(publicCatalog.status, 200)
  const publicCatalogBody = await publicCatalog.json()
  assert.equal(publicCatalogBody.resources.some(resource => resource.resourceType === 'Place'), true)
  assert.equal(publicCatalogBody.resources.some(resource => resource.resourceType === 'Service'), true)
  assert.equal(JSON.stringify(publicCatalogBody).includes('HealthcareService'), false)
  const authorityInjection = await jsonRequest(`${baseUrl}/v1/controller/departments`, 'POST', 'controller-token', {
    name: 'Injected', organizationReference: 'org:other',
  })
  assert.equal(authorityInjection.response.status, 400)
})

test('stores and retrieves exact PDF bytes through Schema.org and DIDComm contracts', async t => {
  const pdfBytes = Buffer.from('%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n')
  const digestBytes = createHash('sha3-384').update(pdfBytes).digest()
  const digest = digestBytes.toString('base64')
  const contentId = buildSha3_384EvidenceContentIdFromDigest(digestBytes)
  const documentInput = {
    manifest: SyntheticConfidentialDocumentFixture.manifest,
    documents: [{
      ...SyntheticConfidentialDocumentFixture.document,
      attachment: {
        id: 'urn:attachment:http-minimal-pdf',
        mediaType: 'application/pdf',
        contentSize: pdfBytes.byteLength,
        contentUrl: `/v1/confidential-artifacts/${encodeURIComponent(contentId)}`,
        digestAlgorithm: 'sha3-384',
        digest,
        contentId,
      },
    }],
  }
  const secondActor = {
    ...actors.get('employer-token'),
    tenantId: 'tenant-buyer',
    organizationReference: 'org:buyer',
    employeeReference: 'employee:buyer-reviewer',
  }
  const wallet = new NodeManagedWallet()
  await wallet.provision(actors.get('employer-token').organizationReference)
  await wallet.provision(secondActor.organizationReference)
  const store = new ConfidentialArtifactStore({
    objects: new InMemoryGatewayObjectBackend(),
    objectPrefix: 'test:artifacts:',
    wallet: {
      protectArtifact: (owner, bytes) => wallet.protectArtifactBytes(owner, bytes),
      unprotectArtifact: (owner, sealed) => wallet.unprotectArtifactBytes(owner, sealed),
    },
  })
  const gateway = new EducationQualificationGateway({
    ledger: new InMemoryQualificationLedger(),
    index: new InMemoryAddressedReferenceIndex(),
    directory: new StaticIssuerDirectory([]),
  })
  const source = {
    ...actors.get('employer-token'),
    capabilities: [...actors.get('employer-token').capabilities, 'document-disclosure:manage'],
  }
  const recipient = {
    tenantId: 'tenant:accounting', organizationReference: 'org:accounting', employeeReference: 'employee:accountant',
    assignmentReference: 'assignment:accounting', roleReference: 'role:bookkeeper', installationReference: 'installation:erpnext',
  }
  const manager = new DocumentDisclosureManager({
    artifacts: store,
    repository: new InMemoryDocumentDisclosureRepository(),
    resolveRecipient: async reference => reference === 'connection:erpnext' ? recipient : undefined,
    now: () => 100,
  })
  const handler = createAntifraudGatewayHttpHandler({
    gateway,
    artifacts: store,
    pdfSignatureTrust: { trustAnchorsPem: [] },
    resolveActor: async bearer => ({'buyer-token': secondActor, 'employer-token': source})[bearer] ?? actors.get(bearer),
    disclosures: {
      manager,
      authenticateRecipient: async bearer => {
        if (bearer === 'erp-token') return recipient
        if (bearer === 'other-installation') return {...recipient, installationReference: 'installation:other'}
        return undefined
      },
    },
  })
  const server = createServer(handler)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const address = server.address()
  assert.ok(address && typeof address === 'object')
  const baseUrl = `http://127.0.0.1:${address.port}`

  const upload = {
    document: documentInput,
    attachment: buildDidCommInlineBinaryAttachment({
      id: documentInput.documents[0].attachment.id,
      mediaType: 'application/pdf',
      bytes: pdfBytes,
    }),
    fileName: 'synthetic-minimal.pdf',
  }
  const forged = await jsonRequest(`${baseUrl}/v1/confidential-artifacts`, 'POST', 'employer-token', {
    ...upload,
    pdfVerification: { status: 'trusted-signature' },
  })
  assert.equal(forged.response.status, 400)
  const created = await jsonRequest(`${baseUrl}/v1/confidential-artifacts`, 'POST', 'employer-token', upload)
  assert.equal(created.response.status, 201)
  assert.equal(created.body.document.jsonapi.version, '1.1')
  assert.equal(created.body.artifact.byteCount, pdfBytes.byteLength)
  assert.deepEqual(created.body.pdfVerification, {
    document: {
      algorithm: 'sha3-384',
      digest,
      contentId,
      byteLength: pdfBytes.byteLength,
    },
    status: 'unsigned',
    signatures: [],
  })
  assert.equal('DocumentReference' in JSON.parse(JSON.stringify(created.body)), false)

  const buyerUpload = await jsonRequest(`${baseUrl}/v1/confidential-artifacts`, 'POST', 'buyer-token', {
    ...upload,
    fileName: 'received-copy.pdf',
  })
  assert.equal(buyerUpload.response.status, 201)
  assert.equal(buyerUpload.body.artifact.artifactId, created.body.artifact.artifactId)
  assert.notEqual(buyerUpload.body.artifact.objectName, created.body.artifact.objectName)

  const buyerRead = await fetch(`${baseUrl}/v1/confidential-artifacts/${encodeURIComponent(contentId)}`, {
    headers: { authorization: 'Bearer buyer-token' },
  })
  assert.equal(buyerRead.status, 200)
  assert.equal(buyerRead.headers.get('content-disposition'), 'attachment; filename="received-copy.pdf"')
  assert.deepEqual(Buffer.from(await buyerRead.arrayBuffer()), pdfBytes)

  const retrieved = await fetch(`${baseUrl}/v1/confidential-artifacts/${encodeURIComponent(contentId)}`, {
    headers: { authorization: 'Bearer employer-token' },
  })
  assert.equal(retrieved.status, 200)
  assert.equal(retrieved.headers.get('content-type'), 'application/pdf')
  assert.equal(retrieved.headers.get('content-disposition'), 'attachment; filename="synthetic-minimal.pdf"')
  assert.deepEqual(Buffer.from(await retrieved.arrayBuffer()), pdfBytes)

  const denied = await fetch(`${baseUrl}/v1/confidential-artifacts/${encodeURIComponent(contentId)}`, {
    headers: { authorization: 'Bearer issuer-token' },
  })
  assert.equal(denied.status, 400)

  const disclosures = `${baseUrl}/v1/document-disclosures`
  const command = {artifactId: contentId, recipientReference: 'connection:erpnext', expiresAt: 200}
  const spoofed = await jsonRequest(disclosures, 'POST', 'employer-token', {...command, organizationReference: 'org:buyer'})
  assert.equal(spoofed.response.status, 400)
  const ownerGrant = await jsonRequest(disclosures, 'POST', 'employer-token', command)
  assert.equal(ownerGrant.response.status, 201)
  assert.equal(ownerGrant.response.headers.get('cache-control'), 'no-store')
  assert.deepEqual(ownerGrant.body, {
    id: ownerGrant.body.id, artifactId: contentId, sourceOrganizationReference: source.organizationReference, expiresAt: 200,
  })
  const file = `${disclosures}/${ownerGrant.body.id}/file`
  const visible = await jsonRequest(disclosures, 'GET', 'erp-token')
  assert.deepEqual(visible.body, {items: [ownerGrant.body]})
  assert.deepEqual((await jsonRequest(disclosures, 'GET', 'other-installation')).body, {items: []})
  assert.equal((await jsonRequest(file, 'GET', 'other-installation')).response.status, 404)
  assert.equal((await jsonRequest(file, 'GET', 'employer-token')).response.status, 401)
  const download = await fetch(file, {headers: {authorization: 'Bearer erp-token'}})
  assert.equal(download.status, 200)
  assert.equal(download.headers.get('cache-control'), 'no-store')
  assert.equal(download.headers.get('x-content-type-options'), 'nosniff')
  assert.deepEqual(Buffer.from(await download.arrayBuffer()), pdfBytes)
  const revocationPath = `${disclosures}/${ownerGrant.body.id}`
  assert.equal((await jsonRequest(revocationPath, 'DELETE', 'buyer-token')).response.status, 403)
  assert.equal((await fetch(revocationPath, {method: 'DELETE', headers: {authorization: 'Bearer employer-token'}})).status, 204)
  assert.deepEqual((await jsonRequest(disclosures, 'GET', 'erp-token')).body, {items: []})
  assert.equal((await jsonRequest(file, 'GET', 'erp-token')).response.status, 404)
})

async function jsonRequest(url, method, token, body) {
  const response = await fetch(url, {
    method,
    headers: { authorization: `Bearer ${token}`, ...(body ? { 'content-type': 'application/json' } : {}) },
    ...(body ? { body: JSON.stringify(body) } : {}),
  })
  return { response, body: await response.json() }
}


test('publishes standalone signed organization credentials only for configured scopes', async t => {
  const context = 'https://www.w3.org/ns/credentials/v2'
  const prefix = 'data:application/vc+jwt,'
  const host = '/host/cds-EU/v1/test'
  const tenant = '/tenant-issuer/cds-ES/v1/education'
  const entries = [host, tenant].map((basePath, index) => {
    const did = `did:web:issuer.example.invalid:organization:${index}`
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
    const compact = payload => {
      const input = [JSON.stringify({ alg: 'ES256' }), JSON.stringify(payload)].map(value => Buffer.from(value).toString('base64url')).join('.')
      return `${input}.${sign('sha256', Buffer.from(input), { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`
    }
    const common = { issuer: did, validFrom: new Date(0).toISOString() }
    const unsignedOrganization = {
      ...common, issuer: 'did:web:ica.example.invalid', '@context': [context, 'https://schema.org'], type: ['VerifiableCredential', 'OrganizationCredential'],
      credentialSubject: { id: did, '@type': 'Organization' },
    }
    const [header, , signature] = compact(unsignedOrganization).split('.')
    const organization = { ...unsignedOrganization, proof: { type: 'JsonWebSignature2020', jws: `${header}..${signature}` } }
    const statement = { ...common, '@context': [context, 'https://w3id.org/gaia-x/development#'],
      type: ['VerifiableCredential', 'LegalPerson'], credentialSubject: { id: did, type: 'gx:LegalPerson' } }
    const token = compact(statement)
    const [gaiaHeader, , gaiaSignature] = token.split('.')
    const participantJson = { ...statement, proof: { type: 'JsonWebSignature2020', jws: `${gaiaHeader}..${gaiaSignature}` } }
    const participant = { '@context': context, type: 'EnvelopedVerifiableCredential', id: prefix + token }
    return { basePath, did, organization, participantJson, participant, publicKey }
  })
  const gateway = new EducationQualificationGateway({
    ledger: new InMemoryQualificationLedger(), index: new InMemoryAddressedReferenceIndex(), directory: new StaticIssuerDirectory([]),
  })
  const configured = JSON.stringify(entries.map(({ publicKey, ...entry }) => entry))
  const catalog = parsePublicOrganizationCredentials(configured)
  const server = createServer(createAntifraudGatewayHttpHandler({
    gateway, publicOrganizationCredentials: catalog, resolveActor: async () => undefined,
  }))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const baseUrl = `http://127.0.0.1:${server.address().port}`
  for (const { basePath, organization, participantJson, participant, publicKey } of entries) {
    const schema = await fetch(baseUrl + basePath + '/.well-known/organization.json')
    assert.equal(schema.status, 200)
    assert.deepEqual(await schema.json(), organization)
    const json = await fetch(baseUrl + basePath + '/.well-known/vc.json')
    assert.equal(json.status, 200)
    assert.deepEqual(await json.json(), participantJson)
    const gaia = await fetch(baseUrl + basePath + '/.well-known/legal-participant.vc.json')
    assert.equal(gaia.status, 200)
    const body = await gaia.json()
    assert.deepEqual(body, participant)
    const [header, payload, signature] = body.id.slice(prefix.length).split('.')
    assert.ok(verify('sha256', Buffer.from(`${header}.${payload}`),
      { key: publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url')))
  }
  assert.equal((await fetch(baseUrl + tenant.replace('tenant-issuer', 'unknown') + '/.well-known/vc.json')).status, 404)
  const disabled = createServer(createAntifraudGatewayHttpHandler({
    gateway, publicOrganizationCredentials: parsePublicOrganizationCredentials(undefined), resolveActor: async () => undefined,
  }))
  disabled.listen(0, '127.0.0.1')
  await once(disabled, 'listening')
  t.after(() => disabled.close())
  const disabledOrigin = `http://127.0.0.1:${disabled.address().port}`
  assert.equal((await fetch(disabledOrigin + host + '/.well-known/vc.json')).status, 404)
  assert.equal((await fetch(disabledOrigin + host + '/.well-known/organization.json')).status, 404)
  assert.equal((await fetch(disabledOrigin + host + '/.well-known/legal-participant.vc.json')).status, 404)
  const wrongCredential = JSON.parse(configured)
  wrongCredential[0].did = wrongCredential[1].did
  assert.throws(() => parsePublicOrganizationCredentials(JSON.stringify(wrongCredential)), /Invalid public organization credential configuration/)
})
