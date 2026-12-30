// Flow contract: tenant-scoped invoice metadata remains encrypted and discoverable after reopening the Firestore index. Concurrent registration is idempotent, a same-named organization in another tenant stays isolated, and pagination neither loses nor repeats references. Personal and Professional preserve independent protected records even with the same tenant, organization and original. The hosted source assigns the same governed profile to metadata, originals, quotas and token admissions and preserves them across independent clients. The named runtime binds a protected approval to the exact clinic assignment and recipient. The clinic reviews canonical invoice bytes and registers its detached proof through encrypted POST. Withdrawal blocks any further issuance while the issued proof stays verifiable. Readiness queries the selected Firestore profile even before any invoice exists. Exact originals verify after reopening, fail under another profile, and are withheld when the enrolled key is withdrawn. The named settlement runtime records a provider-verified patient payment and reimbursement over registered encrypted POST, reopens the resulting balance with a new Firestore client, and never exposes it through a direct Gateway route.
import assert from 'node:assert/strict'
import {once} from 'node:events'
import {createHash, generateKeyPairSync, randomBytes, randomUUID, sign} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {NodeManagedWallet} from 'antifraud-sdk-node-ts'
import {CryptographyService} from 'antifraud-data-utils-ts/cryptography'
import {buildSha3_384EvidenceContentIdFromDigest, encodeInvoiceDocumentManifest} from 'antifraud-data-utils-ts'
import * as gateway from '../dist/index.js'
import {createHealthInvoiceCustody} from './helpers/registered-health-invoice-custody.mjs'
const {createFirestoreInvoiceDocumentIndexRepository, invoiceClassification, resolveGatewayPersistenceProfile} = gateway

test('retains protected tenant invoice metadata and paginates after a new client connects', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const projectId = 'gudi-disclosures-emulator'
  const prefix = `antifraud_test_${randomUUID().replaceAll('-', '')}_`
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const scope = {tenantId: 'tenant:bill-source', organizationReference: 'org:bill-source'}
  const first = new Firestore({projectId})
  const second = new Firestore({projectId})
  const clients = new Set([first, second])
  t.after(() => Promise.all([...clients].map(client => client.terminate())))
  const one = createFirestoreInvoiceDocumentIndexRepository(first, prefix, keys)
  const two = createFirestoreInvoiceDocumentIndexRepository(second, prefix, keys)
  const invoices = Array.from({length: 27}, (_, n) => ({
    artifactId: buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update('synthetic bill ' + n).digest()),
    classification: invoiceClassification, origin: 'uploaded', mediaType: 'application/pdf',
    indexedAt: '2026-12-26T12:00:00.000Z',
  }))
  const other = {...invoices[0], indexedAt: '2026-12-26T12:10:00.000Z'}
  const [a, b] = await Promise.all([one.record(scope, invoices[0]), two.record(scope, other)])
  assert.deepEqual(a, b)
  await Promise.all(invoices.slice(1).map(invoice => one.record(scope, invoice)))
  await Promise.all([first.terminate(), second.terminate()])
  clients.clear()

  const third = new Firestore({projectId})
  clients.add(third)
  const resumed = createFirestoreInvoiceDocumentIndexRepository(third, prefix, keys)
  const page1 = await resumed.list(scope)
  assert.equal(page1.entries.length, 25)
  const page2 = await resumed.list(scope, page1.nextCursor)
  assert.equal(page2.entries.length, 2)
  assert.equal(page2.nextCursor, undefined)
  assert.deepEqual([...page1.entries, ...page2.entries].map(entry => entry.artifactId).toSorted(),
    invoices.map(invoice => invoice.artifactId).toSorted())
  assert.deepEqual(await resumed.get(scope, a.artifactId), a)
  const differentTenant = {...scope, tenantId: 'tenant:other'}
  assert.deepEqual(await resumed.list(differentTenant), {entries: []})
  assert.equal(await resumed.get(differentTenant, a.artifactId), undefined)
  const rows = await third.collection(prefix + 'invoice_document_index').get()
  assert.equal(rows.size, 27)
  const snapshot = rows.docs[0]
  assert.deepEqual(Object.keys(snapshot.data()).sort(), ['ciphertext', 'iv', 'scopeIndex', 'tag'])
  for (const privateValue of [scope.tenantId, scope.organizationReference, a.artifactId, invoiceClassification, a.mediaType]) {
    assert.equal(JSON.stringify(snapshot.data()).includes(privateValue), false)
  }
})


test('the two Test Network profiles retain separate exact invoice records across clients', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const projectId = 'gudi-isolation-' + randomUUID().slice(0, 8)
  const writer = new Firestore({projectId})
  const reader = new Firestore({projectId})
  t.after(async () => {await Promise.all([writer.terminate(), reader.terminate()])})
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const scope = {tenantId: 'synthetic-tenant', organizationReference: 'synthetic-org'}
  const actor = {...scope, employeeReference: 'employee:synthetic', assignmentReference: 'assignment:synthetic',
    active: true, groupReferences: ['group:billing'], capabilities: ['invoice:settlement:read', 'invoice:settlement:record']}
  const bytes = Buffer.from('%PDF-1.4\nSame synthetic original\n%%EOF')
  const artifactId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
  const environment = {ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: 'test-network',
    ANTIFRAUD_TEST_NETWORK_ENABLED: 'true'}
  const [personal, professional] = ['personal', 'professional'].map(profile =>
    resolveGatewayPersistenceProfile({...environment, ANTIFRAUD_DOCUMENT_INDEX_PROFILE: profile}))
  const wallet = new NodeManagedWallet()
  await wallet.provision(scope.organizationReference)
  const tokenIssuer = 'https://issuer.example.invalid/'
  const {publicKey, privateKey} = generateKeyPairSync('rsa', {modulusLength: 2048})
  const jwks = {keys: [{...publicKey.export({format: 'jwk'}), alg: 'RS256', kid: 'synthetic-key'}]}
  const tokenTrust = audience => ({issuer: tokenIssuer, audience, clients: ['synthetic-client'], jwks})
  const cryptography = new CryptographyService({
    async getRandomBytes(length) {return randomBytes(length)},
    async digestString(value, algorithm) {
      return createHash(algorithm.replaceAll('-', '').toLowerCase()).update(value).digest('hex')
    },
    randomUUID,
  })
  const signing = await cryptography.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
  const replacementKey = (await cryptography.generateKeyPairMlDsa(undefined, 'ML-DSA-65')).publicJWKey
  const issuerKeys = new Map([signing.publicJWKey, replacementKey].map(key => [key.kid, key]))
  const issuerReference = 'did:web:synthetic.example'
  const binding = {issuer: tokenIssuer, subject: 'synthetic', clientId: 'synthetic-client', tokenId: 'synthetic-session'}
  const {enrollment, transport} = await (await createHealthInvoiceCustody(cryptography))(binding)
  const invoiceReference = 'synthetic-invoice-proof'
  const issuerParticipant = {tenantId: 'tenant:clinic', organizationReference: 'did:web:synthetic.example',
    employeeReference: 'employee:issuer', assignmentReference: 'assignment:issuer'}
  const issuerActor = {...issuerParticipant, active: true, groupReferences: ['group:billing'], capabilities: ['invoice:issue-proof']}
  const issuerBinding = {...binding, subject: 'synthetic-issuer', tokenId: 'synthetic-issuer-session'}
  const issuerCustody = await (await createHealthInvoiceCustody(cryptography))(issuerBinding)
  let manifestVersion
  let payerAvailable = true
  const insurerReference = 'insurer:synthetic'
  const invoiceSettlementAuthority = {
    async resolveAuthorizedInvoice(current, reference) {
      if (!payerAvailable || reference !== invoiceReference || !manifestVersion || current.tenantId !== scope.tenantId
        || current.organizationReference !== scope.organizationReference) return undefined
      return {owner: scope, invoiceReference, invoiceVersion: manifestVersion, adjudicationReference: 'payer:approved',
        clinicReference: issuerReference, insurerReference, currency: 'USD', invoiceTotalMinor: 10000,
        ownerResponsibilityMinor: 2000, insurerResponsibilityMinor: 8000, mode: 'owner-reimbursement', pdfArtifactId: artifactId}
    },
    async readVerifiedReceipt(invoice, receiptReference) {
      const reimbursement = receiptReference === 'synthetic-reimbursement'
      if (!reimbursement && receiptReference !== 'synthetic-payment') return undefined
      return {...invoice, receiptReference, status: 'settled', amountMinor: reimbursement ? 8000 : 10000,
        payerReference: reimbursement ? insurerReference : scope.organizationReference,
        payeeReference: reimbursement ? scope.organizationReference : issuerReference}
    },
  }
  const options = {
    invoiceSettlementAuthority,
    invoiceIssuanceAuthority: {
      async authorizeApproval(decision) {return decision === 'approved:issue'},
      async authorizeWithdrawal(decision) {return decision === 'approved:withdraw'},
      async resolveSignerKey(_id, participant) {
        if (participant.assignmentReference === issuerParticipant.assignmentReference) return signing.publicJWKey
      },
    },
    keys, trust: {source: tokenTrust('urn:synthetic:source'), recipient: tokenTrust('urn:synthetic:recipient'),
      invoiceSender: tokenTrust('urn:synthetic:supplier')},
    wallet: {
      protectArtifact: (owner, value) => wallet.protectArtifactBytes(owner, value),
      unprotectArtifact: (owner, value) => wallet.unprotectArtifactBytes(owner, value),
    },
    authority: {
      tokenAdmissions: {async resolveSourceAssignment(identity) {return identity.organizationReference === issuerReference ? issuerActor : actor}, async resolveDisclosureRecipient() {}},
      services: {async authorizeApproval() {return false}, async authorizeWithdrawal() {return false},
        async resolveVerifiedOrganization() {}, async resolveAssignment() {}},
      destinations: {async authorizeChange() {return false}, async resolveVerifiedOrganization() {}, async resolveFilingAssignment() {}},
    },
    async limitsFor() {return {files: 1, bytes: 1024}},
    async openLinkedReader() {},
    cryptography,
    invoiceIssuerEnrollment: {
      async authorizeChange(command) {return command.decisionReference === 'approved:' + command.operation},
      async resolveVerifiedIssuer(reference, recipient) {
        return reference === issuerReference && recipient.tenantId === scope.tenantId
          && recipient.organizationReference === scope.organizationReference
      },
      async readEnrolledKey(reference, kid) {
        if (reference === issuerReference) return issuerKeys.get(kid)
      },
    },
    communicationAuthority: {
      async authorizeChange(command) {return command.decisionReference === 'approved:communication'},
      async openCustody(selection, reference) {
        if (selection.principal.kind === 'source' && selection.binding.clientId === 'synthetic-client'
          && reference === 'registered-source-custody') {
          return selection.binding.subject === issuerBinding.subject ? issuerCustody.enrollment : enrollment
        }
      },
    },
  }
  const compose = (firestore, persistence) => gateway.createFirestoreDocumentServiceSource({...options, firestore, persistence})
  assert.throws(() => compose(writer, resolveGatewayPersistenceProfile({})), /named.*profile/u)
  assert.throws(() => compose(writer, {...personal, collectionPrefix: professional.collectionPrefix}), /named.*profile/u)
  const first = compose(writer, personal)
  const second = compose(writer, professional)
  const reopened = compose(reader, personal)
  assert.equal(first.source.invoiceCommunications.indexReads, true)
  assert.equal(first.source.invoiceCommunications.prefix, personal.collectionPrefix)
  for (const profile of ['personal', 'professional']) {
    await withRuntime(profile, async origin => {
      assert.equal((await fetch(origin + '/readyz')).status, 200)
    })
  }

  assert.equal(await first.enrollment.admissions.admitSource({
    binding, identity: actor, expiresAt: Math.floor(Date.now() / 1000) + 120,
  }), true)
  assert.deepEqual(await reopened.source.authentication.resolveSource(binding), actor)
  assert.equal(await second.source.authentication.resolveSource(binding), undefined)
  assert.ok(await first.enrollment.communications.change({
    selection: {binding, principal: {kind: 'source', actor}}, custodyReference: 'registered-source-custody',
    expectedRevision: null, decisionReference: 'approved:communication',
  }))
  assert.equal(typeof (await reopened.source.invoiceCommunications.resolveEnrollment(binding, actor)).open, 'function')
  assert.equal(await second.source.invoiceCommunications.resolveEnrollment(binding, actor), undefined)

  const reservation = {placement: 'organization', artifactId, byteCount: bytes.length}
  const original = {artifactId, organizationReference: scope.organizationReference,
    mediaType: 'application/pdf', fileName: 'original.pdf', bytes}
  const personalEntry = {artifactId, classification: invoiceClassification, origin: 'uploaded',
    mediaType: 'application/pdf', indexedAt: '2026-12-29T12:00:00.000Z'}
  const professionalEntry = {...personalEntry, indexedAt: '2026-12-29T12:01:00.000Z'}
  await first.source.reserveDocumentUpload(actor, reservation)
  await first.source.artifacts.forTenant(scope.tenantId).put(original)
  await first.source.invoiceIndexRepository.record(scope, personalEntry)
  assert.equal(await second.source.invoiceIndexRepository.get(scope, artifactId), undefined)
  await assert.rejects(second.source.artifacts.forTenant(scope.tenantId).get(artifactId, scope.organizationReference),
    gateway.ConfidentialArtifactMissingError)
  await second.source.reserveDocumentUpload(actor, reservation)
  await second.source.artifacts.forTenant(scope.tenantId).put(original)
  await second.source.invoiceIndexRepository.record(scope, professionalEntry)
  assert.deepEqual(await reopened.source.invoiceIndexRepository.get(scope, artifactId), personalEntry)
  assert.deepEqual(await compose(reader, professional).source.invoiceIndexRepository.get(scope, artifactId), professionalEntry)
  const recovered = await reopened.source.artifacts.forTenant(scope.tenantId).get(artifactId, scope.organizationReference)
  assert.deepEqual(Buffer.from(recovered.bytes), bytes)
  assert.deepEqual(await reopened.source.invoiceIndexRepository.list({...scope, tenantId: 'different-tenant'}), {entries: []})
  await assert.rejects(reopened.source.artifacts.forTenant('different-tenant').get(artifactId, scope.organizationReference),
    gateway.ConfidentialArtifactMissingError)
  const keyId = signing.publicJWKey.kid
  const admission = {
    scope, issuerReference, keyId, operation: 'activate', decisionReference: 'approved:activate', expectedRevision: null,
  }
  const revision = await first.enrollment.invoiceIssuers.change(admission)
  assert.ok(revision)
  assert.equal(await second.source.invoiceProofs.resolveTrustedIssuer(issuerReference, scope), undefined)
  const ubl = Buffer.from('<Invoice>synthetic</Invoice>')
  const hash = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
  const ublId = hash(ubl)
  await first.source.artifacts.forTenant(scope.tenantId).put({
    ...original, artifactId: ublId, mediaType: 'application/xml', fileName: 'invoice.xml', bytes: ubl,
  })
  const manifestBytes = encodeInvoiceDocumentManifest({
    issuerReference, invoiceReference, documents: [
      {role: 'invoice-pdf', documentReference: invoiceReference, contentId: artifactId, mediaType: 'application/pdf'},
      {role: 'invoice-ubl', documentReference: invoiceReference, contentId: ublId, mediaType: 'application/xml'},
    ],
  })
  const header = Buffer.from(JSON.stringify({alg: 'ML-DSA-65', kid: keyId, b64: false, crit: ['b64']})).toString('base64url')
  const signed = await cryptography.signBytes(Buffer.concat([Buffer.from(header + '.'), manifestBytes]),
    signing.secretKeyBytes, 'ML-DSA-65')
  const proof = header + '..' + Buffer.from(signed).toString('base64url')
  const evidence = {issuerReference, manifestBytes, proof, originals: [artifactId, ublId].map(artifactId => ({artifactId, origin: 'uploaded'}))}
  manifestVersion = hash(manifestBytes)
  function accessToken(selected, capabilities) {
    const epoch = Math.floor(Date.now() / 1000)
    const payload = [{typ: 'at+jwt', alg: 'RS256', kid: 'synthetic-key'},
      {iss: tokenIssuer, aud: 'urn:synthetic:source', sub: selected.subject, client_id: selected.clientId,
        jti: selected.tokenId, iat: epoch - 1, exp: epoch + 60, scope: capabilities.join(' ')}]
      .map(value => Buffer.from(JSON.stringify(value)).toString('base64url')).join('.')
    return payload + '.' + sign('sha256', Buffer.from(payload), privateKey).toString('base64url')
  }
  const token = accessToken(binding, actor.capabilities)
  const issuerToken = accessToken(issuerBinding, issuerActor.capabilities)
  async function withRuntime(profile, run) {
    const runtime = await gateway.createConfiguredAntifraudServer({
      ...environment, ANTIFRAUD_NETWORK_KIND: 'local-network', ANTIFRAUD_DOCUMENT_INDEX_PROFILE: profile,
      ANTIFRAUD_DOCUMENT_SOURCE_MODULE: '/trusted/document-authority.mjs',
    }, {async openDocuments(_path, _network, persistence) {
      return compose(new Firestore({projectId}), persistence).source
    }})
    try {
      runtime.server.listen(0, '127.0.0.1')
      await once(runtime.server, 'listening')
      const origin = 'http://127.0.0.1:' + runtime.server.address().port
      await run(origin)
    } finally {
      await runtime.close()
    }
  }
  async function exchangeCommand(origin, command, {token: selectedToken = token, custody = transport} = {}) {
    const id = randomUUID()
    const envelope = await custody.seal({id, thid: id, body: {
      data: [{id: 'invoice-command', type: 'Communication', relationships: {
        operationDocument: {data: {type: 'Attachment', id: 'work'}},
      }}],
    }, attachments: [{id: 'work', media_type: 'application/vnd.api+json', data: {json: {data: [command]}}}]})
    const exchange = (suffix = '') => fetch(origin + '/v1/didcomm/communications' + suffix, {
      method: 'POST', headers: {authorization: 'Bearer ' + selectedToken, 'content-type': 'application/json'},
      body: JSON.stringify({request: envelope}),
    })
    const submitted = await exchange()
    if (submitted.status !== 202) return {status: submitted.status}
    const result = await exchange('/_result')
    assert.equal(result.status, 200)
    const reply = await custody.openVerifiedReply((await result.json()).response)
    assert.equal(reply.inReplyTo, id)
    assert.equal(reply.threadId, id)
    return {status: result.status, ...reply.results[0], ...(reply.attachments && {attachments: reply.attachments})}
  }
  function exchangeSettlement(origin, receiptReference, invoiceVersion = manifestVersion) {
    const request = receiptReference
      ? {method: 'POST', operation: 'record-invoice-settlement-receipt'}
      : {method: 'GET', operation: 'read-invoice-settlement'}
    return exchangeCommand(origin, {type: 'Invoice', id: invoiceReference, meta: {request, manifestVersion: invoiceVersion,
      ...(receiptReference && {receiptReference})}})
  }

  assert.equal(await first.enrollment.admissions.admitSource({
    binding: issuerBinding, identity: issuerActor, expiresAt: Math.floor(Date.now() / 1000) + 120,
  }), true)
  assert.ok(await first.enrollment.communications.change({
    selection: {binding: issuerBinding, principal: {kind: 'source', actor: issuerActor}},
    custodyReference: 'registered-source-custody', expectedRevision: null, decisionReference: 'approved:communication',
  }))
  const request = {invoiceReference, participant: issuerParticipant, recipient: scope, issuerReference,
    manifestBytes, originals: evidence.originals, expiresAt: Date.now() + 120000}
  const approvals = first.enrollment.invoiceIssuanceApprovals
  assert.equal(await approvals.approve({decisionReference: 'denied', request}), false)
  assert.equal(await approvals.approve({decisionReference: 'approved:issue', request}), true)
  await withRuntime('personal', async origin => {
    const issue = (method, operation, id, fields) => exchangeCommand(origin,
      {type: 'InvoiceIndex', id, meta: {request: {method, operation}, ...fields}},
      {token: issuerToken, custody: issuerCustody.transport})
    const legacy = await fetch(origin + '/v1/document-index/invoice-issuance/requests', {
      headers: {authorization: 'Bearer ' + issuerToken},
    })
    assert.equal(legacy.status, 404)
    const {status, entry} = await issue('POST', 'stage-invoice-issuance', invoiceReference)
    assert.equal(status, 200)
    assert.equal(entry.manifestVersion, manifestVersion)
    const {attachments} = await issue('GET', 'read-invoice-issuance-manifest', entry.requestId, {manifestVersion, offset: 0})
    assert.deepEqual(Buffer.from(attachments[0].data.base64, 'base64url'), Buffer.from(manifestBytes))
    const commit = () => issue('POST', 'commit-invoice-issuance', entry.requestId, {manifestVersion, proof})
    for (let attempt = 0; attempt < 2; attempt++) {
      assert.deepEqual((await commit()).receipt, {status: 'registered', manifestVersion})
    }
    assert.equal(await approvals.withdraw({decisionReference: 'approved:withdraw', participant: issuerParticipant, invoiceReference}), true)
    assert.deepEqual(await commit(), {status: 404})
  })
  const persisted = await reopened.source.invoiceProofs.resolveEvidence(scope, artifactId)
  assert.equal(persisted.proof, proof)
  assert.equal((await reopened.source.invoiceProofs.resolveEvidence(scope, ublId)).proof, proof)
  const verifier = new gateway.InvoiceProofVerification({...reopened.source.invoiceProofs, index: {
    exactEntry: reopened.source.invoiceIndexRepository.get,
  }})
  assert.equal((await verifier.checkForGrant(scope, artifactId, 'uploaded')).status, 'verified')
  await withRuntime('personal', async origin => {
    const legacy = await fetch(origin + '/v1/document-index/invoice-settlements/' + invoiceReference,
      {headers: {authorization: 'Bearer ' + token}})
    assert.equal(legacy.status, 404)
    const directRecord = await fetch(origin + '/v1/document-index/invoice-settlements/' + invoiceReference, {
      method: 'POST', headers: {authorization: 'Bearer ' + token, 'content-type': 'application/json'},
      body: JSON.stringify({receiptReference: 'synthetic-payment'}),
    })
    assert.equal(directRecord.status, 404)
    assert.deepEqual(await exchangeSettlement(origin, undefined, hash('wrong invoice version')), {status: 404})
    const paid = await exchangeSettlement(origin, 'synthetic-payment')
    assert.equal(paid.receiptRecorded, true)
    assert.equal(paid.settlement.invoiceBalanceMinor, 0)
    assert.equal(paid.settlement.ownerReimbursementBalanceMinor, 8000)
    const reimbursed = await exchangeSettlement(origin, 'synthetic-reimbursement')
    assert.equal(reimbursed.receiptRecorded, true)
    assert.equal(reimbursed.settlement.ownerReimbursementBalanceMinor, 0)
  })
  assert.equal(await second.enrollment.admissions.admitSource({
    binding, identity: actor, expiresAt: Math.floor(Date.now() / 1000) + 120,
  }), true)
  assert.ok(await second.enrollment.communications.change({
    selection: {binding, principal: {kind: 'source', actor}}, custodyReference: 'registered-source-custody',
    expectedRevision: null, decisionReference: 'approved:communication',
  }))
  await withRuntime('professional', async origin => {
    assert.deepEqual(await exchangeSettlement(origin), {status: 404})
  })
  await withRuntime('personal', async origin => {
    const {status, settlement} = await exchangeSettlement(origin)
    assert.equal(status, 200)
    assert.equal(settlement.invoiceVersion, manifestVersion)
    assert.equal(settlement.ownerResponsibilityMinor, 2000)
    assert.equal(settlement.insurerResponsibilityMinor, 8000)
    assert.equal(settlement.ownerReimbursementBalanceMinor, 0)
    payerAvailable = false
    assert.deepEqual(await exchangeSettlement(origin), {status: 404})
    payerAvailable = true
  })
  const rotated = await first.enrollment.invoiceIssuers.change({...admission, keyId: replacementKey.kid,
    expectedRevision: revision})
  assert.ok(rotated)
  assert.equal((await reopened.source.invoiceProofs.resolveTrustedIssuer(issuerReference, scope)).key.kid, replacementKey.kid)
  assert.equal((await verifier.checkForGrant(scope, artifactId, 'uploaded')).status, 'verified')
  assert.ok(await first.enrollment.invoiceIssuers.change({...admission, expectedRevision: rotated,
    operation: 'revoke', decisionReference: 'approved:revoke'}))
  assert.equal((await verifier.checkForGrant(scope, artifactId, 'uploaded')).status, 'unavailable')

  const [personalRows, professionalRows] = await Promise.all(
    [personal, professional].map(profile => reader.collection(profile.collectionPrefix + 'invoice_document_index').get()),
  )
  assert.equal(personalRows.size, 1)
  assert.equal(professionalRows.size, 1)
  assert.notEqual(personalRows.docs[0].id, professionalRows.docs[0].id)
  const extra = {...reservation,
    artifactId: buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update('extra original').digest())}
  for (const profile of [personal, professional]) {
    const {source} = compose(reader, profile)
    await source.reserveDocumentUpload(actor, reservation)
    await assert.rejects(source.reserveDocumentUpload(actor, extra), {code: 'limit'})
  }
})
