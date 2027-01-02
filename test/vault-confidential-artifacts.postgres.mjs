// Flow contract: store a tenant-scoped, multi-part original using the actual SOS Vault repository on PostgreSQL.
// Concurrent exact retries share one committed object. A new repository recovers the same bytes. A different tenant
// with the same organization reference, or a different host vault, has no access to that original.
// Reopen the separately protected invoice index in PostgreSQL, list across pages and reject lookups from a different scope.
// Issue and reopen a scoped signing request. Withdraw its protected approval from an independent client during review,
// so an already staged request and subsequent retries cannot recover the signing material.
// A committed organization signature binds both originals atomically and remains available after approval withdrawal.
// A receipt reference independently reported for two exact invoice versions can settle only one of them. Two repository
// connections race their receipt binding and the losing transaction leaves its invoice balance untouched.
// Accounting grants page across reopened Vault clients and a withdrawn grant stays withdrawn after retry.
// A checkout receipt attaches once to the exact PDF and UBL. A conflicting completion leaves its delivery pending.
// Standing grants reserve their final slot across competing writers, replace expired rules and create both invoice grants together.
// Restore an actual schema backup into a new PostgreSQL database after closing the writers. Recover the exact invoice
// pair and receipt with separately supplied key material. Reject cross-scope reads and preserve revocations.
import assert from 'node:assert/strict'
import {createHash, generateKeyPairSync, randomBytes, randomUUID, sign, verify} from 'node:crypto'
import {isAbsolute} from 'node:path'
import {pathToFileURL} from 'node:url'
import test from 'node:test'
import {withRestoredPostgresVault} from './helpers/postgres-vault-recovery.mjs'
import {encodeInvoiceDocumentManifest, decodeInvoiceDocumentManifest} from 'antifraud-data-utils-ts'
import {NodeManagedWallet} from 'antifraud-sdk-node-ts'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {createVaultAddressedInvoiceReceiptRepository, createVaultDocumentDisclosureRepository, createVaultConfidentialArtifactStore, createVaultInvoiceDocumentIndexRepository, createVaultInvoiceIssuanceApprovals, createVaultInvoiceProofRepository, createVaultInvoiceSettlements, InvoiceIssuingManager, InvoiceSettlementConflictError, invoiceClassification} from '../dist/index.js'

test('persists exact originals and a protected, paginated invoice index through the SOS PostgreSQL Vault', async t => {
  const fixturePath = process.env.ANTIFRAUD_TEST_SOS_POSTGRES_MODULE ?? ''
  const databaseUrl = new URL(process.env.ANTIFRAUD_TEST_POSTGRES_URL ?? '')
  assert.ok(isAbsolute(fixturePath))
  assert.equal(databaseUrl.hostname, '127.0.0.1')
  assert.equal(databaseUrl.protocol, 'postgresql:')
  const {openVault} = await import(pathToFileURL(fixturePath).href)
  const host = 'dev_test_antifraud-professional'
  const otherHost = 'dev_test_antifraud-other'
  const schema = 'antifraud_artifacts_' + randomUUID().replaceAll('-', '')
  const connections = []
  async function connect() {
    const connection = await openVault(databaseUrl.href, host, schema)
    connections.push(connection)
    return connection.repository
  }
  t.after(() => Promise.all(connections.map(connection => connection.close())))
  const wallet = new NodeManagedWallet()
  const organizationReference = 'did:web:buyer.example'
  const walletSeed = randomUUID() + randomUUID()
  await wallet.provision(organizationReference, {seedMaterial: walletSeed})
  const original = Buffer.concat([Buffer.from('%PDF-1.4\nprivate-synthetic-invoice-original\n'), randomBytes(700_000)])
  const artifactId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(original).digest())
  const input = {artifactId, organizationReference, mediaType: 'application/pdf', fileName: 'invoice.pdf',
    bytes: original, retryExact: true}
  const open = (vault, vaultScope = host) => createVaultConfidentialArtifactStore({vault, vaultScope, wallet})
  const writer = await connect()
  const peer = await connect()
  const getters = [open(writer), open(peer)].map(store => store.forTenant('buyer'))
  const [first, replay] = await Promise.all(getters.map(store => store.put(input)))
  assert.deepEqual(first, replay)
  await connections.shift().close()
  const independent = await connect()
  const reopened = open(independent).forTenant('buyer')
  assert.deepEqual(Buffer.from((await reopened.get(artifactId, organizationReference)).bytes), original)
  for (const missing of [open(peer).forTenant('other-tenant'), open(peer, otherHost).forTenant('buyer')]) {
    await assert.rejects(missing.get(artifactId, organizationReference), /artifact was not found/i)
  }
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const owner = {tenantId: 'buyer', organizationReference}
  const metadata = {artifactId, origin: 'uploaded', classification: invoiceClassification, mediaType: 'application/pdf',
    indexedAt: '2026-12-30T00:00:00.000Z', tenantScopedUpload: true}
  const index = createVaultInvoiceDocumentIndexRepository(peer, host, keys)
  const restoredIndex = createVaultInvoiceDocumentIndexRepository(independent, host, keys)
  const twice = await Promise.all([index.record(owner, metadata), restoredIndex.record(owner, metadata)])
  assert.deepEqual(twice, [metadata, metadata])
  assert.deepEqual(await restoredIndex.get(owner, artifactId), metadata)
  const storedRows = await independent.listContainersInSection(host + '__documents', 'invoice_document_index')
  assert.equal(storedRows.length, 1)
  const persisted = JSON.stringify(storedRows[0])
  for (const privateValue of [organizationReference, artifactId, invoiceClassification, metadata.mediaType]) {
    assert.equal(persisted.includes(privateValue), false)
  }
  await assert.rejects(restoredIndex.list(owner, 'invalid cursor'), /invalid/i)
  const more = Array.from({length: 26}, (_, i) => ({...metadata,
    artifactId: buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update('fake invoice ' + i).digest())}))
  for (const entry of more) await index.record(owner, entry)
  const firstPage = await index.list(owner)
  assert.equal(firstPage.entries.length, 25)
  assert.match(firstPage.nextCursor, /^[a-f0-9]{64}$/u)
  const secondPage = await restoredIndex.list(owner, firstPage.nextCursor)
  assert.equal(secondPage.entries.length, 2)
  assert.equal(secondPage.nextCursor, undefined)
  assert.deepEqual([...firstPage.entries, ...secondPage.entries].map(row => row.artifactId).sort(),
    [artifactId, ...more.map(row => row.artifactId)].sort())
  const differentScope = {...owner, tenantId: 'other-tenant'}
  assert.equal(await restoredIndex.get(differentScope, artifactId), undefined)
  assert.deepEqual(await restoredIndex.list(differentScope, firstPage.nextCursor), {entries: []})
  const foreignIndex = createVaultInvoiceDocumentIndexRepository(independent, otherHost, keys)
  assert.equal(await foreignIndex.get(owner, artifactId), undefined)
  assert.deepEqual(await foreignIndex.list(owner), {entries: []})

  const invoiceReference = 'approved-clinic-invoice'
  const participant = {tenantId: 'clinic', organizationReference: 'did:web:clinic.example',
    employeeReference: 'clinic-employee', assignmentReference: 'clinic-billing'}
  const issuerActor = {...participant, active: true, capabilities: ['invoice:issue-proof'], groupReferences: ['billing']}
  const ubl = Buffer.from('<Invoice>private-synthetic-ubl-original</Invoice>')
  const ublId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(ubl).digest())
  const manifestBytes = encodeInvoiceDocumentManifest({issuerReference: participant.organizationReference, invoiceReference, documents: [
    {contentId: artifactId, role: 'invoice-pdf', documentReference: invoiceReference, mediaType: 'application/pdf'},
    {contentId: ublId, role: 'invoice-ubl', documentReference: invoiceReference, mediaType: 'application/xml'},
  ]})
  const request = {invoiceReference, participant, recipient: owner, issuerReference: participant.organizationReference, manifestBytes,
    originals: [artifactId, ublId].map(reference => ({artifactId: reference, origin: 'uploaded'})), expiresAt: Date.now() + 90_000}
  let duringApproval
  const authority = {
    decodeManifest: bytes => decodeInvoiceDocumentManifest(bytes).manifest,
    async authorizeApproval(decision) {await duringApproval?.(); return decision === 'issued-approval'},
    async authorizeWithdrawal(decision) {return decision === 'withdraw-issued-approval'},
  }
  const approvals = createVaultInvoiceIssuanceApprovals(peer, host, keys, authority)
  const independentApprovals = createVaultInvoiceIssuanceApprovals(independent, host, keys, authority)
  const approval = {decisionReference: 'issued-approval', request}
  assert.equal(await approvals.approve(approval), true)
  assert.equal(await independentApprovals.approve(approval), true)
  assert.equal(await independentApprovals.requests.resolveInvoice({...participant, assignmentReference: 'other-assignment'}, invoiceReference), undefined)
  assert.deepEqual((await independentApprovals.requests.resolveInvoice(participant, invoiceReference)).manifestBytes, manifestBytes)
  const {privateKey, publicKey} = generateKeyPairSync('ml-dsa-65')
  const key = {...publicKey.export({format: 'jwk'}), kid: 'synthetic-key'}
  const proofWriter = createVaultInvoiceProofRepository(peer, host, keys)
  const proofs = createVaultInvoiceProofRepository(independent, host, keys)
  const manager = new InvoiceIssuingManager({
    requests: independentApprovals.requests, decodeManifest: authority.decodeManifest,
    async resolveSignerKey() {return key},
    async resolveTrustedIssuer(reference) {return {reference, key}},
    async readOriginal(_scope, reference) {return reference.artifactId === artifactId ? original : ubl},
    repository: proofs,
    async verify({manifestBytes: payload, originals, proof}) {
      assert.deepEqual(originals.map(item => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(item.bytes).digest())).sort(),
        [artifactId, ublId].sort())
      const [header, , signature] = proof.split('.')
      assert.ok(verify(null, Buffer.concat([Buffer.from(header + '.'), Buffer.from(payload)]),
        publicKey, Buffer.from(signature, 'base64url')))
      return {manifest: authority.decodeManifest(payload),
        versionId: buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(payload).digest())}
    },
  })
  const refresh = async () => issuerActor
  const staged = await manager.stage(issuerActor, invoiceReference, refresh)
  const review = await manager.prepareManifest(issuerActor, staged.requestId, refresh)
  assert.equal(review.manifestVersion, staged.manifestVersion)
  const header = Buffer.from(JSON.stringify({alg: key.alg, kid: key.kid})).toString('base64url')
  const signature = sign(null, Buffer.concat([Buffer.from(header + '.'), Buffer.from(review.payload)]), privateKey)
  const proof = header + '..' + signature.toString('base64url')
  const expected = {status: 'registered', manifestVersion: review.manifestVersion}
  assert.deepEqual(await manager.submit(issuerActor, staged.requestId, review.manifestVersion, proof, refresh), expected)
  assert.deepEqual(await manager.submit(issuerActor, staged.requestId, review.manifestVersion, proof, refresh), expected)
  const proofInAnotherClient = await proofWriter.get(owner, artifactId)
  assert.deepEqual(proofInAnotherClient, await proofWriter.get(owner, ublId))
  assert.equal(proofInAnotherClient.proof, proof)
  assert.equal(await proofWriter.bind(owner, [artifactId, ublId], {...proofInAnotherClient, proof: 'other-proof'}), false)
  const replacementUbl = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update('replacement XML').digest())
  const changedPair = {...proofInAnotherClient, originals: [artifactId, replacementUbl].map(reference => ({
    artifactId: reference, origin: 'uploaded',
  }))}
  assert.equal(await proofWriter.bind(owner, [artifactId, replacementUbl], changedPair), false)
  assert.equal(await proofs.get(owner, replacementUbl), undefined)
  assert.equal(await proofWriter.get(differentScope, artifactId), undefined)
  const otherHostProofs = createVaultInvoiceProofRepository(independent, otherHost, keys)
  assert.equal(await otherHostProofs.get(owner, ublId), undefined)
  duringApproval = async () => {
    duringApproval = undefined
    assert.equal(await approvals.withdraw({decisionReference: 'withdraw-issued-approval', participant, invoiceReference}), true)
  }
  await assert.rejects(manager.prepareManifest(issuerActor, staged.requestId, refresh), /unavailable/i)
  assert.equal(await approvals.approve(approval), false)
  assert.equal(await independentApprovals.requests.resolveInvoice(participant, invoiceReference), undefined)
  assert.deepEqual(await proofs.get(owner, artifactId), proofInAnotherClient)
  assert.deepEqual(await proofs.get(owner, ublId), proofInAnotherClient)

  const alternateInvoice = 'other-clinic-invoice'
  const alternatePdf = more[0]
  const claimVersions = new Map([[invoiceReference, {pdfArtifactId: artifactId, invoiceVersion: review.manifestVersion}],
    [alternateInvoice, {pdfArtifactId: alternatePdf.artifactId, invoiceVersion: alternatePdf.artifactId}]])
  const billing = {...owner, active: true, capabilities: ['invoice:settlement:read', 'invoice:settlement:record']}
  const clinicReference = participant.organizationReference
  const settlementAuthority = {
    async resolveAuthorizedInvoice(actor, reference) {
      const version = claimVersions.get(reference)
      if (!version || actor.tenantId !== owner.tenantId || actor.organizationReference !== owner.organizationReference) return
      return {...version, owner, invoiceReference: reference, adjudicationReference: 'adjudication:' + reference,
        currency: 'USD', clinicReference, insurerReference: 'did:web:insurer.example', mode: 'direct-payment',
        invoiceTotalMinor: 1000, ownerResponsibilityMinor: 200, insurerResponsibilityMinor: 800}
    },
    async readVerifiedReceipt(invoice, receiptReference) {
      return {...invoice, receiptReference, payerReference: organizationReference, payeeReference: clinicReference,
        amountMinor: 200, status: 'settled'}
    },
  }
  const settlementEvidence = {invoiceIndexRepository: restoredIndex, verification: {
    async checkForSettlement(_owner, pdfArtifactId) {
      const [reference, version] = [...claimVersions].find(([, record]) => record.pdfArtifactId === pdfArtifactId)
      return {status: 'verified', representation: 'invoice-pdf', invoiceReference: reference,
        issuerReference: clinicReference, manifestVersion: version.invoiceVersion, payable: {currency: 'USD', amountMinor: 1000}}
    },
  }}
  const payers = [peer, independent].map(vault =>
    createVaultInvoiceSettlements(vault, host, keys, settlementAuthority, settlementEvidence))
  const receiptReference = 'provider-unique-payment'
  const invoiceReferences = [...claimVersions.keys()]
  const raced = await Promise.allSettled(invoiceReferences.map((reference, i) => payers[i].record(billing, reference, receiptReference)))
  const winner = raced.findIndex(result => result.status === 'fulfilled')
  assert.notEqual(winner, -1)
  const loser = 1 - winner
  assert.equal(raced[loser].status, 'rejected')
  assert.ok(raced[loser].reason instanceof InvoiceSettlementConflictError)
  const recoveredBalance = await payers[loser].read(billing, invoiceReferences[winner])
  assert.equal(recoveredBalance.invoiceBalanceMinor, 800)
  assert.equal(recoveredBalance.receipts.length, 1)
  assert.equal((await payers[winner].read(billing, invoiceReferences[loser])).invoiceBalanceMinor, 1000)
  const exactReplay = await payers[loser].record(billing, invoiceReferences[winner], receiptReference)
  assert.deepEqual(exactReplay, recoveredBalance)

  const [grants, reopenedGrants] = [peer, independent].map(vault => createVaultDocumentDisclosureRepository(vault, host, keys))
  const recipient = {tenantId: 'accounting', installationReference: 'installation:synthetic'}
  const deadline = Date.now() + 600_000
  const filedGrant = (id, fields = {}) => ({
    entry: {id, artifactId, sourceOrganizationReference: organizationReference, expiresAt: deadline},
    source: owner, recipientReference: 'accountant', recipient, revoked: false, indexedInvoice: true, ...fields,
  })
  const candidates = Array.from({length: 26}, () => filedGrant(randomUUID()))
  for (const entry of candidates) await grants.create(entry)
  const initialGrants = await reopenedGrants.listInstallationPage(recipient.tenantId, recipient.installationReference)
  assert.ok(initialGrants.nextCursor)
  const nextGrants = await grants.listInstallationPage(recipient.tenantId, recipient.installationReference, initialGrants.nextCursor)
  assert.equal(initialGrants.records.length, 25)
  assert.equal(nextGrants.records.length, 1)
  assert.deepEqual([...initialGrants.records, ...nextGrants.records].map(row => row.entry.id).sort(),
    candidates.map(row => row.entry.id).sort())
  await assert.rejects(grants.listInstallationPage(recipient.tenantId, 'installation:foreign', initialGrants.nextCursor), {code: 'invalid'})
  const withdrawnGrant = candidates[0]
  assert.equal(await reopenedGrants.revoke(withdrawnGrant.entry.id, differentScope), false)
  assert.equal(await grants.revoke(withdrawnGrant.entry.id, owner), true)
  assert.equal((await reopenedGrants.createOnce(withdrawnGrant)).revoked, true)

  function rule(startsAt = deadline - 1000, expiresAt = deadline) {
    const row = filedGrant(randomUUID(), {standingRule: {issuerReference: clinicReference, startsAt}})
    return {...row, entry: {...row.entry, expiresAt}, indexedInvoice: undefined}
  }
  const expiring = rule(deadline - 1000, deadline - 1)
  assert.equal(await grants.createStandingInvoiceRule(expiring), true)
  for (let i = 0; i < 23; i++) assert.equal(await grants.createStandingInvoiceRule(rule()), true)
  const finalSlot = [rule(), rule()]
  const reservations = await Promise.all(finalSlot.map((row, i) =>
    [grants, reopenedGrants][i].createStandingInvoiceRule(row)))
  assert.equal(reservations.filter(Boolean).length, 1)
  assert.equal((await reopenedGrants.listStandingInvoiceRules(owner, clinicReference)).length, 25)
  const parent = rule(deadline - 1, deadline + 1000)
  assert.equal(await reopenedGrants.createStandingInvoiceRule(parent), true)
  assert.equal((await grants.get(expiring.entry.id)).revoked, true)
  const children = [artifactId, ublId].map(reference => {
    const child = filedGrant(randomUUID(), {standingBinding: {ruleId: parent.entry.id, manifestVersion: review.manifestVersion}})
    return {...child, entry: {...child.entry, artifactId: reference}}
  })
  assert.equal(await grants.createStandingInvoicePair(parent, children), true)
  assert.deepEqual(await reopenedGrants.getMany(children.map(child => child.entry.id)), children)
  assert.equal(await reopenedGrants.revoke(parent.entry.id, owner), true)
  assert.equal(await grants.createStandingInvoicePair(parent, children), false)

  const [deliveries, repeatedDelivery] = [peer, independent].map(vault =>
    createVaultAddressedInvoiceReceiptRepository(vault, host, keys))
  const delivery = {...owner, senderReference: clinicReference, recipientReference: 'did:web:buyer.example:index'}
  const pair = {pdfArtifactId: artifactId, ublArtifactId: ublId}
  const documentReference = 'receipt-verified-checkout'
  const receiptBytes = Buffer.from(JSON.stringify({reference: documentReference, status: 'paid'}))
  const receiptId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(receiptBytes).digest())
  await reopened.put({artifactId: ublId, organizationReference, mediaType: 'application/xml', fileName: 'invoice.xml', bytes: ubl})
  await reopened.put({artifactId: receiptId, organizationReference, mediaType: 'application/json', fileName: 'receipt.json', bytes: receiptBytes})
  const checkout = {messageId: randomUUID(), artifactId: receiptId,
    documentReference, fingerprint: 'original-payment', invoiceOriginals: pair}
  const completedBy = {kind: 'inline', filingAccountReference: 'filing-account', filingAssignmentReference: 'filing-assignment'}
  await deliveries.reserve(delivery, checkout)
  assert.equal(await repeatedDelivery.findCheckoutReceipt(owner, pair), undefined)
  const [issuedReceipt, replayedReceipt] = await Promise.all([deliveries, repeatedDelivery].map(repository =>
    repository.finish(delivery, checkout, completedBy)))
  assert.deepEqual(issuedReceipt, replayedReceipt)
  assert.deepEqual(await repeatedDelivery.readReceipt(delivery, checkout, completedBy), issuedReceipt)
  assert.equal(await repeatedDelivery.findCheckoutReceipt(owner, pair), checkout.artifactId)
  assert.equal(await repeatedDelivery.findCheckoutReceipt(differentScope, pair), undefined)
  const replacement = {...checkout, messageId: randomUUID(), artifactId: more[2].artifactId, fingerprint: 'other-payment'}
  await repeatedDelivery.reserve(delivery, replacement)
  await assert.rejects(deliveries.finish(delivery, replacement, completedBy), {code: 'conflict'})
  assert.equal(await repeatedDelivery.readCompleted(delivery, replacement.messageId), undefined)

  await Promise.all(connections.splice(0).map(connection => connection.close()))
  await withRestoredPostgresVault(databaseUrl, schema, async (restoredUrl, archiveData) => {
    for (const clear of [organizationReference, 'private-synthetic-invoice-original', 'private-synthetic-ubl-original',
      documentReference, receiptId, walletSeed, keys.encryptionKey.toString('base64'), keys.indexKey.toString('base64')]) {
      assert.ok(!archiveData.includes(clear), 'Protected invoice data or keys appeared in the backup.')
    }
    const recovered = await openVault(restoredUrl.href, host, schema)
    try {
      const recoveryWallet = new NodeManagedWallet()
      await recoveryWallet.provision(organizationReference, {seedMaterial: walletSeed})
      const vault = recovered.repository
      const artifacts = createVaultConfidentialArtifactStore({vault, vaultScope: host, wallet: recoveryWallet})
      const buyer = artifacts.forTenant(owner.tenantId)
      for (const [reference, expected] of [[artifactId, original], [ublId, ubl], [receiptId, receiptBytes]]) {
        assert.deepEqual(Buffer.from((await buyer.get(reference, organizationReference)).bytes), expected)
        await assert.rejects(artifacts.forTenant(differentScope.tenantId).get(reference, organizationReference), /not found/i)
      }
      const recoveredIndex = createVaultInvoiceDocumentIndexRepository(vault, host, keys)
      assert.deepEqual(await recoveredIndex.get(owner, artifactId), metadata)
      const recoveredProof = createVaultInvoiceProofRepository(vault, host, keys)
      assert.deepEqual(await recoveredProof.get(owner, artifactId), proofInAnotherClient)
      assert.deepEqual(await recoveredProof.get(owner, ublId), proofInAnotherClient)
      const recoveredDeliveries = createVaultAddressedInvoiceReceiptRepository(vault, host, keys)
      assert.deepEqual(await recoveredDeliveries.readReceipt(delivery, checkout, completedBy), issuedReceipt)
      assert.equal(await recoveredDeliveries.findCheckoutReceipt(owner, pair), receiptId)
      assert.equal(await recoveredDeliveries.findCheckoutReceipt(differentScope, pair), undefined)
      const recoveredDisclosures = createVaultDocumentDisclosureRepository(vault, host, keys)
      assert.equal((await recoveredDisclosures.createOnce(withdrawnGrant)).revoked, true)
      assert.equal((await recoveredDisclosures.get(candidates[1].entry.id)).revoked, false)
      assert.equal((await recoveredDisclosures.get(parent.entry.id)).revoked, true)
      const recoveredApproval = createVaultInvoiceIssuanceApprovals(vault, host, keys, authority)
      assert.equal(await recoveredApproval.requests.resolveInvoice(participant, invoiceReference), undefined)
      const recoveredSettlements = createVaultInvoiceSettlements(vault, host, keys, settlementAuthority,
        {...settlementEvidence, invoiceIndexRepository: recoveredIndex})
      assert.deepEqual(await recoveredSettlements.read(billing, invoiceReferences[winner]), recoveredBalance)
      assert.deepEqual(await recoveredSettlements.record(billing, invoiceReferences[winner], receiptReference), recoveredBalance)
      await assert.rejects(recoveredSettlements.record(billing, invoiceReferences[loser], receiptReference),
        InvoiceSettlementConflictError)

      const wrongKeys = createVaultInvoiceDocumentIndexRepository(vault, host, {...keys, encryptionKey: randomBytes(32)})
      await assert.rejects(wrongKeys.get(owner, artifactId))
      const wrongWallet = new NodeManagedWallet()
      await wrongWallet.provision(organizationReference, {seedMaterial: randomUUID() + randomUUID()})
      const undecryptable = createVaultConfidentialArtifactStore({vault, vaultScope: host, wallet: wrongWallet})
      await assert.rejects(undecryptable.forTenant(owner.tenantId).get(artifactId, organizationReference))
    } finally {
      await recovered.close()
    }
  })

})
