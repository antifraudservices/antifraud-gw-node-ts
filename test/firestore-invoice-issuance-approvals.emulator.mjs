// Flow contract: 1. A trusted approval binds the exact seller assignment, buyer and invoice versions in encrypted storage.
// 2. Reopen the Gateway and stage and review the same originals through the normal HTTP routes. Another assignment cannot review.
// 3. Register one actual organization proof for both exact originals in the buyer scope. Replays preserve the evidence.
// 4. Withdrawal through an independent storage client blocks current and future signing, including a concurrent review, without rewriting a committed proof.
import assert from 'node:assert/strict'
import {createHash, generateKeyPairSync, randomBytes, randomUUID, sign, verify} from 'node:crypto'
import {once} from 'node:events'
import {createServer} from 'node:http'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {PDFDocument} from 'pdf-lib'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as gw from '../dist/index.js'

const hash = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
const seller = {tenantId: 'tenant:seller', organizationReference: 'org:seller', employeeReference: 'employee:billing',
  assignmentReference: 'assignment:seller'}
const actor = {...seller, active: true, groupReferences: ['group:billing'], capabilities: ['invoice:issue-proof']}
const buyer = {tenantId: 'tenant:buyer', organizationReference: 'org:buyer'}
const invoiceReference = 'veterinary-invoice-129'
const pdf = await PDFDocument.create()
pdf.addPage().drawText('Synthetic clinic invoice: emergency visit, 100.00 USD')
const pdfBytes = Buffer.from(await pdf.save())
const ublBytes = Buffer.from([
  '<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"',
  ' xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2"',
  ' xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2">',
  '<cbc:ID>' + invoiceReference + '</cbc:ID><cbc:IssueDate>2026-12-28</cbc:IssueDate>',
  '<cbc:DocumentCurrencyCode>USD</cbc:DocumentCurrencyCode>',
  '<cac:AccountingSupplierParty><cac:Party><cac:PartyName><cbc:Name>Synthetic Clinic</cbc:Name></cac:PartyName></cac:Party></cac:AccountingSupplierParty>',
  '<cac:AccountingCustomerParty><cac:Party><cac:PartyName><cbc:Name>Synthetic Owner</cbc:Name></cac:PartyName></cac:Party></cac:AccountingCustomerParty>',
  '<cac:LegalMonetaryTotal><cbc:PayableAmount currencyID="USD">100.00</cbc:PayableAmount></cac:LegalMonetaryTotal>',
  '<cac:InvoiceLine><cbc:ID>1</cbc:ID><cbc:LineExtensionAmount currencyID="USD">100.00</cbc:LineExtensionAmount>',
  '<cac:Item><cbc:Name>Emergency veterinary examination</cbc:Name></cac:Item></cac:InvoiceLine></Invoice>',
].join(''))
const documents = [
  {role: 'invoice-pdf', mediaType: 'application/pdf', bytes: pdfBytes},
  {role: 'invoice-ubl', mediaType: 'application/xml', bytes: ublBytes},
].map(document => ({...document, documentReference: invoiceReference, contentId: hash(document.bytes)}))
const manifest = {issuerReference: seller.organizationReference, invoiceReference, documents: documents.map(({bytes, ...metadata}) => metadata)}
const decodeManifest = bytes => JSON.parse(Buffer.from(bytes).toString('utf8'))
const grant = {invoiceReference, participant: seller, recipient: buyer, issuerReference: seller.organizationReference,
  manifestBytes: Buffer.from(JSON.stringify(manifest)), originals: documents.map(({contentId}) => ({artifactId: contentId, origin: 'uploaded'})),
  expiresAt: 1800000000000}

test('persists and withdraws invoice signing approval across independent Gateway clients', {timeout: 45000}, async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const options = {projectId: 'gudi-invoice-approval-test'}
  const prefix = 'invoice_approval_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {indexKey: randomBytes(32), encryptionKey: randomBytes(32)}
  const db = new Firestore(options)
  const peer = new Firestore(options)
  t.after(async () => { await db.terminate(); await peer.terminate() })
  let now = 1798392602000
  let live = true
  let duringAuthority
  const policy = {
    now: () => now, decodeManifest,
    async authorizeApproval(decision, request) {
      const pending = duringAuthority
      duringAuthority = undefined
      await pending?.()
      return live && decision === 'decision:allow' && request.recipient.tenantId === buyer.tenantId
    },
    async authorizeWithdrawal(decision) { return decision === 'decision:withdraw' },
  }
  const source = gw.createFirestoreInvoiceIssuanceApprovals(db, prefix, keys, policy)
  const reopened = gw.createFirestoreInvoiceIssuanceApprovals(peer, prefix, keys, policy)
  const wrong = {...seller, assignmentReference: 'assignment:other'}
  const approve = (request = grant, decisionReference = 'decision:allow') => source.approve({decisionReference, request})
  assert.equal(await approve(grant, 'decision:denied'), false)
  assert.equal(await approve(), true)
  assert.equal(await approve({...grant, originals: [...grant.originals].reverse()}), true)
  assert.equal(await approve({...grant, expiresAt: grant.expiresAt + 1}), false)
  assert.equal(await reopened.requests.resolveInvoice(wrong, invoiceReference), undefined)
  assert.equal((await reopened.requests.resolveInvoice(seller, invoiceReference)).recipient.organizationReference, buyer.organizationReference)
  now = grant.expiresAt
  assert.equal(await reopened.requests.resolveInvoice(seller, invoiceReference), undefined)
  now -= 10000
  live = false
  assert.equal(await reopened.requests.resolveInvoice(seller, invoiceReference), undefined)
  live = true
  const rows = await peer.collection(prefix + 'invoice_issuance_approvals').get()
  assert.equal(rows.size, 1)
  assert.doesNotMatch(JSON.stringify(rows.docs.map(item => item.data())), /veterinary-invoice-129|org:buyer|assignment:seller|decision:allow/)

  const {privateKey, publicKey} = generateKeyPairSync('ml-dsa-65')
  const key = {...publicKey.export({format: 'jwk'}), kid: 'seller:key'}
  const proofs = gw.createFirestoreInvoiceProofRepository(peer, prefix, keys)
  const manager = new gw.InvoiceIssuingManager({
    requests: reopened.requests, decodeManifest, now: () => now, repository: proofs,
    resolveSignerKey: async () => key,
    resolveTrustedIssuer: async (reference, scope) => scope.tenantId === buyer.tenantId ? {reference, key} : undefined,
    readOriginal: async (scope, reference) => scope.tenantId === buyer.tenantId
      ? documents.find(document => document.contentId === reference.artifactId)?.bytes : undefined,
    async verify({manifestBytes, originals, proof}) {
      assert.deepEqual(originals.map(item => hash(item.bytes)).sort(), documents.map(item => item.contentId).sort())
      const [protectedHeader, , signature] = proof.split('.')
      assert.ok(verify(null, Buffer.concat([Buffer.from(protectedHeader + '.'), Buffer.from(manifestBytes)]),
        publicKey, Buffer.from(signature, 'base64url')))
      return {manifest: decodeManifest(manifestBytes), versionId: hash(manifestBytes)}
    },
  })
  const server = createServer(gw.createAntifraudGatewayHttpHandler({invoiceIssuing: manager,
    resolveActor: async token => token === 'seller' ? actor : token === 'other' ? {...actor, ...wrong} : undefined,
  }))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {server.closeAllConnections(); server.close()})
  const send = (path, body, token = 'seller') => fetch('http://127.0.0.1:' + server.address().port
    + '/v1/document-index/invoice-issuance/' + path, {
      headers: {authorization: 'Bearer ' + token, 'content-type': 'application/json'},
      ...(body && {method: 'POST', body: JSON.stringify(body)}),
    })
  assert.equal((await send('requests', {invoiceReference}, 'other')).status, 404)
  const staged = await send('requests', {invoiceReference})
  assert.equal(staged.status, 201)
  const {requestId, manifestVersion} = await staged.json()
  const reviewPath = requestId + '/signing-request'
  const review = await send(reviewPath)
  assert.equal(review.status, 200)
  const {payload, originals} = await review.json()
  assert.deepEqual(originals.map(document => hash(Buffer.from(document.original, 'base64'))).sort(),
    documents.map(item => item.contentId).sort())
  const header = Buffer.from(JSON.stringify({alg: key.alg, kid: key.kid})).toString('base64url')
  const proof = header + '..' + sign(null, Buffer.concat([Buffer.from(header + '.'), Buffer.from(payload, 'base64')]), privateKey).toString('base64url')
  const proofPath = requestId + '/proofs'
  for (let attempt = 0; attempt < 2; attempt++) {
    const receipt = await send(proofPath, {manifestVersion, proof})
    assert.equal(receipt.status, 200)
    assert.deepEqual(await receipt.json(), {status: 'registered', manifestVersion})
  }
  for (const document of documents) {
    assert.equal((await proofs.get(buyer, document.contentId)).proof, proof)
    assert.equal(await proofs.get({...buyer, tenantId: 'tenant:other'}, document.contentId), undefined)
  }
  const withdraw = decisionReference => source.withdraw({decisionReference, participant: seller, invoiceReference})
  assert.equal(await withdraw('decision:denied'), false)
  duringAuthority = async () => { assert.equal(await withdraw('decision:withdraw'), true) }
  assert.equal((await send(reviewPath)).status, 404)
  assert.equal((await send(proofPath, {manifestVersion, proof})).status, 404)
  assert.equal((await send('requests', {invoiceReference})).status, 404)
  assert.equal(await approve(), false)
  assert.equal((await proofs.get(buyer, documents[0].contentId)).proof, proof)
})
