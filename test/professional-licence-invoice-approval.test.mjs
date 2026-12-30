// Flow contract: current seller and buyer enrollment plus an exact provider decision prepare a durable approval using the shared canonical manifest for one payment and one signed PDF and UBL pair. A mismatch or unavailable provider decision cannot create an approval.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest, decodeInvoiceDocumentManifest, encodeInvoiceDocumentManifest} from 'antifraud-data-utils-ts'
import * as gateway from '../dist/index.js'

const contentId = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
const invoiceIdentifier = 'invoice-qualified-purchase'
const issuerReference = 'did:web:issuer.example'
const recipientReference = 'urn:tenant:sos-buyer'
const recipientIndexReference = 'did:web:index.example:buyer'
const paid = {
  issuerReference, recipientReference, recipientIndexReference, invoiceIdentifier,
  offerId: 'offer-exact', checkoutSessionId: 'cs_test_confirmed',
  binding: {invoiceReference: invoiceIdentifier, pdfContentId: contentId('pdf'), ublContentId: contentId('ubl'),
    checkoutReceiptContentId: contentId('payment receipt')},
  payment: {environment: 'sandbox', invoiceReference: invoiceIdentifier,
    receiptReference: invoiceIdentifier + '-payment-receipt', paymentStatus: 'paid',
    amountTotalMinor: 250, currency: 'CAD', verifiedAt: '2026-12-29T21:00:00.000Z'},
}
const enrollment = {
  participant: {tenantId: 'issuer-tenant', organizationReference: issuerReference,
    employeeReference: 'invoice-issuer', assignmentReference: 'issuer-assignment'},
  recipient: {tenantId: 'antifraud-buyer', organizationReference: 'urn:org:buyer-record'},
  purchaseRecipientReference: recipientReference,
  indexRecipientReference: recipientIndexReference,
}
const decision = {decisionReference: 'decision:approved', expiresAt: 1924992000000}

test('stages the exact signed manifest with a stable provider decision on repeated delivery', async () => {
  const recorded = []
  const {participant, recipient} = enrollment
  const prepare = gateway.createProfessionalLicenceInvoicePreparer({
    async resolvePaymentDecision(input) {
      assert.deepEqual(input, paid)
      return decision
    },
    async approve(input) {recorded.push(input); return true},
  })
  assert.equal(await prepare(paid, enrollment), true)
  assert.equal(await prepare(paid, enrollment), true)
  const {binding} = paid
  const manifest = {issuerReference, invoiceReference: invoiceIdentifier, documents: [
    {contentId: binding.pdfContentId, role: 'invoice-pdf', documentReference: invoiceIdentifier, mediaType: 'application/pdf'},
    {contentId: binding.ublContentId, role: 'invoice-ubl', documentReference: invoiceIdentifier, mediaType: 'application/xml'},
  ]}
  assert.deepEqual(decodeInvoiceDocumentManifest(recorded[0].request.manifestBytes).manifest, manifest)
  assert.deepEqual(recorded[0], {decisionReference: decision.decisionReference, request: {
    participant, recipient, issuerReference, invoiceReference: invoiceIdentifier, expiresAt: decision.expiresAt,
    manifestBytes: encodeInvoiceDocumentManifest(manifest),
    originals: manifest.documents.map(({contentId: artifactId}) => ({artifactId, origin: 'uploaded'})),
  }})
  assert.deepEqual(recorded[1], recorded[0])
})

test('rejects mismatched buyers and evidence before payment lookup, and missing decisions before writing', async () => {
  let resolved = 0
  const prepare = gateway.createProfessionalLicenceInvoicePreparer({
    async resolvePaymentDecision() {resolved++; return undefined},
    async approve() {assert.fail('No approval may be recorded.')},
  })
  for (const other of [
    {...paid, recipientReference: 'urn:tenant:another'},
    {...paid, recipientIndexReference: 'did:web:index.example:another'},
    {...paid, issuerReference: 'did:web:another.example'},
    {...paid, binding: {...paid.binding, checkoutReceiptContentId: 'bad'}},
    {...paid, binding: {...paid.binding, ublContentId: paid.binding.pdfContentId}},
    {...paid, payment: {...paid.payment, amountTotalMinor: -25}},
    {...paid, checkoutSessionId: 'cs_live_foreign'},
  ]) assert.equal(await prepare(other, enrollment), false)
  const oversizedIssuer = 'did:web:' + 'a'.repeat(175)
  assert.equal(await prepare({...paid, issuerReference: oversizedIssuer}, {
    ...enrollment, participant: {...enrollment.participant, organizationReference: oversizedIssuer},
  }), false)
  assert.equal(resolved, 0)
  assert.equal(await prepare(paid, enrollment), false)
  assert.equal(resolved, 1)
})
