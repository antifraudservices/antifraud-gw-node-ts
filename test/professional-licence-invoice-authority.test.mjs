// Flow contract: the same registered seller, delivery custody and buyer enrollment serves quote readiness and addressed invoice approval. Missing custody, a mismatched invoice or Offer, and enrollment changes withhold delivery before consulting the payment provider. A withdrawn Offer stops release during Stripe verification at the final Checkout handoff, or before signing an invoice already prepared for that Offer. The composed Stripe authority uses the enrolled issuer credential at the open and paid boundaries before releasing the destination or preparing invoice issuance. A pending approval pins the Offer, Stripe Checkout and original artifact bindings before authorization can yield. The buyer scope stays stable across custody revisions and changes if the organization at the same index address changes.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as gateway from '../dist/index.js'

const issuerReference = 'did:web:issuer.example'
const recipientReference = 'urn:tenant:professional-buyer'
const recipientIndexReference = 'did:web:buyer.example:index'
const offerId = 'professional-licence-offer'
const invoiceIdentifier = 'professional-licence-invoice'
const parties = {issuerReference, recipientReference}
const offer = {...parties, offerId}
const invoice = {...parties, invoiceIdentifier}
const digest = text => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(text).digest())
const payment = {...invoice, offerId, checkoutSessionId: 'cs_test_registered_checkout', recipientIndexReference,
  binding: {invoiceReference: invoiceIdentifier, pdfContentId: digest('pdf'), ublContentId: digest('ubl'),
    checkoutReceiptContentId: digest('receipt')},
  payment: {environment: 'sandbox', invoiceReference: invoiceIdentifier, receiptReference: invoiceIdentifier + '-payment-receipt',
    paymentStatus: 'paid', amountTotalMinor: 250, currency: 'CAD', verifiedAt: '2026-12-29T22:00:00.000Z'}}
const communication = {async seal() {return 'sealed-fixture'}, async openVerifiedReply() {return 'reply-fixture'}}

function fixture(verifyOpenCheckout, buildAuthority = gateway.createProfessionalLicenceInvoiceAuthority) {
  const stages = []
  const reads = []
  const signed = []
  let approvalActive = true
  let withdrawDuringSigning = false
  const enrollment = {
    revision: 'binding-1',
    participant: {tenantId: 'issuer-tenant', organizationReference: issuerReference,
      employeeReference: 'issuer-employee', assignmentReference: 'issuer-assignment'},
    recipient: {tenantId: 'private-buyer', organizationReference: 'urn:org:buyer-record'},
    purchaseRecipientReference: recipientReference, indexRecipientReference: recipientIndexReference,
    destination: {senderReference: issuerReference, recipientReference: recipientIndexReference,
      serviceReference: 'https://buyer.example/v1/didcomm/invoice-intake'},
    sellerGatewayOrigin: 'https://seller.example',
    sellerInvoiceCommunication: communication, buyerInvoiceCommunication: communication, deliveryInvoiceCommunication: communication,
    async readSellerCredential() {return 'issuer-credential'},
    async readDeliveryCredential() {return 'intake-credential'},
    async readBuyerCredential() {return 'recipient-credential'},
    async getOrSignInvoiceProof(intent) {
      signed.push(intent)
      if (withdrawDuringSigning) approvalActive = false
      return 'detached-proof'
    },
  }
  let present = true
  let offerActive = true
  let expireDuringOffer = false
  const authority = buildAuthority({
    verifyOpenCheckout,
    async readActiveEnrollment(input) {
      if (present && input.issuerReference === issuerReference) return enrollment
    },
    async authorizeOffer(input) {
      if (expireDuringOffer) enrollment.revision = 'revoked-during-offer'
      return offerActive && input.offerId === offerId
    },
    async resolvePaymentDecision(input) {
      reads.push(input)
      return {decisionReference: 'approval:paid-invoice', expiresAt: 1924992000000}
    },
    async approve(stage) {stages.push(stage); return true},
    async readApprovedInvoice() {return approvalActive ? stages.at(-1)?.request : undefined},
  })
  return {authority, enrollment, reads, stages, signed, withdraw() {present = false},
    withdrawOffer() {offerActive = false}, changeDuringOffer() {expireDuringOffer = true}, withdrawInSigner() {withdrawDuringSigning = true}}
}

test('resolves a scoped offer and authors one exact paid-invoice approval for its registered destination', async () => {
  const {authority, enrollment, reads, stages} = fixture()
  const ready = await authority.resolveLicenseInvoiceDeliveryReadiness(offer)
  assert.deepEqual(ready.destination, enrollment.destination)
  assert.notEqual(ready.destination, enrollment.destination)
  assert.equal(await ready.isCurrent(), true)
  assert.equal(reads.length, 0)
  assert.equal(stages.length, 0)
  const approved = await authority.resolveLicenseInvoiceDelivery(invoice)
  assert.equal(approved.recipientIndexReference, recipientIndexReference)
  assert.equal(approved.deliveryInvoiceCommunication, enrollment.deliveryInvoiceCommunication)
  assert.equal(await approved.readBuyerCredential(), 'recipient-credential')
  assert.equal(await approved.prepareInvoiceIssuance(payment), true)
  assert.deepEqual(reads, [payment])
  assert.deepEqual(stages[0].request.participant, enrollment.participant)
  assert.deepEqual(stages[0].request.recipient, enrollment.recipient)
  assert.equal(stages[0].request.invoiceReference, invoiceIdentifier)
})

test('distinguishes buyer organizations even when the index address stays the same', async () => {
  const {authority, enrollment} = fixture()
  const quote = await authority.resolveLicenseInvoiceDeliveryReadiness(offer)
  assert.match(quote.recipientScopeDigest, /^[a-f0-9]{64}$/u)
  enrollment.revision = 'rotated-custody'
  const delivery = await authority.resolveLicenseInvoiceDelivery(invoice)
  assert.equal(delivery.recipientScopeDigest, quote.recipientScopeDigest)
  enrollment.recipient.organizationReference = 'urn:org:replacement-buyer'
  const replacement = await authority.resolveLicenseInvoiceDelivery(invoice)
  assert.deepEqual(replacement.destination, quote.destination)
  assert.notEqual(replacement.recipientScopeDigest, quote.recipientScopeDigest)
})

test('rejects missing custody, another buyer and unavailable or withdrawn enrollment', async () => {
  const {authority, enrollment, withdraw} = fixture()
  const deliveryCustody = enrollment.deliveryInvoiceCommunication
  enrollment.deliveryInvoiceCommunication = undefined
  assert.equal(await authority.resolveLicenseInvoiceDeliveryReadiness(offer), undefined)
  assert.equal(await authority.resolveLicenseInvoiceDelivery(invoice), undefined)
  enrollment.deliveryInvoiceCommunication = deliveryCustody
  const buyerCustody = enrollment.buyerInvoiceCommunication
  enrollment.buyerInvoiceCommunication = undefined
  assert.equal(await authority.resolveLicenseInvoiceDeliveryReadiness(offer), undefined)
  enrollment.buyerInvoiceCommunication = buyerCustody
  assert.equal(await authority.resolveLicenseInvoiceDelivery({...invoice, recipientReference: 'urn:tenant:another'}), undefined)
  assert.equal(await authority.resolveLicenseInvoiceDeliveryReadiness({...offer, offerId: 'not-admitted'}), undefined)
  const approved = await authority.resolveLicenseInvoiceDelivery(invoice)
  withdraw()
  assert.equal(await approved.isCurrent(), false)
  assert.equal(await approved.prepareInvoiceIssuance(payment), false)
})

test('blocks changed enrollment, invoice selection or payment offer before preparing issuance', async () => {
  const {authority, enrollment, reads, stages, changeDuringOffer} = fixture()
  const approved = await authority.resolveLicenseInvoiceDelivery(invoice)
  const differentInvoice = 'different-invoice'
  assert.equal(await approved.prepareInvoiceIssuance({...payment, invoiceIdentifier: differentInvoice}), false)
  assert.equal(await approved.prepareInvoiceIssuance({...payment, offerId: 'another-offer'}), false)
  enrollment.destination.serviceReference = 'https://new-buyer.example/v1/didcomm/invoice-intake'
  assert.equal(await approved.isCurrent(), false)
  assert.equal(await approved.prepareInvoiceIssuance(payment), false)
  changeDuringOffer()
  assert.equal(await authority.resolveLicenseInvoiceDeliveryReadiness(offer), undefined)
  assert.equal(reads.length, 0)
  assert.equal(stages.length, 0)
})

test('pins the paid Offer, provider session and original evidence before checking current authority', async () => {
  const {authority, reads, stages} = fixture()
  const lease = await authority.resolveLicenseInvoiceDelivery(invoice)
  const submitted = structuredClone(payment)

  const pending = lease.prepareInvoiceIssuance(submitted)
  submitted.offerId = 'different-offer'
  submitted.checkoutSessionId = 'cs_test_different_checkout'
  submitted.binding.pdfContentId = digest('different PDF')
  submitted.binding.checkoutReceiptContentId = digest('different receipt')

  assert.equal(await pending, true)
  assert.deepEqual(reads, [payment])
  assert.equal(stages.length, 1)
  assert.equal(stages[0].request.originals[0].artifactId, payment.binding.pdfContentId)
})

test('withdraws a prepared signing lease when the exact paid Offer is no longer authorized', async () => {
  const {authority, stages, signed, withdrawOffer} = fixture()
  const lease = await authority.resolveLicenseInvoiceDelivery(invoice)
  assert.equal(await lease.prepareInvoiceIssuance(payment), true)
  const payload = stages[0].request.manifestBytes
  const intent = {issuerReference, invoiceReference: invoiceIdentifier, requestId: 'review-1',
    keyId: 'issuer-signing-key', manifestVersion: digest(payload), payload}
  withdrawOffer()
  await assert.rejects(lease.getOrSignInvoiceProof(intent), /approval/u)
  assert.equal(signed.length, 0)
  assert.equal(await lease.isCurrent(), false)
})

test('withholds issuer signing without the exact current approval and after withdrawal during signing', async () => {
  const {authority, stages, signed, withdrawInSigner} = fixture()
  const lease = await authority.resolveLicenseInvoiceDelivery(invoice)
  const unapproved = new TextEncoder().encode('{}')
  const intent = payload => ({issuerReference, invoiceReference: invoiceIdentifier, requestId: 'review-1',
    keyId: 'issuer-signing-key', manifestVersion: digest(payload), payload})
  await assert.rejects(lease.getOrSignInvoiceProof(intent(unapproved)), /approval/u)
  assert.equal(signed.length, 0)
  assert.equal(await lease.prepareInvoiceIssuance(payment), true)
  const approved = stages[0].request.manifestBytes
  await assert.rejects(lease.getOrSignInvoiceProof(intent(unapproved)), /approval/u)
  await assert.rejects(lease.getOrSignInvoiceProof({...intent(approved), manifestVersion: digest(unapproved)}), /approval/u)
  assert.equal(signed.length, 0)
  assert.equal(await lease.getOrSignInvoiceProof(intent(approved)), 'detached-proof')
  withdrawInSigner()
  await assert.rejects(lease.getOrSignInvoiceProof(intent(approved)), /approval/u)
  assert.equal(signed.length, 2)
  await assert.rejects(lease.getOrSignInvoiceProof(intent(approved)), /approval/u)
  assert.equal(signed.length, 2)
})


test('a configured offer verifier checks the new session and redirect against enrollment before releasing Checkout', async () => {
  const checkout = {checkoutSessionId: 'cs_test_new_offer', quantity: 2, amountTotalMinor: 250, currency: 'CAD',
    checkoutUrl: 'https://checkout.stripe.com/c/pay/cs_test_new_offer#opaque'}
  assert.equal(await fixture().authority.resolveLicenseInvoiceDeliveryReadiness({...offer, checkout}), undefined)
  const seen = []
  const {authority, withdraw} = fixture(async (issuer, binding) => {
    seen.push({issuer, binding})
    return binding.checkoutSessionId === checkout.checkoutSessionId
  })
  assert.equal(await authority.resolveLicenseInvoiceDeliveryReadiness(offer), undefined)
  assert.equal(await authority.resolveLicenseInvoiceDeliveryReadiness({...offer, offerId: 'another', checkout}), undefined)
  assert.equal(seen.length, 0)
  const ready = await authority.resolveLicenseInvoiceDeliveryReadiness({...offer, checkout})
  assert.equal(ready.recipientIndexReference, recipientIndexReference)
  assert.deepEqual(seen, [{issuer: issuerReference,
    binding: {...checkout, offerId, tenantId: 'professional-buyer'}}])
  assert.equal(await authority.resolveLicenseInvoiceDeliveryReadiness({...offer,
    checkout: {...checkout, checkoutSessionId: 'cs_test_other'}}), undefined)
  const inFlight = fixture(async () => {inFlight.withdraw(); return true})
  assert.equal(await inFlight.authority.resolveLicenseInvoiceDeliveryReadiness({...offer, checkout}), undefined)
  withdraw()
  assert.equal(await ready.isCurrent(), false)
})


test('withdraws Checkout when Offer authority changes during provider verification or before handoff', async () => {
  const checkout = {checkoutSessionId: 'cs_test_fresh_offer', quantity: 1, amountTotalMinor: 250, currency: 'CAD'}
  const revokedDuringVerification = fixture(async () => {revokedDuringVerification.withdrawOffer(); return true})
  assert.equal(await revokedDuringVerification.authority.resolveLicenseInvoiceDeliveryReadiness({...offer, checkout}), undefined)

  const available = fixture(async () => true)
  const ready = await available.authority.resolveLicenseInvoiceDeliveryReadiness({...offer, checkout})
  assert.ok(ready)
  available.withdrawOffer()
  assert.equal(await ready.isCurrent(), false)
})

test('composes the open and paid Stripe checks with the same independently enrolled issuer', async () => {
  const checkoutUrl = 'https://checkout.stripe.com/c/pay/' + payment.checkoutSessionId + '#opaque'
  const checkout = {checkoutSessionId: payment.checkoutSessionId, amountTotalMinor: 250,
    quantity: 2, currency: 'CAD', checkoutUrl}
  const approvals = []
  const credentialReads = []
  const providerReads = []
  let paid = false
  let withdrawDuringProviderRead = false
  const {authority, stages, withdrawOffer} = fixture(undefined, dependencies =>
    gateway.createStripeSandboxProfessionalLicenceInvoiceAuthority({
      ...dependencies,
      async readCurrentApproval(input) {
        approvals.push(input)
        return {decisionReference: 'approval:confirmed-order', expiresAt: 1924992000000}
      },
      async readStripeCredential(issuer) {
        credentialReads.push(issuer)
        return 'rk_test_issuer_fixture'
      },
      async fetch(url, request) {
        assert.equal(url, 'https://api.stripe.com/v1/checkout/sessions/' + payment.checkoutSessionId)
        assert.equal(request.headers.authorization, 'Bearer rk_test_issuer_fixture')
        providerReads.push(paid ? 'paid' : 'open')
        if (withdrawDuringProviderRead) withdrawOffer()
        return Response.json({id: payment.checkoutSessionId, mode: 'payment', livemode: false,
          client_reference_id: 'professional-buyer', metadata: {offerId, quantity: '2'},
          amount_total: 250, currency: 'cad', url: paid ? null : checkoutUrl,
          status: paid ? 'complete' : 'open', payment_status: paid ? 'paid' : 'unpaid'})
      },
    }))
  assert.equal(await authority.resolveLicenseInvoiceDeliveryReadiness({...offer, checkout: {...checkout, checkoutUrl: undefined}}), undefined)
  assert.equal(providerReads.length, 0)
  assert.equal((await authority.resolveLicenseInvoiceDeliveryReadiness({...offer, checkout})).recipientIndexReference, recipientIndexReference)
  const delivery = await authority.resolveLicenseInvoiceDelivery(invoice)
  await assert.rejects(delivery.prepareInvoiceIssuance(payment), /does not match the issued/u)
  assert.equal(stages.length, 0)
  paid = true
  assert.equal(await delivery.prepareInvoiceIssuance(payment), true)
  assert.deepEqual(providerReads, ['open', 'open', 'paid'])
  assert.deepEqual(credentialReads, [issuerReference, issuerReference, issuerReference])
  assert.deepEqual(approvals, [payment, payment, payment])
  assert.equal(stages.length, 1)
  withdrawDuringProviderRead = true
  assert.equal(await delivery.prepareInvoiceIssuance(payment), false)
  assert.equal(stages.length, 1)
  assert.equal(await delivery.prepareInvoiceIssuance(payment), false)
  assert.equal(providerReads.length, 4)
})
