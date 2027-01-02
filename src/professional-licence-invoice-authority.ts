import {createHash} from 'node:crypto'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {canonicalRequestDigest} from 'antifraud-data-utils-ts/clearing-house'
import {isDeepStrictEqual} from 'node:util'
import type {InvoiceIssuanceReview, RegisteredInvoiceCommunication} from 'antifraud-sdk-node-ts'
import {
  createProfessionalLicenceInvoicePreparer, type createInvoiceIssuanceApprovals,
  type LicenceInvoiceEnrollment, type LicenceInvoicePayment,
} from './invoice-issuance-approvals.js'
import {filingReference, matches} from './governed-section-original.js'
import {createStripeSandboxLicencePaymentResolver, verifyOpenStripeCheckout, type StripeOpenCheckoutBinding} from './stripe-sandbox-licence-payment.js'

type LicenceParties = Pick<LicenceInvoicePayment, 'issuerReference' | 'recipientReference'>
type LicenceOffer = LicenceParties & Pick<LicenceInvoicePayment, 'offerId'>
type LicenceOfferReadiness = LicenceOffer & Readonly<{
  checkout?: Omit<StripeOpenCheckoutBinding, 'offerId' | 'tenantId'>
}>
type LicenceInvoice = LicenceParties & Pick<LicenceInvoicePayment, 'invoiceIdentifier'>

type DeliveryPolicy = LicenceInvoiceEnrollment & Readonly<{
  revision: string
  destination: Readonly<{senderReference: string; recipientReference: string; serviceReference: string}>
  sellerGatewayOrigin: string
}>

export type RegisteredProfessionalLicenceDelivery = DeliveryPolicy & Readonly<{
  deliveryInvoiceCommunication: Pick<RegisteredInvoiceCommunication, 'openVerifiedReply'> & {
    seal(message: object): Promise<string>
  }
  sellerInvoiceCommunication: RegisteredInvoiceCommunication
  buyerInvoiceCommunication: RegisteredInvoiceCommunication
  readSellerCredential(): Promise<string>
  readBuyerCredential(): Promise<string>
  readDeliveryCredential(): Promise<string>
  getOrSignInvoiceProof(intent: Omit<InvoiceIssuanceReview, 'originals'>): Promise<string>
}>

type AuthorityDependencies = Parameters<typeof createProfessionalLicenceInvoicePreparer>[0] & Readonly<{
  readActiveEnrollment(parties: LicenceParties): Promise<RegisteredProfessionalLicenceDelivery | undefined>
  authorizeOffer(offer: LicenceOffer): Promise<boolean>
  verifyOpenCheckout?(issuerReference: string, checkout: StripeOpenCheckoutBinding): Promise<boolean>
  readApprovedInvoice: ReturnType<typeof createInvoiceIssuanceApprovals>['requests']['resolveInvoice']
}>

type LicenceInvoiceReady = LicenceParties & Readonly<{
  recipientIndexReference: string
  recipientScopeDigest: string
  destination: DeliveryPolicy['destination']
  isCurrent(): Promise<boolean>
}>

type LicenceInvoiceDelivery = LicenceInvoiceReady & Omit<RegisteredProfessionalLicenceDelivery, keyof LicenceInvoiceEnrollment | 'revision' | 'destination'>
  & Readonly<{prepareInvoiceIssuance(input: LicenceInvoicePayment): Promise<boolean>}>

export type ProfessionalLicenceInvoiceAuthority = Readonly<{
  resolveLicenseInvoiceDeliveryReadiness(offer: LicenceOfferReadiness): Promise<LicenceInvoiceReady | undefined>
  resolveLicenseInvoiceDelivery(invoice: LicenceInvoice): Promise<LicenceInvoiceDelivery | undefined>
}>

type StripeSandboxAuthorityDependencies = Omit<AuthorityDependencies, 'verifyOpenCheckout' | 'resolvePaymentDecision'>
  & Parameters<typeof createStripeSandboxLicencePaymentResolver>[0]

/** Apply both independent Stripe checks using the same enrolled issuer credential resolver. */
export function createStripeSandboxProfessionalLicenceInvoiceAuthority({
  readStripeCredential, readCurrentApproval, fetch, now, ...authority
}: StripeSandboxAuthorityDependencies): ProfessionalLicenceInvoiceAuthority {
  return createProfessionalLicenceInvoiceAuthority({
    ...authority,
    async verifyOpenCheckout(issuerReference, checkout) {
      if (!checkout.checkoutUrl) return false
      return await verifyOpenStripeCheckout(checkout, await readStripeCredential(issuerReference), fetch) === checkout.checkoutSessionId
    },
    resolvePaymentDecision: createStripeSandboxLicencePaymentResolver({
      readStripeCredential, fetch, now,
      async readCurrentApproval(input) {
        const approval = await readCurrentApproval(input)
        const {issuerReference, recipientReference, offerId} = input
        if (approval && await authority.authorizeOffer({issuerReference, recipientReference, offerId}) === true) return approval
      },
    }),
  })
}

/** Compose a mounted issuer authority from the current cross-space enrollment and trusted payment approval. */
export function createProfessionalLicenceInvoiceAuthority({
  readActiveEnrollment, authorizeOffer, verifyOpenCheckout, resolvePaymentDecision, approve, readApprovedInvoice,
}: AuthorityDependencies): ProfessionalLicenceInvoiceAuthority {
  const prepare = createProfessionalLicenceInvoicePreparer({resolvePaymentDecision, approve})

  async function openEnrollment({issuerReference, recipientReference}: LicenceParties) {
    if (!matches(filingReference, issuerReference) || !matches(filingReference, recipientReference)) return
    const parties = Object.freeze({issuerReference, recipientReference})
    const read = async () => {
      const enrollment = await readActiveEnrollment(parties)
      const policy = enrollment && readPolicy(enrollment, parties)
      if (enrollment && policy) return {enrollment, policy}
    }
    const initial = await read()
    if (!initial) return
    const {tenantId, organizationReference} = initial.policy.recipient
    const recipientScopeDigest = canonicalRequestDigest([tenantId, organizationReference])
    return {...initial, recipientScopeDigest, async isCurrent() {
      return isDeepStrictEqual((await read())?.policy, initial.policy)
    }}
  }

  return {
    async resolveLicenseInvoiceDeliveryReadiness(input: LicenceOfferReadiness) {
      const {issuerReference, recipientReference, offerId, checkout} = structuredClone(input)
      if (!matches(filingReference, offerId)) return
      const current = await openEnrollment({issuerReference, recipientReference})
      if (!current) return
      const isCurrent = async () => await authorizeOffer({issuerReference, recipientReference, offerId}) === true
        && await current.isCurrent()
      if (!await isCurrent()) return
      if (checkout?.checkoutUrl !== undefined && !verifyOpenCheckout) return
      if (verifyOpenCheckout) {
        const tenantPrefix = 'urn:tenant:'
        if (!checkout || !recipientReference.startsWith(tenantPrefix)) return
        const {checkoutSessionId, amountTotalMinor, currency, quantity, checkoutUrl} = checkout
        const binding = {checkoutSessionId, amountTotalMinor, currency, quantity, offerId,
          tenantId: recipientReference.slice(tenantPrefix.length), ...(checkoutUrl === undefined ? {} : {checkoutUrl})}
        if (await verifyOpenCheckout(issuerReference, binding) !== true || !await isCurrent()) return
      }
      return {
        issuerReference, recipientReference, recipientIndexReference: current.policy.indexRecipientReference,
        recipientScopeDigest: current.recipientScopeDigest, destination: structuredClone(current.policy.destination), isCurrent,
      }
    },

    async resolveLicenseInvoiceDelivery({issuerReference, recipientReference, invoiceIdentifier}: LicenceInvoice) {
      if (!matches(/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/u, invoiceIdentifier)) return
      const current = await openEnrollment({issuerReference, recipientReference})
      if (!current) return
      const {enrollment, policy} = current
      let boundOfferId: string | undefined
      let prepared = false
      const isOfferCurrent = async (offerId: string) =>
        await authorizeOffer({issuerReference, recipientReference, offerId}) === true && await current.isCurrent()
      const isCurrent = () => boundOfferId === undefined ? current.isCurrent() : isOfferCurrent(boundOfferId)
      return {
        issuerReference, recipientReference, recipientIndexReference: policy.indexRecipientReference,
        recipientScopeDigest: current.recipientScopeDigest, destination: structuredClone(policy.destination),
        sellerGatewayOrigin: policy.sellerGatewayOrigin, isCurrent,
        sellerInvoiceCommunication: enrollment.sellerInvoiceCommunication,
        buyerInvoiceCommunication: enrollment.buyerInvoiceCommunication,
        deliveryInvoiceCommunication: enrollment.deliveryInvoiceCommunication,
        readSellerCredential: enrollment.readSellerCredential.bind(enrollment),
        readBuyerCredential: enrollment.readBuyerCredential.bind(enrollment),
        readDeliveryCredential: enrollment.readDeliveryCredential.bind(enrollment),
        async getOrSignInvoiceProof(input) {
          const intent = structuredClone(input)
          const {payload} = intent
          const approvalUnavailable = () => new Error('The exact licence invoice signing approval is unavailable.')
          if (!prepared || intent.issuerReference !== issuerReference || intent.invoiceReference !== invoiceIdentifier
            || !(payload instanceof Uint8Array) || payload.byteLength === 0 || payload.byteLength > 65536
            || intent.manifestVersion !== buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(payload).digest())) {
            throw approvalUnavailable()
          }
          const readApproval = async () => {
            const approval = await readApprovedInvoice(policy.participant, invoiceIdentifier)
            if (approval?.issuerReference === issuerReference && approval.invoiceReference === invoiceIdentifier
              && isDeepStrictEqual(approval.participant, policy.participant)
              && isDeepStrictEqual(approval.recipient, policy.recipient)
              && Buffer.from(payload).equals(approval.manifestBytes) && await isCurrent()) return approval
          }
          const approved = await readApproval()
          if (!approved) throw approvalUnavailable()
          const proof = await enrollment.getOrSignInvoiceProof(intent)
          if (!isDeepStrictEqual(await readApproval(), approved)) throw approvalUnavailable()
          return proof
        },
        async prepareInvoiceIssuance(input: LicenceInvoicePayment) {
          const exact = structuredClone(input)
          const {offerId} = exact
          if (exact.issuerReference !== issuerReference || exact.recipientReference !== recipientReference
            || exact.recipientIndexReference !== policy.indexRecipientReference || exact.invoiceIdentifier !== invoiceIdentifier
            || !matches(filingReference, offerId) || !await current.isCurrent()
            || !await isOfferCurrent(offerId) || (boundOfferId !== undefined && boundOfferId !== offerId)) return false
          boundOfferId = offerId
          prepared = false
          prepared = await prepare(exact, policy) && await isOfferCurrent(offerId)
          return prepared
        },
      }
    },
  }
}

function readPolicy(enrollment: RegisteredProfessionalLicenceDelivery, parties: LicenceParties): DeliveryPolicy | undefined {
  const {participant, recipient, purchaseRecipientReference, indexRecipientReference, destination, revision, sellerGatewayOrigin} = enrollment
  if (participant?.organizationReference !== parties.issuerReference || purchaseRecipientReference !== parties.recipientReference
    || !matches(filingReference, recipient?.organizationReference) || recipient.organizationReference === parties.issuerReference
    || ![participant.tenantId, participant.employeeReference, participant.assignmentReference, recipient.tenantId,
      indexRecipientReference, revision, destination?.senderReference].every(value => matches(filingReference, value))
    || indexRecipientReference === parties.issuerReference || destination.recipientReference !== indexRecipientReference
    || !validServiceUrl(sellerGatewayOrigin, '/') || !validServiceUrl(destination.serviceReference, '/v1/didcomm/invoice-intake')
    || ![enrollment.readSellerCredential, enrollment.readBuyerCredential, enrollment.readDeliveryCredential,
      enrollment.getOrSignInvoiceProof, enrollment.sellerInvoiceCommunication?.seal,
      enrollment.sellerInvoiceCommunication?.openVerifiedReply, enrollment.buyerInvoiceCommunication?.seal,
      enrollment.buyerInvoiceCommunication?.openVerifiedReply, enrollment.deliveryInvoiceCommunication?.seal,
      enrollment.deliveryInvoiceCommunication?.openVerifiedReply].every(action => typeof action === 'function')) return
  return structuredClone({participant, recipient, purchaseRecipientReference, indexRecipientReference,
    destination, revision, sellerGatewayOrigin})
}

function validServiceUrl(value: string, path: string): boolean {
  const url = typeof value === 'string' && URL.parse(value)
  return !!url && url.protocol === 'https:' && url.pathname === path &&
    !url.username && !url.password && !url.search && !url.hash
}
