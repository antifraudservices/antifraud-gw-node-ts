import type {PinnedVerificationKey} from 'antifraud-data-utils-ts/clearing-house'
import {computeRfc7638JwkThumbprint} from 'antifraud-data-utils-ts/jwk-thumbprints'
import type {ProofScope} from './invoice-proof-verification.js'

type AcceptanceRole = 'receipt' | 'service-acceptance'
type AcceptanceDocument = Readonly<{
  contentId: string
  documentReference: string
  role: AcceptanceRole
  mediaType: 'application/pdf' | 'application/xml'
}>
export type InvoiceFulfillmentReference = Readonly<{
  contentId: string
  documentReference?: string
  role: string
  mediaType: string
}>
type InvoiceContext = Readonly<{
  issuerReference: string
  invoiceReference: string
  documents: readonly InvoiceFulfillmentReference[]
}>
type RequiredAcceptance = Readonly<{contentId: string; receiverReference: string}>
export type FulfillmentProofSubject = RequiredAcceptance & Readonly<{
  supplierReference: string
  role: AcceptanceRole
  documentReference: string
}>
type TrustedReceiver = Readonly<{reference: string; key: PinnedVerificationKey}>

export type VerifiedReceivingProof = Readonly<{
  selection: FulfillmentProofSubject
  trust: TrustedReceiver
  proof: string
}>

export type InvoiceFulfillmentAuthority = Readonly<{
  /** An empty list is an explicit policy decision; undefined means authority is unavailable. */
  resolveRequirements(scope: ProofScope, invoice: InvoiceContext): Promise<readonly RequiredAcceptance[] | undefined>
  resolveProof(scope: ProofScope, selection: FulfillmentProofSubject): Promise<string | undefined>
  resolveTrustedReceiver(scope: ProofScope, selection: FulfillmentProofSubject): Promise<TrustedReceiver | undefined>
  verify(input: Readonly<{
    supplierReference: string
    document: AcceptanceDocument
    original: Uint8Array
    proof: string
    trustedReceiver: TrustedReceiver
  }>): Promise<void>
}>

type AcceptanceResult = Readonly<{status: 'verified'; count: number}> | Readonly<{status: 'verification-failed' | 'unavailable'}>
const referenceShape = /^[^\p{Cc}\p{Cs}]{1,180}$/u

export async function checkInvoiceFulfillment(
  authority: InvoiceFulfillmentAuthority,
  scope: ProofScope,
  invoice: InvoiceContext,
  supplierKey: PinnedVerificationKey,
  originals: readonly Readonly<{contentId: string; bytes: Uint8Array}>[],
  prepare?: (proofs: readonly VerifiedReceivingProof[]) => Promise<void>,
): Promise<AcceptanceResult> {
  const current = await authority.resolveRequirements(scope, structuredClone(invoice))
  if (current === undefined) return {status: 'unavailable'}
  if (!validRequirements(current)) return {status: 'verification-failed'}
  const requirements = current.map(({contentId, receiverReference}) => ({contentId, receiverReference}))
  const accepted: VerifiedReceivingProof[] = []

  for (const required of requirements) {
    const linked = invoice.documents.find(document => document.contentId === required.contentId)
    const original = originals.find(original => original.contentId === required.contentId)
    if (!isAcceptanceDocument(linked) || !original || required.receiverReference === invoice.issuerReference) {
      return {status: 'verification-failed'}
    }
    const selection = Object.freeze({...required, supplierReference: invoice.issuerReference,
      role: linked.role, documentReference: linked.documentReference})
    const proof = await authority.resolveProof(scope, selection)
    if (typeof proof !== 'string' || !proof.length || proof.length > 16384) return {status: 'verification-failed'}
    const resolved = await authority.resolveTrustedReceiver(scope, selection)
    if (!resolved || resolved.reference !== selection.receiverReference) return {status: 'unavailable'}
    const trust = structuredClone(resolved)
    if (computeRfc7638JwkThumbprint(trust.key) === computeRfc7638JwkThumbprint(supplierKey)) {
      return {status: 'verification-failed'}
    }
    try {
      await authority.verify({supplierReference: selection.supplierReference, document: {...linked},
        original: new Uint8Array(original.bytes), proof, trustedReceiver: structuredClone(trust)})
    } catch {
      return {status: 'verification-failed'}
    }
    accepted.push({selection, trust, proof})
  }

  if (prepare) await prepare(structuredClone(accepted))
  for (const {selection, trust} of accepted) {
    const currentTrust = await authority.resolveTrustedReceiver(scope, selection)
    if (!currentTrust || currentTrust.reference !== trust.reference || currentTrust.key.kid !== trust.key.kid
      || computeRfc7638JwkThumbprint(currentTrust.key) !== computeRfc7638JwkThumbprint(trust.key)) {
      return {status: 'unavailable'}
    }
  }
  const updated = await authority.resolveRequirements(scope, structuredClone(invoice))
  if (!validRequirements(updated) || requirements.length !== updated.length
    || !requirements.every(item => updated.some(current => current.contentId === item.contentId
      && current.receiverReference === item.receiverReference))) return {status: 'unavailable'}
  return {status: 'verified', count: accepted.length}
}

function isAcceptanceDocument(document: InvoiceFulfillmentReference | undefined): document is AcceptanceDocument {
  return !!document && (document.role === 'receipt' || document.role === 'service-acceptance')
    && typeof document.documentReference === 'string' && referenceShape.test(document.documentReference)
    && (document.mediaType === 'application/pdf' || document.mediaType === 'application/xml')
}

function validRequirements(value: unknown): value is readonly RequiredAcceptance[] {
  return Array.isArray(value) && value.length <= 64 && value.every(item =>
    item && typeof item.contentId === 'string' && typeof item.receiverReference === 'string'
    && referenceShape.test(item.receiverReference) && item.receiverReference.trim() === item.receiverReference)
    && new Set(value.map(item => item.contentId)).size === value.length
}
