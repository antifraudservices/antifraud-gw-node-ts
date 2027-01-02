import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import type {AgreementParticipant} from './agreement-proof-manager.js'
import type {FulfillmentProofSubject} from './invoice-fulfillment-verification.js'
import type {ProofScope} from './invoice-proof-verification.js'
import type {ProtectedDocumentIndexPolicy} from './protected-document-index-codec.js'
import {
  fulfillmentRequestPageSize, participantKey, type AddressedFulfillmentRequest,
} from './fulfillment-request-manager.js'
import {FulfillmentSigningError} from './fulfillment-signing-manager.js'

type AcceptanceRecord = Readonly<{id: string; proof: string}>

export interface FulfillmentAcceptanceRepository {
  /** Bind exact evidence from an authorized intake. Gateway verification independently rechecks the proof and current trust. */
  bind(scope: ProofScope, subject: FulfillmentProofSubject, proof: string): Promise<boolean>
  get(scope: ProofScope, subject: FulfillmentProofSubject): Promise<string | undefined>
}

const scopeShape = /^[^\s\p{Cc}]{1,256}$/u
const referenceShape = /^[^\p{Cc}\p{Cs}]{1,180}$/u
const proofShape = /^[A-Za-z0-9_-]+\.\.[A-Za-z0-9_-]+$/u

export const fulfillmentAcceptancePolicy: ProtectedDocumentIndexPolicy<ProofScope, AcceptanceRecord> = {
  collection: 'fulfillment_acceptances', domain: 'antifraud.fulfillment-acceptance.v1',
  scope: scope => {
    if (![scope.tenantId, scope.organizationReference].every(value => typeof value === 'string' && scopeShape.test(value))) {
      throw new TypeError('Fulfillment acceptance requires an exact tenant and organization scope.')
    }
    return [scope.tenantId, scope.organizationReference]
  },
  entryId: entry => entry.id,
  pageSize: 1,
  invalidCursor: () => new Error('Invalid acceptance cursor.'),
}

export const fulfillmentRequestPolicy: ProtectedDocumentIndexPolicy<AgreementParticipant, AddressedFulfillmentRequest> = {
  collection: 'fulfillment_requests', domain: 'antifraud.fulfillment-requests.v1',
  scope: participantKey, entryId: entry => entry.requestId,
  pageSize: fulfillmentRequestPageSize, invalidCursor: () => new FulfillmentSigningError('invalid'),
}

export function createFulfillmentAcceptanceRepository(index: Readonly<{
  record(scope: ProofScope, entry: AcceptanceRecord): Promise<AcceptanceRecord>
  get(scope: ProofScope, id: string): Promise<AcceptanceRecord | undefined>
}>): FulfillmentAcceptanceRepository {
  return {
    async bind(scope, subject, proof) {
      const id = acceptanceId(subject)
      if (typeof proof !== 'string' || proof.length > 16384 || !proofShape.test(proof)) {
        throw new TypeError('A detached fulfillment acceptance proof is required.')
      }
      return (await index.record(scope, {id, proof})).proof === proof
    },
    async get(scope, subject) {
      return (await index.get(scope, acceptanceId(subject)))?.proof
    },
  }
}

function acceptanceId(subject: FulfillmentProofSubject): string {
  const {supplierReference, receiverReference, role, documentReference, contentId} = subject
  if (supplierReference === receiverReference || (role !== 'receipt' && role !== 'service-acceptance')
    || ![supplierReference, receiverReference, documentReference].every(value =>
      typeof value === 'string' && value.trim() === value && referenceShape.test(value))
    || typeof contentId !== 'string' || contentId.length > 80) throw new TypeError('Invalid fulfillment acceptance subject.')
  assertSha3_384EvidenceContentId(contentId)
  return JSON.stringify([supplierReference, receiverReference, role, documentReference, contentId])
}
