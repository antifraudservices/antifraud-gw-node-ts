import {randomUUID} from 'node:crypto'
import {isDeepStrictEqual} from 'node:util'
import type {Firestore} from '@google-cloud/firestore'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import type {ProofScope, UblSupplierIdentity} from './invoice-proof-verification.js'

type Decision = Readonly<{
  expectedRevision: string | null
  decisionReference: string
  identity: UblSupplierIdentity | null
}>

export type AccountingSupplierAdmissionChange = Decision & Readonly<{scope: ProofScope; issuerReference: string}>

export type AccountingSupplierEnrollmentAuthority = Readonly<{
  /** Authorize the exact current decision by the buyer's designated controller. */
  authorizeChange(command: AccountingSupplierAdmissionChange): Promise<boolean>
  /** Confirm the current verified issuer owns this identifier and scheme in the buyer's approved directory. */
  verifySupplierIdentity(scope: ProofScope, issuerReference: string, identity: UblSupplierIdentity): Promise<boolean>
}>

type Admission = Readonly<{issuerReference: string; revision: string; decision: Decision}>

function isReference(value: unknown): value is string {
  return typeof value === 'string' && /^[^\s\p{Cc}]{1,256}$/u.test(value)
}

function isIdentifier(value: unknown): value is string {
  return typeof value === 'string' && value === value.trim() && /^[^\p{Cc}]{1,256}$/u.test(value)
}

function validScope(scope: ProofScope, issuerReference: string): boolean {
  return isReference(scope?.tenantId) && isReference(scope?.organizationReference) && isReference(issuerReference)
}

function copyScope({tenantId, organizationReference}: ProofScope): ProofScope {
  return {tenantId, organizationReference}
}

/** The trusted enrollment service writes admissions. Accounting reads always check current issuer directory evidence. */
export function createFirestoreAccountingSupplierAdmissions(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  prefix: string,
  keys: ProtectedDocumentIndexKeys,
  authority: AccountingSupplierEnrollmentAuthority,
) {
  const index = createFirestoreProtectedDocumentIndex<ProofScope, Admission>(firestore, prefix, keys, {
    collection: 'accounting_supplier_admissions',
    domain: 'antifraud.accounting-supplier-admissions.v1',
    scope: owner => [owner.tenantId, owner.organizationReference],
    entryId: row => row.issuerReference,
    pageSize: 1,
    invalidCursor: () => new Error('Invalid accounting supplier admission cursor.'),
  })

  return {
    async resolveApprovedSupplier(scope: ProofScope, issuerReference: string): Promise<UblSupplierIdentity | undefined> {
      if (!validScope(scope, issuerReference)) return undefined
      const owner = copyScope(scope)
      const snapshot = await index.get(owner, issuerReference)
      const identity = snapshot?.decision.identity
      if (!identity || !await authority.verifySupplierIdentity({...owner}, issuerReference, {...identity})
        || (await index.get(owner, issuerReference))?.revision !== snapshot.revision) return undefined
      return identity
    },

    async readRevision(scope: ProofScope, issuerReference: string): Promise<string | undefined> {
      if (!validScope(scope, issuerReference)) return undefined
      return (await index.get(copyScope(scope), issuerReference))?.revision
    },

    async change(command: AccountingSupplierAdmissionChange): Promise<string | undefined> {
      const {scope, issuerReference, expectedRevision, decisionReference, identity} = command
      if (!validScope(scope, issuerReference) || !isReference(decisionReference)
        || (expectedRevision !== null && !isReference(expectedRevision))
        || (identity === null ? expectedRevision === null : !isIdentifier(identity?.supplierId)
          || (identity.supplierIdScheme !== undefined && !isIdentifier(identity.supplierIdScheme)))) {
        throw new TypeError('Invalid accounting supplier admission change.')
      }

      const owner = copyScope(scope)
      const approved = identity && {supplierId: identity.supplierId,
        ...(identity.supplierIdScheme === undefined ? {} : {supplierIdScheme: identity.supplierIdScheme})}
      const decision = {expectedRevision, decisionReference, identity: approved}
      if (!await authority.authorizeChange(structuredClone({...decision, scope: owner, issuerReference}))) return undefined
      const current = await index.get(owner, issuerReference)
      if (current && isDeepStrictEqual(current.decision, decision)) return current.revision
      if ((current?.revision ?? null) !== expectedRevision) return undefined
      if (approved && !await authority.verifySupplierIdentity({...owner}, issuerReference, {...approved})) return undefined

      const next = {issuerReference, revision: randomUUID(), decision}
      const stored = await index.replaceIf(owner, next, row => (row?.revision ?? null) === expectedRevision)
      if (stored) return stored.revision
      const winner = await index.get(owner, issuerReference)
      return winner && isDeepStrictEqual(winner.decision, decision) ? winner.revision : undefined
    },
  }
}
