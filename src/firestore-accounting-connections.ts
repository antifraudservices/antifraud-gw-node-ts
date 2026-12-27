import {isDeepStrictEqual} from 'node:util'
import type {Firestore} from '@google-cloud/firestore'
import {normalizeDocumentRecipient, sameDocumentRecipient, type DocumentDisclosureRecipient} from './document-disclosure-principal.js'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'

type OrganizationScope = Readonly<{tenantId: string; organizationReference: string}>
type Approval = Readonly<{reference: string; approvalReference: string; recipient: DocumentDisclosureRecipient}>
type Withdrawal = Readonly<{reference: string; withdrawalReference: string; owner: OrganizationScope}>
type Connection = Approval & Readonly<{revoked: boolean}>

export type AccountingConnectionAuthority = Readonly<{
  /** Verify a current decision by the controller authorized to enroll this exact recipient connection. */
  authorizeApproval(reference: string, approvalReference: string, recipient: DocumentDisclosureRecipient): Promise<boolean>
  /** Verify a current withdrawal decision for the owning organization and connection. */
  authorizeWithdrawal(reference: string, withdrawalReference: string, owner: OrganizationScope): Promise<boolean>
  /** Read the current verification and tenant binding from the designated identity authority. */
  resolveVerifiedOrganization(owner: OrganizationScope): Promise<OrganizationScope | undefined>
  /** Resolve the exact live employee role or workload assignment for the installed ERP connection. */
  resolveAssignment(identity: DocumentDisclosureRecipient): Promise<DocumentDisclosureRecipient | undefined>
}>

const referenceShape = /^[^\s\p{Cc}]{1,256}$/u
function isReference(value: unknown): value is string {
  return typeof value === 'string' && referenceShape.test(value)
}

function sameOrganization(actual: OrganizationScope | undefined, expected: OrganizationScope): boolean {
  return actual?.tenantId === expected.tenantId && actual.organizationReference === expected.organizationReference
}

function projectOrganization({tenantId, organizationReference}: OrganizationScope): OrganizationScope {
  return {tenantId, organizationReference}
}

/** Trusted enrollment side writes; the document Gateway uses resolve for current disclosure authorization. */
export function createFirestoreAccountingConnections(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  prefix: string,
  keys: ProtectedDocumentIndexKeys,
  authority: AccountingConnectionAuthority,
) {
  const index = createFirestoreProtectedDocumentIndex<undefined, Connection>(firestore, prefix, keys, {
    collection: 'accounting_connections', domain: 'antifraud.accounting-connection.v1',
    scope: () => [], entryId: row => row.reference, pageSize: 1,
    invalidCursor: () => new Error('Invalid accounting connection cursor.'),
  })

  async function check(approval: Approval): Promise<DocumentDisclosureRecipient | undefined> {
    const recipient = approval.recipient
    const owner = projectOrganization(recipient)
    const verified = await authority.resolveVerifiedOrganization(owner)
    if (!sameOrganization(verified, owner)
      || !await authority.authorizeApproval(approval.reference, approval.approvalReference, structuredClone(recipient))) return undefined
    const assignment = await authority.resolveAssignment(structuredClone(recipient))
    const current = assignment && normalizeDocumentRecipient(assignment)
    if (!current || !sameDocumentRecipient(current, recipient)) return undefined
    if (current.principalType !== 'workload' || recipient.principalType !== 'workload') return current
    const operations = current.operations.filter(action => recipient.operations.includes(action))
    return operations.length ? {...current, operations} : undefined
  }

  async function resolve(reference: string): Promise<DocumentDisclosureRecipient | undefined> {
    if (!isReference(reference)) return undefined
    const snapshot = await index.get(undefined, reference)
    if (!snapshot || snapshot.revoked) return undefined
    const live = await check(snapshot)
    if (!live || !isDeepStrictEqual(await index.get(undefined, reference), snapshot)) return undefined
    return live
  }

  return {
    async approve(input: Approval): Promise<boolean> {
      const recipient = normalizeDocumentRecipient(input.recipient)
      if (!recipient || !isReference(input.reference) || !isReference(input.approvalReference)) {
        throw new TypeError('Invalid accounting connection approval.')
      }
      const next = {reference: input.reference, approvalReference: input.approvalReference, recipient, revoked: false}
      if (!await check(next)) return false
      const stored = await index.record(undefined, next)
      return isDeepStrictEqual(stored, next) && !!await resolve(next.reference)
    },
    async withdraw(input: Withdrawal): Promise<boolean> {
      const {reference, withdrawalReference} = input
      const owner = projectOrganization(input.owner)
      if (![reference, withdrawalReference, owner.tenantId, owner.organizationReference].every(isReference)) {
        throw new TypeError('Invalid accounting connection withdrawal.')
      }
      const snapshot = await index.get(undefined, reference)
      if (!snapshot || !sameOrganization(snapshot.recipient, owner)
        || !await authority.authorizeWithdrawal(reference, withdrawalReference, owner)) return false
      if (snapshot.revoked) return true
      const withdrawn = await index.replaceIf(undefined, {...snapshot, revoked: true}, current => isDeepStrictEqual(current, snapshot))
      if (withdrawn) return true
      const current = await index.get(undefined, reference)
      return isDeepStrictEqual(current, {...snapshot, revoked: true})
    },
    resolve,
  }
}
