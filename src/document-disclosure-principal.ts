import {isDeepStrictEqual} from 'node:util'

type OrganizationScope = Readonly<{tenantId: string; organizationReference: string}>

export type EmployeeDocumentRecipient = OrganizationScope & Readonly<{
  principalType?: never
  employeeReference: string
  assignmentReference: string
  roleReference: string
  installationReference: string
}>

const invoiceWorkloadOperations = ['discover', 'verify', 'download'] as const
export type InvoiceWorkloadOperation = typeof invoiceWorkloadOperations[number]

export type InvoiceWorkloadRecipient = OrganizationScope & Readonly<{
  principalType: 'workload'
  serviceReference: string
  assignmentReference: string
  installationReference: string
  sourceTenantId: string
  sourceOrganizationReference: string
  purpose: 'invoice-accounting'
  operations: readonly InvoiceWorkloadOperation[]
}>

export type DocumentDisclosureRecipient = EmployeeDocumentRecipient | InvoiceWorkloadRecipient

const referenceShape = /^[^\s\p{Cc}]{1,256}$/u
const isReference = (value: unknown) => typeof value === 'string' && referenceShape.test(value)

export function normalizeDocumentRecipient(input: DocumentDisclosureRecipient): DocumentDisclosureRecipient | undefined {
  const {tenantId, organizationReference, assignmentReference, installationReference} = input
  if (![tenantId, organizationReference, assignmentReference, installationReference].every(isReference)) return
  const identity = {tenantId, organizationReference, assignmentReference, installationReference}
  if (input.principalType === 'workload') {
    const {serviceReference, sourceTenantId, sourceOrganizationReference, purpose, operations} = input
    if (purpose !== 'invoice-accounting' || 'employeeReference' in input || 'roleReference' in input
      || ![serviceReference, sourceTenantId, sourceOrganizationReference].every(isReference)) return
    if (!Array.isArray(operations) || !operations.length || operations.length > invoiceWorkloadOperations.length) return
    const approved = invoiceWorkloadOperations.filter(operation => operations.includes(operation))
    if (approved.length !== operations.length) return
    return {...identity, operations: Object.freeze(approved), principalType: 'workload', serviceReference, sourceTenantId, sourceOrganizationReference, purpose}
  }
  const {employeeReference, roleReference} = input
  if (input.principalType !== undefined || 'serviceReference' in input
    || ![employeeReference, roleReference].every(isReference)) return
  return {...identity, employeeReference, roleReference}
}

export function sameDocumentRecipient(first: DocumentDisclosureRecipient, second: DocumentDisclosureRecipient): boolean {
  const left = normalizeDocumentRecipient(first)
  const right = normalizeDocumentRecipient(second)
  if (!left || !right || left.principalType !== right.principalType) return false
  if (left.principalType === 'workload' && right.principalType === 'workload') {
    const {operations: _leftOperations, ...leftIdentity} = left
    const {operations: _rightOperations, ...rightIdentity} = right
    return isDeepStrictEqual(leftIdentity, rightIdentity)
  }
  return isDeepStrictEqual(left, right)
}

export function canPerformInvoiceOperation(recipient: DocumentDisclosureRecipient, operation: InvoiceWorkloadOperation): boolean {
  return recipient.principalType !== 'workload' || recipient.operations.includes(operation)
}

export function canReceiveFromSource(recipient: DocumentDisclosureRecipient, source: OrganizationScope, indexedInvoice: boolean): boolean {
  return recipient.principalType !== 'workload' || (indexedInvoice && recipient.sourceTenantId === source.tenantId
    && recipient.sourceOrganizationReference === source.organizationReference)
}
