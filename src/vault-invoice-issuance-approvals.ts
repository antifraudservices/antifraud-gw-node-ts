import {createInvoiceIssuanceApprovals, invoiceIssuanceApprovalPolicy, type InvoiceIssuanceApprovalAuthority} from './invoice-issuance-approvals.js'
import {invoiceIssuanceRequestPolicy} from './invoice-issuance-request-policy.js'
import type {ProtectedDocumentIndexKeys} from './protected-document-index-codec.js'
import {createVaultProtectedDocumentIndex, type ProtectedIndexVault} from './vault-protected-document-index.js'

/** Mount the existing issuer approval and request policy on the sectional Vault. */
export function createVaultInvoiceIssuanceApprovals(vault: ProtectedIndexVault, vaultScope: string,
  keys: ProtectedDocumentIndexKeys, authority: InvoiceIssuanceApprovalAuthority,
) {
  return createInvoiceIssuanceApprovals(
    createVaultProtectedDocumentIndex(vault, vaultScope, keys, invoiceIssuanceApprovalPolicy),
    createVaultProtectedDocumentIndex(vault, vaultScope, keys, invoiceIssuanceRequestPolicy),
    authority,
  )
}
