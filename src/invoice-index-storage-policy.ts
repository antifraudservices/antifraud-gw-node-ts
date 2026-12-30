import {InvoiceIndexError, invoiceIndexPageSize, type StoredIndexedInvoice, type InvoiceDocumentIndexRepository} from './invoice-document-index.js'
import type {ProtectedDocumentIndexPolicy} from './protected-document-index-codec.js'

type SourceScope = Parameters<InvoiceDocumentIndexRepository['get']>[0]

export const invoiceIndexStoragePolicy: ProtectedDocumentIndexPolicy<SourceScope, StoredIndexedInvoice> = {
  collection: 'invoice_document_index',
  domain: 'antifraud.invoice-index.v1',
  scope: source => [source.tenantId, source.organizationReference],
  entryId: entry => entry.artifactId,
  pageSize: invoiceIndexPageSize,
  invalidCursor: () => new InvoiceIndexError('invalid'),
}
