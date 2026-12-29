import {createHash} from 'node:crypto'
import {buildDidCommInlineBinaryAttachment, buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {checkoutReceiptLimit} from './addressed-invoice-intake.js'
import {InvoiceIndexError, invoicePdfLimit} from './invoice-document-index.js'

const chunkSize = 32 * 1024
export const invoiceCommunicationMediaTypes = {
  'invoice-pdf': 'application/pdf',
  'invoice-ubl': 'application/xml',
  'checkout-receipt': 'application/json',
} as const
type Representation = keyof typeof invoiceCommunicationMediaTypes
export type ChunkRequest = Readonly<{representation: Representation; offset: number}>

/** Execution view of a Communication batch already authenticated and admitted by the transport. */
export type AdmittedInvoiceCommunicationBatch = Readonly<{
  messageId: string
  threadId: string
  entries: readonly Readonly<{
    communication: Readonly<{id: string}>
    attachments: readonly unknown[]
    operations: readonly Readonly<{
      type: string
      id: string
      meta: Readonly<{request: Readonly<{method: string; operation: string}>; manifestVersion?: unknown;
        representation?: unknown; offset?: unknown; grantId?: unknown; ublGrantId?: unknown; cursor?: unknown; receiptReference?: unknown}>
    }>[]
  }>[]
}>

export function parseInvoiceChunkRequest(representation: unknown, offset: unknown): ChunkRequest {
  if ((representation !== 'invoice-pdf' && representation !== 'invoice-ubl' && representation !== 'checkout-receipt')
    || typeof offset !== 'number' || !Number.isSafeInteger(offset) || offset < 0
    || offset >= invoicePdfLimit || offset % chunkSize !== 0
    || (representation === 'checkout-receipt' && offset !== 0)) throw new InvoiceIndexError('invalid')
  return {representation, offset}
}

export function encodeInvoiceCommunicationChunk(communicationId: string, artifactId: string,
  bytes: Uint8Array | undefined, {representation, offset}: ChunkRequest) {
  const limit = representation === 'checkout-receipt' ? checkoutReceiptLimit : invoicePdfLimit
  if (!bytes || bytes.byteLength <= offset || bytes.byteLength > limit
    || buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest()) !== artifactId) {
    throw new InvoiceIndexError('unavailable')
  }
  const attachment = buildDidCommInlineBinaryAttachment({id: 'invoice-original-chunk',
    mediaType: invoiceCommunicationMediaTypes[representation], bytes: bytes.subarray(offset, offset + chunkSize)})
  return {
    body: {data: [{type: 'Communication', id: communicationId,
      meta: {artifactId, representation, offset, totalBytes: bytes.byteLength},
      relationships: {attachments: {data: [{type: 'Attachment', id: attachment.id}]}}}]},
    attachments: [attachment],
  }
}
