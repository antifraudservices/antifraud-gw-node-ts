import {createHash} from 'node:crypto'
import {buildDidCommInlineBinaryAttachment, buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {checkoutReceiptLimit} from './addressed-invoice-intake.js'
import {InvoiceIndexError, invoicePdfLimit} from './invoice-document-index.js'

export const communicationChunkSize = 32 * 1024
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
        representation?: unknown; offset?: unknown; paper?: unknown; grantId?: unknown; ublGrantId?: unknown; cursor?: unknown; receiptReference?: unknown;
        entryId?: unknown; recipientReference?: unknown; expiresAt?: unknown; artifactId?: unknown; documentReference?: unknown; classification?: unknown;
        providerReference?: unknown; providerDocumentReference?: unknown; document?: unknown; fileName?: unknown}>
    }>[]
  }>[]
}>

export function parseInvoiceChunkRequest(representation: unknown, offset: unknown): ChunkRequest {
  if ((representation !== 'invoice-pdf' && representation !== 'invoice-ubl' && representation !== 'checkout-receipt')
    || typeof offset !== 'number' || !Number.isSafeInteger(offset) || offset < 0
    || offset >= invoicePdfLimit || offset % communicationChunkSize !== 0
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
  return encodeCommunicationChunk(communicationId, artifactId, bytes,
    {representation, offset, mediaType: invoiceCommunicationMediaTypes[representation], attachmentId: 'invoice-original-chunk'})
}

export function encodeCommunicationChunk(communicationId: string, artifactId: string, bytes: Uint8Array,
  {representation, offset, mediaType, attachmentId}: Readonly<{
    representation: string; offset: number; mediaType: string; attachmentId: string
  }>) {
  const attachment = buildDidCommInlineBinaryAttachment({id: attachmentId,
    mediaType, bytes: bytes.subarray(offset, offset + communicationChunkSize)})
  return {
    body: {data: [{type: 'Communication', id: communicationId,
      meta: {artifactId, representation, offset, totalBytes: bytes.byteLength},
      relationships: {attachments: {data: [{type: 'Attachment', id: attachment.id}]}}}]},
    attachments: [attachment],
  }
}
