import {createHash} from 'node:crypto'
import type {DidCommInlineBinaryAttachment, SchemaOrgEvidenceMediaAttachment} from 'antifraud-data-utils-ts'

type AttachmentDescriptor = Pick<SchemaOrgEvidenceMediaAttachment, 'id' | 'mediaType' | 'contentSize'>

export function readInlineDocumentAttachment(attachment: DidCommInlineBinaryAttachment, descriptor: AttachmentDescriptor) {
  if (!attachment || typeof attachment !== 'object' || !attachment.data || typeof attachment.data.base64 !== 'string') {
    throw new TypeError('One inline DIDComm binary attachment is required.')
  }
  if (attachment.id !== descriptor.id || attachment.media_type !== descriptor.mediaType) {
    throw new TypeError('DIDComm attachment identity and media type must match the Schema.org MediaObject.')
  }
  const value = attachment.data.base64
  if (!/^[A-Za-z0-9_-]+={0,2}$/u.test(value)) throw new TypeError('DIDComm attachment base64 must be base64url encoded.')
  const bytes = Buffer.from(value, 'base64url')
  if (!bytes.byteLength || bytes.toString('base64url') !== value.replace(/=+$/u, '')) {
    throw new TypeError('DIDComm attachment base64 is invalid.')
  }
  if (attachment.byte_count !== bytes.byteLength || descriptor.contentSize !== bytes.byteLength) {
    throw new TypeError('DIDComm and Schema.org attachment byte counts must match the exact bytes.')
  }
  return {bytes, digest: createHash('sha3-384').update(bytes).digest()}
}
