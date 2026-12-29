import {buildSchemaOrgConfidentialDocumentGraph, type DidCommInlineBinaryAttachment,
  type SchemaOrgConfidentialDocumentGraphInput} from 'antifraud-data-utils-ts'
import {GatewayRequestError} from './gateway-request-error.js'
import {readInlineDocumentAttachment} from './inline-document-attachment.js'

export function parseConfidentialArtifactInput(body: Record<string, unknown>): Readonly<{
  artifactId: string
  documentReference: string
  classification: string
  mediaType: string
  fileName: string
  bytes: Uint8Array
  document: ReturnType<typeof buildSchemaOrgConfidentialDocumentGraph>
}> {
  const documentInput = body.document as SchemaOrgConfidentialDocumentGraphInput
  const attachment = body.attachment as DidCommInlineBinaryAttachment
  const fileName = typeof body.fileName === 'string' ? body.fileName.trim() : ''
  if (!fileName || /[\r\n]/u.test(fileName)) throw new GatewayRequestError('A safe artifact fileName is required.')
  if (!documentInput || !Array.isArray(documentInput.documents) || documentInput.documents.length !== 1) {
    throw new GatewayRequestError('One Schema.org confidential document is required per artifact upload.')
  }
  const descriptor = documentInput.documents[0].attachment
  const {bytes, digest} = (() => {
    try {
      return readInlineDocumentAttachment(attachment, descriptor)
    } catch (error) {
      throw new GatewayRequestError(error instanceof TypeError ? error.message : 'Invalid inline attachment.')
    }
  })()
  if (Buffer.from(descriptor.digest, 'base64').length !== 48
    || !Buffer.from(descriptor.digest, 'base64').equals(digest)) {
    throw new GatewayRequestError('Artifact bytes do not match the Schema.org SHA3-384 digest.')
  }
  const document = buildSchemaOrgConfidentialDocumentGraph(documentInput)
  return Object.freeze({
    artifactId: descriptor.contentId,
    documentReference: documentInput.documents[0].id,
    classification: documentInput.documents[0].additionalType,
    mediaType: descriptor.mediaType,
    fileName,
    bytes,
    document,
  })
}
