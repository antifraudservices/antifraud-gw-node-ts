export const immutableImageReference = /^[a-z0-9][a-z0-9.\-:/_]*@sha256:[a-f0-9]{64}$/u
export const documentSourceEntry = '/app/document-authority/index.mjs'

/** Compose the released Gateway and approved, code-only authority artifact. */
export function renderDocumentImage({gatewayImage, privateAuthorityImage}) {
  if (![gatewayImage, privateAuthorityImage].every(image =>
    typeof image === 'string' && immutableImageReference.test(image))) {
    throw new TypeError('Gateway and private authority images require an immutable SHA-256 digest.')
  }

  return [
    'FROM ' + privateAuthorityImage + ' AS document-authority',
    'FROM ' + gatewayImage,
    'COPY --from=document-authority --chown=0:0 /bundle/ /app/document-authority/',
    'RUN node --check ' + documentSourceEntry,
    '',
  ].join('\n')
}

if (import.meta.main) {
  const [gatewayImage, privateAuthorityImage, ...extra] = process.argv.slice(2)
  if (extra.length) throw new TypeError('Use: render-document-image.mjs GATEWAY_IMAGE PRIVATE_AUTHORITY_IMAGE')
  process.stdout.write(renderDocumentImage({gatewayImage, privateAuthorityImage}))
}
