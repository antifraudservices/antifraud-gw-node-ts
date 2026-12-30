// Flow contract: each admitted portal signs and encrypts its own Communication, and verifies replies from the Gateway.
import assert from 'node:assert/strict'
import {openVerifiedDidCommCommunicationBatch} from 'antifraud-data-utils-ts/didcomm-contracts'

export async function createHealthInvoiceCustody(cryptography) {
  const receiver = await cryptography.generateKeyPairMlKem()
  const gatewaySigning = await cryptography.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
  const recipient = 'did:example:invoice-gateway'
  const audience = 'https://gateway.example.invalid/v1/didcomm/communications'
  const messageType = 'https://example.invalid/communication/1.0/invoice-verification'
  const privateKey = key => ({...key.publicJWKey, dBytes: key.secretKeyBytes})
  const sign = async (message, key) => cryptography.jwsToCompact(await cryptography.signDataJws(message,
    {alg: 'ML-DSA-65', kid: key.publicJWKey.kid}, key.secretKeyBytes))
  const encrypt = (message, from, to) => cryptography.encryptJweToCompact(message, {
    typ: 'application/didcomm-encrypted+json', cty: 'JWS', enc: 'A256GCM',
  }, privateKey(from), to.publicJWKey)

  return async ({subject, clientId}) => {
    const sender = 'did:example:' + subject
    const senderKey = await cryptography.generateKeyPairMlKem()
    const senderSigning = await cryptography.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
    return {
      enrollment: {
        enrollmentVersion: 'fixture-enrollment:' + subject,
        async open(envelope, now, maximumEnvelopeBytes = 128 * 1024) {
          return openVerifiedDidCommCommunicationBatch(envelope, {sender, recipient, audience, clientId,
            messageType, now, senderSigningKey: senderSigning.publicJWKey, recipientKeyId: receiver.publicJWKey.kid,
            maximumEnvelopeBytes, maximumLifetimeSeconds: 120}, {
            verifyJws: cryptography.verifyJws.bind(cryptography),
            async decryptForRecipient(value) {
              return (await cryptography.decryptJwe(value, privateKey(receiver))).decryptedBytes
            },
          })
        },
        async seal(reply) {
          return encrypt(await sign(reply, gatewaySigning), receiver, senderKey)
        },
      },
      transport: {
        async seal(message) {
          const iat = Math.floor(Date.now() / 1000)
          const payload = {...message, jti: message.id, type: messageType, from: sender, iss: sender,
            to: [recipient], aud: audience, client_id: clientId, iat, exp: iat + 90}
          return encrypt(await sign(payload, senderSigning), senderKey, receiver)
        },
        async openVerifiedReply(value) {
          const {decryptedBytes} = await cryptography.decryptJwe(value, privateKey(senderKey))
          const reply = Buffer.from(decryptedBytes).toString()
          assert.equal(await cryptography.verifyJws(reply, gatewaySigning.publicJWKey), true)
          return cryptography.parseCompactJws(reply).payload
        },
      },
    }
  }
}

/** Give the synthetic supplier its own OAuth audience, service and encryption custody. */
export async function createRegisteredInvoiceSupplier(cryptography, {senderReference, recipientReference, isCurrent, now}) {
  const {generateKeyPairSync, sign} = await import('node:crypto')
  const {publicKey, privateKey} = generateKeyPairSync('rsa', {modulusLength: 2048})
  const kid = 'supplier-fixture-key'
  const issuer = 'https://issuer.example.invalid/'
  const audience = 'urn:example:registered-supplier'
  const binding = {issuer, subject: 'supplier-delivery', clientId: 'supplier-fixture', tokenId: 'supplier-session'}
  const epoch = now ?? Math.floor(Date.now() / 1000)
  const parts = [{typ: 'at+jwt', alg: 'RS256', kid},
    {iss: issuer, aud: audience, sub: binding.subject, client_id: binding.clientId, jti: binding.tokenId,
      iat: epoch, exp: epoch + 600, scope: 'invoice:deliver-inline'}]
    .map(value => Buffer.from(JSON.stringify(value)).toString('base64url')).join('.')
  const deliveryToken = parts + '.' + sign('sha256', Buffer.from(parts), privateKey).toString('base64url')
  const {enrollment, transport} = await (await createHealthInvoiceCustody(cryptography))(binding)
  const serviceReference = 'service:registered-supplier'
  const admitted = candidate => candidate.subject === binding.subject && candidate.clientId === binding.clientId
    && candidate.tokenId === binding.tokenId && candidate.issuer === issuer && isCurrent()
  return {
    deliveryToken, transport,
    invoiceSender: {issuer, audience, clients: [binding.clientId],
      jwks: {keys: [{...publicKey.export({format: 'jwk'}), kid, alg: 'RS256'}]},
      async resolveAdmission(candidate) {
        if (admitted(candidate)) return {senderReference, serviceReference, capabilities: ['confidential-artifact:write']}
      },
    },
    async resolveInvoiceIntakeCustody(candidate, sender) {
      if (admitted(candidate) && sender.senderReference === senderReference && sender.serviceReference === serviceReference) {
        return {...enrollment, recipientReference}
      }
    },
  }
}
