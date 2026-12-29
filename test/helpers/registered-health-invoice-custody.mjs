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
