// Flow contract: accounting verification requires the receiving party's current acceptance when the trusted transaction policy requires it. A valid supplier signature alone, an unrelated link, a reused supplier key or a withdrawn recipient key cannot authorize a verified invoice receipt. A configured supplier check matches the signed XML identifier and scheme to the verified issuer in the exact buyer scope before accounting disclosure.
import assert from 'node:assert/strict'
import {createHash, generateKeyPairSync} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {InvoiceProofVerification, registerInvoiceProof} from '../dist/index.js'

const scope = {tenantId: 'tenant:farm', organizationReference: 'org:farm'}
const supplier = 'org:supplier'
const supplierKey = {...generateKeyPairSync('ed25519').publicKey.export({format: 'jwk'}), kid: 'supplier'}
const receiverKey = {...generateKeyPairSync('ed25519').publicKey.export({format: 'jwk'}), kid: 'receiver'}
const bytes = 'fixture original'
const content = suffix => Buffer.from(bytes + ':' + suffix)
const cid = suffix => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(content(suffix)).digest())
const references = [
  ['pdf', 'invoice-pdf', 'bill:129', 'application/pdf'],
  ['ubl', 'invoice-ubl', 'bill:129', 'application/xml'],
  ['receipt', 'receipt', 'receipt:129', 'application/pdf'],
  ['service', 'service-acceptance', 'service:130', 'application/pdf'],
]
const documents = references.map(([suffix, role, documentReference, mediaType]) => ({contentId: cid(suffix), role, documentReference, mediaType}))
const originals = new Map(references.map(([suffix]) => [cid(suffix), content(suffix)]))
const manifest = {issuerReference: supplier, invoiceReference: 'bill:129', documents}
const evidence = {issuerReference: supplier, manifestBytes: content('manifest'), proof: 'issuer-proof',
  originals: documents.map(document => ({artifactId: document.contentId, origin: 'uploaded'}))}

test('enforces trusted receiving authority without changing registration of supplier evidence', async () => {
  let mode = 'missing'
  let stillTrusted = true
  let verifiedReceiverProofs = 0
  const required = documents.slice(2).map(doc => ({contentId: doc.contentId, receiverReference: scope.organizationReference}))
  const authority = {
    resolveTrustedIssuer: async reference => ({reference, key: supplierKey}),
    readOriginal: async (_scope, original) => originals.get(original.artifactId),
    verify: async () => ({versionId: cid('manifest'), manifest}),
  }
  const reception = {
    async resolveRequirements(owner, context) {
      assert.deepEqual(owner, scope)
      assert.equal(context.issuerReference, supplier)
      assert.equal(context.invoiceReference, manifest.invoiceReference)
      if (mode === 'unknown-policy') return
      if (mode === 'wrong-link') return [{...required[0], contentId: cid('pdf')}]
      if (mode === 'duplicate-policy') return [required[0], required[0]]
      if (mode === 'policy-changed') return [required[0]]
      return required
    },
    async resolveProof(owner, selection) {
      assert.deepEqual(owner, scope)
      assert.equal(selection.supplierReference, supplier)
      assert.equal(selection.receiverReference, scope.organizationReference)
      return mode === 'missing' || (mode === 'one-missing' && selection.contentId === documents[3].contentId) ? undefined : 'signed-receipt'
    },
    async resolveTrustedReceiver(owner, selection) {
      assert.deepEqual(owner, scope)
      return stillTrusted ? {reference: selection.receiverReference,
        key: mode === 'supplier-key-relabeled' ? {...supplierKey, kid: 'renamed'} : receiverKey} : undefined
    },
    async verify(input) {
      verifiedReceiverProofs++
      assert.equal(input.proof, 'signed-receipt')
      assert.equal(input.supplierReference, supplier)
      assert.equal(input.trustedReceiver.reference, scope.organizationReference)
      assert.deepEqual(input.original, new Uint8Array(originals.get(input.document.contentId)))
      if (mode === 'invalid-proof') throw new Error('No')
      if (mode === 'withdrawn-during-verification') stillTrusted = false
      if (mode === 'replace-policy') mode = 'policy-changed'
    },
  }
  const verification = new InvoiceProofVerification({...authority, fulfillmentAcceptance: reception,
    index: {exactEntry: async () => ({origin: 'uploaded', mediaType: 'application/pdf'})},
    resolveEvidence: async () => evidence,
  })
  const registered = await registerInvoiceProof({...authority, repository: {bind: async () => true}}, scope, evidence)
  assert.equal(registered.status, 'registered')
  for (const [state, expected] of [['missing', 'verification-failed'], ['one-missing', 'verification-failed'],
    ['wrong-link', 'verification-failed'], ['duplicate-policy', 'verification-failed'], ['supplier-key-relabeled', 'verification-failed'],
    ['unknown-policy', 'unavailable'], ['invalid-proof', 'verification-failed'],
    ['withdrawn-during-verification', 'unavailable'], ['replace-policy', 'unavailable']]) {
    mode = state
    stillTrusted = true
    assert.equal((await verification.checkForGrant(scope, cid('pdf'), 'uploaded')).status, expected, state)
  }
  mode = 'accepted'
  stillTrusted = true
  verifiedReceiverProofs = 0
  const receipt = await verification.checkForGrant(scope, cid('pdf'), 'uploaded')
  assert.equal(receipt.status, 'verified')
  assert.equal(receipt.acceptedFulfillmentOriginals, 2)
  assert.equal(receipt.representation, 'invoice-pdf')
  assert.equal((await verification.checkForGrant(scope, cid('ubl'), 'uploaded')).representation, 'invoice-ubl')
  assert.equal((await verification.checkForGrant(scope, cid('receipt'), 'uploaded')).status, 'verification-failed')
  assert.equal(verifiedReceiverProofs, 4)
  assert.equal(JSON.stringify(receipt).includes('signed-receipt'), false)
})



test('binds the signed UBL supplier identifier and scheme to the verified issuer before accounting disclosure', async () => {
  let listed = {supplierId: 'supplier-legal-id', supplierIdScheme: 'tax-registry'}
  let extracted = {...listed}
  let trustActive = true
  let changeTrustDuringLookup = false
  let invalidXml = false
  const wrongTenant = {...scope, tenantId: 'tenant:other'}
  const wrongOwner = {...scope, organizationReference: 'org:other'}
  const authority = new InvoiceProofVerification({
    resolveTrustedIssuer: async reference => trustActive ? {reference, key: supplierKey} : undefined,
    readOriginal: async (_owner, original) => originals.get(original.artifactId),
    verify: async () => ({versionId: cid('manifest'), manifest}),
    resolveEvidence: async () => evidence,
    index: {exactEntry: async () => ({origin: 'uploaded', mediaType: 'application/pdf'})},
    accountingSupplierIdentity: {
      readUblSupplier(original) {
        assert.deepEqual(original, new Uint8Array(originals.get(cid('ubl'))))
        if (invalidXml) throw new Error('Invalid UBL')
        return extracted
      },
      async resolveApprovedSupplier(owner, issuerReference) {
        assert.equal(issuerReference, supplier)
        if (owner.tenantId !== scope.tenantId || owner.organizationReference !== scope.organizationReference) return
        if (changeTrustDuringLookup) trustActive = false
        return listed
      },
    },
  })
  const check = (owner = scope, representation = 'pdf') => authority.checkForGrant(owner, cid(representation), 'uploaded')
  assert.equal((await check()).status, 'verified')
  assert.equal((await check(scope, 'ubl')).status, 'verified')
  assert.equal((await check(wrongTenant)).status, 'unavailable')
  assert.equal((await check(wrongOwner)).status, 'unavailable')
  extracted = {...listed, supplierId: 'other-supplier'}
  assert.deepEqual(await check(), {status: 'verification-failed', artifactId: cid('pdf')})
  assert.equal((await authority.check({...scope, capabilities: []}, cid('pdf'))).status, 'verified')
  extracted = {supplierId: listed.supplierId}
  assert.equal((await check(scope, 'ubl')).status, 'verification-failed')
  listed = {...extracted}
  assert.equal((await check()).status, 'verified')
  invalidXml = true
  assert.equal((await check()).status, 'verification-failed')
  invalidXml = false
  changeTrustDuringLookup = true
  assert.equal((await check()).status, 'unavailable')
})


test('exports independently accepted evidence with an authorized snapshot and denies a withdrawal during export', async () => {
  const actor = {...scope, capabilities: ['document:export-offline']}
  const acceptedDocument = documents[2]
  const receiverReference = scope.organizationReference
  let mode = 'valid'
  const requests = []
  const verification = new InvoiceProofVerification({
    index: {exactEntry: async () => ({origin: 'uploaded', mediaType: 'application/pdf'})},
    resolveEvidence: async () => evidence,
    resolveTrustedIssuer: async reference => ({reference, key: supplierKey}),
    readOriginal: async (_scope, original) => originals.get(original.artifactId),
    verify: async () => ({versionId: cid('manifest'), manifest}),
    readOfflineStatus: async () => ({bytes: content('supplier status'), proof: 'supplier-status-proof'}),
    readOfflineFulfillmentStatus: async (owner, policy) => {
      assert.deepEqual(owner, scope)
      requests.push(policy)
      if (mode === 'withdrawn-during-export') mode = 'withdrawn'
      if (mode === 'no-authority') return undefined
      return {bytes: content('receiver status'), proof: 'receiver-status-proof'}
    },
    fulfillmentAcceptance: {
      resolveRequirements: async () => [{contentId: acceptedDocument.contentId, receiverReference}],
      resolveProof: async () => mode === 'missing' ? undefined : 'receiver-proof',
      resolveTrustedReceiver: async () => mode === 'withdrawn' ? undefined : {reference: receiverReference, key: receiverKey},
      verify: async () => {},
    },
  })
  const bundle = await verification.exportOffline(actor, cid('pdf'))
  assert.equal(bundle.profile, 'offline-invoice-package-v2')
  assert.deepEqual(bundle.fulfillment, {
    snapshot: {bytes: content('receiver status').toString('base64'), proof: 'receiver-status-proof'},
    proofs: [{contentId: acceptedDocument.contentId, proof: 'receiver-proof'}],
  })
  assert.deepEqual(requests, [{manifestVersion: cid('manifest'), requirements: [
    {contentId: acceptedDocument.contentId, receiverReference, key: receiverKey},
  ]}])
  for (const reason of ['missing', 'no-authority', 'withdrawn-during-export']) {
    mode = reason
    await assert.rejects(verification.exportOffline(actor, cid('pdf')), {code: 'unavailable'})
  }
})
