// Flow contract: an enrolled signer reviews immutable original bytes, signs the server-derived payload outside the Gateway and submits the detached proof. Ordered signing blocks the next signer until the predecessor has been preserved. Changed originals, stale authority and incorrect proofs never advance the agreement. The exact receipt survives authorized retry and audit data names its actor. Revocation during final storage or key checks withholds the result. An authorized filing owner can publish the exact approved invitations. Other organizations, stale permissions and browser-selected recipients cannot publish. The invitation index discloses only active addresses and shows current signing progress. A separate export grant allows a completed participant to download verified evidence and a printable QR annex while their exact assignment is still active. The inbox advertises both printable and package downloads only for a completed agreement and a current export grant.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {once} from 'node:events'
import {createServer} from 'node:http'
import {buildSha3_384EvidenceContentIdFromDigest, CryptographyService} from 'antifraud-data-utils-ts'
import * as gateway from '../dist/index.js'

const crypto = new CryptographyService({
  async getRandomBytes(count) {return randomBytes(count)},
  async digestString(value, alg) {return createHash(alg.replaceAll('-', '').toLowerCase()).update(value).digest('hex')},
  randomUUID,
})
const cid = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
const original = Buffer.from('Synthetic agreement')
const manifestBytes = Buffer.from('Synthetic canonical agreement manifest')
const version = cid(manifestBytes)
const party = (name) => ({tenantId: 'tenant:' + name, organizationReference: 'org:' + name,
  employeeReference: 'employee:' + name, assignmentReference: 'assignment:' + name})
const seller = party('supplier')
const buyer = party('farm')
const reviewActor = identity => ({...identity, active: true, groupReferences: ['group:contracts'], capabilities: ['agreement:sign']})

async function wallet(kid) {
  const {publicJWKey, secretKeyBytes} = await crypto.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
  const key = {...publicJWKey, kid}
  return {key, async sign(bytes) {
    const header = Buffer.from(JSON.stringify({alg: key.alg, kid, b64: false, crit: ['b64']})).toString('base64url')
    const signature = await crypto.signBytes(Buffer.concat([Buffer.from(header + '.'), bytes]), secretKeyBytes, key.alg)
    return header + '..' + Buffer.from(signature).toString('base64url')
  }, close: () => secretKeyBytes.fill(0)}
}

test('authorizes the proper worker, verifies detached receipts and advances once', async t => {
  const [supplierWallet, farmWallet] = await Promise.all([wallet('supplier:key'), wallet('farm:key')])
  t.after(() => [supplierWallet, farmWallet].forEach(wallet => wallet.close()))
  const states = []
  const invites = new Map()
  let originalReads = 0
  let duringOriginal
  let duringMetadata
  let content = original
  let removed = false
  let removedSeller = false
  let replaceOriginalDuringBuild = false
  let allowExport = true
  let withdrawBeforeDownload = false
  let exportAvailable = true
  let exportRequests = 0
  let canInvite = true
  const controller = {...reviewActor(seller), employeeReference: 'employee:contracts', assignmentReference: 'assignment:contracts'}
  const packageBytes = Buffer.from('{"profile":"synthetic-offline-agreement"}')
  let withdrawAfterSignature = false
  const manifest = {agreementReference: 'agreement:014', documentContentId: cid(original),
    signing: 'ordered', requiredSigners: [seller.organizationReference, buyer.organizationReference]}
  const manager = new gateway.AgreementProofManager({
    async resolveAgreement(id) {
      await duringMetadata?.()
      return id === version ? {manifestBytes, participants: [seller, buyer],
        original: {tenantId: seller.tenantId, organizationReference: seller.organizationReference}} : undefined
    },
    decodeManifest: provided => {assert.deepEqual(Buffer.from(provided), manifestBytes); return manifest},
    buildCountersignaturePayload: (manifest, predecessor) => Buffer.from(JSON.stringify([cid(manifest), cid(predecessor)])),
    readOriginal: async (owner, id) => {
      originalReads++
      await duringOriginal?.()
      assert.equal(owner.tenantId, seller.tenantId)
      assert.equal(id, manifest.documentContentId)
      return content
    },
    resolveSignerKey: async (_version, identity) => {
      if (identity.employeeReference === buyer.employeeReference) return removed ? undefined : farmWallet.key
      return removedSeller ? undefined : supplierWallet.key
    },
    cryptography: {...crypto, verifyDetachedJws: async (...args) => {
      const valid = await crypto.verifyDetachedJws(...args)
      if (withdrawAfterSignature) removed = true
      return valid
    }},
    buildVerifiedOfflinePackage: async evidence => {
      exportRequests++
      assert.equal(evidence.manifestVersion, version)
      assert.equal(evidence.agreementReference, manifest.agreementReference)
      assert.deepEqual(evidence.requiredSigners, manifest.requiredSigners)
      assert.deepEqual(Buffer.from(evidence.original), original)
      assert.deepEqual(Buffer.from(evidence.manifestBytes), manifestBytes)
      assert.equal(evidence.qrSets.length, 2)
      if (withdrawBeforeDownload) allowExport = false
      if (replaceOriginalDuringBuild) content = Buffer.from('Changed during export')
      return exportAvailable ? packageBytes : undefined
    },
    async authorizeInvitationPublication(actor, approvedVersion) {
      return approvedVersion === version && actor.assignmentReference === controller.assignmentReference
    },
    invitations: {
      async address(manifestVersion, recipients) {
        for (const recipient of recipients) invites.set(recipient.assignmentReference, manifestVersion)
      },
      async list(recipient) {
        const target = invites.get(recipient.assignmentReference)
        return {versions: target ? [target] : []}
      },
    },
    repository: {
      async read() {return [...states]},
      async append(_version, expectedCount, step) {
        if (states.length !== expectedCount) return false
        states.push(step)
        return true
      },
    },
  })
  await assert.rejects(manager.prepare(reviewActor({...seller, tenantId: buyer.tenantId}), version), {code: 'unavailable'})
  await assert.rejects(manager.prepare({...reviewActor(seller), capabilities: []}, version), {code: 'forbidden'})
  await assert.rejects(manager.prepare(reviewActor(buyer), version), {code: 'conflict'})
  const server = createServer(gateway.createAntifraudGatewayHttpHandler({
    agreementProofs: manager,
    resolveActor: async token => token === 'controller' ? {...controller, capabilities: canInvite ? ['agreement:invite'] : []}
      : token === 'wrong-owner' ? {...reviewActor(buyer), capabilities: ['agreement:invite']}
      : token === 'supplier' ? reviewActor(seller) : token === 'farm' ? {
      ...reviewActor(buyer), capabilities: ['agreement:sign', ...(allowExport ? ['agreement:export-offline'] : [])],
    }
      : token === 'other' ? reviewActor({...buyer, tenantId: seller.tenantId}) : undefined,
  }))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const endpoint = `http://127.0.0.1:${server.address().port}/v1/document-index/agreements/${version}`
  const review = token => fetch(endpoint + '/signing-request', {headers: {authorization: 'Bearer ' + token}})
  const submit = (token, proof, extra = {}) => fetch(endpoint + '/proofs', {
    method: 'POST', body: JSON.stringify({proof, ...extra}),
    headers: {authorization: 'Bearer ' + token, 'content-type': 'application/json'},
  })
  const inbox = (token, query = '') => fetch(endpoint.slice(0, -version.length) + 'invitations' + query,
    {headers: {authorization: 'Bearer ' + token}})
  const download = (token, query = '') => fetch(endpoint + '/offline-package' + query,
    {headers: {authorization: 'Bearer ' + token}})
  assert.equal((await download('farm')).status, 409)
  assert.equal((await download('farm', '?format=proof-annex')).status, 409)
  assert.equal(exportRequests, 0)
  const publish = (token, extra = {}) => fetch(endpoint.slice(0, -version.length) + 'invitations', {
    method: 'POST', body: JSON.stringify({manifestVersion: version, ...extra}),
    headers: {authorization: 'Bearer ' + token, 'content-type': 'application/json'},
  })
  assert.deepEqual(await (await inbox('controller')).json(), {entries: [], canPublishInvitations: true})
  assert.equal((await publish('supplier')).status, 403)
  assert.equal((await publish('wrong-owner')).status, 404)
  assert.equal((await publish('controller', {participants: [controller]})).status, 400)
  duringOriginal = async () => {canInvite = false}
  assert.equal((await publish('controller')).status, 404)
  duringOriginal = undefined
  assert.equal(invites.size, 0)
  canInvite = true
  const sent = await publish('controller')
  assert.equal(sent.status, 200)
  assert.deepEqual(await sent.json(), {manifestVersion: version, status: 'published'})
  assert.deepEqual(await (await publish('controller')).json(), {manifestVersion: version, status: 'published'})
  assert.equal(invites.size, 2)
  const beforeList = originalReads
  const pending = await inbox('farm')
  assert.equal(pending.status, 200)
  assert.equal(pending.headers.get('cache-control'), 'no-store')
  assert.deepEqual(await pending.json(), {entries: [{
    agreementReference: 'agreement:014', manifestVersion: version, signing: 'ordered', status: 'waiting',
    signedCount: 0, requiredCount: 2,
  }]})
  assert.equal(originalReads, beforeList)
  assert.deepEqual(await (await inbox('other')).json(), {entries: []})
  assert.equal((await inbox('farm', '?organization=other')).status, 400)
  assert.equal((await review('unrecognized')).status, 401)
  assert.equal((await review('farm')).status, 409)
  const ready = await review('supplier')
  assert.equal(ready.status, 200)
  assert.equal(ready.headers.get('cache-control'), 'no-store')
  const payload = await ready.json()
  const source = {originalBytes: Buffer.from(payload.original, 'base64'), signingPayload: Buffer.from(payload.payload, 'base64')}
  assert.equal(payload.keyId, supplierWallet.key.kid)
  assert.deepEqual(Buffer.from(source.originalBytes), original)
  assert.deepEqual(Buffer.from(source.signingPayload), manifestBytes)
  duringOriginal = async () => { removedSeller = true }
  await assert.rejects(manager.prepare(reviewActor(seller), version), {code: 'unavailable'})
  duringOriginal = undefined
  removedSeller = false
  const supplierProof = await supplierWallet.sign(source.signingPayload)
  await assert.rejects(manager.submit(reviewActor(seller), version, await farmWallet.sign(source.signingPayload)), {code: 'invalid'})
  assert.equal((await submit('supplier', supplierProof, {participant: seller})).status, 400)
  const recorded = await submit('supplier', supplierProof)
  assert.equal(recorded.status, 200)
  const first = await recorded.json()
  assert.equal(first.status, 'awaiting-signatures')
  assert.equal(first.signedCount, 1)
  assert.equal((await (await inbox('farm')).json()).entries[0].status, 'ready')
  assert.equal((await (await inbox('supplier')).json()).entries[0].status, 'signed')
  assert.deepEqual(await manager.submit(reviewActor(seller), version, supplierProof), first)
  assert.equal(states.length, 1)
  assert.deepEqual(states[0].participant, seller)
  await assert.rejects(manager.submit(reviewActor(seller), version, supplierProof, async () => undefined), {code: 'unavailable'})

  const next = await manager.prepare(reviewActor(buyer), version)
  assert.deepEqual(JSON.parse(Buffer.from(next.signingPayload)), [version, cid(supplierProof)])
  const buyerProof = await farmWallet.sign(next.signingPayload)
  content = Buffer.from('Modified agreement')
  await assert.rejects(manager.submit(reviewActor(buyer), version, buyerProof), {code: 'unavailable'})
  content = original
  await assert.rejects(manager.submit(reviewActor(buyer), version, await farmWallet.sign(manifestBytes)), {code: 'invalid'})
  withdrawAfterSignature = true
  await assert.rejects(manager.submit(reviewActor(buyer), version, buyerProof), {code: 'unavailable'})
  assert.equal(states.length, 1)
  removed = false
  withdrawAfterSignature = false
  let activeSession = true
  const stopAfter = originalReads + 2
  duringOriginal = async () => {
    if (originalReads === stopAfter) activeSession = false
  }
  await assert.rejects(manager.submit(reviewActor(buyer), version, buyerProof, async () => activeSession ? reviewActor(buyer) : undefined),
    {code: 'unavailable'})
  assert.equal(states.length, 1)
  duringOriginal = undefined
  const response = await submit('farm', buyerProof)
  assert.equal(response.status, 200)
  const complete = await response.json()
  assert.equal(complete.status, 'complete')
  assert.equal(complete.signedCount, 2)
  assert.equal((await (await inbox('farm')).json()).entries[0].status, 'complete')
  assert.equal((await (await inbox('farm')).json()).entries[0].canExportOffline, true)
  assert.equal((await (await inbox('farm')).json()).entries[0].canExportProofAnnex, true)
  assert.equal((await (await inbox('supplier')).json()).entries[0].canExportProofAnnex, undefined)
  assert.equal((await (await inbox('supplier')).json()).entries[0].canExportOffline, undefined)

  assert.equal((await download('supplier')).status, 403)
  assert.equal((await download('other')).status, 403)
  assert.equal((await download('farm', '?organization=other')).status, 400)
  assert.equal(exportRequests, 0)
  exportAvailable = false
  assert.equal((await download('farm')).status, 404)
  exportAvailable = true
  const exportActor = {...reviewActor(buyer), capabilities: ['agreement:sign', 'agreement:export-offline']}
  let metadataReads = 0
  let canDownload = true
  duringMetadata = async () => {
    if (++metadataReads === 2) canDownload = false
  }
  await assert.rejects(manager.exportOffline(exportActor, version, async () => canDownload ? exportActor : undefined), {code: 'unavailable'})
  duringMetadata = undefined
  replaceOriginalDuringBuild = true
  assert.equal((await download('farm')).status, 404)
  replaceOriginalDuringBuild = false
  content = original
  const exported = await download('farm')
  assert.equal(exported.status, 200)
  assert.equal(exported.headers.get('cache-control'), 'no-store')
  assert.equal(exported.headers.get('content-disposition'), 'attachment; filename="agreement-offline.json"')
  assert.deepEqual(Buffer.from(await exported.arrayBuffer()), packageBytes)
  const query = '?format=proof-annex'
  assert.equal((await download('supplier', query)).status, 403)
  assert.equal((await download('farm', query + '&format=proof-annex')).status, 400)
  const annex = await download('farm', query + '&paper=letter')
  assert.equal(annex.status, 200)
  assert.equal(annex.headers.get('content-type'), 'application/pdf')
  assert.equal(annex.headers.get('cache-control'), 'no-store')
  assert.equal(annex.headers.get('content-disposition'), 'attachment; filename="agreement-signature-annex.pdf"')
  const {PDFDocument, PageSizes} = await import('pdf-lib')
  const [annexPage] = (await PDFDocument.load(await annex.arrayBuffer())).getPages()
  assert.deepEqual([annexPage.getWidth(), annexPage.getHeight()], PageSizes.Letter)
  withdrawBeforeDownload = true
  assert.equal((await download('farm', query)).status, 404)
  allowExport = true
  assert.equal((await download('farm')).status, 404)
  allowExport = true
  removed = true
  assert.equal((await download('farm')).status, 404)
  assert.deepEqual(await (await inbox('farm')).json(), {entries: []})
  assert.deepEqual(states[1].participant, buyer)
  assert.equal(JSON.stringify(complete).includes(buyerProof), false)
})
