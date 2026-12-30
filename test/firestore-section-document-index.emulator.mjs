// Flow contract: signed Personal and Professional sessions file exact PDF originals and governed provider links. The configured Gateway reopens persisted sections after restart, denies cross-tenant access and assignments withdrawn during persisted page reads or provider fetches, and keeps confidential metadata out of the Firestore index. Section originals use the default separate namespace and are never served by the general artifact route. The full supported portal upload size is stored atomically and an exact repeated filing keeps one entry.
import assert from 'node:assert/strict'
import {createHash, generateKeyPairSync, randomBytes, randomUUID, sign} from 'node:crypto'
import {once} from 'node:events'
import {createServer} from 'node:http'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {NodeManagedWallet} from 'antifraud-sdk-node-ts'
import {buildDidCommInlineBinaryAttachment, buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {
  ConfidentialArtifactStore, createConfiguredAntifraudServer, createFirestoreDocumentDisclosureRepository,
  createFirestoreLinkedDocumentRepository, createFirestoreSectionDocumentIndexRepository,
  createHttpLinkedDocumentProvider, FirestoreGatewayDocumentBackend, GatewayDocumentObjectBackend, LinkedDocumentManager,
  NamespacedGatewayDocumentStore,
} from '../dist/index.js'

const issuer = 'https://issuer.example.invalid/'
const audience = 'https://gateway.example.invalid/document-source'
const root = '/v1/document-index/sections'
const section = 'agreements'
const classification = 'https://schema.org/DigitalDocument'
const sharedOrganization = 'org:section-holder'
const clientIds = ['portal-personal', 'portal-professional', 'portal-other']
const oauthScope = 'document-section:read document-section:write document:register'
const bytes = text => Buffer.from('%PDF-1.4\n' + text + '\n%%EOF\n')
const tokens = generateKeyPairSync('rsa', {modulusLength: 2048})
const jwks = {keys: [{...tokens.publicKey.export({format: 'jwk'}), kid: 'section-auth', alg: 'RS256'}]}
const now = Math.floor(Date.now() / 1000)

function token(clientId, scope = oauthScope) {
  const parts = [{typ: 'at+jwt', alg: 'RS256', kid: 'section-auth'}, {
    iss: issuer, aud: audience, sub: clientId, client_id: clientId,
    iat: now, exp: now + 120, jti: 'test-token:' + clientId, scope,
  }].map(value => Buffer.from(JSON.stringify(value)).toString('base64url'))
  return [...parts, sign('sha256', Buffer.from(parts.join('.')), tokens.privateKey).toString('base64url')].join('.')
}

function upload(value, label) {
  const digest = createHash('sha3-384').update(value).digest()
  const id = buildSha3_384EvidenceContentIdFromDigest(digest)
  const attachment = 'urn:attachment:' + label
  const descriptor = {name: 'Synthetic agreement', additionalType: classification, version: '1'}
  return {
    document: {
      manifest: {...descriptor, id: 'urn:manifest:' + label},
      documents: [{...descriptor, id: 'urn:document:' + label,
        attachment: {id: attachment, mediaType: 'application/pdf', contentSize: value.length,
          contentUrl: '/v1/confidential-artifacts/' + id, digestAlgorithm: 'sha3-384', digest: digest.toString('base64'), contentId: id}}],
    },
    attachment: buildDidCommInlineBinaryAttachment({id: attachment, mediaType: 'application/pdf', bytes: value}),
    fileName: 'agreement.pdf',
  }
}

test('configured Gateway reopens scoped uploaded and hosted originals', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const projectId = 'gudi-disclosures-emulator'
  const prefix = 'antifraud_sections_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const wallet = new NodeManagedWallet()
  await wallet.provision(sharedOrganization)
  const live = new Set(clientIds)
  const providerFiles = new Map(clientIds.map(id => [id, bytes('Hosted original ' + id)]))
  const withdrawOnProviderRead = new Set()
  const withdrawOnPageRead = new Set()
  const provider = createServer((req, res) => {
    const id = req.url.split('/').at(-1)
    const document = providerFiles.get(id)
    if (!document || req.headers.authorization !== 'Bearer test-provider-' + id) {
      res.writeHead(404).end()
      return
    }
    if (withdrawOnProviderRead.has(id)) live.delete(id)
    res.writeHead(200, {'content-type': 'application/pdf', 'content-length': document.length,
      'content-disposition': 'attachment; filename="hosted.pdf"'}).end(document)
  })
  provider.listen(0, '127.0.0.1')
  await once(provider, 'listening')
  t.after(() => new Promise(resolve => provider.close(resolve)))

  async function start() {
    const firestore = new Firestore({projectId})
    const artifacts = new ConfidentialArtifactStore({
      objects: new GatewayDocumentObjectBackend(new NamespacedGatewayDocumentStore(
        new FirestoreGatewayDocumentBackend(firestore), 'antifraud_test_network_')),
      objectPrefix: prefix,
      wallet: {
        protectArtifact: (owner, original) => wallet.protectArtifactBytes(owner, original),
        unprotectArtifact: (owner, sealed) => wallet.unprotectArtifactBytes(owner, sealed),
      },
    })
    const linkedDocuments = new LinkedDocumentManager({
      repository: createFirestoreLinkedDocumentRepository(firestore, prefix, keys),
      async resolveProvider(source, ref, requestedSection) {
        const id = source.tenantId.split(':').at(-1)
        if (requestedSection !== section || ref !== 'approved:provider' || !live.has(id)) return
        const upstream = createHttpLinkedDocumentProvider({endpoint: `http://127.0.0.1:${provider.address().port}/originals/`,
          resolveBearer: async () => 'test-provider-' + id, allowLoopbackTest: true})
        return {read: reference => upstream.read(reference)}
      },
    })
    const sectionRepository = createFirestoreSectionDocumentIndexRepository(firestore, prefix, keys)
    const runtime = await createConfiguredAntifraudServer({
      STORAGE_LAYOUT: 'scoped-v2', DEPLOYMENT_ENV: 'dev', NETWORK_MODE: 'test', HOST_STORAGE_SCOPE: 'document-fixture', ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: 'local-network',
      ANTIFRAUD_TEST_NETWORK_ENABLED: 'true', ANTIFRAUD_DOCUMENT_SOURCE_MODULE: '/trusted/synthetic-sections.mjs',
    }, {
      async openDocuments() {
        return {
          authentication: {
            source: {issuer, audience, clients: clientIds, jwks},
            recipient: {issuer, audience: audience + '/recipient', clients: ['erp-test'], jwks},
            now: () => now,
            async resolveSource(binding) {
              if (!live.has(binding.clientId) || binding.subject !== binding.clientId
                || binding.tokenId !== 'test-token:' + binding.clientId) return
              return {tenantId: 'tenant:' + binding.clientId, organizationReference: sharedOrganization,
                employeeReference: 'person:' + binding.clientId, assignmentReference: 'assignment:section-holder',
                active: true, groupReferences: ['group:sections'],
                capabilities: ['document-section:read', 'document-section:write', 'linked-document:register', 'confidential-artifact:read']}
            },
            async resolveRecipient() {},
          },
          artifacts, linkedDocuments,
          disclosureRepository: createFirestoreDocumentDisclosureRepository(firestore, prefix, keys),
          async resolveDisclosureRecipient() {},
          sectionDocuments: {
            repository: {
              ...sectionRepository,
              async list(scope, after) {
                const page = await sectionRepository.list(scope, after)
                const id = scope.tenantId.split(':').at(-1)
                if (withdrawOnPageRead.has(id)) live.delete(id)
                return page
              },
            },
            resolvePolicy: async () => [{id: section, classifications: [{id: classification, mediaTypes: ['application/pdf']}],
              read: true, write: true}],
          },
          close: () => firestore.terminate(),
        }
      },
    })
    runtime.server.listen(0, '127.0.0.1')
    await once(runtime.server, 'listening')
    t.after(() => runtime.close())
    const base = `http://127.0.0.1:${runtime.server.address().port}`
    return {close: () => runtime.close(), firestore, request(path, bearer, method = 'GET', payload) {
      return fetch(base + path, {method, headers: {authorization: 'Bearer ' + bearer,
        ...(payload && {'content-type': 'application/json'})}, ...(payload && {body: JSON.stringify(payload)})})
    }}
  }

  const first = await start()
  const entries = []
  for (const client of clientIds.slice(0, 2)) {
    const bearer = token(client)
    const small = bytes('Owned original ' + client)
    const large = client === 'portal-personal'
    const original = large ? Buffer.concat([small, Buffer.alloc(700 * 1024 - small.length, 32)]) : small
    const uploaded = await Promise.all(Array.from({length: large ? 2 : 1}, () =>
      first.request(root + '/agreements/uploads', bearer, 'POST', upload(original, client))))
    const filed = []
    for (const response of uploaded) {
      assert.equal(response.status, 201, await response.clone().text())
      filed.push(await response.json())
    }
    const [entry] = filed
    for (const duplicate of filed.slice(1)) assert.deepEqual(duplicate, entry)
    const linked = await first.request(root + '/agreements/links', bearer, 'POST', {
      documentReference: 'urn:document:hosted-' + client, classification,
      providerReference: 'approved:provider', providerDocumentReference: client,
    })
    assert.equal(linked.status, 201, await linked.clone().text())
    entries.push({bearer, client, entry, original, linked: await linked.json()})
  }
  await first.close()
  const restarted = await start()
  const persistedLinks = createFirestoreLinkedDocumentRepository(restarted.firestore, prefix, keys)
  const file = id => root + '/agreements/' + id + '/file'
  for (const {bearer, client, entry, original, linked} of entries) {
    const scope = {tenantId: 'tenant:' + client, organizationReference: sharedOrganization}
    assert.equal(await persistedLinks.get(scope, linked.artifactId), undefined)
    assert.equal((await persistedLinks.get({...scope, section}, linked.artifactId)).artifactId, linked.artifactId)
    const registerLegacy = await restarted.request('/v1/linked-documents', bearer, 'POST', {
      artifactId: linked.artifactId, providerReference: 'approved:provider', documentReference: client,
    })
    assert.equal(registerLegacy.status, 404)
    const listing = await restarted.request(root + '/agreements', bearer)
    assert.equal(listing.status, 200)
    assert.deepEqual((await listing.json()).entries.map(item => item.entryId).toSorted(), [entry.entryId, linked.entryId].toSorted())
    for (const [version, expected] of [[entry.entryId, original], [linked.entryId, providerFiles.get(client)]]) {
      const download = await restarted.request(file(version), bearer)
      assert.equal(download.status, 200)
      assert.equal(download.headers.get('cache-control'), 'no-store')
      assert.deepEqual(Buffer.from(await download.arrayBuffer()), expected)
      assert.equal((await restarted.request(file(version), token('portal-other'))).status, 404)
    }
    assert.equal((await restarted.request(file(entry.entryId), token(client, 'document:read-own'))).status, 403)
    const legacy = await restarted.request('/v1/confidential-artifacts/' + entry.artifactId, token(client, 'document:read-own'))
    assert.equal(legacy.ok, false)
    const savedBytes = providerFiles.get(client)
    providerFiles.set(client, bytes('Replacement ' + client))
    assert.equal((await restarted.request(file(linked.entryId), bearer)).status, 404)
    providerFiles.set(client, savedBytes)
    withdrawOnPageRead.add(client)
    const withdrawnPage = await restarted.request(root + '/agreements', bearer)
    assert.equal(withdrawnPage.status, 404)
    assert.ok(!(await withdrawnPage.text()).includes(entry.documentReference))
    assert.equal(live.has(client), false)
    withdrawOnPageRead.delete(client)
    live.add(client)
    withdrawOnProviderRead.add(client)
    assert.equal((await restarted.request(file(linked.entryId), bearer)).status, 404)
    assert.equal(live.has(client), false)
    assert.equal((await restarted.request(file(entry.entryId), bearer)).status, 401)
  }
  const rows = await restarted.firestore.collection(prefix + 'section_document_index').get()
  assert.equal(rows.size, 4)
  for (const row of rows.docs) {
    assert.deepEqual(Object.keys(row.data()).sort(), ['ciphertext', 'iv', 'scopeIndex', 'tag'])
    for (const value of [sharedOrganization, classification, section, ...entries.map(e => e.entry.artifactId)]) {
      assert.equal(JSON.stringify(row.data()).includes(value), false)
    }
  }
})
