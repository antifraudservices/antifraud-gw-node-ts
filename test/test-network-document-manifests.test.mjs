// Flow contract: render both document gateways for the two existing test namespaces. Each target has independent runtime mounts and an internal Service. Require immutable runtime and scanner images before rendering. Require immutable Gateway and private document source layers for the release image, and bind the installed entry point to both manifests by default. Both document profiles reject stale official scanner databases. The scanner release pins the upstream image and refreshes the signatures at build time. Rendering has no cluster side effects.
import assert from 'node:assert/strict'
import {readFile} from 'node:fs/promises'
import test from 'node:test'

const gatewayImage = 'registry.example/antifraud/documents@sha256:' + 'a'.repeat(64)
const scannerImage = 'registry.example/security/clamd@sha256:' + 'b'.repeat(64)
const sourceModule = '/app/deployment/documents.mjs'

test('renders isolated Personal and Professional runtimes with scanner-backed readiness', async () => {
  const {renderDocumentTestNetwork} = await import('../deploy/test-network/render-documents.mjs')
  const options = {gatewayImage, scannerImage, sourceModule}
  const namespaces = []
  const secrets = []
  for (const profile of ['personal', 'professional']) {
    const {items} = renderDocumentTestNetwork(profile, options)
    const namespace = 'gw-antifraud-' + profile + '-staging'
    assert.ok(items.every(item => item.metadata.namespace === namespace))
    namespaces.push(namespace)
    const deployment = items.find(item => item.kind === 'Deployment')
    const service = items.find(item => item.kind === 'Service')
    const account = items.find(item => item.kind === 'ServiceAccount')
    const configuration = items.find(item => item.kind === 'ConfigMap')
    const pod = deployment.spec.template.spec
    assert.deepEqual(service.spec.selector, deployment.spec.template.metadata.labels)
    assert.equal(service.spec.type, 'ClusterIP')
    assert.equal(pod.serviceAccountName, account.metadata.name)
    const [gateway, scanner] = pod.containers
    assert.equal(gateway.image, gatewayImage)
    assert.equal(scanner.image, scannerImage)
    const env = Object.fromEntries(gateway.env.map(({name, value}) => [name, value]))
    assert.equal(env.ANTIFRAUD_RUNTIME, 'documents')
    assert.equal(env.ANTIFRAUD_NETWORK_KIND, 'test-network')
    assert.equal(env.ANTIFRAUD_DOCUMENT_INDEX_PROFILE, profile)
    assert.equal(env.ANTIFRAUD_TEST_NETWORK_ENABLED, 'true')
    assert.equal(env.ANTIFRAUD_DOCUMENT_SOURCE_MODULE, sourceModule)
    assert.equal(gateway.readinessProbe.httpGet.path, '/readyz')
    assert.ok(configuration.data['clamd.conf'].includes('LocalSocket ' + env.ANTIFRAUD_DOCUMENT_SCAN_SOCKET))
    assert.doesNotMatch(configuration.data['clamd.conf'], /TCPSocket/u)
    assert.match(configuration.data['clamd.conf'], /^AlertExceedsMax yes$/mu)
    assert.match(configuration.data['clamd.conf'], /^FailIfCvdOlderThan 7$/mu)
    const enrollment = pod.volumes.find(volume => volume.name === 'enrollment')
    assert.equal(enrollment.secret.optional, false)
    assert.ok(gateway.volumeMounts.some(mount => mount.name === 'enrollment' && mount.readOnly))
    assert.ok(!scanner.volumeMounts.some(mount => mount.name === 'enrollment'))
    secrets.push(enrollment.secret.secretName)
  }
  assert.equal(new Set(namespaces).size, 2)
  assert.equal(new Set(secrets).size, 2)
})

test('requires both image digests and an absolute source module on an approved target', async () => {
  const {renderDocumentTestNetwork} = await import('../deploy/test-network/render-documents.mjs')
  const options = {gatewayImage, scannerImage, sourceModule}
  assert.throws(() => renderDocumentTestNetwork('production', options), /profile/u)
  for (const key of ['gatewayImage', 'scannerImage']) {
    assert.throws(() => renderDocumentTestNetwork('personal', {...options, [key]: 'registry.example/image:latest'}), /digest/u)
  }
  assert.throws(() => renderDocumentTestNetwork('personal', {...options, sourceModule: 'source.mjs'}), /source module/u)
})

test('pins the Gateway and private authority images and selects the installed source by default', async () => {
  const {renderDocumentImage} = await import('../deploy/test-network/render-document-image.mjs')
  const {renderDocumentTestNetwork} = await import('../deploy/test-network/render-documents.mjs')
  const privateAuthorityImage = 'registry.example/private/document-authority@sha256:' + 'c'.repeat(64)
  const dockerfile = renderDocumentImage({gatewayImage, privateAuthorityImage})
  assert.ok(dockerfile.includes('FROM ' + privateAuthorityImage + ' AS document-authority\n'))
  assert.ok(dockerfile.includes('FROM ' + gatewayImage + '\n'))
  assert.match(dockerfile, /^COPY --from=document-authority --chown=0:0 \/bundle\/ \/app\/document-authority\/$/mu)
  assert.doesNotMatch(dockerfile, /^(ADD|ENV|ARG) /mu)
  for (const profile of ['personal', 'professional']) {
    const {items} = renderDocumentTestNetwork(profile, {gatewayImage, scannerImage})
    const deployment = items.find(item => item.kind === 'Deployment')
    const entry = deployment.spec.template.spec.containers[0].env
      .find(({name}) => name === 'ANTIFRAUD_DOCUMENT_SOURCE_MODULE').value
    assert.equal(entry, '/app/document-authority/index.mjs')
    assert.ok(dockerfile.includes('RUN node --check ' + entry + '\n'))
  }
  for (const key of ['gatewayImage', 'privateAuthorityImage']) {
    assert.throws(() => renderDocumentImage({gatewayImage, privateAuthorityImage,
      [key]: 'registry.example/image:latest'}), /digest/u)
  }
})

test('pins the scanner base and uses the refreshed signature database in the non-root image', async () => {
  const recipe = await readFile(new URL('../deploy/test-network/DocumentScanner.Dockerfile', import.meta.url), 'utf8')
  assert.match(recipe, /^FROM docker\.io\/clamav\/clamav@sha256:[a-f0-9]{64}$/mu)
  assert.match(recipe, /freshclam --stdout --datadir=\/var\/lib\/clamav/u)
  assert.match(recipe, /^USER 1000:1000$/mu)
  assert.doesNotMatch(recipe, /^ADD /mu)
})
