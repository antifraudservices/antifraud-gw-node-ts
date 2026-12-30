// Flow contract: render the two isolated document gateways with immutable inputs. Verify the prerequisites in their exact namespaces and submit only a server dry run. A successful dry run with missing enrollment stays incomplete. Rendering and preflight persist no cluster resources.
import assert from 'node:assert/strict'
import {readFile} from 'node:fs/promises'
import test from 'node:test'

const gatewayImage = 'registry.example/antifraud/documents@sha256:' + 'a'.repeat(64)
const scannerImage = 'registry.example/security/clamd@sha256:' + 'b'.repeat(64)
const sourceModule = '/app/deployment/documents.mjs'

test('requires the exact target and both named secrets independently of the server dry run', async () => {
  const {preflightDocumentTestNetwork} = await import('../deploy/test-network/render-documents.mjs')
  const namespace = 'gw-antifraud-personal-staging'
  const calls = []
  let enrollmentPresent = false
  const runKubectl = async (args, input) => {
    calls.push(args)
    if (args[0] === 'get' && args[1] === 'namespace') return 'namespace/' + namespace
    if (args.includes('antifraud-personal-registry')) return 'secret/antifraud-personal-registry'
    if (args.includes('antifraud-personal-test-enrollment')) return enrollmentPresent ? 'secret/antifraud-personal-test-enrollment' : ''
    assert.deepEqual(args, ['--namespace', namespace, 'apply', '--dry-run=server', '--validate=strict', '-f', '-', '-o', 'name'])
    assert.ok(JSON.parse(input).items.every(item => item.metadata.namespace === namespace))
    return ''
  }
  const inspect = () => preflightDocumentTestNetwork('personal', {gatewayImage, scannerImage, sourceModule}, runKubectl)
  assert.deepEqual(await inspect(), {
    namespace, missingSecrets: ['antifraud-personal-test-enrollment'], serverDryRun: 'accepted', checksPassed: false,
  })
  assert.deepEqual(calls[0], ['get', 'namespace', namespace, '--ignore-not-found', '-o', 'name'])
  enrollmentPresent = true
  assert.deepEqual(await inspect(), {namespace, missingSecrets: [], serverDryRun: 'accepted', checksPassed: true})
  const denied = await preflightDocumentTestNetwork('personal', {gatewayImage, scannerImage}, (args, input) => {
    if (args.includes('--dry-run=server')) throw new Error('API admission refused.')
    return runKubectl(args, input)
  })
  assert.deepEqual(denied, {namespace, missingSecrets: [], serverDryRun: 'rejected', checksPassed: false})
})

test('does not inspect another namespace and keeps denied API access distinct from missing resources', async () => {
  const {preflightDocumentTestNetwork} = await import('../deploy/test-network/render-documents.mjs')
  const options = {gatewayImage, scannerImage}
  const notFoundCalls = []
  const missing = await preflightDocumentTestNetwork('professional', options, async args => {
    notFoundCalls.push(args)
    return ''
  })
  assert.deepEqual(missing, {namespace: 'gw-antifraud-professional-staging', missingSecrets: [],
    serverDryRun: 'namespace-missing', checksPassed: false})
  assert.equal(notFoundCalls.length, 1)
  await assert.rejects(preflightDocumentTestNetwork('professional', options, async () => {
    throw new Error('Kubernetes API query refused.')
  }), /query refused/u)
})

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
