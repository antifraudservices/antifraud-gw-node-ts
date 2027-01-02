// Flow contract: render the two isolated document gateways with immutable inputs. Pass the exact named Firestore project and database to the Gateway alone. Project a Google federation token only to the selected Gateway, using its own service account and a matching code-only ADC configuration. Verify the prerequisites and pull Secret format in their exact namespaces and submit only a server dry run. A successful dry run with missing or empty enrollment stays incomplete. Rendering and preflight persist no cluster resources.
// The paired OVH preflight refuses shared database or Google runtime identities and mounts only explicitly reviewed enrollment files.
// The composed image imports the private entry point without network or enrollment, verifies the expected factory, and leaves the factory untouched until runtime.
import assert from 'node:assert/strict'
import {spawnSync} from 'node:child_process'
import {mkdtemp, readFile, rm, writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import test from 'node:test'

const gatewayImage = 'registry.example/antifraud/documents@sha256:' + 'a'.repeat(64)
const scannerImage = 'registry.example/security/clamd@sha256:' + 'b'.repeat(64)
const sourceModule = '/app/deployment/documents.mjs'

test('sets the selected named Firestore target only on the document Gateway', async () => {
  const {renderDocumentTestNetwork} = await import('../deploy/test-network/render-documents.mjs')
  const {items} = renderDocumentTestNetwork('personal', {gatewayImage, scannerImage,
    firestore: {projectId:'test-documents-project', databaseId:'personal-documents-test'}})
  const [gateway, scanner] = items.find(item=>item.kind==='Deployment').spec.template.spec.containers
  const env = Object.fromEntries(gateway.env.map(({name, value})=>[name,value]))
  assert.equal(env.ANTIFRAUD_DOCUMENT_FIRESTORE_PROJECT_ID,'test-documents-project')
  assert.equal(env.ANTIFRAUD_DOCUMENT_FIRESTORE_DATABASE_ID,'personal-documents-test')
  assert.ok(!scanner.env?.some(entry=>entry.name.startsWith('ANTIFRAUD_DOCUMENT_FIRESTORE_')))
  assert.throws(()=>renderDocumentTestNetwork('personal',{gatewayImage,scannerImage,
    firestore: {projectId:'test-documents-project', databaseId:'(default)'}}), /named Firestore/u)
})

test('uses the existing OVH credential mount contract without exposing the token to the scanner', async () => {
  const {renderDocumentTestNetwork} = await import('../deploy/test-network/render-documents.mjs')
  const provider = 'projects/123456789/locations/global/workloadIdentityPools/ovh-test/providers/k3s-ovh'
  const serviceAccount = 'documents-runtime@example-project.iam.gserviceaccount.com'
  const credentialFiles = []
  for (const profile of ['personal', 'professional']) {
    const {items} = renderDocumentTestNetwork(profile, {gatewayImage,scannerImage,
      googleFederation: {provider, serviceAccount}})
    const pod = items.find(item=>item.kind==='Deployment').spec.template.spec
    const adc = items.find(item=>item.kind==='ConfigMap' && item.data['adc.json'])
    assert.ok(adc)
    assert.equal(adc.metadata.namespace, 'gw-antifraud-'+profile+'-staging')
    credentialFiles.push(adc.metadata.name)
    assert.deepEqual(JSON.parse(adc.data['adc.json']), {
      type:'external_account', audience:'//iam.googleapis.com/'+provider,
      subject_token_type:'urn:ietf:params:oauth:token-type:jwt', token_url:'https://sts.googleapis.com/v1/token',
      credential_source:{file:'/var/run/google-federation/token',format:{type:'text'}},
      service_account_impersonation_url:'https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/'+serviceAccount+':generateAccessToken',
    })
    assert.equal(pod.serviceAccountName,'antifraud-'+profile)
    assert.equal(pod.automountServiceAccountToken,false)
    const token = pod.volumes.find(volume=>volume.name==='ovh-gcp-token')
    assert.deepEqual(token.projected.sources,[{serviceAccountToken:{
      path:'token',audience:'https://iam.googleapis.com/'+provider,expirationSeconds:3600,
    }}])
    const [gateway,scanner] = pod.containers
    assert.ok(gateway.env.some(entry=>entry.name==='GOOGLE_APPLICATION_CREDENTIALS' &&
      entry.value==='/etc/google-federation/adc.json'))
    assert.ok(gateway.volumeMounts.some(mount=>mount.name===token.name && mount.readOnly))
    assert.ok(gateway.volumeMounts.some(mount=>mount.name==='ovh-gcp-credentials' && mount.readOnly))
    assert.ok(scanner.volumeMounts.every(mount=>!mount.name.startsWith('ovh-gcp-')))
  }
  assert.equal(new Set(credentialFiles).size,2)
})

test('refuses external URLs and mismatched federation input, preserving the existing mounted-authority mode', async () => {
  const {renderDocumentTestNetwork} = await import('../deploy/test-network/render-documents.mjs')
  const options = {gatewayImage,scannerImage}
  for (const googleFederation of [{provider:'https://example.invalid/token'}, {provider:''},
    {provider:'projects/123/locations/global/workloadIdentityPools/ovh-test/providers/k3s-ovh',serviceAccount:'bad/example'}]) {
    assert.throws(()=>renderDocumentTestNetwork('personal',{...options,googleFederation}),/Google workload federation/u)
  }
  const {items} = renderDocumentTestNetwork('personal', options)
  assert.ok(items.every(item=>!item.data?.['adc.json']))
})

test('requires the exact target and both named secrets independently of the server dry run', async () => {
  const {preflightDocumentTestNetwork} = await import('../deploy/test-network/render-documents.mjs')
  const namespace = 'gw-antifraud-personal-staging'
  const calls = []
  let enrollmentPresent = false
  let enrollmentIndicator = ''
  const runKubectl = async (args, input) => {
    calls.push(args)
    if (args[0] === 'get' && args[1] === 'namespace') return 'namespace/' + namespace
    if (args.includes('antifraud-personal-registry')) return args.at(-1) === 'name' ? 'secret/antifraud-personal-registry' : 'valid'
    if (args.includes('antifraud-personal-test-enrollment')) {
      if (args.at(-1) === 'name') return enrollmentPresent ? 'secret/antifraud-personal-test-enrollment' : ''
      assert.match(args.at(-1), /range .data/u)
      return enrollmentIndicator
    }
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
  assert.deepEqual(await inspect(), {
    namespace, missingSecrets: [], invalidEnrollmentSecrets: ['antifraud-personal-test-enrollment'],
    serverDryRun: 'accepted', checksPassed: false,
  })
  enrollmentIndicator = 'present'
  assert.deepEqual(await inspect(), {namespace, missingSecrets: [], serverDryRun: 'accepted', checksPassed: true})
  const denied = await preflightDocumentTestNetwork('personal', {gatewayImage, scannerImage}, (args, input) => {
    if (args.includes('--dry-run=server')) throw new Error('API admission refused.')
    return runKubectl(args, input)
  })
  assert.deepEqual(denied, {namespace, missingSecrets: [], serverDryRun: 'rejected', checksPassed: false})
})


test('rejects a missing or shared OVH storage or workload identity before inspecting either namespace', async () => {
  const {preflightDocumentTestNetworkPair} = await import('../deploy/test-network/render-documents.mjs')
  const profiles = ovhPair()
  const never = async () => assert.fail('Invalid pair reached Kubernetes.')
  for (const [settings, error] of [
    [{personal: profiles.personal}, /Personal and Professional/u],
    [{...profiles, personal: {...profiles.personal, firestore: undefined}}, /named Firestore/u],
    [{...profiles, personal: {...profiles.personal, postgresVault: false}}, /PostgreSQL Vault/u],
    [{...profiles, personal: {...profiles.personal, enrollmentFiles: undefined}}, /reviewed enrollment files/u],
    [{...profiles, personal: {...profiles.personal, enrollmentFiles: ['../private.json']}}, /reviewed enrollment files/u],
    [{...profiles, personal: {...profiles.personal, enrollmentFiles: ['enrollment.json', 'enrollment.json']}}, /reviewed enrollment files/u],
    [{...profiles, personal: {...profiles.personal, googleFederation: undefined}}, /Google service account/u],
    [{...profiles, personal: {...profiles.personal, firestore: profiles.professional.firestore}}, /distinct Firestore/u],
    [{...profiles, personal: {...profiles.personal, googleFederation: profiles.professional.googleFederation}}, /distinct Google/u],
    [{...profiles, professional: {...profiles.professional, scannerImage: 'latest'}}, /immutable/u],
  ]) {
    await assert.rejects(() => preflightDocumentTestNetworkPair(settings, never), error)
  }
})

test('checks and mounts exactly the files approved for each enrollment instead of accepting an unrelated credential', async () => {
  const {preflightDocumentTestNetworkPair} = await import('../deploy/test-network/render-documents.mjs')
  const profiles = ovhPair()
  const attempts = []
  const report = await preflightDocumentTestNetworkPair(profiles, async (args, input) => {
    if (args[0] === 'get') return 'namespace/' + args[2]
    const [, namespace] = args
    const profile = namespace.includes('-personal-') ? 'personal' : 'professional'
    const file = profiles[profile].enrollmentFiles[0]
    if (args.includes('--dry-run=server')) {
      const pod = JSON.parse(input).items.find(item => item.kind === 'Deployment').spec.template.spec
      assert.deepEqual(pod.volumes.find(volume => volume.name === 'enrollment').secret.items, [{key: file, path: file}])
      assert.ok(!pod.containers[1].volumeMounts.some(mount => mount.name === 'enrollment'))
      return ''
    }
    if (args.at(-1) === 'name') return args[3] + '/' + args[4]
    if (args[4].endsWith('-registry')) return 'valid'
    if (args[4].endsWith('-test-enrollment')) {
      assert.ok(args.at(-1).includes('index . "' + file + '"'))
      assert.doesNotMatch(args.at(-1), /range .data/u)
      attempts.push(profile)
      return profile === 'personal' ? 'present' : ''
    }
    return 'present'
  })
  assert.deepEqual(attempts, ['personal', 'professional'])
  assert.equal(report.personal.checksPassed, true)
  assert.deepEqual(report.professional.missingMountKeys, [{kind: 'Secret',
    name: 'antifraud-professional-test-enrollment', key: 'professional-reviewed.json'}])
  assert.equal(report.professional.serverDryRun, 'accepted')
  assert.equal(report.checksPassed, false)
})

test('requires independent admission results for both OVH Gateways', async () => {
  const {preflightDocumentTestNetworkPair} = await import('../deploy/test-network/render-documents.mjs')
  const profiles = ovhPair()
  const dryRuns = []
  const runKubectl = async (args, input) => {
    if (args[0] === 'get') return 'namespace/' + args[2]
    const [, namespace] = args
    const profile = namespace.includes('-personal-') ? 'personal' : 'professional'
    if (args.includes('--dry-run=server')) {
      const resources = JSON.parse(input).items
      assert.ok(resources.every(resource => resource.metadata.namespace === namespace))
      const gateway = resources.find(resource => resource.kind === 'Deployment').spec.template.spec.containers[0]
      assert.equal(gateway.env.find(env => env.name === 'ANTIFRAUD_DOCUMENT_FIRESTORE_DATABASE_ID').value, profiles[profile].firestore.databaseId)
      dryRuns.push(profile)
      return ''
    }
    if (args.at(-1) === 'name') {
      if (args[4] === 'antifraud-professional-test-enrollment') return ''
      return args[3] + '/' + args[4]
    }
    return args[4].endsWith('-registry') ? 'valid' : 'present'
  }
  const report = await preflightDocumentTestNetworkPair(profiles, runKubectl)
  assert.deepEqual(dryRuns, ['personal', 'professional'])
  assert.equal(report.checksPassed, false)
  assert.equal(report.personal.checksPassed, true)
  assert.equal(report.professional.serverDryRun, 'accepted')
  assert.deepEqual(report.professional.missingSecrets, ['antifraud-professional-test-enrollment'])
  assert.ok(!JSON.stringify(report).includes(profiles.personal.googleFederation.serviceAccount))
})

function ovhPair() {
  return Object.fromEntries(['personal', 'professional'].map(profile => [profile, {
    gatewayImage, scannerImage, postgresVault: true,
    enrollmentFiles: [profile + '-reviewed.json'],
    firestore: {projectId: 'test-documents-project', databaseId: profile + '-documents-test'},
    googleFederation: {provider: 'projects/123/locations/global/workloadIdentityPools/ovh-test/providers/k3s-ovh',
      serviceAccount: profile + '-runtime@example-project.iam.gserviceaccount.com'},
  }]))
}

test('requires a typed pull Secret with its corresponding nonempty key', async () => {
  const {preflightDocumentTestNetwork} = await import('../deploy/test-network/render-documents.mjs')
  const namespace = 'gw-antifraud-professional-staging'
  const name = 'antifraud-professional-registry'
  async function inspect(indicator) {
    return preflightDocumentTestNetwork('professional', {gatewayImage, scannerImage}, async args => {
      if (args[0] === 'get') return 'namespace/' + namespace
      assert.equal(args[1], namespace)
      if (args.includes('--dry-run=server')) return ''
      if (args.at(-1) === 'name') return 'secret/' + args[4]
      if (args[4] === 'antifraud-professional-test-enrollment') return 'present'
      assert.equal(args[4], name)
      const output = args.at(-1)
      assert.match(output, /kubernetes\.io\/dockerconfigjson/u)
      assert.match(output, /index \.data "\.dockerconfigjson"/u)
      assert.match(output, /kubernetes\.io\/dockercfg/u)
      assert.match(output, /index \.data "\.dockercfg"/u)
      return indicator
    })
  }
  for (const indicator of ['wrong-type', 'missing-key', '']) {
    const result = await inspect(indicator)
    assert.deepEqual(result.invalidImagePullSecrets, [name])
    assert.equal(result.serverDryRun, 'accepted')
    assert.equal(result.checksPassed, false)
  }
  const valid = await inspect('valid')
  assert.equal(valid.invalidImagePullSecrets, undefined)
  assert.equal(valid.checksPassed, true)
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
    assert.equal(env.STORAGE_LAYOUT, 'scoped-v2')
    assert.equal(env.DEPLOYMENT_ENV, 'staging')
    assert.equal(env.NETWORK_MODE, 'test-network')
    assert.equal(env.HOST_STORAGE_SCOPE, 'antifraud-' + profile)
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
    assert.ok(dockerfile.includes(JSON.stringify(entry)))
  }
  for (const key of ['gatewayImage', 'privateAuthorityImage']) {
    assert.throws(() => renderDocumentImage({gatewayImage, privateAuthorityImage,
      [key]: 'registry.example/image:latest'}), /digest/u)
  }
})

test('executes the network-free image check against the actual authority module export', async t => {
  const {renderDocumentImage} = await import('../deploy/test-network/render-document-image.mjs')
  const privateAuthorityImage = 'registry.example/private/document-authority@sha256:' + 'c'.repeat(64)
  const dockerfile = renderDocumentImage({gatewayImage, privateAuthorityImage})
  const run = dockerfile.match(/^RUN --network=none (\[.*\])$/mu)
  assert.ok(run, 'The image must import the authority with build networking disabled.')
  const [node, ...args] = JSON.parse(run[1])
  assert.equal(node, 'node')
  assert.equal(args.pop(), '/app/document-authority/index.mjs')
  const bundle = await mkdtemp(join(tmpdir(), 'gudi-authority-bundle-'))
  t.after(() => rm(bundle, {recursive: true, force: true}))
  const entry = join(bundle, 'index.mjs')
  const check = () => spawnSync(process.execPath, [...args, entry], {encoding: 'utf8', env: {}})

  await writeFile(entry, 'export const createDocumentServiceSource = true\n')
  const missingFactory = check()
  assert.equal(missingFactory.status, 1)
  assert.match(missingFactory.stderr, /must export createDocumentServiceSource/u)

  await writeFile(entry, "export {createDocumentServiceSource} from './authority.mjs'\n")
  const missingDependency = check()
  assert.equal(missingDependency.status, 1)
  assert.match(missingDependency.stderr, /ERR_MODULE_NOT_FOUND/u)

  await writeFile(join(bundle, 'authority.mjs'), [
    'export function createDocumentServiceSource() {',
    "  throw new Error('Runtime enrollment is required.')",
    '}',
  ].join('\n'))
  const valid = check()
  assert.equal(valid.status, 0, valid.stderr)
})

test('pins the scanner base and uses the refreshed signature database in the non-root image', async () => {
  const recipe = await readFile(new URL('../deploy/test-network/DocumentScanner.Dockerfile', import.meta.url), 'utf8')
  assert.match(recipe, /^FROM docker\.io\/clamav\/clamav@sha256:[a-f0-9]{64}$/mu)
  assert.match(recipe, /freshclam --stdout --datadir=\/var\/lib\/clamav/u)
  assert.match(recipe, /^USER 1000:1000$/mu)
  assert.doesNotMatch(recipe, /^ADD /mu)
})
