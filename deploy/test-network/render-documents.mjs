import {spawnSync} from 'node:child_process'
import {isAbsolute} from 'node:path'
import {documentSourceEntry, immutableImageReference} from './render-document-image.mjs'

const profiles = ['personal', 'professional']
const socketDirectory = '/run/antifraud-scanner'
const socketPath = socketDirectory + '/clamd.sock'
const port = 8080

/** Render only. An operator applies the output after the local and deployment gates pass. */
export function renderDocumentTestNetwork(profile, {gatewayImage, scannerImage, sourceModule = documentSourceEntry}) {
  if (!profiles.includes(profile)) throw new TypeError('Unsupported Antifraud Test Network profile.')
  if (![gatewayImage, scannerImage].every(image => typeof image === 'string' && immutableImageReference.test(image))) {
    throw new TypeError('Gateway and scanner images require an immutable SHA-256 digest.')
  }
  if (typeof sourceModule !== 'string' || !isAbsolute(sourceModule)
    || !/\.m?js$/u.test(sourceModule) || /[\p{Cc}\s]/u.test(sourceModule)) {
    throw new TypeError('An absolute document source module from the release image is required.')
  }

  const name = 'antifraud-' + profile
  const namespace = 'gw-' + name + '-staging'
  const labels = {'app.kubernetes.io/name': name, 'app.kubernetes.io/component': 'document-gateway'}
  const metadata = {name, namespace, labels}
  const scannerConfig = name + '-scanner'
  const enrollmentPath = '/run/antifraud/enrollment'
  const securityContext = {
    allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ['ALL']},
  }
  const env = Object.entries({
    PORT: String(port),
    ANTIFRAUD_RUNTIME: 'documents',
    ANTIFRAUD_NETWORK_KIND: 'test-network',
    ANTIFRAUD_DOCUMENT_INDEX_PROFILE: profile,
    ANTIFRAUD_TEST_NETWORK_ENABLED: 'true',
    ANTIFRAUD_DOCUMENT_SOURCE_MODULE: sourceModule,
    ANTIFRAUD_DOCUMENT_SCAN_SOCKET: socketPath,
    ANTIFRAUD_ENROLLMENT_DIR: enrollmentPath,
  }).map(([name, value]) => ({name, value}))
  const scannerSocket = {name: 'scanner-socket', mountPath: socketDirectory}
  return {apiVersion: 'v1', kind: 'List', items: [
    {apiVersion: 'v1', kind: 'ServiceAccount', metadata, automountServiceAccountToken: false},
    {apiVersion: 'v1', kind: 'ConfigMap', metadata: {...metadata, name: scannerConfig}, data: {
      'clamd.conf': [
        'Foreground yes', 'LocalSocket ' + socketPath, 'LocalSocketMode 660',
        'FixStaleSocket yes', 'DatabaseDirectory /var/lib/clamav',
        'FailIfCvdOlderThan 7',
        'StreamMaxLength 8M', 'MaxFileSize 8M', 'AlertExceedsMax yes', 'TemporaryDirectory /tmp',
        '',
      ].join('\n'),
    }},
    {apiVersion: 'v1', kind: 'Service', metadata, spec: {
      type: 'ClusterIP', selector: labels, ports: [{name: 'http', port, targetPort: 'http'}],
    }},
    {apiVersion: 'apps/v1', kind: 'Deployment', metadata, spec: {
      replicas: 1,
      selector: {matchLabels: labels},
      template: {metadata: {labels}, spec: {
        serviceAccountName: name,
        automountServiceAccountToken: false,
        imagePullSecrets: [{name: name + '-registry'}],
        securityContext: {runAsNonRoot: true, runAsUser: 1000, runAsGroup: 1000,
          fsGroup: 1000, seccompProfile: {type: 'RuntimeDefault'}},
        containers: [
          {name: 'gateway', image: gatewayImage, securityContext, env, ports: [{name: 'http', containerPort: port}],
            readinessProbe: {httpGet: {path: '/readyz', port: 'http'}, periodSeconds: 10, timeoutSeconds: 6},
            livenessProbe: {httpGet: {path: '/healthz', port: 'http'}, periodSeconds: 20},
            startupProbe: {httpGet: {path: '/healthz', port: 'http'}, periodSeconds: 5, failureThreshold: 24},
            volumeMounts: [
              {...scannerSocket, readOnly: true},
              {name: 'enrollment', mountPath: enrollmentPath, readOnly: true},
            ]},
          {name: 'scanner', image: scannerImage, securityContext,
            command: ['clamd'], args: ['--config-file=/etc/antifraud-scanner/clamd.conf'],
            volumeMounts: [scannerSocket, {name: 'scanner-tmp', mountPath: '/tmp'},
              {name: 'scanner-config', mountPath: '/etc/antifraud-scanner', readOnly: true}]},
        ],
        volumes: [
          {name: 'enrollment', secret: {secretName: name + '-test-enrollment', optional: false, defaultMode: 0o440}},
          {name: 'scanner-socket', emptyDir: {}},
          {name: 'scanner-tmp', emptyDir: {}},
          {name: 'scanner-config', configMap: {name: scannerConfig}},
        ],
      }},
    }},
  ]}
}

/** Check only named prerequisites and Kubernetes admission. Image contents and runtime authority have separate gates. */
export async function preflightDocumentTestNetwork(profile, images, runKubectl) {
  const manifest = renderDocumentTestNetwork(profile, images)
  const deployment = manifest.items.find(item => item.kind === 'Deployment')
  const {namespace} = deployment.metadata
  const selected = (await runKubectl(['get', 'namespace', namespace, '--ignore-not-found', '-o', 'name'])).trim()
  if (!selected) return {namespace, missingSecrets: [], serverDryRun: 'namespace-missing', checksPassed: false}
  if (selected !== 'namespace/' + namespace) throw new Error('Kubernetes returned a different namespace.')

  const pod = deployment.spec.template.spec
  const names = [...pod.imagePullSecrets.map(reference => reference.name),
    ...pod.volumes.flatMap(volume => volume.secret ? [volume.secret.secretName] : [])]
  const missingSecrets = []
  for (const name of names) {
    const selectedSecret = (await runKubectl([
      '--namespace', namespace, 'get', 'secret', name, '--ignore-not-found', '-o', 'name',
    ])).trim()
    if (!selectedSecret) missingSecrets.push(name)
    else if (selectedSecret !== 'secret/' + name) throw new Error('Kubernetes returned a different Secret reference.')
  }
  let serverDryRun = 'accepted'
  try {
    await runKubectl(['--namespace', namespace, 'apply', '--dry-run=server', '--validate=strict', '-f', '-', '-o', 'name'],
      JSON.stringify(manifest))
  } catch {
    serverDryRun = 'rejected'
  }
  return {namespace, missingSecrets, serverDryRun, checksPassed: serverDryRun === 'accepted' && missingSecrets.length === 0}
}

if (import.meta.main) {
  const args = process.argv.slice(2)
  const preflight = args[0] === '--preflight'
  const context = preflight ? args[1] : undefined
  const [profile, gatewayImage, scannerImage, sourceModule, ...extra] = preflight ? args.slice(2) : args
  if (extra.length || (preflight && (!context || context.startsWith('-')))) {
    throw new TypeError('Use: render-documents.mjs [--preflight CONTEXT] PROFILE GATEWAY_IMAGE SCANNER_IMAGE [SOURCE_MODULE]')
  }
  const images = {gatewayImage, scannerImage, sourceModule}
  const output = preflight
    ? await preflightDocumentTestNetwork(profile, images, (command, input) => {
      const result = spawnSync('kubectl', ['--context=' + context, '--request-timeout=15s', ...command],
        {input, encoding: 'utf8', timeout: 20_000})
      if (result.status !== 0) throw new Error('Kubernetes command failed for the selected context.')
      return result.stdout
    })
    : renderDocumentTestNetwork(profile, images)
  process.stdout.write(JSON.stringify(output, null, 2) + '\n')
  if (preflight && !output.checksPassed) process.exitCode = 1
}
