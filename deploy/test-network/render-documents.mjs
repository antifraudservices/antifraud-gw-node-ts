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

if (import.meta.main) {
  const [profile, gatewayImage, scannerImage, sourceModule, ...extra] = process.argv.slice(2)
  if (extra.length) throw new TypeError('Use: render-documents.mjs PROFILE GATEWAY_IMAGE SCANNER_IMAGE [SOURCE_MODULE]')
  process.stdout.write(JSON.stringify(renderDocumentTestNetwork(profile, {gatewayImage, scannerImage, sourceModule}), null, 2) + '\n')
}
