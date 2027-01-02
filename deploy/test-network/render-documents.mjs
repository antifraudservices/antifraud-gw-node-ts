import {spawnSync} from 'node:child_process'
import {readFileSync} from 'node:fs'
import {isAbsolute} from 'node:path'
import {parseArgs} from 'node:util'
import {documentSourceEntry, immutableImageReference} from './render-document-image.mjs'

import {documentGatewayTarget, documentVaultClient} from './render-document-vault.mjs'
const socketDirectory = '/run/antifraud-scanner'
const socketPath = socketDirectory + '/clamd.sock'
const port = 8080
const federationProvider = /^projects\/[0-9]+\/locations\/global\/workloadIdentityPools\/[a-z][a-z0-9-]{3,31}\/providers\/[a-z][a-z0-9-]{3,31}$/u
const googleServiceAccount = /^[a-z][a-z0-9-]{4,28}[a-z0-9]@[a-z][a-z0-9-]{4,28}[a-z0-9]\.iam\.gserviceaccount\.com$/u

function renderGoogleFederation(metadata, {provider, serviceAccount} = {}) {
  if (typeof provider !== 'string' || !federationProvider.test(provider)
    || (serviceAccount !== undefined && (typeof serviceAccount !== 'string' || !googleServiceAccount.test(serviceAccount)))) {
    throw new TypeError('Google workload federation requires a canonical provider resource and optional service account email.')
  }
  const name = metadata.name + '-google-federation'
  const configPath = '/etc/google-federation'
  const tokenPath = '/var/run/google-federation'
  const audience = '//iam.googleapis.com/' + provider
  const configuration = {apiVersion: 'v1', kind: 'ConfigMap', metadata: {...metadata, name}, data: {
    'adc.json': JSON.stringify({
      type: 'external_account', audience, subject_token_type: 'urn:ietf:params:oauth:token-type:jwt',
      token_url: 'https://sts.googleapis.com/v1/token',
      credential_source: {file: tokenPath + '/token', format: {type: 'text'}},
      ...(serviceAccount ? {service_account_impersonation_url:
        'https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/' + serviceAccount + ':generateAccessToken'} : {}),
    }),
  }}
  return {
    configuration,
    env: {name: 'GOOGLE_APPLICATION_CREDENTIALS', value: configPath + '/adc.json'},
    volumes: [
      {name: 'ovh-gcp-credentials', configMap: {name}},
      {name: 'ovh-gcp-token', projected: {defaultMode: 0o440, sources: [
        {serviceAccountToken: {path: 'token', audience: 'https:' + audience, expirationSeconds: 3600}},
      ]}},
    ],
    mounts: [
      {name: 'ovh-gcp-credentials', mountPath: configPath, readOnly: true},
      {name: 'ovh-gcp-token', mountPath: tokenPath, readOnly: true},
    ],
  }
}

/** Render only. An operator applies the output after the local and deployment gates pass. */
export function renderDocumentTestNetwork(profile, {
  gatewayImage, scannerImage, sourceModule = documentSourceEntry, googleFederation, firestore, postgresVault, enrollmentFiles,
}) {
  const metadata = documentGatewayTarget(profile)
  const {name, namespace, labels} = metadata
  if (![gatewayImage, scannerImage].every(image => typeof image === 'string' && immutableImageReference.test(image))) {
    throw new TypeError('Gateway and scanner images require an immutable SHA-256 digest.')
  }
  if (typeof sourceModule !== 'string' || !isAbsolute(sourceModule)
    || !/\.m?js$/u.test(sourceModule) || /[\p{Cc}\s]/u.test(sourceModule)) {
    throw new TypeError('An absolute document source module from the release image is required.')
  }
  if (firestore !== undefined && (typeof firestore?.projectId !== 'string' || typeof firestore.databaseId !== 'string'
    || !/^[a-z][a-z0-9-]{4,28}[a-z0-9]$/u.test(firestore.projectId)
    || !/^[a-z][a-z0-9-]{2,61}[a-z0-9]$/u.test(firestore.databaseId))) {
    throw new TypeError('An explicit project and named Firestore database are required.')
  }

  if (enrollmentFiles !== undefined && (!Array.isArray(enrollmentFiles) || !enrollmentFiles.length
    || enrollmentFiles.some(file => typeof file !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u.test(file))
    || new Set(enrollmentFiles).size !== enrollmentFiles.length)) {
    throw new TypeError('Provide unique reviewed enrollment files with simple names.')
  }
  const enrollmentItems = enrollmentFiles?.map(file => ({key: file, path: file}))
  const vaultClient = postgresVault ? documentVaultClient(namespace) : undefined
  const federation = googleFederation === undefined ? undefined : renderGoogleFederation(metadata, googleFederation ?? undefined)
  const scannerConfig = name + '-scanner'
  const enrollmentPath = '/run/antifraud/enrollment'
  const securityContext = {
    allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ['ALL']},
  }
  const env = Object.entries({
    PORT: String(port),
    ANTIFRAUD_RUNTIME: 'documents',
    STORAGE_LAYOUT: 'scoped-v2',
    DEPLOYMENT_ENV: 'staging',
    NETWORK_MODE: 'test-network',
    HOST_STORAGE_SCOPE: name,
    ANTIFRAUD_NETWORK_KIND: 'test-network',
    ANTIFRAUD_DOCUMENT_INDEX_PROFILE: profile,
    ANTIFRAUD_TEST_NETWORK_ENABLED: 'true',
    ANTIFRAUD_DOCUMENT_SOURCE_MODULE: sourceModule,
    ANTIFRAUD_DOCUMENT_SCAN_SOCKET: socketPath,
    ANTIFRAUD_ENROLLMENT_DIR: enrollmentPath,
  }).map(([name, value]) => ({name, value}))
  if (firestore) env.push(
    {name: 'ANTIFRAUD_DOCUMENT_FIRESTORE_PROJECT_ID', value: firestore.projectId},
    {name: 'ANTIFRAUD_DOCUMENT_FIRESTORE_DATABASE_ID', value: firestore.databaseId},
  )
  if (federation) env.push(federation.env)
  if (vaultClient) env.push(...vaultClient.env)
  const scannerSocket = {name: 'scanner-socket', mountPath: socketDirectory}
  return {apiVersion: 'v1', kind: 'List', items: [
    {apiVersion: 'v1', kind: 'ServiceAccount', metadata, automountServiceAccountToken: false},
    ...(federation ? [federation.configuration] : []),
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
              ...(federation?.mounts ?? []),
              ...(vaultClient?.mounts ?? []),
            ]},
          {name: 'scanner', image: scannerImage, securityContext,
            command: ['clamd'], args: ['--config-file=/etc/antifraud-scanner/clamd.conf'],
            volumeMounts: [scannerSocket, {name: 'scanner-tmp', mountPath: '/tmp'},
              {name: 'scanner-config', mountPath: '/etc/antifraud-scanner', readOnly: true}]},
        ],
        volumes: [
          {name: 'enrollment', secret: {secretName: name + '-test-enrollment', optional: false, defaultMode: 0o440,
            ...(enrollmentItems && {items: enrollmentItems})}},
          {name: 'scanner-socket', emptyDir: {}},
          {name: 'scanner-tmp', emptyDir: {}},
          {name: 'scanner-config', configMap: {name: scannerConfig}},
          ...(federation?.volumes ?? []),
          ...(vaultClient?.volumes ?? []),
        ],
      }},
    }},
  ]}
}

/** Check only named prerequisites and Kubernetes admission. Image contents and runtime authority have separate gates. */
export async function preflightDocumentTestNetwork(profile, images, runKubectl) {
  return preflightRenderedDocumentTestNetwork(renderDocumentTestNetwork(profile, images), runKubectl)
}

/** Reject a shared OVH data target before requesting admission for either profile. */
export async function preflightDocumentTestNetworkPair(profiles, runKubectl) {
  if (!profiles?.personal || !profiles.professional || Object.keys(profiles).length !== 2) {
    throw new TypeError('The OVH pair requires exactly the Personal and Professional configurations.')
  }
  const {personal, professional} = profiles
  for (const options of [personal, professional]) {
    if (!options.firestore) throw new TypeError('Each OVH Gateway requires a named Firestore database.')
    if (options.postgresVault !== true) throw new TypeError('Each OVH Gateway requires its own PostgreSQL Vault.')
    if (options.enrollmentFiles === undefined) throw new TypeError('Each OVH Gateway requires reviewed enrollment files.')
    if (!options.googleFederation?.serviceAccount) throw new TypeError('Each OVH Gateway requires a Google service account.')
  }
  const personalManifest = renderDocumentTestNetwork('personal', personal)
  const professionalManifest = renderDocumentTestNetwork('professional', professional)
  if (personal.firestore.projectId === professional.firestore.projectId
    && personal.firestore.databaseId === professional.firestore.databaseId) {
    throw new TypeError('The OVH Gateways require distinct Firestore databases.')
  }
  if (personal.googleFederation.serviceAccount === professional.googleFederation.serviceAccount) {
    throw new TypeError('The OVH Gateways require distinct Google service accounts.')
  }
  const personalReport = await preflightRenderedDocumentTestNetwork(personalManifest, runKubectl)
  const professionalReport = await preflightRenderedDocumentTestNetwork(professionalManifest, runKubectl)
  return {personal: personalReport, professional: professionalReport,
    checksPassed: personalReport.checksPassed && professionalReport.checksPassed}
}

async function preflightRenderedDocumentTestNetwork(manifest, runKubectl) {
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
  const pullSecretCheck = [
    '{{if eq .type "kubernetes.io/dockerconfigjson"}}',
    '{{if and .data (index .data ".dockerconfigjson")}}valid{{else}}missing-key{{end}}',
    '{{else if eq .type "kubernetes.io/dockercfg"}}',
    '{{if and .data (index .data ".dockercfg")}}valid{{else}}missing-key{{end}}',
    '{{else}}wrong-type{{end}}',
  ].join('')
  const invalidImagePullSecrets = []
  for (const {name} of pod.imagePullSecrets) {
    if (missingSecrets.includes(name)) continue
    const indicator = (await runKubectl([
      '--namespace', namespace, 'get', 'secret', name, '--ignore-not-found',
      '-o', 'go-template=' + pullSecretCheck,
    ])).trim()
    if (indicator === 'valid') continue
    if (!['', 'wrong-type', 'missing-key'].includes(indicator)) {
      throw new Error('Kubernetes returned an unexpected pull Secret indicator.')
    }
    invalidImagePullSecrets.push(name)
  }

  const enrollment = pod.volumes.find(volume => volume.name === 'enrollment').secret
  const enrollmentSecret = enrollment.secretName
  const invalidEnrollmentSecrets = []
  if (!enrollment.items && !missingSecrets.includes(enrollmentSecret)) {
    const enrollmentCheck = '{{range .data}}{{if .}}present{{break}}{{end}}{{end}}'
    const indicator = (await runKubectl([
      '--namespace', namespace, 'get', 'secret', enrollmentSecret, '--ignore-not-found',
      '-o', 'go-template=' + enrollmentCheck,
    ])).trim()
    if (!indicator) invalidEnrollmentSecrets.push(enrollmentSecret)
    else if (indicator !== 'present') throw new Error('Kubernetes returned an unexpected enrollment Secret indicator.')
  }

  const missingConfigMaps = []
  const vaultCa = pod.volumes.find(volume => volume.name === 'vault-postgres-ca')
  if (vaultCa) {
    const name = vaultCa.configMap.name
    const selected = (await runKubectl(['--namespace', namespace, 'get', 'configmap', name, '--ignore-not-found', '-o', 'name'])).trim()
    if (!selected) missingConfigMaps.push(name)
    else if (selected !== 'configmap/' + name) throw new Error('Kubernetes returned a different Vault CA reference.')
  }
  const missingMountKeys = []
  for (const volume of pod.volumes) {
    const reference = volume.secret ?? volume.configMap
    const isSecret = Boolean(volume.secret)
    const kind = isSecret ? 'Secret' : 'ConfigMap'
    const name = isSecret ? reference?.secretName : reference?.name
    if (!reference?.items?.length || (isSecret ? missingSecrets : missingConfigMaps).includes(name)) continue
    for (const {key} of reference.items) {
      const keyLiteral = JSON.stringify(key)
      const data = `{{with .data}}{{if index . ${keyLiteral}}}present{{end}}{{end}}`
      const binaryData = isSecret ? '' : `{{with .binaryData}}{{if index . ${keyLiteral}}}present{{end}}{{end}}`
      const indicator = (await runKubectl([
        '--namespace', namespace, 'get', kind.toLowerCase(), name, '--ignore-not-found',
        '-o', 'go-template=' + data + binaryData,
      ])).trim()
      if (!indicator) missingMountKeys.push({kind, name, key})
      else if (indicator !== 'present') throw new Error('Kubernetes returned an unexpected mount key indicator.')
    }
  }

  let serverDryRun = 'accepted'
  try {
    await runKubectl(['--namespace', namespace, 'apply', '--dry-run=server', '--validate=strict', '-f', '-', '-o', 'name'],
      JSON.stringify(manifest))
  } catch {
    serverDryRun = 'rejected'
  }
  return {namespace, missingSecrets, ...(vaultCa ? {missingConfigMaps} : {}),
    ...(missingMountKeys.length ? {missingMountKeys} : {}),
    ...(invalidImagePullSecrets.length ? {invalidImagePullSecrets} : {}),
    ...(invalidEnrollmentSecrets.length ? {invalidEnrollmentSecrets} : {}), serverDryRun,
    checksPassed: serverDryRun === 'accepted' && missingSecrets.length === 0
      && missingConfigMaps.length === 0 && missingMountKeys.length === 0 && invalidImagePullSecrets.length === 0
      && invalidEnrollmentSecrets.length === 0}
}

if (import.meta.main) {
  const {values, positionals} = parseArgs({allowPositionals: true, options: {
    preflight: {type: 'string'},
    pair: {type: 'string'},
    'google-federation': {type: 'string'},
    'google-service-account': {type: 'string'},
    'firestore-project': {type: 'string'},
    'firestore-database': {type: 'string'},
    'postgres-vault': {type: 'boolean'},
    'enrollment-file': {type: 'string', multiple: true},
  }})
  const context = values.preflight
  const preflight = context !== undefined
  const pair = values.pair
  const [profile, gatewayImage, scannerImage, sourceModule, ...extra] = positionals
  const provider = values['google-federation']
  const serviceAccount = values['google-service-account']
  if (extra.length || (preflight && (!context || context.startsWith('-'))) ||
    (serviceAccount !== undefined && provider === undefined)
    || (pair !== undefined && (!pair || !preflight || positionals.length || Object.keys(values).length !== 2))) {
    throw new TypeError('Use a single PROFILE configuration, or --preflight CONTEXT --pair PROFILE_CONFIG.json.')
  }
  const images = {gatewayImage, scannerImage, sourceModule, postgresVault: values['postgres-vault'],
    enrollmentFiles: values['enrollment-file'],
    ...(provider === undefined ? {} : {googleFederation: {provider, serviceAccount}}),
    ...(values['firestore-project'] === undefined && values['firestore-database'] === undefined ? {}
      : {firestore: {projectId: values['firestore-project'], databaseId: values['firestore-database']}})}
  const runKubectl = (command, input) => {
    const result = spawnSync('kubectl', ['--context=' + context, '--request-timeout=15s', ...command],
      {input, encoding: 'utf8', timeout: 20_000})
    if (result.status !== 0) throw new Error('Kubernetes command failed for the selected context.')
    return result.stdout
  }
  let pairedProfiles
  if (pair !== undefined) {
    try {
      pairedProfiles = JSON.parse(readFileSync(pair, 'utf8'))
    } catch {
      throw new TypeError('Could not read the OVH pair configuration as JSON.')
    }
  }
  const output = pair !== undefined
    ? await preflightDocumentTestNetworkPair(pairedProfiles, runKubectl)
    : preflight ? await preflightDocumentTestNetwork(profile, images, runKubectl) : renderDocumentTestNetwork(profile, images)
  process.stdout.write(JSON.stringify(output, null, 2) + '\n')
  if (preflight && !output.checksPassed) process.exitCode = 1
}
