import {immutableImageReference} from './render-document-image.mjs'

const database = 'antifraud_vault'
const databaseRole = 'vault_runtime'
const postgresPort = 5432
const serverName = 'vault-postgres'

export function documentGatewayTarget(profile) {
  if (!['personal', 'professional'].includes(profile)) throw new TypeError('Unsupported Antifraud Test Network profile.')
  const name = 'antifraud-' + profile
  return {name, namespace: 'gw-' + name + '-staging',
    labels: {'app.kubernetes.io/name': name, 'app.kubernetes.io/component': 'document-gateway'}}
}

const passwordVolume = {
  name: 'vault-postgres-password', secret: {secretName: 'vault-postgres-runtime', defaultMode: 0o440,
    items: [{key: 'password', path: 'password'}]},
}
const passwordMount = {name: passwordVolume.name, mountPath: '/run/antifraud/vault/password', readOnly: true}

export function documentVaultClient(namespace) {
  const caVolume = {name: 'vault-postgres-ca', configMap: {name: 'vault-postgres-ca',
    items: [{key: 'ca.crt', path: 'ca.crt'}]}}
  const caMount = {name: caVolume.name, mountPath: '/run/antifraud/vault/ca', readOnly: true}
  return {
    env: Object.entries({
      POSTGRES_HOST: serverName + '.' + namespace + '.svc.cluster.local',
      POSTGRES_PORT: String(postgresPort), POSTGRES_DB: database, POSTGRES_USER: databaseRole,
      POSTGRES_SSL: 'true', POSTGRES_SSL_CA_FILE: caMount.mountPath + '/ca.crt',
      POSTGRES_PASSWORD_FILE: passwordMount.mountPath + '/password',
    }).map(([name, value]) => ({name, value})),
    mounts: [passwordMount, caMount],
    volumes: [passwordVolume, caVolume],
  }
}

const initRole = [
  '(',
  '  export VAULT_RUNTIME_PASSWORD="$(cat /run/antifraud/vault/password/password)"',
  '  psql -X --no-password --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --set ON_ERROR_STOP=1 <<\'SQL\'',
  '\\getenv runtime_password VAULT_RUNTIME_PASSWORD',
  "CREATE ROLE vault_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'runtime_password';",
  'ALTER DATABASE antifraud_vault OWNER TO vault_runtime;',
  'REVOKE ALL ON DATABASE antifraud_vault FROM PUBLIC;',
  'REVOKE CONNECT ON DATABASE postgres, template1 FROM PUBLIC;',
  'SQL',
  ')',
  '',
].join('\n')

const hba = [
  'local all all scram-sha-256',
  'hostssl antifraud_vault vault_runtime all scram-sha-256',
  'host all all all reject',
  '',
].join('\n')

/** Renders the database prerequisite only. Credentials are enrolled separately. */
export function renderDocumentVault(profile, image) {
  const gateway = documentGatewayTarget(profile)
  if (typeof image !== 'string' || !immutableImageReference.test(image)) {
    throw new TypeError('The PostgreSQL image requires an immutable SHA-256 digest.')
  }
  const labels = {'app.kubernetes.io/name': serverName, 'app.kubernetes.io/component': 'document-vault'}
  const metadata = {name: serverName, namespace: gateway.namespace, labels}
  const config = {apiVersion: 'v1', kind: 'ConfigMap', metadata: {...metadata, name: serverName + '-config'},
    data: {'10-vault-role.sh': initRole, 'pg_hba.conf': hba}}
  const policy = {apiVersion: 'networking.k8s.io/v1', kind: 'NetworkPolicy', metadata, spec: {
    podSelector: {matchLabels: labels}, policyTypes: ['Ingress', 'Egress'],
    ingress: [{from: [{podSelector: {matchLabels: gateway.labels}}], ports: [{protocol: 'TCP', port: postgresPort}]}],
    egress: [],
  }}
  const service = {apiVersion: 'v1', kind: 'Service', metadata, spec: {
    type: 'ClusterIP', selector: labels, ports: [{name: 'postgres', port: postgresPort}],
  }}
  const client = documentVaultClient(gateway.namespace)
  const caMount = client.mounts.find(mount => mount.name === 'vault-postgres-ca')
  const caVolume = client.volumes.find(volume => volume.name === caMount.name)
  const probe = [
    'export PGPASSWORD="$(cat /run/antifraud/vault/password/password)" && ',
    'exec env PGCONNECT_TIMEOUT=2 PGSSLMODE=verify-full PGHOSTADDR=127.0.0.1 ',
    'PGSSLROOTCERT=/run/antifraud/vault/ca/ca.crt psql -X -w -qAt ',
    '-h ' + serverName + '.' + gateway.namespace + '.svc.cluster.local ',
    '-U ' + databaseRole + ' -d ' + database + ' -c "SELECT 1"',
  ].join('')
  const readiness = {exec: {command: ['sh', '-c', probe]}, timeoutSeconds: 3}
  const deployment = {apiVersion: 'apps/v1', kind: 'StatefulSet', metadata, spec: {
    serviceName: serverName, replicas: 1, selector: {matchLabels: labels},
    volumeClaimTemplates: [{metadata: {name: 'data'}, spec: {
      accessModes: ['ReadWriteOnce'], storageClassName: 'local-path-retain', resources: {requests: {storage: '5Gi'}},
    }}],
    template: {metadata: {labels}, spec: {
      automountServiceAccountToken: false,
      securityContext: {runAsNonRoot: true, runAsUser: 70, runAsGroup: 70, fsGroup: 70,
        seccompProfile: {type: 'RuntimeDefault'}},
      containers: [{name: 'postgres', image, args: ['postgres',
        '-c', 'ssl=on', '-c', 'ssl_min_protocol_version=TLSv1.3',
        '-c', 'ssl_cert_file=/run/vault/tls/tls.crt', '-c', 'ssl_key_file=/run/vault/tls/tls.key',
        '-c', 'hba_file=/etc/vault/pg_hba.conf', '-c', 'max_connections=32',
      ], securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ['ALL']}},
      resources: {requests: {cpu: '100m', memory: '128Mi'}, limits: {cpu: '750m', memory: '640Mi'}},
      env: Object.entries({
        PGDATA: '/var/lib/postgresql/data/pgdata', POSTGRES_DB: database,
        POSTGRES_USER: 'postgres', POSTGRES_PASSWORD_FILE: '/run/vault/bootstrap/password',
        POSTGRES_INITDB_ARGS: '--auth-local=scram-sha-256 --auth-host=scram-sha-256',
      }).map(([name, value]) => ({name, value})),
      ports: [{name: 'postgres', containerPort: postgresPort}],
      startupProbe: {...readiness, periodSeconds: 2, failureThreshold: 60},
      readinessProbe: {...readiness, periodSeconds: 5},
      volumeMounts: [
        {name: 'data', mountPath: '/var/lib/postgresql/data'},
        {name: 'socket', mountPath: '/var/run/postgresql'},
        {name: 'tmp', mountPath: '/tmp'},
        {name: 'config', mountPath: '/etc/vault', readOnly: true},
        {name: 'config', mountPath: '/docker-entrypoint-initdb.d/10-vault-role.sh', subPath: '10-vault-role.sh', readOnly: true},
        {name: 'bootstrap', mountPath: '/run/vault/bootstrap', readOnly: true},
        {name: 'tls', mountPath: '/run/vault/tls', readOnly: true},
        passwordMount, caMount,
      ]}],
      volumes: [
        {name: 'socket', emptyDir: {}}, {name: 'tmp', emptyDir: {}},
        {name: 'config', configMap: {name: config.metadata.name}},
        {name: 'bootstrap', secret: {secretName: 'vault-postgres-bootstrap', defaultMode: 0o440}},
        {name: 'tls', secret: {secretName: 'vault-postgres-tls', defaultMode: 0o440}},
        passwordVolume, caVolume,
      ],
    }},
  }}
  return {apiVersion: 'v1', kind: 'List', items: [config, policy, service, deployment]}
}

const verifyVaultConnection = [
  'export PGHOST="$POSTGRES_HOST" PGPORT="$POSTGRES_PORT" PGDATABASE="$POSTGRES_DB" PGUSER="$POSTGRES_USER"',
  'export LC_ALL=C PGSSLMODE=verify-full PGCONNECT_TIMEOUT=5 PGSSLROOTCERT="$POSTGRES_SSL_CA_FILE"',
  // The Pod can start before the namespace controller adds its IP to the NetworkPolicy.
  'unset PGPASSWORD',
  'remaining=16',
  'until pg_isready -q -t 1; do',
  '  if [ "$remaining" -eq 0 ]; then echo "Vault route did not become ready" >&2; exit 1; fi',
  '  remaining=$((remaining - 1))',
  '  sleep 1',
  'done',
  'export PGPASSWORD="$(cat "$POSTGRES_PASSWORD_FILE")"',
  'psql -X -w -qAt --set ON_ERROR_STOP=1 <<\'SQL\'',
  'BEGIN;',
  'DO $probe$ BEGIN',
  "  IF current_user <> 'vault_runtime' OR current_database() <> 'antifraud_vault'",
  "    OR NOT has_database_privilege(current_user, current_database(), 'CREATE')",
  '    OR NOT EXISTS (SELECT FROM pg_stat_ssl WHERE pid = pg_backend_pid() AND ssl AND version = \'TLSv1.3\')',
  '    OR NOT EXISTS (SELECT FROM pg_roles WHERE rolname = current_user AND NOT rolsuper',
  '      AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls)',
  "  THEN RAISE EXCEPTION 'Unexpected Vault connection or role'; END IF;",
  'END $probe$;',
  'CREATE TEMP TABLE vault_probe (marker text NOT NULL);',
  "INSERT INTO vault_probe VALUES ('document-vault-probe');",
  'DO $probe$ BEGIN',
  "  IF (SELECT count(*) FROM vault_probe WHERE marker = 'document-vault-probe') <> 1",
  "  THEN RAISE EXCEPTION 'Vault marker readback mismatch'; END IF;",
  'END $probe$;',
  'ROLLBACK;',
  'SQL',
  'unset PGPASSWORD',
  'if plain_error="$(PGPASSWORD= PGSSLMODE=disable psql -X -w -qAt -c \'SELECT 1\' 2>&1)"; then exit 1; fi',
  'case "$plain_error" in *"pg_hba.conf rejects connection"*"no encryption"*) ;; *) exit 1 ;; esac',
  'printf "%s\\n" vault-tls-write-readback-passed',
].join('\n')

/** A non-serving client of the deployed database, using only the matching Gateway's Vault mounts. */
export function renderDocumentVaultProbe(profile, image) {
  const {name, namespace, labels} = documentGatewayTarget(profile)
  if (typeof image !== 'string' || !immutableImageReference.test(image)) {
    throw new TypeError('The PostgreSQL probe image requires an immutable SHA-256 digest.')
  }
  const client = documentVaultClient(namespace)
  return {
    apiVersion: 'batch/v1', kind: 'Job',
    metadata: {namespace, generateName: 'vault-connectivity-'},
    spec: {backoffLimit: 0, activeDeadlineSeconds: 60, ttlSecondsAfterFinished: 120, template: {
      metadata: {labels},
      spec: {
        restartPolicy: 'Never', serviceAccountName: name, automountServiceAccountToken: false,
        readinessGates: [{conditionType: 'antifraud.services/serving'}],
        securityContext: {runAsNonRoot: true, runAsUser: 70, runAsGroup: 70, fsGroup: 70,
          seccompProfile: {type: 'RuntimeDefault'}},
        containers: [{
          name: 'vault-probe', image, command: ['sh', '-ec'], args: [verifyVaultConnection],
          env: client.env, volumeMounts: client.mounts,
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ['ALL']}},
        }],
        volumes: client.volumes,
      },
    }},
  }
}

if (import.meta.main) {
  const [profile, image, option, ...extra] = process.argv.slice(2)
  if (extra.length || (option !== undefined && option !== '--probe')) {
    throw new TypeError('Use: render-document-vault.mjs PROFILE POSTGRES_IMAGE_BY_DIGEST [--probe]')
  }
  const render = option === '--probe' ? renderDocumentVaultProbe : renderDocumentVault
  process.stdout.write(JSON.stringify(render(profile, image), null, 2) + '\n')
}
