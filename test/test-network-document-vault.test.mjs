// Flow contract: 1. Render independent PostgreSQL Vault prerequisites for the Personal and Professional namespaces. 2. Admit only the matching Gateway into each TLS database service. 3. Give the Gateway only its non-superuser password and public CA, and keep credentials out of rendered manifests. 4. Leave other services and approval requirements independent.
import assert from 'node:assert/strict'
import test from 'node:test'
import {renderDocumentTestNetwork} from '../deploy/test-network/render-documents.mjs'

const postgresImage = 'docker.io/library/postgres@sha256:' + 'c'.repeat(64)
const gatewayImage = 'registry.example/antifraud/documents@sha256:' + 'a'.repeat(64)
const scannerImage = 'registry.example/security/clamd@sha256:' + 'b'.repeat(64)

test('renders independent TLS PostgreSQL storage and limits runtime mounts to the Gateway', async () => {
  const {renderDocumentVault} = await import('../deploy/test-network/render-document-vault.mjs')
  assert.throws(() => renderDocumentVault('unknown', postgresImage), /profile/u)
  assert.throws(() => renderDocumentVault('personal', 'postgres:17'), /digest/u)
  for (const profile of ['personal', 'professional']) {
    const name = 'antifraud-' + profile
    const namespace = 'gw-' + name + '-staging'
    const {items} = renderDocumentVault(profile, postgresImage)
    assert.ok(items.every(item => item.metadata.namespace === namespace && item.kind !== 'Secret'))
    const db = items.find(item => item.kind === 'StatefulSet')
    const svc = items.find(item => item.kind === 'Service')
    const policy = items.find(item => item.kind === 'NetworkPolicy')
    assert.equal(svc.spec.type, 'ClusterIP')
    assert.equal(db.spec.volumeClaimTemplates[0].spec.storageClassName, 'local-path-retain')
    assert.equal(db.spec.template.spec.automountServiceAccountToken, false)
    assert.deepEqual(policy.spec.ingress[0].from[0].podSelector.matchLabels,
      {'app.kubernetes.io/name': name, 'app.kubernetes.io/component': 'document-gateway'})
    assert.deepEqual(policy.spec.policyTypes, ['Ingress', 'Egress'])
    assert.ok(db.spec.template.spec.containers[0].args.includes('ssl=on'))
    const readiness = db.spec.template.spec.containers[0].readinessProbe.exec.command.join(' ')
    assert.match(readiness, /PGSSLMODE=verify-full/u)
    assert.match(readiness, /-U vault_runtime -d antifraud_vault/u)
    assert.match(readiness, /SELECT 1/u)
    const {items: rollout} = renderDocumentTestNetwork(profile, {gatewayImage, scannerImage, postgresVault: true})
    const workload = rollout.find(item => item.kind === 'Deployment').spec.template.spec
    const [gateway, scanner] = workload.containers
    const names = gateway.volumeMounts.filter(mount => mount.mountPath.startsWith('/run/antifraud/vault')).map(mount => mount.name)
    assert.deepEqual(names, ['vault-postgres-password', 'vault-postgres-ca'])
    assert.ok(!scanner.volumeMounts.some(mount => names.includes(mount.name)))
    assert.equal(gateway.env.find(item => item.name === 'POSTGRES_HOST').value,
      'vault-postgres.' + namespace + '.svc.cluster.local')
  }
})

test('withholds Gateway preflight when its Vault trust bundle is absent', async () => {
  const {preflightDocumentTestNetwork} = await import('../deploy/test-network/render-documents.mjs')
  const namespace = 'gw-antifraud-personal-staging'
  const checked = await preflightDocumentTestNetwork('personal', {gatewayImage, scannerImage, postgresVault: true},
    async command => {
      if (command[0] === 'get') return 'namespace/' + namespace
      assert.equal(command[1], namespace)
      if (command[2] === 'apply') return ''
      if (command[3] === 'secret') return 'secret/' + command[4]
      assert.deepEqual(command.slice(2, 5), ['get', 'configmap', 'vault-postgres-ca'])
      return ''
    })
  assert.deepEqual(checked.missingConfigMaps, ['vault-postgres-ca'])
  assert.equal(checked.checksPassed, false)
})
