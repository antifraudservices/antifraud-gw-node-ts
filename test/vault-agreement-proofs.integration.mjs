// Flow contract: 1. Open two independent SOS Vault pools under the same host scope. 2. Race two approvals for the same agreement and position and require one winner. 3. Append the next proof and reopen with a fresh pool. 4. Keep another agreement version and another host isolated, even with the same repository keys.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import {pathToFileURL} from 'node:url'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as gateway from '../dist/index.js'

const versionOf = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())

test('preserves the exact ordered agreement proofs across independent Vault connections', async t => {
  assert.equal(typeof gateway.createVaultAgreementProofRepository, 'function')
  const database = new URL(process.env.ANTIFRAUD_TEST_POSTGRES_URL)
  assert.equal(database.hostname, '127.0.0.1')
  const {openVault} = await import(pathToFileURL(process.env.ANTIFRAUD_TEST_SOS_POSTGRES_MODULE))
  const scope = 'dev_test_agreement-proof'
  const otherScope = 'dev_test_agreement-other'
  const schema = 'agreement_proof_' + randomUUID().replaceAll('-', '')
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const version = versionOf('approved agreement')
  const connections = new Set()
  t.after(() => Promise.all([...connections].map(connection => connection.close())))
  async function connect(hostScope) {
    const connection = await openVault(database.href, hostScope, schema)
    connections.add(connection)
    return {
      repository: gateway.createVaultAgreementProofRepository(connection.repository, hostScope, keys),
      async close() {
        await connection.close()
        connections.delete(connection)
      },
    }
  }
  const first = await connect(scope)
  const second = await connect(scope)
  const proof = name => ({
    participant: {tenantId: 'tenant:' + name, organizationReference: 'org:' + name,
      employeeReference: 'employee:' + name, assignmentReference: 'assignment:' + name},
    keyThumbprint: randomBytes(32).toString('base64url'),
    proof: 'synthetic-proof-' + name,
    recordedAt: Date.now(),
  })
  const choices = [proof('first'), proof('concurrent')]
  const result = await Promise.all([
    first.repository.append(version, 0, choices[0]), second.repository.append(version, 0, choices[1]),
  ])
  assert.deepEqual(result.toSorted(), [false, true])
  const next = proof('second')
  assert.equal(await second.repository.append(version, 1, next), true)
  assert.equal(await first.repository.append(version, 0, choices[0]), false)
  await first.close()
  await second.close()
  const reopened = await connect(scope)
  const otherHost = await connect(otherScope)
  assert.deepEqual(await reopened.repository.read(version), [choices[result.indexOf(true)], next])
  assert.deepEqual(await reopened.repository.read(versionOf('different agreement')), [])
  assert.deepEqual(await otherHost.repository.read(version), [])
})
