// Flow contract:
// 1. Start a fresh offline verifier process for each actual export with local-only file access.
// 2. Load independently provisioned trust and QR pairs from the rendered annex.
// 3. Verify the complete originals and reject an expired snapshot, an altered original and different printed proofs.
// 4. Reveal only the verification result and never emit input documents or credentials.
import assert from 'node:assert/strict'
import {execFileSync, spawnSync} from 'node:child_process'
import {readFile} from 'node:fs/promises'
import {connect} from 'node:net'
import {isAbsolute, resolve} from 'node:path'
import test from 'node:test'
import {fileURLToPath} from 'node:url'

test('cold-starts offline for invoice, agreement and education without a Gateway', {timeout: 30000}, async t => {
  const fixtureDir = process.env.ANTIFRAUD_OFFLINE_TEST_FIXTURES
  assert.ok(fixtureDir && isAbsolute(fixtureDir), 'Provide the absolute fixture directory.')
  const port = Number(process.env.ANTIFRAUD_OFFLINE_TEST_NETWORK_PORT ?? 18084)
  await assert.rejects(new Promise((accept, reject) => {
    const socket = connect({host: '127.0.0.1', port})
    socket.once('error', reject)
    socket.once('connect', () => { socket.destroy(); accept() })
  }), {code: 'EPERM'})
  const cases = JSON.parse(await readFile(resolve(fixtureDir, 'cases.json'), 'utf8'))
  const cli = fileURLToPath(new URL('../examples/offline/verify.mjs', import.meta.url))
  for (const entry of cases) {
    const args = [entry.kind, ...[entry.policy, entry.package, entry.scans].map(file => resolve(fixtureDir, file))]
    // The exported synthetic fixture is tested at its historical issuance window.
    // The deployed CLI still uses the device clock and has no clock override option.
    const withClock = value => ['--import', 'data:text/javascript,Date.now=()=>'+Number(value), cli]
    const verified = JSON.parse(execFileSync(process.execPath, [...withClock(entry.at), ...args], {encoding: 'utf8'}))
    assert.equal(verified.status, entry.expected, entry.label)
    assert.ok(Object.keys(verified).every(key => ['status', 'trustAsOf', 'verifiedOriginals', 'expectedOriginals'].includes(key)))
    const stale = spawnSync(process.execPath, [...withClock(entry.at + 86400000), ...args], {encoding: 'utf8'})
    assert.equal(stale.status, 1, entry.label)
    assert.ok(['trust-stale', 'incomplete'].includes(JSON.parse(stale.stdout).status), entry.label)
    for (const [position, file] of [[2, entry.tampered], [3, entry.wrongScans]]) {
      const bad = [...args]
      bad[position] = resolve(fixtureDir, file)
      const refused = spawnSync(process.execPath, [...withClock(entry.at), ...bad], {encoding: 'utf8'})
      assert.equal(refused.status, 1, entry.label)
      assert.ok(!['verified', 'verified-complete'].includes(JSON.parse(refused.stdout).status), entry.label)
      assert.equal(refused.stderr, '')
    }
    t.diagnostic(entry.kind + ' verified with printed proofs and rejected stale, changed and mismatched evidence.')
  }
  assert.deepEqual([...new Set(cases.map(entry => entry.kind))].sort(), ['agreement', 'education', 'invoice'])
})
