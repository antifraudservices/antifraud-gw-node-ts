// Flow contract: persist invoice disclosure grants in PostgreSQL, take and restore
// an older snapshot, then revoke one grant while the restore is isolated.
// A reopened Gateway reads the current Firestore revocation before discover,
// download or retry, even when updating the working Vault initially fails.
// Direct and standing withdrawals remain in effect. The installation retains its independent grant.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import {pathToFileURL} from 'node:url'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {NodeManagedWallet} from 'antifraud-sdk-node-ts'
import {createVaultDisclosureRevocations} from '../dist/vault-disclosure-revocations.js'
import {createVaultConfidentialArtifactStore, createVaultDocumentDisclosureRepository, DocumentDisclosureManager} from '../dist/index.js'
import {withRestoredPostgresVault} from './helpers/postgres-vault-recovery.mjs'

test('an older PostgreSQL snapshot never restores a withdrawn document grant', async () => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST ?? '', /^127\.0\.0\.1:\d+$/u)
  const sourceDatabase = new URL(process.env.ANTIFRAUD_TEST_POSTGRES_URL)
  assert.equal(sourceDatabase.hostname, '127.0.0.1')
  const {openVault} = await import(pathToFileURL(process.env.ANTIFRAUD_TEST_SOS_POSTGRES_MODULE).href)
  const {openAuthorityVault} = await import(pathToFileURL(process.env.ANTIFRAUD_TEST_SOS_FIRESTORE_VAULT_MODULE).href)
  const token = randomUUID().replaceAll('-', '')
  const schema = 'antifraud_artifacts_' + token
  const host = 'dev_test_disclosure-' + token
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const projectId = 'demo-invoice-revocation'
  const firestore = new Firestore({projectId})
  const replacement = new Firestore({projectId})
  const primary = await openVault(sourceDatabase.href, host, schema)
  const source = {tenantId: 'tenant:owner', organizationReference: 'org:owner', employeeReference: 'employee:owner',
    active: true, capabilities: ['document-disclosure:manage'], groupReferences: ['group:billing']}
  const recipient = {tenantId: 'tenant:erp', organizationReference: 'org:erp', employeeReference: 'employee:accounting',
    assignmentReference: 'assignment:accounting', roleReference: 'role:bookkeeper', installationReference: 'installation:erp'}
  const bytes = Buffer.from('%PDF-1.4\nSynthetic invoice for revocation recovery')
  const artifactId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
  const walletSeed = randomUUID() + randomUUID()
  async function open(repository, db, override = {}) {
    const wallet = new NodeManagedWallet()
    await wallet.provision(source.organizationReference, {seedMaterial: walletSeed})
    const artifacts = createVaultConfidentialArtifactStore({vault: repository, vaultScope: host, wallet}).forTenant(source.tenantId)
    const journal = createVaultDisclosureRevocations(openAuthorityVault(db, host), host)
    const disclosures = createVaultDocumentDisclosureRepository(repository, host, keys, {...journal, ...override})
    const standingInvoices = {async verifyForGrant() {
      return {status: 'verified', manifestVersion: artifactId, issuerReference: 'org:issuer', acceptedFulfillmentOriginals: []}
    }}
    const manager = new DocumentDisclosureManager({repository: disclosures, artifacts, standingInvoices,
      resolveRecipient: async ref => ref === 'connection:erp' ? recipient : undefined, now: () => 100})
    return {artifacts, disclosures, manager}
  }
  try {
    const active = await open(primary.repository, firestore)
    await active.artifacts.put({artifactId, organizationReference: source.organizationReference, mediaType: 'application/pdf',
      fileName: 'invoice.pdf', bytes})
    const command = {artifactId, recipientReference: 'connection:erp', expiresAt: 200}
    const withdrawn = await active.manager.create(source, command)
    const retained = await active.manager.create(source, command)
    const originalRecord = await active.disclosures.get(withdrawn.id)
    const parent = {...originalRecord, entry: {...originalRecord.entry, id: randomUUID()},
      standingRule: {issuerReference: 'org:issuer', startsAt: 100}}
    const children = Array.from({length: 2}, () => ({...originalRecord, entry: {...originalRecord.entry, id: randomUUID()},
      standingBinding: {ruleId: parent.entry.id, manifestVersion: artifactId}}))
    assert.equal(await active.disclosures.createStandingInvoiceRule(parent), true)
    assert.equal(await active.disclosures.createStandingInvoicePair(parent, children), true)

    await withRestoredPostgresVault(sourceDatabase, schema, async restoredUrl => {
      const recovering = await openVault(restoredUrl.href, host, schema)
      try {
        const restored = await open(recovering.repository, replacement)
        assert.deepEqual((await restored.manager.read(recipient, withdrawn.id)).bytes, bytes)
        assert.deepEqual((await restored.manager.read(recipient, children[0].entry.id)).bytes, bytes)
        await assert.rejects(active.manager.revoke({...source, tenantId: 'tenant:foreign'}, withdrawn.id), {code: 'unavailable'})
        const readOnly = new Proxy(primary.repository, {
          get(target, property) {
            if (property === 'transactVaultDocuments') return async () => {throw new Error('Working Vault write unavailable.')}
            const member = Reflect.get(target, property, target)
            return typeof member === 'function' ? member.bind(target) : member
          },
        })
        const failedWrite = await open(readOnly, firestore)
        await assert.rejects(failedWrite.manager.revoke(source, withdrawn.id), /working Vault write unavailable/i)
        await assert.rejects(restored.manager.read(recipient, withdrawn.id), {code: 'unavailable'})
        await active.manager.revoke(source, withdrawn.id)
        await active.manager.revoke(source, withdrawn.id)
        await active.disclosures.revoke(parent.entry.id, source)
        const olderRows = createVaultDocumentDisclosureRepository(recovering.repository, host, keys)
        assert.equal((await olderRows.get(withdrawn.id)).revoked, false)
        assert.equal((await restored.disclosures.get(parent.entry.id)).revoked, true)
        await assert.rejects(restored.manager.read(recipient, children[0].entry.id), {code: 'unavailable'})
        assert.deepEqual(await restored.disclosures.listStandingInvoiceRules(source, 'org:issuer'), [])
        assert.equal(await restored.disclosures.createStandingInvoicePair(parent, children), false)
        assert.deepEqual(await restored.manager.list(recipient), [retained])
        assert.deepEqual((await restored.manager.read(recipient, retained.id)).bytes, bytes)
        assert.equal((await restored.disclosures.createOnce(originalRecord)).revoked, true)
        const authority = openAuthorityVault(replacement, host)
        const journalRows = await authority.listContainersInSection(host + '__documents', 'document_disclosure_revocations')
        assert.equal(journalRows.length, 2)
        for (const document of journalRows) {
          assert.match(document.id, /^[a-f0-9]{64}$/u)
          assert.equal(document.revoked, true)
        }
        const unavailable = await open(recovering.repository, replacement,
          {async read() {throw new Error('Independent revocation store unavailable.')}})
        await assert.rejects(unavailable.manager.read(recipient, retained.id), /revocation store unavailable/i)
      } finally {
        await recovering.close()
      }
    })
  } finally {
    await Promise.all([primary.close(), firestore.terminate(), replacement.terminate()])
  }
})
