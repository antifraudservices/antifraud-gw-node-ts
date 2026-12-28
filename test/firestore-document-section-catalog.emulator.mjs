// Flow contract: a trusted deployment records immutable organization catalog revisions. A verified actor receives approved display labels and only sections allowed by their current groups and approved revision. Conflicts, unknown revisions and another tenant or organization never widen access. Protected selection survives restart, rejects stale controller decisions and fails closed when authorization changes during readback.
import assert from 'node:assert/strict'
import {randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import * as gateway from '../dist/index.js'

const owner = {tenantId: 'tenant:catalog', organizationReference: 'org:catalog'}
const actor = {...owner, active: true, employeeReference: 'employee:editor', assignmentReference: 'assignment:editor',
  groupReferences: ['group:editors'], capabilities: ['document-section:read', 'document-section:write']}
const matching = {label: 'Signed business record', id: 'https://schema.org/DigitalDocument', mediaTypes: ['application/pdf']}
const activeSection = {id: 'agreements', label: 'Agreements', classifications: [matching],
  readGroups: ['group:editors', 'group:readers'], writeGroups: ['group:editors']}
const anotherSection = {...activeSection, id: 'restricted', readGroups: ['group:other'], writeGroups: ['group:other']}

test('resolves the exact approved organization catalog after Firestore reconnects', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const projectId = 'gudi-disclosures-emulator'
  const prefix = 'antifraud_catalog_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const clients = new Set()
  t.after(() => Promise.all([...clients].map(client => client.terminate())))
  const open = () => {
    const db = new Firestore({projectId})
    clients.add(db)
    return {db, catalog: gateway.createFirestoreDocumentSectionCatalog(db, prefix, keys)}
  }
  const first = open()
  const second = open()
  const published = {revision: 'catalog:one', sourceReference: 'urn:trusted:catalog-one',
    sections: [activeSection, anotherSection]}
  assert.deepEqual(await Promise.all([first.catalog.record(owner, published), second.catalog.record(owner, published)]),
    [published, published])
  await assert.rejects(second.catalog.record(owner, {...published, sourceReference: 'urn:unapproved:replacement'}),
    {code: 'conflict'})
  for (const sections of [
    [activeSection, activeSection],
    [null],
    [{...activeSection, classifications: [null]}],
    [{...activeSection, classifications: [matching, matching]}],
    [{...activeSection, classifications: [{...matching, id: 'https://schema.org/Invoice'}]}],
    [{...activeSection, classifications: [{...matching, mediaTypes: ['not-a-type']}]}],
  ]) await assert.rejects(second.catalog.record(owner, {...published, revision: 'catalog:invalid', sections}), {code: 'invalid'})
  const update = {revision: 'catalog:two', sourceReference: 'urn:trusted:catalog-two',
    sections: [{...activeSection, writeGroups: []}]}
  await first.catalog.record(owner, update)
  await Promise.all([...clients].map(db => db.terminate()))
  clients.clear()

  const restarted = open()
  let approved = published.revision
  const resolve = gateway.createDocumentSectionPolicyResolver(restarted.catalog, async scope => {
    assert.match(scope.tenantId, /^tenant:/)
    return approved
  })
  const projection = {id: 'agreements', label: 'Agreements', classifications: [matching], read: true, write: true}
  assert.deepEqual(await resolve(actor), [projection])
  assert.deepEqual(await resolve({...actor, groupReferences: ['group:readers']}), [{...projection, write: false}])
  assert.deepEqual(await resolve({...actor, groupReferences: ['group:retired']}), [])
  assert.deepEqual(await resolve({...actor, tenantId: 'tenant:other'}), [])
  assert.deepEqual(await resolve({...actor, organizationReference: 'org:other'}), [])
  const resolveWhileChangingRevision = gateway.createDocumentSectionPolicyResolver({
    async get(scope, revision) {
      const catalog = await restarted.catalog.get(scope, revision)
      approved = update.revision
      return catalog
    },
  }, async () => approved)
  assert.deepEqual(await resolveWhileChangingRevision(actor), [])
  assert.deepEqual(await resolve(actor), [{...projection, write: false}])
  approved = 'catalog:missing'
  assert.deepEqual(await resolve(actor), [])
  approved = undefined
  assert.deepEqual(await resolve(actor), [])
  const rows = await restarted.db.collection(prefix + 'document_section_catalog').get()
  assert.equal(rows.size, 2)
  for (const row of rows.docs) {
    assert.deepEqual(Object.keys(row.data()).sort(), ['ciphertext', 'iv', 'scopeIndex', 'tag'])
    for (const value of [...Object.values(owner), published.revision, published.sourceReference, activeSection.label, 'group:editors']) {
      assert.equal(JSON.stringify(row.data()).includes(value), false)
    }
  }
})

test('persists only the currently authorized organization catalog selection', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const projectId = 'gudi-disclosures-emulator'
  const prefix = 'antifraud_catalog_approval_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const clients = []
  const currentApprovals = new Set()
  let duringAuthorityCheck
  const open = () => {
    const db = new Firestore({projectId})
    clients.push(db)
    const catalog = gateway.createFirestoreDocumentSectionCatalog(db, prefix, keys)
    const approvals = gateway.createFirestoreDocumentSectionCatalogApprovals(db, prefix, keys, {
      catalog,
      async authorizeChange(change) { return change.decisionReference !== 'decision:unapproved' },
      async isApprovalCurrent(change) {
        await duringAuthorityCheck?.()
        return currentApprovals.has(change.decisionReference)
      },
    })
    return {catalog, approvals}
  }
  t.after(async () => {
    try {
      if (clients[0]) for (const name of ['document_section_catalog_approvals', 'document_section_catalog']) {
        await clients[0].recursiveDelete(clients[0].collection(prefix + name))
      }
    } finally {
      await Promise.all(clients.map(db => db.terminate()))
    }
  })

  const first = open()
  const reviewed = {revision: 'catalog:reviewed', sourceReference: 'urn:source:approved', sections: [activeSection]}
  await first.catalog.record(owner, reviewed)
  const initial = {scope: owner, expectedRevision: null, catalogRevision: reviewed.revision, decisionReference: 'decision:approve'}
  currentApprovals.add(initial.decisionReference)
  assert.equal(await first.approvals.change({...initial, catalogRevision: 'catalog:missing'}), undefined)
  assert.equal(await first.approvals.change({...initial, decisionReference: 'decision:unapproved'}), undefined)
  assert.equal(await first.approvals.change({...initial, scope: {...owner, tenantId: 'tenant:other'}}), undefined)
  const approved = await first.approvals.change(initial)
  assert.ok(approved)

  const reopened = open()
  const policy = gateway.createDocumentSectionPolicyResolver(reopened.catalog, reopened.approvals.resolveApprovedRevision)
  assert.equal((await policy(actor))[0].id, activeSection.id)
  assert.deepEqual(await policy({...actor, organizationReference: 'org:other'}), [])
  currentApprovals.delete(initial.decisionReference)
  assert.deepEqual(await policy(actor), [])
  currentApprovals.add(initial.decisionReference)

  const withdrawal = {...initial, expectedRevision: approved, catalogRevision: null, decisionReference: 'decision:withdraw'}
  let revoked
  duringAuthorityCheck = async () => {
    duringAuthorityCheck = undefined
    revoked = await first.approvals.change(withdrawal)
  }
  assert.deepEqual(await policy(actor), [])
  assert.ok(revoked)
  assert.equal(await reopened.approvals.change(withdrawal), revoked)
  assert.equal(await reopened.approvals.change(initial), undefined)
  assert.equal(await open().approvals.resolveApprovedRevision(owner), undefined)
  const restored = {...initial, expectedRevision: revoked, decisionReference: 'decision:restore'}
  currentApprovals.add(restored.decisionReference)
  assert.ok(await reopened.approvals.change(restored))
  assert.equal(await first.approvals.resolveApprovedRevision(owner), reviewed.revision)

  const rows = await clients[0].collection(prefix + 'document_section_catalog_approvals').get()
  assert.equal(rows.size, 1)
  assert.deepEqual(Object.keys(rows.docs[0].data()).sort(), ['ciphertext', 'iv', 'scopeIndex', 'tag'])
  assert.ok(!JSON.stringify(rows.docs[0].data()).includes(restored.decisionReference))
})
