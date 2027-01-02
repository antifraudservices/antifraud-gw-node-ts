import {createHmac, createSecretKey, randomBytes} from 'node:crypto'
import {AesManager, type ProtectedDataAES} from 'antifraud-data-utils-ts/cryptography'
import {DocumentDisclosureError, invoiceDisclosurePageSize, readInstallationCursor, standingInvoiceRuleLimit, type DocumentDisclosureRecord, type DocumentDisclosureRepository} from './document-disclosure-manager.js'

export type DisclosureProtectionKeys = Readonly<{encryptionKey: Uint8Array; indexKey: Uint8Array}>
export type DisclosureIndex = 'installationIndex' | 'invoiceIndex' | 'standingIndex'
export type ProtectedDisclosure = ProtectedDataAES & Readonly<Partial<Record<DisclosureIndex, string>>>
export type ProtectedDisclosureRow = Readonly<{id: string; value: ProtectedDisclosure}>

export type DisclosureTransaction = Readonly<{
  read(id: string): ProtectedDisclosureRow | undefined
  write(id: string, value: ProtectedDisclosure): void
}>

export type DisclosureStorage = Readonly<{
  path: string
  read(id: string): Promise<ProtectedDisclosureRow | undefined>
  list(index: DisclosureIndex, value: string, limit?: number, after?: string): Promise<readonly ProtectedDisclosureRow[]>
  transact<T>(ids: readonly string[], apply: (tx: DisclosureTransaction) => Promise<T>): Promise<T>
  transactStanding(index: string, id: string, apply: (tx: DisclosureTransaction, rows: readonly ProtectedDisclosureRow[]) =>
    Promise<boolean>): Promise<boolean>
}>

/** Stores only protected addresses and never exposes grant or organization references. */
export type DisclosureRevocations = Readonly<{
  record(address: string): Promise<void>
  read(addresses: readonly string[]): Promise<ReadonlySet<string>>
}>

export function createDocumentDisclosureRepository(storage: DisclosureStorage, keys: DisclosureProtectionKeys,
  revocations?: DisclosureRevocations): DocumentDisclosureRepository {
  if (keys.encryptionKey.byteLength !== 32 || keys.indexKey.byteLength !== 32
    || Buffer.from(keys.encryptionKey).equals(Buffer.from(keys.indexKey))) {
    throw new TypeError('Document disclosure storage requires separate 32-byte protection keys.')
  }
  const encryptionKey = new Uint8Array(keys.encryptionKey)
  const indexKey = createSecretKey(keys.indexKey)
  const aes = new AesManager({getRandomBytes: async length => randomBytes(length)})

  function blindIndex(purpose: 'grant' | 'installation' | 'invoice' | 'standing' | 'installation-cursor', ...references: string[]): string {
    const input = JSON.stringify(['antifraud.document-disclosure.v1', storage.path, purpose, ...references])
    return createHmac('sha256', indexKey).update(input).digest('hex')
  }

  function encryptionContext(documentId: string): string {
    return JSON.stringify(['antifraud.document-disclosure.v1', storage.path, documentId])
  }

  function installationIndex(record: DocumentDisclosureRecord): string | undefined {
    return record.revoked || record.standingRule ? undefined : blindIndex('installation', record.recipient.tenantId, record.recipient.installationReference)
  }

  function invoiceIndex(source: DocumentDisclosureRecord['source'], artifactId: string): string {
    return blindIndex('invoice', source.tenantId, source.organizationReference, artifactId)
  }

  function indexedInvoice(record: DocumentDisclosureRecord): string | undefined {
    return record.indexedInvoice && !record.revoked ? invoiceIndex(record.source, record.entry.artifactId) : undefined
  }

  function standingIndex(source: DocumentDisclosureRecord['source'], issuerReference: string) {
    return blindIndex('standing', source.tenantId, source.organizationReference, issuerReference)
  }

  function indexedStandingRule(record: DocumentDisclosureRecord) {
    return record.standingRule && !record.revoked ? standingIndex(record.source, record.standingRule.issuerReference) : undefined
  }

  async function seal(record: DocumentDisclosureRecord, documentId: string): Promise<ProtectedDisclosure> {
    const payload = await aes.encrypt(JSON.stringify(record), encryptionKey, encryptionContext(documentId))
    const index = installationIndex(record)
    const invoice = indexedInvoice(record)
    const standing = indexedStandingRule(record)
    return {...payload, ...(index ? {installationIndex: index} : {}), ...(invoice ? {invoiceIndex: invoice} : {}),
      ...(standing ? {standingIndex: standing} : {})}
  }

  async function open(row: ProtectedDisclosureRow): Promise<DocumentDisclosureRecord> {
    const {id, value} = row
    const record = JSON.parse(await aes.decrypt(value, encryptionKey, encryptionContext(id))) as DocumentDisclosureRecord
    if (!record || id !== blindIndex('grant', record.entry.id) || value.installationIndex !== installationIndex(record)
      || value.invoiceIndex !== indexedInvoice(record) || value.standingIndex !== indexedStandingRule(record)) {
      throw new Error('Protected document disclosure scope is invalid.')
    }
    return record
  }

  function tryOpen(row: ProtectedDisclosureRow | undefined) {
    return row ? open(row) : undefined
  }

  async function currentRecords(addresses: readonly string[], records: readonly (DocumentDisclosureRecord | undefined)[]) {
    if (!revocations) return records
    const candidates = addresses.filter((_, i) => records[i] && !records[i]?.revoked)
    if (!candidates.length) return records
    const withdrawn = await revocations.read(candidates)
    return records.map((record, i) => record && withdrawn.has(addresses[i]) ? {...record, revoked: true} : record)
  }

  async function select(rows: readonly ProtectedDisclosureRow[], index: string,
    indexFor: (record: DocumentDisclosureRecord) => string | undefined) {
    const records = await Promise.all(rows.map(async row => {
      const record = await open(row)
      if (indexFor(record) !== index) throw new Error('Document disclosure is outside the authorized index.')
      return record
    }))
    return (await currentRecords(rows.map(row => row.id), records))
      .flatMap(record => record && !record.revoked ? [record] : [])
  }

  async function writeNew(record: DocumentDisclosureRecord, exactRetry: boolean) {
    if (record.standingRule) throw new Error('A standing disclosure rule requires its capacity transaction.')
    const id = blindIndex('grant', record.entry.id)
    const stored = await storage.transact([id], async transaction => {
      const previous = await tryOpen(transaction.read(id))
      if (previous) {
        if (exactRetry) return previous
        throw new Error('Document disclosure already exists.')
      }
      if ((await revocations?.read([id]))?.has(id)) throw new DocumentDisclosureError('unavailable')
      transaction.write(id, await seal(record, id))
      return record
    })
    const [current] = await currentRecords([id], [stored])
    if (!current) throw new DocumentDisclosureError('unavailable')
    return current
  }

  return {
    async create(record) {await writeNew(record, false)},
    createOnce(record) {return writeNew(record, true)},
    async get(id) {
      const address = blindIndex('grant', id)
      const [record] = await currentRecords([address], [await tryOpen(await storage.read(address))])
      return record
    },
    async getMany(ids) {
      if (!ids.length) return []
      const addresses = ids.map(id => blindIndex('grant', id))
      const records = await storage.transact([...new Set(addresses)], async tx =>
        Promise.all(addresses.map(id => tryOpen(tx.read(id)))))
      return currentRecords(addresses, records)
    },
    async listForInstallation(tenantId, installationReference) {
      const index = blindIndex('installation', tenantId, installationReference)
      return select(await storage.list('installationIndex', index), index, installationIndex)
    },
    async listInstallationPage(tenantId, installationReference, cursor) {
      const index = blindIndex('installation', tenantId, installationReference)
      const signature = (after: string) => blindIndex('installation-cursor', index, after)
      const after = readInstallationCursor(cursor, signature)
      const matches = await storage.list('installationIndex', index, invoiceDisclosurePageSize + 1, after)
      const page = matches.slice(0, invoiceDisclosurePageSize)
      const records = await select(page, index, installationIndex)
      const last = page.at(-1)?.id
      return {records, ...(matches.length > page.length && last ? {nextCursor: last + '.' + signature(last)} : {})}
    },
    async listForInvoice(source, artifactId, after) {
      if (after !== undefined && !/^[0-9a-f]{64}$/u.test(after)) throw new DocumentDisclosureError('invalid')
      const index = invoiceIndex(source, artifactId)
      const matches = await storage.list('invoiceIndex', index, invoiceDisclosurePageSize + 1, after)
      const page = matches.slice(0, invoiceDisclosurePageSize)
      const records = await select(page, index, indexedInvoice)
      return {records, ...(matches.length > page.length ? {nextCursor: page.at(-1)!.id} : {})}
    },
    async createStandingInvoiceRule(record) {
      const policy = record.standingRule
      if (!policy) return false
      const index = standingIndex(record.source, policy.issuerReference)
      const id = blindIndex('grant', record.entry.id)
      return storage.transactStanding(index, id, async (transaction, rows) => {
        if (transaction.read(id) || (await revocations?.read([id]))?.has(id)) return false
        const rules = await select(rows, index, indexedStandingRule)
        if (rules.filter(rule => rule.entry.expiresAt > policy.startsAt).length >= standingInvoiceRuleLimit) return false
        for (const rule of rules) {
          if (rule.entry.expiresAt <= policy.startsAt) {
            const expired = blindIndex('grant', rule.entry.id)
            transaction.write(expired, await seal({...rule, revoked: true}, expired))
          }
        }
        transaction.write(id, await seal(record, id))
        return true
      })
    },
    async listStandingInvoiceRules(source, issuerReference) {
      const index = standingIndex(source, issuerReference)
      const matches = await storage.list('standingIndex', index, standingInvoiceRuleLimit + 1)
      return select(matches, index, indexedStandingRule)
    },
    async createStandingInvoicePair(rule, children) {
      const parent = blindIndex('grant', rule.entry.id)
      const entries = children.map(child => blindIndex('grant', child.entry.id))
      return storage.transact([parent, ...entries], async transaction => {
        const current = await tryOpen(transaction.read(parent))
        if (!current?.standingRule || current.revoked) return false
        const withdrawn = await revocations?.read([parent, ...entries])
        if (withdrawn?.size) return false
        for (const [index, id] of entries.entries()) {
          const child = children[index]
          const recorded = await tryOpen(transaction.read(id))
          if (recorded && (recorded.standingBinding?.ruleId !== rule.entry.id
            || recorded.standingBinding?.manifestVersion !== child.standingBinding?.manifestVersion
            || recorded.entry.artifactId !== child.entry.artifactId)) {
            throw new Error('Standing disclosure already has a different binding.')
          }
          if (!recorded) transaction.write(id, await seal(child, id))
        }
        return true
      })
    },
    async revoke(id, source) {
      const address = blindIndex('grant', id)
      const ownedBySource = (record: DocumentDisclosureRecord | undefined): record is DocumentDisclosureRecord =>
        !!record && record.source.tenantId === source.tenantId && record.source.organizationReference === source.organizationReference
      if (revocations) {
        if (!ownedBySource(await tryOpen(await storage.read(address)))) return false
        // Keep the authoritative withdrawal outside the document backup, before changing the local index.
        await revocations.record(address)
      }
      return storage.transact([address], async transaction => {
        const record = await tryOpen(transaction.read(address))
        if (!ownedBySource(record)) return false
        if (!record.revoked) transaction.write(address, await seal({...record, revoked: true}, address))
        return true
      })
    },
  }
}
