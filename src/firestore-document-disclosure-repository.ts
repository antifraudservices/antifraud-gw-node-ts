import {FieldPath, type DocumentSnapshot, type Firestore, type Transaction} from '@google-cloud/firestore'
import {standingInvoiceRuleLimit} from './document-disclosure-manager.js'
import {createDocumentDisclosureRepository, type DisclosureProtectionKeys, type ProtectedDisclosure,
  type ProtectedDisclosureRow} from './document-disclosure-repository.js'

export function createFirestoreDocumentDisclosureRepository(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  collectionPrefix: string,
  keys: DisclosureProtectionKeys,
) {
  if (!/^[a-z][a-z0-9_-]{0,127}$/u.test(collectionPrefix)) {
    throw new TypeError('Document disclosure storage requires a server-owned collection prefix.')
  }
  const records = firestore.collection(collectionPrefix + 'document_disclosures')
  const guards = firestore.collection(collectionPrefix + 'invoice_disclosure_rule_guards')

  function decode(snapshot: DocumentSnapshot): ProtectedDisclosureRow | undefined {
    if (!snapshot.exists) return undefined
    const value = snapshot.data() as ProtectedDisclosure | undefined
    if (!value) throw new Error('Protected document disclosure data is missing.')
    return {id: snapshot.id, value}
  }

  function collect(snapshots: readonly DocumentSnapshot[], transaction: Pick<Transaction, 'set'>) {
    const rows = snapshots.flatMap(snapshot => {
      const row = decode(snapshot)
      return row ? [row] : []
    })
    const byId = new Map(rows.map(row => [row.id, row]))
    return {rows, read: (id: string) => byId.get(id), write(id: string, value: ProtectedDisclosure) {
      transaction.set(records.doc(id), value)
    }}
  }

  return createDocumentDisclosureRepository({
    path: records.path,
    async read(id) {return decode(await records.doc(id).get())},
    async list(index, value, limit, after) {
      let query = records.where(index, '==', value).orderBy(FieldPath.documentId())
      if (after) query = query.startAfter(after)
      if (limit !== undefined) query = query.limit(limit)
      return (await query.get()).docs.map(snapshot => decode(snapshot)!)
    },
    transact(ids, apply) {
      return firestore.runTransaction(async transaction =>
        apply(collect(await transaction.getAll(...ids.map(id => records.doc(id))), transaction)))
    },
    transactStanding(index, id, apply) {
      const guard = guards.doc(index)
      return firestore.runTransaction(async transaction => {
        const marker = await transaction.get(guard)
        const current = await transaction.get(records.doc(id))
        const matches = await transaction.get(records.where('standingIndex', '==', index).limit(standingInvoiceRuleLimit + 1))
        const context = collect([current, ...matches.docs], transaction)
        const created = await apply(context, matches.docs.map(snapshot => decode(snapshot)!))
        if (created) transaction.set(guard, {revision: (marker.get('revision') ?? 0) + 1})
        return created
      })
    },
  }, keys)
}
