import type {AuthorityNetwork, DocumentServiceSource} from './configured-server.js'
import {isScopedVaultPrefix, type GatewayPersistenceProfile} from './demo-persistence.js'
import {createFirestoreDocumentServiceSource, openFirestoreDocumentStorage,
  type FirestoreDocumentServiceConfiguration} from './firestore-document-service-source.js'

const environmentForNetwork = {'local-network': 'test-network', 'test-network': 'test-network', network: 'production'} as const
type AuthorityConfiguration = Omit<FirestoreDocumentServiceConfiguration,
  'persistence' | 'storage' | 'firestore' | 'invoiceVault' | 'closeInvoiceVault'>

type DocumentAuthorityDependencies = Readonly<{
  configure(network: AuthorityNetwork, profile: GatewayPersistenceProfile): Promise<AuthorityConfiguration>
  openInvoiceVault(vaultScope: string): Promise<Readonly<{
    repository: FirestoreDocumentServiceConfiguration['invoiceVault']
    close(): Promise<void>
  }>>
}>

/** Compose the reviewed private policies with the Gateway's own named storage adapters. */
export function createDocumentAuthorityRuntime({configure, openInvoiceVault}: DocumentAuthorityDependencies) {
  async function openProfile(network: AuthorityNetwork, persistence: GatewayPersistenceProfile) {
    const {vaultScope, collectionPrefix, documentIndexProfile, documentFirestore} = persistence
    if (!persistence.enabled || persistence.disposable || !vaultScope || !isScopedVaultPrefix(collectionPrefix)
      || collectionPrefix !== vaultScope + '__' || !documentFirestore
      || (documentIndexProfile !== 'personal' && documentIndexProfile !== 'professional')
      || persistence.environment !== environmentForNetwork[network]) {
      throw new Error('The document authority requires the exact named storage profile for its Gateway network.')
    }

    const configuration = await configure(network, persistence)
    const vault = await openInvoiceVault(vaultScope)
    let storage: ReturnType<typeof openFirestoreDocumentStorage> | undefined
    try {
      storage = openFirestoreDocumentStorage(documentFirestore)
      return createFirestoreDocumentServiceSource({
        ...configuration, persistence, storage, invoiceVault: vault.repository,
        closeInvoiceVault: () => vault.close(),
      })
    } catch (error) {
      await Promise.allSettled([
        Promise.resolve().then(() => vault.close()),
        Promise.resolve().then(() => storage?.client.terminate()),
      ])
      throw error
    }
  }

  return {
    openProfile,
    async createDocumentServiceSource(network: AuthorityNetwork, persistence: GatewayPersistenceProfile): Promise<DocumentServiceSource> {
      return (await openProfile(network, persistence)).source
    },
  }
}
