import type {AuthorityNetwork, DocumentServiceSource} from './configured-server.js'
import {isScopedVaultPrefix, type GatewayPersistenceProfile} from './demo-persistence.js'
import {createFirestoreDocumentServiceSource, openFirestoreDocumentStorage,
  type FirestoreDocumentServiceConfiguration} from './firestore-document-service-source.js'

const environmentForNetwork = {'local-network': 'test-network', 'test-network': 'test-network', network: 'production'} as const
type AuthorityConfiguration = Omit<FirestoreDocumentServiceConfiguration,
  'persistence' | 'storage' | 'firestore' | 'invoiceVault' | 'closeInvoiceVault' | 'portalSessionStorage' | 'disclosureRevocationVault'>

type DocumentAuthorityDependencies = Readonly<{
  configure(network: AuthorityNetwork, profile: GatewayPersistenceProfile): Promise<AuthorityConfiguration>
  openInvoiceVault(vaultScope: string): Promise<Readonly<{
    repository: FirestoreDocumentServiceConfiguration['invoiceVault']
    close(): Promise<void>
  }>>
  /** The portal session adapter borrows the named Firestore client owned by this runtime. */
  openPortalSessionStorage?(storage: ReturnType<typeof openFirestoreDocumentStorage>, vaultScope: string):
    Promise<NonNullable<FirestoreDocumentServiceConfiguration['portalSessionStorage']>>
  /** If omitted, the separately configured portal authority Vault holds withdrawals. */
  openDisclosureRevocationVault?(storage: ReturnType<typeof openFirestoreDocumentStorage>, vaultScope: string):
    Promise<NonNullable<FirestoreDocumentServiceConfiguration['disclosureRevocationVault']>>
}>

/** Compose the reviewed private policies with the Gateway's own named storage adapters. */
export function createDocumentAuthorityRuntime({configure, openInvoiceVault, openPortalSessionStorage, openDisclosureRevocationVault}: DocumentAuthorityDependencies) {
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
      const portalSessionStorage = openPortalSessionStorage && await openPortalSessionStorage(storage, vaultScope)
      if (openPortalSessionStorage && !portalSessionStorage) throw new Error('The configured portal session Vault did not open.')
      const disclosureRevocationVault = openDisclosureRevocationVault
        ? await openDisclosureRevocationVault(storage, vaultScope) : portalSessionStorage?.vault
      if (!disclosureRevocationVault && (network !== 'local-network' || openDisclosureRevocationVault)) {
        throw new Error('The hosted document authority requires an independent disclosure revocation Vault.')
      }
      return createFirestoreDocumentServiceSource({
        ...configuration, persistence, storage, invoiceVault: vault.repository, portalSessionStorage, disclosureRevocationVault,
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
