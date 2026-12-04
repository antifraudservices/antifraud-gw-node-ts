import {createServer, type Server} from 'node:http'
import {isAbsolute} from 'node:path'
import {pathToFileURL} from 'node:url'
import {Firestore} from '@google-cloud/firestore'
import {createGatewayDemoServer} from './demo-server.js'
import {resolveGatewayPersistenceProfile} from './demo-persistence.js'
import {FirestorePresentationReplayStore} from './firestore-presentation-replay-store.js'
import {createKmsReviewedWalletReceiptSigner} from './kms-reviewed-wallet-receipt.js'
import {handleReviewedWalletApprovalRequest, resolveGatewayNetworkProfile} from './index.js'
import {ReviewedWalletApprovalManager, reviewedWalletApprovalPath} from './reviewed-wallet-approval.js'

type Environment = Readonly<Record<string, string | undefined>>
type AuthorityNetwork = 'local-network' | 'test-network' | 'network'
type ApprovalDependencies = ConstructorParameters<typeof ReviewedWalletApprovalManager>[0]
type SignerConfig = Parameters<typeof createKmsReviewedWalletReceiptSigner>[0]

/** A trusted deployment module owns the authoritative evidence and enrollment records. */
export type ReviewedWalletSource = Pick<ApprovalDependencies, 'authority' | 'evidence' | 'cryptography'> & {
  close(): Promise<void>
}

type OpenSource = (modulePath: string, networkKind: AuthorityNetwork) => Promise<ReviewedWalletSource>
type OpenManaged = (config: SignerConfig, collectionPrefix: string, projectId?: string) => Promise<
  Pick<ApprovalDependencies, 'signReceipt' | 'replay'> & {close(): Promise<void>}>
type ConfiguredServer = {server: Server; runtime: 'demo' | 'reviewed-wallet-authority'; close(): Promise<void>}

async function openSource(modulePath: string, networkKind: AuthorityNetwork) {
  const module: {createReviewedWalletSource?: (networkKind: AuthorityNetwork) => Promise<ReviewedWalletSource>} =
    await import(pathToFileURL(modulePath).href)
  if (typeof module.createReviewedWalletSource !== 'function') {
    throw new Error('Configured wallet source must export createReviewedWalletSource.')
  }
  return module.createReviewedWalletSource(networkKind)
}

async function openManaged(config: SignerConfig, collectionPrefix: string, projectId?: string) {
  const signer = await createKmsReviewedWalletReceiptSigner(config)
  const firestore = new Firestore(projectId ? {projectId} : {})
  return {
    replay: new FirestorePresentationReplayStore(firestore, collectionPrefix),
    signReceipt: signer.signReceipt,
    close: () => firestore.terminate(),
  }
}

function closeServer(server: Server): Promise<void> {
  return server.listening ? new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve())) : Promise.resolve()
}

function closeRuntime(server: Server, sourceClose: () => Promise<void>, managedClose: () => Promise<void>) {
  let closing: Promise<void> | undefined
  return () => closing ??= (async () => {
    try { await closeServer(server) }
    finally { await Promise.all([sourceClose(), managedClose()]) }
  })()
}

export async function createConfiguredAntifraudServer(environment: Environment, dependencies: {
  openSource?: OpenSource
  openManaged?: OpenManaged
} = {}): Promise<ConfiguredServer> {
  const runtime = environment.ANTIFRAUD_RUNTIME ?? 'demo'
  if (runtime === 'demo') {
    const server = createGatewayDemoServer(environment)
    return {server, runtime, close: () => closeServer(server)}
  }
  if (runtime !== 'reviewed-wallet-authority') throw new Error('Unsupported Antifraud runtime.')
  const network = resolveGatewayNetworkProfile(environment as NodeJS.ProcessEnv)
  const persistence = resolveGatewayPersistenceProfile(environment)
  const endpoint = environment.ANTIFRAUD_REVIEWED_WALLET_ENDPOINT
  const modulePath = environment.ANTIFRAUD_REVIEWED_WALLET_SOURCE_MODULE
  const signerJson = environment.ANTIFRAUD_REVIEWED_WALLET_SIGNER_JSON
  if (network.networkKind === 'test' || network.networkKind === 'demo' || !persistence.enabled
    || persistence.disposable || !endpoint || !modulePath || !isAbsolute(modulePath)
    || !/\.m?js$/u.test(modulePath) || !signerJson) {
    throw new Error('Reviewed wallet authority requires a governed network, source module, endpoint and managed signer.')
  }
  if (network.networkKind !== 'local-network' && process.env.FIRESTORE_EMULATOR_HOST) {
    throw new Error('Hosted wallet authority requires managed Firestore replay storage.')
  }
  let signer: SignerConfig
  try { signer = JSON.parse(signerJson) as SignerConfig }
  catch { throw new Error('Invalid managed wallet receipt signer configuration.') }
  if (!signer?.issuer) throw new Error('Managed wallet receipt issuer is required.')
  const source = await (dependencies.openSource ?? openSource)(modulePath, network.networkKind)
  try {
    if (source.authority?.kind !== 'fabric' || typeof source.authority.readTenant !== 'function'
      || typeof source.authority.readWallet !== 'function' || typeof source.evidence?.bindReviewedIdentityEvidence !== 'function'
      || typeof source.evidence.readReviewedIdentityEvidence !== 'function'
      || typeof source.evidence.bindReviewedQualificationEvidence !== 'function'
      || typeof source.evidence.readReviewedQualificationEvidence !== 'function') {
      throw new Error('Configured wallet source does not supply current Fabric authority and review readers.')
    }
    const managed = await (dependencies.openManaged ?? openManaged)(signer, persistence.collectionPrefix, environment.GOOGLE_CLOUD_PROJECT)
    try {
      const manager = new ReviewedWalletApprovalManager({
        ...source, ...managed, issuer: signer.issuer, endpoint, networkKind: network.networkKind,
      })
      const server = createServer((request, response) => {
        if (request.method === 'GET' && request.url === '/healthz') {
          response.writeHead(200, {'content-type': 'application/json'}).end('{"status":"ok"}')
        } else if (request.method === 'POST' && request.url === reviewedWalletApprovalPath) {
          void handleReviewedWalletApprovalRequest(request, response, manager)
        } else {
          response.writeHead(404).end()
        }
      })
      return {server, runtime, close: closeRuntime(server, () => source.close(), () => managed.close())}
    } catch (error) {
      await managed.close()
      throw error
    }
  } catch (error) {
    if (typeof source?.close === 'function') await source.close()
    throw error
  }
}
