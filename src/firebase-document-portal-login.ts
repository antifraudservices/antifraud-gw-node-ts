import {createHash} from 'node:crypto'
import type {DocumentPortalSourceSessionAuthority} from './firestore-document-portal-source-sessions.js'

type FirebaseSessionClaims = Readonly<{
  uid: string
  sub: string
  iss: string
  aud: string
  auth_time: number
  iat: number
  exp: number
  firebase: Readonly<{tenant?: string; sign_in_provider?: string}>
}>
type FirebaseDocumentAuth = Readonly<{
  verifySessionCookie(cookie: string, checkRevoked: boolean): Promise<FirebaseSessionClaims>
  getUser(uid: string): Promise<Readonly<{uid: string; disabled: boolean; tokensValidAfterTime?: string}>>
}>
type FirebaseDocumentLogin = Readonly<{
  projectId: string
  tenantId?: string
  clientId: string
  uid: string
  authenticatedAt: number
  expiresAt: number
}>
type EnrolledLogin = NonNullable<Awaited<ReturnType<DocumentPortalSourceSessionAuthority['verifyBrowserSession']>>>
type LoginLookup = FirebaseDocumentLogin & Readonly<{cookieFingerprint: string}>
type FirebasePortalLoginConfiguration = Readonly<{
  projectId: string
  tenantId?: string
  clientId: string
  cookieName: string
  auth: FirebaseDocumentAuth
  resolveEnrolledLogin(login: LoginLookup): Promise<EnrolledLogin | undefined>
  allowLocalEmulator?: boolean
  now?: () => number
}>

const projectName = /^[a-z][a-z0-9-]{0,127}$/u
const reference = /^[^\s\p{Cc}]{1,256}$/u
const cookieNameShape = /^[A-Za-z0-9_-]{1,128}$/u
const jwtShape = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/u
const seconds = (time: unknown): time is number => typeof time === 'number' && Number.isSafeInteger(time) && time >= 0
const referenceValue = (value: unknown): value is string => typeof value === 'string' && reference.test(value)

function matchesFirebaseClaims(claims: FirebaseSessionClaims, issuer: string, projectId: string, tenantId: string | undefined, now: number) {
  return claims.iss === issuer && claims.aud === projectId && claims.firebase?.tenant === tenantId
    && referenceValue(claims.uid) && claims.sub === claims.uid
    && seconds(claims.auth_time) && seconds(claims.iat) && seconds(claims.exp)
    && claims.auth_time <= claims.iat && claims.iat <= now && claims.exp > now
}

const fingerprint = (cookie: string) => createHash('sha256').update(cookie).digest('base64url')

const cookieValues = (header: string, name: string) => header.split(';').map(item => item.trim())
  .filter(item => item.startsWith(name + '=')).map(item => item.slice(name.length + 1))

/** Use the same Firebase Admin account and revocation boundary as the portal. The Firebase UID alone grants no document access. */
export function createFirebaseDocumentPortalLogin({
  projectId, tenantId, clientId, cookieName, auth, resolveEnrolledLogin, allowLocalEmulator = false,
  now = () => Math.floor(Date.now() / 1000),
}: FirebasePortalLoginConfiguration) {
  const emulator = process.env.FIREBASE_AUTH_EMULATOR_HOST
  if (!projectName.test(projectId) || !reference.test(clientId) || !cookieNameShape.test(cookieName)
    || (tenantId !== undefined && !reference.test(tenantId))
    || (emulator && !(allowLocalEmulator && projectId.startsWith('demo-') && /^127\.0\.0\.1:[0-9]+$/u.test(emulator)))) {
    throw new TypeError('Invalid Firebase document portal authentication configuration.')
  }
  const issuer = 'https://session.firebase.google.com/' + projectId

  return {
    async verifyBrowserSession(header: string, expectedClient: string) {
      if (expectedClient !== clientId || typeof header !== 'string' || header.length > 16_384) return undefined
      const cookies = cookieValues(header, cookieName)
      if (cookies.length !== 1) return undefined
      const cookie = cookies[0]
      if (!jwtShape.test(cookie) || (!emulator && cookie.endsWith('.'))) return undefined
      try {
        const claims = await auth.verifySessionCookie(cookie, true)
        if (!matchesFirebaseClaims(claims, issuer, projectId, tenantId, now())) return undefined
        const session = await resolveEnrolledLogin({projectId, tenantId, clientId, uid: claims.uid,
          authenticatedAt: claims.auth_time, expiresAt: claims.exp,
          cookieFingerprint: fingerprint(cookie)})
        if (!session || !referenceValue(session.subject) || !referenceValue(session.sessionReference)) return undefined
        const expiresAt = Math.min(session.expiresAt ?? claims.exp, claims.exp)
        return seconds(expiresAt) && expiresAt > now() ? {...session, expiresAt} : undefined
      } catch {
        return undefined
      }
    },
    async isCurrentLogin(login: FirebaseDocumentLogin) {
      if (login.projectId !== projectId || login.tenantId !== tenantId || login.clientId !== clientId
        || !reference.test(login.uid) || !seconds(login.authenticatedAt) || login.authenticatedAt > now()
        || !seconds(login.expiresAt) || login.expiresAt <= now()) return false
      try {
        const current = await auth.getUser(login.uid)
        return current.uid === login.uid && current.disabled === false && login.expiresAt > now()
          && (current.tokensValidAfterTime === undefined
            || Date.parse(current.tokensValidAfterTime) <= login.authenticatedAt * 1000)
      } catch {
        return false
      }
    },
  }
}

/** Close the exact enrolled document session without signing out the entire Firebase account. */
export function createFirebaseDocumentPortalSessionEnd(configuration: FirebasePortalLoginConfiguration & Readonly<{
  portalOrigin: string
  endSession(clientId: string, session: EnrolledLogin): Promise<boolean>
}>) {
  const {auth, clientId, projectId, tenantId, cookieName, portalOrigin, resolveEnrolledLogin, endSession,
    now = () => Math.floor(Date.now() / 1000)} = configuration
  createFirebaseDocumentPortalLogin(configuration)
  const origin = new URL(portalOrigin)
  const local = configuration.allowLocalEmulator === true && !!process.env.FIREBASE_AUTH_EMULATOR_HOST
    && origin.hostname === '127.0.0.1' && origin.protocol === 'http:'
  if (origin.origin !== portalOrigin || (origin.protocol !== 'https:' && !local) || !cookieName.startsWith('__Host-')) {
    throw new TypeError('Invalid Firebase document portal session end configuration.')
  }
  const clear = {'set-cookie': `${cookieName}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`}

  return async function endDocumentPortalSession(request: Request): Promise<Response> {
    const respond = (status: number, headers: Record<string, string> = {}) =>
      new Response(null, {status, headers: {'cache-control': 'no-store', ...headers}})
    if (request.method !== 'POST') return respond(405, {allow: 'POST'})
    if (new URL(request.url).origin !== portalOrigin || request.headers.get('origin') !== portalOrigin) return respond(403)
    const header = request.headers.get('cookie') ?? ''
    if (header.length > 16_384) return respond(403)
    const cookies = cookieValues(header, cookieName)
    if (cookies.length > 1) return respond(403)
    const [cookie] = cookies
    if (!cookie || !jwtShape.test(cookie) || (!local && cookie.endsWith('.'))) return respond(204, clear)

    let claims: FirebaseSessionClaims
    try {
      // The signed cookie identifies the session even if the account was disabled afterward.
      claims = await auth.verifySessionCookie(cookie, false)
    } catch (error) {
      if (typeof error === 'object' && error !== null && 'code' in error && error.code === 'auth/session-cookie-expired') {
        return respond(204, clear)
      }
      return respond(503)
    }
    if (!matchesFirebaseClaims(claims, 'https://session.firebase.google.com/' + projectId, projectId, tenantId, now())) {
      return respond(204, clear)
    }
    try {
      const session = await resolveEnrolledLogin({projectId, tenantId, clientId, uid: claims.uid,
        authenticatedAt: claims.auth_time, expiresAt: claims.exp, cookieFingerprint: fingerprint(cookie)})
      if (session && !await endSession(clientId, session)) return respond(503)
      return respond(204, clear)
    } catch {
      return respond(503)
    }
  }
}

type SessionExchangeAuth = FirebaseDocumentAuth & Readonly<{
  verifyIdToken(token: string, checkRevoked: true): Promise<FirebaseSessionClaims>
  createSessionCookie(token: string, options: {expiresIn: number}): Promise<string>
}>

/** Exchange an authorized, recent sign-in for a host-only document portal cookie. */
export function createFirebaseDocumentPortalSessionExchange(configuration: FirebasePortalLoginConfiguration & Readonly<{
  auth: SessionExchangeAuth
  portalOrigin: string
  provider: string
  sessionLifetimeSeconds: number
  authorizeLogin(login: Omit<FirebaseDocumentLogin, 'expiresAt'>): Promise<EnrolledLogin | undefined>
  admitLogin(login: LoginLookup, assignment: EnrolledLogin): Promise<boolean>
}>) {
  const {auth, clientId, projectId, tenantId, cookieName, provider, sessionLifetimeSeconds, portalOrigin,
    now = () => Math.floor(Date.now() / 1000)} = configuration
  const loginVerifier = createFirebaseDocumentPortalLogin(configuration)
  const origin = new URL(portalOrigin)
  const local = configuration.allowLocalEmulator === true && !!process.env.FIREBASE_AUTH_EMULATOR_HOST
    && origin.hostname === '127.0.0.1' && origin.protocol === 'http:'
  if (origin.origin !== portalOrigin || (origin.protocol !== 'https:' && !local) || !cookieName.startsWith('__Host-')
    || !referenceValue(provider) || !seconds(sessionLifetimeSeconds) || sessionLifetimeSeconds < 300
    || sessionLifetimeSeconds > 14 * 24 * 60 * 60) {
    throw new TypeError('Invalid Firebase document portal session exchange configuration.')
  }

  return async function exchangeDocumentPortalSession(request: Request): Promise<Response> {
    const respond = (status: number, headers: Record<string, string> = {}) =>
      new Response(null, {status, headers: {'cache-control': 'no-store', ...headers}})
    if (request.method !== 'POST') return respond(405, {allow: 'POST'})
    if (new URL(request.url).origin !== portalOrigin || request.headers.get('origin') !== portalOrigin) return respond(403)
    const authorization = request.headers.get('authorization') ?? ''
    const token = authorization.length <= 8192 ? /^Bearer ([^\s]+)$/i.exec(authorization)?.[1] : undefined
    if (!token || !jwtShape.test(token) || (!local && token.endsWith('.'))) return respond(401)
    let verified
    try {
      verified = await auth.verifyIdToken(token, true)
    } catch {
      return respond(401)
    }
    if (!matchesFirebaseClaims(verified, 'https://securetoken.google.com/' + projectId, projectId, tenantId, now())
      || verified.firebase?.sign_in_provider !== provider || now() - verified.auth_time > 300) return respond(401)
    const browserLogin = {projectId, tenantId, clientId, uid: verified.uid, authenticatedAt: verified.auth_time}
    try {
      const approved = await configuration.authorizeLogin(browserLogin)
      if (!approved || !referenceValue(approved.subject) || !referenceValue(approved.sessionReference)
        || (approved.expiresAt !== undefined && (!seconds(approved.expiresAt) || approved.expiresAt <= now()))) {
        return respond(403)
      }
      const cookie = await auth.createSessionCookie(token, {expiresIn: sessionLifetimeSeconds * 1000})
      if (!jwtShape.test(cookie) || (!local && cookie.endsWith('.'))) return respond(503)
      const claims = await auth.verifySessionCookie(cookie, true)
      if (!matchesFirebaseClaims(claims, 'https://session.firebase.google.com/' + projectId, projectId, tenantId, now())
        || claims.uid !== verified.uid || claims.auth_time !== verified.auth_time || claims.firebase?.sign_in_provider !== provider) {
        return respond(403)
      }
      const enrollment = {...browserLogin, expiresAt: claims.exp, cookieFingerprint: fingerprint(cookie)}
      if (!await configuration.admitLogin(enrollment, approved)) return respond(403)
      const enrolled = await configuration.resolveEnrolledLogin(enrollment)
      const expiresAt = Math.min(claims.exp, approved.expiresAt ?? claims.exp, enrolled?.expiresAt ?? claims.exp)
      if (!enrolled || enrolled.subject !== approved.subject || enrolled.sessionReference !== approved.sessionReference
        || !seconds(expiresAt) || !await loginVerifier.isCurrentLogin({...enrollment, expiresAt})) return respond(403)
      const maxAge = Math.min(expiresAt - now(), sessionLifetimeSeconds)
      if (maxAge <= 0) return respond(403)
      return respond(204, {'set-cookie': `${cookieName}=${cookie}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`})
    } catch {
      return respond(503)
    }
  }
}
