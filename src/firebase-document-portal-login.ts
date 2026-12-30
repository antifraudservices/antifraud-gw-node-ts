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
  firebase: Readonly<{tenant?: string}>
}>
type FirebaseDocumentAuth = Readonly<{
  verifySessionCookie(cookie: string, checkRevoked: true): Promise<FirebaseSessionClaims>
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

const projectName = /^[a-z][a-z0-9-]{0,127}$/u
const reference = /^[^\s\p{Cc}]{1,256}$/u
const cookieNameShape = /^[A-Za-z0-9_-]{1,128}$/u
const jwtShape = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/u
const seconds = (time: unknown): time is number => typeof time === 'number' && Number.isSafeInteger(time) && time >= 0

/** Use the same Firebase Admin account and revocation boundary as the portal. The Firebase UID alone grants no document access. */
export function createFirebaseDocumentPortalLogin({
  projectId, tenantId, clientId, cookieName, auth, resolveEnrolledLogin, allowLocalEmulator = false,
  now = () => Math.floor(Date.now() / 1000),
}: Readonly<{
  projectId: string
  tenantId?: string
  clientId: string
  cookieName: string
  auth: FirebaseDocumentAuth
  resolveEnrolledLogin(login: FirebaseDocumentLogin & {cookieFingerprint: string}): Promise<EnrolledLogin | undefined>
  allowLocalEmulator?: boolean
  now?: () => number
}>) {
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
      const prefix = cookieName + '='
      const cookies = header.split(';').map(item => item.trim()).filter(item => item.startsWith(prefix))
      if (cookies.length !== 1) return undefined
      const cookie = cookies[0].slice(prefix.length)
      if (!jwtShape.test(cookie) || (!emulator && cookie.endsWith('.'))) return undefined
      try {
        const claims = await auth.verifySessionCookie(cookie, true)
        if (claims.iss !== issuer || claims.aud !== projectId || claims.firebase?.tenant !== tenantId
          || typeof claims.uid !== 'string' || !reference.test(claims.uid) || claims.sub !== claims.uid
          || !seconds(claims.auth_time) || !seconds(claims.iat) || !seconds(claims.exp)
          || claims.auth_time > claims.iat || claims.iat > now() || claims.exp <= now()) return undefined
        const session = await resolveEnrolledLogin({projectId, tenantId, clientId, uid: claims.uid,
          authenticatedAt: claims.auth_time, expiresAt: claims.exp,
          cookieFingerprint: createHash('sha256').update(cookie).digest('base64url')})
        if (!session || typeof session.subject !== 'string' || !reference.test(session.subject)
          || typeof session.sessionReference !== 'string' || !reference.test(session.sessionReference)) return undefined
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
