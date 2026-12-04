/**
 * JWT Device Binding.
 *
 * Binds a JWT to the device fingerprint it was issued for. The binding value travels in the JWT
 * Claims Set as the "dbf" (Device Binding Fingerprint) claim and is, at issuance time, recorded
 * together with the token's fingerprint and its issuer in a write-once
 * {@link DeviceBindingRegistry}. Verification rejects tokens whose claim or registry mapping does
 * not match the presenting device.
 *
 * This module is exported (as named exports) from the main `'jose'` module entry point as well as
 * from its subpath export `'jose/jwt/device_binding'`.
 *
 * @module
 *
 * @example
 *
 * Issuing a device-bound JWT
 *
 * ```js
 * const deviceFingerprint = 'device-42-fingerprint'
 *
 * const jwt = await new jose.SignJWT()
 *   .setProtectedHeader({ alg: 'HS256' })
 *   .setIssuer('urn:example:issuer')
 *   .setDeviceBinding(deviceFingerprint)
 *   .sign(secret)
 * ```
 *
 * @example
 *
 * Verifying a device-bound JWT
 *
 * ```js
 * const { payload } = await jose.jwtVerify(jwt, secret, {
 *   deviceBinding: deviceFingerprint,
 * })
 * ```
 */

import type * as types from '../types.d.ts'
import { encoder } from '../lib/buffer_utils.js'
import { JWTClaimValidationFailed, JWTDeviceBindingMismatch } from '../util/errors.js'

/** JWT Claims Set member carrying the device fingerprint the token is bound to. */
export const DEVICE_BINDING_CLAIM = 'dbf'

/** Maximum length (in UTF-16 code units) of a device binding value. */
export const MAX_DEVICE_BINDING_LENGTH = 256

export function validateDeviceBindingValue(value: unknown): asserts value is string {
  if (typeof value !== 'string') {
    throw new TypeError(`"${DEVICE_BINDING_CLAIM}" claim must be a string`)
  }
  if (value.length === 0) {
    throw new TypeError(`"${DEVICE_BINDING_CLAIM}" claim must not be empty`)
  }
  if (value.length > MAX_DEVICE_BINDING_LENGTH) {
    throw new TypeError(
      `"${DEVICE_BINDING_CLAIM}" claim must not be longer than ${MAX_DEVICE_BINDING_LENGTH} characters`,
    )
  }
}

/**
 * Computes a stable, non-cryptographic token fingerprint (FNV-1a, 32-bit, base64url-encoded).
 *
 * The fingerprint is only a registry lookup key; token authenticity is established by the JWS
 * signature or JWE authentication tag before the binding check runs. A synchronous hash keeps the
 * verification hot path allocation-light and free of `await` boundaries.
 */
export function tokenFingerprint(jwt: string | Uint8Array): string {
  const bytes = typeof jwt === 'string' ? encoder.encode(jwt) : jwt
  let hash = 0x811c9dc5
  for (let i = 0; i < bytes.length; i++) {
    hash ^= bytes[i]!
    hash = Math.imul(hash, 0x01000193)
  }
  return (hash >>> 0).toString(36).padStart(7, '0')
}

function bindingFailure(
  message: string,
  payload: types.JWTPayload,
  reason: 'missing' | 'mismatch',
): never {
  if (reason === 'missing') {
    throw new JWTClaimValidationFailed(message, payload, DEVICE_BINDING_CLAIM, 'missing')
  }
  throw new JWTDeviceBindingMismatch(message, payload)
}

/**
 * Enforces the token-to-device binding for an authenticated and parsed JWT Claims Set.
 *
 * Runs after JWS/JWE authentication, so any on-the-wire tampering has already failed; this check
 * additionally rejects tokens whose binding claim does not match the issuance-time registry
 * mapping, including the same token presented from another device.
 */
export function assertDeviceBinding(
  jwt: string | Uint8Array,
  payload: types.JWTPayload,
  expected: string,
  registry: types.DeviceBindingRegistry,
): void {
  const actual = payload[DEVICE_BINDING_CLAIM]
  if (actual === undefined) {
    bindingFailure(`missing required "${DEVICE_BINDING_CLAIM}" claim`, payload, 'missing')
  }
  if (typeof actual !== 'string' || actual.length === 0) {
    bindingFailure(`unexpected "${DEVICE_BINDING_CLAIM}" claim value`, payload, 'mismatch')
  }

  const fingerprint = tokenFingerprint(jwt)
  const record = registry.resolve(fingerprint)
  if (record === undefined) {
    bindingFailure(`no device binding is registered for this token`, payload, 'missing')
  }

  if (record.tokenFingerprint !== fingerprint || record.binding !== actual || actual !== expected) {
    bindingFailure(`unexpected "${DEVICE_BINDING_CLAIM}" claim value`, payload, 'mismatch')
  }

  if (record.issuer !== undefined && payload.iss !== undefined && record.issuer !== payload.iss) {
    bindingFailure('device binding issuer does not match the "iss" claim', payload, 'mismatch')
  }
}

/**
 * Default process-wide registry. Bindings recorded here at issuance are available to every
 * verification call that enables the check without an explicit registry.
 */
export class DefaultDeviceBindingRegistry implements types.DeviceBindingRegistry {
  #mappings = new Map<string, types.DeviceBindingRecord>()

  get size(): number {
    return this.#mappings.size
  }

  register(record: types.DeviceBindingRecord): void {
    const existing = this.#mappings.get(record.tokenFingerprint)
    if (existing !== undefined) {
      // Write-once: a fingerprint always maps to the same binding value and issuer.
      if (existing.binding !== record.binding || existing.issuer !== record.issuer) {
        throw new JWTDeviceBindingMismatch(
          'a device binding is already registered for this token',
          {},
        )
      }
      return
    }
    this.#mappings.set(record.tokenFingerprint, { ...record })
  }

  resolve(tokenFingerprint: string): types.DeviceBindingRecord | undefined {
    return this.#mappings.get(tokenFingerprint)
  }

  /** Removes every recorded mapping. Intended for tests and registry lifecycle management. */
  clear(): void {
    this.#mappings.clear()
  }
}

export const deviceBindings: DefaultDeviceBindingRegistry = new DefaultDeviceBindingRegistry()

/**
 * Records the issuance-time binding for a freshly produced token. Called from the JWT-producing
 * facades once the token string exists.
 */
export function registerDeviceBinding(
  jwt: string,
  binding: string,
  issuer: string | undefined,
  registry: types.DeviceBindingRegistry = deviceBindings,
): void {
  validateDeviceBindingValue(binding)
  registry.register({
    tokenFingerprint: tokenFingerprint(jwt),
    binding,
    ...(issuer !== undefined ? { issuer } : {}),
  })
}

export type {
  DeviceBindingRecord,
  DeviceBindingRegistry,
  DeviceBindingRegistryOptions,
} from '../types.d.ts'
