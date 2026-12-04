import assert from 'node:assert/strict'
import test from 'node:test'

import {
  DEVICE_BINDING_CLAIM,
  DefaultDeviceBindingRegistry,
  EncryptJWT,
  MAX_DEVICE_BINDING_LENGTH,
  SignJWT,
  assertDeviceBinding,
  decodeJwt,
  deviceBindings,
  errors,
  generateSecret,
  jwtDecrypt,
  jwtVerify,
  tokenFingerprint,
} from '../../src/index.js'
import { errorLike } from '../_errors.js'

const secret = new Uint8Array(32)
const deviceA = 'device-A-fingerprint'
const deviceB = 'device-B-fingerprint'
const issuer = 'urn:example:issuer'

async function boundJWT(
  device = deviceA,
  registry: DefaultDeviceBindingRegistry = deviceBindings,
): Promise<string> {
  return new SignJWT()
    .setProtectedHeader({ alg: 'HS256' })
    .setIssuer(issuer)
    .setDeviceBinding(device)
    .sign(secret, { deviceBindingRegistry: registry })
}

test.beforeEach(() => {
  deviceBindings.clear()
})

test('setDeviceBinding writes the "dbf" claim and records the fingerprint mapping', async () => {
  const jwt = await boundJWT()
  const payload = decodeJwt(jwt)
  assert.equal(payload[DEVICE_BINDING_CLAIM], deviceA)
  assert.equal(payload.dbf, deviceA)

  const record = deviceBindings.resolve(tokenFingerprint(jwt))
  assert.ok(record)
  assert.equal(record!.binding, deviceA)
  assert.equal(record!.issuer, issuer)
  assert.equal(record!.tokenFingerprint, tokenFingerprint(jwt))
  assert.equal(deviceBindings.size, 1)
})

test('verification accepts the token on the bound device and rejects another device', async () => {
  const jwt = await boundJWT()

  const result = await jwtVerify(jwt, secret, { deviceBinding: deviceA })
  assert.equal(result.payload.dbf, deviceA)

  await assert.rejects(
    jwtVerify(jwt, secret, { deviceBinding: deviceB }),
    errorLike({
      code: 'ERR_JWT_DEVICE_BINDING_MISMATCH',
      message: 'unexpected "dbf" claim value',
    }),
  )
})

test('the mismatch error is an explicit, distinguishable JWTClaimValidationFailed', async () => {
  const jwt = await boundJWT()
  await assert.rejects(jwtVerify(jwt, secret, { deviceBinding: deviceB }), (error: unknown) => {
    assert.ok(error instanceof errors.JWTDeviceBindingMismatch)
    assert.ok(error instanceof errors.JWTClaimValidationFailed)
    assert.equal((error as errors.JWTDeviceBindingMismatch).claim, 'dbf')
    assert.equal((error as errors.JWTDeviceBindingMismatch).reason, 'mismatch')
    assert.equal((error as errors.JWTDeviceBindingMismatch).payload.dbf, deviceA)
    return true
  })
})

test('boundary: a missing binding value (no "dbf" claim) is explicitly rejected', async () => {
  const jwt = await new SignJWT().setProtectedHeader({ alg: 'HS256' }).sign(secret)
  assert.equal(decodeJwt(jwt).dbf, undefined)

  await assert.rejects(
    jwtVerify(jwt, secret, { deviceBinding: deviceA }),
    errorLike({
      code: 'ERR_JWT_CLAIM_VALIDATION_FAILED',
      message: 'missing required "dbf" claim',
    }),
  )
})

test('boundary: a token unregistered at issuance is rejected when binding is enforced', async () => {
  const registry = new DefaultDeviceBindingRegistry()
  const jwt = await boundJWT(deviceA, registry)

  // The default registry has no mapping for this token.
  assert.equal(deviceBindings.resolve(tokenFingerprint(jwt)), undefined)
  await assert.rejects(
    jwtVerify(jwt, secret, { deviceBinding: deviceA }),
    errorLike({
      code: 'ERR_JWT_CLAIM_VALIDATION_FAILED',
      message: 'no device binding is registered for this token',
    }),
  )

  const result = await jwtVerify(jwt, secret, {
    deviceBinding: deviceA,
    deviceBindingRegistry: registry,
  })
  assert.equal(result.payload.dbf, deviceA)
})

test('boundary: a tampered binding claim fails signature verification', async () => {
  const jwt = await boundJWT()
  const [header, encodedPayload, signature] = jwt.split('.')
  const payload = decodeJwt(jwt)
  payload.dbf = deviceB
  const tampered = [
    header,
    Buffer.from(JSON.stringify(payload)).toString('base64url'),
    signature,
  ].join('.')

  await assert.rejects(
    jwtVerify(tampered, secret, { deviceBinding: deviceA }),
    errorLike({ code: 'ERR_JWS_SIGNATURE_VERIFICATION_FAILED' }),
  )
})

test('boundary: assertDeviceBinding detects a registry mapping that disagrees with the claim', () => {
  const jwt =
    'header.' + Buffer.from(JSON.stringify({ dbf: deviceA })).toString('base64url') + '.sig'
  const registry = new DefaultDeviceBindingRegistry()
  registry.register({
    tokenFingerprint: tokenFingerprint(jwt),
    binding: deviceB,
  })

  assert.throws(
    () => assertDeviceBinding(jwt, { dbf: deviceA }, deviceA, registry),
    errorLike({ code: 'ERR_JWT_DEVICE_BINDING_MISMATCH' }),
  )
})

test('boundary: the same token cannot be reused from multiple devices', async () => {
  const jwt = await boundJWT()

  // First device succeeds; a copy presented by a second device is rejected every time.
  await jwtVerify(jwt, secret, { deviceBinding: deviceA })
  for (let attempt = 0; attempt < 3; attempt++) {
    await assert.rejects(
      jwtVerify(jwt, secret, { deviceBinding: deviceB }),
      errorLike({ code: 'ERR_JWT_DEVICE_BINDING_MISMATCH' }),
    )
  }
})

test('boundary: overlong and malformed binding values are rejected at issuance', () => {
  const tooLong = 'x'.repeat(MAX_DEVICE_BINDING_LENGTH + 1)
  assert.throws(
    () => new SignJWT().setProtectedHeader({ alg: 'HS256' }).setDeviceBinding(tooLong),
    errorLike({
      name: 'TypeError',
      message: `"dbf" claim must not be longer than ${MAX_DEVICE_BINDING_LENGTH} characters`,
    }),
  )

  for (const invalid of ['', 42, null, undefined, {}] as unknown[]) {
    assert.throws(
      () => new SignJWT().setProtectedHeader({ alg: 'HS256' }).setDeviceBinding(invalid as string),
      TypeError,
    )
  }

  // The maximum length itself is accepted.
  assert.doesNotThrow(() =>
    new SignJWT()
      .setProtectedHeader({ alg: 'HS256' })
      .setDeviceBinding('x'.repeat(MAX_DEVICE_BINDING_LENGTH)),
  )
})

test('the binding value is write-once and cannot be supplied via the constructor', async () => {
  const builder = new SignJWT().setProtectedHeader({ alg: 'HS256' })
  builder.setDeviceBinding(deviceA)
  assert.throws(
    () => builder.setDeviceBinding(deviceB),
    errorLike({ name: 'TypeError', message: 'setDeviceBinding can only be called once' }),
  )

  assert.throws(
    () => new SignJWT({ dbf: deviceA }).setProtectedHeader({ alg: 'HS256' }),
    errorLike({
      name: 'TypeError',
      message: '"dbf" claim can only be set via setDeviceBinding()',
    }),
  )

  // Re-registering the exact same mapping (e.g. a replayed issuance) stays idempotent.
  const jwt = await boundJWT()
  assert.doesNotThrow(() =>
    deviceBindings.register({
      tokenFingerprint: tokenFingerprint(jwt),
      binding: deviceA,
      issuer,
    }),
  )
  assert.throws(
    () =>
      deviceBindings.register({
        tokenFingerprint: tokenFingerprint(jwt),
        binding: deviceB,
        issuer,
      }),
    errorLike({
      code: 'ERR_JWT_DEVICE_BINDING_MISMATCH',
      message: 'a device binding is already registered for this token',
    }),
  )
})

test('JWE tokens carry and enforce the same device binding', async () => {
  const jweSecret = await generateSecret('A256GCM')
  const jwt = await new EncryptJWT()
    .setProtectedHeader({ alg: 'dir', enc: 'A256GCM' })
    .setIssuer(issuer)
    .setDeviceBinding(deviceA)
    .encrypt(jweSecret)

  const result = await jwtDecrypt(jwt, jweSecret, { deviceBinding: deviceA })
  assert.equal(result.payload.dbf, deviceA)
  await assert.rejects(
    jwtDecrypt(jwt, jweSecret, { deviceBinding: deviceB }),
    errorLike({ code: 'ERR_JWT_DEVICE_BINDING_MISMATCH' }),
  )
})

test('issuer mismatch between the registry mapping and the token is rejected', async () => {
  const jwt = await boundJWT()
  const registry = new DefaultDeviceBindingRegistry()
  registry.register({
    tokenFingerprint: tokenFingerprint(jwt),
    binding: deviceA,
    issuer: 'urn:example:other-issuer',
  })

  await assert.rejects(
    jwtVerify(jwt, secret, {
      deviceBinding: deviceA,
      deviceBindingRegistry: registry,
    }),
    errorLike({
      code: 'ERR_JWT_DEVICE_BINDING_MISMATCH',
      message: 'device binding issuer does not match the "iss" claim',
    }),
  )
})

test('tokens without a binding remain fully backward compatible', async () => {
  const jwt = await new SignJWT()
    .setProtectedHeader({ alg: 'HS256' })
    .setIssuer(issuer)
    .sign(secret)

  // No deviceBinding option: no registry interaction, identical behavior to before the feature.
  const result = await jwtVerify(jwt, secret, { issuer })
  assert.equal(result.payload.iss, issuer)
  assert.equal(deviceBindings.size, 0)
})

test('performance: 10,000 binding checks complete within 100 ms', async () => {
  const jwt = await boundJWT()
  const payload = decodeJwt(jwt)

  // Warm up JIT and map lookups before measuring.
  for (let i = 0; i < 1000; i++) {
    assertDeviceBinding(jwt, payload, deviceA, deviceBindings)
  }

  const start = performance.now()
  for (let i = 0; i < 10_000; i++) {
    assertDeviceBinding(jwt, payload, deviceA, deviceBindings)
  }
  const elapsed = performance.now() - start
  assert.ok(elapsed <= 100, `10,000 binding checks took ${elapsed.toFixed(2)} ms (limit 100 ms)`)
})
