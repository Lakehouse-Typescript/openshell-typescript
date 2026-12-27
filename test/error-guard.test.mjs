import assert from 'node:assert/strict'
import { test } from 'node:test'
import { SdkError, isSdkError } from 'openshell-typescript/errors'
import { isSdkError as fromRoot } from 'openshell-typescript'

test('isSdkError matches the public class and code', () => {
  assert.equal(fromRoot, isSdkError)
  const error = new SdkError('not_found', 'Missing resource')
  assert.ok(isSdkError(error))
  assert.ok(isSdkError(error, 'not_found'))
  assert.ok(isSdkError(error, 'different', 'not_found'))
  assert.equal(isSdkError(error, 'different'), false)
  assert.equal(isSdkError({ code: 'not_found' }), false)
  assert.equal(isSdkError(null), false)
})
