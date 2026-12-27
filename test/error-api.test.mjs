import assert from 'node:assert/strict'
import { test } from 'node:test'
import { SdkError } from 'openshell-typescript'
import { SdkError as CatalogError } from 'openshell-typescript/errors'

test('the error entry point preserves SdkError identity', () => {
  assert.equal(CatalogError, SdkError)
})
