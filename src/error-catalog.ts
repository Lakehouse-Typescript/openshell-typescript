import { SdkError } from '@ai-openshell/sdk'

export {
  SdkError,
  errorCode,
  type SdkErrorCode,
  type ErrorInfo,
  type FieldViolation,
} from '@ai-openshell/sdk'

/** Match SdkError and optionally narrow its code. */
export function isSdkError<Value extends SdkError['code']>(
  error: unknown,
  code: Value,
  ...others: Value[]
): error is SdkError & { readonly code: Value }
export function isSdkError(error: unknown, ...codes: SdkError['code'][]): error is SdkError
export function isSdkError(error: unknown, ...codes: SdkError['code'][]): error is SdkError {
  return error instanceof SdkError && (codes.length === 0 || codes.includes(error.code))
}
