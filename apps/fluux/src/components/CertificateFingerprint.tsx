// @scope.file app.components.certificate_fingerprint
// @hash sha256:26a93e9c1d066c81
// @ref default app.utils.certificate_trust sha256:d95bc52b32b61966
// Render a SHA-256 fingerprint isolated left-to-right in readable 8-byte groups using `<wbr>` line-break opportunities so copied values paste cleanly without zero-width characters.

import { Fragment } from 'react'
import { formatFingerprint } from '@/utils/certificateTrust'

/**
 * A fingerprint that wraps between groups of eight bytes, or between any two bytes where a line is
 * narrower than a group. `<wbr>` and not a zero-width space: the copied value must paste into the
 * trust field, which accepts only digits, colons and spaces. Isolated left to right, as a
 * right-to-left page would otherwise lay the group boxes out in reverse byte order.
 */
export function CertificateFingerprint({ value }: { value: string }) {
  return (
    <bdi dir="ltr">
      {formatFingerprint(value).split(' ').map((group, index) => (
        <Fragment key={index}>
          {index > 0 && ' '}
          <span className="inline-block">
            {group.match(/[^:]+:?/g)?.map((byte, position) => <Fragment key={position}>{byte}<wbr /></Fragment>)}
          </span>
        </Fragment>
      ))}
    </bdi>
  )
}
