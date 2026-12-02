// @scope.file app.components.settings_components.omemo_settings
// @hash sha256:825887144098e45c
// Host the Settings > Encryption > OMEMO subpage, currently wrapping `OmemoDevicesSection` as the container for upcoming OMEMO controls.
import { OmemoDevicesSection } from './OmemoDevicesSection'

/** Settings > Encryption > OMEMO. Today the account's device list; the 0.20 OMEMO controls build on this screen. */
export function OmemoSettings() {
  return (
    <section className="w-full">
      <OmemoDevicesSection />
    </section>
  )
}
