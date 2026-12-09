// @scope.file app.anomaly.anomaly_installer
// @hash sha256:a00a759c2a69f611
// @ref default app.anomaly.install sha256:ecb76b5aafa4c386
// @ref default sdk.provider.xmppprovider sha256:f2a95463cbf09024
// React wrapper mounted inside `XMPPProvider` that attaches the anomaly runtime to the provider's XMPP client before rendering children. Defers child mounting until `install(client)` completes so protocol traffic detectors observe client activity from the start.
/**
 * Mounts the anomaly runtime inside `XMPPProvider`, so the detectors that read
 * protocol traffic can reach the client. Children mount only after attachment.
 *
 * It lives inside the provider rather than in `main.tsx` because at that level
 * there is no client — `XMPPProvider` constructs it internally.
 *
 * @module Anomaly/Installer
 */
import { useEffect, useState, type ReactNode } from 'react'
import { useXMPPContext } from '@fluux/sdk'
import { install } from './install'

export interface AnomalyInstallerProps {
  children: ReactNode
}

export default function AnomalyInstaller({ children }: AnomalyInstallerProps): ReactNode {
  const { client } = useXMPPContext()
  const [attachedClient, setAttachedClient] = useState<typeof client | null>(null)

  useEffect(() => {
    const cleanup = install(client)
    setAttachedClient(client)
    return cleanup
  }, [client])

  return attachedClient === client ? children : null
}
