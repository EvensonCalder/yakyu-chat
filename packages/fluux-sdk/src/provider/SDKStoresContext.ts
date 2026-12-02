// @scope.file sdk.provider.sdkstores_context
// @hash sha256:a2581767bce72f3d
// Provide the React context binding hooks to an account's isolated SDKStores bundle, defaulting to the process-wide defaultStores when no explicit multi-account provider overrides it.

import { createContext, useContext } from 'react'
import { defaultStores, type SDKStores } from '../stores/sdkStores'

export const SDKStoresContext = createContext<SDKStores>(defaultStores)

export const useSDKStores = () => useContext(SDKStoresContext)
