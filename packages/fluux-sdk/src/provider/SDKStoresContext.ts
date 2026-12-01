import { createContext, useContext } from 'react'
import { defaultStores, type SDKStores } from '../stores/sdkStores'

export const SDKStoresContext = createContext<SDKStores>(defaultStores)

export const useSDKStores = () => useContext(SDKStoresContext)
