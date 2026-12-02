// @scope.file app.components.conversation.row_layout_context
// @hash sha256:6bdda48f49761ac9
// React context distributing an optional per-row layout notification callback from the enclosing timeline container. Lets previews and virtualized lists opt out of row layout callbacks cleanly without passing feature flags through message rows.

import { createContext } from 'react'

// Containment gives each row its own timeline's layout owner; previews and
// virtualized lists opt out here rather than making callers read feature flags.
export const RowLayoutContext = createContext<(() => void) | undefined>(undefined)
