// @scope.file fluux.core_bridge.adapter.admin_xml
// @hash sha256:88e0ba2f39cf2f2b
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// Pure-TypeScript XEP-0050 / XEP-0133 / XEP-0004 / XEP-0059 / XEP-0045 / XEP-0153 XML builders and DOM parsers used by `CoreBridgeClientAdapter` over `CoreCommand::SendRawIq`.

import type {
  AdminCommand,
  AdminCommandCategory,
  AdminNote,
  AdminSession,
  AdminSessionStatus,
  DataForm,
  DataFormField,
  DataFormFieldOption,
  DataFormFieldType,
  DataFormType,
  PageInfo,
  PageRequest,
} from '@fluux/sdk'

export const NS_COMMANDS = 'http://jabber.org/protocol/commands'
export const NS_ADMIN = 'http://jabber.org/protocol/admin'
export const NS_DATA_FORMS = 'jabber:x:data'
export const NS_DISCO_ITEMS = 'http://jabber.org/protocol/disco#items'
export const NS_DISCO_INFO = 'http://jabber.org/protocol/disco#info'
export const NS_RSM = 'http://jabber.org/protocol/rsm'
export const NS_LAST = 'jabber:iq:last'
export const NS_VERSION = 'jabber:iq:version'
export const NS_MUC_OWNER = 'http://jabber.org/protocol/muc#owner'
export const NS_VCARD_TEMP = 'vcard-temp'

// Exact parity with `packages/fluux-sdk/src/core/config.ts` `HIDDEN_ADMIN_COMMANDS`.
// Crucially, do NOT hide `get-registered-users-list`, `get-online-users-list`,
// `get-online-users-num`, or `get-registered-users-num` because `useAdmin.ts` checks
// `hasCommand(...)` against `adminStore.commands` to enable the Users directory & online dots!
const HIDDEN_ADMIN_COMMANDS = new Set([
  'change-user-password',
  'change_password',
  'check_account',
  'create_rooms_file',
  'destroy_rooms_file',
  'muc_online_rooms',
  'muc_online_rooms_count',
])

export function escapeXmlAttr(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;')
}

export function escapeXmlText(value: string): string {
  return value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
}

export function parseXmlElement(rawXml: string): Element | null {
  if (!rawXml || typeof DOMParser === 'undefined') return null
  try {
    const doc = new DOMParser().parseFromString(rawXml, 'text/xml')
    if (doc.getElementsByTagName('parsererror').length > 0) return null
    return doc.documentElement
  } catch {
    return null
  }
}

export function directChildrenByName(parent: Element | null, localName: string, ns?: string): Element[] {
  if (!parent) return []
  const out: Element[] = []
  for (let i = 0; i < parent.childNodes.length; i += 1) {
    const node = parent.childNodes[i]
    if (node.nodeType !== 1) continue
    const el = node as Element
    const name = el.localName || el.nodeName.replace(/^[^:]+:/, '')
    if (name !== localName) continue
    if (ns && el.namespaceURI && el.namespaceURI !== ns) continue
    out.push(el)
  }
  return out
}

export function firstDirectChild(parent: Element | null, localName: string, ns?: string): Element | null {
  return directChildrenByName(parent, localName, ns)[0] ?? null
}

export function extractCommandName(node: string): string {
  if (node.startsWith('api-commands/')) {
    return node.slice('api-commands/'.length)
  }
  const idx = node.lastIndexOf('#')
  return idx >= 0 ? node.slice(idx + 1) : node
}

export function categorizeAdminCommand(commandName: string): AdminCommandCategory {
  const userCmds = new Set([
    'add-user',
    'delete-user',
    'disable-user',
    'reenable-user',
    'end-user-session',
    'change-user-password',
    'get-user-roster',
    'get-user-lastlogin',
    'user-stats',
    'get-user-statistics',
    'ban_account',
    'unban_account',
    'registered_users',
    'register',
    'unregister',
    'get-registered-users-list',
    'get-online-users-list',
    'connected_users',
    'connected_users_number',
    'connected_users_info',
    'user_resources',
    'user_sessions_info',
    'kick_user',
    'check_account',
    'check_password',
    'check_password_hash',
    'set_nickname',
  ])
  if (userCmds.has(commandName)) return 'user'

  const statsCmds = new Set([
    'get-online-users-num',
    'get-registered-users-num',
    'num-active-users',
    'server-stats',
    'stats',
    'status',
    'status_list',
    'status_num',
    'get-server-stats',
    'online-users',
    'registered-users-num',
    'uptime',
    'incoming_s2s_number',
    'outgoing_s2s_number',
    'list_cluster',
    'connected_users_vhost',
  ])
  if (statsCmds.has(commandName)) return 'stats'

  const announceCmds = new Set([
    'announce',
    'set-motd',
    'edit-motd',
    'delete-motd',
    'set-welcome',
    'delete-welcome',
    'send_message',
    'send_stanza',
    'send_stanza_c2s',
    'send_direct_invitation',
    'send_broadcast_message',
  ])
  if (announceCmds.has(commandName)) return 'announcement'

  return 'other'
}

export function parseDataFormElement(formEl: Element): DataForm {
  const rawType = (formEl.getAttribute('type') ?? 'form') as DataFormType
  const titleEl = firstDirectChild(formEl, 'title')
  const title = titleEl?.textContent?.trim() || undefined
  const instructionEls = directChildrenByName(formEl, 'instructions')
  const instructions = instructionEls
    .map(el => el.textContent?.trim() ?? '')
    .filter(s => s.length > 0)

  const fields: DataFormField[] = []
  for (const fieldEl of directChildrenByName(formEl, 'field')) {
    const fieldVar = fieldEl.getAttribute('var') ?? ''
    const fieldType = (fieldEl.getAttribute('type') ?? 'text-single') as DataFormFieldType
    const label = fieldEl.getAttribute('label') ?? undefined
    const desc = firstDirectChild(fieldEl, 'desc')?.textContent?.trim() || undefined
    const required = firstDirectChild(fieldEl, 'required') !== null

    const rawValues = directChildrenByName(fieldEl, 'value').map(v => v.textContent ?? '')
    const isMulti =
      fieldType === 'list-multi' || fieldType === 'text-multi' || fieldType === 'jid-multi'
    const value: string | string[] | undefined =
      rawValues.length === 0 ? undefined : isMulti || rawValues.length > 1 ? rawValues : rawValues[0]

    const optionEls = directChildrenByName(fieldEl, 'option')
    const options: DataFormFieldOption[] | undefined =
      optionEls.length > 0
        ? optionEls.map(opt => {
            const optVal = firstDirectChild(opt, 'value')?.textContent ?? ''
            return {
              label: opt.getAttribute('label') ?? optVal,
              value: optVal,
            }
          })
        : undefined

    fields.push({
      var: fieldVar,
      type: fieldType,
      ...(label !== undefined ? { label } : {}),
      ...(value !== undefined ? { value } : {}),
      ...(options ? { options } : {}),
      ...(required ? { required: true } : {}),
      ...(desc ? { desc } : {}),
    })
  }

  return {
    type: rawType,
    ...(title ? { title } : {}),
    ...(instructions.length > 0 ? { instructions } : {}),
    fields,
  }
}

export function getDataFormFieldValue(form: DataForm, varName: string): string | undefined {
  const field = form.fields.find(f => f.var === varName)
  if (!field || field.value === undefined) return undefined
  return Array.isArray(field.value) ? field.value[0] : field.value
}

export function getDataFormFieldValues(form: DataForm, varName: string): string[] {
  const field = form.fields.find(f => f.var === varName)
  if (!field || field.value === undefined) return []
  return Array.isArray(field.value) ? field.value : [field.value]
}

export function parseRsmElement(setEl: Element | null): PageInfo {
  if (!setEl) return {}
  const firstEl = firstDirectChild(setEl, 'first')
  const lastEl = firstDirectChild(setEl, 'last')
  const countEl = firstDirectChild(setEl, 'count')
  const first = firstEl?.textContent?.trim() || undefined
  const last = lastEl?.textContent?.trim() || undefined
  const countRaw = countEl?.textContent?.trim()
  const count = countRaw !== undefined ? parseInt(countRaw, 10) : NaN
  const firstIndexRaw = firstEl?.getAttribute('index')
  const firstIndex = firstIndexRaw != null ? parseInt(firstIndexRaw, 10) : NaN
  return {
    ...(first ? { first } : {}),
    ...(last ? { last } : {}),
    ...(Number.isFinite(count) ? { count } : {}),
    ...(Number.isFinite(firstIndex) ? { firstIndex } : {}),
  }
}

export function buildRsmXml(page?: PageRequest): string {
  if (!page) return ''
  const parts: string[] = []
  if (typeof page.max === 'number') parts.push(`<max>${Math.max(0, Math.floor(page.max))}</max>`)
  if (page.after !== undefined) parts.push(`<after>${escapeXmlText(page.after)}</after>`)
  if (page.before !== undefined) parts.push(`<before>${escapeXmlText(page.before)}</before>`)
  if (typeof page.index === 'number') parts.push(`<index>${Math.max(0, Math.floor(page.index))}</index>`)
  if (parts.length === 0) return ''
  return `<set xmlns="${NS_RSM}">${parts.join('')}</set>`
}

export function buildDataFormSubmitXml(
  formData?: Record<string, string | string[] | boolean | number | null | undefined>,
): string {
  if (!formData) return `<x xmlns="${NS_DATA_FORMS}" type="submit"/>`
  const fields: string[] = []
  for (const [varName, rawVal] of Object.entries(formData)) {
    if (rawVal === undefined || rawVal === null) continue
    const values = Array.isArray(rawVal)
      ? rawVal.map(v => String(v))
      : typeof rawVal === 'boolean'
        ? [rawVal ? '1' : '0']
        : [String(rawVal)]
    const valXml = values.map(v => `<value>${escapeXmlText(v)}</value>`).join('')
    fields.push(`<field var="${escapeXmlAttr(varName)}">${valXml}</field>`)
  }
  return `<x xmlns="${NS_DATA_FORMS}" type="submit">${fields.join('')}</x>`
}

export function extractAdminCommandsFromDiscoXml(replyXml: string): {
  isAdmin: boolean
  commands: AdminCommand[]
  allNodes: Set<string>
} {
  const root = parseXmlElement(replyXml)
  const query = firstDirectChild(root, 'query', NS_DISCO_ITEMS) ?? firstDirectChild(root, 'query')
  const items = directChildrenByName(query, 'item')
  const commands: AdminCommand[] = []
  const allNodes = new Set<string>()
  let isAdmin = false

  for (const item of items) {
    const node = item.getAttribute('node') ?? ''
    if (!node.startsWith(`${NS_ADMIN}#`) && !node.startsWith('api-commands/')) continue
    allNodes.add(node)
    if (node.startsWith(`${NS_ADMIN}#`)) {
      isAdmin = true
    }
    const commandName = extractCommandName(node)
    if (HIDDEN_ADMIN_COMMANDS.has(commandName)) continue
    const name = item.getAttribute('name') || commandName
    commands.push({
      node,
      name,
      category: categorizeAdminCommand(commandName),
    })
  }
  return { isAdmin, commands, allNodes }
}

export function parseAdminCommandResponseXml(
  replyXml: string,
  node: string,
  fallbackSessionId?: string,
): { session: AdminSession; pagination: PageInfo } | null {
  const root = parseXmlElement(replyXml)
  const command = firstDirectChild(root, 'command', NS_COMMANDS) ?? firstDirectChild(root, 'command')
  if (!command) return null

  const session: AdminSession = {
    sessionId: command.getAttribute('sessionid') || fallbackSessionId || '',
    node,
    status: (command.getAttribute('status') as AdminSessionStatus) || 'executing',
    actions: [],
  }

  const actionsEl = firstDirectChild(command, 'actions')
  if (actionsEl) {
    const names: string[] = []
    for (let i = 0; i < actionsEl.childNodes.length; i += 1) {
      const child = actionsEl.childNodes[i]
      if (child.nodeType === 1) {
        const el = child as Element
        names.push(el.localName || el.nodeName)
      }
    }
    session.actions = names
  }

  const noteEl = firstDirectChild(command, 'note')
  if (noteEl) {
    session.note = {
      type: (noteEl.getAttribute('type') as AdminNote['type']) || 'info',
      text: noteEl.textContent?.trim() || '',
    }
  }

  const formEl = firstDirectChild(command, 'x', NS_DATA_FORMS) ?? firstDirectChild(command, 'x')
  if (formEl) {
    session.form = parseDataFormElement(formEl)
  }

  const setEl = firstDirectChild(command, 'set', NS_RSM) ?? firstDirectChild(command, 'set')
  const pagination = parseRsmElement(setEl)
  return { session, pagination }
}

export function parseAdminLastLoginTimestamp(raw: string): number | null {
  const trimmed = raw.trim()
  if (!trimmed) return null
  // Handle "YYYY-MM-DD HH:MM:SS[.fff]" (UTC) commonly returned by Prosody/ejabberd
  // BEFORE `Date.parse`, because V8 parses bare space-separated timestamps as local time.
  const bareUtcMatch = trimmed.match(/^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}(?:\.\d+)?)$/)
  if (bareUtcMatch) {
    const parsedUtc = Date.parse(`${bareUtcMatch[1]}T${bareUtcMatch[2]}Z`)
    return Number.isFinite(parsedUtc) ? parsedUtc : null
  }
  const direct = Date.parse(trimmed)
  return Number.isFinite(direct) ? direct : null
}
