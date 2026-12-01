let foreground: string | null | undefined

export function getSecurityAccount(): string | null | undefined {
  return foreground
}

export function setSecurityAccount(jid: string | null | undefined): void {
  foreground = jid
}
