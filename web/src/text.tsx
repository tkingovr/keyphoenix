/** Characters that cannot be seen or that turn the text around them. internal/safetext has the same set. */
const hidden = /([\p{Cc}\p{Cf}\p{Co}\p{Z}\p{Default_Ignorable_Code_Point}\u2800])/u

const isHidden = (s: string) => s !== ' ' && hidden.test(s)

const code = (s: string) => `U+${s.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}`

/**
 * Text from a provider. Anyone who can register an application chooses its
 * name, so hidden characters are shown by their codes, and the direction of
 * the text cannot spread to what stands beside it.
 */
export function Foreign({ children }: { children: string }) {
  return <bdi>{children.split(hidden).map((part, i) => (isHidden(part) ? <span key={i} className="hidden-char" title="A character that cannot be seen">{code(part)}</span> : part))}</bdi>
}

export function Unknown({ children = 'Unknown' }: { children?: string }) {
  return <span className="unknown">{children}</span>
}
