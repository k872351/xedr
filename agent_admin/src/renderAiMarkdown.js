/** Escape-first markdown → limited HTML for v-html report panes (SEC-08). */
export function renderAiMarkdown(src) {
  const raw = String(src || '')
  if (!raw.trim()) return '<p class="muted">暂无正文</p>'
  const esc = raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
  const lines = esc.split(/\r?\n/)
  const html = []
  let inUl = false
  const closeUl = () => { if (inUl) { html.push('</ul>'); inUl = false } }
  for (const line of lines) {
    const h = /^(#{1,3})\s+(.+)$/.exec(line)
    if (h) {
      closeUl()
      const lv = h[1].length
      html.push(`<h${lv}>${h[2]}</h${lv}>`)
      continue
    }
    if (/^\s*[-*]\s+/.test(line)) {
      if (!inUl) { html.push('<ul>'); inUl = true }
      html.push(`<li>${line.replace(/^\s*[-*]\s+/, '')}</li>`)
      continue
    }
    closeUl()
    if (!line.trim()) {
      html.push('')
      continue
    }
    const inline = line
      .replace(/`([^`]+)`/g, '<code>$1</code>')
      .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    html.push(`<p>${inline}</p>`)
  }
  closeUl()
  return html.join('\n').replace(
    /(<li>)(.*?)(<\/li>)/g,
    (_, a, b, c) => a + b.replace(/`([^`]+)`/g, '<code>$1</code>').replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>') + c,
  )
}