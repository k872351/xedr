/** Status pill tone class for ConsoleStatusTag (shared with template-only SSR tests). */
export function statusToneClass(status) {
  const s = String(status || '').toLowerCase()
  if (s === 'online' || s === 'on' || s === 'success' || s === 'enabled' || s === 'ok') return 'status-online'
  if (s === 'error' || s === 'failed' || s === 'danger' || s === 'critical') return 'status-error'
  if (s === 'warn' || s === 'warning' || s === 'abnormal' || s === 'outdated' || s === 'pending' || s === 'review') return 'status-warn'
  return 'status-offline'
}