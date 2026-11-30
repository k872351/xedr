/** AG-04 / AG-01：采集健康评分与清单完整度展示文案（与 Agent 侧状态契约对齐）。 */

export function pickCaptureHealth(health) {
  const h = health || {}
  return h.capture_health || h.sensors?.capture_health || null
}

export function scoreLevelLabel(level) {
  const map = { good: '良好', fair: '一般', poor: '较差', unsupported: '当前平台不评分' }
  return map[String(level || '').toLowerCase()] || (level || '未知')
}

export function inventoryStatusLabel(row) {
  if (!row || typeof row !== 'object') return '—'
  if (row.possible_truncation) return '可能截断，保留上次清单'
  const c = String(row.completeness || row.status || '').toLowerCase()
  const map = {
    complete: '完整',
    partial: '部分',
    failed: '失败',
    unknown: '未知',
    skipped: '已跳过',
    possible_truncation: '可能截断，保留上次清单',
  }
  return map[c] || row.status || '—'
}
