/** Agent 规则分类 / 过滤纯函数（从 App.vue 抽出）。 */

/** 新增规则表单置顶的常用分类（modules）。 */
export const RULE_PRIMARY_MODULES = ['process', 'network', 'task', 'service', 'startup', 'file']

export function isAbfileRule(r) {
  return !!(r && (r.abfile === true || String(r.category || '').toLowerCase() === 'abfile'))
}

export function isAbprocRule(r) {
  return !!(r && (r.abproc === true || String(r.category || '').toLowerCase() === 'abproc'))
}

export function isAbnetRule(r) {
  return !!(r && (r.abnet === true || String(r.category || '').toLowerCase() === 'abnet'))
}

/** 有独立 Tab 的专项规则（异常文件/进程/外联），不混入检出规则列表。 */
export function isSpecialTabRule(r) {
  return isAbfileRule(r) || isAbprocRule(r) || isAbnetRule(r)
}

export function isEvmDisplayRule(r) {
  return String(r?.rule_channel || '').toLowerCase() === 'evm' || /\.(evm|fim)$/i.test(String(r?.id || ''))
}

export function isLinuxRule(r) {
  if (!r) return false
  const id = String(r.id || '').toLowerCase()
  const note = String(r.note || '').toLowerCase()
  const platform = String(r.platform || r.os || '').trim().toLowerCase()
  if (platform === 'linux') return true
  if (platform === 'windows' || platform === 'macos') return false
  return /(?:^|[-_.])linux(?:$|[-_.])/.test(id) || /elastic(?: evm)?:\s*linux\//.test(note)
}

export function isLinuxEvmRule(r) {
  return isLinuxRule(r) && isEvmDisplayRule(r)
}

export function isElasticRule(r) {
  if (!r) return false
  if (r.source === 'elastic') return true
  const id = String(r.id || '')
  if (id.startsWith('elastic-') || id.startsWith('sigma-')) return true
  if (r.elastic_rule_id || r.sigma_id) return true
  const note = String(r.note || '')
  return note.startsWith('Elastic:') || note.startsWith('Elastic EVM') || note.startsWith('Sigma Windows')
}

export function linuxRuleCountsOf(agentRules) {
  const rules = (agentRules || []).filter(isLinuxRule)
  const evm = rules.filter((r) => isLinuxEvmRule(r)).length
  return { total: rules.length, evm, agent: rules.length - evm }
}

/** 检出规则筛选芯片数量（与 filterAgentRules 口径一致，不含专项 Tab 规则）。 */
export function rulesFilterCountsOf(agentRules) {
  const all = (agentRules || []).filter((r) => !isSpecialTabRule(r))
  let sensor = 0
  let windows = 0
  let linux = 0
  let elastic = 0
  for (const r of all) {
    const sens = !!(r.builtin || r.source === 'sensor')
    const lin = isLinuxRule(r)
    if (sens) sensor += 1
    else if (!lin) windows += 1
    if (lin) linux += 1
    if (isElasticRule(r)) elastic += 1
  }
  return { all: all.length, sensor, windows, linux, elastic }
}

export function ruleHasModule(r, moduleKey) {
  const key = String(moduleKey || '').trim().toLowerCase()
  if (!key || key === 'all') return true
  const mods = r?.modules
  if (!Array.isArray(mods) || !mods.length) return false
  return mods.some((m) => String(m || '').toLowerCase() === key)
}

/**
 * @param {unknown[]} agentRules
 * @param {string} rulesFilter all | sensor | windows | linux | elastic
 * @param {string} [moduleFilter] all | process | network | task | service | file | …
 */
export function filterAgentRules(agentRules, rulesFilter, moduleFilter = 'all') {
  // 异常文件/进程/外联规则有独立 Tab，不混入检出规则列表
  let all = (agentRules || []).filter((r) => !isSpecialTabRule(r))
  if (rulesFilter === 'linux') all = all.filter((r) => isLinuxRule(r))
  else if (rulesFilter === 'sensor') all = all.filter((r) => r.builtin || r.source === 'sensor')
  else if (rulesFilter === 'windows') all = all.filter((r) => !isLinuxRule(r) && !(r.builtin || r.source === 'sensor'))
  else if (rulesFilter === 'elastic') all = all.filter((r) => isElasticRule(r))
  if (moduleFilter && moduleFilter !== 'all') {
    all = all.filter((r) => ruleHasModule(r, moduleFilter))
  }
  return all
}

export function groupAgentRules(filteredRows) {
  return [
    { key: 'general', label: 'Windows / 通用规则', rows: filteredRows.filter((r) => !isLinuxRule(r)) },
    { key: 'linux', label: 'Linux 规则', rows: filteredRows.filter(isLinuxRule) },
  ].filter((group) => group.rows.length)
}

export function filterSettingsRules(ruleStatsItems, settingsRulesFilter) {
  const all = ruleStatsItems || []
  if (settingsRulesFilter === 'linux') return all.filter(isLinuxRule)
  if (settingsRulesFilter === 'sensor') return all.filter((r) => r.builtin || r.source === 'sensor')
  if (settingsRulesFilter === 'windows') return all.filter((r) => !isLinuxRule(r) && !(r.builtin || r.source === 'sensor'))
  return all
}

export function ruleBulkTargets(rows) {
  const snapshotIds = []
  const evmIds = []
  for (const rule of rows || []) {
    if (!rule?.id) continue
    const ids = isElasticRule(rule) && isEvmDisplayRule(rule) ? evmIds : snapshotIds
    ids.push(rule.id)
  }
  return { snapshotIds, evmIds }
}
