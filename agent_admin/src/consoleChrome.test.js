import assert from 'node:assert/strict'
import test from 'node:test'
import { safeRailIcon } from './safeRailIcon.js'

test('safeRailIcon allows plain svg and rejects script/handlers', () => {
  assert.equal(safeRailIcon('<svg viewBox="0 0 8 8"><circle cx="4" cy="4" r="3"/></svg>').startsWith('<svg'), true)
  assert.equal(safeRailIcon('<svg onclick="alert(1)"></svg>'), '')
  assert.equal(safeRailIcon('<script>x</script>'), '')
  assert.equal(safeRailIcon('javascript:alert(1)'), '')
  assert.equal(safeRailIcon(''), '')
})

test('status tone mapping covers online/offline/warn/error aliases', async () => {
  const { statusToneClass } = await import('./consoleStatusTone.js')
  assert.equal(statusToneClass('online'), 'status-online')
  assert.equal(statusToneClass('offline'), 'status-offline')
  assert.equal(statusToneClass('error'), 'status-error')
  assert.equal(statusToneClass('warn'), 'status-warn')
  assert.equal(statusToneClass('on'), 'status-online')
})
