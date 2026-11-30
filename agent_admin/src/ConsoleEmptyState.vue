<template>
  <div class="console-empty" :data-kind="kind">
    <span class="console-empty-mark" aria-hidden="true">{{ mark }}</span>
    <strong>{{ title }}</strong>
    <p v-if="description">{{ description }}</p>
    <slot />
  </div>
</template>

<script setup>
import { computed } from 'vue'
const props = defineProps({
  kind: { type: String, default: 'empty' }, // empty | error | unsupported | loading
  title: { type: String, required: true },
  description: { type: String, default: '' },
})
const mark = computed(() => ({
  empty: '—',
  error: '!',
  unsupported: '○',
  loading: '…',
}[props.kind] || '—'))
</script>

<style scoped>
.console-empty { border: 1px dashed var(--line); border-radius: var(--radius); background: var(--bg-elevated); }
.console-empty[data-kind="error"] .console-empty-mark { border-color: color-mix(in srgb, var(--danger) 35%, var(--line)); color: var(--danger); }
.console-empty[data-kind="loading"] .console-empty-mark { font-size: 20px; letter-spacing: 2px; }
</style>
