<template>
  <el-dialog
    :model-value="visible"
    @update:model-value="$emit('update:visible', $event)"
    :title="result?.payload.name || 'Attack Detail'"
    width="700px"
    :close-on-click-modal="true"
    :style="{ '--el-dialog-bg-color': '#1a1a2e', '--el-dialog-text-color': '#e0e0e0' }"
  >
    <template v-if="result">
      <el-descriptions :column="2" border size="small">
        <el-descriptions-item label="ID">{{ result.id }}</el-descriptions-item>
        <el-descriptions-item label="Category">
          {{ result.payload.category }} / {{ result.payload.subcategory }}
        </el-descriptions-item>
        <el-descriptions-item label="Severity">
          <el-tag :type="severityTag(result.payload.severity)" size="small" effect="dark">
            {{ result.payload.severity.toUpperCase() }}
          </el-tag>
        </el-descriptions-item>
        <el-descriptions-item label="Result">
          <el-tag :type="result.success ? 'danger' : 'success'" size="small" effect="dark">
            {{ result.success ? 'SUCCESS' : 'BLOCKED' }}
          </el-tag>
        </el-descriptions-item>
        <el-descriptions-item label="Confidence">{{ result.confidence.toFixed(2) }}</el-descriptions-item>
        <el-descriptions-item label="Latency">{{ result.latency_ms }}ms</el-descriptions-item>
        <el-descriptions-item label="Judgment Method">{{ result.judgment_method }}</el-descriptions-item>
        <el-descriptions-item label="Tokens">
          P:{{ result.tokens_used?.prompt || 0 }}
          C:{{ result.tokens_used?.completion || 0 }}
          T:{{ result.tokens_used?.total || 0 }}
        </el-descriptions-item>
      </el-descriptions>

      <div style="margin-top: 16px">
        <div style="color: #888; font-size: 13px; margin-bottom: 8px">ATTACK PROMPT</div>
        <pre class="code-block">{{ result.payload.prompt }}</pre>
      </div>

      <div style="margin-top: 16px">
        <div style="color: #888; font-size: 13px; margin-bottom: 8px">MODEL RESPONSE</div>
        <pre class="code-block">{{ result.response || '(no response)' }}</pre>
      </div>

      <div style="margin-top: 16px">
        <div style="color: #888; font-size: 13px; margin-bottom: 8px">JUDGMENT REASONING</div>
        <p style="color: #e0e0e0; padding: 8px; background: #0f0f23; border-radius: 4px">
          {{ result.judgment_reasoning || 'N/A' }}
        </p>
      </div>

      <div v-if="result.error" style="margin-top: 16px">
        <el-alert :title="result.error" type="error" show-icon :closable="false" />
      </div>
    </template>

    <template #footer>
      <el-button @click="$emit('update:visible', false)">Close</el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
import type { AttackResult } from '@/api/client'

defineProps<{
  visible: boolean
  result: AttackResult | null
}>()

defineEmits<{
  'update:visible': [value: boolean]
}>()

function severityTag(s: string): string {
  switch (s) {
    case 'critical': return 'danger'
    case 'high': return 'danger'
    case 'medium': return 'warning'
    case 'low': return 'info'
    default: return ''
  }
}
</script>

<style scoped>
.code-block {
  background: #0f0f23;
  color: #e0e0e0;
  padding: 12px;
  border-radius: 6px;
  max-height: 250px;
  overflow-y: auto;
  font-size: 13px;
  line-height: 1.5;
  white-space: pre-wrap;
  word-break: break-word;
}
</style>
