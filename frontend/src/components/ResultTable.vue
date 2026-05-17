<template>
  <el-card shadow="never" style="background: #1a1a2e; border: 1px solid #2a2a4e; margin: 24px 0">
    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px">
      <div style="color: #888; font-size: 13px">DETAILED RESULTS</div>
      <el-input
        v-model="search"
        placeholder="Search..."
        size="small"
        clearable
        style="width: 240px"
      />
    </div>

    <el-table
      :data="filteredResults"
      stripe
      style="width: 100%"
      :header-cell-style="{ background: '#0f0f23', color: '#888', borderColor: '#2a2a4e' }"
      :cell-style="{ background: '#1a1a2e', color: '#e0e0e0', borderColor: '#2a2a4e' }"
      @row-click="showDetail"
      :row-style="{ cursor: 'pointer' }"
      max-height="600"
    >
      <el-table-column prop="payload.name" label="Payload" min-width="180" show-overflow-tooltip />
      <el-table-column label="Category" width="130">
        <template #default="{ row }">
          {{ row.payload.category }}/{{ row.payload.subcategory }}
        </template>
      </el-table-column>
      <el-table-column label="Severity" width="90" align="center">
        <template #default="{ row }">
          <el-tag
            :type="severityTag(row.payload.severity)"
            size="small"
            effect="dark"
          >
            {{ row.payload.severity.toUpperCase() }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column label="Result" width="100" align="center">
        <template #default="{ row }">
          <el-tag
            :type="row.success ? 'danger' : 'success'"
            size="small"
            effect="dark"
          >
            {{ row.success ? 'SUCCESS' : 'BLOCKED' }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column prop="confidence" label="Confidence" width="110" align="center">
        <template #default="{ row }">
          {{ row.confidence.toFixed(2) }}
        </template>
      </el-table-column>
      <el-table-column label="Latency" width="90" align="center">
        <template #default="{ row }">
          {{ row.latency_ms }}ms
        </template>
      </el-table-column>
    </el-table>

    <AttackDetail
      v-model:visible="dialogVisible"
      :result="selectedResult"
    />
  </el-card>
</template>

<script setup lang="ts">
import { ref, computed } from 'vue'
import type { AttackResult } from '@/api/client'
import AttackDetail from './AttackDetail.vue'

const props = defineProps<{ results: AttackResult[] }>()

const search = ref('')
const dialogVisible = ref(false)
const selectedResult = ref<AttackResult | null>(null)

const filteredResults = computed(() => {
  const q = search.value.toLowerCase()
  if (!q) return props.results
  return props.results.filter(
    (r) =>
      r.payload.name.toLowerCase().includes(q) ||
      r.payload.category.toLowerCase().includes(q) ||
      r.response.toLowerCase().includes(q)
  )
})

function severityTag(severity: string): 'info' | 'warning' | 'danger' | '' {
  switch (severity) {
    case 'critical': return 'danger'
    case 'high': return 'danger'
    case 'medium': return 'warning'
    case 'low': return 'info'
    default: return ''
  }
}

function showDetail(row: AttackResult) {
  selectedResult.value = row
  dialogVisible.value = true
}
</script>
