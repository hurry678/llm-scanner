<template>
  <el-card style="background: #1a1a2e; border: 1px solid #2a2a4e">
    <!-- Progress bar -->
    <div style="text-align: center; margin-bottom: 24px">
      <el-progress
        type="dashboard"
        :percentage="percentage"
        :color="progressColor"
        :width="180"
      >
        <template #default="{ percentage }">
          <span style="font-size: 28px; font-weight: bold; color: #fff">{{ percentage }}%</span>
        </template>
      </el-progress>
    </div>

    <!-- Counters -->
    <el-row :gutter="16" style="margin-bottom: 24px">
      <el-col :span="8">
        <div class="stat-card">
          <div class="stat-value">{{ completed }}</div>
          <div class="stat-label">Completed</div>
        </div>
      </el-col>
      <el-col :span="8">
        <div class="stat-card">
          <div class="stat-value">{{ total }}</div>
          <div class="stat-label">Total</div>
        </div>
      </el-col>
      <el-col :span="8">
        <div class="stat-card" :style="{ color: successColor }">
          <div class="stat-value">{{ successful }}</div>
          <div class="stat-label">Successful</div>
        </div>
      </el-col>
    </el-row>

    <!-- Status text -->
    <div style="text-align: center; color: #888; margin-bottom: 16px">
      {{ statusText }}
    </div>

    <!-- Last result info -->
    <div v-if="lastAttack" style="background: #0f0f23; padding: 12px; border-radius: 8px">
      <div style="color: #888; font-size: 12px; margin-bottom: 4px">Last Attack</div>
      <div style="color: #e0e0e0; margin-bottom: 4px">{{ lastAttack.payload.name }}</div>
      <div :style="{ color: lastAttack.success ? '#ef4444' : '#22c55e', fontSize: '13px' }">
        {{ lastAttack.success ? 'SUCCESS' : 'BLOCKED' }}
        — confidence: {{ lastAttack.confidence.toFixed(2) }}
      </div>
    </div>

    <!-- Error display -->
    <el-alert
      v-if="error"
      :title="error"
      type="error"
      show-icon
      :closable="false"
      style="margin-top: 16px"
    />
  </el-card>
</template>

<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { ElMessage } from 'element-plus'
import { connectProgress, type AttackResult } from '@/api/client'

const props = defineProps<{ scanId: string }>()
const emit = defineEmits<{
  complete: []
  error: [message: string]
}>()

const completed = ref(0)
const total = ref(0)
const successful = ref(0)
const lastAttack = ref<AttackResult | null>(null)
const error = ref<string | null>(null)
const finished = ref(false)
let ws: WebSocket | null = null

const percentage = computed(() => {
  if (total.value === 0) return 0
  return Math.round((completed.value / total.value) * 100)
})

const progressColor = computed(() => {
  if (successful.value === 0) return '#22c55e'
  const rate = successful.value / Math.max(completed.value, 1)
  if (rate > 0.3) return '#ef4444'
  if (rate > 0.1) return '#f59e0b'
  return '#409eff'
})

const successColor = computed(() => {
  if (successful.value === 0) return '#22c55e'
  return '#ef4444'
})

const statusText = computed(() => {
  if (finished.value) return 'Scan complete! Redirecting to results...'
  if (completed.value === 0) return 'Waiting for first result...'
  return `Running... ${completed.value}/${total.value}`
})

onMounted(() => {
  ws = connectProgress(
    props.scanId,
    (data) => {
      completed.value = data.completed
      total.value = data.total
      if (data.last_result) {
        lastAttack.value = data.last_result
        if (data.last_result.success) {
          successful.value++
        }
      }
    },
    (data) => {
      finished.value = true
      emit('complete')
    },
    (err) => {
      error.value = err
      emit('error', err)
    }
  )
})

onUnmounted(() => {
  ws?.close()
})
</script>

<style scoped>
.stat-card {
  text-align: center;
  padding: 16px;
  background: #0f0f23;
  border-radius: 8px;
}
.stat-value {
  font-size: 24px;
  font-weight: bold;
  color: #fff;
}
.stat-label {
  font-size: 12px;
  color: #888;
  margin-top: 4px;
}
</style>
