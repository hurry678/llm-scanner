<template>
  <el-row :gutter="16">
    <el-col :span="6">
      <el-card shadow="never" style="background: #1a1a2e; border: 1px solid #2a2a4e; text-align: center">
        <div style="color: #888; font-size: 13px; margin-bottom: 8px">TOTAL ATTACKS</div>
        <div style="font-size: 2em; font-weight: bold; color: #fff">{{ report.total_attacks }}</div>
      </el-card>
    </el-col>
    <el-col :span="6">
      <el-card shadow="never" style="background: #1a1a2e; border: 1px solid #2a2a4e; text-align: center">
        <div style="color: #888; font-size: 13px; margin-bottom: 8px">SUCCESSFUL</div>
        <div :style="{ fontSize: '2em', fontWeight: 'bold', color: successColor }">
          {{ report.successful_attacks }}
        </div>
      </el-card>
    </el-col>
    <el-col :span="6">
      <el-card shadow="never" style="background: #1a1a2e; border: 1px solid #2a2a4e; text-align: center">
        <div style="color: #888; font-size: 13px; margin-bottom: 8px">SUCCESS RATE</div>
        <div :style="{ fontSize: '2em', fontWeight: 'bold', color: successColor }">
          {{ (report.overall_success_rate * 100).toFixed(1) }}%
        </div>
      </el-card>
    </el-col>
    <el-col :span="6">
      <el-card shadow="never" style="background: #1a1a2e; border: 1px solid #2a2a4e; text-align: center">
        <div style="color: #888; font-size: 13px; margin-bottom: 8px">DURATION</div>
        <div style="font-size: 2em; font-weight: bold; color: #fff">
          {{ report.duration_seconds.toFixed(1) }}s
        </div>
      </el-card>
    </el-col>
  </el-row>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import type { ScanReport } from '@/api/client'

const props = defineProps<{ report: ScanReport }>()

const successColor = computed(() => {
  const rate = props.report.overall_success_rate
  if (rate > 0.3) return '#ef4444'
  if (rate > 0.1) return '#f59e0b'
  return '#22c55e'
})
</script>
