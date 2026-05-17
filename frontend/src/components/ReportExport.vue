<template>
  <el-card shadow="never" style="background: #1a1a2e; border: 1px solid #2a2a4e; margin: 24px 0">
    <div style="display: flex; justify-content: space-between; align-items: center">
      <div>
        <div style="color: #888; font-size: 13px; margin-bottom: 4px">EXPORT REPORT</div>
        <div style="color: #e0e0e0; font-size: 13px">Download scan report in various formats</div>
      </div>
      <div style="display: flex; gap: 8px">
        <el-button type="primary" plain @click="download('json')">JSON</el-button>
        <el-button type="primary" plain @click="download('markdown')">Markdown</el-button>
        <el-button type="primary" plain @click="download('html')">HTML</el-button>
      </div>
    </div>
  </el-card>
</template>

<script setup lang="ts">
import { ElMessage } from 'element-plus'

const props = defineProps<{ scanId: string }>()

function download(format: string) {
  // Generate and download report
  const url = `/api/v1/scans/${props.scanId}/results`
  ElMessage.info(`Report data available at: ${url}`)
  // Open the JSON results endpoint — for MD/HTML the backend would need dedicated endpoints
  window.open(url, '_blank')
}
</script>
