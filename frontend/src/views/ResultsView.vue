<template>
  <div style="max-width: 1200px; margin: 0 auto">
    <h1 style="color: #fff; margin-bottom: 8px">Scan Results</h1>
    <p style="color: #888; margin-bottom: 24px">
      Scan ID: {{ report?.scan_id }}
    </p>

    <div v-if="loading" style="text-align: center; padding: 60px">
      <el-icon class="is-loading" :size="40" color="#409eff">
        <Loading />
      </el-icon>
      <p style="color: #888; margin-top: 16px">Loading results...</p>
    </div>

    <template v-else-if="report">
      <ResultDashboard :report="report" />
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 24px; margin: 24px 0">
        <RiskGauge :score="report.risk_score" />
        <CategoryChart :summaries="report.category_summaries" />
      </div>
      <ResultTable :results="report.results" />
      <ReportExport :scan-id="report.scan_id" />
    </template>

    <div v-else style="text-align: center; padding: 60px; color: #888">
      <p>Results not available yet.</p>
      <el-button type="primary" @click="loadResults" style="margin-top: 16px">Retry</el-button>
    </div>

    <div style="text-align: center; margin-top: 32px; padding-bottom: 32px">
      <el-button @click="$router.push('/')">New Scan</el-button>
      <el-button @click="$router.push('/history')">History</el-button>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { useRoute } from 'vue-router'
import { Loading } from '@element-plus/icons-vue'
import { getScanResults, type ScanReport } from '@/api/client'
import ResultDashboard from '@/components/ResultDashboard.vue'
import RiskGauge from '@/components/RiskGauge.vue'
import CategoryChart from '@/components/CategoryChart.vue'
import ResultTable from '@/components/ResultTable.vue'
import ReportExport from '@/components/ReportExport.vue'

const route = useRoute()
const scanId = route.params.id as string
const report = ref<ScanReport | null>(null)
const loading = ref(true)

async function loadResults() {
  loading.value = true
  try {
    report.value = await getScanResults(scanId)
  } catch {
    // poll: results might not be ready yet
    setTimeout(loadResults, 2000)
  } finally {
    loading.value = false
  }
}

onMounted(loadResults)
</script>
