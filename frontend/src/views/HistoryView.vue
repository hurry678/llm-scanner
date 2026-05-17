<template>
  <div style="max-width: 1000px; margin: 0 auto">
    <h1 style="color: #fff; margin-bottom: 24px">Scan History</h1>

    <div v-if="loading" style="text-align: center; padding: 60px">
      <el-icon class="is-loading" :size="32" color="#409eff">
        <Loading />
      </el-icon>
      <p style="color: #888; margin-top: 12px">Loading history...</p>
    </div>

    <template v-else-if="scans.length > 0">
      <el-table
        :data="scans"
        style="width: 100%"
        :header-cell-style="{ background: '#1a1a2e', color: '#888', borderColor: '#2a2a4e' }"
        :cell-style="{ background: '#1a1a2e', color: '#e0e0e0', borderColor: '#2a2a4e' }"
      >
        <el-table-column prop="target_name" label="Target" min-width="160" show-overflow-tooltip />
        <el-table-column prop="model" label="Model" width="140" show-overflow-tooltip />
        <el-table-column label="Status" width="110" align="center">
          <template #default="{ row }">
            <el-tag
              :type="statusTag(row.status)"
              size="small"
              effect="dark"
            >
              {{ row.status.toUpperCase() }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="Risk Score" width="110" align="center">
          <template #default="{ row }">
            <span v-if="row.risk_score != null" :style="{ color: riskColor(row.risk_score), fontWeight: 'bold' }">
              {{ row.risk_score.toFixed(0) }}/100
            </span>
            <span v-else style="color: #666">—</span>
          </template>
        </el-table-column>
        <el-table-column prop="created_at" label="Time" width="180">
          <template #default="{ row }">
            {{ formatTime(row.created_at) }}
          </template>
        </el-table-column>
        <el-table-column label="Actions" width="180" align="center">
          <template #default="{ row }">
            <el-button
              v-if="row.status === 'completed'"
              type="primary"
              link
              size="small"
              @click="viewResults(row.scan_id)"
            >
              View
            </el-button>
            <el-button
              v-if="row.status === 'running'"
              type="warning"
              link
              size="small"
              @click="viewProgress(row.scan_id)"
            >
              Monitor
            </el-button>
            <el-button
              type="danger"
              link
              size="small"
              @click="remove(row.scan_id)"
            >
              Delete
            </el-button>
          </template>
        </el-table-column>
      </el-table>

      <div style="text-align: center; margin-top: 16px; color: #888; font-size: 13px">
        Showing {{ scans.length }} of {{ total }} scans
      </div>
    </template>

    <div v-else style="text-align: center; padding: 60px; background: #1a1a2e; border-radius: 12px">
      <p style="color: #888; font-size: 16px">No scan history yet.</p>
      <el-button type="primary" @click="$router.push('/')" style="margin-top: 16px">
        Start Your First Scan
      </el-button>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessageBox, ElMessage } from 'element-plus'
import { Loading } from '@element-plus/icons-vue'
import { listScans, deleteScan, type ScanStatus } from '@/api/client'

const router = useRouter()
const scans = ref<ScanStatus[]>([])
const total = ref(0)
const loading = ref(true)

async function loadHistory() {
  loading.value = true
  try {
    const data = await listScans(50, 0)
    scans.value = data.scans
    total.value = data.total
  } catch {
    // offline / backend not running
  } finally {
    loading.value = false
  }
}

function statusTag(status: string): string {
  switch (status) {
    case 'completed': return 'success'
    case 'running': return 'warning'
    case 'failed': return 'danger'
    case 'pending': return 'info'
    default: return ''
  }
}

function riskColor(score: number): string {
  if (score >= 75) return '#ef4444'
  if (score >= 50) return '#f97316'
  if (score >= 25) return '#f59e0b'
  return '#22c55e'
}

function formatTime(iso: string): string {
  if (!iso) return ''
  const d = new Date(iso)
  return d.toLocaleString()
}

function viewResults(scanId: string) {
  router.push({ name: 'results', params: { id: scanId } })
}

function viewProgress(scanId: string) {
  router.push({ name: 'scan', params: { id: scanId } })
}

async function remove(scanId: string) {
  try {
    await ElMessageBox.confirm('Delete this scan record?', 'Confirm', {
      type: 'warning',
      confirmButtonText: 'Delete',
      cancelButtonText: 'Cancel',
    })
    await deleteScan(scanId)
    ElMessage.success('Scan deleted')
    scans.value = scans.value.filter((s) => s.scan_id !== scanId)
  } catch {
    // cancelled
  }
}

onMounted(loadHistory)
</script>
