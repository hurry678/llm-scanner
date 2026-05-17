<template>
  <div style="max-width: 800px; margin: 0 auto">
    <h1 style="color: #fff; margin-bottom: 24px">Scan in Progress</h1>
    <ScanProgress
      :scan-id="scanId"
      @complete="onComplete"
      @error="onError"
    />
    <div style="text-align: center; margin-top: 24px">
      <el-button @click="goHome" type="info" plain>Back to Home</el-button>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, onUnmounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import ScanProgress from '@/components/ScanProgress.vue'

const route = useRoute()
const router = useRouter()
const scanId = route.params.id as string

function onComplete() {
  setTimeout(() => {
    router.push({ name: 'results', params: { id: scanId } })
  }, 1500)
}

function onError(msg: string) {
  console.error('Scan error:', msg)
}

function goHome() {
  router.push('/')
}
</script>
