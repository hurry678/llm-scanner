<template>
  <div style="max-width: 800px; margin: 0 auto">
    <h1 style="margin-bottom: 8px; color: #fff">New Security Scan</h1>
    <p style="color: #888; margin-bottom: 24px">Configure target and attacks, then start scanning.</p>
    <ScanForm />
  </div>
</template>

<script setup lang="ts">
import ScanForm from '@/components/ScanForm.vue'
</script>
