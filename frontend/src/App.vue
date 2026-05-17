<template>
  <el-container style="min-height: 100vh">
    <el-aside width="220px" style="background: #1a1a2e; color: #e0e0e0">
      <div style="padding: 20px 16px; border-bottom: 1px solid #2a2a4e">
        <h2 style="color: #fff; margin: 0; font-size: 18px">LLM-Scanner</h2>
        <p style="color: #888; margin: 4px 0 0; font-size: 12px">Security Dashboard</p>
      </div>
      <el-menu
        :default-active="activeMenu"
        background-color="#1a1a2e"
        text-color="#a0a0b8"
        active-text-color="#409eff"
        router
        style="border-right: none"
      >
        <el-menu-item index="/">
          <el-icon><Plus /></el-icon>
          <span>New Scan</span>
        </el-menu-item>
        <el-menu-item index="/history">
          <el-icon><Clock /></el-icon>
          <span>History</span>
        </el-menu-item>
      </el-menu>
    </el-aside>
    <el-main style="background: #0f0f23; padding: 24px">
      <router-view />
    </el-main>
  </el-container>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import { Plus, Clock } from '@element-plus/icons-vue'

const route = useRoute()
const activeMenu = computed(() => {
  if (route.path.startsWith('/history')) return '/history'
  return '/'
})
</script>

<style>
body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
}
#app {
  background: #0f0f23;
  color: #e0e0e0;
}
</style>
