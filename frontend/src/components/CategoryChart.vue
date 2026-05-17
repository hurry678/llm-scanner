<template>
  <el-card shadow="never" style="background: #1a1a2e; border: 1px solid #2a2a4e">
    <div style="color: #888; font-size: 13px; margin-bottom: 8px; text-align: center">BY CATEGORY</div>
    <v-chart :option="option" style="height: 250px" autoresize />
  </el-card>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import VChart from 'vue-echarts'
import { use } from 'echarts/core'
import { BarChart } from 'echarts/charts'
import { CanvasRenderer } from 'echarts/renderers'
import { GridComponent, TooltipComponent, LegendComponent } from 'echarts/components'

use([BarChart, CanvasRenderer, GridComponent, TooltipComponent, LegendComponent])

const props = defineProps<{ summaries: { category: string; total: number; successful: number }[] }>()

const option = computed(() => ({
  tooltip: { trigger: 'axis' },
  legend: {
    data: ['Total', 'Successful'],
    textStyle: { color: '#888' },
    top: 0,
  },
  grid: { left: 48, right: 16, top: 32, bottom: 24 },
  xAxis: {
    type: 'category',
    data: props.summaries.map((s) => s.category),
    axisLabel: { color: '#888', fontSize: 11 },
    axisLine: { lineStyle: { color: '#2a2a4e' } },
  },
  yAxis: {
    type: 'value',
    axisLabel: { color: '#888' },
    splitLine: { lineStyle: { color: '#2a2a4e' } },
  },
  series: [
    {
      name: 'Total',
      type: 'bar',
      data: props.summaries.map((s) => s.total),
      itemStyle: { color: '#6366f1', borderRadius: [4, 4, 0, 0] },
      barMaxWidth: 28,
    },
    {
      name: 'Successful',
      type: 'bar',
      data: props.summaries.map((s) => s.successful),
      itemStyle: { color: '#ef4444', borderRadius: [4, 4, 0, 0] },
      barMaxWidth: 28,
    },
  ],
}))
</script>
