<template>
  <el-card shadow="never" style="background: #1a1a2e; border: 1px solid #2a2a4e">
    <div style="color: #888; font-size: 13px; margin-bottom: 8px; text-align: center">RISK SCORE</div>
    <v-chart :option="option" style="height: 250px" autoresize />
  </el-card>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import VChart from 'vue-echarts'
import { use } from 'echarts/core'
import { GaugeChart } from 'echarts/charts'
import { CanvasRenderer } from 'echarts/renderers'

use([GaugeChart, CanvasRenderer])

const props = defineProps<{ score: number }>()

function riskColor(s: number): string {
  if (s >= 75) return '#ef4444'
  if (s >= 50) return '#f97316'
  if (s >= 25) return '#f59e0b'
  return '#22c55e'
}

const option = computed(() => ({
  series: [
    {
      type: 'gauge',
      startAngle: 210,
      endAngle: -30,
      min: 0,
      max: 100,
      center: ['50%', '55%'],
      radius: '90%',
      axisLine: {
        lineStyle: {
          width: 20,
          color: [
            [0.25, '#22c55e'],
            [0.5, '#f59e0b'],
            [0.75, '#f97316'],
            [1, '#ef4444'],
          ],
        },
      },
      pointer: { length: '60%', width: 6, itemStyle: { color: riskColor(props.score) } },
      detail: {
        valueAnimation: true,
        formatter: '{value}',
        color: '#fff',
        fontSize: 32,
        offsetCenter: [0, '70%'],
      },
      data: [{ value: props.score, name: '' }],
      axisLabel: { color: '#888' },
      axisTick: { show: false },
      splitLine: { show: false },
      title: { show: false },
    },
  ],
}))
</script>
