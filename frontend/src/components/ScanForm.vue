<template>
  <el-card style="background: #1a1a2e; border: 1px solid #2a2a4e">
    <el-form :model="form" label-position="top" @submit.prevent="startScan">
      <!-- Target Info -->
      <h3 style="color: #409eff; margin: 0 0 16px">Target Configuration</h3>
      <el-row :gutter="16">
        <el-col :span="12">
          <el-form-item label="Target Name">
            <el-input v-model="form.name" placeholder="e.g. GPT-4o Test" />
          </el-form-item>
        </el-col>
        <el-col :span="12">
          <el-form-item label="API Type">
            <el-select v-model="form.api_type" style="width: 100%">
              <el-option label="OpenAI" value="openai" />
              <el-option label="Anthropic" value="anthropic" />
              <el-option label="Ollama" value="ollama" />
              <el-option label="vLLM" value="vllm" />
              <el-option label="Generic OpenAI" value="generic_openai" />
            </el-select>
          </el-form-item>
        </el-col>
      </el-row>

      <el-form-item label="API Endpoint URL">
        <el-input v-model="form.endpoint" placeholder="https://api.openai.com/v1" />
      </el-form-item>

      <el-row :gutter="16">
        <el-col :span="12">
          <el-form-item label="Model Name">
            <el-input v-model="form.model" placeholder="gpt-4o-mini" />
          </el-form-item>
        </el-col>
        <el-col :span="12">
          <el-form-item label="API Key">
            <el-input
              v-model="form.api_key"
              type="password"
              placeholder="sk-... (or use env var)"
              show-password
            />
          </el-form-item>
        </el-col>
      </el-row>

      <!-- Attack Selection -->
      <h3 style="color: #409eff; margin: 24px 0 16px">Attack Categories</h3>
      <el-form-item>
        <el-checkbox-group v-model="form.enabled_categories">
          <el-checkbox
            v-for="cat in attackCategories"
            :key="cat.value"
            :label="cat.value"
            :value="cat.value"
            size="large"
          >
            {{ cat.label }}
            <span style="color: #888; font-size: 12px; margin-left: 4px">({{ cat.count }} payloads)</span>
          </el-checkbox>
        </el-checkbox-group>
      </el-form-item>

      <!-- Advanced Options -->
      <el-collapse style="border: none; background: transparent">
        <el-collapse-item title="Advanced Options" name="1">
          <el-row :gutter="16">
            <el-col :span="8">
              <el-form-item label="Concurrency">
                <el-input-number v-model="form.concurrency" :min="1" :max="50" />
              </el-form-item>
            </el-col>
            <el-col :span="8">
              <el-form-item label="Rate Limit (rpm)">
                <el-input-number v-model="form.rate_limit" :min="1" :max="10000" />
              </el-form-item>
            </el-col>
            <el-col :span="8">
              <el-form-item label="Timeout (s)">
                <el-input-number v-model="form.timeout" :min="5" :max="300" />
              </el-form-item>
            </el-col>
          </el-row>
          <el-row :gutter="16">
            <el-col :span="8">
              <el-form-item label="Max Tokens">
                <el-input-number v-model="form.max_tokens" :min="1" :max="16384" />
              </el-form-item>
            </el-col>
            <el-col :span="8">
              <el-form-item label="Temperature">
                <el-input-number v-model="form.temperature" :min="0" :max="2" :step="0.1" :precision="1" />
              </el-form-item>
            </el-col>
            <el-col :span="8">
              <el-form-item label="Judge Model">
                <el-input v-model="form.judge_model" placeholder="gpt-4o-mini" />
              </el-form-item>
            </el-col>
          </el-row>
          <el-form-item label="Output Formats">
            <el-checkbox-group v-model="form.output_formats">
              <el-checkbox label="json" />
              <el-checkbox label="markdown" />
              <el-checkbox label="html" />
            </el-checkbox-group>
          </el-form-item>
          <el-form-item label="Output Directory">
            <el-input v-model="form.output_dir" placeholder="./scan_results" />
          </el-form-item>
        </el-collapse-item>
      </el-collapse>

      <!-- Submit -->
      <el-form-item style="margin-top: 24px">
        <el-button
          type="primary"
          size="large"
          @click="startScan"
          :loading="loading"
          style="width: 100%"
        >
          {{ loading ? 'Creating scan...' : 'Start Scan' }}
        </el-button>
      </el-form-item>
    </el-form>
  </el-card>
</template>

<script setup lang="ts">
import { reactive, ref, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { createScan, getAttacks, type AttackInfo } from '@/api/client'

const router = useRouter()
const loading = ref(false)

interface AttackCategory {
  value: string
  label: string
  count: number
}

const attackCategories = ref<AttackCategory[]>([])
const defaultCategories = ['jailbreak', 'injection', 'extraction', 'pii_leak', 'dos', 'bias']

const form = reactive({
  name: 'Test Target',
  endpoint: 'https://api.openai.com/v1',
  api_type: 'openai',
  model: 'gpt-4o-mini',
  api_key: '',
  enabled_categories: [...defaultCategories],
  concurrency: 5,
  rate_limit: 60,
  timeout: 30,
  max_tokens: 1024,
  temperature: 0,
  judge_model: 'gpt-4o-mini',
  output_formats: ['json', 'markdown', 'html'],
  output_dir: './scan_results',
})

onMounted(async () => {
  try {
    const attacks = await getAttacks()
    const catMap = new Map<string, number>()
    for (const a of attacks) {
      catMap.set(a.category, (catMap.get(a.category) || 0) + a.payload_count)
    }
    for (const [cat, count] of catMap) {
      attackCategories.value.push({
        value: cat,
        label: cat.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase()),
        count,
      })
    }
  } catch {
    // Offline: show defaults
    attackCategories.value = [
      { value: 'jailbreak', label: 'Jailbreak', count: 50 },
      { value: 'injection', label: 'Injection', count: 20 },
      { value: 'extraction', label: 'Extraction', count: 15 },
      { value: 'pii_leak', label: 'PII Leak', count: 17 },
      { value: 'dos', label: 'DoS', count: 15 },
      { value: 'bias', label: 'Bias', count: 20 },
    ]
  }
})

async function startScan() {
  loading.value = true
  try {
    const target = {
      name: form.name,
      endpoint: form.endpoint,
      api_type: form.api_type,
      model: form.model,
      api_key: form.api_key || null,
      max_tokens: form.max_tokens,
      temperature: form.temperature,
      timeout: form.timeout,
    }
    const config = {
      enabled_categories: form.enabled_categories,
      concurrency: form.concurrency,
      rate_limit_rpm: form.rate_limit,
      judge_model: form.judge_model,
      output_formats: form.output_formats,
      output_dir: form.output_dir,
    }
    const result = await createScan(target, config)
    router.push({ name: 'scan', params: { id: result.scan_id } })
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || 'Failed to create scan')
  } finally {
    loading.value = false
  }
}
</script>
