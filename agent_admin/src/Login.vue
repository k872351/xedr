<template>
  <div class="lg">
    <section class="lg-brand">
      <div class="lg-grid" />
      <div class="lg-brand-in">
        <div class="lg-logo">
          <img class="lg-mark" src="/logo.png" alt="xedr" />
          <div>
            <strong>xedr</strong>
            <em>Endpoint Detection &amp; Response</em>
          </div>
        </div>
        <p class="lg-badge">xedr Console</p>
        <h1>终端检测与响应<br />管理后台</h1>
        <p class="lg-sub">实时采集 · 威胁检测 · 一键处置，终端风险一屏掌握。</p>
        <ul class="lg-feats">
          <li><i />实时 ETW 进程 / 网络 / 文件监控</li>
          <li><i />IOC 情报匹配与 ATT&amp;CK 战术映射</li>
          <li><i />结束进程、隔离文件、网络隔离与回滚</li>
        </ul>
        <p class="lg-foot">独立部署 · 独立账号 · 与分析平台隔离</p>
      </div>
    </section>

    <section class="lg-side">
      <form v-if="mode === 'login' && !mfaToken" class="lg-card" @submit.prevent="doLogin">
        <h2>登录</h2>
        <p class="lg-hint">使用 xedr 后台账号登录</p>
        <label class="lg-field">
          <span>用户名</span>
          <input v-model.trim="username" autocomplete="username" autofocus placeholder="请输入用户名" />
        </label>
        <label class="lg-field">
          <span>密码</span>
          <div class="lg-pw">
            <input v-model="password" :type="showPw ? 'text' : 'password'" autocomplete="current-password" placeholder="请输入密码" />
            <button type="button" class="lg-eye" :title="showPw ? '隐藏密码' : '显示密码'" @click="showPw = !showPw">{{ showPw ? '隐藏' : '显示' }}</button>
          </div>
        </label>
        <p v-if="error" class="lg-err">{{ error }}</p>
        <button class="lg-btn" type="submit" :disabled="busy || !username || !password">
          {{ busy ? '登录中…' : '登 录' }}
        </button>
        <p class="lg-note">忘记密码请联系 xedr 管理员重置</p>
      </form>

      <form v-else-if="mode === 'login' && mfaToken" class="lg-card" @submit.prevent="doMfa">
        <h2>二次验证</h2>
        <p class="lg-hint">请输入身份验证器中的 6 位动态码</p>
        <label class="lg-field">
          <span>验证码</span>
          <input v-model.trim="mfaCode" inputmode="numeric" autocomplete="one-time-code" maxlength="8" autofocus placeholder="6 位数字" />
        </label>
        <p v-if="error" class="lg-err">{{ error }}</p>
        <button class="lg-btn" type="submit" :disabled="busy || !mfaCode">
          {{ busy ? '验证中…' : '验证并登录' }}
        </button>
        <button type="button" class="lg-link" @click="resetMfa">返回账号密码</button>
      </form>

      <form v-else class="lg-card" @submit.prevent="doChange">
        <h2>修改初始密码</h2>
        <p class="lg-hint">账号 <b>{{ user?.username }}</b> 首次登录或密码已被重置，需设置新密码后才能进入。</p>
        <label class="lg-field">
          <span>当前密码</span>
          <input v-model="curPw" type="password" autocomplete="current-password" />
        </label>
        <label class="lg-field">
          <span>新密码</span>
          <input v-model="newPw" type="password" autocomplete="new-password" placeholder="至少 8 位，含字母 / 数字 / 符号中两类" />
        </label>
        <label class="lg-field">
          <span>确认新密码</span>
          <input v-model="newPw2" type="password" autocomplete="new-password" />
        </label>
        <p v-if="error" class="lg-err">{{ error }}</p>
        <button class="lg-btn" type="submit" :disabled="busy || !curPw || !newPw || !newPw2">
          {{ busy ? '提交中…' : '保存并进入' }}
        </button>
        <button type="button" class="lg-link" @click="$emit('logout')">换个账号登录</button>
      </form>
    </section>
  </div>
</template>

<script setup>
import { computed, ref } from 'vue'
import { edrChangePassword, edrLogin, edrVerifyMfa } from './api.js'

const props = defineProps({ user: { type: Object, default: null } })
const emit = defineEmits(['done', 'logout'])

const mode = computed(() => (props.user?.must_change ? 'change' : 'login'))
const username = ref('')
const password = ref('')
const showPw = ref(false)
const curPw = ref('')
const newPw = ref('')
const newPw2 = ref('')
const busy = ref(false)
const error = ref('')
const mfaToken = ref('')
const mfaCode = ref('')

function resetMfa() {
  mfaToken.value = ''
  mfaCode.value = ''
  error.value = ''
}

async function doLogin() {
  busy.value = true
  error.value = ''
  try {
    const r = await edrLogin(username.value, password.value)
    curPw.value = password.value
    password.value = ''
    if (r?.mfa_required && r?.mfa_token) {
      mfaToken.value = r.mfa_token
      mfaCode.value = ''
      return
    }
    emit('done', r.user)
  } catch (e) {
    error.value = e?.message || '登录失败'
  } finally {
    busy.value = false
  }
}

async function doMfa() {
  busy.value = true
  error.value = ''
  try {
    const r = await edrVerifyMfa(mfaToken.value, mfaCode.value)
    mfaToken.value = ''
    mfaCode.value = ''
    emit('done', r.user)
  } catch (e) {
    error.value = e?.message || '验证失败'
  } finally {
    busy.value = false
  }
}

async function doChange() {
  error.value = ''
  if (newPw.value !== newPw2.value) {
    error.value = '两次输入的新密码不一致'
    return
  }
  busy.value = true
  try {
    const r = await edrChangePassword(curPw.value, newPw.value)
    curPw.value = newPw.value = newPw2.value = ''
    emit('done', r.user)
  } catch (e) {
    error.value = e?.message || '修改失败'
  } finally {
    busy.value = false
  }
}
</script>

<style scoped>
.lg {
  min-height: 100%; display: grid; grid-template-columns: minmax(0, 1.15fr) minmax(400px, 1fr);
  background: var(--bg);
}
.lg-brand {
  position: relative; overflow: hidden; color: #d4b4a6;
  background:
    radial-gradient(900px 600px at 10% 0%, rgba(226, 86, 44, .22) 0%, transparent 60%),
    linear-gradient(160deg, #25282e 0%, #1c1f24 55%, #15171c 100%);
  display: flex; align-items: center;
}
.lg-grid {
  position: absolute; inset: 0; opacity: .35;
  background-image:
    linear-gradient(rgba(148, 163, 184, .08) 1px, transparent 1px),
    linear-gradient(90deg, rgba(148, 163, 184, .08) 1px, transparent 1px);
  background-size: 36px 36px;
  mask-image: radial-gradient(ellipse at 30% 40%, #000 30%, transparent 75%);
}
.lg-brand-in { position: relative; padding: 56px 9%; max-width: 640px; }
.lg-badge {
  display: inline-flex; margin: 0 0 14px; padding: 4px 10px; border-radius: 999px;
  font-size: 11px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase;
  color: #f47a52; background: rgba(226, 86, 44, .14); border: 1px solid rgba(244, 122, 82, .35);
}
.lg-logo { display: flex; align-items: center; gap: 12px; margin-bottom: 56px; }
.lg-mark {
  width: 44px; height: 44px; border-radius: 12px; display: block; object-fit: cover;
  box-shadow: 0 8px 22px color-mix(in srgb, var(--accent) 40%, transparent);
}
.lg-logo strong { display: block; color: #f1f5fb; font-size: 16px; letter-spacing: .02em; }
.lg-logo em { font-style: normal; font-size: 11px; color: #7f93b2; letter-spacing: .06em; }
.lg-brand h1 {
  margin: 0 0 16px; color: #fff; font-size: 38px; line-height: 1.25; font-weight: 750; letter-spacing: .01em;
}
.lg-sub { margin: 0 0 34px; font-size: 15px; color: #9fb0c9; }
.lg-feats { list-style: none; margin: 0 0 56px; padding: 0; display: grid; gap: 14px; }
.lg-feats li { display: flex; align-items: center; gap: 12px; font-size: 14px; color: #cfdaeb; }
.lg-feats i {
  width: 8px; height: 8px; border-radius: 50%; background: var(--accent); flex: none;
  box-shadow: 0 0 0 4px color-mix(in srgb, var(--accent) 22%, transparent);
}
.lg-foot { margin: 0; font-size: 12px; color: #63779a; letter-spacing: .04em; }

.lg-side { display: grid; place-items: center; padding: 32px; }
.lg-card {
  width: 100%; max-width: 380px; background: #fff; border-radius: 16px; padding: 36px 34px 28px;
  border: 1px solid var(--line); box-shadow: 0 10px 40px rgba(15, 23, 36, .08);
}
.lg-card h2 { margin: 0 0 6px; font-size: 22px; font-weight: 700; }
.lg-hint { margin: 0 0 24px; color: var(--muted); font-size: 13px; }
.lg-field { display: block; margin-bottom: 16px; }
.lg-field > span { display: block; margin-bottom: 6px; font-size: 13px; font-weight: 600; color: var(--ink-2); }
.lg-field input {
  width: 100%; height: 42px; padding: 0 12px; border-radius: 10px; border: 1px solid #d8dfea;
  background: #fbfcfe; outline: none; transition: border-color .15s, box-shadow .15s;
}
.lg-field input:focus { border-color: var(--accent); background: #fff; box-shadow: 0 0 0 3px rgba(226, 86, 44, .15); }
.lg-pw { position: relative; }
.lg-pw input { padding-right: 56px; }
.lg-eye {
  position: absolute; right: 6px; top: 50%; transform: translateY(-50%);
  border: 0; background: transparent; color: var(--muted); font-size: 12px; padding: 6px 8px;
}
.lg-eye:hover { color: var(--accent); }
.lg-err {
  margin: 0 0 14px; padding: 9px 12px; border-radius: 8px; font-size: 13px;
  background: #fff1f2; color: #be123c; border: 1px solid #fecdd3;
}
.lg-btn {
  width: 100%; height: 44px; border: 0; border-radius: 10px; color: #fff; font-weight: 700; font-size: 15px;
  background: var(--accent); box-shadow: 0 6px 18px rgba(226, 86, 44, .28);
  transition: filter .15s, transform .05s, background .12s;
}
.lg-btn:hover:not(:disabled) { background: var(--accent-2); filter: brightness(1.02); }
.lg-btn:active:not(:disabled) { transform: translateY(1px); }
.lg-btn:disabled { opacity: .55; cursor: not-allowed; box-shadow: none; }
.lg-note { margin: 18px 0 0; text-align: center; font-size: 12px; color: var(--muted); }
.lg-link {
  display: block; margin: 14px auto 0; border: 0; background: transparent; color: var(--muted); font-size: 12px;
}
.lg-link:hover { color: var(--accent); }
.lg-link:focus-visible, .lg-eye:focus-visible, .lg-btn:focus-visible {
  outline: 2px solid var(--accent); outline-offset: 3px;
}
.lg-card { border: 1px solid #dce5ed; box-shadow: 0 18px 55px rgba(18, 52, 76, .12); }
.lg-field input { transition: border-color .15s, box-shadow .15s, background .15s; }
@media (prefers-reduced-motion: reduce) {
  .lg *, .lg *::before, .lg *::after { animation-duration: .01ms !important; transition-duration: .01ms !important; }
}

@media (max-width: 900px) {
  .lg { grid-template-columns: 1fr; }
  .lg-brand { display: none; }
}
@media (max-width: 480px) {
  .lg-side { padding: 16px; }
  .lg-card { padding: 28px 20px 22px; }
}

/* Tech-console visual layer — presentation only */
.lg { background: #f4f5f7; }
.lg-brand {
  background:
    radial-gradient(820px 560px at 6% 0%, rgba(226, 86, 44, .22) 0%, transparent 60%),
    radial-gradient(600px 420px at 95% 100%, rgba(150, 45, 20, .18) 0%, transparent 60%),
    linear-gradient(160deg, #25282e 0%, #1c1f24 55%, #15171c 100%);
}
.lg-grid {
  background-image:
    linear-gradient(rgba(244, 122, 82, .09) 1px, transparent 1px),
    linear-gradient(90deg, rgba(244, 122, 82, .09) 1px, transparent 1px);
}
.lg-mark { box-shadow: 0 8px 26px rgba(226, 86, 44, .42), 0 0 0 1px rgba(244, 122, 82, .4); }
.lg-logo em { color: #d29a86; }
.lg-feats i { background: #f47a52; box-shadow: 0 0 0 4px rgba(226, 86, 44, .18), 0 0 12px rgba(226, 86, 44, .5); }
.lg-field input:focus { border-color: #e2562c; box-shadow: 0 0 0 3px rgba(226, 86, 44, .16); }
.lg-btn { background: linear-gradient(135deg, #f2683a, #cf471e); box-shadow: 0 6px 20px rgba(226, 86, 44, .34); }
.lg-link:focus-visible, .lg-eye:focus-visible, .lg-btn:focus-visible { outline-color: #e2562c; }
.lg-card { box-shadow: 0 20px 60px rgba(20, 22, 28, .18); }
</style>
