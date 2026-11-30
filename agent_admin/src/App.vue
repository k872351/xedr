<template>
  <div class="app">
    <ConsoleNavigationShell :rail-items="railItems" :section="section" :page="page" :rules-section="rulesSection" :open-event-count="openEventCount"
      :user="user" :user-initial="userInitial" :is-admin="isAdmin" :user-menu-open="userMenuOpen" :menu-visible="menuVisible && section !== 'overview'" :menu-pinned="menuPinned" :section-title="sectionTitle" :menu-groups="menuGroups"
      @nav-enter="onNavEnter" @nav-leave="onNavLeave" @section="setSection($event)" @page="goMenu"
      @toggle-user="userMenuOpen = !userMenuOpen" @password="openPwDialog" @accounts="userMenuOpen = false; goMenu('accounts')" @logout="emit('logout')" @toggle-pin="menuPinned = !menuPinned" />

    <Teleport to="body">
      <ConsoleWorkbenchBar
        :crumbs="workbenchCrumbs"
        :tab-items="tabItems"
        :show-tabs="showTabs"
        :page="page"
        :density="density"
        :theme="theme"
        :menu-open="sideMenuOpen"
        @search="globalSearchOpen = true"
        @activate-tab="activateTab"
        @close-tab="closeTab"
        @close-other-tabs="closeOtherTabs"
        @close-all-tabs="closeAllTabs"
        @toggle-density="toggleDensity"
        @toggle-theme="onToggleTheme"
        @open-theme="onOpenThemeFromMenu"
      >
        <LiveConnectionBadge :connected="liveOk" :age="liveAgo" />
        <SampleInboxPanel
          :open="sampleInboxOpen"
          :notifications="notifyItems"
          :badge-count="notifyBadgeCount"
          @toggle="onToggleNotify"
          @close="sampleInboxOpen = false"
          @download="onSampleInboxDownload"
          @dismiss="dismissNotify"
          @clear-ready="clearReadySamples"
          @refresh="refreshSampleInbox"
          @open-event="onSampleOpenEvent"
          @mark-read="markNotifyRead"
          @mark-all-read="markAllNotifyRead"
        />
      </ConsoleWorkbenchBar>
    </Teleport>
    <ConsoleThemeDrawer
      :open="themeDrawerOpen"
      :theme="theme"
      :density="density"
      :radius="radius"
      :font-scale="fontScale"
      :watermark="watermark"
      :show-tabs="showTabs"
      @close="closeThemeDrawer"
      @set-theme="onThemeDrawerSetTheme"
      @set-density="setDensity"
      @set-radius="setRadius"
      @set-font="setFontScale"
      @set-watermark="setWatermark"
      @set-show-tabs="setShowTabs"
    />
    <div class="workspace" :class="{ 'menu-pinned': menuPinned && section !== 'overview' }" :data-page="page">
      <ConsoleGlobalSearch
        :open="globalSearchOpen"
        :is-admin="isAdmin"
        @close="globalSearchOpen = false"
        @select="goMenu"
      />
      <ConsoleWatermark :enabled="watermark" :username="user?.username || user?.display_name || ''" />
      <ConsoleToastStack
        :error="error"
        :ok-msg="okMsg"
        :resp-toast="respToast"
        :sample-toast="sampleToast"
        @clear-error="clearErrorToast"
        @dismiss="dismissRespToast"
        @sample-action="onSampleToastAction"
        @dismiss-sample="sampleToast = null"
      />

      <!-- ========== 数据概览 ========== -->
      <OverviewPage v-if="page === 'overview'"
        :fleet="{ ovAgentTotal, onlineCount, overviewStats, overviewSparkTl, overviewSparkDns, ovFleetCollapsed }"
        :activity="{ recentThreats, recentRiskTimeline, agents, onlineCount, sevLabel, short, modLabel, fmtTime, cleanSummary, etypeLabel, alertCount }"
        :summary="{ focusCats, ovStatus, ovSevDist, ovTrend, overviewTopMalware, ovTopHosts }"
        @navigate="goPage" @network="openOverviewNetworkView" @toggle="ovFleetCollapsed = !ovFleetCollapsed" @events="goEventsWith"
        @menu="goMenu" @event="openEvent" @timeline="openTimelineFor" @host="openHost">
        <template #header>
        <ConsolePageHeader title="数据概览" description="威胁优先 · 终端态势 · 一键下钻">
          <div class="hd-right">
            <LiveConnectionBadge :connected="liveOk" :age="liveAgo" />
            <button type="button" class="btn ghost-btn" @click="goMenu('attck')">ATT&CK 看板</button>
            <button type="button" class="btn ghost-btn" :disabled="loading" @click="refresh">立即同步</button>
          </div>
        </ConsolePageHeader>
        </template>
      </OverviewPage>

      <!-- ========== 主机时间线 ========== -->
      <section v-else-if="page === 'timeline'" class="page timeline-page">
        <ConsolePageHeader title="主机时间线" :description="`进程创建 / 退出、文件落地等近实时事件 · 共 ${filteredTimeline.length} 条`">
          <div class="hd-right">
            <select v-model="tlAgentId" class="search" @change="loadTimeline">
              <option value="">全部终端</option>
              <option v-for="a in agents" :key="a.agent_id" :value="a.agent_id">{{ a.hostname || short(a.agent_id) }}</option>
            </select>
            <input v-model="tlQ" class="search" placeholder="搜索摘要 / 路径 / PID…" @keyup.enter="loadTimeline" />
            <button type="button" class="btn primary" @click="loadTimeline">查询</button>
          </div>
        </ConsolePageHeader>

        <div class="tl-view-switch" role="tablist" aria-label="时间线视图">
          <button type="button" role="tab" class="tlv" :class="{ on: tlView === 'timeline' }" :aria-selected="tlView === 'timeline'" @click="tlView = 'timeline'">
            事件时间线
          </button>
          <button type="button" role="tab" class="tlv" :class="{ on: tlView === 'tree' }" :aria-selected="tlView === 'tree'" @click="tlView = 'tree'">
            进程视角 <em>{{ tlProcessTree.total }}</em>
          </button>
          <span class="tlv-legend">
            <i data-k="proc" />进程 <i data-k="net" />网络 <i data-k="file" />文件 <i data-k="persist" />持久化 <i data-k="alert" />告警
          </span>
        </div>

        <div class="tl-filters" v-show="tlView === 'timeline'">
          <button
            type="button"
            class="tl-fchip"
            :class="{ on: !tlTypeFilter }"
            @click="tlTypeFilter = ''"
          >全部 <em>{{ timelineTotal }}</em></button>
          <button
            v-for="f in tlTypeOptions"
            :key="f.key"
            type="button"
            class="tl-fchip"
            :class="{ on: tlTypeFilter === f.key }"
            :data-k="f.key"
            @click="tlTypeFilter = tlTypeFilter === f.key ? '' : f.key"
          >{{ f.label }} <em>{{ f.count }}</em></button>
        </div>
        <p class="tl-hint">已过滤 Agent 自身采集命令及同一进程的重复记录；分类计数为全部数据，列表显示最近 300 条。点卡片「详情」查看完整字段。</p>

        <div class="tl-board" v-if="filteredTimeline.length" v-show="tlView === 'timeline'">
          <div class="tl-rail">
            <article
              v-for="t in pagedTimeline"
              :key="t.id"
              class="tl-card"
              :data-s="t.severity"
              :data-k="etypeKind(t.etype)"
              :class="{ open: tlOpenId === t.id }"
            >
              <div class="tl-axis">
                <i class="tl-dot" />
                <span class="tl-line" />
              </div>
              <div class="tl-main" @click="tlOpenId = tlOpenId === t.id ? null : t.id">
                <header class="tl-card-hd">
                  <time>{{ fmtTime(t.ts || t.created_at) }}</time>
                  <span class="tl-etype" :data-k="etypeKind(t.etype)">{{ etypeLabel(t.etype) }}</span>
                  <span class="sev" :data-s="t.severity">{{ sevLabel(t.severity) }}</span>
                  <span class="tl-host">{{ t.hostname || short(t.agent_id) }}</span>
                  <button type="button" class="tl-expand" :aria-expanded="tlOpenId === t.id">
                    {{ tlOpenId === t.id ? '收起' : '详情' }}
                  </button>
                </header>
                <h3 class="tl-title">{{ t.summary }}</h3>
                <div class="tl-preview" v-if="detailPreview(t).length">
                  <span v-for="p in detailPreview(t)" :key="p.k" class="tl-chip">
                    <em>{{ p.k }}</em>{{ p.v }}
                  </span>
                </div>
                <div class="tl-fields" v-if="tlOpenId === t.id" @click.stop>
                  <template v-if="detailGroupsTl(t).length">
                    <section v-for="g in detailGroupsTl(t)" :key="g.title" class="tl-g">
                      <h5>{{ g.title }}<em>{{ g.items.length }}</em></h5>
                      <div class="tl-g-grid">
                        <div v-for="row in g.items" :key="row.key || row.k" class="tl-field" :class="{ wide: row.wide }">
                          <label>{{ row.k }}</label>
                          <div class="tl-fv">
                            <span :title="row.v" :class="{ mono: row.mono }">{{ row.v }}</span>
                            <button v-if="row.wide || row.mono" type="button" class="ev-copy" @click="copyText(row.v)">复制</button>
                          </div>
                        </div>
                      </div>
                    </section>
                  </template>
                  <p v-else class="tl-empty">该事件未携带明细字段（来源 {{ etypeLabel(t.etype) }}）</p>
                  <details v-if="parseTlDetail(t)" class="tl-raw">
                    <summary>原始明细 JSON</summary>
                    <pre>{{ JSON.stringify(parseTlDetail(t), null, 2) }}</pre>
                  </details>
                  <div class="tl-acts">
                    <button type="button" class="btn sm" @click="openTimelineHost(t)">打开主机快照</button>
                    <button v-if="tlPid(t)" type="button" class="btn sm" @click="openTimelineHostPid(t)">定位进程 PID {{ tlPid(t) }}</button>
                    <button v-if="t.agent_id" type="button" class="btn sm" @click="openTimelineThreats(t)">相关威胁</button>
                  </div>
                </div>
              </div>
            </article>
          </div>
          <div class="list-pager tl-pager">
            <span class="pg-info">第 {{ tlPage }} / {{ tlPageCount }} 页 · 共 {{ filteredTimeline.length }} 条</span>
            <div class="pg-acts">
              <select v-model.number="tlPageSize" class="pg-size" @change="tlPage = 1">
                <option :value="10">10 条/页</option>
                <option :value="20">20 条/页</option>
                <option :value="50">50 条/页</option>
              </select>
              <button type="button" class="btn sm" :disabled="tlPage <= 1" @click="tlPage--">上一页</button>
              <button type="button" class="btn sm" :disabled="tlPage >= tlPageCount" @click="tlPage++">下一页</button>
            </div>
          </div>
        </div>
        <div v-else class="panel pad">
          <p class="empty">暂无时间线事件。请确认终端已安装 Agent 且在线上报。</p>
        </div>

        <!-- Process-tree view (derived from the same timeline data) -->
        <div v-if="filteredTimeline.length && tlView === 'tree'" class="tl-tree-board panel pad">
          <div class="tl-tree-head">
            <div>
              <h3>进程视角</h3>
              <p class="hint sm">按 PID 聚合并用父子关系连成进程树 · 共 {{ tlProcessTree.total }} 个进程 / {{ filteredTimeline.length }} 条事件</p>
            </div>
            <span class="muted sm">点节点展开该进程的事件</span>
          </div>
          <div v-if="tlProcessTree.roots.length" class="tl-tree">
            <div
              v-for="entry in tlProcessTree.flat"
              :key="entry.node.key"
              class="tl-tree-node"
              :class="{ child: entry.depth > 0 }"
              :data-s="entry.node.topSeverity"
              :style="{ marginLeft: entry.depth * 26 + 'px' }"
            >
              <div class="tpn-row" @click="tlToggleTreeNode(entry.node.key)">
                <span class="tpn-caret" :class="{ open: tlTreeOpen.has(entry.node.key) }">›</span>
                <span v-if="entry.depth > 0" class="tpn-branch">└</span>
                <span class="tpn-dot" />
                <b class="tpn-name" :title="entry.node.cmd || entry.node.name">{{ entry.node.name }}</b>
                <span v-if="entry.node.pid" class="tpn-pid mono">PID {{ entry.node.pid }}</span>
                <span class="sev" :data-s="entry.node.topSeverity">{{ sevLabel(entry.node.topSeverity) }}</span>
                <em class="tpn-count">{{ entry.node.eventCount }} 条</em>
              </div>
              <div v-if="tlTreeOpen.has(entry.node.key)" class="tpn-events">
                <div v-for="e in entry.node.events" :key="e.id" class="tpn-ev" :data-k="etypeKind(e.etype)">
                  <time>{{ fmtTime(e.ts || e.created_at) }}</time>
                  <span class="tpn-ev-kind">{{ etypeLabel(e.etype) }}</span>
                  <span>{{ e.summary }}</span>
                </div>
                <button type="button" class="btn sm" @click="tlFocusTreeEvents(entry.node)">在时间线中查看</button>
              </div>
            </div>
          </div>
          <p v-else class="empty">当前事件窗口内没有可关联的父子进程关系，切回「事件时间线」查看。</p>
        </div>
      </section>

      <!-- ========== 日志调查 ========== -->
      <section v-else-if="page === 'investigate'" class="page inv-page">
        <header class="inv-top">
          <div class="inv-tabs">
            <button type="button" class="inv-tab brand">日志调查</button>
            <button type="button" class="inv-tab on">新建查询</button>
          </div>
          <div class="inv-top-acts">
            <button type="button" class="btn sm" @click="saveInvQuery" :disabled="!invQ && !invFilters.hostname">保存</button>
            <button type="button" class="btn sm" @click="invShowSaved = !invShowSaved">已保存查询列表</button>
            <button type="button" class="btn sm" @click="invShowHist = !invShowHist">历史查询列表</button>
            <span class="inv-range-lab">时间范围：</span>
            <select v-model="invRange" class="search" @change="runInvestigate">
              <option value="1h">近 1 小时</option>
              <option value="today">今天</option>
              <option value="7d">近 7 天</option>
              <option value="30d">近 30 天</option>
              <option value="all">全部</option>
            </select>
            <span class="muted">刷新频率：关闭</span>
          </div>
        </header>

        <div v-if="invShowSaved || invShowHist" class="inv-saved panel pad">
          <template v-if="invShowSaved">
            <h4>已保存查询</h4>
            <button v-for="(s, i) in invSaved" :key="'s'+i" type="button" class="inv-saved-row" @click="applyInvSaved(s)">
              <b>{{ s.name }}</b><small>{{ s.q || '（仅筛选）' }}</small>
            </button>
            <p v-if="!invSaved.length" class="empty sm">暂无保存</p>
          </template>
          <template v-if="invShowHist">
            <h4>历史查询</h4>
            <button v-for="(s, i) in invHistory" :key="'h'+i" type="button" class="inv-saved-row" @click="applyInvSaved(s)">
              <b>{{ s.at }}</b><small>{{ s.q || s.hostname || '全部' }}</small>
            </button>
            <p v-if="!invHistory.length" class="empty sm">暂无历史</p>
          </template>
        </div>

        <div class="inv-filters panel">
          <div class="inv-fg inv-fg-2">
            <label>事件性质
              <select v-model="invFilters.nature">
                <option value="">全部</option>
                <option value="threat">威胁行为</option>
                <option value="risk">风险行为</option>
                <option value="minor">细微行为</option>
                <option value="surface">攻击面</option>
              </select>
            </label>
            <label>动作类型
              <select v-model="invFilters.etype">
                <option value="">全部</option>
                <option v-for="e in (invFacets.etype || [])" :key="e.id" :value="e.id">{{ etypeLabel(e.id) }} ({{ e.count }})</option>
              </select>
            </label>
            <label>终端名称
              <select v-model="invFilters.hostname">
                <option value="">全部</option>
                <option v-for="h in (invFacets.hostname || [])" :key="h.id" :value="h.id">{{ h.id }} ({{ h.count }})</option>
              </select>
            </label>
            <label>操作系统类型
              <select v-model="invFilters.os">
                <option value="">全部</option>
                <option v-for="os in bhOsOptions" :key="'inv-'+os" :value="os">{{ os }}</option>
              </select>
            </label>
          </div>
          <div v-show="invMoreFilters" class="inv-fg inv-fg-2 inv-more-panel">
            <label>目标实体
              <input v-model="invFilters.entity" class="field" placeholder="全部" />
            </label>
            <label>进程 / 文件路径
              <input v-model="invFilters.path" class="field" placeholder="全部" />
            </label>
            <label>SHA256 / MD5
              <input v-model="invFilters.hash_q" class="field" placeholder="全部" />
            </label>
            <label>威胁阶段
              <select v-model="invFilters.tactic">
                <option value="">全部</option>
                <option v-for="(lab, key) in TACTIC_CN" :key="key" :value="key">{{ lab }}</option>
              </select>
            </label>
            <label>采集来源
              <select v-model="invFilters.source">
                <option value="">全部</option>
                <option value="sysmon">Sysmon</option>
                <option value="etw">ETW</option>
                <option value="security">Security</option>
                <option value="powershell">PowerShell</option>
              </select>
            </label>
            <label>EventID
              <input v-model="invFilters.event_id" class="field mono" placeholder="如 11 / 22" />
            </label>
            <div class="inv-more-quick">
              <span class="inv-more-quick-lab">快捷主题</span>
              <button
                type="button"
                class="chip"
                :class="{ on: invSysmonFileOn }"
                @click="toggleInvSysmonFile"
                title="Sysmon 文件创建 / 落地 / ADS / 删除等"
              >Sysmon</button>
            </div>
          </div>
          <div class="inv-search-row">
            <input
              v-model="invQ"
              class="search grow"
              placeholder="请输入终端名 / 命令行路径 / SHA256 / IP / 域名等常见字段检索"
              @keyup.enter="runInvestigate"
            />
            <button type="button" class="btn" :class="{ on: invMoreFilters }" @click="invMoreFilters = !invMoreFilters">{{ invMoreFilters ? '− 收起筛选' : '+ 更多筛选条件' }}</button>
            <button type="button" class="btn primary" :disabled="invBusy" @click="runInvestigate">{{ invBusy ? '查询中…' : '查询' }}</button>
            <button type="button" class="btn" @click="resetInvestigate">重置</button>
          </div>
        </div>

        <div class="inv-chart panel">
          <div class="inv-chart-hd">
            <span>行为趋势</span>
            <div class="inv-legend">
              <i data-n="threat" />威胁行为
              <i data-n="risk" />风险行为
              <i data-n="minor" />终端行为
            </div>
          </div>
          <div class="inv-bars" v-if="invHist.length">
            <div v-for="b in invHist" :key="b.ts" class="inv-bar-col" :title="`${b.ts} · 共 ${b.total}`">
              <div class="inv-bar-stack">
                <span class="seg threat" :style="{ height: histSegH(b, 'threat') }" />
                <span class="seg risk" :style="{ height: histSegH(b, 'risk') }" />
                <span class="seg minor" :style="{ height: histSegH(b, 'minor') }" />
              </div>
              <em>{{ histTick(b.ts) }}</em>
            </div>
          </div>
          <p v-else class="empty sm inv-chart-empty">查询后显示时间分布</p>
        </div>

        <div class="inv-body panel">
          <div class="inv-cats">
            <button type="button" :class="{ on: !invNatureTab }" @click="setInvNature('')">全部 <em>{{ invCounts.all || 0 }}</em></button>
            <button type="button" :class="{ on: invNatureTab === 'threat' }" @click="setInvNature('threat')">威胁 <em>{{ invCounts.threat || 0 }}</em></button>
            <button type="button" :class="{ on: invNatureTab === 'risk' }" @click="setInvNature('risk')">风险 <em>{{ invCounts.risk || 0 }}</em></button>
            <button type="button" :class="{ on: invNatureTab === 'surface' }" @click="setInvNature('surface')">攻击面收敛 <em>{{ invCounts.surface || 0 }}</em></button>
            <button type="button" :class="{ on: invNatureTab === 'minor' }" @click="setInvNature('minor')">细微 <em>{{ invCounts.minor || 0 }}</em></button>
          </div>
          <div class="inv-topics">
            <span class="inv-topics-lab">关注</span>
            <button
              v-for="t in INV_TOPIC_CHIPS"
              :key="t.id"
              type="button"
              class="chip"
              :class="{ on: invFilters.topic === t.id }"
              @click="setInvTopic(t.id)"
            >{{ t.label }}</button>
          </div>

          <div class="inv-layout" :class="{ open: !!invDetail }">
            <div class="inv-list">
              <p v-if="invBusy" class="hint sm inv-busy-hint">{{ invItems.length ? '刷新中…' : '加载中…' }}</p>
              <template v-if="invItems.length">
                <div class="inv-list-scroll" :class="{ dim: invBusy }">
                  <table>
                    <thead>
                      <tr>
                        <th>时间</th>
                        <th>性质</th>
                        <th>类型</th>
                        <th>摘要</th>
                        <th>主机</th>
                        <th>进程</th>
                        <th>路径 / 命令</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr
                        v-for="it in pagedInvItems"
                        :key="it.id"
                        class="row-click"
                        :class="{ active: invDetailId === it.id }"
                        @click="openInvDetail(it.id)"
                      >
                        <td class="mono">{{ fmtTime(it.ts) }}</td>
                        <td><span class="nat" :data-n="it.nature">{{ natureLabel(it.nature) }}</span></td>
                        <td class="inv-etype-td">
                          <span class="inv-etype">{{ etypeLabel(it.etype) }}</span>
                          <em
                            v-for="tp in (it.topics || [])"
                            :key="tp"
                            class="src-chip topic"
                          >{{ invTopicLabel(tp) }}</em>
                          <em v-if="invRowIsSysmon(it)" class="src-chip sysmon" title="来源含 Sysmon">Sysmon</em>
                          <em v-if="it.detail?.event_id != null && it.detail?.event_id !== ''" class="src-eid" title="EventID">E{{ it.detail.event_id }}</em>
                        </td>
                        <td class="strong" :title="cleanSummary(it.summary)">{{ cleanSummary(it.summary) }}</td>
                        <td>{{ it.hostname || short(it.agent_id) }}</td>
                        <td>{{ it.name || it.detail?.process_name || '—' }} <em v-if="it.pid || it.detail?.pid" class="muted">#{{ it.pid || it.detail?.pid }}</em></td>
                        <td class="muted mono" :title="it.command_line || it.path || it.detail?.path">{{ (it.command_line || it.path || it.detail?.path || '—').slice(0, 64) }}</td>
                      </tr>
                    </tbody>
                  </table>
                </div>
                <ConsoleListPager :page-data="{ page: invPage, pageCount: invPageCount, total: invItems.length }"
                  :page-size="invPageSize" :page-sizes="[10, 20, 50]" @size-change="invPageSize = $event; invPage = 1" @page-change="invPage = $event" />
              </template>
              <p v-else-if="!invBusy" class="empty ov-empty">暂无日志。确认 Agent 在线上报时间线后会自动加载；也可点「查询」。</p>
              <p v-else class="empty ov-empty">正在拉取时间线…</p>
            </div>

            <aside v-if="invDetail" class="inv-detail">
              <div class="inv-dh">
                <div>
                  <b>{{ cleanSummary(invDetail.item?.summary) || '日志详情' }}</b>
                  <small>{{ fmtTime(invDetail.item?.ts) }} · {{ invDetail.item?.hostname || short(invDetail.item?.agent_id) }}</small>
                </div>
                <button type="button" class="icon-x" @click="closeInvDetail">×</button>
              </div>
              <div class="inv-dtabs">
                <button type="button" :class="{ on: invDetailTab === 'info' }" @click="invDetailTab = 'info'">详细信息</button>
                <button type="button" :class="{ on: invDetailTab === 'chain' }" @click="invDetailTab = 'chain'">进程链</button>
                <button v-if="invEntityId" type="button" :class="{ on: invDetailTab === 'entity' }" @click="openEntityTab">进程实体</button>
                <button type="button" :class="{ on: invDetailTab === 'raw' }" @click="invDetailTab = 'raw'">原始日志</button>
              </div>

              <div v-if="invDetailTab === 'entity'" class="inv-dbody">
                <p v-if="entityBusy" class="muted">加载中…</p>
                <p v-else-if="entityErr" class="empty sm">{{ entityErr }}</p>
                <template v-else-if="entityView">
                  <section class="inv-g">
                    <h5>
                      {{ entityView.entity?.name || '进程' }}
                      <em class="pill" :class="{ on: entityView.entity && !entityView.entity.exit_time }" style="margin-left:6px">
                        {{ entityView.entity?.exit_time ? '已退出（墓碑）' : '运行中/未见退出' }}
                      </em>
                    </h5>
                    <div class="inv-kv">
                      <div v-for="f in entityFieldsOf(entityView.entity)" :key="f.k" class="inv-kv-row" :class="{ wide: String(f.v).length > 48 }">
                        <span>{{ f.k }}</span><strong class="mono">{{ f.v }}</strong>
                      </div>
                    </div>
                  </section>
                  <section class="inv-g">
                    <h5>祖先链</h5>
                    <div class="inv-chain">
                      <div v-for="a in [...(entityView.ancestors || [])].reverse()" :key="a.entity_id" class="inv-cnode" :class="{ miss: a.missing }">
                        <i class="dot" />
                        <div>
                          <b class="ent-link" @click="loadEntity(a.entity_id)">{{ a.missing ? '（未记录的祖先）' : (a.name || ('PID ' + a.pid)) }}</b>
                          <span v-if="!a.missing">PID {{ a.pid }} · {{ fmtTime(a.create_time) }}</span>
                          <small v-if="a.command_line" class="mono">{{ a.command_line }}</small>
                        </div>
                      </div>
                      <div class="inv-cnode on">
                        <i class="dot" />
                        <div><b>{{ entityView.entity?.name || '当前进程' }}</b><span>PID {{ entityView.entity?.pid }}</span></div>
                      </div>
                      <div v-for="c in (entityView.children || [])" :key="c.entity_id" class="inv-cnode child">
                        <i class="dot" />
                        <div>
                          <b class="ent-link" @click="loadEntity(c.entity_id)">{{ c.name || ('PID ' + c.pid) }}</b>
                          <span>PID {{ c.pid }} · {{ fmtTime(c.create_time) }}{{ c.exit_time ? ' · 已退出' : '' }}</span>
                        </div>
                      </div>
                    </div>
                  </section>
                  <section class="inv-g">
                    <h5>归属事件（{{ (entityView.events || []).length }}）</h5>
                    <div class="health-chips" style="margin-bottom:6px">
                      <span v-for="(n, k) in (entityView.event_counts || {})" :key="k" class="hchip">{{ etypeLabel(k) }} {{ n }}</span>
                    </div>
                    <div v-for="ev in (entityView.events || []).slice(0, 120)" :key="ev.id" class="ent-ev">
                      <span class="muted">{{ fmtTime(ev.ts) }}</span>
                      <em class="pill" :class="'sev-' + ev.severity">{{ etypeLabel(ev.etype) }}</em>
                      <span>{{ cleanSummary(ev.summary) }}</span>
                    </div>
                    <p v-if="!(entityView.events || []).length" class="empty sm">该实体暂无其他归属事件</p>
                  </section>
                </template>
              </div>

              <div v-else-if="invDetailTab === 'info'" class="inv-dbody">
                <section class="inv-g">
                  <h5>日志信息</h5>
                  <div class="inv-kv">
                    <div v-for="f in (invDetail.info || [])" :key="f.k" class="inv-kv-row">
                      <span>{{ f.k }}</span>
                      <strong>{{ f.k === '摘要' ? cleanSummary(f.v) : (f.v == null || f.v === '' ? '—' : f.v) }}</strong>
                    </div>
                  </div>
                </section>
                <section v-for="g in (invDetail.groups || [])" :key="g.title" class="inv-g">
                  <h5>{{ g.title }}</h5>
                  <div class="inv-kv">
                    <div v-for="f in g.fields" :key="f.k" class="inv-kv-row" :class="{ wide: String(f.v).length > 48 }">
                      <span>{{ DETAIL_LABELS[f.k] || colLabel(f.k) || f.k }}</span>
                      <strong class="mono">
                        {{ f.v }}
                        <button v-if="String(f.v).length > 24" type="button" class="ev-copy" @click="copyText(String(f.v))">复制</button>
                      </strong>
                    </div>
                  </div>
                </section>
                <div class="inv-dacts">
                  <button type="button" class="btn sm" @click="jumpInvTimeline">完整时间线</button>
                  <button type="button" class="btn sm" @click="jumpInvHost">打开主机</button>
                </div>
              </div>

              <div v-else-if="invDetailTab === 'chain'" class="inv-dbody">
                <div v-if="(invDetail.chain || []).length" class="inv-chain">
                  <div
                    v-for="(n, i) in invDetail.chain"
                    :key="i"
                    class="inv-cnode"
                    :class="{ on: n.current, miss: n.missing, child: n.child }"
                  >
                    <i class="dot" />
                    <div>
                      <b>{{ n.name || ('PID ' + n.pid) }}</b>
                      <span>PID {{ n.pid }}<template v-if="n.ppid != null"> · PPID {{ n.ppid }}</template></span>
                      <small v-if="n.path" class="mono">{{ n.path }}</small>
                      <small v-if="n.command_line" class="mono">{{ n.command_line }}</small>
                    </div>
                  </div>
                </div>
                <p v-else class="empty sm">该日志无进程 PID，或同主机时间线不足以还原父子链。</p>
              </div>

              <div v-else class="inv-dbody">
                <pre class="inv-raw">{{ JSON.stringify(invDetail.raw || invDetail.item, null, 2) }}</pre>
                <button type="button" class="btn sm" @click="copyText(JSON.stringify(invDetail.raw || invDetail.item, null, 2))">复制 JSON</button>
              </div>
            </aside>
          </div>
        </div>
      </section>

      <!-- ========== 全局狩猎 ========== -->
      <section v-else-if="page === 'hunt'" class="page">
        <ConsolePageHeader title="威胁狩猎" description="跨主机搜索：时间线 / 快照 / 威胁事件（哈希、路径、命令行等）" />
        <div class="panel pad">
          <div class="hunt-bar">
            <input v-model="huntQ" class="search grow" placeholder="输入 SHA256 / 路径 / 进程名 / 命令片段…" @keyup.enter="runHunt" />
            <button type="button" class="btn primary" :disabled="huntBusy" @click="runHunt">{{ huntBusy ? '搜索中…' : '搜索' }}</button>
          </div>
          <div class="hunt-quick">
            <button type="button" class="chip" @click="huntQ='powershell'; runHunt()">powershell</button>
            <button type="button" class="chip" @click="huntQ='\\\\temp\\\\'; runHunt()">\\temp\\</button>
            <button type="button" class="chip" @click="huntQ='NotSigned'; runHunt()">NotSigned</button>
            <button type="button" class="chip" @click="openHuntModule('process', 'temp')">快照·临时目录进程</button>
            <button type="button" class="chip" @click="openHuntModule('file', 'Public')">快照·Public 文件</button>
          </div>
          <table v-if="huntHits.length">
            <thead><tr><th>来源</th><th>标题</th><th>主机</th><th>模块</th><th>时间</th><th>片段</th></tr></thead>
            <tbody>
              <tr v-for="(h, i) in huntHits" :key="i" class="row-click" @click="openHuntHit(h)">
                <td><span class="tag">{{ h.source }}</span></td>
                <td class="strong">{{ h.title }}</td>
                <td>{{ h.hostname || short(h.agent_id) }}</td>
                <td>{{ modLabel(h.module) || h.module || '—' }}</td>
                <td>{{ fmtTime(h.ts) }}</td>
                <td class="muted" :title="h.snippet">{{ (h.snippet || '').slice(0, 80) }}</td>
              </tr>
            </tbody>
          </table>
          <p v-else-if="huntDone" class="empty">无命中</p>
          <p v-else class="empty sm">输入关键词开始全网狩猎</p>
        </div>
      </section>

      <!-- ========== DNS 狩猎 ========== -->
      <section v-else-if="page === 'dns'" class="page dns-page">
        <ConsolePageHeader title="DNS 狩猎" description="按域名聚合：谁解析过某域名 / 应答 IP 反查 / 解析失败与 DGA；可筛情报命中外联">
          <div class="hd-right">
            <button type="button" class="btn sm" :disabled="dnsBusy" @click="loadDns">{{ dnsBusy ? '刷新中…' : '刷新' }}</button>
            <button type="button" class="btn sm" @click="goMenu('events')">威胁事件 →</button>
          </div>
        </ConsolePageHeader>

        <div class="evt-filter-bar panel pad">
          <label class="evt-fl">
            <span>域名</span>
            <input v-model="dnsDomainQ" class="field mono" placeholder="example.com" @keyup.enter="applyDnsFilters" />
          </label>
          <label class="evt-fl">
            <span>应答 IP</span>
            <input v-model="dnsIpQ" class="field mono" placeholder="1.2.3.4" @keyup.enter="applyDnsFilters" />
          </label>
          <label class="evt-fl">
            <span>进程</span>
            <input v-model="dnsProcQ" class="field" placeholder="powershell" @keyup.enter="applyDnsFilters" />
          </label>
          <label class="evt-fl">
            <span>终端</span>
            <select v-model="dnsAgent" class="field">
              <option value="">全部终端</option>
              <option v-for="a in agents" :key="a.agent_id" :value="a.agent_id">{{ a.hostname || short(a.agent_id) }}</option>
            </select>
          </label>
          <label class="evt-fl">
            <span>职场 / 分组</span>
            <select v-model="dnsGroupId" class="field">
              <option value="">全部</option>
              <option v-for="g in groupItems" :key="g.id" :value="g.id">{{ g.name }}</option>
            </select>
          </label>
          <label class="evt-fl chk-inline">
            <span>条件</span>
            <div class="dns-checks">
              <label class="chk"><input v-model="dnsNx" type="checkbox" /> 仅解析失败</label>
              <label class="chk"><input v-model="dnsDgaOnly" type="checkbox" /> 高 DGA</label>
              <label class="chk"><input v-model="dnsIntelOnly" type="checkbox" /> 情报命中</label>
            </div>
          </label>
          <div class="evt-fl-acts">
            <button type="button" class="btn primary" :disabled="dnsBusy" @click="applyDnsFilters">{{ dnsBusy ? '查询中…' : '查询' }}</button>
            <button type="button" class="btn" @click="resetDnsFilters">重置</button>
          </div>
        </div>

        <div class="dns-summary panel pad">
          <div class="mal-stat"><b>{{ dnsStats.total }}</b><span>域名聚合</span></div>
          <div class="mal-stat"><b>{{ dnsStats.hits }}</b><span>解析次数</span></div>
          <div class="mal-stat"><b>{{ dnsStats.nx }}</b><span>解析失败</span></div>
          <div class="mal-stat"><b>{{ dnsStats.intel }}</b><span>情报命中</span></div>
          <p class="hint sm">
            情报源：<code class="mono">{{ dnsIocMeta.path || 'ioc_data.db' }}</code>
            <template v-if="dnsIocMeta.ok === false">
              · <span class="off">{{ dnsIocMeta.hint || '未加载' }}</span>
            </template>
            <template v-else>
              · 精确匹配域名 / ip_only
              <template v-if="dnsIocMeta.ms != null">（{{ dnsIocMeta.ms }}ms）</template>
            </template>
            ；点「次数」下钻日志，点域名筛威胁事件
          </p>
        </div>

        <div class="panel pad dns-table-panel">
          <p v-if="dnsBusy && !filteredDnsItems.length" class="hint sm" style="margin:0 0 8px">加载中…</p>
          <template v-if="filteredDnsItems.length">
            <div class="table-scroll dns-table-scroll">
              <table class="evt-table">
                <thead>
                  <tr>
                    <th class="sortable" @click="toggleDnsSort('domain')">域名 <i class="sort-ico">{{ dnsSortMark('domain') }}</i></th>
                    <th>主机</th>
                    <th class="sortable" @click="toggleDnsSort('hits')">次数 <i class="sort-ico">{{ dnsSortMark('hits') }}</i></th>
                    <th class="sortable" @click="toggleDnsSort('nx_hits')">失败 <i class="sort-ico">{{ dnsSortMark('nx_hits') }}</i></th>
                    <th class="sortable" @click="toggleDnsSort('max_dga')">DGA <i class="sort-ico">{{ dnsSortMark('max_dga') }}</i></th>
                    <th>情报</th>
                    <th>进程</th>
                    <th>应答</th>
                    <th class="sortable" @click="toggleDnsSort('first_seen')">首次 <i class="sort-ico">{{ dnsSortMark('first_seen') }}</i></th>
                    <th class="sortable" @click="toggleDnsSort('last_seen')">最近 <i class="sort-ico">{{ dnsSortMark('last_seen') }}</i></th>
                  </tr>
                </thead>
                <tbody>
                  <tr
                    v-for="d in pagedDnsItems"
                    :key="d.agent_id + ':' + d.domain"
                    class="row-click"
                    :class="{ 'row-warn': d.nx_hits > 0 || d.max_dga >= 0.7 || d.ioc_hit }"
                    @click="openDnsThreat(d)"
                  >
                    <td class="strong mono" :title="d.domain">{{ d.domain }}</td>
                    <td>{{ d.hostname || short(d.agent_id) }}</td>
                    <td @click.stop>
                      <button
                        type="button"
                        class="log-n"
                        :class="{ hot: Number(d.hits) > 5, multi: Number(d.hits) >= 20 }"
                        :title="`解析 ${d.hits || 0} 次 · 点击查看相关日志`"
                        @click="openDnsLogHits(d)"
                      >{{ d.hits || 0 }}</button>
                    </td>
                    <td>{{ d.nx_hits || '' }}</td>
                    <td>{{ d.max_dga ? Number(d.max_dga).toFixed(2) : '' }}</td>
                    <td class="dns-ioc-cell" @click.stop>
                      <template v-if="d.ioc_hit && (d.ioc_hits || []).length">
                        <div class="dns-ioc-tags" :title="dnsIocTitle(d)">
                          <span
                            v-for="(h, hi) in (d.ioc_hits || []).slice(0, 3)"
                            :key="hi"
                            class="tag judge dns-ioc-tag"
                          >
                            <em class="via">{{ h.via_label || (h.via === 'answer' ? '应答IP' : '域名') }}</em>
                            {{ dnsHitChip(h) }}
                          </span>
                          <span v-if="(d.ioc_hits || []).length > 3" class="muted sm">+{{ (d.ioc_hits || []).length - 3 }}</span>
                        </div>
                        <div v-if="dnsHitTags(d).length" class="dns-ioc-fam">
                          <span v-for="(t, ti) in dnsHitTags(d).slice(0, 4)" :key="ti" class="tag soft">{{ t }}</span>
                        </div>
                      </template>
                      <span v-else-if="d.ioc_hit" class="tag judge" :title="dnsIocTitle(d)">情报</span>
                      <span v-else class="muted">—</span>
                    </td>
                    <td class="muted" :title="(d.processes || []).join(', ')">{{ (d.processes || []).slice(0, 2).join(', ') }}{{ (d.processes || []).length > 2 ? '…' : '' }}</td>
                    <td class="mono muted" :title="(d.answers || []).join('\n')">{{ (d.answers || []).slice(0, 3).join(', ') }}{{ (d.answers || []).length > 3 ? '…' : '' }}</td>
                    <td class="muted">{{ fmtTime(d.first_seen) }}</td>
                    <td class="muted">{{ fmtTime(d.last_seen) }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
            <ConsoleListPager class="dns-pager" :page-data="{ page: dnsPage, pageCount: dnsPageCount, total: filteredDnsItems.length }"
              :page-size="dnsPageSize" :page-sizes="[10, 20, 50]" @size-change="dnsPageSize = $event; dnsPage = 1" @page-change="dnsPage = $event" />
          </template>
          <div v-else-if="!dnsBusy" class="empty ov-empty">
            <p>{{ dnsHasFilter ? '当前筛选下无 DNS 记录' : '暂无 DNS 记录（需要 0.11+ Agent 且 ETW 原生会话可用）' }}</p>
            <div class="row" style="justify-content:center;gap:8px;flex-wrap:wrap">
              <button v-if="dnsHasFilter" type="button" class="btn sm" @click="resetDnsFilters">清除筛选</button>
              <button type="button" class="btn sm" @click="loadDns">重新加载</button>
            </div>
          </div>
        </div>
      </section>

      <!-- ========== 检出行为（图三看板） ========== -->
      <section v-else-if="page === 'behaviors'" class="page behaviors-page">
        <header class="bh-top">
          <h1>检出行为</h1>
          <div class="bh-top-r">
            <span class="muted">时间范围：全部</span>
            <button type="button" class="btn sm" @click="goPage('events')">威胁事件 →</button>
          </div>
        </header>

        <div class="bh-filters panel">
          <select v-model="bhNature" class="search">
            <option value="">事件性质：全部</option>
            <option value="threat">威胁行为</option>
            <option value="risk">风险行为</option>
          </select>
          <select v-model="bhGroup" class="search">
            <option value="">职场 / 分组：全部</option>
            <option v-for="g in groupItems" :key="g.id" :value="g.id">{{ g.name }}</option>
          </select>
          <select v-model="bhOs" class="search">
            <option value="">操作系统：全部</option>
            <option v-for="os in bhOsOptions" :key="os" :value="os">{{ os }}</option>
          </select>
          <select v-model="behaviorSev" class="search">
            <option value="">严重级别：全部</option>
            <option value="critical">严重</option>
            <option value="high">高危</option>
            <option value="medium">中危</option>
            <option value="low">低危</option>
          </select>
          <input v-model="bhQ" class="search grow" placeholder="终端名 / 告警标题 / 路径…" @keyup.enter="bhPage = 1" />
          <select v-model="bhTactic" class="search">
            <option value="">ATT&CK 阶段：全部</option>
            <option v-for="(lab, key) in TACTIC_CN" :key="key" :value="key">{{ lab }}</option>
          </select>
          <button type="button" class="btn primary" @click="bhPage = 1">查询</button>
          <button type="button" class="btn" @click="resetBhFilters">重置</button>
        </div>

        <div class="bh-stats">
          <div class="panel bh-sev">
            <div class="panel-hd bare"><h3>严重级别分布</h3></div>
            <div class="bh-sev-body">
              <div class="bh-sev-row">
                <span class="bh-ico threat">威</span>
                <div class="bh-sev-main">
                  <b>威胁行为 <em>{{ bhThreatN }}</em></b>
                  <div class="bh-bar"><i class="threat" :style="{ width: bhBarPct(bhThreatN) + '%' }" /></div>
                  <small>明确威胁，可进行处置</small>
                </div>
              </div>
              <div class="bh-sev-row">
                <span class="bh-ico risk">险</span>
                <div class="bh-sev-main">
                  <b>风险行为 <em>{{ bhRiskN }}</em></b>
                  <div class="bh-bar"><i class="risk" :style="{ width: bhBarPct(bhRiskN) + '%' }" /></div>
                  <small>可疑行为，用于溯源和关联</small>
                </div>
              </div>
            </div>
          </div>

          <div class="panel bh-stage">
            <div class="panel-hd bare">
              <h3>威胁阶段分布</h3>
              <span class="meta">点击节点或图例筛选 · 已覆盖 {{ bhTacticHitN }} / 12</span>
            </div>
            <div class="bh-wave">
              <svg class="bh-wave-svg" viewBox="0 0 720 140" preserveAspectRatio="none" aria-hidden="true">
                <defs>
                  <linearGradient id="bhWaveGrad" x1="0%" y1="0%" x2="100%" y2="0%">
                    <stop offset="0%" stop-color="#f5c542" />
                    <stop offset="35%" stop-color="#f08a1f" />
                    <stop offset="65%" stop-color="#e11d2e" />
                    <stop offset="100%" stop-color="#94a3b8" />
                  </linearGradient>
                </defs>
                <path
                  class="bh-wave-path"
                  :d="bhWavePath"
                  fill="none"
                  stroke="url(#bhWaveGrad)"
                  stroke-width="22"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                />
              </svg>
              <button
                v-for="(t, i) in bhTacticRing"
                :key="'wn-' + t.key"
                type="button"
                class="bh-wave-node"
                :class="{ on: bhTactic === t.key, hit: t.count > 0, dim: !t.count }"
                :style="bhWaveNodeStyle(i, t)"
                :title="`${t.stageLabel}：${t.count}`"
                @click="bhTactic = bhTactic === t.key ? '' : t.key; bhPage = 1"
              >
                <svg class="bh-ico-svg" viewBox="0 0 24 24" aria-hidden="true">
                  <path :d="stageIconPath(t.icon)" fill="currentColor" />
                </svg>
              </button>
            </div>
            <div class="bh-wave-legend">
              <button
                v-for="(t, i) in bhTacticRing"
                :key="'wl-' + t.key"
                type="button"
                class="bh-leg"
                :class="{ on: bhTactic === t.key, hit: t.count > 0 }"
                @click="bhTactic = bhTactic === t.key ? '' : t.key; bhPage = 1"
              >
                <i :style="{ background: t.color }" />
                <span>{{ i + 1 }}-{{ t.stageLabel }}</span>
                <b>{{ t.count }}</b>
              </button>
            </div>
          </div>

          <div class="panel bh-top">
            <div class="panel-hd bare"><h3>TOP 检出威胁</h3></div>
            <div class="bh-top-list">
              <button
                v-for="(t, i) in bhTopThreats"
                :key="t.title"
                type="button"
                class="bh-top-row"
                @click="bhQ = t.title; bhPage = 1"
              >
                <em>{{ i + 1 }}</em>
                <div class="bh-top-main">
                  <b :title="t.title">{{ t.title }}</b>
                  <i class="bh-bar"><i :style="{ width: bhBarPct(t.count, bhTopMax) + '%' }" /></i>
                </div>
                <strong>{{ t.count }}</strong>
              </button>
              <p v-if="!bhTopThreats.length" class="empty sm">暂无</p>
            </div>
          </div>
        </div>

        <div class="bh-bottom">
          <aside class="panel bh-hosts">
            <div class="panel-hd bare">
              <h3>检出终端 ({{ bhHostList.length }})</h3>
            </div>
            <button type="button" class="term-all" :class="{ on: !bhAgentId }" @click="bhAgentId = ''">全部终端</button>
            <div class="bh-host-scroll">
              <button
                v-for="h in bhHostList"
                :key="h.agent_id"
                type="button"
                class="term-row"
                :class="{ on: bhAgentId === h.agent_id }"
                @click="bhAgentId = h.agent_id; bhPage = 1"
              >
                <i :class="['dot', h.online ? 'on' : '']" />
                <span>{{ h.hostname }}</span>
                <em class="alert-n">{{ h.count }}</em>
              </button>
            </div>
          </aside>

          <div class="panel bh-list">
            <div class="panel-hd bare">
              <h3>检出行为列表 ({{ behaviorEvents.length }})</h3>
              <span class="meta">点行下方看详情 · 「视」进威胁视图</span>
            </div>
            <div class="table-scroll" v-if="pagedBhEvents.length">
              <table class="evt-table">
                <thead>
                  <tr>
                    <th>行为 / 告警</th>
                    <th>级别</th>
                    <th>类型</th>
                    <th>终端</th>
                    <th>用户</th>
                    <th>时间</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  <template v-for="e in pagedBhEvents" :key="e.id">
                    <tr class="row-click" :class="{ on: listFocusId === e.id }" @click="selectListEvent(e)">
                      <td class="strong">{{ e.title }}</td>
                      <td><span class="sev" :data-s="e.severity">{{ sevLabel(e.severity) }}</span></td>
                      <td><span class="tag judge">{{ behaviorKind(e) }}</span></td>
                      <td>{{ e.hostname || short(e.agent_id) }}</td>
                      <td>{{ eventUserHint(e) }}</td>
                      <td>{{ fmtTime(e.updated_at || e.created_at) }}</td>
                      <td class="ops" @click.stop>
                        <button type="button" class="op-ico primary" title="威胁视图" @click="openEvent(e)">视</button>
                      </td>
                    </tr>
                    <tr v-if="listFocusId === e.id && listFocusEvent" class="evt-expand-row">
                      <td colspan="7">
                        <div class="evt-inline">
                          <div class="ep-hd">
                            <div class="ep-title">
                              <span class="sev" :data-s="listFocusEvent.severity">{{ sevLabel(listFocusEvent.severity) }}</span>
                              <b>{{ listFocusEvent.title }}</b>
                            </div>
                            <div class="ep-acts">
                              <button type="button" class="btn sm primary" @click.stop="openEvent(listFocusEvent)">威胁视图 →</button>
                              <button type="button" class="btn sm" @click.stop="openAllow(listFocusEvent)">加白</button>
                              <button type="button" class="btn-text" @click.stop="clearListFocus">收起</button>
                            </div>
                          </div>
                          <div class="bh-expand">
                            <section class="bh-expand-card">
                              <header class="bh-expand-hd">影响终端 / 用户</header>
                              <div class="ed-host-grid">
                                <div class="ed-host-cell">
                                  <span class="ed-k">终端</span>
                                  <div class="ed-host-name">
                                    <i :class="['dot', listFocusAgent?.online ? 'on' : '']" />
                                    <b>{{ listFocusEvent.hostname || listFocusAgent?.hostname || short(listFocusEvent.agent_id) }}</b>
                                    <em :class="listFocusAgent?.online ? 'on' : 'off'">{{ listFocusAgent?.online ? '在线' : '离线' }}</em>
                                  </div>
                                  <div class="ed-host-sub">
                                    <span>IP {{ listFocusAgent?.ip || agentIp(listFocusEvent.agent_id) || '—' }}</span>
                                    <span v-if="listFocusMac">MAC {{ listFocusMac }}</span>
                                  </div>
                                </div>
                                <div class="ed-host-cell">
                                  <span class="ed-k">用户</span>
                                  <div class="ed-user">
                                    <b>{{ listFocusUser || '未知用户' }}</b>
                                    <small v-if="listFocusUserDomain">{{ listFocusUserDomain }}</small>
                                    <small v-else>分组 {{ listFocusGroupLabel }}</small>
                                  </div>
                                </div>
                              </div>
                              <div class="ed-kv bh-expand-kv">
                                <div><span>操作系统</span><b>{{ listFocusOsLabel }}</b></div>
                                <div><span>Agent ID</span><b class="mono">{{ listFocusEvent.agent_id || '—' }}</b></div>
                                <div><span>检测模块</span><b>{{ modLabel(listFocusEvent.module) || '—' }}</b></div>
                                <div><span>判定</span><b>{{ judgeOf(listFocusEvent) }}</b></div>
                              </div>
                            </section>
                            <section class="bh-expand-card bh-expand-main">
                              <header class="bh-expand-hd">
                                行为详情
                                <button v-if="listOverviewExtra.length" type="button" class="ed-more" @click.stop="edMore = !edMore">
                                  {{ edMore ? '收起额外字段' : `展开额外字段（${listOverviewExtra.length}）` }}
                                </button>
                              </header>
                              <div class="bh-field-grid">
                                <div
                                  v-for="r in listBehaviorDetailRows"
                                  :key="'bh-' + r.k"
                                  class="bh-field"
                                  :class="{ wide: r.mono || String(r.v).length > 48, root: r.root }"
                                >
                                  <span>{{ r.k }}</span>
                                  <b :class="{ mono: r.mono }" :title="r.v">{{ r.v }}</b>
                                </div>
                              </div>
                            </section>
                          </div>
                        </div>
                      </td>
                    </tr>
                  </template>
                </tbody>
              </table>
            </div>
            <p v-else class="empty">暂无检出行为</p>
            <ConsoleListPager v-if="behaviorEvents.length" :page-data="{ page: bhPage, pageCount: bhPageCount, total: behaviorEvents.length }"
              :page-size="bhPageSize" :page-sizes="[10, 20, 50]" @size-change="bhPageSize = $event; bhPage = 1" @page-change="bhPage = $event" />
          </div>
        </div>
      </section>

      <!-- ========== 威胁事件 / 恶意文件 ========== -->
      <section v-else-if="page === 'events' || page === 'malware'" class="page events-page" :class="{ 'malware-page': page === 'malware' }">
        <ConsolePageHeader :title="page === 'malware' ? '恶意文件' : '威胁事件'" :description="page === 'malware' ? '文件落地、FIM 变更、带可执行路径/样本的告警（含「规则命中」类文件威胁）；点击行查看详情与隔离处置' : '点击行在右侧查看详情；点「打开威胁视图」进入处置页'" hide-description>
          <div class="hd-right">
            <LiveConnectionBadge :connected="liveOk" :age="liveAgo" compact />
            <select v-if="page === 'malware'" v-model="eventSevFilter" class="search sev-filter">
              <option value="">全部级别</option>
              <option value="critical">严重</option>
              <option value="high">高危</option>
              <option value="medium">中危</option>
              <option value="low">低危</option>
            </select>
            <button
              v-if="selectedEventIds.length"
              type="button"
              class="btn danger"
              @click="removeSelectedEvents"
            >删除所选 ({{ selectedEventIds.length }})</button>
            <button
              v-if="isAdmin && filteredEvents.length"
              type="button"
              class="btn danger"
              @click="removeAllEvents"
            >{{ eventFiltersActive || page === 'malware' ? '删除筛选结果' : '全部删除' }}</button>
          </div>
        </ConsolePageHeader>

        <div v-if="page === 'events'" class="evt-filter-bar panel pad">
          <label class="evt-fl">
            <span>威胁 / 域名</span>
            <input
              v-model="eventQName"
              class="field"
              placeholder="标题、域名、进程…"
              @keyup.enter="applyEventFilters"
            />
          </label>
          <label class="evt-fl">
            <span>职场 / 分组</span>
            <select v-model="eventGroupId" class="field">
              <option value="">全部</option>
              <option v-for="g in groupItems" :key="g.id" :value="g.id">{{ g.name }}</option>
            </select>
          </label>
          <label class="evt-fl">
            <span>严重级别</span>
            <select v-model="eventSevFilter" class="field">
              <option value="">全部</option>
              <option value="critical">严重</option>
              <option value="high">高危</option>
              <option value="medium">中危</option>
              <option value="low">低危</option>
            </select>
          </label>
          <label class="evt-fl">
            <span>威胁类型</span>
            <select v-model="eventTypeFilter" class="field">
              <option value="">全部</option>
              <option v-for="c in FOCUS_DEFS" :key="c.key" :value="c.key">{{ c.label }}</option>
            </select>
          </label>
          <label class="evt-fl grow">
            <span>情报 IP / 域名</span>
            <input
              v-model="eventIocQ"
              class="field mono"
              placeholder="外联 IP 或域名，如 1.2.3.4 / evil.com"
              @keyup.enter="applyEventFilters"
            />
          </label>
          <div class="evt-fl-acts">
            <button type="button" class="btn primary" @click="applyEventFilters">查询</button>
            <button type="button" class="btn" @click="resetEventFilters">重置</button>
          </div>
          <p v-if="eventListScope" class="evt-scope-note">
            正在显示主页「{{ eventListScope === 'endpoint' ? '终端威胁' : '外连威胁' }}」：
            {{ eventListScope === 'endpoint' ? '进程、内存、脚本等终端侧告警' : '网络外联与 DNS 告警' }}。
            <button type="button" class="btn-text" @click="resetEventFilters">查看全部威胁事件</button>
          </p>
        </div>

        <div class="event-layout single">
          <div class="event-main">
            <div v-if="page === 'malware'" class="malware-summary">
              <button
                type="button"
                class="mal-stat"
                :class="{ on: malwareStatFocus === 'all' }"
                title="查看全部文件相关告警"
                @click="onMalwareStatClick('all')"
              >
                <span>文件相关告警</span>
                <b>{{ malwareFileStats.total }}</b>
              </button>
              <button
                type="button"
                class="mal-stat"
                :class="{ on: malwareStatFocus === 'hosts' }"
                title="按涉及终端查看告警"
                @click="onMalwareStatClick('hosts')"
              >
                <span>涉及终端</span>
                <b>{{ malwareFileStats.hosts }}</b>
              </button>
              <button
                type="button"
                class="mal-stat hot"
                :class="{ on: malwareStatFocus === 'high' }"
                title="只看高危 / 严重告警"
                @click="onMalwareStatClick('high')"
              >
                <span>高危及以上</span>
                <b>{{ malwareFileStats.high }}</b>
              </button>
              <p class="mal-note">
                <template v-if="malwareStatFocus === 'high'">当前：高危 / 严重告警。再点一次卡片可取消筛选。</template>
                <template v-else-if="malwareStatFocus === 'hosts'">当前：按涉及终端筛选。再点一次卡片可取消筛选。</template>
                <template v-else-if="malwareStatFocus === 'all'">当前：全部文件相关告警。</template>
                <template v-else>含 FIM、文件落地，以及路径 / 哈希能识别的规则命中。点上方数字可筛选对应告警。</template>
              </p>
            </div>
            <div v-else class="focus-block">
              <div class="focus-title">重点关注事件</div>
              <div class="focus-grid">
                <button
                  v-for="c in focusCats"
                  :key="c.key"
                  type="button"
                  class="focus-card"
                  :class="{ on: focusKey === c.key }"
                  @click="toggleFocusCat(c.key)"
                >
                  <span class="focus-ico" :style="{ background: c.color }">{{ c.short }}</span>
                  <div>
                    <b>{{ c.label }}</b>
                    <em>{{ c.count }} 条 · {{ c.hosts }} 台主机</em>
                  </div>
                </button>
              </div>
            </div>

            <div class="split" :class="{ 'has-detail': !!listFocusEvent }">
              <aside class="term-pane" v-show="!listFocusEvent">
                <div class="term-hd"><b>威胁终端 ({{ eventAgents.length }})</b></div>
                <button type="button" class="term-all" :class="{ on: !eventAgentId }" @click="eventAgentId = ''">全部设备</button>
                <button
                  v-for="a in eventAgents"
                  :key="a.agent_id"
                  type="button"
                  class="term-row"
                  :class="{ on: eventAgentId === a.agent_id }"
                  @click="eventAgentId = a.agent_id"
                >
                  <i :class="['dot', a.online ? 'on' : '']" />
                  <span>{{ a.hostname || short(a.agent_id) }}</span>
                </button>
              </aside>

              <div class="panel table-pane">
                <div class="panel-hd">
                  <h3>{{ page === 'malware' ? '恶意文件告警' : '事件列表' }} ({{ filteredEvents.length }})</h3>
                  <span v-if="eventWorkingSetIncomplete" class="hint">当前筛选仅覆盖已加载工作集，不代表全部历史告警（服务端总数 {{ eventServerTotal ?? '未知' }}）</span>
                </div>
                <div class="table-scroll">
                  <table class="evt-table">
                    <thead>
                      <tr>
                        <th class="chk">
                          <input type="checkbox" :checked="allEventsSelected" @change="toggleSelectAllEvents" />
                        </th>
                        <th>事件名称</th>
                        <th v-if="page !== 'malware' && !listFocusEvent" class="mono">执行命令（摘要）</th>
                        <th v-if="page === 'malware' && !listFocusEvent">文件路径 / 样本</th>
                        <th class="sortable" @click="toggleEventSort('severity')">
                          严重级别 <i class="sort-ico">{{ sortMark('severity') }}</i>
                        </th>
                        <th v-if="!listFocusEvent && page !== 'malware'">判定结果</th>
                        <th>影响终端</th>
                        <th
                          v-if="!listFocusEvent"
                          class="sortable"
                          @click="toggleEventSort('hit_count')"
                        >
                          告警日志数 <i class="sort-ico">{{ sortMark('hit_count') }}</i>
                        </th>
                        <th class="sortable" @click="toggleEventSort('updated_at')">
                          上次活跃 <i class="sort-ico">{{ sortMark('updated_at') }}</i>
                        </th>
                        <th v-if="!listFocusEvent" class="sortable" @click="toggleEventSort('created_at')">
                          首次发现 <i class="sort-ico">{{ sortMark('created_at') }}</i>
                        </th>
                        <th>操作</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr
                        v-for="e in pagedEvents"
                        :key="e.id"
                        class="row-click"
                        :class="{ on: listFocusId === e.id }"
                        @click="selectListEvent(e)"
                      >
                        <td class="chk" @click.stop>
                          <input type="checkbox" :checked="selectedEventIds.includes(e.id)" @change="toggleEventSelect(e.id)" />
                        </td>
                        <td class="strong">{{ e.title }}</td>
                        <td v-if="page !== 'malware' && !listFocusEvent" class="mono muted cmd-col" :title="eventCmdSummary(e)">{{ eventCmdSummary(e) || '—' }}</td>
                        <td v-if="page === 'malware' && !listFocusEvent" class="mono muted" :title="eventFileHint(e)">{{ shortPath(eventFileHint(e)) }}</td>
                        <td><span class="sev" :data-s="e.severity">{{ sevLabel(e.severity) }}</span></td>
                        <td v-if="!listFocusEvent && page !== 'malware'"><span class="tag judge">{{ judgeOf(e) }}</span></td>
                        <td>{{ e.hostname || short(e.agent_id) }}</td>
                        <td v-if="!listFocusEvent" @click.stop>
                          <button
                            type="button"
                            class="log-n"
                            :class="{ hot: eventLogCount(e) > 1, multi: eventLogCount(e) >= 5 }"
                            :title="eventLogCount(e) > 1 ? `累计命中 ${eventLogCount(e)} 次 · 点击查看相关日志` : '首次命中 · 点击查看相关日志'"
                            @click="openEventLogHits(e)"
                          >{{ eventLogCount(e) }}</button>
                        </td>
                        <td>{{ fmtTime(e.updated_at || e.created_at) }}</td>
                        <td v-if="!listFocusEvent">{{ fmtTime(e.created_at) }}</td>
                        <td class="ops" @click.stop>
                          <div class="op-group">
                            <button type="button" class="op-ico primary" title="威胁视图" @click="openEvent(e)">视</button>
                            <button type="button" class="op-ico" title="加白" @click="openAllow(e)">白</button>
                            <button type="button" class="op-ico" title="删除" @click="removeEvent(e)">删</button>
                          </div>
                        </td>
                      </tr>
                    </tbody>
                  </table>
                  <div v-if="!filteredEvents.length" class="empty ov-empty">
                    <p>{{ page === 'malware' ? '暂无文件类威胁告警' : (eventFiltersActive ? '当前筛选下无威胁事件' : '暂无威胁事件') }}</p>
                    <div class="row" style="justify-content:center;gap:8px;flex-wrap:wrap">
                      <button v-if="eventFiltersActive" type="button" class="btn sm" @click="resetEventFilters">清除筛选</button>
                      <button type="button" class="btn sm" @click="loadEvents(true, true)">重新同步</button>
                    </div>
                  </div>
                </div>
                <ConsoleListPager v-if="filteredEvents.length" :page-data="{ page: evtPage, pageCount: evtPageCount, total: filteredEvents.length }"
                  :page-size="evtPageSize" :page-sizes="[10, 20, 50]" @size-change="evtPageSize = $event; evtPage = 1" @page-change="evtPage = $event" />
              </div>

              <aside v-if="listFocusEvent" class="panel ed-side">
                <div class="ed-top">
                  <div class="ed-top-l">
                    <b>威胁事件概览</b>
                    <div class="ed-nav">
                      <button type="button" class="btn-text" :disabled="!listFocusHasPrev" @click="navListFocus(-1)">上一条</button>
                      <button type="button" class="btn-text" :disabled="!listFocusHasNext" @click="navListFocus(1)">下一条</button>
                      <button type="button" class="ed-x" title="关闭" @click="clearListFocus">×</button>
                    </div>
                  </div>
                  <div class="ed-hero">
                    <span class="ed-shield">!</span>
                    <div class="ed-hero-main">
                      <h2 :title="listFocusEvent.title">{{ listFocusEvent.title }}</h2>
                      <div class="ed-hero-meta">
                        <span class="sev" :data-s="listFocusEvent.severity">{{ sevLabel(listFocusEvent.severity) }}</span>
                        <span class="ed-st" :data-s="listFocusEvent.status">{{ statusLabel(listFocusEvent.status) }}</span>
                        <span class="muted">{{ judgeOf(listFocusEvent) }}</span>
                      </div>
                      <button type="button" class="btn primary ed-open" @click="openEvent(listFocusEvent)">打开威胁视图</button>
                    </div>
                  </div>
                </div>

                <div class="ed-scroll">
                  <section class="ed-card" :class="{ folded: edFold.overview }">
                    <header class="ed-card-hd" @click="edFold.overview = !edFold.overview">
                      <b>威胁事件概览</b>
                      <i>{{ edFold.overview ? '+' : '−' }}</i>
                    </header>
                    <div v-show="!edFold.overview" class="ed-card-bd">
                      <dl class="ed-dl">
                        <div v-for="r in listOverviewCore" :key="'oc-' + r.k">
                          <dt>{{ r.k }}</dt>
                          <dd :class="{ mono: r.mono, 'ed-root': r.root }" :title="r.v">{{ r.v }}</dd>
                        </div>
                      </dl>
                      <template v-if="listOverviewExtra.length">
                        <button type="button" class="ed-more" @click.stop="edMore = !edMore">
                          {{ edMore ? '收起额外字段' : `查看更多（${listOverviewExtra.length}）` }} ▾
                        </button>
                        <dl v-if="edMore" class="ed-dl ed-dl-extra">
                          <div v-for="r in listOverviewExtra" :key="'oe-' + r.k">
                            <dt>{{ r.k }}</dt>
                            <dd :class="{ mono: r.mono }" :title="r.v">{{ r.v }}</dd>
                          </div>
                        </dl>
                      </template>
                    </div>
                  </section>

                  <section class="ed-card" :class="{ folded: edFold.host }">
                    <header class="ed-card-hd" @click="edFold.host = !edFold.host">
                      <b>影响终端 / 用户</b>
                      <i>{{ edFold.host ? '+' : '−' }}</i>
                    </header>
                    <div v-show="!edFold.host" class="ed-card-bd">
                      <div class="ed-host-grid">
                        <div class="ed-host-cell">
                          <span class="ed-k">终端</span>
                          <div class="ed-host-name">
                            <i :class="['dot', listFocusAgent?.online ? 'on' : '']" />
                            <b>{{ listFocusEvent.hostname || listFocusAgent?.hostname || short(listFocusEvent.agent_id) }}</b>
                            <em :class="listFocusAgent?.online ? 'on' : 'off'">{{ listFocusAgent?.online ? '在线' : '离线' }}</em>
                          </div>
                          <div class="ed-host-sub">
                            <span>IP {{ listFocusAgent?.ip || agentIp(listFocusEvent.agent_id) || '—' }}</span>
                            <span v-if="listFocusMac">MAC {{ listFocusMac }}</span>
                          </div>
                        </div>
                        <div class="ed-host-cell">
                          <span class="ed-k">用户</span>
                          <div class="ed-user">
                            <b>{{ listFocusUser || '未知用户' }}</b>
                            <small v-if="listFocusUserDomain">{{ listFocusUserDomain }}</small>
                            <small v-else-if="listFocusGroupLabel && listFocusGroupLabel !== '—'">分组 {{ listFocusGroupLabel }}</small>
                          </div>
                        </div>
                      </div>
                      <div class="ed-kv">
                        <div><span>操作系统</span><b>{{ listFocusOsLabel }}</b></div>
                        <div><span>职场 / 分组</span><b>{{ listFocusGroupLabel }}</b></div>
                        <div><span>最近登录</span><b>{{ listFocusUser || '—' }}</b></div>
                        <div><span>Agent</span><b class="mono">{{ short(listFocusEvent.agent_id) }}</b></div>
                      </div>
                    </div>
                  </section>

                  <section
                    v-if="connectionInstancesOf(listEvidenceFlat, listEventEvidence).length"
                    class="ed-card"
                    :class="{ folded: edFold.net }"
                  >
                    <header class="ed-card-hd" @click="edFold.net = !edFold.net">
                      <b>外联实例 ({{ connectionInstancesOf(listEvidenceFlat, listEventEvidence).length }})</b>
                      <i>{{ edFold.net ? '+' : '−' }}</i>
                    </header>
                    <div v-show="!edFold.net" class="ed-card-bd">
                      <div class="ed-beh">
                        <article
                          v-for="(c, i) in connectionInstancesOf(listEvidenceFlat, listEventEvidence)"
                          :key="'net-' + i"
                          class="ed-beh-row"
                        >
                          <span class="ed-file-ico">联</span>
                          <div class="ed-beh-main">
                            <b class="mono" :title="connectionInstanceLabel(c)">{{ connectionInstanceLabel(c) }}</b>
                            <small>{{ connectionInstanceSub(c) }}</small>
                          </div>
                        </article>
                      </div>
                    </div>
                  </section>

                  <section class="ed-card" :class="{ folded: edFold.alert }">
                    <header class="ed-card-hd" @click="edFold.alert = !edFold.alert">
                      <b>关键告警</b>
                      <i>{{ edFold.alert ? '+' : '−' }}</i>
                    </header>
                    <div v-show="!edFold.alert" class="ed-card-bd">
                      <div class="ed-tabs">
                        <button type="button" :class="{ on: edAlertTab === 'behavior' }" @click="edAlertTab = 'behavior'">
                          告警行为 ({{ listAlertBehaviors.length }})
                        </button>
                        <button type="button" :class="{ on: edAlertTab === 'file' }" @click="edAlertTab = 'file'">
                          恶意文件 ({{ listMaliciousFiles.length }})
                        </button>
                      </div>
                      <p class="hint sm ed-prev-hint">
                        第 1 条为当前告警。
                        <template v-if="isBuildingBlockUpgrade(listEvidenceFlat, listEventEvidence)">多阶段告警会展开其积木子告警（含进程/路径/命令行摘要），点击可跳转。</template>
                        <template v-else>其余仅当同终端、±2h 内且<strong>同规则 ID / 同路径 / 同 PID / 同标题对象（如 · 后文件名）/ 同注册表键</strong> 时才出现</template>
                      </p>
                      <div v-if="edAlertTab === 'behavior'" class="ed-beh">
                        <article
                          v-for="b in listAlertBehaviors"
                          :key="'beh-' + (b.eventId ?? b.title)"
                          class="ed-beh-row"
                          :class="{ current: b.isCurrent, clickable: !b.isCurrent && b.eventId }"
                          @click="!b.isCurrent && b.eventId && openEventById(b.eventId)"
                        >
                          <span class="sev" :data-s="b.severity">{{ sevLabel(b.severity) }}</span>
                          <div class="ed-beh-main">
                            <b :title="b.title">
                              {{ b.title }}
                              <i v-if="b.isCurrent" class="ed-cur-tag">当前</i>
                              <i v-else-if="b.fromBuildingBlock" class="ed-cur-tag bb">积木</i>
                            </b>
                            <small>{{ b.sub }}</small>
                            <em>{{ b.time }}</em>
                            <div v-if="b.fromBuildingBlock && b.detail" class="ed-bb-extra">
                              <code v-if="b.detail.command_line" :title="b.detail.command_line">{{ b.detail.command_line }}</code>
                              <code v-else-if="b.detail.path" :title="b.detail.path">{{ b.detail.path }}</code>
                              <code v-else-if="b.detail.reg_key" :title="b.detail.reg_key">{{ b.detail.reg_key }}{{ b.detail.value_name ? ' → ' + b.detail.value_name : '' }}{{ b.detail.value ? ' = ' + b.detail.value : '' }}</code>
                            </div>
                          </div>
                        </article>
                        <p v-if="!listAlertBehaviors.length" class="empty sm">暂无关联告警行为</p>
                        <p v-else-if="listAlertBehaviors.length === 1" class="hint sm">仅展示当前告警；同终端 ±2h 内未找到规则/路径/标题强相关的其它事件</p>
                      </div>
                      <div v-else class="ed-beh">
                        <article v-for="(f, i) in listMaliciousFiles" :key="'mf-' + i" class="ed-beh-row">
                          <span class="ed-file-ico">文</span>
                          <div class="ed-beh-main">
                            <b class="mono" :title="f.name">{{ f.name }}</b>
                            <small class="mono" :title="f.path">{{ f.path }}</small>
                            <small v-if="f.extra" class="mono">{{ f.extra }}</small>
                            <em v-if="f.sourceTitle" class="ed-file-src">来自：{{ f.sourceTitle }}</em>
                          </div>
                        </article>
                        <p v-if="!listMaliciousFiles.length" class="empty sm">当前关联告警中无路径/样本（如纯注册表、网络类）— 请查看「告警行为」</p>
                        <p v-else-if="listAlertBehaviors.length > listMaliciousFiles.length" class="hint sm">注册表、父链缺失等告警不会出现在此列表；每条文件均标注来源告警。</p>
                      </div>
                    </div>
                  </section>

                  <section class="ed-card" :class="{ folded: edFold.judge }">
                    <header class="ed-card-hd" @click="edFold.judge = !edFold.judge">
                      <b>威胁研判</b>
                      <i>{{ edFold.judge ? '+' : '−' }}</i>
                    </header>
                    <div v-show="!edFold.judge" class="ed-card-bd">
                      <div class="ed-kv">
                        <div><span>判定结果</span><b>{{ judgeOf(listFocusEvent) }}</b></div>
                        <div><span>处置状态</span><b>{{ statusLabel(listFocusEvent.status) }}</b></div>
                        <div>
                          <span>严重级别</span>
                          <b><span class="sev" :data-s="listFocusEvent.severity">{{ sevLabel(listFocusEvent.severity) }}</span></b>
                        </div>
                        <div><span>检测模块</span><b>{{ modLabel(listFocusEvent.module) || '—' }}</b></div>
                        <div><span>事件类型</span><b class="mono">{{ listEvidenceFlat.etype || listEventEvidence.etype || listInferredEtype || '—' }}</b></div>
                        <div><span>规则 ID</span><b class="mono">{{ listEventEvidence.rule_id || listEvidenceFlat.watch || '—' }}</b></div>
                        <div class="span2"><span>匹配特征</span><b class="mono">{{ listEventEvidence.matched || '—' }}</b></div>
                        <div class="span2"><span>首次 / 活跃</span><b>{{ fmtTime(listFocusEvent.created_at) }} · {{ fmtTime(listFocusEvent.updated_at || listFocusEvent.created_at) }}</b></div>
                        <div v-if="isBuildingBlockUpgrade(listEvidenceFlat, listEventEvidence)" class="span2">
                          <span>研判提示</span>
                          <b>{{ listEvidenceFlat.investigation || listEventEvidence.investigation || '多阶段积木升级，请查看告警行为中的积木子告警。' }}</b>
                        </div>
                        <div v-if="isBuildingBlockUpgrade(listEvidenceFlat, listEventEvidence)">
                          <span>战术</span>
                          <b>{{ (listEvidenceFlat.tactics || listEventEvidence.tactics || []).join(' · ') || '—' }}</b>
                        </div>
                        <div v-if="isBuildingBlockUpgrade(listEvidenceFlat, listEventEvidence)">
                          <span>窗口 / 子告警</span>
                          <b>{{ listEvidenceFlat.window_sec || listEventEvidence.window_sec || 1800 }}s · {{ buildingBlockHitsOf(listEvidenceFlat, listEventEvidence).length }} 条</b>
                        </div>
                      </div>
                      <div class="ed-acts">
                        <button type="button" class="btn sm primary" @click="openEvent(listFocusEvent)">打开威胁视图</button>
                        <button type="button" class="btn sm" @click="openAllow(listFocusEvent)">加白</button>
                        <button type="button" class="btn sm" @click="openTimelineFor(listFocusEvent.agent_id)">时间线</button>
                      </div>
                    </div>
                  </section>
                </div>
              </aside>
            </div>
          </div>
        </div>
      </section>

      <!-- ========== 威胁详情（威胁图 + 右侧视图） ========== -->
      <section v-else-if="page === 'threat-view' && activeEvent" class="page threat-detail">
        <div class="tv-crumb">
          <button type="button" class="btn-text" @click="closeThreat">威胁事件</button>
          <span>/</span>
          <em>威胁事件详情：#{{ activeEvent.id }}</em>
        </div>

        <header class="tv-head">
          <div class="tv-head-main">
            <span class="tv-warn">⚠</span>
            <div>
              <h1>{{ activeEvent.title }}</h1>
              <div class="tv-meta">
                <span class="sev" :data-s="activeEvent.severity">{{ sevLabel(activeEvent.severity) }}</span>
                <span>发现 {{ fmtTime(activeEvent.created_at) }}</span>
                <span>活跃 {{ fmtTime(activeEvent.updated_at || activeEvent.created_at) }}</span>
                <span>{{ activeEvent.hostname || short(activeEvent.agent_id) }} · {{ agentIp(activeEvent.agent_id) }}</span>
              </div>
            </div>
          </div>
          <div class="tv-head-actions">
            <button v-if="canRespond" type="button" class="btn danger" :disabled="respBusy" @click="doResponse('kill_process')">结束进程</button>
            <button v-if="canRespond" type="button" class="btn" @click="threatTab = 'response'; loadRespCommands()">处置与跳转</button>
            <button type="button" class="btn" @click="threatTab = 'story'; loadAttackStory()">攻击时间线</button>
            <button type="button" class="btn" @click="closeThreat">返回列表</button>
            <span class="tv-act-hint">攻击时间线按本机相关威胁与时间线事件串联</span>
          </div>
        </header>

        <div class="tv-tabs">
          <div class="tv-tab-list">
            <button type="button" class="tv-tab" :class="{ on: threatTab === 'graph' }" @click="threatTab = 'graph'">威胁视图</button>
            <button type="button" class="tv-tab" :class="{ on: threatTab === 'story' }" @click="threatTab = 'story'; loadAttackStory()">攻击时间线</button>
            <button type="button" class="tv-tab" :class="{ on: threatTab === 'evidence' }" @click="threatTab = 'evidence'">证据详情</button>
            <button type="button" class="tv-tab" :class="{ on: threatTab === 'response' }" @click="threatTab = 'response'; loadRespCommands()">
              处置结果
              <em v-if="respPendingCount" class="tab-n">{{ respPendingCount }}</em>
            </button>
          </div>
          <div class="tv-tree-bar" v-show="threatTab === 'graph'">
            <label class="tv-tree-opt"><input type="checkbox" v-model="tvShowDotted" /> 虚线关联</label>
            <label class="tv-tree-opt"><input type="checkbox" v-model="tvReadable" /> 增强可读</label>
            <button type="button" class="btn sm" :disabled="threatTreeBusy" @click="loadThreatProcessTree">刷新进程树</button>
          </div>
        </div>

        <div class="tv-body">
          <div class="tv-canvas graph" v-show="threatTab === 'graph'">
            <div class="tv-graph-banner">
              <div class="tv-graph-banner-l">
                <span class="sev lg" :data-s="activeEvent.severity">{{ sevLabel(activeEvent.severity) }}</span>
                <span class="tv-graph-banner-t">攻击链概览</span>
                <span class="muted">{{ judgeOf(activeEvent) }}</span>
              </div>
              <div class="tv-canvas-tools">
                <span class="chip soft">逻辑关系</span>
                <span class="chip soft">{{ modLabel(activeEvent.module) || '检测模块' }}</span>
                <span v-if="eventAttck.technique" class="chip soft atk">{{ eventAttck.technique }}</span>
              </div>
            </div>
            <div v-if="threatDropChainSteps.length >= 2" class="tv-drop-chain">
              <div class="tv-drop-head">
                <span class="tv-drop-title">释放 / 投递链</span>
                <span class="muted">父进程 → 写文件 → 子进程（告警前后时间窗口）</span>
              </div>
              <div class="tv-drop-row">
                <template v-for="(s, i) in threatDropChainSteps" :key="s.id || i">
                  <div v-if="i > 0" class="tv-drop-edge">
                    <em>{{ threatDropEdgeLabel(i) }}</em>
                    <span class="line" />
                  </div>
                  <div
                    class="tv-drop-node"
                    :class="[s.kind, s.role, { hit: s.is_hit }]"
                    @click="s.is_hit && (threatPanelNode = 'hit')"
                  >
                    <span class="tv-drop-kind">{{ threatDropKindLabel(s) }}</span>
                    <b :title="s.path || s.name">{{ s.name }}</b>
                    <small v-if="s.kind === 'proc' && s.pid">PID {{ s.pid }}</small>
                    <small v-else-if="s.path" :title="s.path">{{ shortPath(s.path) }}</small>
                  </div>
                </template>
              </div>
            </div>
            <div class="tv-graph-wrap">
              <div class="tv-graph-stage" :style="{ transform: `scale(${tvZoom})` }">
                <p v-if="threatTreeBusy" class="empty sm">进程树加载中…</p>
                <template v-else-if="threatGraphLayout.layers.length">
                  <div class="tv-graph-host">
                    <span class="tv-proc-ico host">🖥</span>
                    <div>
                      <b>{{ activeEvent.hostname || short(activeEvent.agent_id) }}</b>
                      <small>{{ agentIp(activeEvent.agent_id) }} · {{ judgeOf(activeEvent) }}</small>
                    </div>
                  </div>
                  <div
                    class="tv-graph-scroll"
                    :style="{ width: threatGraphLayout.width + 'px', height: threatGraphLayout.height + 'px' }"
                  >
                    <svg
                      class="tv-graph-svg"
                      :class="{ dotted: tvShowDotted }"
                      :width="threatGraphLayout.width"
                      :height="threatGraphLayout.height"
                      aria-hidden="true"
                    >
                      <defs>
                        <marker
                          id="tv-graph-arrow"
                          markerWidth="8"
                          markerHeight="8"
                          refX="7"
                          refY="4"
                          orient="auto"
                          markerUnits="strokeWidth"
                        >
                          <path d="M0,0 L8,4 L0,8 z" fill="context-stroke" />
                        </marker>
                      </defs>
                      <path
                        v-for="(p, i) in threatGraphLayout.paths"
                        :key="'tg-' + i"
                        class="tv-graph-edge"
                        :class="{ repaired: p.repaired, hot: p.hot }"
                        :d="p.d"
                        fill="none"
                        :stroke="p.repaired ? '#f97316' : (p.hot ? '#f87171' : '#64748b')"
                        stroke-width="2.5"
                        stroke-linecap="round"
                        :stroke-dasharray="(tvShowDotted || p.repaired) ? '7 5' : '0'"
                        marker-end="url(#tv-graph-arrow)"
                      />
                    </svg>
                    <div class="tv-graph-cols">
                      <div
                        v-for="(col, ci) in threatGraphLayout.layers"
                        :key="'col-' + ci"
                        class="tv-graph-col"
                        :style="{ width: threatGraphLayout.colW + 'px', minHeight: threatGraphLayout.height + 'px' }"
                      >
                        <div
                          v-for="n in col"
                          :key="n.id"
                          class="tv-proc-node"
                          :class="{
                            hit: n.is_hit,
                            on: n.is_hit && threatPanelNode === 'hit',
                            readable: tvReadable,
                            missing: n.synthetic || n.missing,
                          }"
                          :style="threatNodeStyle(n.id)"
                          @click="onThreatGraphNode(n)"
                        >
                          <button
                            v-if="threatTreeHasKids(n.id)"
                            type="button"
                            class="tv-proc-fold"
                            @click.stop="toggleThreatTreeNode(n.id)"
                          >{{ tvTreeExpanded[n.id] === false ? '+' : '−' }}</button>
                          <span class="tv-proc-ico">⚙</span>
                          <b :title="n.name">{{ n.name }}</b>
                          <small>PID {{ n.pid }}<template v-if="n.exit_time"> · 已退出</template></small>
                          <small
                            v-if="n.command_line"
                            class="tv-proc-cmd mono"
                            :class="{ hit: n.is_hit }"
                            :title="n.command_line"
                          >{{ n.command_line }}</small>
                          <small v-else-if="n.path" class="tv-proc-cmd mono" :title="n.path">{{ n.path }}</small>
                          <em v-if="n.is_hit" class="tv-hit-tag">威胁命中</em>
                        </div>
                      </div>
                    </div>
                  </div>
                </template>
                <div v-else class="tv-flow-stage">
                  <div class="tv-flow">
                    <template v-for="(n, i) in graphNodes" :key="n.key">
                      <div v-if="i > 0" class="tvf-edge" :class="{ hot: n.tone === 'hit' }">
                        <em>{{ n.edge }}</em>
                        <span class="line" />
                      </div>
                      <div
                        class="tvf-node"
                        :class="[n.tone, { on: n.tone === 'hit' && threatPanelNode === 'hit' }]"
                        @click="n.tone === 'hit' && (threatPanelNode = 'hit')"
                      >
                        <span class="tvf-stage-no">{{ i + 1 }}</span>
                        <div class="tvf-node-main">
                          <div class="tvf-node-top">
                            <span class="tvf-kind">{{ n.kind }}</span>
                            <span v-if="n.tone === 'hit'" class="tvf-when">发现 {{ fmtTime(activeEvent.created_at) }}</span>
                          </div>
                          <b :title="n.title">{{ n.title }}</b>
                          <small v-if="n.sub" :title="n.sub">{{ n.sub }}</small>
                          <div v-if="n.meta && n.meta.length" class="tvf-meta">
                            <span v-for="m in n.meta" :key="m.k" :class="m.cls"><i>{{ m.k }}</i>{{ m.v }}</span>
                          </div>
                        </div>
                      </div>
                    </template>
                  </div>
                </div>
              </div>
              <aside class="tv-graph-tools">
                <button type="button" title="放大" @click="tvZoom = Math.min(1.45, +(tvZoom + 0.1).toFixed(2))">+</button>
                <button type="button" title="缩小" @click="tvZoom = Math.max(0.55, +(tvZoom - 0.1).toFixed(2))">−</button>
                <button type="button" title="重置视图" @click="tvZoom = 1">⟲</button>
              </aside>
            </div>
            <div class="tv-graph-foot">
              <div class="tvf-rule">
                <div class="tvf-rule-item span4">
                  <label>规则名称</label>
                  <b>{{ displayRuleTitle(activeEvent) }}</b>
                </div>
                <div class="tvf-rule-item span2">
                  <label>规则 ID</label>
                  <b class="mono">{{ eventEvidence.rule_id || '—' }}</b>
                </div>
                <div class="tvf-rule-item span3">
                  <label>规则来源</label>
                  <b>{{ ruleSourceLabel }}</b>
                </div>
                <div class="tvf-rule-item span3">
                  <label>判定结果</label>
                  <b class="judge">{{ judgeOf(activeEvent) }}</b>
                </div>
                <div class="tvf-rule-item wide">
                  <label>匹配特征</label>
                  <b class="mono">{{ eventEvidence.matched || evidencePath || '—' }}</b>
                </div>
                <div class="tvf-rule-item span4">
                  <label>影响终端</label>
                  <b>{{ activeEvent.hostname || short(activeEvent.agent_id) }} · {{ agentIp(activeEvent.agent_id) }}</b>
                </div>
                <div class="tvf-rule-item span4">
                  <label>ATT&CK</label>
                  <b>{{ eventAttck.technique ? techChip(eventAttck.technique, eventAttck.label) : '—' }}</b>
                </div>
                <div class="tvf-rule-item span4">
                  <label>检测模块</label>
                  <b>{{ modLabel(activeEvent.module) || '—' }}</b>
                </div>
              </div>
              <p class="tv-canvas-hint">阶段链自上而下展开 · 点击「威胁命中」节点在右侧查看对象详情与处置；± 折叠子进程</p>
            </div>
          </div>

          <div class="tv-canvas story-pane" v-show="threatTab === 'story'">
            <div class="panel-hd bare">
              <h3>攻击时间线</h3>
              <button type="button" class="btn sm" @click="loadAttackStory">刷新</button>
            </div>
            <div v-if="storyTech.length" class="story-techs">
              <span v-for="t in storyTech" :key="t.id" class="stech" :title="t.tactic || ''">{{ techChip(t.id, t.label) }}</span>
            </div>
            <div v-if="storyNodes.length" class="story-chain">
              <article v-for="(n, i) in storyNodes" :key="i" class="story-node" :data-k="n.kind">
                <div class="sn-axis">
                  <i class="dot" /><span class="line" v-if="i < storyNodes.length - 1" />
                </div>
                <div class="sn-body">
                  <div class="sn-top">
                    <span class="sn-kind" :data-k="n.kind">{{ n.kind === 'threat' ? '威胁' : '时间线' }}</span>
                    <span v-if="n.technique" class="stech compact" :title="n.tactic || ''">{{ techChip(n.technique, n.technique_label) }}</span>
                    <span v-if="n.severity && n.severity !== 'info'" class="sev" :data-s="n.severity">{{ sevLabel(n.severity) }}</span>
                    <time>{{ fmtTime(n.ts) }}</time>
                  </div>
                  <h4 class="sn-title">{{ n.title }}</h4>
                  <div v-if="storyDetailPreview(n).length" class="sn-meta">
                    <span v-for="p in storyDetailPreview(n)" :key="p.k"><em>{{ p.k }}</em>{{ p.v }}</span>
                  </div>
                </div>
              </article>
            </div>
            <p v-else class="empty">暂无时间线节点；主机有相关威胁或时间线事件后将自动串联。</p>
            <div v-if="relatedPayload?.edges?.length || relatedPayload?.items?.length" class="panel pad" style="margin-top:12px">
              <h4>载荷关联边</h4>
              <p v-if="relatedPayload.payload_key" class="mono sm muted">key {{ relatedPayload.payload_key }}</p>
              <div v-if="relatedPayload.edges?.length" class="sn-meta" style="margin:6px 0">
                <span v-for="(e, i) in relatedPayload.edges" :key="i"><em>{{ e.kind }}</em>{{ e.value }}</span>
              </div>
              <ul v-if="relatedPayload.items?.length" class="hsp-advise">
                <li v-for="it in relatedPayload.items" :key="it.id">
                  <button type="button" class="btn-text" @click="openEventById(it.id)">#{{ it.id }} {{ it.title }}</button>
                  <span class="muted sm"> · {{ it.module }} · {{ sevLabel(it.severity) }}</span>
                </li>
              </ul>
            </div>
          </div>

          <div class="tv-canvas plain" v-show="threatTab === 'evidence'">
            <div class="ev-hero">
              <div>
                <span class="sev" :data-s="activeEvent.severity">{{ sevLabel(activeEvent.severity) }}</span>
                <b>{{ activeEvent.title }}</b>
                <p>{{ alertDesc || '结合进程链、路径与签名综合研判。' }}</p>
              </div>
              <div class="ev-hero-tags">
                <span class="chip soft">{{ modLabel(activeEvent.module) || '模块' }}</span>
                <span class="chip soft">{{ ruleSourceLabel }}</span>
                <span v-if="eventAttck.technique" class="stech compact" :title="eventAttck.tactic">{{ techChip(eventAttck.technique, eventAttck.label) }}</span>
              </div>
            </div>
            <div class="ev-groups">
              <section v-for="g in evidenceGroupsFull" :key="g.title" class="ev-group">
                <h4><i :data-t="g.tone" />{{ g.title }}<em>{{ g.items.length }}</em></h4>
                <div class="ev-cards">
                  <div v-for="it in g.items" :key="it.k" class="ev-card" :class="{ wide: it.wide, mono: it.mono }">
                    <label>{{ it.label }}</label>
                    <div class="ev-val" :title="it.v">
                      <span v-if="it.badge" class="ev-badge" :data-t="it.badge">{{ it.v }}</span>
                      <template v-else>{{ it.v }}</template>
                    </div>
                    <button v-if="it.wide || it.copy" type="button" class="ev-copy" @click="copyText(it.v)">复制</button>
                  </div>
                </div>
              </section>
            </div>
            <details class="ev-raw">
              <summary>原始证据 JSON</summary>
              <pre class="raw-detail">{{ evidenceRawText }}</pre>
            </details>
          </div>

          <div class="tv-canvas" v-show="threatTab === 'response'">
            <div class="tv-resp-bar">
              <div class="tv-resp-group" v-if="canRespond">
                <span class="tv-resp-lab">处置</span>
                <button type="button" class="btn danger sm" :disabled="respBusy" @click="doResponse('kill_process')">结束进程</button>
                <button type="button" class="btn primary sm" :disabled="respBusy" @click="doResponse('pull_file')">采集样本</button>
                <button type="button" class="btn danger-outline sm" :disabled="respBusy" @click="doResponse('quarantine_file')">隔离文件</button>
                <button type="button" class="btn danger-outline sm" :disabled="respBusy" @click="doResponse('isolate_network')">网络隔离</button>
                <button type="button" class="btn sm" :disabled="respBusy" @click="doResponse('unisolate_network')">解除隔离</button>
                <button type="button" class="btn sm" :disabled="respBusy" @click="doResponse('scan_memory')">内存扫描</button>
              </div>
              <p v-else class="hint" style="margin:0">当前为只读账号，可查看处置记录，不可下发指令。</p>
              <div class="tv-resp-group">
                <span class="tv-resp-lab">跳转</span>
                <button type="button" class="btn sm" @click="openTimelineFor(activeEvent.agent_id)">时间线</button>
                <button type="button" class="btn sm" @click="jumpToHost">终端资产</button>
                <button type="button" class="btn sm" @click="openAllow(activeEvent)">加白</button>
              </div>
            </div>
            <div class="panel-hd bare">
              <h3>本机处置指令</h3>
              <button type="button" class="btn sm" @click="loadRespCommands">刷新状态</button>
            </div>
            <p class="hint" style="margin:0 0 12px">下发后由 Agent 下一心跳执行；状态：pending→sent→done/failed。样本采集成功后，在本表右侧点「下载样本」保存到本机浏览器下载目录。</p>
            <table v-if="respCommands.length">
              <thead>
                <tr><th>时间</th><th>动作</th><th>状态</th><th>参数</th><th>结果</th><th></th></tr>
              </thead>
              <tbody>
                <tr v-for="c in respCommands" :key="c.id">
                  <td>{{ fmtTime(c.updated_at || c.created_at) }}</td>
                  <td>{{ actionLabel(c.action) }}</td>
                  <td><span class="cmd-st" :data-s="c.status">{{ cmdStatusLabel(c.status) }}</span></td>
                  <td class="muted mono">{{ shortJson(c.params_json) }}</td>
                  <td class="muted" :title="c.result_json">
                    <template v-if="c.action === 'scan_memory' && c.status === 'done'">
                      扫描 {{ parseJsonSafe(c.result_json).scanned ?? 0 }} 个进程，发现 {{ parseJsonSafe(c.result_json).finding_count ?? 0 }} 处
                    </template>
                    <template v-else-if="c.action === 'pull_file'">
                      {{ friendlyCmdResult('pull_file', c.result_json) }}
                    </template>
                    <template v-else>{{ shortJson(c.result_json) }}</template>
                  </td>
                  <td>
                    <button
                      v-if="c.action === 'quarantine_file' && c.status === 'done'"
                      type="button"
                      class="btn-text"
                      @click="restoreQuarantined(c)"
                    >回滚</button>
                    <button
                      v-if="c.action === 'pull_file' && c.status === 'done' && parseJsonSafe(c.result_json).stored"
                      type="button"
                      class="btn primary sm"
                      @click="downloadPulledSample(c)"
                    >下载样本</button>
                  </td>
                </tr>
              </tbody>
            </table>
            <p v-else class="empty">暂无处置指令。点击上方红色按钮下发后，在此查看是否成功。</p>
            <button type="button" class="btn" style="margin-top:12px" @click="goAuditPage">打开审计日志 →</button>
          </div>

          <aside class="tv-side">
            <div class="tvs-hd">
              <span class="tvs-file">!</span>
              <div>
                <b>{{ evidenceDesc?.title || evidenceName || activeEvent.title }}</b>
                <small>威胁视图</small>
              </div>
            </div>

            <div class="tvs-sec tvs-cmd-block">
              <h4>执行命令 / 启动项</h4>
              <pre v-if="evidenceCommandLine || evidenceFlat.script_block" class="tvs-cmd-pre mono" :title="evidenceCommandLine || evidenceFlat.script_block">{{ evidenceCommandLine || evidenceFlat.script_block }}</pre>
              <p v-else-if="evidenceFlat.reg_key || evidenceFlat.key" class="hint sm tvs-cmd-hint">
                本条为注册表类告警，无独立进程命令行。写入值：<span class="mono">{{ evidenceFlat.value || '—' }}</span>
                <template v-if="evidenceFlat.image || evidenceFlat.process_path"> · 关联进程映像 {{ evidenceFlat.image || evidenceFlat.process_path }}</template>
              </p>
              <p v-else-if="isBuildingBlockUpgrade(evidenceFlat, eventEvidence)" class="hint sm tvs-cmd-hint">
                本条为多阶段积木升级告警，无单一进程命令行；请查看下方「积木子告警」与匹配特征。
              </p>
              <p v-else class="hint sm tvs-cmd-hint">
                暂无命令行。可点「刷新进程树」从进程实体/时间线补全，或查看「匹配特征」。
                <template v-if="threatHostAgent">
                  <br><span class="capture-hint">采集能力：{{ captureCaptureHint(threatHostAgent) }}</span>
                </template>
                <span v-if="!(evidenceFlat.chain && evidenceFlat.chain.length)" class="muted"> · 本条无 PTM 规则链</span>
              </p>
              <div v-if="!(evidenceCommandLine || evidenceFlat.script_block)" class="tvs-cmd-actions">
                <button type="button" class="btn-text sm" @click="jumpThreatTimelineWindow">同主机 ±5 分钟时间线</button>
                <button type="button" class="btn-text sm" @click="huntFromEmptyCmd">按 PID/进程名狩猎</button>
              </div>
            </div>

            <div
              v-if="connectionInstancesOf(evidenceFlat, eventEvidence).length"
              class="tvs-sec"
            >
              <h4>外联实例 ({{ connectionInstancesOf(evidenceFlat, eventEvidence).length }})</h4>
              <div class="ed-beh">
                <article
                  v-for="(c, i) in connectionInstancesOf(evidenceFlat, eventEvidence)"
                  :key="'tv-net-' + i"
                  class="ed-beh-row"
                >
                  <span class="ed-file-ico">联</span>
                  <div class="ed-beh-main">
                    <b class="mono" :title="connectionInstanceLabel(c)">{{ connectionInstanceLabel(c) }}</b>
                    <small>{{ connectionInstanceSub(c) }}</small>
                  </div>
                </article>
              </div>
            </div>

            <div v-if="evidenceChainRows.length" class="tvs-sec tvs-chain-block">
              <h4>规则链 / 时间序</h4>
              <table class="chain-tbl">
                <thead><tr><th>#</th><th>时间</th><th>类型</th><th>摘要</th><th>命令行</th></tr></thead>
                <tbody>
                  <tr v-for="(row, idx) in evidenceChainRows" :key="idx">
                    <td>{{ idx + 1 }}</td>
                    <td class="muted">{{ row.ts || '—' }}</td>
                    <td class="mono">{{ row.etype || '—' }}</td>
                    <td>{{ row.summary || '—' }}</td>
                    <td class="mono" :title="row.command_line">{{ row.command_line || '—' }}</td>
                  </tr>
                </tbody>
              </table>
            </div>

            <div
              v-if="isBuildingBlockUpgrade(evidenceFlat, eventEvidence) && buildingBlockHitsOf(evidenceFlat, eventEvidence).length"
              class="tvs-sec tvs-bb-block"
            >
              <h4>积木子告警（{{ buildingBlockHitsOf(evidenceFlat, eventEvidence).length }}）</h4>
              <p class="hint sm" style="margin:0 0 8px">{{ evidenceFlat.investigation || eventEvidence.investigation || '同一主机多条低置信告警升级为多阶段事件。' }}</p>
              <div class="ed-beh">
                <article
                  v-for="(h, i) in buildingBlockHitsOf(evidenceFlat, eventEvidence)"
                  :key="'bb-' + (h.event_id || i)"
                  class="ed-beh-row clickable"
                  @click="h.event_id && openEventById(h.event_id)"
                >
                  <span class="sev" :data-s="h.severity || 'medium'">{{ sevLabel(h.severity || 'medium') }}</span>
                  <div class="ed-beh-main">
                    <b :title="h.title">{{ h.title || h.rule_id || `#${h.event_id || i + 1}` }}<i class="ed-cur-tag bb">积木</i></b>
                    <small>{{ buildingBlockHitSub(h) }}</small>
                    <div class="ed-bb-extra">
                      <code v-if="h.command_line" :title="h.command_line">{{ h.command_line }}</code>
                      <code v-else-if="h.path" :title="h.path">{{ h.path }}</code>
                      <code v-else-if="h.reg_key" :title="h.reg_key">{{ h.reg_key }}{{ h.value_name ? ' → ' + h.value_name : '' }}{{ h.value ? ' = ' + h.value : '' }}</code>
                    </div>
                    <em v-if="h.event_id">#{{ h.event_id }} · 打开详情</em>
                  </div>
                </article>
              </div>
              <dl class="td-dl" style="margin-top:10px">
                <div><dt>战术</dt><dd>{{ (evidenceFlat.tactics || eventEvidence.tactics || []).join(' · ') || '—' }}</dd></div>
                <div><dt>规则数</dt><dd>{{ (evidenceFlat.distinct_rules || eventEvidence.distinct_rules || []).length }}</dd></div>
                <div class="span2"><dt>规则列表</dt><dd class="mono">{{ (evidenceFlat.distinct_rules || eventEvidence.distinct_rules || []).join(', ') || '—' }}</dd></div>
                <div class="span2"><dt>匹配特征</dt><dd class="mono">{{ evidenceFlat.matched || eventEvidence.matched || '—' }}</dd></div>
              </dl>
            </div>

            <div class="tvs-sec">
              <h4>对象信息</h4>
              <dl class="td-dl">
                <template v-if="evidenceDesc && evidenceDesc.rows.length">
                  <div v-for="r in evidenceDesc.rows" :key="r.k">
                    <dt>{{ r.k }}</dt><dd :class="{ mono: r.mono }" :title="r.v">{{ r.v }}</dd>
                  </div>
                </template>
                <template v-else-if="isRegistryEvidence">
                  <div><dt>监控点</dt><dd>{{ evidenceFlat.label || evidenceName || '—' }}</dd></div>
                  <div><dt>值名</dt><dd>{{ evidenceFlat.value_name || '—' }}</dd></div>
                  <div><dt>注册表键</dt><dd class="mono" :title="evidenceFlat.key || evidenceFlat.reg_key">{{ evidenceFlat.key || evidenceFlat.reg_key || '—' }}</dd></div>
                  <div><dt>写入值</dt><dd class="mono" :title="evidenceFlat.value">{{ evidenceFlat.value != null && evidenceFlat.value !== '' ? evidenceFlat.value : '—' }}</dd></div>
                  <div v-if="evidenceFlat.old_value"><dt>旧值</dt><dd class="mono">{{ evidenceFlat.old_value }}</dd></div>
                  <div><dt>Hive</dt><dd>{{ evidenceFlat.hive || '—' }}</dd></div>
                  <div><dt>变更</dt><dd>{{ evidenceFlat.change ? evValueText('change', evidenceFlat.change) : '—' }}</dd></div>
                </template>
                <template v-else>
                  <div><dt>名称</dt><dd>{{ evidenceName || '—' }}</dd></div>
                  <div><dt>路径</dt><dd class="mono" :title="evidencePath">{{ evidencePath || '—' }}</dd></div>
                  <div v-if="evidenceCommandLine" class="span2"><dt>命令行</dt><dd class="mono" :title="evidenceCommandLine">{{ evidenceCommandLine }}</dd></div>
                  <div v-if="evidenceFlat.parent_name || evidenceFlat.ppid"><dt>父进程</dt><dd>{{ evidenceFlat.parent_name || '—' }}{{ evidenceFlat.ppid ? `（PPID ${evidenceFlat.ppid}）` : '' }}</dd></div>
                  <div v-if="evidenceFlat.user"><dt>用户</dt><dd>{{ evidenceFlat.user }}</dd></div>
                  <div v-if="evidenceFlat.signed"><dt>签名</dt><dd>{{ evValueText('signed', evidenceFlat.signed) }}</dd></div>
                  <div v-if="evidenceFlat.sha256"><dt>SHA256</dt><dd class="mono" :title="evidenceFlat.sha256">{{ evidenceFlat.sha256 }}</dd></div>
                </template>
                <div><dt>模块</dt><dd>{{ modLabel(activeEvent.module) || '—' }}</dd></div>
                <div><dt>主机</dt><dd>{{ activeEvent.hostname || short(activeEvent.agent_id) }}</dd></div>
                <div><dt>IP</dt><dd>{{ agentIp(activeEvent.agent_id) }}</dd></div>
                <div><dt>Agent</dt><dd class="mono">{{ short(activeEvent.agent_id) }}</dd></div>
                <div><dt>首次发现</dt><dd>{{ fmtTime(activeEvent.created_at) }}</dd></div>
                <div><dt>最近活跃</dt><dd>{{ fmtTime(activeEvent.updated_at) }}</dd></div>
                <div><dt>状态</dt><dd>{{ statusLabel(activeEvent.status) }}</dd></div>
              </dl>
            </div>

            <div class="tvs-sec">
              <h4>威胁信息</h4>
              <div class="intel">
                <p class="intel-tip">{{ isRegistryEvidence ? '注册表安全项被修改，请核对是否为预期变更' : '该对象被判定为规则命中 / 可疑项' }}</p>
                <span class="virus-tag">{{ activeEvent.title }}</span>
                <dl class="td-dl compact">
                  <div><dt>严重级别</dt><dd><span class="sev" :data-s="activeEvent.severity">{{ sevLabel(activeEvent.severity) }}</span></dd></div>
                  <div><dt>规则 ID</dt><dd>{{ eventEvidence.rule_id || evidenceFlat.watch || '—' }}</dd></div>
                  <div><dt>规则来源</dt><dd>{{ ruleSourceLabel }}</dd></div>
                  <div><dt>匹配特征</dt><dd class="mono">{{ eventEvidence.matched || '—' }}</dd></div>
                  <div><dt>判定结果</dt><dd>{{ judgeOf(activeEvent) }}</dd></div>
                  <div v-if="eventAttck.technique"><dt>ATT&CK</dt><dd>{{ techChip(eventAttck.technique, eventAttck.label) }}</dd></div>
                  <div v-if="eventAttck.tactic"><dt>战术</dt><dd>{{ eventAttck.tacticLabel || eventAttck.tactic }}</dd></div>
                </dl>
              </div>
            </div>

            <div class="tvs-sec" v-if="isRegistryEvidence && !evidenceDesc">
              <h4>注册表详情</h4>
              <dl class="td-dl">
                <div><dt>事件类型</dt><dd>{{ evidenceFlat.etype || eventEvidence.etype || 'registry_set' }}</dd></div>
                <div><dt>类别</dt><dd>{{ evidenceFlat.category || '—' }}</dd></div>
                <div><dt>值类型</dt><dd>{{ evidenceFlat.value_type || '—' }}</dd></div>
                <div><dt>采集来源</dt><dd>{{ evidenceFlat.source || 'reg_notify' }}</dd></div>
                <div><dt>监控规则</dt><dd>{{ evidenceFlat.watch || '—' }}</dd></div>
                <div v-if="evidenceFlat.user_sid"><dt>用户 SID</dt><dd class="mono">{{ evidenceFlat.user_sid }}</dd></div>
                <div v-if="evidenceFlat.offline"><dt>离线变更</dt><dd>是</dd></div>
              </dl>
            </div>
            <div class="tvs-sec" v-else>
              <h4>进程 / 文件</h4>
              <dl class="td-dl">
                <div><dt>命令行</dt><dd>{{ evidenceFlat.command_line || evidenceFlat.command || '—' }}</dd></div>
                <div><dt>PID</dt><dd>{{ evidenceFlat.pid ?? '—' }}</dd></div>
                <div><dt>进程名</dt><dd>{{ evidenceFlat.process_name || evidenceFlat.name || evidenceFlat.host_process || '—' }}</dd></div>
                <div v-if="evidenceFlat.path || evidenceFlat.image"><dt>路径</dt><dd class="mono" :title="evidenceFlat.path || evidenceFlat.image">{{ evidenceFlat.path || evidenceFlat.image }}</dd></div>
                <div><dt>父进程</dt><dd>{{ evidenceFlat.parent_name || '—' }} <em v-if="evidenceFlat.ppid">({{ evidenceFlat.ppid }})</em></dd></div>
                <div><dt>用户</dt><dd>{{ evidenceFlat.user || '—' }}</dd></div>
                <div><dt>签名</dt><dd>{{ evidenceFlat.signed || '—' }}</dd></div>
                <div><dt>签名者</dt><dd>{{ evidenceFlat.signer || '—' }}</dd></div>
                <div><dt>公司</dt><dd>{{ evidenceFlat.company || '—' }}</dd></div>
                <div><dt>SHA256</dt><dd class="mono">{{ evidenceFlat.sha256 || '—' }}</dd></div>
                <div><dt>事件类型</dt><dd>{{ evidenceFlat.etype || eventEvidence.etype || '—' }}</dd></div>
                <div><dt>扩展名</dt><dd>{{ evidenceFlat.ext || '—' }}</dd></div>
                <div><dt>大小</dt><dd>{{ evidenceFlat.size_kb != null ? `${evidenceFlat.size_kb} KB` : (evidenceFlat.size ?? '—') }}</dd></div>
              </dl>
            </div>

            <div class="tvs-sec" v-if="sideExtraFields.length">
              <h4>更多字段</h4>
              <dl class="td-dl">
                <div v-for="it in sideExtraFields" :key="it.k">
                  <dt>{{ it.label }}</dt>
                  <dd :title="it.v">{{ it.v }}</dd>
                </div>
              </dl>
            </div>
          </aside>
        </div>
      </section>

      <PlatformExtras v-else-if="['lineage-risk', 'network-awareness', 'abnormal-files', 'approvals', 'cases', 'archive'].includes(page)" :page="page" :is-admin="isAdmin" @goto="goMenu" @open-host="openHostFromBaseline" />

      <!-- ========== 终端列表 ========== -->
      <HostsPage v-else-if="page === 'hosts' && !selected" :items="filteredAgents" :total="agents.length" :online-count="onlineCount" :hosts-with-alert="hostsWithAlert" :loading="loading" :short="short" :fmt-time="fmtTime" :alert-count="alertCount">
        <template #filters>
          <div class="hd-right">
            <input v-model="q" class="search" placeholder="搜索主机 / IP…" />
            <button type="button" class="btn primary" @click="refresh">刷新</button>
          </div>
        </template>
        <template #actions="{ agent: a }">
              <span class="ops">
                <button type="button" class="btn sm" @click="openHost(a, 'hosts')">查看主机</button>
                <button type="button" class="btn sm" :disabled="!a.online" @click="uninstallHost(a)">远程卸载</button>
                <button type="button" class="btn sm danger" @click="removeHost(a)">删除记录</button>
              </span>
        </template>
      </HostsPage>

      <!-- ========== 主机详情（模块数据 + 可疑行为） ========== -->
      <HostDetailPage v-else-if="page === 'hosts' && selected" :current-module="module" :group="hostTabGroup" :view="snapView" :risk-count="snapRiskCount" @view-change="snapView = $event">
        <template #header>
        <HostDetailHeader :agent="selected" :fmt-time="fmtTime" :quick-stats="hostQuickStats(selected)" :warning-chips="componentWarnChips(selected)"
          :sensor-panel="hostSensorsPanel(selected)" :expanded="hostHealthOpen" :component-chips="hostHealthOpen ? componentHealthChips(selected) : []"
          :runtime-chips="hostHealthOpen ? healthChips(selected) : []" :drift="hostHealthOpen ? agentDriftLine(selected) : ''" :module-label="modLabel"
          @toggle-health="hostHealthOpen = !hostHealthOpen">
          <template #back>
              <button type="button" class="btn sm ghost host-back" @click="backFromHost">← 返回</button>
          </template>
          <template #actions>
              <span class="sync-pill" :class="{ on: selected.online }">
                <i class="sync-dot" />
                {{ selected.online ? '实时同步' : '离线' }}
              </span>
              <button type="button" class="btn" :disabled="diagBusy || !selected.online" @click="requestDiagnostics(selected)">
                {{ diagBusy ? '诊断中…' : '诊断包' }}
              </button>
              <button type="button" class="btn primary" @click="refreshHostDetail">刷新</button>
              <div class="host-more">
                <button type="button" class="btn" :class="{ on: hostHdrMore }" @click="hostHdrMore = !hostHdrMore">更多 ▾</button>
                <div v-if="hostHdrMore" class="host-more-menu" @click.stop>
                  <label class="host-more-tags">
                    <span>标签</span>
                    <input v-model="hostTagEdit" class="field" placeholder="逗号分隔" @focus="hostTagEdit = (tagMap[selected.agent_id] || []).join(',')" />
                    <button type="button" class="btn sm" @click="saveHostTags(selected); hostHdrMore = false">保存</button>
                  </label>
                  <button type="button" class="host-more-item" :disabled="!selected.online" @click="uninstallHost(selected); hostHdrMore = false">远程卸载</button>
                  <button v-if="isAdmin && selected.has_secret" type="button" class="host-more-item" @click="toggleRevoke(selected); hostHdrMore = false">
                    {{ selected.revoked ? '恢复凭据' : '吊销凭据' }}
                  </button>
                  <button type="button" class="host-more-item danger" @click="removeHost(selected); hostHdrMore = false">删除记录</button>
                </div>
              </div>
          </template>
        </HostDetailHeader>
        </template>
        <template #navigation>
          <HostInventoryNav :groups="HOST_TAB_GROUPS" :group="hostTabGroup" :modules="hostGroupMods" :current-module="module" :module-label="modLabel"
            :flags="snapStats.flags" :total="snapStats.total" :collected-at="fmtTime(snap?.collected_at)" :column-count="columns.length"
            @group="selectHostGroup" @module="loadSnap" />
        </template>
        <template #list>
            <HostSnapshotList :current-module="module" :module-title="modLabel(module)" :snapshot="snap" :selected-row="snapRow"
              :collected-at="fmtTime(snap?.collected_at)" :filtered-count="filteredSnapRows.length" :live-ok="liveOk" :live-ago="liveAgo"
              :loading="snapLoading" :error="snapError" :status-message="snapStatusMessage" :truncated="snapModuleStatus?.status === 'possible_truncation'"
              :columns="columns" :page-data="snapPagination" :page-size="snapPageSize" :column-label="colLabel" :cell="cell"
              @select="snapRow = $event" @size-change="snapPageSize = $event; snapPage = 1" @page-change="snapPage = $event"
              @refresh="loadSnap(module)" @request-collect="requestInventoryRefresh" @goto-policy="goMenu('policy')">
              <template #search>
                <input
                  v-if="module !== 'sysinfo'"
                  v-model="snapQ"
                  class="search"
                  placeholder="搜索名称 / 路径 / 命令 / DLL…"
                />
              </template>
            </HostSnapshotList>
        </template>
        <template #detail>
            <HostSnapshotDetail :current-module="module" :system-info="snap?.items?.[0]" :row="snapRow" @close="snapRow = null">
              <template #row-extra>
                <div class="sd-actions" v-if="snapRow && (module === 'process' || module === 'file')">
                </div>
                <HostProcessDetails v-if="module === 'process' && snapRow" :snap-row="snapRow" :child-processes="childProcesses" :process-dlls="processDlls" :selected-dll="selectedDll"
                  :short-path="shortPath" :fmt-size="fmtSize" @pid="jumpToPid" @select-row="snapRow = $event" @select-dll="selectedDll = selectedDll === $event ? null : $event" @copy="copyText" />
                <div class="sd-actions" v-if="(module === 'service' || module === 'task') && snapRow">
                  <h4>风险研判</h4>
                  <dl class="sd-dl compact-gap">
                    <div><dt>风险分</dt><dd>{{ snapRow.risk_score ?? 0 }}</dd></div>
                    <div><dt>标签</dt><dd>{{ snapRow.risk_tags || (snapRow.noise ? '系统噪声' : '—') }}</dd></div>
                    <div><dt>系统噪声</dt><dd>{{ snapRow.noise ? '是（可隐藏）' : '否' }}</dd></div>
                  </dl>
                </div>
                <div class="sd-actions" v-if="(module === 'service' || module === 'network') && snapRow?.pid">
                  <button type="button" class="btn sm" @click="jumpToPid(snapRow.pid)">跳转到进程 PID {{ snapRow.pid }}</button>
                </div>
                <div class="sd-actions" v-if="hostTabGroup === 'runtime' && rowRelatedAlerts(snapRow).length">
                  <h4>跳转检测</h4>
                  <button
                    v-for="e in rowRelatedAlerts(snapRow)"
                    :key="e.id"
                    type="button"
                    class="ha-row"
                    @click="openEvent(e)"
                  >
                    <span class="sev" :data-s="e.severity">{{ sevLabel(e.severity) }}</span>
                    <span class="strong">{{ e.title }}</span>
                  </button>
                </div>
              </template>
              <template #summary>
              <HostSnapshotSummary :stats="snapStats" :module-title="modLabel(module)" :inventory="hostTabGroup === 'inventory'" @select="snapRow = $event">
                <template #detection>
                <div v-if="hostTabGroup === 'runtime' && hostAlerts.length" class="ss-list">
                  <h4>检测入口</h4>
                  <button type="button" class="ss-row" @click="openSelectedHostThreats">
                    <span class="sev" data-s="high">威胁</span>
                    <b>本机威胁事件 {{ hostAlerts.length }}</b>
                    <small>打开检测 → 威胁事件</small>
                  </button>
                  <button type="button" class="ss-row" @click="goMenu('timeline'); tlAgentId = selected?.agent_id || ''; loadTimeline()">
                    <span class="sev" data-s="info">时间线</span>
                    <b>主机时间线</b>
                    <small>打开检测 → 主机时间线</small>
                  </button>
                </div>
                </template>
                <template #actions>
                <div class="ss-acts">
                  <button type="button" class="btn sm" @click="openTimelineFor(selected.agent_id)">本机时间线</button>
                  <button type="button" class="btn sm" @click="openHostThreats(selected)">本机威胁</button>
                </div>
                </template>
              </HostSnapshotSummary>
              </template>
            </HostSnapshotDetail>
        </template>
      </HostDetailPage>

      <!-- ========== 部署 ========== -->
      <section v-else-if="page === 'deploy'" class="page page-stack deployment-page">
        <ConsolePageHeader title="部署运营" description="按目标操作系统及 CPU 架构下载，安装包内嵌平台地址与接入密钥" />
        <p v-if="dlBusy && dlProgress" class="deploy-feedback" role="status">{{ dlProgress }}</p>
        <p v-if="dlError" class="err-text" role="alert">{{ dlError }}</p>

        <article class="panel pad deploy-addr">
          <label class="deploy-addr-label">安装包接入地址</label>
          <code class="deploy-url">{{ deploymentAddress.effective_server_url || '尚未配置' }}</code>
          <span class="pill" :class="{ on: deploymentAddress.server_url_source === 'configured' }">
            {{ deploymentAddress.server_url_source === 'configured' ? '已配置' : '未就绪' }}
          </span>
          <div class="deploy-addr-acts">
            <button
              v-if="deploymentAddress.effective_server_url"
              type="button"
              class="btn sm"
              @click="copyText(deploymentAddress.effective_server_url)"
            >复制</button>
            <button v-if="isAdmin" type="button" class="btn sm" @click="goMenu('settings')">修改地址</button>
            <button type="button" class="btn sm" @click="refreshDeployAddress">刷新</button>
          </div>
          <p v-if="deploymentAddress.server_url_error" class="hint deploy-addr-err">{{ deploymentAddress.server_url_error }}</p>
        </article>

        <div class="deploy-stack">
          <article class="panel pad deploy-windows">
            <div class="deploy-row-hd">
              <h3>Windows 安装包</h3>
              <label class="deploy-arch-inline">
                架构
                <select v-model="releaseArch" class="field" @change="loadRelease">
                  <option value="amd64">x64</option>
                  <option value="386">x86</option>
                  <option value="arm64">ARM64</option>
                </select>
              </label>
            </div>
            <p class="hint">x64 直接下载 <code>.msi</code>。双击后出现图形安装界面：勾选协议，点「安装」。</p>
            <p v-if="releaseLoadError" class="err-text" role="alert">无法读取发布状态：{{ releaseLoadError }}</p>
            <p v-else-if="!release" class="hint" role="status">正在读取发布状态…</p>
            <ReleaseMetadata :release="release" :label="releaseLabel">
              <div class="rel-act">
                <button type="button" class="btn" :disabled="releaseBusy || release.building || !release.go_available" @click="doBuildRelease">
                  {{ release.building ? '构建中…' : '重新构建 Agent' }}
                </button>
                <button type="button" class="btn primary" :disabled="!!windowsDownloadBlocked || dlBusy" @click="doDownload">
                  {{ dlBusy ? '下载中…' : (release?.status === 'stale' ? '明确下载旧版本' : '下载 Windows 安装包') }}
                </button>
                <span v-if="!release.go_available" class="muted">服务器未检测到 Go</span>
                <span v-else-if="!dlBusy && windowsDownloadBlocked" class="hint">{{ windowsDownloadBlocked }}</span>
              </div>
            </ReleaseMetadata>
            <ol class="deploy-steps-inline">
              <li>双击下载的 <code>.msi</code>，在 UAC 提示中选择「是」</li>
              <li>勾选「我已阅读并同意服务协议」，需要时可展开安装路径，再点「安装」</li>
              <li>完成后在控制台确认终端上线；卸载走「程序和功能」</li>
            </ol>
          </article>

          <div class="deploy-grid deploy-grid-2">
            <article class="panel pad linux-package">
              <h3>Linux 安装包</h3>
              <p class="hint">按架构下载 .tar.gz，适用于 systemd。</p>
              <div class="linux-download-grid">
                <button type="button" class="btn" :disabled="dlBusy || !isAdmin || !deploymentAddress.effective_server_url" @click="doDownloadLinux('amd64')">Linux x64</button>
                <button type="button" class="btn" :disabled="dlBusy || !isAdmin || !deploymentAddress.effective_server_url" @click="doDownloadLinux('arm64')">Linux ARM64</button>
                <button type="button" class="btn" :disabled="dlBusy || !isAdmin || !deploymentAddress.effective_server_url" @click="doDownloadLinux('loong64')">LoongArch64</button>
                <button type="button" class="btn" :disabled="dlBusy || !isAdmin || !deploymentAddress.effective_server_url" @click="doDownloadLinux('riscv64')">RISC-V64</button>
              </div>
              <p class="hint">解压后 <code>sudo ./install.sh</code>，再 <code>systemctl status forensic-agent</code></p>
            </article>

            <article v-if="isAdmin" class="panel pad deploy-cred">
              <h3>终端凭据 / 共享密钥</h3>
              <p class="hint">专属凭据仅存哈希；共享接入密钥只用于首次注册。轮换后需重新下载安装包。</p>
              <template v-if="credSummary">
                <p class="deploy-cred-line">终端 <b>{{ credSummary.total }}</b> · 专属凭据 <b>{{ credSummary.with_secret }}</b> · 已吊销 <b>{{ credSummary.revoked }}</b></p>
                <div v-if="credSummary.total > credSummary.with_secret" class="rel-warn">
                  {{ credSummary.total - credSummary.with_secret }} 台仍是旧版终端（共享密钥），升级 Agent 后自动迁移
                </div>
                <div class="rel-act">
                  <button type="button" class="btn" :disabled="credBusy" @click="toggleSharedKey">
                    {{ credSummary.allow_shared_key ? '禁止共享密钥上报' : '允许共享密钥上报' }}
                  </button>
                  <button type="button" class="btn" :disabled="credBusy" @click="rotateKey">轮换接入密钥</button>
                  <span class="muted">{{ credSummary.allow_shared_key ? '当前：兼容旧终端' : '当前：仅专属凭据可上报' }}</span>
                </div>
              </template>
              <template v-else>
                <p v-if="credLoadError" class="err-text" role="alert">{{ credLoadError }}</p>
                <p v-else class="hint">正在加载凭据统计…</p>
                <div class="rel-act">
                  <button type="button" class="btn sm" :disabled="credBusy" @click="loadCredentials">重新加载</button>
                  <button type="button" class="btn sm" :disabled="credBusy" @click="rotateKey">轮换接入密钥</button>
                </div>
              </template>
            </article>
          </div>
        </div>

        <details class="panel pad ui-fold deploy-fold" open>
          <summary class="ui-fold-sum"><span class="fold-caret" aria-hidden="true" /><span>上线诊断（最近终端）</span><em class="ui-fold-note">{{ agents.length }} 台</em></summary>
          <p class="hint">四步确认：服务运行 → 注册成功 → 心跳正常 → 首批采集。</p>
          <div v-if="!agents.length" class="empty-hint">暂无终端，下载安装包部署后可在此查看上线进度。</div>
          <div v-else class="table-scroll">
            <table class="diag-table">
              <thead><tr><th>终端</th><th>上线进度</th><th>最近活动</th></tr></thead>
              <tbody>
                <tr v-for="a in agents.slice(0, 10)" :key="a.agent_id">
                  <td class="diag-host-cell">
                    <b>{{ a.hostname || a.agent_id }}</b>
                    <span class="diag-host-meta mono">{{ a.os_family || '系统未知' }} · {{ a.version || '版本未知' }}</span>
                  </td>
                  <td>
                    <div class="diag-steps">
                      <span class="diag-step done" title="终端已在册"><i>✓</i>服务运行</span>
                      <span class="diag-step" :class="a.agent_id ? 'done' : 'todo'"><i>{{ a.agent_id ? '✓' : '·' }}</i>注册成功</span>
                      <span class="diag-step" :class="(a.online || a.last_heartbeat_at) ? 'done' : 'todo'"><i>{{ (a.online || a.last_heartbeat_at) ? '✓' : '·' }}</i>心跳正常</span>
                      <span class="diag-step" :class="a.last_telemetry_at ? 'done' : 'warn'"><i>{{ a.last_telemetry_at ? '✓' : '!' }}</i>首批采集</span>
                    </div>
                  </td>
                  <td class="diag-activity">
                    <span>心跳 {{ a.last_heartbeat_at ? fmtTime(a.last_heartbeat_at) : '—' }} · {{ a.heartbeat_period_sec || '—' }}s</span>
                    <span>遥测 {{ a.last_telemetry_at ? fmtTime(a.last_telemetry_at) : '尚未收到确认' }}</span>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <button type="button" class="btn sm" style="margin-top:10px" @click="goMenu('hosts')">查看所有终端</button>
        </details>
        <!-- 兜底：吃掉剩余高度，避免底部再透出灰底格子 -->
        <div class="deploy-tail" aria-hidden="true"></div>
      </section>

      <!-- ========== Agent 规则管理 ========== -->
      <section v-else-if="page === 'rules'" class="page rules-page">
        <ConsolePageHeader title="Agent 规则" description="检出规则 / 异常进程 / 异常外联 / 异常文件 / 日志规则 / 内存 YARA / 告警加白。专项规则保存后可在对应调查页验证命中。">
          <div class="hd-right">
            <template v-if="rulesSection === 'detect'">
              <button type="button" class="btn" @click="loadRules">刷新</button>
              <button type="button" class="btn primary" @click="startCreateRule">新增规则</button>
            </template>
            <template v-else-if="rulesSection === 'abproc'">
              <button type="button" class="btn" @click="loadRules">刷新</button>
              <button type="button" class="btn primary" @click="startCreateAbprocRule">新增异常进程规则</button>
            </template>
            <template v-else-if="rulesSection === 'abnet'">
              <button type="button" class="btn" @click="loadRules">刷新</button>
              <button type="button" class="btn primary" @click="startCreateAbnetRule">新增异常外联规则</button>
            </template>
            <template v-else-if="rulesSection === 'abfile'">
              <button type="button" class="btn" @click="loadRules">刷新</button>
              <button type="button" class="btn primary" @click="startCreateAbfileRule">新增异常文件规则</button>
            </template>
            <template v-else-if="rulesSection === 'logrules'">
              <button type="button" class="btn" :disabled="logRulesBusy" @click="loadLogRules(false)">
                {{ logRulesBusy ? '加载中…' : '刷新' }}
              </button>
              <button type="button" class="btn primary" :disabled="logRulesBusy" @click="loadLogRules(true)" title="从磁盘重新扫描 YAML（改规则文件后用）">
                重新索引
              </button>
            </template>
            <template v-else-if="rulesSection === 'whitelist'">
              <button type="button" class="btn" @click="loadWhitelistOnly">刷新</button>
              <button type="button" class="btn sm" @click="goMenu('policy')">EDR 策略（完整）</button>
            </template>
            <button
              v-else
              type="button"
              class="btn primary"
              :disabled="memoryYaraBusy"
              @click="loadMemoryYara"
            >
              {{ memoryYaraBusy ? '加载中…' : '刷新规则包' }}
            </button>
          </div>
        </ConsolePageHeader>

        <nav class="rules-subnav" role="tablist" aria-label="规则分类">
          <button
            type="button"
            role="tab"
            class="rules-tab"
            :class="{ on: rulesSection === 'detect' }"
            :aria-selected="rulesSection === 'detect'"
            @click="rulesSection = 'detect'"
          >
            检出规则
            <span class="rules-tab-meta">{{ detectRulesCount }} 条</span>
          </button>
          <button
            type="button"
            role="tab"
            class="rules-tab"
            :class="{ on: rulesSection === 'abproc' }"
            :aria-selected="rulesSection === 'abproc'"
            @click="rulesSection = 'abproc'; loadRules()"
          >
            异常进程规则
            <span class="rules-tab-meta">{{ abprocRules.length }} 条</span>
          </button>
          <button
            type="button"
            role="tab"
            class="rules-tab"
            :class="{ on: rulesSection === 'abnet' }"
            :aria-selected="rulesSection === 'abnet'"
            @click="rulesSection = 'abnet'; loadRules()"
          >
            异常外联规则
            <span class="rules-tab-meta">{{ abnetRules.length }} 条</span>
          </button>
          <button
            type="button"
            role="tab"
            class="rules-tab"
            :class="{ on: rulesSection === 'abfile' }"
            :aria-selected="rulesSection === 'abfile'"
            @click="rulesSection = 'abfile'; loadRules()"
          >
            异常文件规则
            <span class="rules-tab-meta">{{ abfileRules.length }} 条</span>
          </button>
          <button
            type="button"
            role="tab"
            class="rules-tab"
            :class="{ on: rulesSection === 'logrules' }"
            :aria-selected="rulesSection === 'logrules'"
            @click="openRulesLogSection"
          >
            日志规则
            <span v-if="logRulesPack?.ok" class="rules-tab-meta">{{ logRulesPack.loaded?.count || 0 }} 已加载</span>
          </button>
          <button
            type="button"
            role="tab"
            class="rules-tab"
            :class="{ on: rulesSection === 'memory' }"
            :aria-selected="rulesSection === 'memory'"
            @click="openRulesMemorySection"
          >
            内存 YARA
            <span v-if="memoryYaraPack?.ok" class="rules-tab-meta">
              {{ memoryYaraPack.rule_count ?? (memoryYaraPack.items || []).length }} 字符串
            </span>
          </button>
          <button
            type="button"
            role="tab"
            class="rules-tab"
            :class="{ on: rulesSection === 'whitelist' }"
            :aria-selected="rulesSection === 'whitelist'"
            @click="openRulesWhitelistSection"
          >
            告警加白
            <span class="rules-tab-meta">{{ whitelistEnabledCount }}/{{ whitelist.length }}</span>
          </button>
        </nav>

        <div v-if="agentSyncManifest?.ok" class="agent-sync-wrap">
          <div class="agent-sync-bar">
            <span
              class="agent-sync-rev"
              title="sync_rev：服务端「下发版本号」。Agent 心跳/同步时带上本地 rev，若小于此值则拉取 EVM、策略、集成开关等；改规则或下方开关保存后会自动 +1。"
            >
              sync_rev <b class="mono">{{ agentSyncManifest.sync_rev }}</b>
            </span>
            <span class="muted mono" title="各配置块 hash 聚合">agg {{ agentSyncManifest.aggregate_hash }}</span>
            <span v-if="agentIntegrations?.server" class="muted sm" title="云端入库检测开关">
              云端：EVM {{ agentIntegrations.server.evm_ingest !== false ? '开' : '关' }}
              · LOLBin {{ agentIntegrations.server.lolbin_ingest !== false ? '开' : '关' }}
            </span>
            <button type="button" class="btn sm" :disabled="agentSyncBusy" @click="loadAgentSyncManifest">
              {{ agentSyncBusy ? '…' : '刷新摘要' }}
            </button>
            <button
              type="button"
              class="btn sm"
              :class="{ on: agentIntegrationsOpen }"
              @click="toggleAgentIntegrationsPanel"
            >
              端上能力开关
            </button>
            <button
              v-if="isAdmin"
              type="button"
              class="btn sm ghost"
              :disabled="agentSyncBumpBusy"
              title="不修改配置，仅递增 sync_rev，促使 Agent 尽快重新拉取"
              @click="manualBumpAgentSync"
            >
              {{ agentSyncBumpBusy ? '…' : '强制同步' }}
            </button>
          </div>
          <div v-if="agentIntegrationsOpen && agentIntegrations?.ok" class="agent-int-panel panel pad">
            <div class="agent-int-intro">
              <p>
                <span class="pill sm on">端上</span>
                改后 <code class="mono">sync_rev</code> +1，终端约 1–2 分钟内同步。
                <span class="pill sm cloud">云端</span>
                时间线入库后在服务端匹配，<strong>立即生效</strong>、与端上 EVM 独立。
              </p>
              <p v-if="!isAdmin" class="warn sm">需管理员账号才能修改开关。</p>
            </div>

            <details v-if="agentSyncManifest?.parts" class="agent-sync-parts">
              <summary>配置块摘要（policy / evm / memory_yara …）</summary>
              <div class="agent-sync-parts-grid">
                <div
                  v-for="(p, key) in agentSyncManifest.parts"
                  :key="key"
                  class="agent-sync-part-cell"
                  :title="JSON.stringify(p)"
                >
                  <span class="part-name">{{ key }}</span>
                  <code class="mono">{{ p.rev || p.hash }}</code>
                </div>
              </div>
            </details>

            <section
              v-for="grp in AGENT_INTEGRATION_GROUPS"
              :key="grp.id"
              class="agent-int-section"
            >
              <h4 class="agent-int-hd">{{ grp.title }}</h4>
              <p v-if="grp.hint" class="hint sm agent-int-grp-hint">{{ grp.hint }}</p>
              <div class="agent-int-cards">
                <div
                  v-for="key in grp.keys"
                  :key="'a-' + key"
                  class="agent-int-card"
                  :class="{ off: agentIntegrations.defaults?.[key] === false }"
                >
                  <label class="agent-int-switch" :title="key">
                    <input
                      type="checkbox"
                      :disabled="!isAdmin || agentIntegrationsBusy"
                      :checked="agentIntegrations.defaults?.[key] !== false"
                      @change="setAgentIntegration(key, $event.target.checked)"
                    />
                    <span class="agent-int-switch-ui" aria-hidden="true" />
                  </label>
                  <div class="agent-int-card-text">
                    <span class="agent-int-card-title">{{ agentIntegrations.labels?.[key] || key }}</span>
                    <code class="agent-int-card-key mono">{{ key }}</code>
                  </div>
                </div>
              </div>
            </section>

            <section class="agent-int-section agent-int-section-cloud">
              <h4 class="agent-int-hd">云端（服务端入库）</h4>
              <p class="hint sm">{{ agentIntegrations.server_note }}</p>
              <div class="agent-int-cards compact">
                <div
                  v-for="key in SERVER_DETECTION_UI_KEYS"
                  :key="'s-' + key"
                  class="agent-int-card"
                  :class="{ off: agentIntegrations.server?.[key] === false }"
                >
                  <label class="agent-int-switch" :title="key">
                    <input
                      type="checkbox"
                      :disabled="!isAdmin || agentIntegrationsBusy"
                      :checked="agentIntegrations.server?.[key] !== false"
                      @change="setServerDetection(key, $event.target.checked)"
                    />
                    <span class="agent-int-switch-ui" aria-hidden="true" />
                  </label>
                  <div class="agent-int-card-text">
                    <span class="agent-int-card-title">{{ agentIntegrations.labels?.[key] || key }}</span>
                    <code class="agent-int-card-key mono">{{ key }}</code>
                  </div>
                </div>
              </div>
            </section>

            <details class="agent-deploy-ref">
              <summary>互联网 / 大规模 Agent 在线 — 环境与容量参考</summary>
              <div class="agent-deploy-body">
                <div class="agent-deploy-cols">
                  <div>
                    <h5>基础环境</h5>
                    <ul>
                      <li><strong>公网入口</strong>：HTTPS（TLS 1.2+），建议 WAF + 限流；Agent 仅走 <code class="mono">/api/agent/*</code>，管理台独立域名或 IP 白名单。</li>
                      <li><strong>反向代理</strong>：Nginx / Caddy；长连接 SSE 需调大 <code class="mono">proxy_read_timeout</code>（建议 ≥300s）。</li>
                      <li><strong>应用</strong>：Python 3.10+，Uvicorn/Gunicorn 多 worker（CPU 核数或 2×核）；静态管理台可 CDN。</li>
                      <li><strong>Redis</strong>（推荐）：会话、去重、live 计数；配置见 <code class="mono">redis_config.json</code> / 环境变量。</li>
                      <li><strong>Elasticsearch</strong>（可选）：时间线/狩猎检索；无 ES 时核心告警仍走 SQLite。</li>
                      <li><strong>磁盘</strong>：<code class="mono">reports/agents.db</code> 与日志分区；时间线量大时单独数据盘，定期归档。</li>
                    </ul>
                  </div>
                  <div>
                    <h5>并发与在线规模（经验值）</h5>
                    <ul>
                      <li>默认心跳 <code class="mono">heartbeat_sec≈3</code>：1000 在线 ≈ <strong>330 次/秒</strong> 心跳；5000 在线 ≈ <strong>1600+ 次/秒</strong>。上万 Agent 建议策略里改为 <strong>15–30s</strong> 心跳。</li>
                      <li>时间线批量上报与快照：峰值取决于 ETW 开项；开满 <code class="mono">sensor-etw-proc</code> 类 info 进程会显著增流量，生产可关纯遥测、保留 LOLBin/EVM 相关。</li>
                      <li>内存 YARA / 全量 ETW：主要吃<strong>终端 CPU/内存</strong>；服务端按入库 QPS 扩容 worker 与 DB。</li>
                      <li><strong>SQLite 单写</strong>：适合百～数千 Agent；<strong>5000+ 长期在线</strong> 建议规划 PostgreSQL + 队列（当前代码以 SQLite 为主，需架构升级）。</li>
                    </ul>
                  </div>
                  <div>
                    <h5>安全与网络</h5>
                    <ul>
                      <li>Agent 安装包内嵌密钥，公网务必<strong>一机一密 / 定期轮换</strong>，禁用弱共享密钥。</li>
                      <li>出站：终端需能访问平台 <code class="mono">443</code>；无需 inbound 到终端。</li>
                      <li>关 <code class="mono">wmi_process</code> 可减 WMI 负载（默认关）；关 <code class="mono">winevent</code> 仅在有 ETW 时考虑。</li>
                    </ul>
                  </div>
                </div>
                <p class="hint sm">
                  以上为当前 Forensic Agent 架构下的部署参考，非硬性 SLA；实际上线前请用目标 Agent 数量做压测（心跳 + 时间线 + 规则 sync 各一轮）。
                </p>
              </div>
            </details>

            <p v-if="agentIntegrationsErr" class="err-text">{{ agentIntegrationsErr }}</p>
          </div>
        </div>

        <div v-show="rulesSection === 'detect'" class="rules-layout">
          <div class="panel fill">
            <div class="panel-hd">
              <h3>规则列表 ({{ filteredAgentRules.length }} / {{ agentRules.length }})</h3>
              <span class="meta">启用 {{ agentRules.filter(r => r.enabled).length }} 条</span>
            </div>
            <div class="rules-toolbar">
              <div class="rules-filter-row">
                <span class="rules-toolbar-label">筛选</span>
                <div class="chip-row rules-filter-chips">
                  <button type="button" class="chip-btn" :class="{ on: rulesFilter === 'all' }" @click="rulesFilter = 'all'">全部 <small>{{ rulesFilterCounts.all }}</small></button>
                  <button type="button" class="chip-btn" :class="{ on: rulesFilter === 'sensor' }" @click="rulesFilter = 'sensor'">内置传感器 <small>{{ rulesFilterCounts.sensor }}</small></button>
                  <button type="button" class="chip-btn" :class="{ on: rulesFilter === 'windows' }" @click="rulesFilter = 'windows'">Windows 规则 <small>{{ rulesFilterCounts.windows }}</small></button>
                  <button type="button" class="chip-btn" :class="{ on: rulesFilter === 'linux' }" @click="rulesFilter = 'linux'">Linux 规则 <small>{{ rulesFilterCounts.linux }}</small></button>
                  <button type="button" class="chip-btn" :class="{ on: rulesFilter === 'elastic' }" @click="rulesFilter = 'elastic'">Elastic <small>{{ rulesFilterCounts.elastic }}</small></button>
                </div>
              </div>
              <p v-if="rulesFilter === 'linux'" class="hint linux-rule-review-note">规则启用状态不等于误报已验证。请结合实际业务证据人工复核告警；缺少误报说明或参考资料不代表规则错误。</p>
              <details class="rules-bulk-fold">
                <summary class="rules-fold-sum">
                  <span class="fold-caret" aria-hidden="true" />
                  <span>批量操作与端上开关</span>
                  <em class="rules-fold-note">{{ filteredAgentRules.length }} 条可操作</em>
                </summary>
                <div v-if="isAdmin" class="rules-bulk-bar">
                  <div class="rules-bulk-card">
                    <span class="rules-bulk-card-hd">当前筛选</span>
                    <div class="rules-bulk-pair">
                      <button type="button" class="rbb on" :disabled="rulesBulkBusy || !filteredAgentRules.length" @click="bulkRulesEnabled(true)">
                        {{ rulesBulkBusy ? '…' : '全部开启' }}
                      </button>
                      <button type="button" class="rbb off" :disabled="rulesBulkBusy || !filteredAgentRules.length" @click="bulkRulesEnabled(false)">
                        全部关闭
                      </button>
                    </div>
                  </div>
                  <div class="rules-bulk-card elastic">
                    <span class="rules-bulk-card-hd">Elastic</span>
                    <div class="rules-bulk-actions">
                      <div class="rules-bulk-pair" title="Elastic 快照规则">
                        <em>快照</em>
                        <button type="button" class="rbb on" :disabled="rulesBulkBusy" @click="bulkElasticRules(true)">开</button>
                        <button type="button" class="rbb off" :disabled="rulesBulkBusy" @click="bulkElasticRules(false)">关</button>
                      </div>
                      <div class="rules-bulk-pair" title="Elastic EVM 规则">
                        <em>EVM</em>
                        <button type="button" class="rbb on" :disabled="rulesBulkBusy" @click="bulkElasticEvm(true)">开</button>
                        <button type="button" class="rbb off" :disabled="rulesBulkBusy" @click="bulkElasticEvm(false)">关</button>
                      </div>
                    </div>
                  </div>
                </div>
                <p v-else class="hint sm rules-bulk-hint">批量开启/关闭需管理员账号；单条规则可用左侧「启用」开关（若账号有权限）。</p>
              </details>
            </div>
            <div class="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>启用</th>
                    <th>标题</th>
                    <th>来源</th>
                    <th>级别</th>
                    <th>类型 / 关键字</th>
                    <th>说明</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody v-for="group in groupedAgentRules" :key="group.key">
                  <tr class="rule-platform-heading" :data-platform="group.key">
                    <td colspan="7"><strong>{{ group.label }}</strong> <span>{{ group.rows.length }} 条</span></td>
                  </tr>
                  <tr
                    v-for="r in group.rows"
                    :key="r.id"
                    class="row-click"
                    :class="{ active: editingRule?.id === r.id && !ruleCreating }"
                    @click="startEditRule(r)"
                  >
                    <td @click.stop>
                      <label class="switch">
                        <input type="checkbox" :checked="r.enabled" @change="toggleRule(r, $event.target.checked)" />
                        <i />
                      </label>
                    </td>
                    <td>
                      <b class="strong">{{ r.title }}</b>
                      <div class="meta">{{ r.id }}</div>
                    </td>
                    <td>
                      <span v-if="r.builtin || r.source === 'sensor'" class="pill on">内置传感器</span>
                      <span v-else-if="isElasticRule(r)" class="pill on accent">
                        {{ r.rule_channel === 'evm' || /\.(evm|fim)$/i.test(String(r.id || '')) ? 'Elastic EVM' : 'Elastic 快照' }}
                      </span>
                      <span v-else class="pill">{{ isLinuxRule(r) ? 'Linux 规则' : 'Windows 规则' }}</span>
                    </td>
                    <td><span class="sev" :data-s="r.severity">{{ sevLabel(r.severity) }}</span></td>
                    <td class="muted">
                      <template v-if="r.builtin || r.source === 'sensor'">
                        <div>{{ r.etype || 'timeline' }}</div>
                        <div v-if="r.summary_contains" class="meta">关键字：{{ r.summary_contains }}</div>
                      </template>
                      <template v-else-if="isElasticRule(r) && (r.rule_channel === 'evm' || r.etype)">
                        <div>{{ r.etype || 'timeline' }}</div>
                        <div v-if="(r.patterns || []).length" class="meta">{{ (r.patterns || []).slice(0, 2).join(' / ') }}{{ (r.patterns || []).length > 2 ? '…' : '' }}</div>
                      </template>
                      <template v-else>
                        <div>{{ (r.modules || []).map(modLabel).join('、') || '—' }}</div>
                        <div v-if="(r.patterns || []).length" class="meta">{{ (r.patterns || []).slice(0, 2).join(' / ') }}{{ (r.patterns || []).length > 2 ? '…' : '' }}</div>
                      </template>
                    </td>
                    <td class="muted" :title="r.note">{{ r.note || '—' }}</td>
                    <td class="ops" @click.stop>
                      <button type="button" class="link" @click="startEditRule(r)">编辑</button>
                      <button
                        v-if="!(r.builtin || r.source === 'sensor')"
                        type="button"
                        class="link danger"
                        @click="removeRule(r)"
                      >删除</button>
                    </td>
                  </tr>
                </tbody>
              </table>
              <p v-if="!filteredAgentRules.length" class="empty">当前筛选下无规则</p>
            </div>
          </div>

          <aside class="panel pad rule-editor">
            <h3>{{ ruleCreating ? '新增规则' : (editingRule ? ((editingRule.builtin || editingRule.source === 'sensor') ? '编辑内置传感器' : (isEditingElastic ? 'Elastic 规则' : '编辑规则')) : '规则编辑') }}</h3>
            <p v-if="!ruleCreating && !editingRule" class="hint">选中左侧规则编辑，或点击「新增规则」。下方可选快速模板一键填充。</p>
            <template v-if="ruleCreating || editingRule">
              <p v-if="isEditingElastic" class="hint warn">
                本端为从 Elastic 官方 query 抽取的<strong>子串近似</strong>，不是 Stack 上完整的 EQL/KQL（无 AND/序列/索引条件）。
                误报多时可先关闭「Elastic 快照」、仅保留 EVM，或到 Elasticsearch 引擎跑完整规则。
              </p>
              <div v-if="isEditingElastic" class="form-lab">
                <span>Elastic 官方 query（只读）</span>
                <p v-if="elasticOfficialBusy" class="muted">加载官方规则…</p>
                <template v-else-if="elasticOfficialDetail?.ok">
                  <p class="meta mono">{{ elasticOfficialDetail.rel_path }} · {{ elasticOfficialDetail.language || elasticOfficialDetail.type }}</p>
                  <textarea class="field area mono" rows="8" readonly :value="elasticOfficialDetail.query || '（无 query 字段）'" />
                  <p class="hint">{{ elasticOfficialDetail.official_note }}</p>
                </template>
                <p v-else class="muted">{{ elasticOfficialDetail?.error || '未加载官方 query' }}</p>
              </div>
              <p v-if="isEditingSensor" class="hint">
                与快照规则共用匹配字段、文件类型、签名、路径、关键字和匹配方式。
                数据源固定为时间线传感器，规则 ID 不可改、不可删；可恢复默认。
              </p>
              <div v-if="ruleCreating" class="form-lab">
                <span>快速模板</span>
                <div class="chip-row">
                  <button
                    v-for="t in RULE_TEMPLATES"
                    :key="t.id"
                    type="button"
                    class="chip-btn"
                    @click="applyRuleTemplate(t)"
                  >{{ t.label }}</button>
                </div>
              </div>
              <label v-if="isEditingSensor" class="form-lab">
                <span>规则 ID</span>
                <input class="field mono" :value="editingRule.id" disabled />
              </label>
              <label class="form-lab">
                <span>标题 *</span>
                <input v-model="ruleForm.title" class="field" placeholder="例如：PowerShell 编码执行" />
              </label>
              <label class="form-lab">
                <span>严重级别</span>
                <select v-model="ruleForm.severity" class="field">
                  <option value="critical">严重</option>
                  <option value="high">高危</option>
                  <option value="medium">中危</option>
                  <option value="low">低危</option>
                  <option value="info">信息</option>
                </select>
              </label>
              <template v-if="isEditingSensor || isEditingEvmOnly">
                <label class="form-lab">
                  <span>事件类型 (etype)</span>
                  <input v-model="ruleForm.etype" class="field" :disabled="isEditingEvmOnly" placeholder="如 file_create / process_create_etw" />
                </label>
              </template>
              <div v-if="!isEditingEvmOnly" class="form-lab">
                <span>{{ isEditingSensor ? '数据源' : '适用模块 *（可多选）' }}</span>
                <div v-if="isEditingSensor" class="sensor-source">
                  <span class="pill on">时间线传感器</span>
                  <small>由事件类型 etype 决定采集通道</small>
                </div>
                <div class="mod-pills">
                  <button
                    v-if="!isEditingSensor"
                    v-for="m in Object.keys(LABELS)"
                    :key="m"
                    type="button"
                    class="mod-pill"
                    :class="{ on: ruleForm.modules.includes(m) }"
                    @click="toggleRuleModule(m)"
                  >{{ LABELS[m] }}</button>
                </div>
              </div>
              <div class="form-lab">
                <span>文件类型（可选，限制扩展名；空=不限）</span>
                <div class="chip-row">
                  <button
                    v-for="ext in FILE_EXT_OPTIONS"
                    :key="ext"
                    type="button"
                    class="chip-btn"
                    :class="{ on: ruleForm.fileExts.includes(ext) }"
                    @click="toggleFileExt(ext)"
                  >.{{ ext }}</button>
                </div>
                <input
                  v-model="ruleForm.fileExtsText"
                  class="field"
                  style="margin-top:8px"
                  placeholder="也可手写：exe,dll,ps1"
                  @change="syncFileExtsFromText"
                />
              </div>
              <label class="form-lab">
                <span>签名条件</span>
                <select v-model="ruleForm.signedFilter" class="field">
                  <option value="">不限</option>
                  <option value="unsigned">仅未签名 / 签名异常</option>
                  <option value="signed">仅有效签名</option>
                </select>
              </label>
              <label class="form-lab">
                <span>路径前缀（可选，逗号分隔）</span>
                <input v-model="ruleForm.pathPrefixesText" class="field" placeholder="例如 C:\ 或 C:\Users\ 限制命中范围" />
                <p class="hint" style="margin:6px 0 0">
                  盘符根投放：regex
                  <code class="mono">^[A-Za-z]:\\[^\\]+\.(exe|dll|…)$</code>，模块 file+process。
                  ProgramData/Temp 未签名：路径前缀
                  <code class="mono">C:\ProgramData,C:\Windows\Temp</code>，签名选「仅未签名」，扩展名 exe,dll,…，特征填
                  <code class="mono">*</code>（已内置规则 agent-progdata-temp-unsigned）。
                </p>
              </label>
              <div class="form-lab">
                <span>匹配字段</span>
                <div class="chip-row sm">
                  <button
                    v-for="f in suggestedFields"
                    :key="f"
                    type="button"
                    class="chip-btn"
                    :class="{ on: fieldsSet.has(f) }"
                    @click="toggleField(f)"
                  >{{ COL_LABELS[f] || f }}</button>
                </div>
                <input v-model="ruleForm.fieldsText" class="field" style="margin-top:8px" placeholder="path,command_line,name" />
              </div>
              <label class="form-lab">
                <span>匹配特征 *（每行一条）</span>
                <textarea v-model="ruleForm.patternsText" class="field area" rows="5" placeholder="-enc &#10;\\temp\\" />
              </label>
              <label class="form-lab">
                <span>匹配方式</span>
                <select v-model="ruleForm.match" class="field">
                  <option value="substring">包含（推荐）</option>
                  <option value="regex">正则</option>
                  <option value="exact">精确</option>
                </select>
              </label>
              <label class="form-lab">
                <span>备注</span>
                <input v-model="ruleForm.note" class="field" placeholder="可选说明" />
              </label>
              <label class="chk">
                <input type="checkbox" v-model="ruleForm.enabled" />
                启用此规则
              </label>
              <p v-if="ruleFormError" class="err-text">{{ ruleFormError }}</p>
              <div class="row" style="margin-top:14px">
                <button
                  v-if="!isEditingEvmOnly"
                  type="button"
                  class="btn primary"
                  :disabled="ruleSaving"
                  @click="saveRuleForm"
                >
                  {{ ruleSaving ? '保存中…' : '保存' }}
                </button>
                <p v-else class="hint">EVM 规则在 <code class="mono">elastic_evm_import.json</code> 中维护；此处仅查看与开关。</p>
                <button
                  v-if="isEditingSensor"
                  type="button"
                  class="btn"
                  :disabled="ruleSaving"
                  @click="resetSensorRule"
                >恢复默认</button>
                <button type="button" class="btn" @click="cancelRuleForm">取消</button>
              </div>
            </template>
          </aside>
        </div>

        <div v-show="rulesSection === 'abproc'" class="rules-layout">
          <div class="panel fill">
            <div class="abfile-result-note" role="note">
              <span>可组合「父进程 / 子进程 / 路径 / 命令行 / 用户 / 提权」等条件；命中标注在「异常进程」调查页。</span>
              <button type="button" class="btn sm" @click="goMenu('lineage-risk')">查看异常进程</button>
            </div>
            <div class="panel-hd">
              <h3>异常进程规则 ({{ abprocRules.length }})</h3>
              <span class="meta">匹配血缘根进程、父子关系与信号摘要</span>
            </div>
            <div class="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>启用</th>
                    <th>标题</th>
                    <th>严重级别</th>
                    <th>父/子进程</th>
                    <th>特征</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  <tr
                    v-for="r in abprocRules"
                    :key="r.id"
                    class="row-click"
                    :class="{ on: editingRule?.id === r.id }"
                    @click="startEditRule(r)"
                  >
                    <td @click.stop>
                      <input type="checkbox" :checked="r.enabled !== false" @change="toggleRule(r, $event.target.checked)" />
                    </td>
                    <td>{{ r.title }}</td>
                    <td><span class="sev" :data-s="r.severity">{{ sevLabel(r.severity) }}</span></td>
                    <td class="mono muted">
                      <span v-if="r.parent_name_contains">父:{{ r.parent_name_contains }}</span>
                      <span v-if="r.parent_name_contains && r.child_name_contains"> · </span>
                      <span v-if="r.child_name_contains">子:{{ r.child_name_contains }}</span>
                      <span v-if="!r.parent_name_contains && !r.child_name_contains">—</span>
                    </td>
                    <td class="mono muted">{{ (r.patterns || []).filter(p => p && p !== '*').slice(0, 2).join(' · ') || (r.process_name_contains || '—') }}</td>
                    <td>
                      <button type="button" class="btn-text sm" @click.stop="startEditRule(r)">编辑</button>
                      <button v-if="isAdmin" type="button" class="btn-text sm danger" @click.stop="removeRule(r)">删除</button>
                    </td>
                  </tr>
                  <tr v-if="!abprocRules.length">
                    <td colspan="6" class="empty">暂无异常进程规则，点右上角「新增异常进程规则」</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
          <aside class="panel rule-editor" v-if="ruleCreating || (editingRule && isAbprocRule(editingRule))">
            <div class="panel-hd bare">
              <h3>{{ ruleCreating ? '新增异常进程规则' : '编辑异常进程规则' }}</h3>
            </div>
            <div class="rule-form">
              <label>
                <span>标题 *</span>
                <input v-model="ruleForm.title" class="field" placeholder="例如：Office 拉起可疑脚本宿主" />
              </label>
              <label>
                <span>严重级别</span>
                <select v-model="ruleForm.severity" class="field">
                  <option value="critical">严重</option>
                  <option value="high">高危</option>
                  <option value="medium">中危</option>
                  <option value="low">低危</option>
                </select>
              </label>
              <label>
                <span>进程名包含（可选，逗号分隔）</span>
                <input v-model="ruleForm.processNameContains" class="field" placeholder="powershell.exe, pwsh.exe" />
              </label>
              <label>
                <span>父进程名包含（可选）</span>
                <input v-model="ruleForm.parentNameContains" class="field" placeholder="winword.exe, excel.exe, outlook.exe" />
              </label>
              <label>
                <span>子进程名包含（可选，血缘树内任一子进程）</span>
                <input v-model="ruleForm.childNameContains" class="field" placeholder="cmd.exe, powershell.exe, mshta.exe" />
              </label>
              <label>
                <span>用户包含（可选）</span>
                <input v-model="ruleForm.userContains" class="field" placeholder="例如 SYSTEM 或 DOMAIN\\" />
              </label>
              <label>
                <span>路径前缀（可选，限制进程路径范围）</span>
                <input v-model="ruleForm.pathPrefixesText" class="field" placeholder="C:\Users\Public\  或  \\Temp\\" />
              </label>
              <label>
                <span>签名条件</span>
                <select v-model="ruleForm.signedFilter" class="field">
                  <option value="">不限</option>
                  <option value="unsigned">仅未签名</option>
                  <option value="signed">仅有效签名</option>
                </select>
              </label>
              <label class="chk-inline">
                <input type="checkbox" v-model="ruleForm.elevatedOnly" /> 仅匹配已提权 / High·System 完整性
              </label>
              <label class="chk-inline">
                <input type="checkbox" v-model="ruleForm.requireUnsignedModule" /> 仅匹配血缘内出现「未签名已加载模块」的进程
              </label>
              <p class="hint sm" style="margin:0 0 8px">依赖时间线里的 ImageLoad / 未签名 DLL 信号；有模块加载告警后才会命中。</p>
              <div class="form-lab">
                <span>匹配字段（特征扫描范围）</span>
                <div class="chip-row" style="margin-top:6px;flex-wrap:wrap;gap:6px">
                  <button
                    v-for="f in ABPROC_FIELD_OPTS"
                    :key="f"
                    type="button"
                    class="chip-btn"
                    :class="{ on: fieldsSet.has(f) }"
                    @click="toggleField(f)"
                  >{{ COL_LABELS[f] || f }}</button>
                </div>
                <input v-model="ruleForm.fieldsText" class="field" style="margin-top:8px" placeholder="name,path,command_line,parent_name,child_names" />
              </div>
              <label>
                <span>匹配特征（一行一条；可填 * 仅靠上方约束）</span>
                <textarea v-model="ruleForm.patternsText" class="field area" rows="4" placeholder="-enc&#10;DownloadString&#10;\\Temp\\" />
              </label>
              <label>
                <span>排除特征（可选，命中后放弃）</span>
                <textarea v-model="ruleForm.excludePatternsText" class="field area" rows="2" placeholder="WindowsPowerShell\\v1.0\\Modules" />
              </label>
              <label>
                <span>匹配方式</span>
                <select v-model="ruleForm.match" class="field">
                  <option value="substring">子串</option>
                  <option value="regex">正则</option>
                  <option value="exact">精确</option>
                </select>
              </label>
              <label>
                <span>说明</span>
                <input v-model="ruleForm.note" class="field" placeholder="可选" />
              </label>
              <label class="chk-inline">
                <input type="checkbox" v-model="ruleForm.enabled" /> 启用
              </label>
              <p v-if="ruleFormError" class="err-text">{{ ruleFormError }}</p>
              <div class="row rule-editor-actions">
                <button type="button" class="btn primary" :disabled="ruleSaving" @click="saveRuleForm">
                  {{ ruleSaving ? '保存中…' : '保存' }}
                </button>
                <button type="button" class="btn" @click="cancelRuleForm">取消</button>
              </div>
            </div>
          </aside>
        </div>

        <div v-show="rulesSection === 'abnet'" class="rules-layout">
          <div class="panel fill">
            <div class="abfile-result-note" role="note">
              <span>可组合「进程 / 端口 / 域名 / 路径 / 仅新增·境外」等条件；命中标注在「异常外联」并优先排序。</span>
              <button type="button" class="btn sm" @click="goMenu('network-awareness')">查看异常外联</button>
            </div>
            <div class="panel-hd">
              <h3>异常外联规则 ({{ abnetRules.length }})</h3>
              <span class="meta">匹配新增外联与 HTTP 请求</span>
            </div>
            <div class="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>启用</th>
                    <th>标题</th>
                    <th>严重级别</th>
                    <th>端口/进程</th>
                    <th>特征</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  <tr
                    v-for="r in abnetRules"
                    :key="r.id"
                    class="row-click"
                    :class="{ on: editingRule?.id === r.id }"
                    @click="startEditRule(r)"
                  >
                    <td @click.stop>
                      <input type="checkbox" :checked="r.enabled !== false" @change="toggleRule(r, $event.target.checked)" />
                    </td>
                    <td>{{ r.title }}</td>
                    <td><span class="sev" :data-s="r.severity">{{ sevLabel(r.severity) }}</span></td>
                    <td class="mono muted">
                      <span v-if="(r.remote_ports || []).length">:{{ (r.remote_ports || []).slice(0, 3).join(',') }}</span>
                      <span v-if="(r.remote_ports || []).length && r.process_name_contains"> · </span>
                      <span v-if="r.process_name_contains">{{ r.process_name_contains }}</span>
                      <span v-if="!(r.remote_ports || []).length && !r.process_name_contains">—</span>
                    </td>
                    <td class="mono muted">{{ (r.patterns || []).filter(p => p && p !== '*').slice(0, 2).join(' · ') || '—' }}</td>
                    <td>
                      <button type="button" class="btn-text sm" @click.stop="startEditRule(r)">编辑</button>
                      <button v-if="isAdmin" type="button" class="btn-text sm danger" @click.stop="removeRule(r)">删除</button>
                    </td>
                  </tr>
                  <tr v-if="!abnetRules.length">
                    <td colspan="6" class="empty">暂无异常外联规则，点右上角「新增异常外联规则」</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
          <aside class="panel rule-editor" v-if="ruleCreating || (editingRule && isAbnetRule(editingRule))">
            <div class="panel-hd bare">
              <h3>{{ ruleCreating ? '新增异常外联规则' : '编辑异常外联规则' }}</h3>
            </div>
            <div class="rule-form">
              <label>
                <span>标题 *</span>
                <input v-model="ruleForm.title" class="field" placeholder="例如：脚本进程访问非常用端口" />
              </label>
              <label>
                <span>严重级别</span>
                <select v-model="ruleForm.severity" class="field">
                  <option value="critical">严重</option>
                  <option value="high">高危</option>
                  <option value="medium">中危</option>
                  <option value="low">低危</option>
                </select>
              </label>
              <label>
                <span>发起进程名包含（可选）</span>
                <input v-model="ruleForm.processNameContains" class="field" placeholder="powershell.exe, cmd.exe, wscript.exe" />
              </label>
              <label>
                <span>父进程名包含（可选）</span>
                <input v-model="ruleForm.parentNameContains" class="field" placeholder="winword.exe, excel.exe" />
              </label>
              <label>
                <span>远程端口（可选，逗号分隔精确匹配）</span>
                <input v-model="ruleForm.remotePortsText" class="field" placeholder="4444, 8080, 8443" />
              </label>
              <label>
                <span>进程路径前缀（可选）</span>
                <input v-model="ruleForm.pathPrefixesText" class="field" placeholder="C:\Users\  或  \\Temp\\" />
              </label>
              <label class="chk-inline">
                <input type="checkbox" v-model="ruleForm.onlyNew" /> 仅匹配「新增」外联
              </label>
              <label class="chk-inline">
                <input type="checkbox" v-model="ruleForm.onlyOverseas" /> 仅匹配境外 IP
              </label>
              <label class="chk-inline">
                <input type="checkbox" v-model="ruleForm.onlyInternal" /> 仅匹配内网（私网 IP）连接
              </label>
              <label class="chk-inline">
                <input type="checkbox" v-model="ruleForm.internalScan" /> 检测「单进程对多个内网主机」扫描
              </label>
              <label v-if="ruleForm.internalScan">
                <span>最少内网主机数（默认 8）</span>
                <input v-model.number="ruleForm.minInternalHosts" type="number" min="2" max="256" class="field" placeholder="8" />
              </label>
              <p v-if="ruleForm.internalScan" class="hint sm" style="margin:0 0 8px">
                观察窗内同一进程连向 ≥N 个不同内网 IP 时聚合命中；不受异常外联页「仅外网」筛选影响。
              </p>
              <div class="form-lab">
                <span>匹配字段（特征扫描范围）</span>
                <div class="chip-row" style="margin-top:6px;flex-wrap:wrap;gap:6px">
                  <button
                    v-for="f in ABNET_FIELD_OPTS"
                    :key="f"
                    type="button"
                    class="chip-btn"
                    :class="{ on: fieldsSet.has(f) }"
                    @click="toggleField(f)"
                  >{{ COL_LABELS[f] || f }}</button>
                </div>
                <input v-model="ruleForm.fieldsText" class="field" style="margin-top:8px" placeholder="remote_ip,host,dest_key,url,process_name,remote_port" />
              </div>
              <label>
                <span>匹配特征（一行一条；IP / 域名 / URL 片段；可填 *）</span>
                <textarea v-model="ruleForm.patternsText" class="field area" rows="4" placeholder="evil.example.com&#10;ngrok.io&#10;/gate.php" />
              </label>
              <label>
                <span>排除特征（可选）</span>
                <textarea v-model="ruleForm.excludePatternsText" class="field area" rows="2" placeholder="microsoft.com, windowsupdate" />
              </label>
              <label>
                <span>匹配方式</span>
                <select v-model="ruleForm.match" class="field">
                  <option value="substring">子串</option>
                  <option value="regex">正则</option>
                  <option value="exact">精确</option>
                </select>
              </label>
              <label>
                <span>说明</span>
                <input v-model="ruleForm.note" class="field" placeholder="可选" />
              </label>
              <label class="chk-inline">
                <input type="checkbox" v-model="ruleForm.enabled" /> 启用
              </label>
              <p v-if="ruleFormError" class="err-text">{{ ruleFormError }}</p>
              <div class="row rule-editor-actions">
                <button type="button" class="btn primary" :disabled="ruleSaving" @click="saveRuleForm">
                  {{ ruleSaving ? '保存中…' : '保存' }}
                </button>
                <button type="button" class="btn" @click="cancelRuleForm">取消</button>
              </div>
            </div>
          </aside>
        </div>

        <div v-show="rulesSection === 'abfile'" class="rules-layout">
          <div class="panel fill">
            <div class="abfile-result-note" role="note">
              <span>规则保存后经 sync 下发到终端（EVM / FIM 路径）；异常文件页按规则标注命中。查询命中 ≠ 已生成告警。</span>
              <button type="button" class="btn sm" @click="goMenu('abnormal-files')">查看异常文件</button>
            </div>
            <div class="panel-hd">
              <h3>异常文件规则 ({{ abfileRules.length }})</h3>
              <span class="meta">匹配新增文件的路径 / 文件名 / 扩展名</span>
            </div>
            <p class="hint sm" style="padding:0 14px 8px;margin:0">
              路径前缀：<code class="mono">C:\Users\Public\</code> = 含子目录；
              末尾多一个 <code class="mono">\</code> = 仅该目录一层。特征可填 <code class="mono">*</code>。
            </p>
            <div class="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>启用</th>
                    <th>标题</th>
                    <th>严重级别</th>
                    <th>路径前缀</th>
                    <th>扩展名</th>
                    <th>特征</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  <tr
                    v-for="r in abfileRules"
                    :key="r.id"
                    class="row-click"
                    :class="{ on: editingRule?.id === r.id }"
                    @click="startEditRule(r)"
                  >
                    <td @click.stop>
                      <input type="checkbox" :checked="r.enabled !== false" @change="toggleRule(r, $event.target.checked)" />
                    </td>
                    <td>{{ r.title }}</td>
                    <td><span class="sev" :data-s="r.severity">{{ sevLabel(r.severity) }}</span></td>
                    <td class="mono muted">{{ (r.path_prefixes || []).join(', ') || '—' }}</td>
                    <td class="mono muted">{{ (r.file_exts || []).join(',') || '不限' }}</td>
                    <td class="mono muted">{{ (r.patterns || []).slice(0, 2).join(' · ') || '—' }}</td>
                    <td>
                      <button type="button" class="btn-text sm" @click.stop="startEditRule(r)">编辑</button>
                      <button v-if="isAdmin" type="button" class="btn-text sm danger" @click.stop="removeRule(r)">删除</button>
                    </td>
                  </tr>
                  <tr v-if="!abfileRules.length">
                    <td colspan="7" class="empty">暂无异常文件规则，点右上角「新增异常文件规则」</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
          <aside class="panel rule-editor" v-if="ruleCreating || (editingRule && isAbfileRule(editingRule))">
            <div class="panel-hd bare">
              <h3>{{ ruleCreating ? '新增异常文件规则' : '编辑异常文件规则' }}</h3>
            </div>
            <div class="rule-form">
              <label>
                <span>标题 *</span>
                <input v-model="ruleForm.title" class="field" placeholder="例如：Temp 目录投放 exe" />
              </label>
              <label>
                <span>严重级别</span>
                <select v-model="ruleForm.severity" class="field">
                  <option value="critical">严重</option>
                  <option value="high">高危</option>
                  <option value="medium">中危</option>
                  <option value="low">低危</option>
                </select>
              </label>
              <label>
                <span>路径前缀（可选，多条逗号分隔）</span>
                <input v-model="ruleForm.pathPrefixesText" class="field" placeholder="C:\Users\Public\  或  仅根：C:\Users\Public\\" />
              </label>
              <label>
                <span>文件扩展名</span>
                <input v-model="ruleForm.fileExtsText" class="field" placeholder="exe,dll,ps1,bat" @change="syncFileExtsFromText" />
              </label>
              <label>
                <span>签名条件</span>
                <select v-model="ruleForm.signedFilter" class="field">
                  <option value="">不限</option>
                  <option value="unsigned">仅未签名</option>
                  <option value="signed">仅有效签名</option>
                </select>
              </label>
              <label>
                <span>匹配特征（路径/文件名，一行一条；可填 *）</span>
                <textarea v-model="ruleForm.patternsText" class="field area" rows="5" placeholder="*&#10;\\Temp\\&#10;\\Downloads\\" />
              </label>
              <label>
                <span>匹配方式</span>
                <select v-model="ruleForm.match" class="field">
                  <option value="substring">子串</option>
                  <option value="regex">正则</option>
                  <option value="exact">精确</option>
                </select>
              </label>
              <label>
                <span>说明</span>
                <input v-model="ruleForm.note" class="field" placeholder="可选" />
              </label>
              <label class="chk-inline">
                <input type="checkbox" v-model="ruleForm.enabled" /> 启用
              </label>
              <p v-if="ruleFormError" class="err-text">{{ ruleFormError }}</p>
              <div class="row rule-editor-actions">
                <button type="button" class="btn primary" :disabled="ruleSaving" @click="saveRuleForm">
                  {{ ruleSaving ? '保存中…' : '保存' }}
                </button>
                <button type="button" class="btn" @click="cancelRuleForm">取消</button>
              </div>
            </div>
          </aside>
        </div>

        <div v-show="rulesSection === 'whitelist'" class="rules-layout wl-layout">
          <div class="panel fill pad">
            <h3 style="margin:0 0 4px">告警加白（抑制规则）</h3>
            <p class="muted" style="margin:0 0 12px;font-size:13px">
              与检出规则不同：加白后<strong>不再产生同类告警</strong>（所有检测来源、含 Elastic/传感器/ES EQL 均生效）。
              终端通过 sync 的 <code class="mono">whitelist</code> 块同步。也可在威胁事件里点「加白」快速创建。
            </p>
            <div v-if="isAdmin" class="hunt-bar" style="margin-bottom:12px">
              <select v-model="wlKind" class="search sev-filter">
                <option v-for="(lb, k) in ALLOW_KIND_LABELS" :key="k" :value="k">{{ lb }}</option>
              </select>
              <input v-model="wlValue" class="search grow" placeholder="匹配值，如 C:\Tools\*.exe" />
              <input v-model="wlRule" class="search" style="max-width:200px" placeholder="限定告警标题（可选 *）" />
              <input v-model="wlNote" class="search" style="max-width:160px" placeholder="备注" />
              <button type="button" class="btn primary" @click="addWl">添加</button>
            </div>
            <div class="chip-row" style="padding:0 0 10px">
              <input v-model="wlSearch" class="search grow" placeholder="搜索值 / 备注 / 标题限定…" style="max-width:320px" />
              <button type="button" class="chip-btn" :class="{ on: wlListFilter === 'all' }" @click="wlListFilter = 'all'">全部</button>
              <button type="button" class="chip-btn" :class="{ on: wlListFilter === 'enabled' }" @click="wlListFilter = 'enabled'">启用中</button>
              <button type="button" class="chip-btn" :class="{ on: wlListFilter === 'disabled' }" @click="wlListFilter = 'disabled'">已停用</button>
            </div>
            <div class="table-scroll">
              <table v-if="filteredWhitelist.length">
                <thead>
                  <tr>
                    <th>类型</th><th>值</th><th>限定告警</th><th>范围</th><th>命中</th><th>最近命中</th><th>备注</th><th>状态</th><th></th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="w in filteredWhitelist" :key="w.id" :class="{ 'wl-off': !w.enabled }">
                    <td>{{ ALLOW_KIND_LABELS[w.kind] || w.kind }}</td>
                    <td class="mono wl-val" :title="w.value">{{ w.value }}</td>
                    <td class="wl-val" :title="w.rule">{{ w.rule || '全部' }}</td>
                    <td>{{ w.agent_id ? agentLabel(w.agent_id) : '全部终端' }}</td>
                    <td>{{ w.hits || 0 }}</td>
                    <td>{{ w.last_hit_at ? fmtTime(w.last_hit_at) : '—' }}</td>
                    <td>{{ w.note || '—' }}</td>
                    <td>
                      <button v-if="isAdmin" type="button" class="btn-text" @click="toggleWl(w)">{{ w.enabled ? '启用中' : '已停用' }}</button>
                      <span v-else>{{ w.enabled ? '启用' : '停用' }}</span>
                    </td>
                    <td>
                      <button v-if="isAdmin" type="button" class="btn-text" style="color:var(--danger)" @click="delWl(w.id)">删除</button>
                    </td>
                  </tr>
                </tbody>
              </table>
              <p v-else class="empty sm">暂无加白条目（或当前筛选无结果）</p>
            </div>
          </div>
          <aside class="panel pad wl-side">
            <h3 style="margin:0 0 10px">加白如何生效</h3>
            <ul class="wl-help">
              <li>保存后写入平台库，并通过 Agent <strong>sync</strong> 下发 <code class="mono">whitelist</code> 块。</li>
              <li>命中加白的进程名 / 路径 / 哈希 / 注册表等，<strong>不再重复告警</strong>（含 Elastic、传感器、EVM）。</li>
              <li>「限定告警标题」可填 <code class="mono">*</code> 或关键词，避免一条加白误伤其它规则。</li>
              <li>「范围」留空 = 全部终端；也可在威胁详情里对单台加白。</li>
            </ul>
            <details class="ui-fold wl-kind-fold">
              <summary class="rules-fold-sum">
                <span class="fold-caret" aria-hidden="true" />
                <span>类型说明</span>
                <em class="rules-fold-note">{{ Object.keys(ALLOW_KIND_LABELS).length }} 种</em>
              </summary>
              <dl class="wl-kind-dl">
                <div v-for="(lb, k) in ALLOW_KIND_LABELS" :key="'wlh-'+k">
                  <dt>{{ lb }}</dt>
                  <dd>{{ wlKindHint(k) }}</dd>
                </div>
              </dl>
            </details>
            <p class="hint sm" style="margin-top:14px">当前 {{ whitelistEnabledCount }}/{{ whitelist.length }} 条启用 · 命中次数在列表中可审计。</p>
          </aside>
        </div>

        <div v-show="rulesSection === 'logrules'" class="logrules-layout">
          <p v-if="logRulesErr" class="err-text">{{ logRulesErr }}</p>
          <div v-else-if="logRulesPack?.ok" class="logrules-body">
            <div class="logrules-head">
              <div class="mem-yara-top">
                <div class="mem-yara-stats">
                  <div class="mem-yara-stat">
                    <label>已加载</label>
                    <b>{{ logRulesPack.loaded?.count || 0 }}</b>
                  </div>
                  <div class="mem-yara-stat">
                    <label>无 EventID</label>
                    <b>{{ logRulesPack.loaded?.no_eid || 0 }}</b>
                  </div>
                  <div class="mem-yara-stat">
                    <label>解析错误</label>
                    <b>{{ logRulesPack.loaded?.errors || 0 }}</b>
                  </div>
                  <div class="mem-yara-stat">
                    <label>匹配门槛</label>
                    <b>{{ logRulesPack.loaded?.min_level || 'low' }}+</b>
                  </div>
                </div>
                <p class="hint sm" style="margin:8px 0 0">{{ logRulesPack.note }}</p>
              </div>
              <div class="mem-yara-toggles" style="margin-top:12px">
                <div
                  v-for="r in (logRulesPack.roots || [])"
                  :key="r.id"
                  class="mem-yara-tog"
                  :class="{ off: r.enabled === false }"
                >
                  <span>
                    {{ logRulesPack.group_labels?.[r.id] || r.label || r.id }}
                    <em class="muted sm"> · {{ r.file_count || 0 }} 文件{{ r.present ? '' : ' · 目录缺失' }}</em>
                  </span>
                  <label class="switch mem-yara-switch" @click.stop>
                    <input
                      type="checkbox"
                      :disabled="!isAdmin || logRulesControlsBusy || !r.present"
                      :checked="r.enabled !== false"
                      @change="setLogRulesGroup(r.id, $event.target.checked)"
                    />
                    <i aria-hidden="true" />
                  </label>
                </div>
              </div>
              <div class="logrules-meta" v-if="logRulesPack.loaded?.by_source">
                <h4>来源分布</h4>
                <div class="logrules-chips">
                  <span v-for="(n, k) in logRulesPack.loaded.by_source" :key="k" class="chip soft">{{ k }} {{ n }}</span>
                </div>
                <h4 style="margin-top:10px">级别分布</h4>
                <div class="logrules-chips">
                  <span v-for="(n, k) in logRulesPack.loaded.by_level" :key="k" class="chip soft">{{ k }} {{ n }}</span>
                </div>
              </div>
            </div>
            <div class="logrules-sample">
              <header class="ai-panel-hd">
                <h4>规则样例</h4>
                <span class="muted sm">前 {{ (logRulesPack.sample || []).length }} 条 · 可滚动</span>
              </header>
              <div class="logrules-table-wrap">
                <table class="ai-mini-tbl">
                  <thead><tr><th>标题</th><th>级别</th><th>来源</th><th>EventID</th></tr></thead>
                  <tbody>
                    <tr v-for="(r, i) in (logRulesPack.sample || [])" :key="i">
                      <td :title="r.title">{{ r.title || '—' }}</td>
                      <td>{{ r.level || '—' }}</td>
                      <td class="mono">{{ r.source_group || '—' }}</td>
                      <td class="mono">{{ (r.event_ids || []).join(', ') || '—' }}</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>
          </div>
          <div v-else class="empty">
            <p>{{ logRulesBusy ? '正在加载日志规则…' : '日志规则加载中…' }}</p>
            <button v-if="!logRulesBusy" type="button" class="btn sm primary" @click="loadLogRules(false)">立即加载</button>
          </div>
        </div>

        <div v-show="rulesSection === 'memory'" class="mem-yara-layout">
          <p v-if="memoryYaraErr" class="err-text">{{ memoryYaraErr }}</p>
          <p v-if="memoryYaraErr" class="hint sm">
            规则目录：<code class="mono">agent/memory-yara/</code> · 点「刷新规则包」重试。
          </p>

          <template v-else-if="memoryYaraPack?.ok">
            <div class="mem-yara-top">
              <div class="mem-yara-stats">
                <div class="mem-yara-stat">
                  <label>包版本</label>
                  <b class="mono" :title="memoryYaraPack.rev">{{ shortHash(memoryYaraPack.rev || memoryYaraPack.manifest?.version || '—') }}</b>
                </div>
                <button type="button" class="mem-yara-stat click" :class="{ on: memoryYaraView === 'strings' }" @click="memoryYaraView = 'strings'">
                  <label>字符串规则</label>
                  <b>{{ memoryYaraPack.rule_count ?? 0 }}/{{ memoryYaraPack.rule_count_total ?? (memoryYaraPack.items || []).length }}</b>
                </button>
                <button type="button" class="mem-yara-stat click accent" :class="{ on: memoryYaraView === 'yar' }" @click="memoryYaraView = 'yar'">
                  <label>YARA 文件</label>
                  <b>{{ memoryYaraPack.yar_active ?? 0 }}/{{ memoryYaraPack.yar_total || (memoryYaraPack.yar_files_all || []).length || 0 }}</b>
                </button>
                <button type="button" class="mem-yara-stat click" :class="{ on: memoryYaraView === 'meta' }" @click="memoryYaraView = 'meta'">
                  <label>Valhalla</label>
                  <b>{{ memoryYaraPack.valhalla?.present ? ('≈ ' + (memoryYaraPack.valhalla.rule_count || '?')) : '—' }}</b>
                </button>
              </div>
              <div class="mem-yara-toggles" v-if="memoryYaraPack.controls">
                <div
                  v-for="gk in MEMORY_YARA_GROUP_KEYS"
                  :key="'myg-'+gk"
                  class="mem-yara-tog"
                  :class="{ off: memoryYaraPack.controls.groups?.[gk] === false }"
                >
                  <span>{{ memoryYaraPack.group_labels?.[gk] || gk }}</span>
                  <label class="switch mem-yara-switch" @click.stop>
                    <input
                      type="checkbox"
                      :disabled="!isAdmin || memoryYaraControlsBusy"
                      :checked="memoryYaraPack.controls.groups?.[gk] !== false"
                      @change="setMemoryYaraGroup(gk, $event.target.checked)"
                    />
                    <i aria-hidden="true" />
                  </label>
                </div>
              </div>
            </div>

            <nav class="mem-yara-subnav">
              <button type="button" :class="{ on: memoryYaraView === 'strings' }" @click="memoryYaraView = 'strings'">
                字符串规则 <em>{{ (memoryYaraPack.items || []).length }}</em>
              </button>
              <button type="button" :class="{ on: memoryYaraView === 'yar' }" @click="memoryYaraView = 'yar'">
                YARA 文件 <em>{{ memoryYaraPack.yar_total || (memoryYaraPack.yar_files_all || []).length || 0 }}</em>
              </button>
              <button type="button" :class="{ on: memoryYaraView === 'meta' }" @click="memoryYaraView = 'meta'">包信息</button>
            </nav>

            <div v-show="memoryYaraView === 'strings'" class="mem-yara-body" :class="{ dim: memoryYaraPack.controls?.groups?.string_rules === false }">
              <div class="mem-yara-toolbar">
                <div>
                  <h3>rules.json 轻量字符串</h3>
                  <p>不编译 YARA 也能扫；全量签名在「YARA 文件」。Sync 下发，改完下次同步生效。</p>
                </div>
                <div class="mem-yara-toolbar-actions" v-if="isAdmin">
                  <button type="button" class="btn sm" :disabled="memoryYaraControlsBusy || memoryYaraPack.controls?.groups?.string_rules === false" @click="setAllMemoryYaraStringRules(true)">全部启用</button>
                  <button type="button" class="btn sm" :disabled="memoryYaraControlsBusy || memoryYaraPack.controls?.groups?.string_rules === false" @click="setAllMemoryYaraStringRules(false)">全部关闭</button>
                </div>
              </div>
              <p v-if="memoryYaraPack.controls?.groups?.string_rules === false" class="mem-yara-banner">本组总开关已关，单条不可改，Agent 不下发字符串规则。</p>
              <div class="mem-yara-scroll">
                <table class="mem-yara-table">
                  <colgroup>
                    <col v-if="isAdmin" style="width:64px" />
                    <col style="width:22%" />
                    <col style="width:22%" />
                    <col style="width:72px" />
                    <col style="width:16%" />
                    <col />
                  </colgroup>
                  <thead>
                    <tr>
                      <th v-if="isAdmin">启用</th>
                      <th>ID</th>
                      <th>标题</th>
                      <th>级别</th>
                      <th>MITRE</th>
                      <th>匹配串</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-for="r in memoryYaraPack.items || []" :key="r.id" :class="{ 'row-off': r.enabled === false }">
                      <td v-if="isAdmin">
                        <label class="switch mem-yara-switch">
                          <input
                            type="checkbox"
                            :disabled="memoryYaraControlsBusy || memoryYaraPack.controls?.groups?.string_rules === false"
                            :checked="r.enabled !== false"
                            @change="toggleMemoryYaraStringRule(r, $event.target.checked)"
                          />
                          <i aria-hidden="true" />
                        </label>
                      </td>
                      <td class="mono">{{ r.id }}</td>
                      <td><b>{{ r.title }}</b></td>
                      <td><span class="sev" :data-s="r.severity">{{ sevLabel(r.severity) }}</span></td>
                      <td class="mono muted">{{ (r.mitre || []).join(', ') || '—' }}</td>
                      <td class="mono muted mem-yara-str" :title="(r.strings || []).join(' | ')">
                        {{ ((r.strings || []).slice(0, 3).join(' · ')) || '—' }}{{ (r.strings || []).length > 3 ? '…' : '' }}
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>

            <div v-show="memoryYaraView === 'yar'" class="mem-yara-body">
              <div class="mem-yara-toolbar">
                <div>
                  <h3>YARA 规则文件</h3>
                  <p><code class="mono">agent/memory-yara/</code> · ep_*.yar（Hacktool/勒索/Trojan）+ 内置 .yar。分组开关在上方。</p>
                </div>
                <span class="meta">{{ memoryYaraPack.yar_active ?? 0 }} / {{ memoryYaraPack.yar_total || 0 }} 启用</span>
              </div>
              <div class="mem-yara-scroll">
                <table class="mem-yara-table">
                  <colgroup>
                    <col style="width:72px" />
                    <col />
                    <col style="width:240px" />
                  </colgroup>
                  <thead>
                    <tr><th>状态</th><th>文件</th><th>分组</th></tr>
                  </thead>
                  <tbody>
                    <tr
                      v-for="f in (memoryYaraPack.yar_files_all || []).length ? memoryYaraPack.yar_files_all : (memoryYaraPack.yar_files || []).map((n) => ({ name: n, enabled: true, group: 'protections_yara' }))"
                      :key="f.name || f"
                      :class="{ 'row-off': f.enabled === false }"
                    >
                      <td><span class="pill sm" :class="f.enabled === false ? '' : 'on'">{{ f.enabled === false ? '关闭' : '启用' }}</span></td>
                      <td class="mono">{{ f.name || f }}</td>
                      <td class="muted">{{ memoryYaraPack.group_labels?.[f.group] || f.group || '—' }}</td>
                    </tr>
                    <tr v-if="!(memoryYaraPack.yar_files_all || []).length && !(memoryYaraPack.yar_files || []).length">
                      <td colspan="3" class="muted">未发现 .yar 文件</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>

            <div v-show="memoryYaraView === 'meta'" class="mem-yara-body meta">
              <div class="mem-yara-meta-grid">
                <section>
                  <h4>轻量包</h4>
                  <dl>
                    <div><dt>名称</dt><dd>{{ memoryYaraPack.manifest?.name || '—' }}</dd></div>
                    <div><dt>版本</dt><dd class="mono">{{ memoryYaraPack.manifest?.version || memoryYaraPack.rev || '—' }}</dd></div>
                    <div v-if="memoryYaraPack.manifest?.updated_at"><dt>更新</dt><dd>{{ memoryYaraPack.manifest.updated_at }}</dd></div>
                    <div v-if="memoryYaraPack.sha256"><dt>SHA256</dt><dd class="mono" :title="memoryYaraPack.sha256">{{ shortHash(memoryYaraPack.sha256) }}</dd></div>
                    <div class="full" v-if="memoryYaraPack.manifest?.description"><dt>说明</dt><dd>{{ memoryYaraPack.manifest.description }}</dd></div>
                  </dl>
                </section>
                <section v-if="memoryYaraPack.valhalla?.present">
                  <h4>Valhalla 主库 <span class="pill sm" :class="{ on: memoryYaraPack.valhalla_included_in_agent_bundle }">{{ memoryYaraPack.valhalla_included_in_agent_bundle ? '已编入包' : '未编入包' }}</span></h4>
                  <dl>
                    <div><dt>路径</dt><dd class="mono">{{ memoryYaraPack.valhalla.path }}</dd></div>
                    <div><dt>大小</dt><dd>{{ fmtSize(memoryYaraPack.valhalla.size) }}</dd></div>
                    <div v-if="memoryYaraPack.valhalla.retrieved"><dt>检索</dt><dd>{{ memoryYaraPack.valhalla.retrieved }}</dd></div>
                    <div class="full"><dt>说明</dt><dd>{{ memoryYaraPack.valhalla.note }}</dd></div>
                  </dl>
                </section>
                <section>
                  <h4>仓库路径</h4>
                  <dl>
                    <div><dt>主库</dt><dd class="mono">{{ memoryYaraPack.repo_paths?.yara_corpus || 'yara/' }}</dd></div>
                    <div><dt>轻量包</dt><dd class="mono">{{ memoryYaraPack.repo_paths?.agent_memory_pack || 'agent/memory-yara/' }}</dd></div>
                    <div class="full" v-if="memoryYaraPack.sigma_note"><dt>注意</dt><dd>{{ memoryYaraPack.sigma_note }}</dd></div>
                  </dl>
                </section>
              </div>
            </div>
          </template>
          <p v-else-if="!memoryYaraBusy" class="empty">暂无规则包数据，点右上角「刷新规则包」</p>
        </div>
      </section>

      <!-- ========== ATT&CK 看板 ========== -->
      <section v-else-if="page === 'attck'" class="page attck-page">
        <ConsolePageHeader title="ATT&CK 看板" description="与威胁事件同源映射 · 热力总览 · 告警下钻">
          <div class="hd-right">
            <LiveConnectionBadge :connected="liveOk" :age="liveAgo" />
            <select v-model="attckAgent" class="search sev-filter" @change="loadAttckBoard">
              <option value="">全部主机</option>
              <option v-for="a in agents" :key="a.agent_id" :value="a.agent_id">{{ a.hostname || short(a.agent_id) }}</option>
            </select>
            <select v-model.number="attckDays" class="search sev-filter" @change="loadAttckBoard">
              <option :value="0">全部时间</option>
              <option :value="1">近 1 天</option>
              <option :value="7">近 7 天</option>
              <option :value="30">近 30 天</option>
            </select>
            <button type="button" class="btn ghost-btn" @click="loadAttckBoard">立即同步</button>
          </div>
        </ConsolePageHeader>

        <AttckSummaryCards :total="attckTotal" :open="attckOpen" :high="attckHigh" :covered="attckCovered"
          :tactic-count="attckHeat.length" :technique-count="attckTop.length" :unmapped="attckUnmapped" @events="goMenu('events')" />

        <AttckOverviewBoard :attck-sel="attckSel" :attck-heat="attckHeat" :attck-tech-list="attckTechList" :attck-sel-tactic-name="attckSelTacticName"
          :attck-agent="attckAgent" :attck-hosts="attckHosts" :attck-step-style="attckStepStyle" :attck-rank-pct="attckRankPct" :attck-host-pct="attckHostPct" :short="short"
          @clear-selection="clearAttckSel" @select-tactic="selectAttckTactic" @select-technique="selectAttckTech" @clear-host="attckAgent = ''; loadAttckBoard()" @select-host="filterAttckByHost" />

        <div class="panel attck-recent">
          <div class="panel-hd">
            <div>
              <h3>映射告警</h3>
              <span class="meta">
                <template v-if="attckSel.tactic || attckSel.tech">
                  筛选：{{ [attckSelTacticName, attckSel.tech].filter(Boolean).join(' / ') }} ·
                </template>
                共 {{ attckFiltered.length }} 条 · 点行看详情，点「威胁视图」进入处置
                <template v-if="attckFiltered.length > 60">（显示最近 60 条）</template>
              </span>
            </div>
            <div class="hd-right">
              <button type="button" class="btn sm" @click="goMenu('behaviors')">检出行为</button>
              <button type="button" class="btn sm" @click="goMenu('events')">全部威胁 →</button>
            </div>
          </div>
          <div class="table-scroll" v-if="attckFiltered.length">
            <table class="evt-table">
              <thead>
                <tr>
                  <th style="width:140px">时间</th>
                  <th style="width:72px">级别</th>
                  <th>告警</th>
                  <th style="width:220px">技术</th>
                  <th style="width:96px">战术</th>
                  <th style="width:140px">主机</th>
                  <th style="width:72px">状态</th>
                  <th style="width:88px">操作</th>
                </tr>
              </thead>
              <tbody>
                <template v-for="it in attckFiltered.slice(0, 60)" :key="it.id">
                  <tr
                    class="row-click"
                    :class="{ on: listFocusId === it.id }"
                    @click="selectListEvent({ id: it.id, title: it.title, severity: it.severity, hostname: it.hostname, agent_id: it.agent_id, status: it.status, created_at: it.ts, updated_at: it.ts, module: it.module, detail: it.detail, detail_obj: it.detail_obj })"
                  >
                    <td class="mono">{{ fmtTime(it.ts) }}</td>
                    <td><span class="sev" :data-s="it.severity">{{ sevLabel(it.severity) }}</span></td>
                    <td class="strong ak-title" :title="it.title">{{ it.title }}</td>
                    <td>
                      <span v-if="it.technique" class="ak-techcell"><code>{{ it.technique }}</code>{{ it.technique_name }}</span>
                      <span v-else class="muted">未映射</span>
                    </td>
                    <td class="muted">{{ it.tactic ? it.tactic_name : '—' }}</td>
                    <td>{{ it.hostname || short(it.agent_id) }}</td>
                    <td><span class="ak-st" :data-s="it.status">{{ statusLabel(it.status || 'open') }}</span></td>
                    <td class="ops" @click.stop>
                      <button type="button" class="op-ico primary" title="威胁视图" @click="openEventById(it.id)">视</button>
                    </td>
                  </tr>
                  <tr v-if="listFocusId === it.id && listFocusEvent" class="evt-expand-row" :ref="(el) => scrollExpandIntoView(el)">
                    <td colspan="8">
                      <div class="evt-inline">
                        <div class="ep-hd">
                          <div class="ep-title">
                            <span class="sev" :data-s="listFocusEvent.severity">{{ sevLabel(listFocusEvent.severity) }}</span>
                            <b>{{ listFocusEvent.title }}</b>
                          </div>
                          <div class="ep-acts">
                            <button type="button" class="btn sm primary" @click.stop="openEvent(listFocusEvent)">威胁视图 →</button>
                            <button type="button" class="btn sm" @click.stop="openAllow(listFocusEvent)">加白</button>
                            <button type="button" class="btn-text" @click.stop="clearListFocus">收起</button>
                          </div>
                        </div>
                        <div class="ep-grid">
                          <div class="ep-col">
                            <h4>对象信息</h4>
                            <dl class="td-dl">
                              <div><dt>名称</dt><dd>{{ listEvidenceName || '—' }}</dd></div>
                              <div><dt>路径 / 命令</dt><dd class="mono">{{ listEvidencePath || '—' }}</dd></div>
                              <div><dt>主机</dt><dd>{{ listFocusEvent.hostname || short(listFocusEvent.agent_id) }}</dd></div>
                              <div><dt>模块</dt><dd>{{ modLabel(listFocusEvent.module) || '—' }}</dd></div>
                            </dl>
                          </div>
                          <div class="ep-col">
                            <h4>威胁信息</h4>
                            <dl class="td-dl">
                              <div><dt>技术</dt><dd>{{ it.technique ? `${it.technique} ${it.technique_name || ''}`.trim() : '未映射' }}</dd></div>
                              <div><dt>战术</dt><dd>{{ it.tactic_name || '—' }}</dd></div>
                              <div><dt>匹配特征</dt><dd class="mono">{{ listEventEvidence.matched || '—' }}</dd></div>
                              <div><dt>判定</dt><dd>{{ judgeOf(listFocusEvent) }}</dd></div>
                            </dl>
                          </div>
                        </div>
                      </div>
                    </td>
                  </tr>
                </template>
              </tbody>
            </table>
          </div>
          <p v-else class="empty sm">{{ (attckSel.tactic || attckSel.tech) ? '当前筛选下没有告警' : '当前时间范围内暂无威胁事件' }}</p>
        </div>
      </section>

      <!-- ========== 威胁情报（独立模块） ========== -->
      <section v-else-if="page === 'ioc'" class="page page-stack intel-page">
        <ConsolePageHeader title="威胁情报" description="查看已加载情报库内容、试查命中，并维护本地自定义 IOC">
          <button type="button" class="btn" @click="loadIoc">刷新</button>
        </ConsolePageHeader>

        <div class="panel pad ioc-lib">
          <div class="ioc-lib-row">
            <div>
              <b>情报库状态</b>
              <p class="muted mono">{{ iocLib?.path || 'ioc_data.db' }}</p>
            </div>
            <div class="ioc-lib-stat">
              <span>库内条目 <b>{{ fmtNum(iocLib?.count) }}</b></span>
              <span>本地启用 <b>{{ iocLibLocal }}</b></span>
              <span :class="iocLib?.exists === false ? 'off' : 'on'">{{ iocLib?.exists === false ? '未找到' : '已加载' }}</span>
            </div>
          </div>
          <p class="hint" v-if="iocLib?.hint">{{ iocLib.hint }}</p>
          <div v-if="iocLib?.by_type && Object.keys(iocLib.by_type).length" class="ioc-type-chips">
            <button
              v-for="(n, t) in iocLib.by_type"
              :key="t"
              type="button"
              class="ioc-type-chip"
              :class="{ on: iocLibPreviewType === t }"
              @click="iocLibPreviewType = (iocLibPreviewType === t ? '' : t); loadIocLibPreview(true)"
            >{{ t || '未知' }} <em>{{ fmtNum(n) }}</em></button>
          </div>
        </div>

        <div class="intel-split">
          <div class="panel pad">
            <div class="panel-hd bare" style="margin-bottom:10px">
              <h3 style="margin:0">情报库样例</h3>
              <div class="hunt-bar" style="margin:0">
                <select v-model="iocLibPreviewType" class="search sev-filter" @change="loadIocLibPreview(true)">
                  <option value="">全部类型</option>
                  <option value="file_hash">file_hash</option>
                  <option value="ip">ip</option>
                  <option value="domain">domain</option>
                  <option value="url">url</option>
                </select>
                <button type="button" class="btn sm" :disabled="iocLibPreviewBusy || iocLibPreviewOffset <= 0" @click="iocLibPreviewOffset = Math.max(0, iocLibPreviewOffset - 40); loadIocLibPreview()">上一页</button>
                <button type="button" class="btn sm" :disabled="iocLibPreviewBusy || (iocLibPreviewOffset + 40) >= Math.min(iocLibPreviewTotal, 100)" @click="iocLibPreviewOffset = Math.min(60, iocLibPreviewOffset + 40); loadIocLibPreview()">下一页</button>
              </div>
            </div>
            <p class="muted sm" style="margin:0 0 8px">可读窗口前 {{ Math.min(iocLibPreviewTotal, 100) }} 条（库内约 {{ fmtNum(iocLibPreviewDbTotal) }}）· 偏移 {{ iocLibPreviewOffset }} · 禁止整库导出</p>
            <div class="table-scroll" style="max-height:360px">
              <table v-if="iocLibPreviewRows.length">
                <thead><tr><th>类型</th><th>值</th><th>家族/标签</th><th>来源</th></tr></thead>
                <tbody>
                  <tr v-for="row in iocLibPreviewRows" :key="row.id">
                    <td>{{ row.type || '—' }}</td>
                    <td class="mono">{{ row.value }}</td>
                    <td>{{ row.malware || '—' }}</td>
                    <td class="muted">{{ row.source || '—' }}</td>
                  </tr>
                </tbody>
              </table>
              <p v-else class="empty sm">{{ iocLibPreviewBusy ? '加载中…' : '暂无样例（检查 ioc_data.db 是否就绪）' }}</p>
            </div>
          </div>

          <div class="panel pad">
            <h3 style="margin:0 0 10px">情报库试查</h3>
            <p class="hint" style="margin:0 0 10px">输入完整 Hash / IP / 域名做精确匹配，确认库内是否已收录。</p>
            <div class="hunt-bar">
              <select v-model="iocLookupType" class="search sev-filter">
                <option value="">自动</option>
                <option value="hash">hash</option>
                <option value="ip">ip</option>
                <option value="domain">domain</option>
              </select>
              <input v-model="iocLookupQ" class="search grow" placeholder="完整值…" @keyup.enter="doIocLookup" />
              <button type="button" class="btn primary" :disabled="iocLookupBusy" @click="doIocLookup">{{ iocLookupBusy ? '查询中…' : '试查' }}</button>
            </div>
            <table v-if="iocLookupHits.length" style="margin-top:12px">
              <thead><tr><th>类型</th><th>值</th><th>家族</th><th>来源</th></tr></thead>
              <tbody>
                <tr v-for="(h, i) in iocLookupHits" :key="i">
                  <td>{{ h.type || '—' }}</td>
                  <td class="mono">{{ h.value }}</td>
                  <td>{{ h.malware || '—' }}</td>
                  <td class="muted">{{ h.source || '—' }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="panel pad fill-rest ioc-local-panel">
          <h3 style="margin:0 0 6px">本地自定义 IOC</h3>
          <p class="hint" style="margin:0 0 14px">
            填「匹配值」即可：进程名 / Hash / IP / 域名会<strong>自动识别类型</strong>，命中时间线后出告警。
            「显示名称」只给人看，不参与匹配。
          </p>

          <div v-if="isAdmin" class="ioc-add-form">
            <label class="ioc-field grow">
              <span>匹配值 <em>必填 · 实际拿来比对的内容</em></span>
              <input
                v-model="iocForm.value"
                class="field"
                placeholder="例：evil.exe  /  1.2.3.4  /  bad.com  /  md5或sha256"
                @input="onIocValueInput"
                @keyup.enter="doAddIoc"
              />
            </label>
            <label class="ioc-field">
              <span>类型 <em>{{ iocDetectHint }}</em></span>
              <select v-model="iocForm.type" class="field">
                <option value="auto">自动识别</option>
                <option value="process">进程名</option>
                <option value="hash">文件哈希</option>
                <option value="ip">IP</option>
                <option value="domain">域名</option>
                <option value="path">路径 / URL</option>
                <option value="cmdline">命令行</option>
              </select>
            </label>
            <label class="ioc-field">
              <span>显示名称 <em>可选</em></span>
              <input v-model="iocForm.name" class="field" placeholder="如：木马投放器、家族名…" @keyup.enter="doAddIoc" />
            </label>
            <label class="ioc-field">
              <span>级别</span>
              <select v-model="iocForm.severity" class="field">
                <option value="critical">危急</option>
                <option value="high">高</option>
                <option value="medium">中</option>
                <option value="low">低</option>
              </select>
            </label>
            <div class="ioc-add-acts">
              <button type="button" class="btn primary" :disabled="!iocForm.value.trim() || iocAddBusy" @click="doAddIoc">
                {{ iocAddBusy ? '添加中…' : '添加 IOC' }}
              </button>
            </div>
            <p v-if="iocForm.value.trim()" class="ioc-preview">
              将按 <b>{{ iocTypeLabel(iocResolvedType) }}</b> 匹配
              <code>{{ iocPreviewValue }}</code>
              <template v-if="iocForm.name.trim()"> · 名称 {{ iocForm.name.trim() }}</template>
            </p>
          </div>
          <p v-else class="hint">仅管理员可维护本地 IOC；只读/分析员可浏览情报库与试查。</p>

          <details v-if="isAdmin" class="ioc-batch">
            <summary>批量导入（高级）</summary>
            <p class="hint">每行一个；可不写类型（自动识别）。也可 <code>process:evil.exe</code> 或库格式 <code>type,value,source,malware</code>。</p>
            <div class="hunt-bar">
              <select v-model="iocType" class="search sev-filter">
                <option value="auto">行内自动识别</option>
                <option value="process">默认进程名</option>
                <option value="hash">默认哈希</option>
                <option value="domain">默认域名</option>
                <option value="ip">默认 IP</option>
                <option value="path">默认路径</option>
                <option value="cmdline">默认命令行</option>
              </select>
              <button type="button" class="btn sm" :disabled="!iocLibPreviewRows.length" @click="fillIocFormatFromLib">填入库样例</button>
              <button type="button" class="btn" @click="doImportIoc">批量导入</button>
            </div>
            <textarea v-model="iocText" class="field" rows="4" placeholder="evil.exe&#10;process:bad.bat&#10;1.2.3.4&#10;file_hash,495c65…,MalwareBazaar,elf" />
          </details>

          <div class="fill-rest-body">
            <table v-if="iocItems.length">
              <thead><tr><th>类型</th><th>匹配值</th><th>名称 / 备注</th><th>级别</th><th>命中</th><th v-if="isAdmin"></th></tr></thead>
              <tbody>
                <tr v-for="x in iocItems" :key="x.id">
                  <td>{{ iocTypeLabel(x.ioc_type) }}</td>
                  <td class="mono">{{ x.value }}</td>
                  <td>{{ x.note || '—' }}</td>
                  <td><span class="sev" :data-s="x.severity">{{ sevLabel(x.severity) }}</span></td>
                  <td>{{ x.hits || 0 }}</td>
                  <td v-if="isAdmin"><button type="button" class="btn-text" style="color:var(--danger)" @click="delIoc(x.id)">删除</button></td>
                </tr>
              </tbody>
            </table>
            <p v-else class="empty sm ioc-empty">暂无本地 IOC。添加进程名/Hash/IP 后，时间线上出现相同内容即告警。</p>
          </div>
        </div>
      </section>

      <!-- ========== 灰度升级 ========== -->
      <section v-else-if="page === 'upgrade'" class="page page-stack upgrade-page">
        <ConsolePageHeader title="灰度升级" description="上传 Agent 二进制 → 选择终端推送 upgrade 指令（校验 sha256 后替换）">
          <button type="button" class="btn" @click="loadUpgradePage">刷新</button>
        </ConsolePageHeader>
        <div class="deploy-grid">
          <article class="panel pad">
            <h3>上传升级包</h3>
            <label class="form-lab">
              <span>版本号</span>
              <input v-model="upVer" class="field" placeholder="如 0.7.0" />
            </label>
            <label class="form-lab">
              <span>备注</span>
              <input v-model="upNote" class="field" placeholder="可选" />
            </label>
            <label class="form-lab">
              <span>forensic-agent.exe</span>
              <input type="file" accept=".exe" @change="onUpFile" />
            </label>
            <button type="button" class="btn primary" :disabled="upBusy || !upFile" @click="doUploadUpgrade">
              {{ upBusy ? '上传中…' : '上传' }}
            </button>
            <p v-if="upError" class="err-text">{{ upError }}</p>
            <p v-if="upOk" class="hint">{{ upOk }}</p>
          </article>
          <article class="panel pad">
            <h3>选择终端并推送</h3>
            <div class="hunt-bar">
              <select v-model="upPkgId" class="search grow">
                <option value="">选择已上传的包</option>
                <option v-for="p in upPackages" :key="p.id" :value="p.id">
                  {{ p.version }} · {{ short(p.sha256) }} · {{ fmtSize(p.size) }}
                </option>
              </select>
            </div>
            <div class="up-hosts">
              <label v-for="a in agents" :key="a.agent_id" class="chk">
                <input type="checkbox" :value="a.agent_id" v-model="upAgentIds" :disabled="String(a.os_family || '').toLowerCase() === 'linux'" />
                {{ a.hostname || short(a.agent_id) }}
                <em class="muted">{{ a.version || '?' }} {{ a.online ? '在线' : '离线' }}<template v-if="String(a.os_family || '').toLowerCase() === 'linux'"> · 暂不支持远程升级</template></em>
              </label>
            </div>
            <div class="row" style="margin-top:12px">
              <button type="button" class="btn" @click="upAgentIds = agents.filter(a => String(a.os_family || '').toLowerCase() !== 'linux').map(a => a.agent_id)">全选可升级终端</button>
              <button type="button" class="btn" @click="upAgentIds = agents.filter(a => a.online && String(a.os_family || '').toLowerCase() !== 'linux').map(a => a.agent_id)">仅在线</button>
              <button type="button" class="btn primary" :disabled="upPushBusy || !upPkgId || !upAgentIds.length" @click="doPushUpgrade">
                {{ upPushBusy ? '推送中…' : `灰度推送 (${upAgentIds.length})` }}
              </button>
              <button type="button" class="btn danger-outline" :disabled="upPushBusy || !upAgentIds.length" @click="doRollbackUpgrade">
                回滚升级
              </button>
            </div>
          </article>
        </div>
        <div class="panel pad" style="margin-top:14px" v-if="upPackages.length">
          <h3>已上传包</h3>
          <table>
            <thead><tr><th>版本</th><th>SHA256</th><th>大小</th><th>时间</th><th></th></tr></thead>
            <tbody>
              <tr v-for="p in upPackages" :key="p.id">
                <td>{{ p.version }}</td>
                <td class="mono muted">{{ p.sha256 }}</td>
                <td>{{ fmtSize(p.size) }}</td>
                <td>{{ fmtTime(p.created_at) }}</td>
                <td>
                  <button type="button" class="btn-text" @click="upPkgId = p.id">选用</button>
                  <button type="button" class="btn-text" style="color:var(--danger)" @click="doDelUpgrade(p.id)">删除</button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <div class="panel pad" style="margin-top:14px" v-if="upgradeDriftRows.length">
          <h3>组件漂移（expected vs actual）</h3>
          <p class="muted sm">服务端集成期望 vs 终端 health.components；PolicyApplied / sync_rev 未收敛一并展示。</p>
          <table>
            <thead>
              <tr><th>终端</th><th>缺失</th><th>失败/降级</th><th>sync</th><th>策略</th></tr>
            </thead>
            <tbody>
              <tr v-for="row in upgradeDriftRows" :key="row.agent_id">
                <td>{{ row.hostname || short(row.agent_id) }}</td>
                <td class="mono sm">{{ (row.missing || []).join(', ') || '—' }}</td>
                <td class="mono sm">{{ [...(row.failed||[]), ...(row.degraded||[])].join(', ') || '—' }}</td>
                <td>{{ row.sync_drift ? `${row.local_sync_rev}<${row.server_sync_rev}` : 'OK' }}</td>
                <td>{{ row.policy_drift ? '未收敛' : 'OK' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <div class="panel pad" style="margin-top:14px">
          <h3>灰度状态（升级 Details / PolicyApplied）</h3>
          <p class="muted sm">对齐 Elastic cproto：state 7=UPGRADING、8=ROLLBACK；state_name 为细粒度阶段。</p>
          <table v-if="upgradeFleetRows.length">
            <thead>
              <tr>
                <th>终端</th>
                <th>版本</th>
                <th>PolicyApplied</th>
                <th>local sync / policy rev</th>
                <th>升级 Details</th>
                <th>遥测 / sync</th>
                <th>最近 upgrade 指令</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="row in upgradeFleetRows" :key="row.agent_id">
                <td>{{ row.hostname || short(row.agent_id) }} <em class="muted">{{ row.online ? '在线' : '离线' }}</em></td>
                <td class="mono">{{ row.version || '—' }}</td>
                <td>
                  <span class="pill" :class="{ on: row.policy_applied }">{{ row.policy_applied ? '已收敛' : '同步中' }}</span>
                </td>
                <td class="mono muted">{{ row.local_sync_rev }} / {{ row.local_policy_rev }}</td>
                <td class="mono sm">{{ row.upgrade_details || '—' }}</td>
                <td class="mono sm" :title="row.telemetry_hint">{{ row.telemetry_line || '—' }}</td>
                <td class="mono sm">{{ row.last_upgrade_cmd || '—' }}</td>
                <td>
                  <button type="button" class="btn-text" :disabled="!row.online || !row.upgrade_details" @click="cancelHostUpgrade(row)">取消升级</button>
                </td>
              </tr>
            </tbody>
          </table>
          <p v-else class="empty sm">暂无终端数据，请先刷新或等待 Agent 心跳。</p>
        </div>
        <div class="panel pad" style="margin-top:14px">
          <div class="panel-hd" style="display:flex;justify-content:space-between;align-items:center">
            <h3>诊断包历史</h3>
            <button type="button" class="btn sm" @click="loadDiagHistory">刷新</button>
          </div>
          <table v-if="diagHistoryItems.length">
            <thead><tr><th>终端</th><th>指令</th><th>文件</th><th>大小</th><th></th></tr></thead>
            <tbody>
              <tr v-for="d in diagHistoryItems" :key="d.agent_id + d.command_id">
                <td class="mono sm">{{ short(d.agent_id) }}</td>
                <td class="mono sm">{{ d.command_id }}</td>
                <td class="mono sm">{{ d.filename }}</td>
                <td>{{ Math.round((d.size || 0) / 1024) }} KB</td>
                <td><button type="button" class="btn-text" @click="downloadAgentDiagnostics(d.agent_id, d.command_id)">下载</button></td>
              </tr>
            </tbody>
          </table>
          <p v-else class="empty sm">暂无已落盘诊断包</p>
        </div>
      </section>

      <!-- ========== 行为序列 ========== -->
      <section v-else-if="page === 'seq'" class="page seq-page">
        <ConsolePageHeader title="行为序列规则" description="在主机时间线的时间窗口内，按顺序命中多步行为（如「Word 创建 → PowerShell 出现」），用于发现单条特征看不出的攻击链。">
          <div class="hd-right">
            <button type="button" class="btn" @click="loadSeqRules">刷新</button>
            <button type="button" class="btn primary" @click="startCreateSeq">新增序列</button>
          </div>
        </ConsolePageHeader>

        <div class="seq-explain panel pad">
          <b>什么是行为序列？</b>
          <p>
            Agent 规则是「单条快照命中」；行为序列是「多条时间线事件按顺序出现」。
            例如 180 秒内先出现办公软件进程，再出现 PowerShell，就会告警——对应钓鱼宏常见攻击链。
          </p>
        </div>

        <div class="rules-layout">
          <div class="panel fill">
            <div class="panel-hd">
              <h3>序列列表 ({{ seqRules.length }})</h3>
              <span class="meta">启用 {{ seqRules.filter(r => r.enabled).length }} 条</span>
            </div>
            <div class="table-scroll">
              <table v-if="seqRules.length">
                <thead>
                  <tr>
                    <th>启用</th>
                    <th>标题</th>
                    <th>窗口</th>
                    <th>级别</th>
                    <th>步骤</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  <tr
                    v-for="r in seqRules"
                    :key="r.id"
                    class="row-click"
                    :class="{ active: editingSeq?.id === r.id && !seqCreating }"
                    @click="startEditSeq(r)"
                  >
                    <td @click.stop>
                      <label class="switch">
                        <input type="checkbox" :checked="!!r.enabled" @change="toggleSeq(r, $event.target.checked)" />
                        <i />
                      </label>
                    </td>
                    <td>
                      <b class="strong">{{ r.title }}</b>
                      <div class="meta">{{ r.note || r.id }}</div>
                    </td>
                    <td>{{ r.window_sec }}s</td>
                    <td><span class="sev" :data-s="r.severity">{{ sevLabel(r.severity) }}</span></td>
                    <td class="muted">{{ seqStepsPreview(r) }}</td>
                    <td class="ops" @click.stop>
                      <button type="button" class="link" @click="startEditSeq(r)">编辑</button>
                      <button type="button" class="link danger" @click="removeSeq(r)">删除</button>
                    </td>
                  </tr>
                </tbody>
              </table>
              <p v-else class="empty">暂无序列规则，点击右上角新增</p>
            </div>
          </div>

          <aside class="panel pad rule-editor">
            <h3>{{ seqCreating ? '新增序列' : (editingSeq ? '编辑序列' : '序列编辑') }}</h3>
            <p v-if="!seqCreating && !editingSeq" class="hint">选中左侧编辑，或点击「新增序列」。至少配置 2 步（A→B）。</p>
            <template v-if="seqCreating || editingSeq">
              <div v-if="seqCreating" class="form-lab">
                <span>快速模板</span>
                <div class="chip-row">
                  <button
                    v-for="t in SEQ_TEMPLATES"
                    :key="t.id"
                    type="button"
                    class="chip-btn"
                    @click="applySeqTemplate(t)"
                  >{{ t.label }}</button>
                </div>
              </div>
              <label class="form-lab">
                <span>标题 *</span>
                <input v-model="seqForm.title" class="field" placeholder="例如：办公进程后出现 PowerShell" />
              </label>
              <div class="form-row2">
                <label class="form-lab">
                  <span>严重级别</span>
                  <select v-model="seqForm.severity" class="field">
                    <option value="critical">严重</option>
                    <option value="high">高危</option>
                    <option value="medium">中危</option>
                    <option value="low">低危</option>
                  </select>
                </label>
                <label class="form-lab">
                  <span>时间窗口（秒）</span>
                  <input v-model.number="seqForm.window_sec" type="number" min="10" max="3600" class="field" />
                </label>
              </div>
              <div class="form-lab">
                <span>步骤序列 *（按时间先后，至少 2 步）</span>
                <div v-for="(st, idx) in seqForm.steps" :key="idx" class="seq-step">
                  <header>
                    <b>第 {{ idx + 1 }} 步</b>
                    <button v-if="seqForm.steps.length > 2" type="button" class="link danger" @click="removeSeqStep(idx)">删除</button>
                  </header>
                  <label class="form-lab">
                    <span>事件类型包含</span>
                    <select v-model="st.etype_contains" class="field">
                      <option value="">不限</option>
                      <option value="process">process（进程）</option>
                      <option value="network">network（网络）</option>
                      <option value="file">file（文件）</option>
                      <option value="driver">driver（驱动）</option>
                      <option value="service">service（服务）</option>
                      <option value="registry">registry（注册表）</option>
                    </select>
                  </label>
                  <label class="form-lab">
                    <span>摘要包含</span>
                    <input v-model="st.summary_contains" class="field" placeholder="可选，如：临时" />
                  </label>
                  <label class="form-lab">
                    <span>进程名正则</span>
                    <input v-model="st.name_regex" class="field" placeholder="可选，如 (?i)powershell\.exe" />
                  </label>
                </div>
                <button type="button" class="btn" style="margin-top:8px" @click="addSeqStep" :disabled="seqForm.steps.length >= 6">
                  + 添加步骤
                </button>
              </div>
              <label class="form-lab">
                <span>备注</span>
                <input v-model="seqForm.note" class="field" placeholder="可选，如 ATT&CK 技术链说明" />
              </label>
              <label class="chk">
                <input type="checkbox" v-model="seqForm.enabled" />
                启用此序列
              </label>
              <p v-if="seqFormError" class="err-text">{{ seqFormError }}</p>
              <div class="row" style="margin-top:14px">
                <button type="button" class="btn primary" :disabled="seqSaving" @click="saveSeqForm">
                  {{ seqSaving ? '保存中…' : '保存' }}
                </button>
                <button type="button" class="btn" @click="cancelSeqForm">取消</button>
              </div>
            </template>
          </aside>
        </div>
      </section>

      <!-- ========== 终端分组 ========== -->
      <GroupPage v-else-if="page === 'groups'" :items="groupItems">
        <template #form>
          <div class="hunt-bar">
            <input v-model="groupName" class="search" placeholder="分组名" />
            <input v-model="groupIds" class="search grow" placeholder="agent_id，逗号分隔" />
            <button type="button" class="btn primary" @click="saveGroup">保存分组</button>
          </div>
        </template>
      </GroupPage>

      <!-- ========== 处置审计 ========== -->
      <AuditPage v-else-if="page === 'audit'" :items="auditItems" :fmt-time="fmtTime" :short="short">
        <template #refresh>
          <button type="button" class="btn" @click="loadAudit">刷新</button>
        </template>
      </AuditPage>

      <!-- ========== 配置 ========== -->
      <section v-else-if="page === 'settings'" class="page page-stack settings-page">
        <ConsolePageHeader title="平台配置" description="接入地址 · 大模型（本地/在线）· 实时规则启停">
          <div class="hd-right">
            <button type="button" class="btn sm" @click="goMenu('deploy')">部署下载</button>
            <button type="button" class="btn sm" @click="goMenu('upgrade')">灰度升级</button>
            <button type="button" class="btn sm" @click="setSection('rules')">规则管理</button>
          </div>
        </ConsolePageHeader>

        <div class="settings-stack">
          <div class="panel pad settings-addr">
            <div class="settings-addr-row">
              <label class="grow">
                <span>EDR 平台地址</span>
                <input v-model="agentServerUrl" class="field" :disabled="!isAdmin" placeholder="http://192.168.31.94:8100" />
              </label>
              <div v-if="isAdmin" class="settings-addr-acts">
                <button type="button" class="btn primary" :disabled="saving" @click="saveSettings">{{ saving ? '保存中…' : '保存' }}</button>
                <button type="button" class="btn" @click="rotateKey">轮换接入密钥</button>
              </div>
            </div>
            <p class="hint">填终端能访问到的 EDR 后台地址（勿用 127.0.0.1）。未明确配置时禁止生成安装包。轮换密钥后需重新下载安装包。</p>
          </div>

          <div class="panel pad settings-ai-panel">
            <div class="settings-ai-hd">
              <div>
                <h3 style="margin:0 0 4px;font-size:15px">模型配置</h3>
                <p class="hint sm" style="margin:0">可保存多套本地/在线模型，切换「使用」；保存后可「测试连接」确认可用性。</p>
              </div>
              <span class="pill" :class="aiModelForm.has_key || aiStatusInfo.configured ? 'ok' : 'warn'">
                {{ aiProfiles.length ? `${aiProfiles.length} 套` : (aiModelForm.has_key || aiStatusInfo.configured ? '已配置' : '未配置') }}
              </span>
            </div>

            <div v-if="aiProfiles.length" class="settings-ai-profiles">
              <button
                v-for="p in aiProfiles"
                :key="p.id"
                type="button"
                class="settings-ai-profile"
                :class="{ on: p.id === aiModelForm.id, active: p.active }"
                @click="selectAiProfile(p)"
              >
                <b>{{ p.name || p.model || '未命名' }}</b>
                <small class="mono">{{ p.provider_mode === 'local' ? '本地' : '在线' }} · {{ p.model || '—' }}</small>
                <em v-if="p.active" class="pill ok sm">使用中</em>
              </button>
              <button
                v-if="isAdmin"
                type="button"
                class="settings-ai-profile add"
                @click="startNewAiProfile"
              >+ 新增模型</button>
            </div>

            <div class="settings-ai-modes">
              <button
                type="button"
                class="chip-btn"
                :class="{ on: aiModelForm.provider_mode === 'local' }"
                :disabled="!isAdmin"
                @click="applyAiModelPreset('local')"
              >本地模型</button>
              <button
                type="button"
                class="chip-btn"
                :class="{ on: aiModelForm.provider_mode === 'online' }"
                :disabled="!isAdmin"
                @click="applyAiModelPreset('online')"
              >在线模型</button>
              <button
                v-for="p in AI_ONLINE_PRESETS"
                :key="p.id"
                type="button"
                class="chip-btn ghost"
                :disabled="!isAdmin || aiModelForm.provider_mode !== 'online'"
                @click="applyAiOnlineVendor(p)"
              >{{ p.label }}</button>
            </div>
            <div class="settings-ai-grid">
              <label>
                <span>显示名称</span>
                <input
                  v-model="aiModelForm.name"
                  class="field"
                  :disabled="!isAdmin"
                  :placeholder="aiModelForm.provider_mode === 'local' ? '如：内网 Qwen' : '如：DeepSeek 生产'"
                />
              </label>
              <label>
                <span>超时（秒）</span>
                <input v-model.number="aiModelForm.timeout" class="field" type="number" min="30" max="600" :disabled="!isAdmin" />
              </label>
              <label>
                <span>Base URL</span>
                <input
                  v-model="aiModelForm.base_url"
                  class="field mono"
                  :disabled="!isAdmin"
                  :placeholder="aiModelForm.provider_mode === 'local' ? 'http://192.168.x.x:8085/v1' : 'https://api.openai.com/v1'"
                />
              </label>
              <label>
                <span>模型名</span>
                <input
                  v-model="aiModelForm.model"
                  class="field mono"
                  :disabled="!isAdmin"
                  :placeholder="aiModelForm.provider_mode === 'local' ? 'qwen3… / llama…' : 'gpt-4o-mini / deepseek-chat'"
                />
              </label>
              <label class="span-2">
                <span>API Key {{ aiModelForm.has_key ? `（当前 ${aiModelForm.api_key_masked || '已保存'}）` : '' }}</span>
                <input
                  v-model="aiModelForm.api_key"
                  class="field mono"
                  type="password"
                  autocomplete="new-password"
                  :disabled="!isAdmin"
                  :placeholder="aiModelForm.has_key ? '留空则保持原密钥' : (aiModelForm.provider_mode === 'local' ? '本地网关可随意填写' : 'sk-…')"
                />
              </label>
            </div>
            <div v-if="isAdmin" class="settings-ai-acts">
              <button type="button" class="btn primary" :disabled="aiModelSaving || aiModelTesting" @click="saveAiModelConfig">
                {{ aiModelSaving ? '保存中…' : (aiModelForm.is_new ? '新增并启用' : '保存') }}
              </button>
              <button
                v-if="aiModelForm.id && !aiModelForm.is_new && !aiModelForm.active"
                type="button"
                class="btn sm"
                :disabled="aiModelSaving || aiModelTesting"
                @click="activateAiModelProfile(aiModelForm.id)"
              >设为使用</button>
              <button type="button" class="btn sm" :disabled="aiModelSaving || aiModelTesting" @click="testAiModelConfig">
                {{ aiModelTesting ? '测试中…' : '测试连接' }}
              </button>
              <button
                v-if="aiModelForm.id && !aiModelForm.is_new && aiProfiles.length > 1"
                type="button"
                class="btn sm danger-ghost"
                :disabled="aiModelSaving || aiModelTesting"
                @click="deleteAiModelProfile(aiModelForm.id)"
              >删除</button>
              <button type="button" class="btn sm" :disabled="aiModelSaving || aiModelTesting" @click="loadAiModelConfig">刷新</button>
              <span v-if="aiModelTestMsg" class="muted sm" :class="{ ok: aiModelTestOk, err: aiModelTestOk === false }">{{ aiModelTestMsg }}</span>
              <span v-else class="muted sm">密钥加密存储；测试会向模型发一条极短请求。</span>
            </div>
            <p v-else class="hint sm">仅管理员可修改模型配置。</p>
          </div>

          <details v-if="isAdmin" class="panel pad ui-fold settings-fold">
            <summary class="ui-fold-sum"><span class="fold-caret" aria-hidden="true" /><span>运维</span><em class="ui-fold-note">高级</em></summary>
            <label class="chk">
              <input type="checkbox" :checked="autoEnrichOnLoad" @change="setAutoEnrichOnLoad($event.target.checked)" />
              刷新威胁列表时自动 enrich 详情（最多 120 条，仅管理员）
            </label>
            <p class="hint sm">补全历史告警命令行/PTM 链；大库时可能增加 SQLite 写入，按需开启。</p>
          </details>

          <div class="panel settings-rules-panel">
            <div class="panel-hd">
              <div>
                <h3>实时匹配规则</h3>
                <span class="meta">
                  {{ ruleStats?.source || 'Agent 独立规则库' }}
                  · {{ (ruleStatsItems.length || ruleStats?.count || 0) }} 条
                  · 启用 {{ ruleStatsItems.filter(r => r.enabled !== false).length || ruleStats?.enabled || 0 }}
                </span>
              </div>
              <div class="chip-row">
                <button type="button" class="chip-btn" :class="{ on: settingsRulesFilter === 'all' }" @click="settingsRulesFilter = 'all'">全部</button>
                <button type="button" class="chip-btn" :class="{ on: settingsRulesFilter === 'sensor' }" @click="settingsRulesFilter = 'sensor'">内置传感器</button>
                <button type="button" class="chip-btn" :class="{ on: settingsRulesFilter === 'windows' }" @click="settingsRulesFilter = 'windows'">Windows 规则</button>
                <button type="button" class="chip-btn" :class="{ on: settingsRulesFilter === 'linux' }" @click="settingsRulesFilter = 'linux'">Linux 规则</button>
                <button type="button" class="chip-btn" @click="loadSettings(); loadRules()">刷新</button>
              </div>
            </div>
            <div class="table-scroll settings-rules-table">
              <table>
                <thead>
                  <tr>
                    <th>启用</th>
                    <th>标题</th>
                    <th>来源</th>
                    <th>级别</th>
                    <th>类型 / 关键字</th>
                    <th>说明</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="r in filteredSettingsRules" :key="r.id">
                    <td>
                      <label class="switch">
                        <input type="checkbox" :checked="r.enabled !== false" @change="toggleRule(r, $event.target.checked)" />
                        <i />
                      </label>
                    </td>
                    <td>
                      <b class="strong">{{ r.title }}</b>
                      <div class="meta">{{ r.id }}</div>
                    </td>
                    <td>
                      <span class="pill" :class="{ on: r.builtin || r.source === 'sensor' }">
                        {{ (r.builtin || r.source === 'sensor') ? '内置传感器' : (isLinuxRule(r) ? 'Linux 规则' : 'Windows 规则') }}
                      </span>
                    </td>
                    <td><span class="sev" :data-s="r.severity">{{ sevLabel(r.severity) }}</span></td>
                    <td class="muted">
                      <template v-if="r.builtin || r.source === 'sensor'">
                        {{ r.etype || '—' }}
                        <span v-if="r.summary_contains"> · {{ r.summary_contains }}</span>
                      </template>
                      <template v-else>
                        {{ (r.modules || []).map(modLabel).join('、') || '—' }}
                        <span v-if="(r.patterns || []).length"> · {{ (r.patterns || []).length }} 特征</span>
                      </template>
                    </td>
                    <td class="muted" :title="r.note">{{ r.note || '—' }}</td>
                  </tr>
                </tbody>
              </table>
              <p v-if="!filteredSettingsRules.length" class="empty settings-rules-empty">暂无规则数据，请点右上角「刷新」或前往规则管理</p>
            </div>
          </div>
        </div>
      </section>

      <!-- ========== 账号管理 ========== -->
      <AccountsPage v-else-if="page === 'accounts'" :items="edrUsers" :self-id="user?.id" :fmt-epoch="fmtEpoch">
        <template #header-actions>
          <div class="hd-right">
            <button type="button" class="btn primary" @click="openUserForm()">新建账号</button>
          </div>
        </template>
        <template #role="{ account: u }">
                  <select class="field sm" :value="u.role" :disabled="u.id === user?.id" @change="changeUserRole(u, $event.target.value)">
                    <option v-for="(lb, k) in roleLabels" :key="k" :value="k">{{ lb }}</option>
                  </select>
        </template>
        <template #actions="{ account: u }">
                  <template v-if="u.id !== user?.id">
                    <button type="button" class="btn-text" @click="toggleUserEnabled(u)">{{ u.enabled ? '禁用' : '启用' }}</button>
                    <button type="button" class="btn-text" @click="openResetPw(u)">重置密码</button>
                    <button type="button" class="btn-text" style="color:var(--danger)" @click="removeUser(u)">删除</button>
                  </template>
                  <button v-else type="button" class="btn-text" @click="openPwDialog">修改密码</button>
        </template>
      </AccountsPage>

      <!-- ========== 通知渠道 ========== -->
      <NotificationPage v-else-if="page === 'notify'" :result="notifyTestResult">
        <template #form>
          <label class="chk"><input type="checkbox" v-model="notifyForm.enabled" /> 启用通知</label>
          <label>
            <span>最低级别</span>
            <select v-model="notifyForm.min_severity" class="field">
              <option value="medium">中及以上</option>
              <option value="high">高及以上</option>
              <option value="critical">仅严重</option>
            </select>
          </label>
          <label>
            <span>通用 Webhook（POST JSON）</span>
            <input v-model="notifyForm.webhook_url" class="field" placeholder="https://example.com/edr-hook" />
          </label>
          <label>
            <span>飞书机器人 Webhook</span>
            <input v-model="notifyForm.feishu_webhook" class="field" placeholder="https://open.feishu.cn/open-apis/bot/v2/hook/..." />
          </label>
          <label>
            <span>钉钉机器人 Webhook</span>
            <input v-model="notifyForm.dingtalk_webhook" class="field" placeholder="https://oapi.dingtalk.com/robot/send?access_token=..." />
          </label>
          <label>
            <span>钉钉加签密钥（可选）</span>
            <input v-model="notifyForm.dingtalk_secret" class="field" type="password" placeholder="SEC..." />
          </label>
          <div class="row">
            <button type="button" class="btn primary" :disabled="saving" @click="saveNotify">保存</button>
            <button type="button" class="btn" @click="doTestNotify">发送测试消息</button>
          </div>
        </template>
      </NotificationPage>

      <!-- ========== 存储与保留 ========== -->
      <StoragePage v-else-if="page === 'storage'" :info="storeInfo" :hits="storeHits" :fmt-num="fmtNum" :fmt-time="fmtTime" :short="short">
        <template #refresh>
          <button type="button" class="btn" @click="loadStorage">刷新</button>
        </template>
        <template #retention-actions>
          <button type="button" class="btn danger-outline" @click="doPurge">立即按保留期清理</button>
        </template>
        <template #search>
          <div class="hunt-bar">
            <input v-model="storeQ" class="search grow" placeholder="关键字：进程名 / IP / 路径…" @keyup.enter="doStoreSearch" />
            <button type="button" class="btn primary" @click="doStoreSearch">检索</button>
          </div>
        </template>
      </StoragePage>

      <!-- ========== EDR 策略 ========== -->
      <section v-else-if="page === 'policy'" class="page page-stack policy-page">
        <ConsolePageHeader title="EDR 策略" :description="`热更新采集周期、处置开关、时间线；白名单降低误报（rev ${policyRev}）`">
          <button type="button" class="btn primary" :disabled="saving" @click="savePolicy">保存策略</button>
        </ConsolePageHeader>
        <div class="policy-stack">
          <details class="panel pad settings ui-fold policy-fold" open>
            <summary class="ui-fold-sum"><span class="fold-caret" aria-hidden="true" /><span>响应与防护</span><em class="ui-fold-note">处置开关 · 自保护 · FIM</em></summary>
            <div class="policy-fold-body">
              <label class="chk"><input type="checkbox" v-model="policyForm.response_enabled" /> 允许远程处置（威胁页：隔离/杀进程/隔离文件）</label>
              <label class="chk"><input type="checkbox" v-model="policyForm.self_protect" /> 自保护（忽略普通 net stop + 收紧状态目录）</label>
              <label class="chk"><input type="checkbox" v-model="policyForm.fim_enabled" /> 文件完整性监控（hosts / 计划任务 / 启动目录 / System32 / 驱动 / 公共目录）</label>
              <label v-if="policyForm.fim_enabled">
                <span>FIM 自定义目录（每行一个，末尾加 <code>|r</code> 表示递归）</span>
                <textarea v-model="policyForm.fim_paths_text" class="field" rows="3" placeholder="D:\app\bin&#10;D:\web\wwwroot|r" />
              </label>
            </div>
          </details>

          <details class="panel pad settings ui-fold policy-fold">
            <summary class="ui-fold-sum"><span class="fold-caret" aria-hidden="true" /><span>时间线与传感器</span><em class="ui-fold-note">进程 / 文件 / 网络 · Winlog · 日志 tail</em></summary>
            <div class="policy-fold-body">
              <label class="chk"><input type="checkbox" v-model="policyForm.timeline_process" /> 上报进程时间线</label>
              <label class="chk"><input type="checkbox" v-model="policyForm.timeline_file" /> 上报文件时间线</label>
              <label class="chk"><input type="checkbox" v-model="policyForm.timeline_network" /> 上报网络外联时间线</label>
              <label>
                <span>定向日志 tail（<code>log_tail_paths</code>）</span>
                <textarea v-model="policyForm.log_tail_paths_text" class="field mono" rows="2" placeholder="C:\ProgramData\YourApp\app.log" />
                <p class="hint sm">每行一个<strong>文件</strong>绝对路径，最多 20 条；写入时间线 <code>log_tail_line</code>。</p>
              </label>
              <label>
                <span>Winlog 通道模式</span>
                <select v-model="policyForm.winevent_channel_mode" class="field">
                  <option value="all">全部通道</option>
                  <option value="critical">critical 默认集</option>
                  <option value="high_sens">高敏（critical + BITS/AppLocker/…）</option>
                  <option value="custom">自定义列表</option>
                </select>
              </label>
              <label v-if="policyForm.winevent_channel_mode === 'custom' || policyForm.winevent_channel_mode === 'critical' || policyForm.winevent_channel_mode === 'high_sens'">
                <span>Winlog 通道 ID（每行一个；critical/high_sens 下为追加）</span>
                <textarea v-model="policyForm.winevent_channels_text" class="field mono" rows="2" placeholder="firewall&#10;bits&#10;applocker" />
              </label>
            </div>
          </details>

          <details class="panel pad settings ui-fold policy-fold">
            <summary class="ui-fold-sum"><span class="fold-caret" aria-hidden="true" /><span>周期与保留</span><em class="ui-fold-note">心跳 · 采集间隔 · 留存 · MySQL</em></summary>
            <div class="policy-fold-body policy-grid-2">
              <label>
                <span>心跳间隔（秒）</span>
                <input v-model.number="policyForm.heartbeat_sec" type="number" min="3" max="120" class="field" />
              </label>
              <label>
                <span>进程采集周期（秒）</span>
                <input v-model.number="policyForm.intervals_sec.process" type="number" min="3" max="300" class="field" />
              </label>
              <label>
                <span>网络采集周期（秒）</span>
                <input v-model.number="policyForm.intervals_sec.network" type="number" min="3" max="300" class="field" />
              </label>
              <label>
                <span>文件采集周期（秒）</span>
                <input v-model.number="policyForm.intervals_sec.file" type="number" min="5" max="600" class="field" />
              </label>
              <label>
                <span>时间线保留（天）</span>
                <input v-model.number="policyForm.timeline_retain_days" type="number" min="1" max="365" class="field" />
              </label>
              <label>
                <span>已关闭事件保留（天）</span>
                <input v-model.number="policyForm.events_retain_days" type="number" min="7" max="730" class="field" />
              </label>
              <label class="chk policy-span-2"><input type="checkbox" v-model="policyForm.mysql_dual_write" /> MySQL 双写（历史检索层）</label>
            </div>
          </details>

          <details class="panel pad settings ui-fold policy-fold">
            <summary class="ui-fold-sum"><span class="fold-caret" aria-hidden="true" /><span>告警加白</span><em class="ui-fold-note">{{ whitelist.length }} 条</em></summary>
            <div class="policy-fold-body">
              <p class="muted" style="margin:0 0 10px;font-size:12px">
                命中的告警不再产生。值支持 * 通配；路径、注册表键以 \ 结尾表示整个目录 / 子键。也可在威胁事件里点「加白」。
              </p>
              <div class="hunt-bar">
                <select v-model="wlKind" class="search sev-filter">
                  <option v-for="(lb, k) in ALLOW_KIND_LABELS" :key="k" :value="k">{{ lb }}</option>
                </select>
                <input v-model="wlValue" class="search grow" placeholder="匹配值，如 C:\Tools\*.exe" />
                <input v-model="wlRule" class="search" style="max-width:200px" placeholder="限定告警标题（可选，支持 *）" />
                <input v-model="wlNote" class="search" style="max-width:160px" placeholder="备注" />
                <button type="button" class="btn" @click="addWl">添加</button>
              </div>
              <table v-if="whitelist.length" style="margin-top:12px">
                <thead><tr><th>类型</th><th>值</th><th>限定告警</th><th>范围</th><th>命中</th><th>最近命中</th><th>备注</th><th>状态</th><th></th></tr></thead>
                <tbody>
                  <tr v-for="w in whitelist" :key="w.id" :class="{ 'wl-off': !w.enabled }">
                    <td>{{ ALLOW_KIND_LABELS[w.kind] || w.kind }}</td>
                    <td class="mono wl-val" :title="w.value">{{ w.value }}</td>
                    <td class="wl-val" :title="w.rule">{{ w.rule || '全部' }}</td>
                    <td>{{ w.agent_id ? agentLabel(w.agent_id) : '全部终端' }}</td>
                    <td>{{ w.hits || 0 }}</td>
                    <td>{{ w.last_hit_at ? fmtTime(w.last_hit_at) : '—' }}</td>
                    <td>{{ w.note || '—' }}</td>
                    <td>
                      <button type="button" class="btn-text" @click="toggleWl(w)">{{ w.enabled ? '启用中' : '已停用' }}</button>
                    </td>
                    <td><button type="button" class="btn-text" style="color:var(--danger)" @click="delWl(w.id)">删除</button></td>
                  </tr>
                </tbody>
              </table>
              <p v-else class="empty sm">暂无加白条目</p>
            </div>
          </details>

          <details class="panel pad settings ui-fold policy-fold" open>
            <summary class="ui-fold-sum"><span class="fold-caret" aria-hidden="true" /><span>下发状态与历史</span><em class="ui-fold-note">rev {{ policyRollout?.rev ?? policyRev }}</em></summary>
            <div class="policy-fold-body">
              <p class="muted" style="margin:0 0 10px;font-size:12px">终端先整体校验再生效；最短试用 20 秒且至少 3 次成功心跳后记为 LKG。试用期资源超限或反复重启会自动回滚。</p>
              <div v-if="policyRollout" class="health-chips">
                <span class="hchip">已生效 {{ policyRollout.summary.applied }}</span>
                <span class="hchip">试用中 {{ policyRollout.summary.probation }}</span>
                <span class="hchip">待生效 {{ policyRollout.summary.pending }}</span>
                <span class="hchip" :class="{ warn: policyRollout.summary.rejected }">已拒绝 {{ policyRollout.summary.rejected }}</span>
                <span class="hchip" :class="{ warn: policyRollout.summary.rolled_back }">已回滚 {{ policyRollout.summary.rolled_back }}</span>
                <span class="hchip">旧版不回报 {{ policyRollout.summary.legacy }}</span>
              </div>
              <table v-if="policyRollout?.problems?.length" style="margin-top:10px">
                <thead><tr><th>主机</th><th>状态</th><th>当前生效</th><th>原因</th></tr></thead>
                <tbody>
                  <tr v-for="p in policyRollout.problems" :key="p.agent_id">
                    <td>{{ p.hostname || short(p.agent_id) }}</td>
                    <td>{{ POLICY_STATUS_LABELS[p.status] || p.status }}</td>
                    <td>rev {{ p.applied_rev || '默认' }}</td>
                    <td class="muted">{{ p.error || '—' }}</td>
                  </tr>
                </tbody>
              </table>
              <h3 style="margin:16px 0 8px;font-size:14px">版本历史</h3>
              <table v-if="policyHistory.length">
                <thead><tr><th>rev</th><th>时间</th><th>操作人</th><th>说明</th><th></th></tr></thead>
                <tbody>
                  <tr v-for="h in policyHistory" :key="h.rev">
                    <td class="mono">{{ h.rev }}<em v-if="h.rev === policyRev" class="pill on" style="margin-left:4px">当前</em></td>
                    <td class="muted">{{ fmtTime(h.created_at) }}</td>
                    <td>{{ h.actor || '—' }}</td>
                    <td class="muted">{{ h.note || '—' }}</td>
                    <td>
                      <button v-if="isAdmin && h.rev !== policyRev" type="button" class="btn-text" @click="doPolicyRollback(h.rev)">回滚到此版本</button>
                    </td>
                  </tr>
                </tbody>
              </table>
              <p v-else class="empty sm">暂无历史版本</p>
            </div>
          </details>
        </div>
      </section>

      <!-- 兜底：任何未命中分支的 page 都不再白屏（旧缓存 / 未知页面） -->
      <ConsoleExceptionPage
        v-else
        :code="404"
        @home="goMenu('overview')"
        @back="goMenu('overview')"
      />
    </div>

    <!-- 告警加白 -->
    <div v-if="allowDlg" class="dlg-mask" @click.self="allowDlg = null">
      <form class="dlg allow-dlg" @submit.prevent="submitAllow">
        <h3>加白：以后不再对它告警</h3>
        <p class="allow-src">{{ allowDlg.title }}</p>
        <p v-if="allowDlg.loading" class="hint">读取告警对象…</p>
        <template v-else>
          <div class="allow-sec-row">
            <span class="allow-sec">按什么加白</span>
            <button type="button" class="btn sm" @click.prevent="allowPickAll">全选</button>
            <button type="button" class="btn sm" @click.prevent="allowPickClear">清空</button>
          </div>
          <p class="hint sm">可多选；确认后将创建多条加白规则（每条维度一条）</p>
          <div class="allow-opts">
            <label v-for="(c, i) in allowDlg.items" :key="i" class="allow-opt" :class="{ on: allowDlg.picks.includes(i) }">
              <input type="checkbox" :checked="allowDlg.picks.includes(i)" @change="toggleAllowPick(i)" />
              <span class="allow-k">{{ c.label }}</span>
              <code :title="c.value">{{ c.value }}</code>
            </label>
          </div>
          <label v-if="allowDlg.picks.length <= 1">
            <span>匹配值 <em class="allow-tip">可改；支持 * 通配，路径/注册表以 \ 结尾表示整个目录</em></span>
            <input v-model="allowDlg.value" class="field mono" />
          </label>
          <p v-else class="hint sm">已选 {{ allowDlg.picks.length }} 条，将分别使用各自候选值加白（取消不需要的勾选项即可）</p>
          <label v-if="allowDlg.rulePrefix && allowDlgHasNonTitlePick" class="chk">
            <input type="checkbox" v-model="allowDlg.limitRule" />
            仅对「{{ allowDlg.rulePrefix }}」这类告警生效（推荐，避免放过该对象的其他可疑行为）
          </label>
          <label>
            <span>生效范围</span>
            <select v-model="allowDlg.scope" class="field">
              <option value="host">仅此终端（{{ allowDlg.hostname || short(allowDlg.agentId) }}）</option>
              <option value="all">全部终端</option>
            </select>
          </label>
          <label><span>备注</span><input v-model="allowDlg.note" class="field" placeholder="如：运维巡检脚本，已确认正常" /></label>
          <label class="chk"><input type="checkbox" v-model="allowDlg.applyExisting" /> 同时把已有的同类未处置告警标为「无需处置」</label>
          <p v-if="allowDlg.rulePrefix && /注册表|FIM|持久化/.test(allowDlg.title || '')" class="hint sm warn-hint">
            注册表/FIM 类告警：每条标题往往只对应一个子项（如 sysdiag、SecurityHealth）。若只加白单条注册表键，其它子项仍会告警；建议勾选「同类告警（标题通配）」或「整类监控标签 FIM扩展\」。
          </p>
          <p v-if="allowDlg.kind === 'title' && /^\*|\*$/.test(allowDlg.value) && allowDlg.scope === 'all'" class="hint warn-hint">
            按标题通配且对全部终端生效，范围较大，请确认。
          </p>
        </template>
        <p v-if="allowDlg.err" class="dlg-err">{{ allowDlg.err }}</p>
        <div class="dlg-ops">
          <button type="button" class="btn" @click="allowDlg = null">取消</button>
          <button type="submit" class="btn primary" :disabled="allowDlg.busy || allowDlg.loading || !allowSubmitReady">
            {{ allowDlg.busy ? '提交中…' : (allowDlg.picks.length > 1 ? `确认加白 (${allowDlg.picks.length})` : '确认加白') }}
          </button>
        </div>
      </form>
    </div>

    <!-- 账号相关弹窗：修改本人密码 / 新建账号 / 重置他人密码 -->
    <div v-if="dlg" class="dlg-mask" @click.self="dlg = ''">
      <form class="dlg" @submit.prevent="submitDlg">
        <h3>{{ dlgTitle }}</h3>
        <template v-if="dlg === 'pw'">
          <label><span>当前密码</span><input v-model="dlgForm.current" type="password" class="field" autocomplete="current-password" /></label>
          <label><span>新密码</span><input v-model="dlgForm.password" type="password" class="field" autocomplete="new-password" placeholder="至少 8 位，含字母 / 数字 / 符号中两类" /></label>
          <label><span>确认新密码</span><input v-model="dlgForm.password2" type="password" class="field" autocomplete="new-password" /></label>
          <p class="hint">修改后，你在其他浏览器上的登录会被强制下线。</p>
        </template>
        <template v-else-if="dlg === 'create'">
          <label><span>用户名</span><input v-model.trim="dlgForm.username" class="field" placeholder="字母、数字或 _ . - @" /></label>
          <label><span>显示名（可选）</span><input v-model.trim="dlgForm.display_name" class="field" /></label>
          <label>
            <span>角色</span>
            <select v-model="dlgForm.role" class="field">
              <option v-for="(lb, k) in roleLabels" :key="k" :value="k">{{ lb }}</option>
            </select>
          </label>
          <label><span>初始密码</span><input v-model="dlgForm.password" type="password" class="field" autocomplete="new-password" placeholder="至少 8 位，含字母 / 数字 / 符号中两类" /></label>
          <p class="hint">对方首次登录时需要自行修改密码。</p>
        </template>
        <template v-else-if="dlg === 'reset'">
          <p class="hint">为 <b>{{ dlgForm.target?.username }}</b> 设置临时密码，对方登录后需立即修改；其现有登录会被下线。</p>
          <label><span>临时密码</span><input v-model="dlgForm.password" type="password" class="field" autocomplete="new-password" /></label>
        </template>
        <p v-if="dlgError" class="dlg-err">{{ dlgError }}</p>
        <div class="dlg-ops">
          <button type="button" class="btn" @click="dlg = ''">取消</button>
          <button type="submit" class="btn primary" :disabled="dlgBusy">{{ dlgBusy ? '提交中…' : '确定' }}</button>
        </div>
      </form>
    </div>
  </div>
</template>

<script setup>
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import { paginateSnapshotRows } from './sectionPagination.js'
import { NAV_STORE_KEY, NAV_SECTIONS, encodeNavState, decodeNavState, sectionTitleFor, visibleMenuGroups, defaultPageForSection, railItems } from './consoleNavigation.js'
import { canRespondRole, ROLE_LABELS } from './roleAccess.js'
import { useNavigationMenu } from './composables/useNavigationMenu.js'
import { useConsoleChrome } from './composables/useConsoleChrome.js'
import { useWorkspaceTabs } from './composables/useWorkspaceTabs.js'
import { breadcrumbsFor } from './consolePageCatalog.js'
import ConsoleWorkbenchBar from './ConsoleWorkbenchBar.vue'
import ConsoleThemeDrawer from './ConsoleThemeDrawer.vue'
import ConsoleWatermark from './ConsoleWatermark.vue'
import ConsoleExceptionPage from './ConsoleExceptionPage.vue'
import ConsoleGlobalSearch from './ConsoleGlobalSearch.vue'
import { useOverviewDisplay } from './composables/useOverviewDisplay.js'
import { useErrorToast } from './composables/useErrorToast.js'
import { LABELS, COL_LABELS, modLabel, colLabel, statusLabel, sevLabel, short, shortPath, shortHash, cell, fmtTime, fmtEpoch, fmtNum, fmtSize } from './consoleDisplay.js'
import HostDetailHeader from './HostDetailHeader.vue'
import HostDetailPage from './HostDetailPage.vue'
import HostProcessDetails from './HostProcessDetails.vue'
import HostInventoryNav from './HostInventoryNav.vue'
import HostSnapshotList from './HostSnapshotList.vue'
import HostSnapshotDetail from './HostSnapshotDetail.vue'
import HostSnapshotSummary from './HostSnapshotSummary.vue'
import OverviewPage from './OverviewPage.vue'
import ReleaseMetadata from './ReleaseMetadata.vue'
import { deferredConsolePage } from './deferredConsolePage.js'
import LiveConnectionBadge from './LiveConnectionBadge.vue'
import ConsolePageHeader from './ConsolePageHeader.vue'
import ConsoleListPager from './ConsoleListPager.vue'
import ConsoleNavigationShell from './ConsoleNavigationShell.vue'
import ConsoleToastStack from './ConsoleToastStack.vue'
import SampleInboxPanel from './SampleInboxPanel.vue'
import { useNotifyCenter } from './composables/useNotifyCenter.js'
import AttckSummaryCards from './AttckSummaryCards.vue'
import AttckOverviewBoard from './AttckOverviewBoard.vue'
import { latestRequest } from './latestRequest.js'
import {
  agentProtocol, agentRuleStats, addIoc, detectIoc, addWhitelist, attackStory, attckBoard,
  bulkAgentRulesEnabled, bulkElasticEvmEnabled, getElasticDetectionRuleDetail,
  createAgentCommand, createAgentRule,
  deleteAgent, deleteAgentRule, deleteEvent, deleteIoc, deleteUpgradePackage, deleteWhitelist,
  eventAllowCandidates, setWhitelistEnabled, deleteEventsBulk,
  downloadInstallPackage, downloadLinuxInstallPackage, getAgentRelease, buildAgentRelease, getAgentSyncManifest, bumpAgentSync,
  getAgentIntegrations, saveAgentIntegrations, getMemoryYaraRules, saveMemoryYaraControls,
  getLogRulesPack, saveLogRulesControls,
  getAgentCredentials, setSharedKeyPolicy, revokeAgent, getProcessEntity, huntDns,
  getPolicyHistory, getPolicyRollout, rollbackPolicy,
  getAgentPolicy, getAgentTags, getEvent, enrichEventDetail, getNotifyConfig, getSnapshot, huntAgents, importIoc, iocLibStatus, iocLibPreview, lookupIocLib,
  listProcessEntities,
  investigateLogDetail, investigateLogs, threatProcessTree,
  setNotifyConfig, storePurge, storeSearch, storeStats, testNotify,
  listAgentAudit, listAgentCommands, listAllAgentCommands, listAgentGroups, listAgents, listEvents, listIoc,
  listSeqRules, listTimeline, listUpgradePackages, listWhitelist, patchAgentRule, pushUpgradePackage,
  getEdrOverview, enrichEventDetails, getFleetDrift, downloadAgentDiagnostics, downloadAgentSample, listAgentDiagnostics, getRelatedEvents,
  setAgentPolicy, setAgentTags,
  subscribeAgentStream, updateAgentRule, uploadUpgradePackage, upsertAgentGroup, upsertSeqRule, deleteSeqRule,
  edrChangePassword, edrCreateUser, edrDeleteUser, edrGetSettings, edrListUsers, edrResetPassword,
  edrSaveSettings, edrUpdateUser, rotateEnrollKey,
  aiStatus, aiSaveConfig, aiActivateProfile, aiDeleteProfile, aiTestConfig, aiListSkills, aiListHosts, aiAnalyzeHost,
} from './api'
import { useHunt } from './composables/useHunt.js'
import { useThreatCases } from './composables/useThreatCases.js'
import { useResponseOps } from './composables/useResponseOps.js'
import PlatformExtras from './PlatformExtras.vue'
import { graphParentChain } from './graphParentChain.js'
import { filterAgentRules, filterSettingsRules, groupAgentRules, isAbfileRule, isAbprocRule, isAbnetRule, isSpecialTabRule, isElasticRule, isLinuxRule, rulesFilterCountsOf, ruleBulkTargets } from './agentRulesHelpers.js'
import {
  healthChips as fleetHealthChips,
  captureStatusOf as fleetCaptureStatusOf,
  hostSensorsPanel as fleetHostSensorsPanel,
  captureCaptureHint as fleetCaptureCaptureHint,
  hostQuickStats as fleetHostQuickStats,
} from './agentFleetHealth.js'

const HostsPage = deferredConsolePage(() => import('./HostsPage.vue'))
const StoragePage = deferredConsolePage(() => import('./StoragePage.vue'))
const AuditPage = deferredConsolePage(() => import('./AuditPage.vue'))
const GroupPage = deferredConsolePage(() => import('./GroupPage.vue'))
const NotificationPage = deferredConsolePage(() => import('./NotificationPage.vue'))
const AccountsPage = deferredConsolePage(() => import('./AccountsPage.vue'))

const props = defineProps({ user: { type: Object, default: null } })
const emit = defineEmits(['logout', 'user-updated'])
const isAdmin = computed(() => props.user?.role === 'admin')
const canRespond = computed(() => canRespondRole(props.user?.role))
const userInitial = computed(() => String(props.user?.display_name || props.user?.username || '?').slice(0, 1).toUpperCase())
const userMenuOpen = ref(false)

const HOST_TAB_GROUPS = [
  { id: 'runtime', label: '运行态', mods: ['process', 'network', 'service', 'task', 'startup', 'file'] },
  { id: 'inventory', label: '资产清单', mods: ['software', 'hotfix', 'driver', 'listen', 'netif', 'groups', 'firewall', 'shares', 'certs', 'usb', 'user', 'sysinfo'] },
]
const FILE_EXT_OPTIONS = [
  'exe', 'dll', 'sys', 'scr', 'bat', 'cmd', 'ps1', 'vbs', 'js', 'msi', 'jar',
  'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'hta', 'lnk',
]
const RULE_TEMPLATES = [
  {
    id: 'ps-enc',
    label: 'PS 编码执行',
    title: 'PowerShell 编码执行',
    severity: 'high',
    modules: ['process', 'task', 'startup'],
    fieldsText: 'command_line,command,path',
    patternsText: '-enc \n-encodedcommand\nfrombase64string',
    fileExts: ['exe', 'ps1'],
    match: 'substring',
    note: '命令行含编码执行特征',
  },
  {
    id: 'temp-exe',
    label: '临时目录 EXE',
    title: '临时目录可执行文件',
    severity: 'high',
    modules: ['process', 'service', 'startup', 'file'],
    fieldsText: 'path,command,command_line,name',
    patternsText: '\\temp\\\n\\tmp\\\n\\appdata\\local\\temp\\',
    fileExts: ['exe', 'dll', 'scr', 'bat', 'cmd', 'ps1'],
    match: 'substring',
    note: '路径落在临时目录且为可执行类文件',
  },
  {
    id: 'office-macro',
    label: 'Office 宏链',
    title: 'Office 衍生脚本解释器',
    severity: 'high',
    modules: ['process'],
    fieldsText: 'parent_name,name,command_line,path',
    patternsText: 'winword.exe\nexcel.exe\npowerpnt.exe',
    fileExts: ['exe'],
    match: 'substring',
    note: '结合父进程研判；建议配合行为序列',
  },
  {
    id: 'lolbin',
    label: 'LOLBin 下载',
    title: '可疑下载器 / LOLBin',
    severity: 'high',
    modules: ['process', 'task', 'startup'],
    fieldsText: 'name,command_line,command,path',
    patternsText: 'certutil\nbitsadmin\ninvoke-webrequest\niwr \nwget \ncurl ',
    fileExts: ['exe', 'bat', 'cmd', 'ps1'],
    match: 'substring',
    note: '',
  },
  {
    id: 'script-file',
    label: '脚本落地',
    title: '可疑脚本文件',
    severity: 'medium',
    modules: ['file'],
    fieldsText: 'name,path,directory,ext',
    patternsText: '\\users\\\n\\appdata\\\n\\temp\\',
    fileExts: ['ps1', 'vbs', 'js', 'bat', 'cmd', 'hta'],
    match: 'substring',
    note: '用户目录下的脚本类文件',
  },
  {
    id: 'unsigned',
    label: '未签名文件',
    title: '未签名可执行文件',
    severity: 'medium',
    modules: ['process', 'file', 'startup'],
    fieldsText: 'path,name,signed',
    patternsText: '',
    fileExts: ['exe', 'dll', 'sys', 'scr'],
    signedFilter: 'unsigned',
    match: 'substring',
    note: '签名非 Valid',
  },
  {
    id: 'root-drop',
    label: '根目录投放',
    title: '磁盘根目录投放可执行文件',
    severity: 'high',
    modules: ['file', 'process'],
    fieldsText: 'path',
    patternsText: '^[A-Za-z]:\\\\[^\\\\]+\\.(exe|dll|bat|cmd|ps1|scr)$',
    fileExts: ['exe', 'dll', 'bat', 'cmd', 'ps1', 'scr'],
    match: 'regex',
    note: '如 C:\\evil.exe',
  },
  {
    id: 'dir-unsigned-drop',
    label: '目录新建未签名',
    title: '指定目录新建未签名文件',
    severity: 'high',
    modules: ['file'],
    fieldsText: 'path,name,signed',
    patternsText: '*',
    fileExts: ['exe', 'dll', 'sys', 'scr'],
    signedFilter: 'unsigned',
    pathPrefixes: ['D:\\Tools\\'],
    match: 'substring',
    note: '路径前缀改成要监控的目录；保存后 Agent 自动对该目录挂 FIM 实时监控（盘符根只监控一层）',
  },
]
const SEQ_TEMPLATES = [
  {
    id: 'office-ps',
    label: 'Office → PS',
    title: '办公进程后出现 PowerShell',
    severity: 'high',
    window_sec: 180,
    note: '宏/钓鱼常见链 · T1566→T1059',
    steps: [
      { etype_contains: 'process', summary_contains: '', name_regex: '(?i)(winword|excel|powerpnt|outlook)\\.exe' },
      { etype_contains: 'process', summary_contains: '', name_regex: '(?i)(powershell|pwsh|cmd)\\.exe' },
    ],
  },
  {
    id: 'temp-net',
    label: '临时进程 → 外联',
    title: '临时目录进程后外联',
    severity: 'high',
    window_sec: 120,
    note: '落地执行后外联 · T1105→T1071',
    steps: [
      { etype_contains: 'process', summary_contains: '临时', name_regex: '' },
      { etype_contains: 'network', summary_contains: '', name_regex: '' },
    ],
  },
  {
    id: 'file-proc',
    label: '文件 → 进程',
    title: '文件落地后进程创建',
    severity: 'medium',
    window_sec: 120,
    note: '投放后执行 · T1105→T1204',
    steps: [
      { etype_contains: 'file', summary_contains: '', name_regex: '' },
      { etype_contains: 'process', summary_contains: '', name_regex: '' },
    ],
  },
]
const FIELD_BY_MODULE = {
  process: ['name', 'path', 'command_line', 'user', 'parent_name', 'sha256'],
  service: ['name', 'display_name', 'path', 'account'],
  task: ['task_name', 'command', 'path', 'execute'],
  startup: ['name', 'command', 'path', 'location'],
  network: ['local', 'remote', 'state', 'proto'],
  sysinfo: ['hostname', 'caption'],
  file: ['name', 'path', 'directory', 'ext'],
  user: ['name', 'session', 'state'],
}



const section = ref('overview')
const { menuPinned, menuHover, menuVisible, onNavEnter, onNavLeave } = useNavigationMenu()
const sideMenuOpen = computed(() => menuVisible.value && section.value !== 'overview')
const {
  density, theme, radius, fontScale, watermark, themeDrawerOpen,
  toggleDensity, toggleTheme, setTheme, setDensity, setRadius, setFontScale, setWatermark,
  openThemeDrawer, closeThemeDrawer,
} = useConsoleChrome()
function onToggleTheme() {
  toggleTheme()
  // 强制同步到 <html>，并给可见反馈，避免「点了没反应」的观感
  try {
    document.documentElement.dataset.theme = theme.value
  } catch { /* ignore */ }
  okMsg.value = theme.value === 'dark' ? '已切换为深色模式' : '已切换为浅色模式'
  setTimeout(() => { if (okMsg.value.startsWith('已切换')) okMsg.value = '' }, 1800)
}
function onToggleThemeFromMenu() {
  userMenuOpen.value = false
  onToggleTheme()
}
function onToggleDensityFromMenu() {
  userMenuOpen.value = false
  toggleDensity()
  okMsg.value = density.value === 'compact' ? '已切换为紧凑密度' : '已切换为标准密度'
  setTimeout(() => { if (okMsg.value.startsWith('已切换')) okMsg.value = '' }, 1800)
}
async function onOpenThemeFromMenu() {
  userMenuOpen.value = false
  sampleInboxOpen.value = false
  await nextTick()
  openThemeDrawer()
}
function onThemeDrawerSetTheme(next) {
  setTheme(next)
  try {
    document.documentElement.dataset.theme = theme.value
  } catch { /* ignore */ }
}
const page = ref('overview')
const globalSearchOpen = ref(false)
const workbenchCrumbs = computed(() => breadcrumbsFor(section.value, page.value, isAdmin.value))
const {
  tabItems, showTabs, closeTab, closeOtherTabs, closeAllTabs, activateTab, setShowTabs,
} = useWorkspaceTabs({
  page,
  isAdmin,
  goMenu: (id) => goMenu(id),
})
function onGlobalSearchHotkey(e) {
  if ((e.ctrlKey || e.metaKey) && String(e.key || '').toLowerCase() === 'k') {
    e.preventDefault()
    globalSearchOpen.value = true
  }
}
const {
  events,
  allEvents,
  eventAgentId,
  focusKey,
  eventQName,
  eventIocQ,
  eventGroupId,
  eventTypeFilter,
  eventFiltersOn,
  openEventCount,
  eventSort,
  eventSevFilter,
  selectedEventIds,
  eventListReturnPage,
  pendingThreatRestoreId,
  activeEvent,
  threatTab,
  threatTree,
  threatTreeBusy,
  tvTreeExpanded,
  tvShowDotted,
  tvReadable,
  tvZoom,
  threatPanelNode,
} = useThreatCases()
const eventListScope = ref('')
const ENDPOINT_EVENT_MODULES = new Set(['process', 'evm', 'ptm', 'timeline', 'memory', 'script'])
function eventMatchesListScope(e, scope) {
  const mod = String(e?.module || '').toLowerCase()
  if (scope === 'endpoint') return ENDPOINT_EVENT_MODULES.has(mod)
  if (scope === 'external') return mod === 'network' || mod === 'dns' || /外联|DNS/i.test(String(e?.title || ''))
  return true
}

function saveNavState() {
  try {
    localStorage.setItem(NAV_STORE_KEY, encodeNavState({
      section: section.value,
      page: page.value,
      eventListReturnPage: eventListReturnPage.value,
      activeEventId: page.value === 'threat-view' ? activeEvent.value?.id : null,
      rulesSection: rulesSection.value,
    }))
  } catch { /* ignore */ }
}

function restoreNavState() {
  try {
    const raw = decodeNavState(localStorage.getItem(NAV_STORE_KEY))
    if (!raw) return
    // 已删除分区（如 ai）的旧缓存会让 menuMap 查不到分组、二级菜单空白
    section.value = NAV_SECTIONS.has(raw.section) ? raw.section : 'overview'
    eventListReturnPage.value = raw.eventListReturnPage || 'events'
    if (raw.rulesSection) rulesSection.value = raw.rulesSection
    if (raw.page === 'threat-view') {
      // 详情页依赖 activeEvent；刷新后先把 page 落回列表，避免命中空详情分支造成白屏。
      // 有事件 id 时由 pendingThreatRestoreId 在列表加载完成后异步重新打开详情。
      page.value = raw.eventListReturnPage === 'malware' ? 'malware' : 'events'
      if (raw.threatEventId) pendingThreatRestoreId.value = Number(raw.threatEventId) || raw.threatEventId
    } else {
      page.value = raw.page
    }
  } catch { /* ignore */ }
}
const sectionTitle = computed(() => sectionTitleFor(section.value))
const menuGroups = computed(() => visibleMenuGroups(section.value, isAdmin.value))

const agents = ref([])
const selected = ref(null)
const q = ref('')
const loading = ref(false)
const error = ref('')
const okMsg = ref('')
const sampleToast = ref(null)
const {
  open: sampleInboxOpen,
  pendingCount: samplePendingCount,
  readyCount: sampleReadyCount,
  trackSample,
  clearReady: clearReadySamples,
  refreshOnce: refreshSampleInboxOnce,
  startPoll: startSamplePoll,
  notifications: notifyItems,
  badgeCount: notifyBadgeCount,
  pushResponseNotify,
  dismissNotify,
  markRead: markNotifyRead,
  markAllRead: markAllNotifyRead,
} = useNotifyCenter()

async function refreshSampleInbox() {
  const ready = await refreshSampleInboxOnce()
  for (const it of ready) notifySampleReady(it)
}

function notifySampleReady(it) {
  sampleToast.value = {
    title: '恶意样本提取成功',
    detail: it.filename || it.path || '可在通知中心下载',
    actionLabel: '下载',
    commandId: it.commandId,
    agentId: it.agentId,
  }
  sampleInboxOpen.value = true
}

function onToggleNotify() {
  sampleInboxOpen.value = !sampleInboxOpen.value
}

watch(page, () => {
  sampleInboxOpen.value = false
})

async function onSampleInboxDownload(it) {
  try {
    await downloadAgentSample(it.agentId, it.commandId)
    okMsg.value = '样本已开始下载'
    setTimeout(() => { okMsg.value = '' }, 2000)
  } catch (e) {
    error.value = e?.message || String(e)
  }
}

function onSampleToastAction() {
  const t = sampleToast.value
  if (!t?.agentId || !t?.commandId) return
  onSampleInboxDownload(t)
  sampleToast.value = null
}

function onSampleOpenEvent(it) {
  if (it?.eventId) openEventById(it.eventId)
}

// 后台轮询：有待完成样本时持续刷新并弹下载提示
let sampleWatchTimer = null
function ensureSampleWatch() {
  if (sampleWatchTimer) return
  sampleWatchTimer = setInterval(async () => {
    if (!samplePendingCount.value) return
    const ready = await refreshSampleInboxOnce()
    for (const it of ready) notifySampleReady(it)
  }, 3500)
  startSamplePoll()
}
ensureSampleWatch()

const {
  respCommands,
  respToast,
  dismissRespToast,
  resetRespToastKey,
  showRespToast,
  loadRespCommands,
  startRespPoll,
  stopRespPoll,
} = useResponseOps({
  activeEvent,
  page,
  error,
  actionLabel: (a) => actionLabel(a),
  cmdStatusLabel: (s) => cmdStatusLabel(s),
  friendlyCmdResult: (a, r) => friendlyCmdResult(a, r),
  onCommandNotify: (payload) => {
    // 样本提取已由样本收件箱跟踪，避免重复两条
    if (payload?.action === 'pull_file') return
    pushResponseNotify(payload)
  },
})

/** AI 分析页 */
const aiBusy = ref(false)
const aiHostsLoading = ref(false)
const aiOnlyOnline = ref(true)
const aiHosts = ref([])
const aiSkills = ref([])
const aiSkillsMeta = ref({ total_indexed: 0, edr_relevant: 0, returned: 0 })
const aiStatusInfo = ref({})
const AI_ONLINE_PRESETS = [
  { id: 'openai', label: 'OpenAI', base_url: 'https://api.openai.com/v1', model: 'gpt-4o-mini' },
  { id: 'deepseek', label: 'DeepSeek', base_url: 'https://api.deepseek.com/v1', model: 'deepseek-chat' },
  { id: 'moonshot', label: 'Moonshot', base_url: 'https://api.moonshot.cn/v1', model: 'moonshot-v1-8k' },
  { id: 'dashscope', label: '通义', base_url: 'https://dashscope.aliyuncs.com/compatible-mode/v1', model: 'qwen-plus' },
]
const aiModelForm = ref({
  id: '',
  name: '',
  provider_mode: 'local',
  base_url: '',
  model: '',
  api_key: '',
  timeout: 120,
  has_key: false,
  api_key_masked: '',
  active: false,
  is_new: false,
})
const aiProfiles = ref([])
const aiModelSaving = ref(false)
const aiModelTesting = ref(false)
const aiModelTestMsg = ref('')
const aiModelTestOk = ref(null)
let aiHostsTimer = null
let aiHostsInflight = null
const aiSelectedId = ref('')
const aiResult = ref(null)
const aiErrorText = ref('')
const aiRefining = ref(false)
const aiDispBusy = ref(false)
const aiThinkIdx = ref(0)
const aiEntityIdx = ref(0)
const aiThreatIdx = ref(0)
const aiLogIdx = ref(-1)
const aiLogCat = ref('')
const aiLogRuleHit = ref(null)
const aiChainNodeId = ref('')
const aiTab = ref('overview')
const aiThinkStep = computed(() => {
  const steps = aiResult.value?.result?.thinking_chain || []
  if (!steps.length) return null
  const i = Math.min(Math.max(0, aiThinkIdx.value), steps.length - 1)
  return steps[i]
})
const aiEntityCard = computed(() => {
  const list = aiResult.value?.result?.entities || []
  if (!list.length) return null
  const i = Math.min(Math.max(0, aiEntityIdx.value), list.length - 1)
  return list[i]
})
const aiEntityStats = computed(() => {
  const list = aiResult.value?.result?.entities || []
  let malicious = 0
  let suspicious = 0
  for (const e of list) {
    if (e?.risk === 'malicious') malicious += 1
    else if (e?.risk === 'suspicious') suspicious += 1
  }
  return { malicious, suspicious, total: list.length }
})
const aiThreatCard = computed(() => {
  const list = aiResult.value?.result?.threat_events || []
  if (!list.length) return null
  const i = Math.min(Math.max(0, aiThreatIdx.value), list.length - 1)
  return list[i]
})
const aiForensicsLogs = computed(() => {
  const r = aiResult.value?.result || {}
  const list = r.forensics_logs || r.security_logs || []
  return Array.isArray(list) ? list : []
})
const aiLogCategoryMap = computed(() => {
  const fromPack = aiResult.value?.pack_stats?.log_categories || aiResult.value?.result?.log_categories || {}
  if (fromPack && Object.keys(fromPack).length) return fromPack
  const map = {}
  for (const l of aiForensicsLogs.value) {
    const k = l?.category || 'other'
    map[k] = (map[k] || 0) + 1
  }
  return map
})
const aiFilteredForensicsLogs = computed(() => {
  const cat = aiLogCat.value
  const list = aiForensicsLogs.value
  if (!cat) return list
  return list.filter((l) => (l?.category || 'other') === cat)
})
const aiLogCard = computed(() => {
  if (aiLogRuleHit.value) return aiLogRuleHit.value
  const list = aiFilteredForensicsLogs.value
  if (!list.length || aiLogIdx.value < 0) return null
  const i = Math.min(aiLogIdx.value, list.length - 1)
  return list[i]
})
const aiLogDetailRows = computed(() => {
  const l = aiLogCard.value
  if (!l || typeof l !== 'object') return []
  const prefer = [
    ['时间', l.ts || l.time],
    ['类型', l.etype || l.type],
    ['分类', l.category],
    ['摘要', l.summary || l.rule_title || l.title],
    ['命令行', l.command_line || l.cmdline || l.CommandLine],
    ['路径', l.path || l.image || l.Image],
    ['进程', l.process || l.process_name || l.name],
    ['PID', l.pid],
    ['用户', l.user || l.User],
    ['通道', l.channel],
    ['EventID', l.event_id || l.EventID],
    ['规则', l.rule_title || l.rule_id],
    ['证据', l.evidence || l.matched],
    ['主机', l.hostname],
  ]
  const rows = []
  const seen = new Set()
  for (const [k, v] of prefer) {
    if (v == null || v === '') continue
    seen.add(k)
    rows.push({ k, v: String(v), mono: /命令行|路径|证据|规则/.test(k) })
  }
  for (const [k, v] of Object.entries(l)) {
    if (seen.has(k) || v == null || v === '' || typeof v === 'object') continue
    if (['ts', 'etype', 'category', 'summary', 'command_line', 'path'].includes(k)) continue
    rows.push({ k, v: String(v), mono: false })
    if (rows.length >= 24) break
  }
  return rows
})
function openAiLogDetail(i) {
  aiLogRuleHit.value = null
  aiLogIdx.value = i
}
function closeAiLogDetail() {
  aiLogIdx.value = -1
  aiLogRuleHit.value = null
}
function openAiLogRuleHit(h) {
  if (!h) return
  aiLogIdx.value = -1
  aiLogRuleHit.value = {
    ...h,
    etype: h.etype || 'log_rule_hit',
    category: h.category || 'rule',
    summary: h.rule_title || h.title || '日志规则命中',
    ts: h.time || h.ts || '',
  }
}
function jumpAiLogToInvestigate() {
  const l = aiLogCard.value
  if (!l) return
  const q = String(
    l.command_line || l.path || l.evidence || l.summary || l.rule_title || '',
  ).trim().slice(0, 120)
  invQ.value = q
  invRange.value = '7d'
  const host = aiSelectedHost.value?.hostname || l.hostname || ''
  invFilters.value = {
    nature: '', etype: '', hostname: host,
    path: '', hash_q: '', entity: '', tactic: '', os: '',
    source: '', event_id: '', topic: '',
  }
  invNatureTab.value = ''
  lastInvestigateAt = 0
  goMenu('investigate')
  runInvestigate()
}
const aiChainNode = computed(() => {
  const nodes = aiResult.value?.result?.attack_graph?.nodes || []
  if (!nodes.length) return null
  const id = aiChainNodeId.value
  const hit = nodes.find((n) => n.id === id)
  return hit || nodes[Math.min(1, nodes.length - 1)] || nodes[0]
})
const aiMatchedSkillIds = computed(() => {
  const ids = new Set()
  for (const s of aiResult.value?.skills_used || []) {
    if (s?.id) ids.add(s.id)
  }
  return ids
})
const aiOnlineHosts = computed(() => (aiHosts.value || []).filter((h) => h.online))
const aiVisibleHosts = computed(() => {
  const list = aiHosts.value || []
  return aiOnlyOnline.value ? list.filter((h) => h.online) : list
})
const aiSelectedHost = computed(() => (aiHosts.value || []).find((h) => h.agent_id === aiSelectedId.value) || null)
const aiMarkdownHtml = computed(() => {
  const md = aiResult.value?.result?.markdown || aiResult.value?.result?.summary || ''
  if (String(md || '').trim()) return renderAiMarkdown(md)
  const highlights = aiResult.value?.result?.highlights || []
  if (highlights.length) {
    return renderAiMarkdown(
      `## 风险结论\n${aiResult.value?.result?.risk_level || '待复核'}\n\n## 关键证据\n`
      + highlights.map((h) => `- ${h}`).join('\n'),
    )
  }
  return renderAiMarkdown('暂无正文。请确认 Agent 已上报快照/威胁/日志后重试。')
})

const { clearErrorToast } = useErrorToast(error)
const module = ref('process')
const modules = ref(Object.keys(LABELS))
const hostTabGroup = ref('runtime')
const hostGroupMods = computed(() => {
  const g = HOST_TAB_GROUPS.find((x) => x.id === hostTabGroup.value)
  return g?.mods || HOST_TAB_GROUPS[0].mods
})
const snap = ref(null)
const snapLoading = ref(false)
const snapError = ref('')
const snapModuleStatus = computed(() => selected.value?.health?.inventory_quality?.[module.value] || null)
const snapStatusMessage = computed(() => {
  const quality = snapModuleStatus.value
  const component = selected.value?.health?.sensors?.inventory_components?.find(row => row.name === module.value || row.id === module.value)
  const ver = String(selected.value?.version || '')
  const oldAgent = ver && !/^0\.1[3-9]|^0\.[2-9]|^[1-9]/.test(ver)
  if (component?.state === 'UNSUPPORTED') return '当前平台不支持该模块（如 Linux 无部分 Windows 资产项）'
  if (component?.state === 'UNAUTHORIZED' || /permission denied|access denied|权限不足|拒绝访问/i.test(quality?.error || '')) {
    return '采集权限不足，无法判断清单是否为空；请以管理员权限运行 Agent'
  }
  if (quality?.status === 'possible_truncation') return '采集可能截断，界面保留最近完整快照；可点「刷新采集」再试'
  if (quality?.status === 'failed') return '最近一次采集失败：' + (quality.error || '原因未上报') + '。可点「刷新采集」或检查 Agent 日志'
  if (snap.value && Array.isArray(snap.value.items) && !snap.value.items.length) {
    if (snapQ.value?.trim()) return '当前搜索无匹配项，可清空搜索重试'
    return '终端已上报该模块，但结果为 0 条（本机可能确实无此类资产）'
  }
  if (!snap.value) {
    if (!selected.value?.online) return '终端离线，尚无可用快照；上线并心跳后会自动采集'
    if (oldAgent) return `当前 Agent ${ver || '版本过旧'}，部分资产清单需 0.13.8+；请在部署页升级后等待心跳`
    if (['software', 'hotfix', 'driver', 'netif', 'groups', 'firewall', 'shares', 'certs', 'usb'].includes(module.value)) {
      return '尚无可用快照：软件/驱动等重模块约 1～3 分钟后首采；也可点「刷新采集」立即全量同步'
    }
    return '尚无可用快照：等待 Agent 下一轮资产采集，或点「刷新采集」强制同步'
  }
  return '最近完整快照已上报'
})
async function requestInventoryRefresh() {
  const aid = selected.value?.agent_id
  const mod = module.value
  if (!aid) return
  try {
    await createAgentCommand(aid, 'refresh_modules', {})
    okMsg.value = '已下发刷新采集，正在等待终端上报…'
    // 轮询快照：重模块首轮约 1~3 分钟内到达
    let tries = 0
    const poll = async () => {
      tries += 1
      if (selected.value?.agent_id !== aid) return
      try {
        await loadSnap(mod, { silent: true, keepRow: true, syncGroup: false })
        if (snap.value?.items?.length) {
          okMsg.value = `已收到「${modLabel(mod)}」清单 ${snap.value.items.length} 条`
          setTimeout(() => { okMsg.value = '' }, 4000)
          return
        }
      } catch { /* keep polling */ }
      if (tries < 24) setTimeout(poll, 5000)
      else {
        okMsg.value = '仍未收到快照：请确认 Agent 在线，或稍后再点「重新加载」'
        setTimeout(() => { okMsg.value = '' }, 6000)
      }
    }
    setTimeout(poll, 4000)
  } catch (e) {
    error.value = e?.message || String(e)
  }
}

function openHostFromBaseline({ agentId, module: mod } = {}) {
  const aid = String(agentId || '').trim()
  if (!aid) return
  const a = (agents.value || []).find((x) => x.agent_id === aid) || { agent_id: aid, hostname: aid }
  openHost(a)
  const m = String(mod || '').trim()
  if (m) {
    const hit = HOST_TAB_GROUPS.find((g) => g.mods.includes(m))
    if (hit) hostTabGroup.value = hit.id
    loadSnap(m)
  }
}
const snapRow = ref(null)
const snapQ = ref('')
const snapPage = ref(1)
const snapPageSize = ref(50)
let snapLoadRevision = 0
const snapView = ref('hide_noise') // all | risk | hide_noise
const dlBusy = ref(false)
const dlProgress = ref('')
const dlError = ref('')
const deploymentAddress = ref({})
async function loadDeploymentAddress() {
  try {
    deploymentAddress.value = await edrGetSettings()
  } catch {
    deploymentAddress.value = { server_url_error: '无法读取平台接入地址，请刷新重试。' }
  }
}
/** 地址变更后必须重拉 release，否则下载按钮仍停在旧状态，要靠切换架构才触发。 */
async function refreshDeployAddress() {
  await loadDeploymentAddress()
  await loadRelease()
}
async function loadDeployPage() {
  await Promise.all([loadDeploymentAddress(), loadCredentials()])
  await loadRelease()
}
const release = ref(null)
const releaseLoadError = ref('')
const releaseArch = ref('amd64')
let releaseRequest = 0
const releaseBusy = ref(false)
const RELEASE_LABELS = {
  latest: '最新构建', stale: '源码已更新，EXE 过期', mismatch: 'EXE 与清单不一致',
  unverified: '无构建清单，无法验证', missing: '缺少 EXE',
}
const releaseLabel = computed(() => RELEASE_LABELS[release.value?.status] || release.value?.status || '—')
const windowsDownloadBlocked = computed(() => {
  if (!isAdmin.value) return '下载安装包需要管理员权限。'
  if (!deploymentAddress.value.effective_server_url) return deploymentAddress.value.server_url_error || '平台接入地址尚未就绪。'
  if (releaseLoadError.value) return '无法确认发布状态，下载已暂停。'
  if (!release.value) return '尚未取得发布状态。'
  if (!release.value.integrity_verified || !['latest', 'stale'].includes(release.value.status)) return `发布完整性未通过（${releaseLabel.value}），下载已暂停。`
  return ''
})
let releaseTimer = null
async function loadRelease() {
  const arch = releaseArch.value
  const request = ++releaseRequest
  // 保留上一份 release，避免置空后按钮短暂不可用 / 被并发请求取消后一直空白
  releaseLoadError.value = ''
  try {
    const result = await getAgentRelease(arch)
    if (request !== releaseRequest || arch !== releaseArch.value) return
    release.value = result
    // 发布接口也带回地址状态；若独立 settings 尚未返回，用 release 侧地址补齐
    if (result?.effective_server_url && !deploymentAddress.value.effective_server_url) {
      deploymentAddress.value = {
        ...deploymentAddress.value,
        effective_server_url: result.effective_server_url,
        server_url_source: result.server_url_source || deploymentAddress.value.server_url_source,
        server_url_error: result.server_url_error || '',
      }
    }
    if (release.value?.building && !releaseTimer) {
      releaseTimer = setInterval(async () => {
        await loadRelease()
        if (!release.value?.building) { clearInterval(releaseTimer); releaseTimer = null }
      }, 2500)
    }
  } catch (error) {
    if (request === releaseRequest && arch === releaseArch.value) {
      releaseLoadError.value = error?.message || '发布状态请求失败'
    }
  }
}
async function doBuildRelease() {
  releaseBusy.value = true
  dlError.value = ''
  try {
    await buildAgentRelease(releaseArch.value)
    okMsg.value = '已开始在服务器构建 Agent'
    setTimeout(() => { okMsg.value = '' }, 2500)
    await loadRelease()
    // building 标志在后台线程里置位，稍等再查一次以启动轮询
    setTimeout(loadRelease, 1200)
  } catch (e) {
    dlError.value = e?.message || String(e)
  } finally {
    releaseBusy.value = false
  }
}
onUnmounted(() => { if (releaseTimer) clearInterval(releaseTimer) })

// ---- 终端凭据 / 健康 ----
const credSummary = ref(null)
const credBusy = ref(false)
const credLoadError = ref('')
function normalizeCredSummary(r) {
  return {
    total: Number(r?.total || 0),
    with_secret: Number(r?.with_secret || 0),
    revoked: Number(r?.revoked || 0),
    allow_shared_key: r?.allow_shared_key !== false,
  }
}
async function loadCredentials() {
  credLoadError.value = ''
  credBusy.value = true
  try {
    credSummary.value = normalizeCredSummary(await getAgentCredentials())
  } catch (e) {
    credSummary.value = null
    if (isAdmin.value) credLoadError.value = e?.message || '无法加载终端凭据'
  } finally {
    credBusy.value = false
  }
}
async function toggleSharedKey() {
  if (!credSummary.value) return
  const next = !credSummary.value.allow_shared_key
  if (!next && !window.confirm('关闭后，已持有专属凭据的终端不受影响；但仍在用共享密钥的老终端将无法上报，确认关闭？')) return
  credBusy.value = true
  try {
    credSummary.value = normalizeCredSummary(await setSharedKeyPolicy(next))
  } catch (e) {
    error.value = e?.message || String(e)
  } finally {
    credBusy.value = false
  }
}
async function toggleRevoke(a) {
  if (!a) return
  const revoke = !a.revoked
  if (!window.confirm(revoke ? `吊销 ${a.hostname || a.agent_id} 的凭据？该终端将无法再上报，直到恢复或重新注册。` : '恢复该终端的凭据？')) return
  try {
    await revokeAgent(a.agent_id, revoke)
    await Promise.all([softRefresh(), loadCredentials()])
  } catch (e) { error.value = e?.message || String(e) }
}
const healthChips = fleetHealthChips
const captureStatusOf = fleetCaptureStatusOf
const hostSensorsPanel = fleetHostSensorsPanel
const captureCaptureHint = fleetCaptureCaptureHint
const hostQuickStats = fleetHostQuickStats
function componentHealthChips(agent) {
  const raw = agent?.health?.sensors?.components || agent?.health?.components || []
  if (!Array.isArray(raw)) return []
  return raw.map((c) => ({
    k: String(c.name || c.k || '?'),
    state: String(c.state || 'OK'),
    message: String(c.message || ''),
  }))
}
function componentWarnChips(agent) {
  return componentHealthChips(agent).filter((c) => c.state !== 'OK')
}
const hostHdrMore = ref(false)
const hostHealthOpen = ref(false)
const liveOk = ref(false)
const lastSyncAt = ref(0)
const nowTick = ref(Date.now())
const behaviorCat = ref('')
const behaviorSev = ref('')
const bhNature = ref('')
const bhGroup = ref('')
const bhOs = ref('')
const bhQ = ref('')
const bhTactic = ref('')
const bhAgentId = ref('')
const bhPage = ref(1)
const bhPageSize = ref(20)
const respBusy = ref(false)
const diagBusy = ref(false)
const timelineItems = ref([])
const timelineKinds = ref({})
const timelineTotal = ref(0)
const tlAgentId = ref('')
const tlQ = ref('')
const tlTypeFilter = ref('')
const tlOpenId = ref(null)
const {
  huntQ,
  huntHits,
  huntBusy,
  huntDone,
  runHunt,
  openHuntHit,
} = useHunt({
  error,
  agents,
  labels: LABELS,
  setModule: (m) => { module.value = m },
  openEvent: (e) => openEvent(e),
  openHost: (a, d) => openHost(a, d),
  openTimelineFor: (id) => openTimelineFor(id),
})
const invQ = ref('')
const invRange = ref('1h')
const invBusy = ref(false)
const invItems = ref([])
const invCounts = ref({ all: 0, threat: 0, risk: 0, minor: 0, surface: 0 })
const invHist = ref([])
const invFacets = ref({ etype: [], hostname: [] })
const invFilters = ref({ nature: '', etype: '', hostname: '', path: '', hash_q: '', entity: '', tactic: '', os: '', source: '', event_id: '', topic: '' })
const invNatureTab = ref('')
const invMoreFilters = ref(false)
const INV_TOPIC_CHIPS = [
  { id: 'file_create', label: '文件创建' },
  { id: 'startup', label: '启动项' },
  { id: 'task', label: '计划任务' },
  { id: 'service', label: '服务' },
]
/** 已取消「隐藏普通进程创建」：默认展示全部时间线 */
const invHideProcNoise = ref(false)
const invSysmonFileOn = computed(() => {
  const f = invFilters.value
  return f.topic === 'file_create' || f.etype === 'file_create' || (f.source === 'sysmon' && (f.event_id === '11' || f.topic === 'file_create'))
})
const invDetail = ref(null)
const invDetailId = ref(null)
const invDetailTab = ref('info')
const invShowSaved = ref(false)
const invShowHist = ref(false)
const invSaved = ref([])
const invHistory = ref([])
const policyForm = ref({
  heartbeat_sec: 5,
  response_enabled: true,
  timeline_process: true,
  timeline_file: true,
  timeline_network: true,
  timeline_retain_days: 14,
  events_retain_days: 90,
  mysql_dual_write: true,
  self_protect: false,
  fim_enabled: true,
  fim_paths_text: '',
  log_tail_paths_text: '',
  winevent_channel_mode: 'all',
  winevent_channels_text: '',
  intervals_sec: { process: 5, network: 5, file: 12 },
})
const iocItems = ref([])
const iocText = ref('')
const iocType = ref('auto')
const iocAddBusy = ref(false)
const iocForm = ref({ value: '', type: 'auto', name: '', severity: 'high' })
const iocDetectedType = ref('')

const IOC_TYPE_LABELS = {
  auto: '自动识别', hash: '文件哈希', ip: 'IP', domain: '域名',
  path: '路径 / URL', process: '进程名', cmdline: '命令行', file_hash: '文件哈希',
}
function iocTypeLabel(t) {
  return IOC_TYPE_LABELS[t] || t || '—'
}
function detectIocTypeLocal(value) {
  const v = String(value || '').trim().replace(/^["']|["']$/g, '')
  if (!v) return ''
  const low = v.toLowerCase()
  if (/^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$/.test(v)) return 'hash'
  if (/^(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?$/.test(v)) return 'ip'
  if (/^https?:\/\//i.test(v) || /^ftp:\/\//i.test(v)) return 'path'
  const procExt = /\.(exe|dll|sys|bat|cmd|ps1|vbs|js|msi|scr)$/i
  if ((v.includes('\\') || (v.startsWith('/') && v.includes('/', 1))) && !/\s/.test(v)) {
    const base = v.replace(/\//g, '\\').split('\\').pop() || ''
    return procExt.test(base) ? 'process' : 'path'
  }
  if (/\s/.test(v) || /powershell|cmd\.exe| -|\/c /i.test(v)) return 'cmdline'
  if (procExt.test(v)) return 'process'
  if (/^[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+\.?$/.test(v)) return 'domain'
  return 'process'
}
const iocResolvedType = computed(() => {
  if (iocForm.value.type && iocForm.value.type !== 'auto') return iocForm.value.type
  return iocDetectedType.value || detectIocTypeLocal(iocForm.value.value) || 'process'
})
const iocPreviewValue = computed(() => {
  let v = String(iocForm.value.value || '').trim()
  if (iocResolvedType.value === 'process') {
    v = v.replace(/\//g, '\\')
    if (v.includes('\\')) v = v.split('\\').pop() || v
  }
  if (iocResolvedType.value === 'ip' && /^\d+\.\d+\.\d+\.\d+:\d+$/.test(v)) v = v.split(':')[0]
  return v
})
const iocDetectHint = computed(() => {
  if (iocForm.value.type !== 'auto') return '已手动指定'
  const t = iocResolvedType.value
  return t ? `识别为 ${iocTypeLabel(t)}` : '输入后自动识别'
})
let iocDetectTimer = null
function onIocValueInput() {
  const v = iocForm.value.value
  iocDetectedType.value = detectIocTypeLocal(v)
  if (iocDetectTimer) clearTimeout(iocDetectTimer)
  if (!String(v || '').trim()) return
  iocDetectTimer = setTimeout(async () => {
    try {
      const r = await detectIoc(v)
      if (r?.ioc_type && String(iocForm.value.value || '').trim() === String(v || '').trim()) {
        iocDetectedType.value = r.ioc_type
      }
    } catch { /* 本地启发式已够用 */ }
  }, 280)
}
const iocLib = ref(null)
const iocLibLocal = ref(0)
const iocLibPreviewRows = ref([])
const iocLibPreviewType = ref('')
const iocLibPreviewOffset = ref(0)
const iocLibPreviewTotal = ref(0)
const iocLibPreviewDbTotal = ref(0)
const iocLibPreviewBusy = ref(false)
const iocLookupQ = ref('')
const iocLookupType = ref('')
const iocLookupHits = ref([])
const iocLookupBusy = ref(false)
const attckCols = ref([])
const attckTop = ref([])
const attckHeat = ref([])
const attckHosts = ref([])
const attckTotal = ref(0)
const attckCovered = ref(0)
const attckAgent = ref('')
const attckDays = ref(7)
const attckItems = ref([])
const attckHigh = ref(0)
const attckOpen = ref(0)
const attckUnmapped = ref(0)
const attckSel = ref({ tactic: '', tech: '' })
const attckSelTacticName = computed(() => {
  const t = attckSel.value.tactic
  return t ? (attckHeat.value.find((h) => h.tactic === t)?.name || '') : ''
})
const attckTechList = computed(() => {
  const t = attckSel.value.tactic
  if (!t) return attckTop.value
  const row = attckHeat.value.find((h) => h.tactic === t)
  return (row?.techniques || []).map((x) => ({ ...x, tactic: t, tactic_name: row.name }))
})
const attckFiltered = computed(() => {
  const { tactic, tech } = attckSel.value
  return attckItems.value.filter((it) => (!tactic || it.tactic === tactic) && (!tech || it.technique === tech))
})
function cleanSummary(s) {
  return String(s || '').replace(/\(实时\)/g, '').replace(/\s{2,}/g, ' ').trim()
}
const notifyForm = ref({
  enabled: false, min_severity: 'high', webhook_url: '', feishu_webhook: '',
  dingtalk_webhook: '', dingtalk_secret: '', timeout_sec: 8,
})
const notifyTestResult = ref(null)
const storeInfo = ref(null)
const storeQ = ref('')
const storeHits = ref([])
const storyNodes = ref([])
const relatedPayload = ref(null)
const storyTech = ref([])
const upPackages = ref([])
const upFile = ref(null)
const upVer = ref('')
const upNote = ref('')
const upPkgId = ref('')
const upAgentIds = ref([])
const upCommands = ref([])
const upgradeDriftRows = computed(() => {
  return Object.values(fleetDriftByAgent.value || {}).filter((x) => x?.drift && x?.online)
})

const upgradeFleetRows = computed(() => {
  const byAgent = {}
  for (const c of upCommands.value || []) {
    const aid = c.agent_id
    if (!aid) continue
    if (c.action === 'upgrade' || c.action === 'rollback_upgrade') {
      if (!byAgent[aid] || String(c.created_at || '') > String(byAgent[aid].created_at || '')) {
        byAgent[aid] = c
      }
    }
  }
  return (agents.value || []).map((a) => {
    const h = a.health || {}
    const fleet = h.fleet || h.fleet_report || {}
    const ud = h.upgrade_details
    let udText = ''
    if (ud && typeof ud === 'object') {
      const sn = ud.state_name || UPGRADE_STATE_LABELS[ud.state] || ud.state
      udText = [sn, ud.target_version ? `v${ud.target_version}` : ''].filter(Boolean).join(' · ')
    }
    const cmd = byAgent[a.agent_id]
    const lastCmd = cmd
      ? `${cmd.action} · ${cmd.status}${cmd.result_json ? '' : ''}`
      : ''
    const sensors = h.sensors || {}
    const pipe = sensors.sensor_pipeline || fleet.sensor_pipeline || {}
    const tele = sensors.telemetry || fleet.telemetry || {}
    const sp = fleet.sync_parts || {}
    const syncOk = sp.all_ok
    const pipeLine = [pipe.primary, pipe.secondary].filter(Boolean).join('+') || '—'
    const teleBits = []
    if (tele.proc_cmd_fill_pct != null) teleBits.push(`cmd ${tele.proc_cmd_fill_pct}%`)
    if (tele.events_etw != null) teleBits.push(`etw ${tele.events_etw}`)
    if (tele.events_winevent != null) teleBits.push(`wevt ${tele.events_winevent}`)
    const telemetryHint = captureCaptureHint(a)
    return {
      agent_id: a.agent_id,
      hostname: a.hostname,
      online: a.online,
      version: a.version,
      policy_applied: !!(fleet.policy_applied ?? h.policy_applied),
      local_sync_rev: fleet.local_sync_rev ?? '—',
      local_policy_rev: fleet.local_policy_rev ?? '—',
      upgrade_details: udText,
      telemetry_line: `${pipeLine}${syncOk === false ? ' · sync✗' : syncOk === true ? ' · sync✓' : ''}${teleBits.length ? ' · ' + teleBits.join(' ') : ''}`,
      telemetry_hint: telemetryHint,
      last_upgrade_cmd: lastCmd,
    }
  })
})
const upBusy = ref(false)
const upPushBusy = ref(false)
const upError = ref('')
const upOk = ref('')
const diagHistoryItems = ref([])

async function loadDiagHistory() {
  try {
    const r = await listAgentDiagnostics('', 80)
    diagHistoryItems.value = r?.items || r?.diagnostics || []
  } catch (e) {
    diagHistoryItems.value = []
  }
}

async function cancelHostUpgrade(row) {
  if (!row?.agent_id) return
  try {
    await createAgentCommand(row.agent_id, 'cancel_upgrade', {})
    upOk.value = `已下发取消升级：${row.hostname || short(row.agent_id)}`
  } catch (e) {
    upError.value = e?.message || String(e)
  }
}
const seqRules = ref([])
const groupItems = ref([])
const groupName = ref('')
const groupIds = ref('')
const auditItems = ref([])
const tagMap = ref({})
const hostTagEdit = ref('')
const policyRev = ref(0)
const whitelist = ref([])
const wlKind = ref('process')
const wlValue = ref('')
const wlNote = ref('')
const wlRule = ref('')
const allowDlg = ref(null)
const allowSubmitReady = computed(() => {
  const d = allowDlg.value
  if (!d || d.loading || d.busy) return false
  const picks = d.picks || []
  if (!picks.length) return false
  if (picks.length === 1) return String(d.value || '').trim().length > 0
  return picks.every((i) => String(d.items?.[i]?.value || '').trim().length > 0)
})
const allowDlgHasNonTitlePick = computed(() => {
  const d = allowDlg.value
  if (!d?.items?.length || !d.picks?.length) return false
  return d.picks.some((i) => d.items[i]?.kind && d.items[i].kind !== 'title')
})
const ALLOW_KIND_LABELS = {
  process: '进程名', path: '文件路径', hash: '文件哈希', signer: '签名者', cmdline: '命令行',
  registry: '注册表键', domain: '域名', ip: 'IP', title: '告警标题',
}
const WL_KIND_HINTS = {
  process: '如 evil.exe，匹配进程映像名',
  path: '支持通配，如 C:\\Users\\Public\\*\\*.exe',
  hash: 'SHA256 / MD5 完整或前缀',
  signer: '签名主题名或发布者',
  cmdline: '命令行子串或通配',
  registry: '注册表键路径（Hive\\…）',
  domain: 'DNS / IOC 域名',
  ip: '远端或本地 IP',
  title: '仅抑制标题匹配的告警',
}
function wlKindHint(k) {
  return WL_KIND_HINTS[k] || '按匹配值抑制同类告警'
}
let stopStream = null
let liveTickTimer = null
const agentServerUrl = ref('')
const saving = ref(false)
const ruleStats = ref(null)
const agentRules = ref([])
const rulesFilter = ref('all') // all | sensor | windows | linux | elastic
const rulesBulkBusy = ref(false)
const settingsRulesFilter = ref('all')
const abfileRules = computed(() => (agentRules.value || []).filter(isAbfileRule))
const abprocRules = computed(() => (agentRules.value || []).filter(isAbprocRule))
const abnetRules = computed(() => (agentRules.value || []).filter(isAbnetRule))
const detectRulesCount = computed(() => (agentRules.value || []).filter((r) => !isSpecialTabRule(r)).length)
const filteredAgentRules = computed(() => filterAgentRules(agentRules.value, rulesFilter.value))
const groupedAgentRules = computed(() => groupAgentRules(filteredAgentRules.value))
const rulesFilterCounts = computed(() => rulesFilterCountsOf(agentRules.value))
const ruleStatsItems = computed(() => {
  const fromStats = ruleStats.value?.items
  if (Array.isArray(fromStats) && fromStats.length) return fromStats
  return agentRules.value || []
})
const filteredSettingsRules = computed(() => filterSettingsRules(ruleStatsItems.value, settingsRulesFilter.value))
const editingRule = ref(null)
const ruleCreating = ref(false)
const ruleSaving = ref(false)
const ruleFormError = ref('')
const rulesSection = ref('detect')
const wlListFilter = ref('all')
const wlSearch = ref('')
const whitelistEnabledCount = computed(() => (whitelist.value || []).filter((w) => w.enabled).length)
const filteredWhitelist = computed(() => {
  let rows = whitelist.value || []
  if (wlListFilter.value === 'enabled') rows = rows.filter((w) => w.enabled)
  if (wlListFilter.value === 'disabled') rows = rows.filter((w) => !w.enabled)
  const q = String(wlSearch.value || '').trim().toLowerCase()
  if (q) {
    rows = rows.filter((w) =>
      String(w.value || '').toLowerCase().includes(q)
      || String(w.note || '').toLowerCase().includes(q)
      || String(w.rule || '').toLowerCase().includes(q)
      || String(ALLOW_KIND_LABELS[w.kind] || w.kind || '').toLowerCase().includes(q))
  }
  return rows
})
const memoryYaraPack = ref(null)
const memoryYaraView = ref('strings')
const memoryYaraBusy = ref(false)
const memoryYaraErr = ref('')
const memoryYaraControlsBusy = ref(false)
const MEMORY_YARA_GROUP_KEYS = ['protections_yara', 'builtin_yara', 'valhalla_yara', 'string_rules']
const logRulesPack = ref(null)
const logRulesBusy = ref(false)
const logRulesErr = ref('')
const logRulesControlsBusy = ref(false)
const overviewStats = ref({})
const fleetDriftByAgent = ref({})
const UPGRADE_STATE_LABELS = {
  0: 'STARTING',
  1: 'CONFIGURING',
  2: 'HEALTHY',
  3: 'DEGRADED',
  4: 'FAILED',
  7: 'UPGRADING',
  8: 'ROLLBACK',
  DOWNLOADING: '下载中',
  VERIFYING: '校验中',
  REPLACING: '替换中',
  UPGRADING: '升级中',
  WATCHDOG: '看门狗',
  ROLLBACK: '回滚中',
}
const ovFleetCollapsed = ref(false)
const autoEnrichOnLoad = ref(localStorage.getItem('edr_auto_enrich_events') === '1')
const agentSyncManifest = ref(null)
const agentSyncBusy = ref(false)
const agentSyncBumpBusy = ref(false)
const agentIntegrations = ref(null)
const agentIntegrationsOpen = ref(false)
const agentIntegrationsBusy = ref(false)
const agentIntegrationsErr = ref('')
const AGENT_INTEGRATION_GROUPS = [
  {
    id: 'detect',
    title: '端上 · 检测引擎',
    hint: '影响 Agent 本机 CPU；EVM/AMSI/内存 YARA 对 PowerShell、LOLBin 样本最相关。',
    keys: ['evm', 'ptm', 'amsi', 'api_etw', 'memory_scan'],
  },
  {
    id: 'collect',
    title: '端上 · 采集与监控',
    hint: 'Windows 使用 ETW/Winlog；Linux 使用 Journald 定向安全日志。WMI 默认关闭。',
    keys: ['etw', 'winevent', 'wmi_process', 'fim', 'registry', 'linux_journal'],
  },
  {
    id: 'compliance',
    title: '端上 · 合规与基线',
    keys: ['sca', 'rootcheck'],
  },
]
const SERVER_DETECTION_UI_KEYS = ['evm_ingest', 'elastic_evm_ingest', 'lolbin_ingest']
const ruleForm = ref(emptyRuleForm())
let timer = null

const ABPROC_FIELD_OPTS = ['name', 'path', 'command_line', 'parent_name', 'child_names', 'user', 'summary']
const ABNET_FIELD_OPTS = ['remote_ip', 'host', 'dest_key', 'url', 'process_name', 'process_path', 'remote_port', 'summary']

function emptyRuleForm() {
  return {
    title: '',
    severity: 'high',
    modules: ['process'],
    fieldsText: 'path,command_line,name',
    patternsText: '',
    excludePatternsText: '',
    fileExts: [],
    fileExtsText: '',
    signedFilter: '',
    pathPrefixesText: '',
    processNameContains: '',
    parentNameContains: '',
    childNameContains: '',
    userContains: '',
    remotePortsText: '',
    elevatedOnly: false,
    requireUnsignedModule: false,
    onlyNew: false,
    onlyOverseas: false,
    onlyInternal: false,
    internalScan: false,
    minInternalHosts: 8,
    match: 'substring',
    enabled: true,
    note: '',
    etype: '',
  }
}

const isEditingSensor = computed(() => !!(
  editingRule.value && (editingRule.value.builtin || editingRule.value.source === 'sensor')
))

const isEditingElastic = computed(() => !!(
  editingRule.value && isElasticRule(editingRule.value) && !isEditingSensor.value
))

const isEditingEvmOnly = computed(() => !!(
  isEditingElastic.value && (editingRule.value?.rule_channel === 'evm' || /\.(evm|fim)$/i.test(String(editingRule.value?.id || '')))
))

const elasticOfficialDetail = ref(null)
const elasticOfficialBusy = ref(false)

function emptySeqForm() {
  return {
    title: '',
    severity: 'high',
    window_sec: 120,
    enabled: true,
    note: '',
    steps: [
      { etype_contains: 'process', summary_contains: '', name_regex: '' },
      { etype_contains: 'process', summary_contains: '', name_regex: '' },
    ],
  }
}

const editingSeq = ref(null)
const seqCreating = ref(false)
const seqSaving = ref(false)
const seqFormError = ref('')
const seqForm = ref(emptySeqForm())

const suggestedFields = computed(() => {
  if (isEditingSensor.value) {
    return [
      'summary', 'path', 'name', 'command_line', 'process_name',
      'user', 'signed', 'remote', 'query', 'script_block',
    ]
  }
  const set = new Set()
  for (const m of ruleForm.value.modules || []) {
    for (const f of FIELD_BY_MODULE[m] || []) set.add(f)
  }
  return [...set]
})
const fieldsSet = computed(() => new Set(
  String(ruleForm.value.fieldsText || '').split(/[,;\s]+/).map((x) => x.trim()).filter(Boolean),
))

const { onlineCount, ovAgentTotal, overviewSparkTl, overviewSparkDns, overviewTopMalware, recentThreats, ovStatus, ovSevDist, ovTrend, ovTopHosts } = useOverviewDisplay({ agents, allEvents, overviewStats })

async function loadOverview() {
  try {
    overviewStats.value = await getEdrOverview(45)
  } catch {
    overviewStats.value = {}
  }
  try {
    const fd = await getFleetDrift(45)
    const map = {}
    for (const it of fd?.items || []) {
      if (it?.agent_id) map[it.agent_id] = it
    }
    fleetDriftByAgent.value = map
  } catch {
    fleetDriftByAgent.value = {}
  }
  loadAgentSyncManifest({ silent: true }).catch(() => {})
}

function agentDriftRow(agentId) {
  return fleetDriftByAgent.value?.[agentId] || null
}

function agentDriftLine(agent) {
  const d = agentDriftRow(agent?.agent_id)
  if (!d?.drift) return ''
  const parts = []
  if (d.missing?.length) parts.push(`缺失: ${d.missing.join(',')}`)
  if (d.failed?.length) parts.push(`失败: ${d.failed.join(',')}`)
  if (d.degraded?.length) parts.push(`降级: ${d.degraded.join(',')}`)
  if (d.sync_drift) parts.push(`sync ${d.local_sync_rev}<${d.server_sync_rev}`)
  if (d.policy_drift) parts.push('PolicyApplied 未收敛')
  return `Fleet 漂移 · ${parts.join(' · ')}`
}

function parseCmdResult(cmd) {
  if (!cmd) return {}
  let r = cmd.result_json ?? cmd.result
  if (typeof r === 'string' && r.trim()) {
    try { r = JSON.parse(r) } catch { r = {} }
  }
  return r && typeof r === 'object' ? r : {}
}

function setAutoEnrichOnLoad(on) {
  autoEnrichOnLoad.value = !!on
  localStorage.setItem('edr_auto_enrich_events', on ? '1' : '0')
}

async function maybeAutoEnrichEvents() {
  if (!autoEnrichOnLoad.value || !isAdmin.value) return
  try {
    await enrichEventDetails(120)
    await loadEvents(false)
  } catch { /* ignore */ }
}

async function requestDiagnostics(a) {
  if (!a?.agent_id || diagBusy.value) return
  diagBusy.value = true
  error.value = ''
  try {
    const r = await createAgentCommand(a.agent_id, 'collect_diagnostics', {})
    const cmdId = r?.item?.id || r?.id
    if (!cmdId) {
      okMsg.value = '诊断任务已下发'
      return
    }
    okMsg.value = `诊断采集中… (#${cmdId.slice(0, 8)})`
    for (let i = 0; i < 45; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 2500))
      const lr = await listAgentCommands(a.agent_id)
      const cmd = (lr?.items || []).find((x) => x.id === cmdId)
      if (!cmd) continue
      if (cmd.status === 'failed') {
        throw new Error('诊断采集失败')
      }
      if (cmd.status === 'done') {
        const meta = parseCmdResult(cmd)
        if (meta.stored || meta.download_command_id) {
          await downloadAgentDiagnostics(a.agent_id, cmdId)
          okMsg.value = `诊断包已下载 · ${meta.filename || 'zip'} (${fmtSize(meta.size)})`
        } else {
          okMsg.value = '诊断已完成，但服务端未收到 zip，请稍后重试'
        }
        return
      }
    }
    okMsg.value = `指令 #${cmdId.slice(0, 8)} 仍在执行，可稍后在终端页再次点击「诊断包」`
  } catch (e) {
    error.value = e?.message || String(e)
  } finally {
    diagBusy.value = false
  }
}
const filteredAgents = computed(() => {
  const s = q.value.trim().toLowerCase()
  if (!s) return agents.value
  return agents.value.filter((a) => `${a.hostname || ''} ${a.ip || ''} ${a.agent_id || ''}`.toLowerCase().includes(s))
})
const ovTactics = computed(() => {
  const cnt = {}
  for (const e of allEvents.value) {
    const t = guessAttck(e.title, e.module).tactic
    if (t) cnt[t] = (cnt[t] || 0) + 1
  }
  return Object.entries(TACTIC_CN).map(([key, label]) => ({ key, label, count: cnt[key] || 0 }))
})
function isThreatSev(s) {
  return s === 'critical' || s === 'high'
}
function agentGroupIdOf(agentId) {
  const hit = (groupItems.value || []).find((g) => (g.agent_ids || []).includes(agentId))
  return hit?.id || ''
}
function agentOsOf(agentId) {
  const a = agents.value.find((x) => x.agent_id === agentId)
  return a?.os_family || '—'
}
function eventUserHint(e) {
  try {
    const raw = parseEventEvidence(e)
    const flat = evidenceFlatOf(raw)
    const u = String(flat.user || flat.username || flat.account || '').trim()
    if (u) return u.includes('\\') ? u.split('\\').pop() : u
    const p = String(flat.path || flat.image || flat.command_line || e.detail || '')
    const m = p.match(/\\Users\\([^\\]+)\\/i)
    return m ? m[1] : '—'
  } catch {
    return '—'
  }
}
const bhOsOptions = computed(() => {
  const s = new Set()
  for (const a of agents.value) {
    if (a.os_family) s.add(a.os_family)
  }
  return [...s]
})
const behaviorEvents = computed(() => {
  let list = [...allEvents.value]
  if (behaviorCat.value) list = list.filter((e) => catOf(e) === behaviorCat.value)
  if (behaviorSev.value) list = list.filter((e) => e.severity === behaviorSev.value)
  if (bhNature.value === 'threat') list = list.filter((e) => isThreatSev(e.severity))
  if (bhNature.value === 'risk') list = list.filter((e) => !isThreatSev(e.severity))
  if (bhAgentId.value) list = list.filter((e) => e.agent_id === bhAgentId.value)
  if (bhGroup.value) list = list.filter((e) => agentGroupIdOf(e.agent_id) === bhGroup.value)
  if (bhOs.value) list = list.filter((e) => agentOsOf(e.agent_id) === bhOs.value)
  if (bhTactic.value) list = list.filter((e) => guessAttck(e.title, e.module).tactic === bhTactic.value)
  const q = bhQ.value.trim().toLowerCase()
  if (q) {
    list = list.filter((e) => `${e.title || ''} ${e.hostname || ''} ${e.detail || ''}`.toLowerCase().includes(q))
  }
  return list
})
const bhPageCount = computed(() => Math.max(1, Math.ceil(behaviorEvents.value.length / bhPageSize.value)))
const pagedBhEvents = computed(() => {
  const start = (bhPage.value - 1) * bhPageSize.value
  return behaviorEvents.value.slice(start, start + bhPageSize.value)
})
watch([behaviorEvents, bhPageSize], () => {
  if (bhPage.value > bhPageCount.value) bhPage.value = bhPageCount.value
})
const bhThreatN = computed(() => allEvents.value.filter((e) => isThreatSev(e.severity)).length)
const bhRiskN = computed(() => allEvents.value.filter((e) => !isThreatSev(e.severity)).length)
const bhTopThreats = computed(() => {
  const m = new Map()
  for (const e of allEvents.value) {
    const t = String(e.title || '未知').slice(0, 80)
    m.set(t, (m.get(t) || 0) + 1)
  }
  return [...m.entries()].map(([title, count]) => ({ title, count })).sort((a, b) => b.count - a.count).slice(0, 8)
})
const bhTopMax = computed(() => bhTopThreats.value[0]?.count || 1)
const bhTacticRing = computed(() => {
  const cnt = {}
  for (const e of allEvents.value) {
    const t = guessAttck(e.title, e.module).tactic
    if (t) cnt[t] = (cnt[t] || 0) + 1
  }
  return TACTIC_STAGE.map((s) => ({
    ...s,
    label: TACTIC_CN[s.key] || s.stageLabel,
    count: cnt[s.key] || 0,
  }))
})
const bhTacticHitN = computed(() => bhTacticRing.value.filter((t) => t.count > 0).length)
const bhWavePath = computed(() => {
  const n = 12
  const w = 720
  const pad = 36
  const pts = []
  for (let i = 0; i < n; i++) {
    const x = pad + (i * (w - pad * 2)) / (n - 1)
    const y = i % 2 === 0 ? 42 : 98
    pts.push([x, y])
  }
  let d = `M ${pts[0][0]} ${pts[0][1]}`
  for (let i = 1; i < pts.length; i++) {
    const [x0, y0] = pts[i - 1]
    const [x1, y1] = pts[i]
    const cx = (x0 + x1) / 2
    d += ` C ${cx} ${y0}, ${cx} ${y1}, ${x1} ${y1}`
  }
  return d
})
function bhWaveNodeStyle(i, t) {
  const n = 12
  const pct = n <= 1 ? 50 : (i / (n - 1)) * 100
  const top = i % 2 === 0 ? '28%' : '72%'
  const c = t?.color || '#e11d2e'
  return {
    left: `${pct}%`,
    top,
    background: t?.count ? `linear-gradient(145deg, ${c}, ${c}cc)` : undefined,
  }
}
function stageIconPath(icon) {
  return STAGE_ICON_PATH[icon] || STAGE_ICON_PATH.key
}
const bhHostList = computed(() => {
  const m = new Map()
  for (const e of behaviorEvents.value) {
    const r = m.get(e.agent_id) || {
      agent_id: e.agent_id,
      hostname: e.hostname || short(e.agent_id),
      count: 0,
      online: !!agents.value.find((a) => a.agent_id === e.agent_id)?.online,
    }
    r.count += 1
    m.set(e.agent_id, r)
  }
  return [...m.values()].sort((a, b) => b.count - a.count)
})
function bhBarPct(n, max) {
  const m = max != null ? max : Math.max(bhThreatN.value + bhRiskN.value, 1)
  return Math.max(4, Math.round((Number(n || 0) / m) * 100))
}
function resetBhFilters() {
  bhNature.value = ''
  bhGroup.value = ''
  bhOs.value = ''
  bhQ.value = ''
  bhTactic.value = ''
  bhAgentId.value = ''
  behaviorSev.value = ''
  behaviorCat.value = ''
  bhPage.value = 1
}
function behaviorKind(e) {
  const t = String(e?.title || '')
  if (/规则命中/.test(t)) return '规则'
  if (/IOC|情报/.test(t)) return 'IOC'
  if (/序列|链式/.test(t)) return '序列'
  if (/ETW|可疑目录|DLL|注册表|FIM|持久化|远程线程|内核/.test(t)) return '传感器'
  const m = String(e?.module || '')
  if (['timeline', 'etw', 'kernel', 'registry', 'image', 'inject', 'dns', 'account', 'audit', 'script'].includes(m)) return '传感器'
  return '告警'
}
const recentRiskTimeline = computed(() => {
  const sevOk = new Set(['critical', 'high', 'medium'])
  const known = new Set((agents.value || []).map((a) => a.agent_id).filter(Boolean))
  return (timelineItems.value || [])
    .filter((t) => known.has(t.agent_id) && sevOk.has(String(t.severity || '').toLowerCase()))
    .slice(0, 8)
})
function selectHostGroup(gid) {
  const g = HOST_TAB_GROUPS.find((x) => x.id === gid)
  if (!g) return
  hostTabGroup.value = gid
  if (gid === 'inventory') snapView.value = 'all'
  const cur = module.value
  if (g.mods.length && !g.mods.includes(cur)) {
    loadSnap(g.mods[0])
  }
}
function syncHostTabGroup(mod) {
  const hit = HOST_TAB_GROUPS.find((g) => g.mods.includes(mod))
  if (hit) hostTabGroup.value = hit.id
}

function refreshHostDetail() {
  loadSnap(module.value)
}
const hostsWithAlert = computed(() => {
  const ids = new Set(allEvents.value.map((e) => e.agent_id))
  return agents.value.filter((a) => ids.has(a.agent_id)).length
})
const hostAlerts = computed(() => {
  if (!selected.value) return []
  return allEvents.value.filter((e) => e.agent_id === selected.value.agent_id && (e.status || 'open') === 'open').slice(0, 12)
})
const hostRiskItems = ref([])
const hostRiskLoading = ref(false)
const hostSensorLabel = computed(() => {
  const kinds = new Set((hostRiskItems.value || []).map((x) => x.channel).filter(Boolean))
  if (kinds.has('kernel')) return '内核通道'
  if (kinds.has('etw')) return 'ETW'
  if (kinds.has('wmi') || kinds.has('live')) return 'WMI 实时'
  return '快照 / 轮询'
})
function alertCount(agentId) {
  return allEvents.value.filter((e) => e.agent_id === agentId).length
}
function riskChannel(etype) {
  const e = String(etype || '')
  if (e.includes('kernel')) return 'kernel'
  if (e.includes('etw')) return 'etw'
  if (e.includes('live') || e.includes('wmi')) return 'wmi'
  return 'poll'
}
function isSuspiciousTl(t) {
  const sev = String(t.severity || 'info')
  if (['medium', 'high', 'critical'].includes(sev)) return true
  const et = String(t.etype || '')
  if (/remote_thread|protect_block|image_load|file_write|可疑|临时|Public|inject/i.test(`${et} ${t.summary || ''}`)) return true
  return false
}
async function loadHostRisk() {
  if (!selected.value?.agent_id) {
    hostRiskItems.value = []
    return
  }
  hostRiskLoading.value = true
  try {
    const aid = selected.value.agent_id
    const r = await listTimeline({ agentId: aid, limit: 120 })
    const tl = (r?.items || []).filter(isSuspiciousTl).slice(0, 20).map((t) => ({
      key: `tl-${t.id}`,
      kind: 'timeline',
      kindLabel: etypeLabel(t.etype),
      severity: t.severity || 'medium',
      title: t.summary || etypeLabel(t.etype),
      ts: t.ts || t.created_at,
      channel: riskChannel(t.etype),
      raw: t,
    }))
    const threats = hostAlerts.value.map((e) => ({
      key: `ev-${e.id}`,
      kind: 'threat',
      kindLabel: '威胁',
      severity: e.severity || 'high',
      title: e.title,
      ts: e.created_at,
      channel: '',
      raw: e,
    }))
    hostRiskItems.value = [...threats, ...tl]
      .sort((a, b) => String(b.ts || '').localeCompare(String(a.ts || '')))
      .slice(0, 24)
  } catch {
    hostRiskItems.value = hostAlerts.value.map((e) => ({
      key: `ev-${e.id}`,
      kind: 'threat',
      kindLabel: '威胁',
      severity: e.severity || 'high',
      title: e.title,
      ts: e.created_at,
      channel: '',
      raw: e,
    }))
  } finally {
    hostRiskLoading.value = false
  }
}
function openHostRiskItem(it) {
  if (it.kind === 'threat' && it.raw?.id) {
    openEvent(it.raw)
    return
  }
  if (it.kind === 'timeline') {
    openTimelineFor(selected.value?.agent_id)
    tlOpenId.value = it.raw?.id || null
  }
}
function agentIp(agentId) {
  return agents.value.find((a) => a.agent_id === agentId)?.ip || '—'
}
const ruleCountLabel = computed(() => {
  const n = ruleStats.value?.enabled ?? agentRules.value.filter((r) => r.enabled).length
  return n != null ? String(n) : '—'
})

const MODULE_CAT = {
  registry: 'persist', service: 'persist', task: 'persist', startup: 'persist',
  process: 'proc', inject: 'proc', image: 'proc', memory: 'proc', kernel: 'proc',
  file: 'file', network: 'net', dns: 'net', listen: 'net',
  account: 'account', audit: 'account', user: 'account',
  script: 'script', ioc: 'ioc', sequence: 'rule',
}
const ETYPE_CAT = [
  [/^(registry_|persist_|win_service|win_task)/, 'persist'],
  [/^(process_|remote_thread|image_load|driver_load|protect_block)/, 'proc'],
  [/^(file_|fim_)/, 'file'],
  [/^(network_|dns_)/, 'net'],
  [/^(win_logon|win_explicit|win_account|win_password|win_group|win_special|win_audit)/, 'account'],
  [/^win_ps_/, 'script'],
]
function catOf(e) {
  const t = String(e?.title || '')
  if (/IOC|情报/.test(t)) return 'ioc'
  if (/规则命中|行为序列|序列命中/.test(t)) return 'rule'
  const byMod = MODULE_CAT[String(e?.module || '').toLowerCase()]
  if (byMod) return byMod
  const m = String(e?.detail || '').match(/"etype":\s*"([a-z_]+)"/)
  if (m) {
    const hit = ETYPE_CAT.find(([re]) => re.test(m[1]))
    if (hit) return hit[1]
  }
  if (/注册表|持久化|服务安装|计划任务/.test(t)) return 'persist'
  if (/进程|注入|DLL|远程线程/.test(t)) return 'proc'
  if (/文件|FIM/.test(t)) return 'file'
  if (/外联|DNS|网络/.test(t)) return 'net'
  if (/登录|账号|密码|加入.*组|日志被清空/.test(t)) return 'account'
  if (/PowerShell|脚本/.test(t)) return 'script'
  return 'other'
}

const FOCUS_DEFS = [
  { key: 'persist', label: '持久化 / 注册表', short: '持', color: '#e11d2e' },
  { key: 'proc', label: '进程 / 注入 / DLL', short: '进', color: '#ff6a00' },
  { key: 'file', label: '文件落地', short: '文', color: '#d97706' },
  { key: 'net', label: '网络 / DNS', short: '网', color: '#0e7490' },
  { key: 'account', label: '账号与登录', short: '账', color: '#7a5af8' },
  { key: 'script', label: '脚本执行', short: '脚', color: '#2563eb' },
  { key: 'ioc', label: '威胁情报', short: '情', color: '#b42318' },
  { key: 'rule', label: '规则 / 序列', short: '规', color: '#475467' },
]
const focusCats = computed(() => FOCUS_DEFS.map((d) => {
  const list = allEvents.value.filter((e) => e.status !== 'ignored' && catOf(e) === d.key)
  return { ...d, count: list.length, hosts: new Set(list.map((e) => e.agent_id)).size }
}))

const liveAgo = computed(() => {
  void nowTick.value
  if (!lastSyncAt.value) return '等待同步'
  const s = Math.max(0, Math.floor((nowTick.value - lastSyncAt.value) / 1000))
  if (s < 3) return '刚刚'
  if (s < 60) return `${s}s 前`
  return `${Math.floor(s / 60)}m 前`
})

const childProcesses = computed(() => {
  if (module.value !== 'process' || !snapRow.value) return []
  const pid = Number(snapRow.value.pid)
  if (!pid) return []
  return (snap.value?.items || []).filter((r) => Number(r.ppid) === pid).slice(0, 24)
})

const eventAgents = computed(() => {
  const ids = new Set(filteredEvents.value.map((e) => e.agent_id))
  return agents.value.filter((a) => ids.has(a.agent_id))
})
const malwareFileStats = computed(() => {
  const list = events.value.filter(isMalwareFileEvent)
  return {
    total: list.length,
    hosts: new Set(list.map((e) => e.agent_id)).size,
    high: list.filter((e) => e.severity === 'critical' || e.severity === 'high').length,
    hostIds: [...new Set(list.map((e) => e.agent_id).filter(Boolean))],
  }
})
const malwareStatFocus = ref('')
function onMalwareStatClick(kind) {
  if (malwareStatFocus.value === kind) {
    malwareStatFocus.value = ''
    if (kind === 'high') eventSevFilter.value = ''
    if (kind === 'hosts' || kind === 'all') eventAgentId.value = ''
    return
  }
  malwareStatFocus.value = kind
  if (kind === 'all') {
    eventSevFilter.value = ''
    eventAgentId.value = ''
  } else if (kind === 'high') {
    eventSevFilter.value = ''
    eventAgentId.value = ''
  } else if (kind === 'hosts') {
    eventSevFilter.value = ''
    const ids = malwareFileStats.value.hostIds || []
    eventAgentId.value = ids.length === 1 ? ids[0] : ''
  }
  evtPage.value = 1
}
const eventFiltersActive = computed(() => {
  const on = eventFiltersOn.value || {}
  return Boolean(
    eventAgentId.value
    || focusKey.value
    || on.name || on.ioc || on.group || on.type || on.sev
    || (page.value === 'malware' && eventSevFilter.value)
    || eventListScope.value,
  )
})
const eventServerTotal = ref(null)
const eventWorkingSetIncomplete = computed(() => eventServerTotal.value == null ? allEvents.value.length >= 500 : eventServerTotal.value > allEvents.value.length)
const filteredEvents = computed(() => {
  let list = [...events.value].filter((e) => e.status !== 'ignored')
  if (page.value === 'malware') list = list.filter(isMalwareFileEvent)
  if (eventListScope.value) list = list.filter((e) => eventMatchesListScope(e, eventListScope.value))
  if (eventAgentId.value) list = list.filter((e) => e.agent_id === eventAgentId.value)
  const on = eventFiltersOn.value || {}
  const typeKey = on.type || focusKey.value
  if (typeKey && page.value !== 'malware') list = list.filter((e) => catOf(e) === typeKey)
  if (page.value === 'malware' && malwareStatFocus.value === 'high') {
    list = list.filter((e) => e.severity === 'critical' || e.severity === 'high')
  } else {
    const sev = on.sev || (page.value === 'malware' ? eventSevFilter.value : '')
    if (sev) list = list.filter((e) => e.severity === sev)
  }
  if (on.group) {
    const g = (groupItems.value || []).find((x) => String(x.id) === String(on.group))
    const ids = new Set((g?.agent_ids || []).map(String))
    if (ids.size) list = list.filter((e) => ids.has(String(e.agent_id)))
    else list = []
  }
  if (on.name) {
    const q = on.name
    list = list.filter((e) => eventSearchText(e).includes(q))
  }
  if (on.ioc) {
    const q = on.ioc
    list = list.filter((e) => {
      const blob = eventIntelText(e)
      if (!blob.includes(q)) return false
      // 情报外联：优先 IOC / 网络类，也允许标题直接带该 IP/域名
      const c = catOf(e)
      return c === 'ioc' || c === 'net' || /IOC|情报|外联|DNS/i.test(String(e.title || ''))
    })
  }
  const { key, dir } = eventSort.value
  const sevRank = { critical: 5, high: 4, medium: 3, low: 2, info: 1 }
  list.sort((a, b) => {
    let av = a[key]
    let bv = b[key]
    if (key === 'severity') {
      av = sevRank[a.severity] || 0
      bv = sevRank[b.severity] || 0
    } else if (key === 'hit_count') {
      av = eventLogCount(a)
      bv = eventLogCount(b)
    }
    if (av === bv) return (b.id || 0) - (a.id || 0)
    if (av == null) return 1
    if (bv == null) return -1
    const cmp = av > bv ? 1 : -1
    return dir === 'asc' ? cmp : -cmp
  })
  return list
})
const evtPage = ref(1)
const evtPageSize = ref(20)
const evtPageCount = computed(() => Math.max(1, Math.ceil(filteredEvents.value.length / evtPageSize.value)))
const pagedEvents = computed(() => {
  const start = (evtPage.value - 1) * evtPageSize.value
  return filteredEvents.value.slice(start, start + evtPageSize.value)
})
watch([
  () => eventAgentId.value,
  () => focusKey.value,
  () => eventSevFilter.value,
  () => eventFiltersOn.value,
  () => eventListScope.value,
  () => eventSort.value.key,
  () => eventSort.value.dir,
], () => {
  evtPage.value = 1
})
watch(() => eventSevFilter.value, (sev) => {
  if (sev && malwareStatFocus.value === 'high') malwareStatFocus.value = ''
})
watch(page, (id) => {
  if (id !== 'malware' && malwareStatFocus.value) malwareStatFocus.value = ''
})
watch(filteredEvents, () => {
  if (evtPage.value > evtPageCount.value) evtPage.value = evtPageCount.value
})
const allEventsSelected = computed(() => (
  pagedEvents.value.length > 0
  && pagedEvents.value.every((e) => selectedEventIds.value.includes(e.id))
))

function baseName(p) {
  const s = String(p || '')
  const i = Math.max(s.lastIndexOf('\\'), s.lastIndexOf('/'))
  return i >= 0 ? s.slice(i + 1) : s
}
const IOC_TYPE_CN = { ip: 'IP', domain: '域名', file_hash: '文件哈希', hash: '哈希', url: 'URL' }
const LOGON_TYPE_CN = { 2: '交互式', 3: '网络', 4: '批处理', 5: '服务', 7: '解锁', 8: '明文网络', 9: '新凭据', 10: '远程桌面', 11: '缓存' }
// 按事件类型给出：发起进程 → 威胁对象 → 匹配特征，以及侧栏「对象信息」行
function describeEvidence(ev) {
  if (!ev || typeof ev !== 'object') return null
  const et = String(ev.etype || '')
  const actorOf = (name, pid, path) => (name || pid ? { name: name || '', pid: pid ?? '', path: path || '' } : null)
  const row = (k, v, mono = false) => (v == null || v === '' ? null : { k, v: String(v), mono })
  const out = (o) => ({ ...o, rows: (o.rows || []).filter(Boolean) })
  const cmdExec = String(ev.command_line || ev.command || '').trim()
  const scriptBlock = String(ev.script_block || ev.payload || '').trim()
  const ruleHint = String(ev.rule_title || ev.rule_id || ev.rule_source || '')
  const scriptLike = /^win_ps_/.test(et)
    || (cmdExec && /powershell|pwsh|wscript|cscript|mshta|scriptblock|frombase64string|-enc\b|\.ps1|\.vbs/i.test(cmdExec))
    || (scriptBlock.length > 0)
  if (scriptLike && (cmdExec || scriptBlock || ev.rule_id || /EVM|LOLBin|规则命中/i.test(ruleHint))) {
    const body = scriptBlock || cmdExec
    const proc = ev.process_name || ev.name || baseName(ev.path || ev.image || parseExeFromCommandLine(cmdExec).path)
    return out({
      edge: scriptBlock ? '执行脚本' : '脚本/命令执行',
      title: proc || '脚本解释器',
      sub: body.slice(0, 160),
      matched: String(ev.matched || body).slice(0, 260),
      rows: [
        scriptBlock ? row('脚本块内容', scriptBlock, true) : null,
        cmdExec ? row('命令行', cmdExec, true) : null,
        row('匹配片段', ev.matched, true),
        row('规则', ev.rule_title || ev.rule_id),
        row('规则来源', ev.rule_source),
        row('进程', proc),
        row('路径', ev.path || ev.image, true),
        row('父进程', ev.parent_name),
        row('脚本路径', ev.path, true),
        row('脚本块 ID', ev.script_block_id, true),
        row('用户', ev.user),
      ],
    })
  }
  if (ev.ioc_value) {
    const fams = String(ev.malware || '').split(',').map((x) => x.trim()).filter(Boolean)
    return out({
      edge: '命中情报', actor: actorOf(ev.process_name, ev.pid, ev.path),
      title: ev.ioc_value, sub: `${IOC_TYPE_CN[ev.ioc_type] || ev.ioc_type || 'IOC'}${fams.length ? ` · ${fams.slice(0, 3).join(', ')}${fams.length > 3 ? ' 等' : ''}` : ''}`,
      matched: `${ev.ioc_type || 'ioc'}=${ev.ioc_value}`,
      rows: [row('情报值', ev.ioc_value, true), row('情报类型', IOC_TYPE_CN[ev.ioc_type] || ev.ioc_type), row('恶意家族', ev.malware),
        row('情报来源', ev.intel_source), row('触发事件', ev.trigger), row('发起进程', ev.process_name), row('远程', ev.remote, true), row('域名', ev.domain || ev.query, true)],
    })
  }
  if (/^(remote_thread|process_access)/.test(et)) {
    const src = baseName(ev.path) || ev.process_name || ''
    const dst = baseName(ev.target_path) || (ev.target_pid ? `PID ${ev.target_pid}` : '目标进程')
    return out({
      edge: et.startsWith('process_access') ? '打开进程' : '远程线程', actor: actorOf(src, ev.pid, ev.path),
      title: dst, sub: ev.target_path || '', meta: [ev.target_pid ? { k: 'PID', v: ev.target_pid } : null, ev.access ? { k: '权限', v: ev.access } : null, ev.start_address ? { k: '起始地址', v: ev.start_address } : null].filter(Boolean),
      matched: `${src} → ${dst}${ev.access ? ` (${ev.access})` : ''}`,
      rows: [row('源进程', ev.path || src, true), row('目标进程', ev.target_path || dst, true), row('目标 PID', ev.target_pid), row('访问权限', ev.access, true), row('起始地址', ev.start_address, true), row('调用栈', ev.call_trace, true)],
    })
  }
  if (/^network_/.test(et)) {
    const target = ev.domain || ev.remote || ev.remote_ip || ''
    return out({
      edge: '外联', actor: actorOf(ev.process_name, ev.pid),
      title: target || '远程地址', sub: ev.domain ? (ev.remote || '') : (ev.proto || ''),
      matched: ev.domain ? `${ev.domain} (${ev.remote || ev.remote_ip || ''})` : (ev.remote || ''),
      rows: [row('进程', ev.process_name), row('远程', ev.remote || ev.remote_ip, true), row('域名', ev.domain, true), row('本地', ev.local, true), row('协议', ev.proto)],
    })
  }
  if (et === 'dns_nx_burst') {
    const s = Array.isArray(ev.samples) ? ev.samples : []
    return out({
      edge: 'DNS 解析', actor: actorOf(ev.process_name, ev.pid),
      title: `${ev.nx_count || s.length} 个域名解析失败`, sub: s.slice(0, 3).join(', '),
      matched: s.slice(0, 5).join(', '),
      rows: [row('进程', ev.process_name), row('失败数', ev.nx_count), row('统计窗口(秒)', ev.window_sec), row('样本域名', s.join(', '), true)],
    })
  }
  if (/^dns_/.test(et)) {
    const ans = Array.isArray(ev.answers) ? ev.answers.join(', ') : ev.answers
    return out({
      edge: 'DNS 解析', actor: actorOf(ev.process_name, ev.pid),
      title: ev.query || ev.domain || '域名', sub: [ev.status_name, ans].filter(Boolean).join(' · '),
      matched: ev.query || ev.domain || '',
      rows: [row('查询域名', ev.query || ev.domain, true), row('记录类型', ev.qtype_name || ev.type), row('结果', ev.status_name), row('解析地址', ans, true), row('DGA 分数', ev.dga_score), row('进程', ev.process_name)],
    })
  }
  if (/^(image_load|driver_load)/.test(et)) {
    return out({
      edge: et.startsWith('driver') ? '加载驱动' : '加载', actor: et.startsWith('driver') ? null : actorOf(ev.host_process || ev.process_name, ev.pid),
      title: ev.name || ev.module_name || baseName(ev.path), sub: ev.path || ev.image || '',
      matched: ev.path || ev.image || '',
      rows: [row('模块', ev.name || ev.module_name), row('路径', ev.path || ev.image, true), row('签名', ev.signed), row('签名者', ev.signer), row('宿主进程', ev.host_process || ev.process_name)],
    })
  }
  if (/^(file_|fim_)/.test(et)) {
    const taskExe = ev.task_execute || ev.payload_path || ev.shortcut_target || ev.shortcut_url
    const taskDef = ev.task_def_path || (String(ev.label || '').includes('计划') ? ev.path : '')
    const title = taskExe ? baseName(taskExe) : (ev.name || baseName(ev.path))
    const matched = taskExe || ev.matched || ev.path || ''
    return out({
      edge: /delete/.test(et) ? '删除' : (/modify|rename/.test(et) ? '修改' : '创建'), actor: actorOf(ev.process_name, ev.pid),
      title,
      sub: taskExe ? `${taskExe}${ev.task_workdir || ev.shortcut_workdir ? ' · ' + (ev.task_workdir || ev.shortcut_workdir) : ''}` : (ev.path || ''),
      matched,
      rows: [
        row('任务载荷', ev.task_execute, true),
        row('快捷方式目标', ev.shortcut_target || ev.shortcut_url, true),
        row('快捷方式路径', ev.shortcut_path, true),
        row('工作目录', ev.task_workdir || ev.shortcut_workdir || ev.working_directory, true),
        row('命令行', ev.task_command_line || ev.command_line, true),
        row('脚本摘要', ev.script_snippet, true),
        row('可疑关键词', Array.isArray(ev.script_suspicious) ? ev.script_suspicious.join(', ') : ev.script_suspicious),
        row('任务定义文件', taskDef || (ev.task_name ? ev.path : ''), true),
        row('任务名', ev.task_name),
        row('文件', ev.name || baseName(ev.path)),
        row('路径', ev.path, true),
        row('进程', ev.process_name),
        row('SHA256', ev.sha256, true),
        row('原 SHA256', ev.old_sha256, true),
        row('大小', ev.size),
        row('原大小', ev.old_size),
      ],
    })
  }
  if (et === 'win_task_create' || et === 'win_task_update' || et === 'win_task_ops') {
    const taskExe = ev.task_execute || ev.payload_path
    return out({
      edge: et === 'win_task_create' ? '创建计划任务' : (et === 'win_task_update' ? '更新计划任务' : '计划任务操作'),
      title: taskExe ? baseName(taskExe) : (ev.task_name || ev.task || '计划任务'),
      sub: ev.task_command_line || ev.command_line || '',
      matched: taskExe || ev.task || '',
      rows: [
        row('任务载荷', taskExe, true),
        row('工作目录', ev.task_workdir, true),
        row('命令行', ev.task_command_line, true),
        row('任务名', ev.task_name || ev.task),
        row('定义路径', ev.task_def_path, true),
      ],
    })
  }
  if (et === 'win_bits') {
    return out({
      edge: 'BITS 传输',
      title: baseName(ev.local_path) || ev.job_name || 'BITS',
      sub: ev.remote_url || ev.local_path || '',
      matched: ev.matched || ev.remote_url || ev.local_path || '',
      rows: [
        row('任务名', ev.job_name),
        row('远程 URL', ev.remote_url, true),
        row('本地路径', ev.local_path, true),
        row('所有者', ev.owner),
      ],
    })
  }
  if (et === 'win_smb') {
    return out({
      edge: 'SMB 访问',
      title: ev.share || ev.path || 'SMB',
      sub: ev.user || '',
      matched: ev.matched || ev.share || '',
      rows: [row('共享', ev.share, true), row('路径', ev.path, true), row('用户', ev.user), row('状态', ev.status)],
    })
  }
  if (/^wmi_persist_/.test(et)) {
    const payload = ev.task_execute || ev.payload_path || ev.command_line
    return out({
      edge: et.includes('delete') ? '删除 WMI 订阅' : (et.includes('modify') ? '修改 WMI 订阅' : '新增 WMI 订阅'),
      title: baseName(payload) || ev.consumer || 'WMI',
      sub: ev.command_line || ev.script_text || '',
      matched: payload || '',
      rows: [
        row('载荷', payload, true),
        row('命令行', ev.command_line, true),
        row('脚本', ev.script_text, true),
        row('Filter', ev.filter),
        row('Consumer', ev.consumer),
        row('类型', ev.consumer_type),
        row('WQL', ev.wmi_query, true),
      ],
    })
  }
  if (et === 'registry_write') {
    return out({
      edge: '写入注册表', actor: actorOf(ev.process_name, ev.pid),
      title: baseName(ev.path), sub: ev.path || '', meta: ev.value ? [{ k: '值', v: String(ev.value).slice(0, 48) }] : [],
      matched: `${ev.path || ''}${ev.value ? ` = ${ev.value}` : ''}`,
      rows: [row('注册表路径', ev.path, true), row('写入值', ev.value, true), row('进程', ev.process_name)],
    })
  }
  if (/^win_(account|password)/.test(et)) {
    return out({
      edge: et === 'win_account_create' ? '创建账号' : (et === 'win_password_reset' ? '重置密码' : '启用账号'),
      title: ev.user || '账号', sub: ev.by ? `操作者 ${ev.by}` : '', matched: `user=${ev.user || ''}`,
      rows: [row('账号', ev.user), row('操作者', ev.by)],
    })
  }
  if (et === 'win_group_add') {
    return out({
      edge: '加入组', title: `${ev.member || '成员'} → ${ev.group || '组'}`, sub: ev.group ? `组 ${ev.group}` : '',
      matched: `${ev.member || ''} → ${ev.group || ''}`, rows: [row('成员', ev.member, true), row('组', ev.group)],
    })
  }
  if (/^win_(logon|explicit_logon)/.test(et)) {
    const lt = ev.logon_type ? `${LOGON_TYPE_CN[ev.logon_type] || ''}(${ev.logon_type})` : ''
    return out({
      edge: et === 'win_logon_fail' ? '登录失败' : '登录', actor: ev.process ? actorOf(baseName(ev.process), '', ev.process) : null,
      title: ev.user || '账号', sub: [ev.ip ? `来源 ${ev.ip}` : '', lt, ev.target ? `目标 ${ev.target}` : ''].filter(Boolean).join(' · '),
      matched: `user=${ev.user || ''}${ev.ip ? ` ip=${ev.ip}` : ''}`,
      rows: [row('账号', ev.domain ? `${ev.domain}\\${ev.user}` : ev.user), row('来源 IP', ev.ip, true), row('登录类型', lt), row('状态码', ev.status, true), row('子状态码', ev.substatus, true), row('目标服务器', ev.target), row('进程', ev.process, true)],
    })
  }
  if (et === 'win_special_priv') {
    return out({ edge: '特权分配', title: ev.user || '账号', sub: ev.privileges || '', matched: ev.privileges || '', rows: [row('账号', ev.user), row('特权', ev.privileges, true)] })
  }
  if (/^win_service/.test(et)) {
    return out({
      edge: et === 'win_service_install' ? '安装服务' : '服务变更', title: ev.name || '服务', sub: ev.path || [ev.from, ev.to].filter(Boolean).join(' → ') || ev.state || '',
      matched: ev.path || ev.name || '',
      rows: [row('服务名', ev.name), row('映像路径', ev.path, true), row('运行账户', ev.account), row('启动类型', ev.start_type), row('原启动类型', ev.from), row('新启动类型', ev.to), row('状态', ev.state)],
    })
  }
  if (/^win_task/.test(et)) {
    const xml = String(ev.content || '')
    const cmd = (xml.match(/<Command>([^<]+)<\/Command>/i) || [])[1] || ''
    const args = (xml.match(/<Arguments>([^<]+)<\/Arguments>/i) || [])[1] || ''
    return out({
      edge: et === 'win_task_create' ? '创建任务' : '更新任务', title: ev.task || '计划任务', sub: [cmd, args].filter(Boolean).join(' '),
      matched: cmd || ev.task || '',
      rows: [row('任务', ev.task), row('执行程序', cmd, true), row('参数', args, true), row('任务定义', xml, true)],
    })
  }
  if (/^win_ps_/.test(et)) {
    const sb = String(ev.script_block || ev.payload || '')
    return out({
      edge: '执行脚本', title: et === 'win_ps_module' ? 'PowerShell 模块日志' : 'PowerShell 脚本块', sub: sb.slice(0, 120),
      matched: sb.slice(0, 200),
      rows: [row('脚本内容', sb, true), row('脚本路径', ev.path, true), row('脚本块 ID', ev.script_block_id, true)],
    })
  }
  if (et === 'win_audit_clear') {
    return out({ edge: '清空日志', title: 'Windows 安全日志', sub: `日志被清空（事件 ${ev.event_id || 1102}）`, matched: `event_id=${ev.event_id || 1102}`, rows: [row('日志通道', ev.channel || 'Security'), row('事件 ID', ev.event_id)] })
  }
  if (Array.isArray(ev.failed) && ev.failed.length) {
    const names = ev.failed.map((f) => {
      const t = f.title || f.id
      return t ? `未通过：${t}` : ''
    }).filter(Boolean).join('；')
    return out({
      edge: '合规检查',
      title: `SCA ${ev.count || ev.failed.length} 项未通过`,
      sub: names.slice(0, 160),
      matched: ev.matched || names,
      rows: ev.failed.slice(0, 12).map((f) => row(f.title || f.id, `${f.status || 'fail'} · ${f.id || ''}`.trim())),
    })
  }
  if (et === 'ptm_hit' || et === 'evm_hit' || et === 'sequence_hit' || Array.isArray(ev.steps)) {
    const chain = Array.isArray(ev.chain) ? ev.chain : []
    const steps = Array.isArray(ev.steps) ? ev.steps : []
    const trigger = ev.trigger && typeof ev.trigger === 'object' ? ev.trigger : null
    const chunks = chain.length ? chain : (steps.length ? steps : (trigger ? [trigger] : []))
    const first = chunks[0] || ev
    const matched = String(ev.matched || ev.chain_summary || '').trim()
      || chunks.map((c, i) => {
        const s = c.summary || c.etype || ''
        const rk = c.reg_key || c.key || c.path || ''
        return `${i + 1}) ${rk && !String(s).includes(rk) ? `${rk} ${s}` : (s || rk)}`.trim()
      }).filter(Boolean).join(' | ')
      || String(ev.source_summary || first.summary || '')
    const regPath = first.reg_key || first.key
      || (String(first.etype || '').startsWith('registry') || /注册表/.test(String(first.summary || '')) ? first.path : '')
    const hitName = first.process_name || first.name || baseName(first.path) || baseName(regPath)
      || ev.rule_title || ev.title || '行为序列'
    const edge = et === 'sequence_hit' || Array.isArray(ev.steps)
      ? '行为序列'
      : (et === 'ptm_hit' ? '行为序列 PTM' : '规则命中 EVM')
    return out({
      edge,
      actor: actorOf(first.process_name || first.name, first.pid, first.path && !String(first.path).startsWith('HK') ? first.path : ''),
      title: hitName,
      sub: matched.slice(0, 200),
      matched,
      rows: [
        row('规则 ID', ev.rule_id, true),
        row('规则标题', ev.rule_title || ev.title),
        row('规则来源', ev.rule_source),
        row('来源事件类型', ev.source_etype || first.etype),
        row('时间线摘要', ev.source_summary || first.summary || ev.chain_summary),
        row('注册表路径', regPath, true),
        row('值名称', first.value_name, true),
        row('值内容', first.value, true),
        row('进程', first.name || first.process_name),
        row('PID', first.pid),
        row('命令行', first.command_line || ev.command_line, true),
        row('远程地址', ev.remote || chunks.map((c) => c.remote || c.remote_ip).find(Boolean) || first.remote || first.remote_ip, true),
        row('域名', ev.domain || chunks.map((c) => c.domain).find(Boolean) || first.domain, true),
        row('本地地址', ev.local || chunks.map((c) => c.local).find(Boolean) || first.local, true),
        row('协议', ev.proto || chunks.map((c) => c.proto || c.protocol).find(Boolean) || first.proto),
        row('路径', (!regPath && (first.path || ev.path)) || '', true),
        ...(chunks.length
          ? chunks.flatMap((c, i) => [
            row(`序列 ${i + 1} 类型`, c.etype),
            row(`序列 ${i + 1} 摘要`, c.summary),
            row(`序列 ${i + 1} 对象`, c.reg_key || c.key || c.path || c.remote || c.remote_ip || c.domain, true),
            row(`序列 ${i + 1} 进程`, c.process_name || c.name || (c.pid != null ? `PID ${c.pid}` : '')),
          ])
          : []),
        ...((Array.isArray(ev.connections) ? ev.connections : (Array.isArray(ev.instances) ? ev.instances : []))
          .slice(0, 12)
          .flatMap((c, i) => [
            row(`外联 ${i + 1}`, c.remote || c.remote_ip || c.domain || c.summary, true),
            row(`外联 ${i + 1} 进程`, c.process_name || c.name || (c.pid != null ? `PID ${c.pid}` : '')),
          ])),
      ],
    })
  }
  if (/^persist_|^registry_/.test(et) || ev.reg_key || ev.key || ev.value_name) {
    const key = ev.key || ev.reg_key || ''
    const vn = ev.value_name || (key.includes('\\') ? key.slice(key.lastIndexOf('\\') + 1) : '')
    const matched = String(ev.matched || '').trim()
      || (key && ev.value != null && ev.value !== '' ? `${key} = ${ev.value}` : '')
      || key
      || String(ev.summary || '')
    return out({
      edge: /delete/.test(et) ? '删除持久化' : (/modify|set|write/.test(et) ? '修改持久化' : '新增持久化'),
      title: ev.label || vn || '持久化项',
      sub: matched.slice(0, 200),
      matched,
      rows: [
        row('监控点', ev.label),
        row('注册表键', key, true),
        row('值名称', vn || ev.value_name),
        row('写入值', ev.value, true),
        row('旧值', ev.old_value, true),
        row('Hive', ev.hive),
        row('变更', ev.change),
        row('摘要', ev.summary || ev.source_summary),
        row('关联进程', ev.process_name || ev.name),
        row('PID', ev.pid),
        row('命令行', ev.command_line, true),
      ],
    })
  }
  if (et === 'building_block_upgrade' || ev.building_block_upgrade) {
    const related = Array.isArray(ev.related_hits) ? ev.related_hits : []
    const rules = Array.isArray(ev.distinct_rules) ? ev.distinct_rules : []
    const matched = String(ev.matched || '').trim()
      || related.map((x) => x.title || x.rule_id || x.summary).filter(Boolean).join('；')
      || rules.join('；')
    return out({
      edge: '多阶段关联',
      title: `命中 ${rules.length || related.length || '?'} 条积木/关联`,
      sub: matched.slice(0, 200),
      matched,
      rows: [
        row('统计窗口(秒)', ev.window_sec),
        row('战术', Array.isArray(ev.tactics) ? ev.tactics.join(', ') : ev.tactics),
        row('规则列表', rules.join(', '), true),
        row('研判提示', ev.investigation),
        row('风险分', ev.risk_score),
        ...related.slice(0, 8).flatMap((x, i) => [
          row(`子告警 ${i + 1}`, x.title || x.rule_id),
          row(`子告警 ${i + 1} 摘要`, x.summary || x.command_line || x.path || x.remote, true),
          row(`子告警 ${i + 1} 进程`, x.process_name || (x.pid != null ? `PID ${x.pid}` : '')),
        ]),
      ],
    })
  }
  if (et === 'log_rule_hit' || ev.matcher === 'log_rules' || (ev.rule_id && String(ev.rule_id).startsWith('logrules'))) {
    const evidenceText = typeof ev.evidence === 'string' ? ev.evidence : ''
    const matched = String(ev.matched || evidenceText || ev.message || '').trim()
    const fromMatched = matched.match(/(?:进程创建|文件创建|外联)[^:：]*[:：]\s*([^\s·]+)/i)
    const title = ev.rule_title || (fromMatched && fromMatched[1]) || baseName(ev.path) || '日志规则命中'
    return out({
      edge: '日志规则',
      actor: actorOf(ev.process_name || (fromMatched && fromMatched[1]), ev.pid, ev.path),
      title,
      sub: matched.slice(0, 200),
      matched,
      rows: [
        row('规则', ev.rule_title || ev.rule_id, true),
        row('匹配特征', matched, true),
        row('证据摘要', evidenceText, true),
        row('消息', ev.message, true),
        row('通道', ev.channel),
        row('事件 ID', ev.event_id),
        row('级别', ev.level),
        row('进程', ev.process_name),
        row('路径', ev.path, true),
      ],
    })
  }
  if (et === 'win_bits' || ev.job_name || /bits/i.test(String(ev.source || ''))) {
    const matched = String(ev.matched || ev.job_name || ev.summary || '').trim()
    return out({
      edge: 'BITS 传输',
      title: ev.job_name || matched || 'BITS 任务',
      sub: matched.slice(0, 200),
      matched,
      rows: [
        row('任务名', ev.job_name, true),
        row('所有者', ev.owner),
        row('远程 URL', ev.remote_url, true),
        row('本地路径', ev.local_path || ev.payload_path, true),
        row('摘要', ev.summary),
        row('规则', ev.rule_title || ev.rule_id),
      ],
    })
  }
  if (/^win_(logon|logoff|explicit|account|password|group|special|audit)/.test(et) || (ev.user && ev.domain && !ev.path && !ev.command_line)) {
    const matched = String(ev.matched || ev.summary || '').trim()
    const who = ev.user || ev.member || ev.target || '账号'
    return out({
      edge: /logon/.test(et) ? '登录' : (/group/.test(et) ? '组变更' : '账号事件'),
      title: who,
      sub: matched.slice(0, 200) || [ev.domain, ev.logon_type != null ? `type=${ev.logon_type}` : ''].filter(Boolean).join(' · '),
      matched: matched || who,
      rows: [
        row('用户', ev.user),
        row('域', ev.domain),
        row('登录类型', ev.logon_type),
        row('成员', ev.member),
        row('组', ev.group),
        row('来源 IP', ev.ip),
        row('摘要', ev.summary || matched),
        row('规则', ev.rule_title || ev.rule_id),
      ],
    })
  }
  if (/^win_service/.test(et) || ev.service_name || ev.service_exe || (ev.service && (ev.from || ev.to))) {
    const title = ev.service_name || ev.name || baseName(ev.service_exe || ev.image || ev.path) || ev.service || '服务'
    const matched = String(ev.matched || ev.service_exe || ev.image || ev.path || '').trim()
      || (ev.from && ev.to ? `${ev.from} → ${ev.to}` : '')
    return out({
      edge: /config|disable|start|stop/i.test(et) || (ev.from && ev.to) ? '服务配置' : '服务安装',
      title,
      sub: matched.slice(0, 200),
      matched: matched || title,
      rows: [
        row('服务名', ev.service_name || ev.service || ev.name),
        row('显示名', ev.display_name || ev.name),
        row('映像', ev.service_exe || ev.image || ev.path, true),
        row('启动类型', ev.start_type),
        row('账户', ev.account),
        row('变更前', ev.from),
        row('变更后', ev.to),
        row('命令行', ev.command_line, true),
        row('规则', ev.rule_title || ev.rule_id),
      ],
    })
  }
  if (ev.host && (ev.process || ev.path) && (ev.port != null || ev.jitter_cv != null || ev.mean_interval_sec != null || /beacon/i.test(String(ev.summary || '')))) {
    const title = ev.process || baseName(ev.path) || ev.host
    const matched = String(ev.summary || ev.matched || `${title} → ${ev.host}${ev.port ? ':' + ev.port : ''}`).trim()
    return out({
      edge: '疑似 Beacon',
      actor: actorOf(ev.process, ev.pid, ev.path),
      title,
      sub: matched.slice(0, 200),
      matched,
      rows: [
        row('进程', ev.process || baseName(ev.path)),
        row('路径', ev.path, true),
        row('目标主机', ev.host, true),
        row('端口', ev.port),
        row('样本数', ev.samples),
        row('平均间隔(秒)', ev.mean_interval_sec),
        row('抖动 CV', ev.jitter_cv),
        row('摘要', ev.summary),
      ],
    })
  }
  // 通用兜底：避免威胁图「命中对象」空白
  {
    const title = ev.name || ev.process_name || ev.process || ev.task_name || ev.display_name
      || ev.job_name || ev.service_name || ev.module_name || ev.value_name || ev.label
      || ev.query || ev.domain || ev.remote || ev.remote_ip || ev.host || ev.user
      || baseName(ev.path || ev.image || ev.process_path || ev.payload_path || '')
      || ev.rule_title || ''
    const matched = String(ev.matched || ev.summary || ev.chain_summary || ev.message
      || (typeof ev.evidence === 'string' ? ev.evidence : '')
      || ev.path || ev.image || ev.command_line || '').trim()
    if (title || matched) {
      return out({
        edge: '规则命中',
        actor: actorOf(ev.process_name || ev.process || ev.name, ev.pid, ev.path || ev.image),
        title: title || baseName(matched) || '告警对象',
        sub: matched.slice(0, 200),
        matched: matched || title,
        rows: [
          row('名称', title),
          row('路径', ev.path || ev.image || ev.process_path, true),
          row('命令行', ev.command_line || ev.command, true),
          row('匹配特征', matched, true),
          row('摘要', ev.summary),
          row('规则', ev.rule_title || ev.rule_id),
          row('进程', ev.process_name || ev.process),
          row('PID', ev.pid),
          row('用户', ev.user),
        ],
      })
    }
  }
  return null
}
function buildMatchedHint(raw) {
  if (!raw || typeof raw !== 'object') return ''
  if (raw.matched) return String(raw.matched)
  const desc = describeEvidence(raw)
  if (desc?.matched) return desc.matched
  // 注册表
  if (raw.key || raw.reg_key || raw.value_name) {
    const parts = []
    const keyPart = String(raw.reg_key || raw.key || '')
    if (raw.hive && !keyPart.toUpperCase().startsWith(`${String(raw.hive).toUpperCase()}\\`)) parts.push(String(raw.hive))
    if (keyPart) parts.push(keyPart)
    const base = parts.filter(Boolean).join('\\')
    const vn = raw.value_name ? String(raw.value_name) : ''
    const val = raw.value != null && raw.value !== '' ? String(raw.value) : ''
    if (vn && val) return `${base || raw.key || ''} → ${vn}=${val}`
    if (vn) return `${base || raw.key || ''} → ${vn}`
    if (val) return `${base || raw.key || ''} = ${val}`
    return base || String(raw.key || '')
  }
  return String(raw.path || raw.name || raw.image || raw.command_line || raw.query || raw.domain || '')
}
function fallbackEvidenceFromTitle(title) {
  const t = String(title || '')
  let m = t.match(/^注册表[^:：]*[:：]\s*(.+)$/i)
  if (m) {
    const key = m[1].replace(/（Agent 离线期间）$/, '').trim()
    const vn = key.includes('\\') ? key.slice(key.lastIndexOf('\\') + 1) : key
    return {
      etype: 'registry_set', key, reg_key: key, value_name: vn, label: '注册表',
      source: 'title_fallback',
    }
  }
  m = t.match(/^持久化[^:：]*[:：]\s*(.+)$/i)
  if (m) {
    const key = m[1].replace(/（Agent 离线期间）$/, '').trim()
    const vn = key.includes('\\') ? key.slice(key.lastIndexOf('\\') + 1) : key
    return {
      etype: 'persist_add', key, reg_key: key, value_name: vn, label: '持久化',
      source: 'title_fallback',
    }
  }
  return null
}
function hydratePersistFields(raw) {
  if (!raw || typeof raw !== 'object') return raw
  const out = { ...raw }
  const et = String(out.etype || '')
  const isSeq = et === 'sequence_hit' || et === 'ptm_hit' || Array.isArray(out.steps)
  // 序列告警不要把 chain_summary 里的注册表路径提升成整单「注册表证据」
  if (!isSeq && !(out.key || out.reg_key)) {
    const fromSummary = String(out.summary || out.source_summary || out.matched || out.chain_summary || '')
    let m = fromSummary.match(/(?:持久化(?:新增|修改|删除)|注册表)[^:：]*[:：]\s*([^\s·]+)/i)
    if (!m) m = fromSummary.match(/\b((?:HK(?:LM|CU|CR|U|CC)|HKEY_[A-Z_]+)\\[^\s·=]+)/i)
    if (m) {
      const key = m[1].replace(/（Agent 离线期间）$/, '').trim()
      out.key = out.key || key
      out.reg_key = out.reg_key || key
      if (!out.value_name && key.includes('\\')) out.value_name = key.slice(key.lastIndexOf('\\') + 1)
      if (!out.label) out.label = '持久化'
    }
  }
  if (isSeq) {
    if (!out.matched && out.chain_summary) out.matched = String(out.chain_summary).slice(0, 500)
    if (Array.isArray(out.steps)) {
      const netFromSteps = []
      for (const s of out.steps) {
        if (!s || typeof s !== 'object') continue
        for (const k of ['pid', 'ppid', 'name', 'process_name', 'command_line', 'user', 'path', 'image', 'remote', 'remote_ip', 'domain', 'local', 'proto', 'protocol']) {
          if ((out[k] == null || out[k] === '') && s[k] != null && s[k] !== '') {
            const v = s[k]
            if (k === 'path' || k === 'image') {
              const p = String(v)
              if (p.toUpperCase().startsWith('HKLM') || p.toUpperCase().startsWith('HKCU') || p.toUpperCase().startsWith('HKEY_')) continue
            }
            out[k] = v
          }
        }
        const rk = s.reg_key || s.key || (String(s.etype || '').includes('registry') ? s.path : '')
        if (rk && !out.reg_key) {
          out.reg_key = rk
          out.key = out.key || rk
        }
        const rem = s.remote || s.remote_ip || s.domain
        if (rem || /network|dns/i.test(String(s.etype || ''))) {
          netFromSteps.push(s)
        }
      }
      if (!out.name && out.process_name) out.name = out.process_name
      if (netFromSteps.length && !(Array.isArray(out.connections) && out.connections.length) && !(Array.isArray(out.instances) && out.instances.length)) {
        out.connections = netFromSteps
      }
    }
  }
  // 频率外联（LOLBin 多次外联等）：把实例里的远程抬到顶栏
  {
    const conns = Array.isArray(out.connections) && out.connections.length
      ? out.connections
      : (Array.isArray(out.instances) ? out.instances : [])
    if (conns.length) {
      if (!out.remote && !out.remote_ip && !out.domain) {
        for (const c of conns) {
          if (!c || typeof c !== 'object') continue
          if (c.remote || c.remote_ip || c.domain) {
            if (c.remote) out.remote = c.remote
            if (c.remote_ip) out.remote_ip = c.remote_ip
            if (c.domain) out.domain = c.domain
            if (c.process_name && !out.process_name) out.process_name = c.process_name
            if (c.pid != null && out.pid == null) out.pid = c.pid
            break
          }
        }
      }
      if (Array.isArray(out.remotes) && out.remotes.length && !out.remote) {
        out.remote = out.remotes[out.remotes.length - 1]
      }
    }
  }
  if (!out.matched) out.matched = buildMatchedHint(out)
  if (!out.etype && (out.building_block_upgrade || out.related_hits)) out.etype = 'building_block_upgrade'
  return out
}
function parseEventEvidence(e) {
  if (!e) return {}
  let raw = null
  if (e.detail_obj && typeof e.detail_obj === 'object') raw = e.detail_obj
  else {
    try {
      if (String(e.detail || '').startsWith('{')) raw = JSON.parse(e.detail)
    } catch { /* JSON 被截断时走标题兜底 */ }
  }
  if (!raw || typeof raw !== 'object' || (!raw.evidence && !raw.key && !raw.path && !raw.name && !raw.reg_key && !raw.value_name && !raw.etype
    && !raw.rule_id && !raw.chain && !raw.matched && !raw.source_summary && !raw.source_etype
    && !raw.summary && !raw.building_block_upgrade && !raw.related_hits && !raw.distinct_rules
    && !raw.failed && !raw.steps && !raw.chain_summary && !raw.ioc_value && !raw.job_name
    && !raw.host && !raw.process && !raw.service_name && !raw.service)) {
    const fb = fallbackEvidenceFromTitle(e.title)
    if (fb) {
      return { ...fb, evidence: fb, matched: buildMatchedHint(fb) }
    }
    if (!raw || typeof raw !== 'object') return {}
  }
  // evidence 有时是字符串摘要（日志规则），不是对象
  if (typeof raw.evidence === 'string') {
    const hydrated = hydratePersistFields({
      ...raw,
      matched: raw.matched || raw.evidence,
      evidence_text: raw.evidence,
    })
    const matched = buildMatchedHint(hydrated) || hydrated.matched || raw.evidence
    const flat = { ...hydrated }
    delete flat.evidence
    return { ...hydrated, evidence: flat, matched }
  }
  // 时间线晋升 / 传感器：字段在顶层；规则命中：嵌在 evidence
  if (!raw.evidence) {
    const hydrated = hydratePersistFields(raw)
    const matched = buildMatchedHint(hydrated)
    return { ...hydrated, evidence: hydrated, matched: matched || hydrated.matched || '' }
  }
  raw = hydratePersistFields(raw)
  if (!raw.matched) {
    return { ...raw, matched: buildMatchedHint(raw.evidence) || buildMatchedHint(raw) }
  }
  if (!raw.command_line && Array.isArray(raw.chain)) {
    for (let i = raw.chain.length - 1; i >= 0; i--) {
      const c = raw.chain[i]
      if (c?.command_line) {
        raw.command_line = c.command_line
        break
      }
    }
  }
  return raw
}
function evidenceFlatOf(root) {
  const r = root || {}
  return r.evidence && typeof r.evidence === 'object' ? r.evidence : r
}

function fileBaseName(p) {
  const s = String(p || '').trim()
  if (!s) return ''
  const i = Math.max(s.lastIndexOf('\\'), s.lastIndexOf('/'))
  return i >= 0 ? s.slice(i + 1) : s
}

/** 从 detail / chain / 脚本块 / 匹配特征 解析可展示的完整命令行 */
function eventCmdSummary(e) {
  if (!e) return ''
  const root = parseEventEvidence(e)
  const flat = evidenceFlatOf(root)
  const cmd = resolveCommandLine(flat, root)
  if (!cmd) return ''
  return cmd.length > 72 ? `${cmd.slice(0, 72)}…` : cmd
}

function detailLooksThinForEnrich(e) {
  const root = parseEventEvidence(e)
  const flat = evidenceFlatOf(root)
  if (resolveCommandLine(flat, root)) return false
  if (Array.isArray(flat.chain) && flat.chain.length) return false
  if (Array.isArray(root?.chain) && root.chain.length) return false
  const steps = Array.isArray(flat.steps) ? flat.steps : (Array.isArray(root?.steps) ? root.steps : [])
  const m = String(flat.matched || root?.matched || flat.chain_summary || root?.chain_summary || '')
  // 序列有 steps 但 matched 仍空 → 走服务端 enrich 补全
  if (steps.length && m.length < 12) return true
  if (steps.length && m.length >= 12) return false
  return m.length < 12
}

function resolveCommandLine(flat, root) {
  const f = flat || {}
  const r = root || {}
  const direct = String(
    f.command_line || f.command || f.execute || r.command_line || r.command || r.execute || '',
  ).trim()
  if (direct) return direct
  const evd = f.evidence && typeof f.evidence === 'object' ? f.evidence : (r.evidence && typeof r.evidence === 'object' ? r.evidence : null)
  if (evd) {
    const ec = String(evd.command_line || evd.command || evd.execute || '').trim()
    if (ec) return ec
  }
  const chain = Array.isArray(f.chain) ? f.chain : (Array.isArray(r.chain) ? r.chain : [])
  for (let i = chain.length - 1; i >= 0; i--) {
    const c = chain[i]
    if (!c || typeof c !== 'object') continue
    const cmd = String(c.command_line || c.command || '').trim()
    if (cmd) return cmd
  }
  const script = String(f.script_block || f.payload || r.script_block || r.payload || '').trim()
  if (script) return script
  const regVal = String(f.value || r.value || '').trim()
  if (regVal && (f.reg_key || f.key || r.reg_key) && /\\|\//.test(regVal)) {
    return regVal
  }
  const matched = String(f.matched || r.matched || '').trim()
  if (matched.length > 24 && /powershell|cmd\.exe|wscript|\.exe\s| -enc|-e\s|-c\s|frombase64/i.test(matched)) {
    return matched
  }
  return ''
}

function parseExeFromCommandLine(cmd) {
  const s = String(cmd || '').trim()
  if (!s) return { path: '', name: '' }
  let m = s.match(/"([A-Za-z]:\\[^"]+\.(?:exe|dll|bat|cmd|ps1|scr|hta|msi))"/i)
  if (m) return { path: m[1], name: fileBaseName(m[1]) }
  m = s.match(/'([A-Za-z]:\\[^']+\.(?:exe|dll|bat|cmd|ps1|scr|hta|msi))'/i)
  if (m) return { path: m[1], name: fileBaseName(m[1]) }
  m = s.match(/([A-Za-z]:\\[^\s"']+\.(?:exe|dll|bat|cmd|ps1|scr|hta|msi))/i)
  if (m) return { path: m[1], name: fileBaseName(m[1]) }
  return { path: '', name: '' }
}

function parsePathsFromMatched(matched) {
  const s = String(matched || '')
  const out = []
  const re = /"([A-Za-z]:\\[^"]+)"|'([A-Za-z]:\\[^']+)'|([A-Za-z]:\\[^\s"']+)/g
  let m
  while ((m = re.exec(s)) !== null) {
    const p = (m[1] || m[2] || m[3] || '').trim()
    if (p && !out.includes(p)) out.push(p)
  }
  return out
}

function nameFromEventTitle(title) {
  const t = String(title || '').trim()
  const m = t.match(/LOLBin\s*[·•]\s*(\S+)/i) || t.match(/规则命中[：:]\s*(.+)/)
  if (m) {
    const seg = m[1].split(/\s+/)[0]
    if (/\.exe$/i.test(seg)) return seg
    if (seg && seg.length <= 24) return `${seg}.exe`
  }
  const art = eventTitleArtifact(t)
  if (art && /\.(exe|dll|bat|cmd|ps1)$/i.test(art)) return art
  return ''
}

function pickProcessSnapFields(row) {
  if (!row || typeof row !== 'object') return {}
  return {
    name: row.name,
    process_name: row.name || row.process_name,
    path: row.path || row.image,
    image: row.path || row.image,
    signed: row.signed,
    signer: row.signer,
    company: row.company,
    sha256: row.sha256,
    ext: row.ext,
    size_kb: row.size_kb ?? row.size,
    user: row.user,
    command_line: row.command_line || row.command,
    parent_name: row.parent_name,
    ppid: row.ppid,
    create_time: row.create_time || row.first_seen,
  }
}

function mergeThreatEvidenceEnrich(partial) {
  if (!partial || typeof partial !== 'object') return
  const cur = threatEvidenceEnrich.value || {}
  const next = { ...cur }
  let changed = false
  for (const [k, v] of Object.entries(partial)) {
    if (v == null || v === '') continue
    if (next[k] === v) continue
    next[k] = v
    changed = true
  }
  if (changed) threatEvidenceEnrich.value = next
}

async function enrichThreatFromProcessDb(agentId, flat) {
  const aid = String(agentId || '').trim()
  if (!aid || !flat) return
  const eventId = activeEvent.value?.id
  const epoch = threatOpenEpoch
  const current = () => epoch === threatOpenEpoch && page.value === 'threat-view' && activeEvent.value?.id === eventId
  const pid = flat.pid != null && flat.pid !== '' ? String(flat.pid) : ''
  const ppid = flat.ppid != null && flat.ppid !== '' ? String(flat.ppid) : ''
  try {
    if (pid) {
      const r = await listProcessEntities(aid, { q: pid })
      if (!current()) return
      const items = r?.items || []
      const hit = items.find((row) => String(row.pid) === pid)
      if (hit) mergeThreatEvidenceEnrich(pickProcessSnapFields(hit))
    }
    if (ppid) {
      const r = await listProcessEntities(aid, { q: ppid })
      if (!current()) return
      const items = r?.items || []
      const par = items.find((row) => String(row.pid) === ppid)
      if (par?.name) mergeThreatEvidenceEnrich({ parent_name: par.name })
    }
  } catch { /* 实体表未同步时忽略 */ }
}

function enrichEvidenceFlat(flat, root, event, enrich, tree) {
  const out = { ...(flat || {}) }
  const nested = root?.evidence && typeof root.evidence === 'object' ? root.evidence : {}
  for (const [k, v] of Object.entries(nested)) {
    if ((out[k] == null || out[k] === '') && v != null && v !== '') out[k] = v
  }
  for (const k of [
    'rule_id', 'rule_title', 'rule_source', 'matched', 'etype', 'module', 'event_ts', 'ts',
    'command_line', 'command', 'execute', 'working_directory', 'triggers', 'task_name',
    'task_execute', 'task_command_line', 'task_workdir', 'task_arguments', 'payload_path', 'task_def_path',
    'shortcut_path', 'shortcut_target', 'shortcut_url', 'shortcut_workdir', 'script_snippet',
    'remote_url', 'local_path', 'job_name', 'share', 'filter', 'consumer', 'wmi_query',
    'name', 'process_name', 'process', 'path', 'image', 'process_path', 'parent_name', 'ppid',
    'user', 'summary', 'script_block', 'script_block_id', 'payload', 'value', 'reg_key', 'key',
    'failed', 'steps', 'chain_summary', 'chain', 'host', 'port', 'service_name', 'service', 'service_exe',
    'from', 'to', 'owner', 'message', 'channel', 'event_id', 'ioc_value', 'ioc_type', 'malware',
    'domain', 'query', 'remote', 'remote_ip', 'evidence_text',
  ]) {
    if ((out[k] == null || out[k] === '') && root?.[k] != null && root[k] !== '') out[k] = root[k]
  }
  if (typeof root?.evidence === 'string' && !out.matched) out.matched = root.evidence
  if (Array.isArray(root?.steps) && !Array.isArray(out.steps)) out.steps = root.steps
  if (Array.isArray(root?.failed) && !Array.isArray(out.failed)) out.failed = root.failed
  const cmd = out.command_line || out.command || ''
  const exe = parseExeFromCommandLine(cmd)
  const matchedPaths = parsePathsFromMatched(root?.matched || out.matched || '')
  const taskPayload = out.task_execute || out.payload_path || out.execute
  if (taskPayload && /^(file_|fim_)/.test(String(out.etype || root?.etype || ''))) {
    out.payload_path = out.payload_path || taskPayload
    out.path = out.path || taskPayload
    out.image = out.image || taskPayload
    if (!out.command_line && out.task_command_line) out.command_line = out.task_command_line
    if (!out.working_directory && out.task_workdir) out.working_directory = out.task_workdir
  }
  if (!out.path && !out.image) {
    out.path = exe.path || matchedPaths[0] || out.path
  }
  if (!out.image && out.path) out.image = out.path
  const procName = out.process_name || out.name || (taskPayload ? baseName(taskPayload) : '') || exe.name || nameFromEventTitle(event?.title)
  if (procName) {
    out.process_name = procName
    out.name = out.name || procName
  }
  const parent = resolveParentInfo(out, event?.agent_id, threatProcessSnap.value)
  if (!out.parent_name && parent.name) out.parent_name = parent.name
  if ((out.ppid == null || out.ppid === '') && parent.ppid != null && parent.ppid !== '') out.ppid = parent.ppid
  const hitId = tree?.hit_id
  const hitNode = (tree?.nodes || []).find((n) => n.id === hitId)
  if (hitNode) {
    if (!out.name) out.name = hitNode.name
    if (!out.process_name) out.process_name = hitNode.name
    if (!out.path && hitNode.path) out.path = hitNode.path
    if (!out.command_line && hitNode.command_line) out.command_line = hitNode.command_line
    if (out.pid == null || out.pid === '') out.pid = hitNode.pid
  }
  if (enrich && typeof enrich === 'object') {
    for (const [k, v] of Object.entries(enrich)) {
      if ((out[k] == null || out[k] === '') && v != null && v !== '') out[k] = v
    }
  }
  const resolvedCmd = resolveCommandLine(out, root)
  if (resolvedCmd && !out.command_line) out.command_line = resolvedCmd
  if (!out.etype) {
    if (out.building_block_upgrade || root?.building_block_upgrade || Array.isArray(out.related_hits) || Array.isArray(root?.related_hits)) {
      out.etype = 'building_block_upgrade'
    } else if (out.key || out.reg_key || out.value_name || root?.key || root?.reg_key) {
      out.etype = out.etype || root?.etype || 'persist_add'
    } else {
      out.etype = nested.etype || root?.etype || listInferredEtype.value || ''
    }
  }
  const etNow = String(out.etype || root?.etype || '')
  const isSeqFlat = etNow === 'sequence_hit' || etNow === 'ptm_hit' || Array.isArray(out.steps) || Array.isArray(root?.steps)
  if (!isSeqFlat && !(out.key || out.reg_key) && (out.summary || root?.summary || out.matched || out.chain_summary)) {
    const hydrated = hydratePersistFields({
      ...out,
      summary: out.summary || root?.summary || out.chain_summary,
      matched: out.matched || root?.matched,
    })
    if (hydrated.key || hydrated.reg_key) {
      out.key = out.key || hydrated.key
      out.reg_key = out.reg_key || hydrated.reg_key
      out.value_name = out.value_name || hydrated.value_name
      out.label = out.label || hydrated.label
      out.matched = out.matched || hydrated.matched
      if (!out.etype) out.etype = hydrated.etype || 'persist_add'
    }
  }
  if (isSeqFlat && !out.matched && (out.chain_summary || root?.chain_summary)) {
    out.matched = String(out.chain_summary || root.chain_summary).slice(0, 500)
  }
  if (!out.ext && out.path) {
    const em = String(out.path).match(/\.([a-z0-9]{1,8})$/i)
    if (em) out.ext = em[1].toLowerCase()
  }
  return out
}
function evidencePathOf(flat, root) {
  const ev = flat || {}
  const et = String(ev.etype || root?.etype || '')
  // 网络 / DNS：路径只取进程镜像，不要把 local/远程 IP 当成路径
  if (/^network_|^dns_/.test(et) || (ev.remote || ev.remote_ip || ev.domain) && !ev.path && !ev.image) {
    return ev.path || ev.image || ev.process_path || ''
  }
  if (/^(file_|fim_)/.test(et) && (ev.payload_path || ev.task_execute)) {
    return ev.payload_path || ev.task_execute || ev.path || ''
  }
  if (et === 'win_bits') {
    return ev.local_path || ev.payload_path || ev.path || ''
  }
  return ev.path || ev.image || ev.process_path || ev.service_exe || ev.payload_path
    || ev.key || ev.reg_key || ev.TargetFilename || ev.command || ''
}
function evidenceNameOf(flat, path) {
  const ev = flat || {}
  const direct = ev.name || ev.process_name || ev.process || ev.task_name || ev.display_name
    || ev.module_name || ev.value_name || ev.label || ev.job_name || ev.service_name
    || ev.service || ev.query || ev.host || ev.user
  if (direct) return direct
  // 日志规则 matched / 字符串 evidence 里常有「进程创建: xxx.exe」
  const hint = String(ev.matched || (typeof ev.evidence === 'string' ? ev.evidence : '') || ev.summary || '')
  const m = hint.match(/(?:进程创建|文件创建|外联)[^:：]*[:：]\s*([^\s·]+)/i)
  if (m) return m[1]
  const p = path
  if (!p) return ''
  const s = String(p).replace(/\\/g, '/')
  const i = s.lastIndexOf('/')
  return i >= 0 ? s.slice(i + 1) : s
}

/** 威胁预览：解析事件时间（无效则 NaN，避免误把同主机全部告警算关联） */
function eventTimeMs(e) {
  if (!e) return NaN
  const raw = e.updated_at ?? e.created_at ?? e.ts ?? ''
  if (typeof raw === 'number' && Number.isFinite(raw)) return raw
  const s = String(raw || '').trim()
  if (!s) return NaN
  let t = Date.parse(s.includes('T') ? s : s.replace(' ', 'T'))
  if (!Number.isFinite(t)) t = Date.parse(s)
  return Number.isFinite(t) ? t : NaN
}

/** 标题中「·」后的对象名，或末尾文件名（用于同进程/同样本关联） */
function eventTitleArtifact(title) {
  const t = String(title || '').trim()
  const parts = t.split('·').map((s) => s.trim()).filter(Boolean)
  if (parts.length >= 2) {
    const last = parts[parts.length - 1]
    if (last.length >= 2) return last.toLowerCase()
  }
  const m = t.match(/[·:：]\s*([^\s·:：]{2,120})\s*$/)
  return m ? m[1].toLowerCase() : ''
}

function registryKeyOf(flat, raw) {
  const ev = flat || {}
  return String(ev.key || ev.reg_key || raw?.key || raw?.reg_key || '').trim().toLowerCase()
}

const RELATED_EVENT_MIN_SCORE = 55
const RELATED_EVENT_MAX = 5

function relatedEventScore(cur, e, windowMs = 2 * 60 * 60 * 1000) {
  if (!cur?.agent_id || !e?.agent_id) return -1
  if (String(e.id) === String(cur.id)) return -1
  if (e.agent_id !== cur.agent_id) return -1

  const curRaw = parseEventEvidence(cur)
  const eRaw = parseEventEvidence(e)
  const curFlat = evidenceFlatOf(curRaw)
  const eFlat = evidenceFlatOf(eRaw)

  let strong = false
  let score = 0

  const curRule = String(curRaw.rule_id || curFlat.rule_id || '').trim()
  const eRule = String(eRaw.rule_id || eFlat.rule_id || '').trim()
  if (curRule && eRule && curRule === eRule) {
    strong = true
    score += 100
  }

  const pCur = String(evidencePathOf(curFlat, curRaw) || '').trim().toLowerCase()
  const pE = String(evidencePathOf(eFlat, eRaw) || '').trim().toLowerCase()
  if (pCur && pE) {
    if (pCur === pE) {
      strong = true
      score += 80
    } else if (pCur.length > 10 && pE.length > 10 && (pCur.includes(pE) || pE.includes(pCur))) {
      strong = true
      score += 55
    }
  }

  const pidCur = curFlat.pid != null && curFlat.pid !== '' ? String(curFlat.pid) : ''
  const pidE = eFlat.pid != null && eFlat.pid !== '' ? String(eFlat.pid) : ''
  if (pidCur && pidE && pidCur === pidE) {
    strong = true
    score += 70
  }

  const artCur = eventTitleArtifact(cur.title)
  const artE = eventTitleArtifact(e.title)
  if (artCur && artE && artCur === artE && artCur.length >= 3) {
    strong = true
    score += 75
  }

  const kCur = registryKeyOf(curFlat, curRaw)
  const kE = registryKeyOf(eFlat, eRaw)
  if (kCur && kE && kCur === kE) {
    strong = true
    score += 85
  }

  const shaCur = String(curFlat.sha256 || '').trim().toLowerCase()
  const shaE = String(eFlat.sha256 || '').trim().toLowerCase()
  if (shaCur.length >= 16 && shaCur === shaE) {
    strong = true
    score += 90
  }

  // 无强关联时不计入（避免「同模块 + 时间近」凑满 8 条）
  if (!strong) return -1

  const t0 = eventTimeMs(cur)
  const t = eventTimeMs(e)
  if (Number.isFinite(t0) && Number.isFinite(t)) {
    const dt = Math.abs(t - t0)
    if (dt > windowMs) return -1
    score += Math.max(0, 15 - Math.floor(dt / (10 * 60 * 1000)))
  } else {
    return -1
  }

  return score
}

/** 同主机、时间窗内、与当前告警有实质关联的其它威胁事件 */
function listPreviewRelatedEvents(cur, events, windowMs = 2 * 60 * 60 * 1000) {
  if (!cur?.agent_id) return []
  return (events || [])
    .map((e) => ({ e, score: relatedEventScore(cur, e, windowMs) }))
    .filter((x) => x.score >= RELATED_EVENT_MIN_SCORE)
    .sort((a, b) => {
      if (b.score !== a.score) return b.score - a.score
      const tb = eventTimeMs(b.e)
      const ta = eventTimeMs(a.e)
      if (Number.isFinite(tb) && Number.isFinite(ta)) return tb - ta
      return String(b.e.id).localeCompare(String(a.e.id))
    })
    .slice(0, RELATED_EVENT_MAX)
    .map((x) => x.e)
}

function collectFileRowsFromEvent(e, seen) {
  const raw = parseEventEvidence(e)
  const flat = evidenceFlatOf(raw)
  const rows = []
  const push = (name, path, extra = '') => {
    const p = String(path || '').trim()
    if (!p) return
    const key = p.toLowerCase()
    if (seen.has(key)) return
    const fileLike = /\.(exe|dll|sys|ps1|bat|cmd|vbs|js|msi|scr|ini|lnk|jar|hta)$/i.test(p)
      || /\\Users\\Public\\|\\Temp\\|\\AppData\\/i.test(p)
      || !!flat.sha256
    if (!fileLike && !/^(file|process|fim|driver|startup)$/i.test(String(e?.module || ''))) return
    seen.add(key)
    rows.push({
      name: name || baseName(p) || p,
      path: p,
      extra,
      sourceTitle: e?.title || '关联告警',
      eventId: e?.id,
    })
  }
  const path = flat.path || flat.image || flat.TargetFilename || evidencePathOf(flat, raw) || ''
  const name = evidenceNameOf(flat, path)
  if (path) {
    const extra = flat.sha256 ? `SHA256 ${String(flat.sha256).slice(0, 16)}…` : ''
    push(name, path, extra)
  }
  if (flat.command_line) {
    const m = String(flat.command_line).match(/"([^"]+\.(?:exe|dll|ps1|bat|cmd))"/i)
      || String(flat.command_line).match(/(\S+\.(?:exe|dll|ps1|bat|cmd))/i)
    if (m) push(baseName(m[1]), m[1])
  }
  return rows
}

/** 入侵防护 · 恶意文件：可提取样本路径或典型文件类威胁（含多数「规则命中」落地告警） */
function isMalwareFileEvent(e) {
  if (!e) return false
  const seen = new Set()
  if (collectFileRowsFromEvent(e, seen).length) return true
  const mod = String(e.module || '').toLowerCase()
  if (['file', 'image', 'memory', 'kernel'].includes(mod)) return true
  const t = String(e.title || '')
  if (/FIM|文件新增|文件修改|文件删除|恶意文件|样本|隔离|木马|病毒|投放|落地|可执行|未签名.*dll|driver_load/i.test(t)) return true
  if (/Public|目录投放|Drop|Softcnapp|PUA|PUP/i.test(t)) return true
  const art = eventTitleArtifact(t)
  if (art && (/\.(exe|dll|sys|bat|cmd|ps1|vbs|msi|scr|hta|jar|lnk)$/i.test(art) || (art.length >= 2 && /规则命中/.test(t)))) return true
  const raw = parseEventEvidence(e)
  const flat = evidenceFlatOf(raw)
  if (flat.sha256 || flat.signer === 'NotSigned') {
    const p = evidencePathOf(flat, raw)
    if (p && /\.(exe|dll|sys|bat|cmd|ps1)/i.test(p)) return true
  }
  if (catOf(e) === 'file') return true
  return false
}

function eventFileHint(e) {
  const seen = new Set()
  const rows = collectFileRowsFromEvent(e, seen)
  if (rows.length) return rows[0].path
  const raw = parseEventEvidence(e)
  const flat = evidenceFlatOf(raw)
  return evidencePathOf(flat, raw) || eventTitleArtifact(e?.title) || '—'
}

const eventEvidence = computed(() => parseEventEvidence(activeEvent.value))
const threatEvidenceEnrich = ref({})
const threatProcessSnap = ref([])
const evidenceFlat = computed(() => enrichEvidenceFlat(
  evidenceFlatOf(eventEvidence.value),
  eventEvidence.value,
  activeEvent.value,
  threatEvidenceEnrich.value,
  threatTree.value,
))
const evidenceDesc = computed(() => describeEvidence(evidenceFlat.value))
const isRegistryEvidence = computed(() => {
  const ev = evidenceFlat.value || {}
  const et = String(ev.etype || eventEvidence.value.etype || '')
  // 行为序列可能含注册表步骤，但不能整单当成「纯注册表告警」，否则对象信息会空
  if (et === 'sequence_hit' || et === 'ptm_hit' || Array.isArray(ev.steps) || Array.isArray(eventEvidence.value?.steps)) {
    return false
  }
  return !!(ev.key || ev.reg_key || ev.value_name || /^registry_|^persist_/.test(et))
})
const evidencePath = computed(() => evidencePathOf(evidenceFlat.value, eventEvidence.value))
const evidenceName = computed(() => evidenceNameOf(evidenceFlat.value, evidencePath.value))
const threatHostAgent = computed(() => {
  const id = activeEvent.value?.agent_id
  if (!id) return null
  return agents.value.find((a) => a.agent_id === id) || null
})
const evidenceChainRows = computed(() => {
  const flat = evidenceFlat.value || {}
  const root = eventEvidence.value || {}
  const steps = Array.isArray(flat.steps) ? flat.steps : (Array.isArray(root.steps) ? root.steps : [])
  const chain = Array.isArray(flat.chain) ? flat.chain : (Array.isArray(root.chain) ? root.chain : [])
  const rows = steps.length ? steps : chain
  return rows.map((c) => ({
    ts: c.ts || c.time || '',
    etype: c.etype || '',
    summary: c.summary || c.reg_key || c.key || c.path || c.remote || '',
    command_line: c.command_line || c.command || c.script_block
      || [c.process_name || c.name, c.path && !String(c.path).toUpperCase().startsWith('HK') ? c.path : '']
        .filter(Boolean).join(' · '),
  }))
})
const evidenceCommandLine = computed(() => resolveCommandLine(evidenceFlat.value, eventEvidence.value))
const listEvidenceCommandLine = computed(() => resolveCommandLine(listEvidenceFlat.value, listEventEvidence.value))

const listFocusId = ref(null)
const listFocusEvent = ref(null)
const edMore = ref(false)
const edAlertTab = ref('behavior')
const edFold = ref({ overview: false, host: false, attck: false, net: false, alert: false, judge: false })
const listEventEvidence = computed(() => parseEventEvidence(listFocusEvent.value))
const listEvidenceFlat = computed(() => enrichEvidenceFlat(
  evidenceFlatOf(listEventEvidence.value),
  listEventEvidence.value,
  listFocusEvent.value,
  {},
  null,
))
const listEvidenceDesc = computed(() => describeEvidence(listEvidenceFlat.value))
const listEvidencePath = computed(() => evidencePathOf(listEvidenceFlat.value, listEventEvidence.value))
const listEvidenceName = computed(() => evidenceNameOf(listEvidenceFlat.value, listEvidencePath.value))
const listFocusAgent = computed(() => {
  const id = listFocusEvent.value?.agent_id
  if (!id) return null
  return agents.value.find((a) => a.agent_id === id) || null
})
const listFocusAgentMeta = computed(() => {
  const a = listFocusAgent.value
  if (!a) return {}
  let m = a.meta
  if (!m && a.meta_json) {
    try { m = JSON.parse(a.meta_json) } catch { m = {} }
  }
  return (m && typeof m === 'object') ? m : {}
})
const listFocusGroupLabel = computed(() => {
  const id = listFocusEvent.value?.agent_id
  if (!id) return '—'
  const hit = (groupItems.value || []).find((g) => {
    const ids = Array.isArray(g.agent_ids) ? g.agent_ids : String(g.agent_ids_json || g.agent_ids || '')
    if (Array.isArray(ids)) return ids.includes(id)
    return String(ids).includes(id)
  })
  return hit?.name || listFocusAgentMeta.value.group || listFocusAgentMeta.value.workplace || '未分组'
})
const listFocusUserRaw = computed(() => {
  const ev = listEvidenceFlat.value || {}
  const meta = listFocusAgentMeta.value || {}
  const a = listFocusAgent.value || {}
  return String(
    ev.user || ev.username || ev.account || ev.User || ev.owner
    || a.username || a.user || a.last_user
    || meta.last_user || meta.user || meta.logged_on_user || meta.username || ''
  ).trim()
})
const listFocusUser = computed(() => {
  const raw = listFocusUserRaw.value
  if (raw) {
    const parts = raw.replace(/\//g, '\\').split('\\')
    return parts[parts.length - 1] || raw
  }
  const p = String(listEvidencePath.value || listEvidenceFlat.value.command_line || '')
  const m = p.match(/\\Users\\([^\\]+)\\/i) || p.match(/\\Documents and Settings\\([^\\]+)\\/i)
  return m ? m[1] : ''
})
const listFocusUserDomain = computed(() => {
  const raw = listFocusUserRaw.value
  if (!raw) return ''
  const s = raw.replace(/\//g, '\\')
  if (s.includes('\\')) return s
  return ''
})
const listFocusOsLabel = computed(() => {
  const a = listFocusAgent.value
  const meta = listFocusAgentMeta.value || {}
  const base = a?.os_family || meta.os || meta.caption || meta.os_name || '—'
  const ver = a?.version ? ` · Agent v${a.version}` : ''
  return `${base}${ver}`
})
const listFocusMac = computed(() => {
  const meta = listFocusAgentMeta.value || {}
  const a = listFocusAgent.value || {}
  return String(
    meta.mac || meta.mac_address || meta.MacAddress || a.mac || a.mac_address || ''
  ).trim()
})
const listFocusAttck = computed(() => {
  const e = listFocusEvent.value
  if (!e) return { technique: '', label: '', tactic: '', tacticLabel: '' }
  return guessAttck(e.title, e.module)
})
const listAttckRing = computed(() => {
  const hit = listFocusAttck.value?.tactic || ''
  return Object.entries(TACTIC_CN).map(([key, label]) => ({
    key, label, hit: !!hit && key === hit,
  }))
})
function looksBadName(s) {
  const t = String(s || '').trim()
  if (!t) return true
  // 残缺片段：如 \SU84O、无扩展名的短乱码
  if (/^\\?[A-Za-z0-9_-]{1,10}$/.test(t) && !/\.(exe|dll|sys|bat|ps1|cmd)$/i.test(t)) return true
  return false
}
const listRootCause = computed(() => {
  const ev = listEvidenceFlat.value || {}
  const path = listEvidencePath.value || ev.path || ev.image || ev.TargetFilename || ''
  let name = ev.process_name || ev.name || ev.module_name || ev.task_name || ''
  if (looksBadName(name) && path) name = baseName(path) || name
  if (looksBadName(name) && listEvidenceName.value && !looksBadName(listEvidenceName.value)) {
    name = listEvidenceName.value
  }
  if (looksBadName(name) && ev.command_line) name = baseName(String(ev.command_line).split(/\s+/)[0]) || name
  const pid = ev.pid != null && ev.pid !== '' ? ` (PID: ${ev.pid})` : ''
  if (name && !looksBadName(name)) return `${name}${pid}`
  if (ev.key || ev.reg_key) {
    return `${ev.value_name || '注册表项'} · ${ev.key || ev.reg_key}`
  }
  if (path) return `${baseName(path) || path}${pid}`
  const title = String(listFocusEvent.value?.title || '')
  const m = title.match(/[·:：]\s*([^\s·]+)$/)
  if (m && !looksBadName(m[1])) return `${m[1]}${pid}`
  return title || '—'
})
const listOverviewCore = computed(() => {
  const e = listFocusEvent.value
  if (!e) return []
  const ev = listEvidenceFlat.value || {}
  const root = listEventEvidence.value || {}
  const et = String(ev.etype || root.etype || listInferredEtype.value || '')
  const isNet = /^network_|^dns_/.test(et) || !!(ev.remote || ev.remote_ip || ev.domain)
  const procPath = ev.payload_path || ev.task_execute || ev.path || ev.image || ev.process_path || (!isNet ? listEvidencePath.value : '') || ''
  const add = (k, v, opt = {}) => {
    const s = v == null || v === '' ? (opt.keepEmpty ? '—' : '') : String(v)
    if (!s && !opt.keepEmpty) return null
    return { k, v: s || '—', mono: !!opt.mono, root: !!opt.root }
  }
  const rows = [
    add('事件根因', listRootCause.value, { root: true, keepEmpty: true }),
    add('事件类型', et, { keepEmpty: true }),
    add('检测模块', modLabel(e.module) || e.module, { keepEmpty: true }),
    add('进程名', ev.process_name || ev.name || (!isNet ? listEvidenceName.value : '')),
    add('PID', ev.pid),
    add('进程命令行', listEvidenceCommandLine.value || ev.command_line || ev.command, { mono: true, keepEmpty: true }),
    add('进程 / 文件路径', procPath, { mono: true }),
    add('父进程', ev.parent_name ? `${ev.parent_name}${ev.ppid != null ? `（PPID ${ev.ppid}）` : ''}` : (ev.ppid != null ? `PPID ${ev.ppid}` : '')),
    add('用户', listFocusUser.value || ev.user),
    add('远程地址', ev.remote || ev.remote_ip || (Array.isArray(ev.remotes) ? ev.remotes[0] : ''), { mono: true }),
    add('域名', ev.domain || ev.query, { mono: true }),
    add('外联次数', Array.isArray(ev.connections) || Array.isArray(ev.instances)
      ? (ev.hit_count || (ev.connections || ev.instances).length)
      : (Array.isArray(ev.remotes) && ev.remotes.length ? ev.remotes.length : '')),
    add('本地地址', isNet || ev.remote || ev.remote_ip ? ev.local : '', { mono: true }),
    add('协议', ev.proto || ev.protocol),
    add('文件 SHA256', ev.sha256, { mono: true }),
    add('文件签名', ev.signer || (ev.signed != null && ev.signed !== '' ? evValueText('signed', ev.signed) : '')),
    add('注册表键', ev.key || ev.reg_key, { mono: true }),
    add('值名', ev.value_name),
    add('写入值', ev.value != null && ev.value !== '' ? ev.value : '', { mono: true }),
    add('规则 ID', root.rule_id || ev.watch || ev.rule_id, { mono: true }),
    add('任务载荷', ev.task_execute || ev.payload_path, { mono: true }),
    add('任务工作目录', ev.task_workdir, { mono: true }),
    add('任务定义', ev.task_def_path, { mono: true }),
    add('匹配特征', root.matched || ev.matched || ev.task_execute || ev.payload_path, { mono: true }),
    add('告警日志数', eventLogCount(e), { keepEmpty: true }),
    add('首次发现', fmtTime(e.created_at), { keepEmpty: true }),
    add('最近活跃', fmtTime(e.updated_at || e.created_at), { keepEmpty: true }),
  ].filter(Boolean)
  const seen = new Set()
  return rows.filter((r) => {
    if (seen.has(r.k)) return false
    seen.add(r.k)
    return true
  })
})
const listOverviewExtra = computed(() => {
  const ev = listEvidenceFlat.value || {}
  const used = new Set(listOverviewCore.value.map((r) => r.k))
  const descRows = listEvidenceDesc.value?.rows || []
  const out = []
  const push = (k, v, mono) => {
    if (v == null || v === '' || used.has(k)) return
    used.add(k)
    out.push({ k, v: String(v), mono: !!mono })
  }
  for (const r of descRows) push(r.k, r.v, r.mono)
  const skip = new Set([
    'command_line', 'command', 'path', 'image', 'TargetFilename', 'name', 'process_name',
    'pid', 'ppid', 'parent_name', 'user', 'sha256', 'signer', 'signed', 'key', 'reg_key',
    'value_name', 'value', 'remote', 'remote_ip', 'domain', 'query', 'etype', 'watch',
    'matched', 'rule_id', 'module_name', 'task_name',
  ])
  for (const [k, v] of Object.entries(ev)) {
    if (skip.has(k) || v == null || v === '' || typeof v === 'object') continue
    push(colLabel(k) || k, evValueText(k, v), /path|hash|sha|cmd|key|guid/i.test(k))
  }
  return out.slice(0, 40)
})
const listBehaviorDetailRows = computed(() => {
  const core = listOverviewCore.value || []
  const extra = edMore.value ? (listOverviewExtra.value || []) : []
  return [...core, ...extra]
})
const listPreviewRelated = computed(() => {
  const cur = listFocusEvent.value
  if (!cur) return []
  return listPreviewRelatedEvents(cur, allEvents.value || [])
})

function isBuildingBlockUpgrade(flat, root) {
  const f = flat || {}
  const r = root || {}
  return !!(f.building_block_upgrade || r.building_block_upgrade
    || f.etype === 'building_block_upgrade' || r.etype === 'building_block_upgrade'
    || (Array.isArray(f.related_hits) && f.related_hits.length)
    || (Array.isArray(r.related_hits) && r.related_hits.length))
}
function buildingBlockHitsOf(flat, root) {
  const f = flat || {}
  const r = root || {}
  const hits = Array.isArray(f.related_hits) && f.related_hits.length
    ? f.related_hits
    : (Array.isArray(r.related_hits) ? r.related_hits : [])
  return hits.filter((h) => h && typeof h === 'object')
}
function connectionInstancesOf(flat, root) {
  const f = flat || {}
  const r = root || {}
  const raw = Array.isArray(f.connections) && f.connections.length
    ? f.connections
    : (Array.isArray(f.instances) && f.instances.length
      ? f.instances
      : (Array.isArray(r.connections) && r.connections.length
        ? r.connections
        : (Array.isArray(r.instances) ? r.instances : [])))
  if (raw.length) {
    return raw.filter((c) => c && typeof c === 'object').slice(0, 20)
  }
  const steps = Array.isArray(f.steps) ? f.steps : (Array.isArray(r.steps) ? r.steps : [])
  return steps.filter((s) => s && typeof s === 'object' && (
    s.remote || s.remote_ip || s.domain || /network|dns/i.test(String(s.etype || ''))
  )).slice(0, 20)
}
function connectionInstanceLabel(c) {
  if (!c || typeof c !== 'object') return '—'
  return c.remote || c.remote_ip || c.domain || c.summary || c.etype || '—'
}
function connectionInstanceSub(c) {
  if (!c || typeof c !== 'object') return ''
  return [
    c.process_name || c.name || (c.pid != null ? `PID ${c.pid}` : ''),
    c.proto || c.protocol || '',
    c.ts ? fmtTime(c.ts) : '',
  ].filter(Boolean).join(' · ')
}
function buildingBlockHitSub(h) {
  if (!h) return ''
  const bits = [
    h.matched || h.summary,
    h.process_name ? `${h.process_name}${h.pid != null ? ` PID ${h.pid}` : ''}` : '',
    h.path ? shortPath(h.path) : '',
    h.command_line ? String(h.command_line).slice(0, 120) : '',
    h.reg_key || '',
    h.remote || h.domain || '',
    h.rule_id || '',
  ].filter(Boolean)
  return bits.join(' · ')
}

const listAlertBehaviors = computed(() => {
  const cur = listFocusEvent.value
  if (!cur) return []
  const ev = listEvidenceFlat.value || {}
  const rows = [{
    eventId: cur.id,
    severity: cur.severity,
    title: cur.title,
    sub: [listEventEvidence.value.matched, ev.etype, modLabel(cur.module)].filter(Boolean).join(' · ') || '当前告警',
    time: fmtTime(cur.updated_at || cur.created_at),
    isCurrent: true,
  }]
  const seen = new Set([cur.id])
  // 多阶段：优先展开积木子告警（比弱关联更贴近本条）
  if (isBuildingBlockUpgrade(ev, listEventEvidence.value)) {
    for (const h of buildingBlockHitsOf(ev, listEventEvidence.value)) {
      const eid = h.event_id
      if (eid != null && seen.has(eid)) continue
      if (eid != null) seen.add(eid)
      rows.push({
        eventId: eid,
        severity: h.severity || 'medium',
        title: h.title || h.rule_id || (eid != null ? `#${eid}` : '积木子告警'),
        sub: buildingBlockHitSub(h),
        time: h.created_at ? fmtTime(h.created_at) : (eid != null ? `#${eid}` : ''),
        isCurrent: false,
        fromBuildingBlock: true,
        detail: h,
      })
    }
  }
  for (const e of listPreviewRelated.value) {
    if (seen.has(e.id)) continue
    seen.add(e.id)
    const raw = parseEventEvidence(e)
    const flat = evidenceFlatOf(raw)
    const p = evidencePathOf(flat, raw)
    rows.push({
      eventId: e.id,
      severity: e.severity,
      title: e.title,
      sub: [raw.matched || flat.matched, p ? baseName(p) : '', modLabel(e.module)].filter(Boolean).join(' · ')
        || `${e.hostname || short(e.agent_id)} · ${modLabel(e.module) || '—'}`,
      time: fmtTime(e.updated_at || e.created_at),
      isCurrent: false,
    })
  }
  return rows
})

const listMaliciousFiles = computed(() => {
  const cur = listFocusEvent.value
  if (!cur) return []
  const seen = new Set()
  const out = []
  for (const row of collectFileRowsFromEvent(cur, seen)) out.push(row)
  // 仅合并强关联告警中的文件，避免同主机无关样本凑数
  for (const e of listPreviewRelated.value) {
    for (const row of collectFileRowsFromEvent(e, seen)) out.push(row)
    if (out.length >= 10) break
  }
  return out.slice(0, 10)
})
const listInferredEtype = computed(() => {
  const ev = listEvidenceFlat.value || {}
  if (ev.etype) return ev.etype
  const t = String(listFocusEvent.value?.title || '')
  if (/FIM新增|FIM 新增/.test(t)) return 'fim_add'
  if (/FIM修改/.test(t)) return 'fim_modify'
  if (/FIM删除/.test(t)) return 'fim_delete'
  if (/外联/.test(t)) return 'network_connect'
  if (/注册表/.test(t)) return 'registry_set'
  if (/进程|父链|规则命中/.test(t)) return 'process_create'
  return ''
})
const listFocusIndex = computed(() => {
  const id = listFocusId.value
  if (id == null) return -1
  return filteredEvents.value.findIndex((e) => e.id === id)
})
const listFocusHasPrev = computed(() => listFocusIndex.value > 0)
const listFocusHasNext = computed(() => {
  const i = listFocusIndex.value
  return i >= 0 && i < filteredEvents.value.length - 1
})

function clearListFocus() {
  listFocusId.value = null
  listFocusEvent.value = null
  edMore.value = false
  edAlertTab.value = 'behavior'
}
function scrollExpandIntoView() { /* 右侧面板模式不再行内滚动 */ }
async function selectListEvent(e) {
  if (!e?.id) return
  listFocusId.value = e.id
  listFocusEvent.value = e
  edMore.value = false
  edAlertTab.value = 'behavior'
  try {
    const r = await getEvent(e.id)
    if (listFocusId.value === e.id) listFocusEvent.value = r?.item || e
  } catch { /* 列表项已够用 */ }
}
async function navListFocus(delta) {
  const i = listFocusIndex.value
  if (i < 0) return
  const next = filteredEvents.value[i + delta]
  if (!next) return
  const pageSize = evtPageSize.value
  const targetPage = Math.floor((i + delta) / pageSize) + 1
  if (targetPage !== evtPage.value) evtPage.value = targetPage
  await selectListEvent(next)
}

function resolveParentInfo(ev, agentId, procItems) {
  const ppid = ev?.ppid
  let name = String(ev?.parent_name || '').trim()
  const snapItems = procItems
    || (selected.value?.agent_id === agentId ? (snap.value?.items || []) : [])
    || threatProcessSnap.value
    || []
  // 从已加载的本机进程快照 / 时间线补全父进程名
  if (!name && ppid != null && ppid !== '') {
    const pidStr = String(ppid)
    const hit = snapItems.find((r) => String(r.pid) === pidStr)
    if (hit?.name) name = String(hit.name)
    if (!name) {
      const tl = (timelineItems.value || []).find((t) => {
        const d = parseTlDetail(t) || {}
        return String(t.agent_id) === String(agentId) && String(d.pid) === pidStr && d.name
      })
      if (tl) name = String((parseTlDetail(tl) || {}).name || '')
    }
  }
  // matched 里可能只有 ppid=xxx
  let matchedPpid = ppid
  if (matchedPpid == null || matchedPpid === '') {
    const m = String(eventEvidence.value.matched || '').match(/ppid\s*=\s*(\d+)/i)
    if (m) matchedPpid = m[1]
  }
  return { name, ppid: matchedPpid ?? ppid }
}

// 威胁图：主机 → 父进程 → 命中对象（无父进程信息时退化为 主机 → 模块 → 命中对象）
const graphNodes = computed(() => {
  const e = activeEvent.value
  if (!e) return []
  const ev = eventEvidence.value.evidence || {}
  const nodes = [{
    key: 'host', kind: '主机', tone: 'host',
    title: e.hostname || short(e.agent_id), sub: agentIp(e.agent_id), meta: [],
  }]
  const desc = evidenceDesc.value
  if (desc) {
    if (desc.actor) {
      nodes.push({
        key: 'actor', kind: '发起进程', tone: 'proc', edge: '运行',
        title: desc.actor.name || `PID ${desc.actor.pid}`,
        sub: desc.actor.path && desc.actor.path !== desc.actor.name ? shortPath(desc.actor.path) : (desc.actor.pid !== '' ? `PID ${desc.actor.pid}` : ''),
        meta: desc.actor.path && desc.actor.pid !== '' ? [{ k: 'PID', v: desc.actor.pid }] : [],
      })
    } else {
      nodes.push({ key: 'mod', kind: '检测模块', tone: 'mod', edge: '上报', title: modLabel(e.module) || '—', sub: '终端上报', meta: [] })
    }
    nodes.push({
      key: 'hit', kind: '威胁', tone: 'hit', edge: desc.edge || '规则命中',
      title: desc.title || '—', sub: desc.sub ? shortPath(desc.sub) : '', meta: desc.meta || [],
    })
    return nodes
  }
  const parent = resolveParentInfo(ev, e.agent_id)
  if (parent.name || parent.ppid) {
    const orphan = !parent.name
    nodes.push({
      key: 'parent', kind: '父进程', tone: orphan ? 'miss' : 'proc', edge: orphan ? '断链' : '运行',
      title: parent.name || '未知进程（已退出/不可见）',
      sub: parent.ppid != null && parent.ppid !== '' ? `PPID ${parent.ppid}` : '',
      meta: orphan ? [{ k: '说明', v: '父链缺失，常见于注入或父进程已退出' }] : [],
    })
  } else {
    nodes.push({
      key: 'mod', kind: '检测模块', tone: 'mod', edge: '上报',
      title: modLabel(e.module) || '—', sub: '终端上报', meta: [],
    })
  }
  const meta = []
  if (ev.process_guid) meta.push({ k: 'GUID', v: ev.process_guid })
  if (ev.pid != null && ev.pid !== '') meta.push({ k: 'PID', v: ev.pid })
  if (ev.elevated != null && ev.elevated !== '') meta.push({ k: '提权', v: String(ev.elevated) })
  if (ev.integrity) meta.push({ k: '完整性', v: ev.integrity })
  if (ev.user) meta.push({ k: '用户', v: String(ev.user).split('\\').pop() })
  if (ev.signed) meta.push({ k: '签名', v: ev.signed, cls: String(ev.signed) === 'Valid' ? 'ok' : 'warn' })
  if (ev.uptime) meta.push({ k: '运行', v: ev.uptime })
  if (isRegistryEvidence.value) {
    if (ev.hive) meta.push({ k: 'Hive', v: ev.hive })
    if (ev.change) meta.push({ k: '变更', v: evValueText('change', ev.change) })
    if (ev.value != null && ev.value !== '') meta.push({ k: '值', v: String(ev.value).slice(0, 48) })
  }
  const hitTitle = isRegistryEvidence.value
    ? (ev.value_name || ev.label || evidenceName.value || '注册表项')
    : (evidenceName.value
      || evidenceDesc.value?.title
      || eventTitleArtifact(e.title)
      || e.title
      || '告警对象')
  const hitSub = isRegistryEvidence.value
    ? shortPath(ev.key || ev.reg_key || eventEvidence.value.matched || '—')
    : shortPath(evidencePath.value || eventEvidence.value.matched || evidenceDesc.value?.matched || evidenceFlat.value?.summary || '—')
  nodes.push({
    key: 'hit', kind: '威胁', tone: 'hit', edge: parent.name || parent.ppid ? '创建' : (isRegistryEvidence.value ? '注册表变更' : '规则命中'),
    title: hitTitle,
    sub: hitSub,
    meta,
  })
  return nodes
})

const EV_ENUM = {
  change: { add: '新增', modify: '修改', delete: '删除' },
  category: { persistence: '持久化', defense_evasion: '防御绕过', credential_access: '凭据访问', privilege_escalation: '权限提升' },
  elevated: { true: '是', false: '否' },
  signed: { Valid: '有效签名', NotSigned: '未签名', HashMismatch: '签名不匹配', UnknownError: '未知' },
}
function evValueText(k, raw) {
  if (raw == null) return ''
  if (Array.isArray(raw)) return raw.map((x) => (typeof x === 'object' ? JSON.stringify(x) : String(x))).join(', ')
  if (typeof raw === 'object') return JSON.stringify(raw)
  const s = String(raw)
  if (k === 'logon_type' && LOGON_TYPE_CN[s]) return `${LOGON_TYPE_CN[s]}（${s}）`
  const m = EV_ENUM[k]
  return m && m[s] ? `${m[s]}（${s}）` : s
}
// 同名字段在不同事件里含义不同：status 在 DNS 是解析结果码，在登录事件是 NTSTATUS
const EV_KEY_WHEN = {
  status: (group, et) => (group === 'DNS' ? /^dns_/.test(et) : group === '账号与登录' ? /^win_/.test(et) : group === '采集来源'),
  ip: (group, et) => group === '账号与登录' && /^win_/.test(et),
  process: (group, et) => group === '账号与登录' && /^win_/.test(et),
  name: (group, et) => (group === '对象' ? !!et && !/^process_/.test(et) : true),
}
// 证据详情：按语义分组，长文本（路径/命令行/哈希）独占整行并可复制
const EV_GROUPS = [
  { title: '对象', tone: 'cmd', keys: ['name'], when: (et) => !!et && !/^process_/.test(et) },
  { title: '注册表', tone: 'cmd', keys: ['hive', 'reg_key', 'key', 'value_name', 'value', 'old_value', 'value_type', 'change', 'label', 'category', 'watch', 'user_sid'] },
  { title: '进程', tone: 'proc', keys: ['name', 'pid', 'ppid', 'process_guid', 'parent_guid', 'parent_name', 'parent_path', 'user', 'session_id', 'create_time', 'elevated', 'integrity', 'uptime', 'uptime_sec', 'memory_mb', 'handles', 'process_name'] },
  { title: '命令与路径', tone: 'cmd', keys: ['command_line', 'command', 'path', 'directory', 'location', 'execute', 'arguments', 'working_directory', 'task_name', 'display_name', 'image', 'script_block', 'payload'] },
  { title: '文件与签名', tone: 'sig', keys: ['signed', 'signer', 'company', 'file_version', 'sha256', 'ext', 'size', 'size_kb', 'modified', 'created'] },
  { title: '网络', tone: 'net', keys: ['local', 'remote', 'proto', 'state', 'daddr', 'dport', 'saddr', 'sport'] },
  { title: 'DNS', tone: 'net', keys: ['query', 'domain', 'qtype_name', 'status_name', 'answers', 'cnames', 'dga_score', 'nx_count', 'window_sec', 'samples'] },
  { title: '目标进程', tone: 'proc', keys: ['target_path', 'target_pid', 'access', 'start_address', 'call_trace'] },
  { title: '账号与登录', tone: 'proc', keys: ['member', 'group', 'by', 'logon_type', 'ip', 'status', 'substatus', 'target', 'privileges', 'process'] },
  { title: '计划任务', tone: 'cmd', keys: ['task', 'content'] },
  { title: '威胁情报', tone: 'sig', keys: ['ioc_value', 'ioc_type', 'malware', 'intel_source', 'matched_from', 'trigger'] },
  { title: '采集来源', tone: 'other', keys: ['etype', 'source', 'event_id', 'channel', 'script_block_id', 'remote_ip', 'remote_port', 'old_sha256', 'old_size', 'qtype', 'lib', 'ioc_id'] },
]
const EV_WIDE = new Set(['command_line', 'command', 'path', 'parent_path', 'sha256', 'signer', 'arguments', 'working_directory', 'execute', 'directory', 'image', 'key', 'reg_key', 'value', 'old_value', 'matched'])
const EV_SIDE_SKIP = new Set([
  'name', 'path', 'command', 'command_line', 'pid', 'ppid', 'parent_name', 'user', 'signed', 'signer',
  'company', 'sha256', 'uptime', 'ext', 'size', 'size_kb',
  'key', 'reg_key', 'value_name', 'value', 'old_value', 'hive', 'label', 'etype',
])
const TACTIC_CN = {
  initial_access: '初始访问', execution: '执行', persistence: '持久化', privilege_escalation: '权限提升',
  defense_evasion: '防御绕过', credential_access: '凭据访问', discovery: '发现', lateral_movement: '横向移动',
  collection: '收集', command_and_control: '命令与控制', exfiltration: '数据渗出', impact: '影响',
}
/** 检出行为「威胁阶段分布」展示名 + 图标（对齐参考图） */
const TACTIC_STAGE = [
  { key: 'initial_access', stageLabel: '权限获取', icon: 'key', color: '#f5c542' },
  { key: 'execution', stageLabel: '后门执行', icon: 'door', color: '#f0a83a' },
  { key: 'persistence', stageLabel: '权限维持', icon: 'pin', color: '#ef8f28' },
  { key: 'privilege_escalation', stageLabel: '权限提升', icon: 'up', color: '#e87a1c' },
  { key: 'defense_evasion', stageLabel: '防御绕过', icon: 'shield', color: '#e35f22' },
  { key: 'credential_access', stageLabel: '凭据窃取', icon: 'mask', color: '#dc4a2a' },
  { key: 'discovery', stageLabel: '信息收集', icon: 'search', color: '#d4382f' },
  { key: 'lateral_movement', stageLabel: '横向移动', icon: 'move', color: '#c92a3a' },
  { key: 'collection', stageLabel: '数据收集', icon: 'db', color: '#b91c3c' },
  { key: 'command_and_control', stageLabel: '命令控制', icon: 'radio', color: '#9f1239' },
  { key: 'exfiltration', stageLabel: '数据泄露', icon: 'leak', color: '#94a3b8' },
  { key: 'impact', stageLabel: '攻击破坏', icon: 'target', color: '#64748b' },
]
/** 24×24 单色图标 path（节点内白描） */
const STAGE_ICON_PATH = {
  key: 'M12 2a5 5 0 0 0-5 5v2H6a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-9a2 2 0 0 0-2-2h-1V7a5 5 0 0 0-5-5zm0 2a3 3 0 0 1 3 3v2H9V7a3 3 0 0 1 3-3zm0 9.2a1.6 1.6 0 0 1 .8 3v1.3h-1.6V16.2a1.6 1.6 0 0 1 .8-3z',
  door: 'M5 3h10a2 2 0 0 1 2 2v14H5V5a2 2 0 0 1 2-2zm2 2v12h8V5H7zm8.5 6a1 1 0 1 1 0 2 1 1 0 0 1 0-2zM4 21h16v2H4v-2z',
  pin: 'M12 2a5 5 0 0 0-5 5v2H5.5A1.5 1.5 0 0 0 4 10.5v9A1.5 1.5 0 0 0 5.5 21h13a1.5 1.5 0 0 0 1.5-1.5v-9A1.5 1.5 0 0 0 18.5 9H17V7a5 5 0 0 0-5-5zm0 2a3 3 0 0 1 3 3v2H9V7a3 3 0 0 1 3-3zm-4.2 9.3 1.4-1.4 2.8 2.8 4.6-4.6 1.4 1.4-6 6-4.2-4.2z',
  up: 'M12 2a5 5 0 0 0-5 5v2H5.5A1.5 1.5 0 0 0 4 10.5v9A1.5 1.5 0 0 0 5.5 21h13a1.5 1.5 0 0 0 1.5-1.5v-9A1.5 1.5 0 0 0 18.5 9H17V7a5 5 0 0 0-5-5zm0 2a3 3 0 0 1 3 3v2H9V7a3 3 0 0 1 3-3zm0 7 3.2 3.2-1.4 1.4L13 13.8V19h-2v-5.2l-.8.8-1.4-1.4L12 11z',
  shield: 'M12 2 4 5v6.5c0 5.1 3.4 9.8 8 11 4.6-1.2 8-5.9 8-11V5l-8-3zm0 2.2 6 2.2v5.1c0 4-2.6 7.8-6 8.9-3.4-1.1-6-4.9-6-8.9V6.4l6-2.2zm-3.2 6.1 2 2.1L15.5 8l1.4 1.4-5.1 5.3-3.4-3.6 1.4-1.4z',
  mask: 'M12 3c-2.4 0-4.5 1.3-5.7 3.2C4.8 7.6 4 9.6 4 12c0 2.8 1.3 5.2 3.3 6.7L6 21h3l1.2-1.5c.6.1 1.2.2 1.8.2s1.2-.1 1.8-.2L15 21h3l-1.3-2.3C18.7 17.2 20 14.8 20 12c0-2.4-.8-4.4-2.3-5.8C16.5 4.3 14.4 3 12 3zm0 2c1.7 0 3.2.9 4.1 2.3.3.5.6 1 .8 1.7H7.1c.2-.7.5-1.2.8-1.7C8.8 5.9 10.3 5 12 5zM8.5 12.2a1.3 1.3 0 1 1 0 2.6 1.3 1.3 0 0 1 0-2.6zm7 0a1.3 1.3 0 1 1 0 2.6 1.3 1.3 0 0 1 0-2.6zM9.2 16.2h5.6c-.5.6-1.5 1-2.8 1s-2.3-.4-2.8-1z',
  search: 'M9 3h7a2 2 0 0 1 2 2v8.2l-1.8-1.8V5H9v12h4.2l1.6 1.6.4.4H9a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2zm1.5 3h4v1.5h-4V6zm0 3h4v1.5h-4V9zm7.2 2.5a3.3 3.3 0 1 1-1.3 6.3l-2 2-1.3-1.3 2-2a3.3 3.3 0 0 1 2.6-5zm0 1.7a1.6 1.6 0 1 0 0 3.2 1.6 1.6 0 0 0 0-3.2z',
  move: 'M7.5 7.5 4 11l3.5 3.5 1.4-1.4L7.8 12H11v5.2l-1.1-1.1-1.4 1.4L12 21l3.5-3.5-1.4-1.4-1.1 1.1V12h3.2l-1.1 1.1 1.4 1.4L20 11l-3.5-3.5-1.4 1.4 1.1 1.1H13V5.8l1.1 1.1 1.4-1.4L12 3 8.5 6.5l1.4 1.4L11 5.8V10H7.8l1.1-1.1-1.4-1.4z',
  db: 'M12 2c-4.4 0-8 1.6-8 3.5v13C4 20.4 7.6 22 12 22s8-1.6 8-3.5v-13C20 3.6 16.4 2 12 2zm0 2c3.3 0 6 .9 6 1.5S15.3 7 12 7 6 6.1 6 5.5 8.7 4 12 4zm6 4.2v2.3c0 .6-2.7 1.5-6 1.5s-6-.9-6-1.5V8.2c1.5.8 3.7 1.3 6 1.3s4.5-.5 6-1.3zm0 5v2.3c0 .6-2.7 1.5-6 1.5s-6-.9-6-1.5v-2.3c1.5.8 3.7 1.3 6 1.3s4.5-.5 6-1.3z',
  radio: 'M12 2a1 1 0 0 1 1 1v2.1a7 7 0 0 1 5 6.7h-2a5 5 0 0 0-4-4.9V14a3 3 0 1 1-2 0V6.9a5 5 0 0 0-4 4.9H4a7 7 0 0 1 5-6.7V3a1 1 0 0 1 1-1zm0 14.5a1.5 1.5 0 1 0 0 3 1.5 1.5 0 0 0 0-3zM4.7 16.3l1.4 1.4A6.9 6.9 0 0 1 5 14h2c0 1 .3 2 .8 2.8l-1.5 1.5a8.8 8.8 0 0 1-1.6-2zm14.6 0a8.8 8.8 0 0 1-1.6 2l-1.5-1.5c.5-.8.8-1.8.8-2.8h2c0 .9-.3 1.7-.7 2.3z',
  leak: 'M12 2c-4.4 0-8 1.6-8 3.5v4.2c1.5.8 3.7 1.3 6 1.3.7 0 1.4 0 2-.1V13h2V9.7c2.2-.3 4.1-1 6-1.8V5.5C20 3.6 16.4 2 12 2zm0 2c3.3 0 6 .9 6 1.5S15.3 7 12 7 6 6.1 6 5.5 8.7 4 12 4zm1 9v3.2l1.5-1.5 1.4 1.4L12 21l-3.9-3.9 1.4-1.4L11 16.2V13h2zM4 12.8v3.7C4 18.4 7.6 20 12 20c.3 0 .7 0 1-.1v-2c-.3 0-.7.1-1 .1-3.3 0-6-.9-6-1.5v-2.2c-.7-.3-1.4-.7-2-1.1z',
  target: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm0 2a8 8 0 0 1 8 8h-2a6 6 0 0 0-6-6V4zm0 4a4 4 0 0 1 4 4h-2a2 2 0 0 0-2-2V8zm0 3a1 1 0 1 1 0 2 1 1 0 0 1 0-2zm-8 1a8 8 0 0 1 8-8v2a6 6 0 0 0-6 6H4zm8 8a8 8 0 0 1-8-8h2a6 6 0 0 0 6 6v2zm8-8a8 8 0 0 1-8 8v-2a6 6 0 0 0 6-6h2z',
}
function guessAttck(title, module) {
  const t = String(title || '')
  const tl = t.toLowerCase()
  const m = String(module || '').toLowerCase()
  const hit = (technique, label, tactic) => ({
    technique, label, tactic, tacticLabel: TACTIC_CN[tactic] || tactic,
  })
  if (/日志被清空/.test(t)) return hit('T1070.001', '清除 Windows 事件日志', 'defense_evasion')
  if (/账号创建/.test(t)) return hit('T1136.001', '创建本地账号', 'persistence')
  if (/加入.*组/.test(t)) return hit('T1098', '账号操纵', 'persistence')
  if (/登录失败/.test(t)) return hit('T1110', '暴力破解', 'credential_access')
  if (/显式凭据/.test(t)) return hit('T1078', '有效账号', 'defense_evasion')
  if (/lsass/i.test(tl)) return hit('T1003.001', 'LSASS 内存读取', 'credential_access')
  if (/疑似dga|nxdomain/i.test(tl)) return hit('T1568.002', '域名生成算法(DGA)', 'command_and_control')
  if (/情报\s*ioc|IOC\s*命中/i.test(t) || m === 'ioc') return hit('T1071', '应用层协议通信', 'command_and_control')
  if (/powershell\s*脚本块/i.test(tl)) return hit('T1059.001', 'PowerShell', 'execution')
  if (/服务安装|服务创建/.test(t)) return hit('T1543.003', 'Windows 服务', 'persistence')
  if (/计划任务/.test(t) || m === 'task') return hit('T1053.005', '计划任务', 'persistence')
  if (/组策略|scripts\.ini|startup/i.test(tl) || /FIM新增|FIM修改|FIM删除/.test(t)) {
    if (/组策略|scripts\.ini/i.test(tl)) return hit('T1037.001', '登录脚本 / 组策略', 'persistence')
    return hit('T1105', '入口工具传输', 'command_and_control')
  }
  if (/Public\s*目录|目录投放|投放可执行|可执行文件/.test(t)) return hit('T1204.002', '恶意文件用户执行', 'execution')
  if (/父链缺失|临时目录进程|可疑路径进程/.test(t)) return hit('T1059', '命令与脚本解释器', 'execution')
  if (/dll|image_load|模块加载/i.test(tl) || m === 'image') return hit('T1574.002', 'DLL 侧加载', 'defense_evasion')
  if (/defender|排除项|exclusion/i.test(tl)) return hit('T1562.001', '削弱防御', 'defense_evasion')
  if (/持久化新增|持久化修改|winlogon|appinit/i.test(tl)) return hit('T1547.001', '注册表运行键 / 启动项', 'persistence')
  if (/注册表/.test(t) || m === 'registry') return hit('T1112', '修改注册表', 'defense_evasion')
  if (/注入|inject|remote.?thread/i.test(tl)) return hit('T1055', '进程注入', 'defense_evasion')
  if (/凭据|mimikatz/i.test(tl)) return hit('T1003.001', 'LSASS 内存', 'credential_access')
  if (/powershell|编码|script|cmd\.exe|wscript|mshta|脚本/i.test(tl)) return hit('T1059', '命令与脚本解释器', 'execution')
  if (/外联|c2|dns|网络|ioc|ip\s*命中/i.test(tl) || m === 'network' || m === 'dns') {
    return hit('T1071', '应用层协议', 'command_and_control')
  }
  if (/临时|落地|下载|文件创建|文件落地|fim_/i.test(tl) || m === 'file') {
    return hit('T1105', '入口工具传输', 'command_and_control')
  }
  if (m === 'startup') return hit('T1547.001', '注册表运行键', 'persistence')
  if (m === 'service') return hit('T1543.003', 'Windows 服务', 'persistence')
  if (m === 'process') return hit('T1059', '命令与脚本解释器', 'execution')
  if (/办公|office|宏|word|excel/i.test(tl)) return hit('T1204', '用户执行', 'execution')
  if (/规则命中/.test(t)) return hit('T1059', '命令与脚本解释器', 'execution')
  return { technique: '', label: '', tactic: '', tacticLabel: '' }
}
const eventAttck = computed(() => {
  const e = activeEvent.value
  if (!e) return { technique: '', label: '', tactic: '', tacticLabel: '' }
  const fromStory = (storyTech.value || [])[0]
  if (fromStory?.id) {
    return {
      technique: fromStory.id,
      label: fromStory.label || '',
      tactic: fromStory.tactic || '',
      tacticLabel: TACTIC_CN[fromStory.tactic] || fromStory.tactic || '',
    }
  }
  return guessAttck(e.title, e.module)
})
const evidenceGroups = computed(() => {
  const ev = eventEvidence.value.evidence || {}
  const used = new Set()
  const mk = (k) => {
    const raw = ev[k]
    const v = evValueText(k, raw)
    const it = { k, label: colLabel(k), v, wide: EV_WIDE.has(k), mono: EV_WIDE.has(k) || k === 'pid' || k === 'ppid', copy: EV_WIDE.has(k) }
    if (k === 'signed') it.badge = v === 'Valid' ? 'ok' : (v === 'NotSigned' || v === 'HashMismatch' ? 'bad' : 'warn')
    return it
  }
  const has = (k) => ev[k] != null && ev[k] !== ''
  const et = String(ev.etype || '')
  const groups = []
  const order = (items) => [...items.filter((x) => !x.wide), ...items.filter((x) => x.wide)]
  for (const g of EV_GROUPS) {
    if (g.when && !g.when(et)) continue
    const items = g.keys.filter((k) => has(k) && !used.has(k) && (!EV_KEY_WHEN[k] || EV_KEY_WHEN[k](g.title, et)))
      .map((k) => { used.add(k); return mk(k) })
    if (items.length) groups.push({ title: g.title, tone: g.tone, items: order(items) })
  }
  const rest = Object.keys(ev).filter((k) => !used.has(k) && has(k)).map(mk)
  if (rest.length) groups.push({ title: '其他证据字段', tone: 'other', items: order(rest) })
  return groups
})
const evidenceGroupsFull = computed(() => {
  const e = activeEvent.value
  if (!e) return []
  const mkMeta = (k, label, v, extra = {}) => {
    if (v == null || v === '') return null
    return { k, label, v: String(v), wide: !!extra.wide, mono: !!extra.mono, copy: !!extra.copy, badge: extra.badge }
  }
  const alertItems = [
    mkMeta('title', '告警标题', e.title, { wide: true }),
    mkMeta('severity', '严重级别', sevLabel(e.severity), { badge: e.severity === 'high' || e.severity === 'critical' ? 'bad' : 'warn' }),
    mkMeta('status', '处置状态', statusLabel(e.status)),
    mkMeta('rule_title', '规则名称', eventEvidence.value.rule_title || displayRuleTitle(e), { wide: true }),
    mkMeta('rule_id', '规则 ID', eventEvidence.value.rule_id, { mono: true, copy: true }),
    mkMeta('matched', '匹配特征', eventEvidence.value.matched, { wide: true, mono: true, copy: true }),
    mkMeta('rule_source', '规则来源', ruleSourceLabel.value),
    mkMeta('module', '检测模块', modLabel(e.module)),
    mkMeta('judge', '判定结果', judgeOf(e)),
  ].filter(Boolean)
  const hostItems = [
    mkMeta('hostname', '主机名', e.hostname || short(e.agent_id)),
    mkMeta('ip', 'IP', agentIp(e.agent_id), { mono: true }),
    mkMeta('agent_id', 'Agent ID', e.agent_id, { mono: true, copy: true, wide: true }),
    mkMeta('created_at', '首次发现', fmtTime(e.created_at)),
    mkMeta('updated_at', '最近活跃', fmtTime(e.updated_at)),
  ].filter(Boolean)
  const att = eventAttck.value
  const attckItems = [
    mkMeta('technique', '技术 ID', att.technique, { mono: true }),
    mkMeta('tech_label', '技术名称', att.label),
    mkMeta('tactic', '战术', att.tacticLabel || att.tactic),
  ].filter(Boolean)
  const out = [
    { title: '告警摘要', tone: 'cmd', items: alertItems },
    { title: '主机上下文', tone: 'proc', items: hostItems },
  ]
  if (attckItems.length) out.push({ title: 'ATT&CK 映射', tone: 'sig', items: attckItems })
  out.push(...evidenceGroups.value)
  if (!evidenceGroups.value.length && e.detail && !String(e.detail).startsWith('{')) {
    out.push({
      title: '文本详情',
      tone: 'other',
      items: [{ k: 'detail', label: '详情', v: String(e.detail), wide: true, mono: false, copy: true }],
    })
  }
  return out
})
const evidenceRawText = computed(() => {
  const e = activeEvent.value
  if (!e) return ''
  const payload = eventEvidence.value && Object.keys(eventEvidence.value).length
    ? eventEvidence.value
    : (e.detail || {})
  try {
    return typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2)
  } catch {
    return String(e.detail || '')
  }
})
const sideExtraFields = computed(() => {
  const ev = evidenceFlat.value || {}
  return Object.keys(ev)
    .filter((k) => !EV_SIDE_SKIP.has(k) && ev[k] != null && ev[k] !== '')
    .map((k) => {
      const raw = ev[k]
      return { k, label: colLabel(k), v: typeof raw === 'object' ? JSON.stringify(raw) : String(raw) }
    })
    .slice(0, 24)
})

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(String(text))
    okMsg.value = '已复制'
    setTimeout(() => { okMsg.value = '' }, 1500)
  } catch {
    error.value = '复制失败，请手动选择文本'
  }
}

const RULE_SOURCE_LABELS = {
  agent: 'Agent 快照规则',
  custom: '自定义快照规则',
  elastic: 'Elastic 导入（EVM/快照）',
  elastic_es: 'Elasticsearch EQL 引擎',
  evm: 'EVM 时间线规则',
  lolbin: 'LOLBin 内置规则',
  sensor: '内置传感器',
  platform: '主平台规则',
}

function inferRuleSource(e, ev) {
  const s = ev?.rule_source
  if (s && RULE_SOURCE_LABELS[s]) return s
  const t = String(e?.title || '')
  const mod = String(e?.module || '')
  if (mod === 'elastic_es' || t.startsWith('[ES/EQL]')) return 'elastic_es'
  if (t.startsWith('Elastic EVM：') || t.startsWith('EVM:')) return 'elastic'
  if (t.startsWith('规则命中：')) return 'agent'
  if (mod === 'timeline' && ev?.elastic_rule_id) return 'elastic'
  return s || 'agent'
}

function displayRuleTitle(e) {
  if (!e) return '—'
  const ev = parseEventEvidence(e)
  if (ev.rule_title) return ev.rule_title
  const t = String(e.title || '')
  if (t.startsWith('规则命中：')) {
    const rest = t.slice('规则命中：'.length).split(' · ')[0]
    return rest || t
  }
  if (t.startsWith('[ES/EQL]')) return t.slice('[ES/EQL]'.length).trim() || t
  if (t.startsWith('Elastic EVM：')) return t.slice('Elastic EVM：'.length).trim() || t
  if (t.startsWith('EVM:')) return t.slice(4).trim() || t
  return t || '—'
}

const ruleSourceLabel = computed(() => {
  const e = activeEvent.value
  const ev = eventEvidence.value
  const key = inferRuleSource(e, ev)
  return RULE_SOURCE_LABELS[key] || key || '系统'
})
const alertDesc = computed(() => {
  const e = activeEvent.value
  if (!e) return ''
  if (/规则命中/.test(e.title || '')) {
    return `终端「${modLabel(e.module)}」快照命中平台规则「${eventEvidence.value.rule_id || e.title}」，请结合右侧证据研判。`
  }
  if (String(e.detail || '').startsWith('{')) return e.title || ''
  return e.detail || e.title || ''
})

const MODULE_COLS = {
  process: ['name', 'pid', 'risk_tags', 'module_third_count', 'parent_name', 'user', 'signed', 'path', 'modules_summary'],
  service: ['name', 'display_name', 'risk_tags', 'status', 'start_type', 'account', 'signed', 'path'],
  task: ['task_name', 'risk_tags', 'status', 'command', 'author', 'last_run', 'triggers'],
  startup: ['name', 'location', 'command', 'path', 'user'],
  network: ['proto', 'local', 'remote', 'state', 'process_name', 'pid'],
  file: ['name', 'ext', 'signed', 'sha256', 'path', 'size_kb', 'modified'],
  user: ['name', 'source', 'enabled', 'last_logon', 'session', 'state'],
  sysinfo: ['caption', 'hostname', 'ip', 'domain', 'version', 'build'],
  driver: ['name', 'display_name', 'risk_tags', 'status', 'start_type', 'kind', 'signed', 'signer', 'path'],
  software: ['name', 'version', 'publisher', 'hive', 'user', 'arch', 'install_path'],
  hotfix: ['kb', 'description', 'installed_on', 'installed_by', 'source'],
  listen: ['proto', 'local', 'state', 'process_name', 'pid'],
  netif: ['name', 'ip', 'mac', 'gateway', 'dns', 'status', 'description'],
  groups: ['name', 'member_count', 'members', 'description', 'sid'],
  firewall: ['display_name', 'direction', 'action', 'profile', 'enabled', 'name'],
  shares: ['name', 'path', 'description', 'share_type', 'current_users', 'encrypt'],
  certs: ['name', 'issuer', 'store', 'not_after', 'thumbprint', 'has_private'],
  usb: ['name', 'class', 'status', 'manufacturer', 'instance_id', 'service'],
}

const columns = computed(() => {
  const items = snap.value?.items || []
  if (!items.length) return []
  const keys = Object.keys(items[0] || {})
  const prefer = MODULE_COLS[module.value] || ['name', 'task_name', 'display_name', 'status', 'path', 'command', 'command_line']
  const ordered = prefer.filter((k) => keys.includes(k))
  for (const k of keys) if (!ordered.includes(k)) ordered.push(k)
  return ordered.slice(0, 12)
})
function rowIsNoise(row) {
  if (!row) return false
  if (row.noise === true || row.noise === 1 || row.noise === 'true') return true
  const tags = String(row.risk_tags || '')
  return tags === '系统服务' || tags === '系统任务' || tags === '系统进程'
}
function rowIsRisk(row) {
  if (!row || rowIsNoise(row)) return false
  const score = Number(row.risk_score || 0)
  if (score >= 20) return true
  const tags = String(row.risk_tags || '')
  if (tags && !/^系统/.test(tags)) return true
  const path = String(row.path || row.command || row.command_line || row.execute || '')
  if (HOT_PATH_RE.test(path)) return true
  const signed = String(row.signed || '')
  if (signed && /not|unsigned|invalid|hash/i.test(signed) && !/valid/i.test(signed)) return true
  if (Number(row.module_third_count || 0) > 0) return true
  return false
}
const filteredSnapRows = computed(() => {
  let items = snap.value?.items || []
  if (snapView.value === 'risk') items = items.filter(rowIsRisk)
  else if (snapView.value === 'hide_noise') items = items.filter((r) => !rowIsNoise(r))
  const s = snapQ.value.trim().toLowerCase()
  if (!s) return items
  return items.filter((row) => {
    try {
      return JSON.stringify(row).toLowerCase().includes(s)
    } catch {
      return false
    }
  })
})
const snapPagination = computed(() => paginateSnapshotRows(filteredSnapRows.value, snapPage.value, snapPageSize.value))
watch([snapQ, snapView], () => { snapPage.value = 1 })
watch(snapPagination, (page) => { if (snapPage.value !== page.page) snapPage.value = page.page })
const snapRiskCount = computed(() => (snap.value?.items || []).filter(rowIsRisk).length)
const selectedDll = ref(null)
const processDlls = computed(() => {
  const row = snapRow.value
  if (!row) return []
  const mods = row.modules
  if (Array.isArray(mods)) {
    return mods.map((d) => {
      const signed = String(d?.signed || '')
      const path = String(d?.path || '')
      const hot = !!d?.hot || HOT_PATH_RE.test(path)
      const unsigned = !!(signed && /not|unsigned|invalid|hash/i.test(signed) && !/valid/i.test(signed))
      return {
        name: d?.name || '',
        path,
        size: d?.size,
        signed,
        signer: d?.signer || '',
        company: d?.company || '',
        file_version: d?.file_version || '',
        sha256: d?.sha256 || '',
        hot,
        unsigned,
      }
    })
  }
  return []
})
watch(snapRow, () => { selectedDll.value = null })
const HOT_PATH_RE = /\\(temp|tmp|appdata|users\\public|downloads)\\/i
const snapStats = computed(() => {
  const items = snap.value?.items || []
  const total = items.length
  let unsigned = 0
  let hotpath = 0
  let admins = 0
  let risky = 0
  const hotRows = []
  for (const row of items) {
    const signed = String(row.signed || '')
    const path = String(row.path || row.command || row.command_line || row.execute || '')
    const user = String(row.user || row.account || '')
    if (signed && /not|unsigned|invalid|hash/i.test(signed) && !/valid/i.test(signed)) unsigned += 1
    if (HOT_PATH_RE.test(path)) hotpath += 1
    if (/administrator|system|admin/i.test(user)) admins += 1
    if (rowIsRisk(row)) risky += 1
    let tag = ''
    let sev = 'medium'
    if (row.risk_tags && !rowIsNoise(row)) { tag = String(row.risk_tags).split(',')[0]; sev = Number(row.risk_score || 0) >= 40 ? 'high' : 'medium' }
    else if (HOT_PATH_RE.test(path)) { tag = '可疑路径'; sev = 'high' }
    else if (signed && /not|unsigned|invalid/i.test(signed) && !/valid/i.test(signed)) { tag = '未签名'; sev = 'medium' }
    else if (module.value === 'network' && row.remote && !/^127\.|^::1|^0\.0\.0\.0/i.test(String(row.remote))) {
      tag = '外联'; sev = 'info'
    }
    if (tag && hotRows.length < 8) {
      hotRows.push({
        tag, sev, row,
        title: row.name || row.task_name || row.display_name || row.process_name || '条目',
        sub: (path || row.remote || user || row.modules_summary || '').slice(0, 64),
      })
    }
  }
  const flags = []
  if (risky) flags.push({ k: 'r', tone: 'warn', label: `可疑 ${risky}` })
  if (unsigned) flags.push({ k: 'u', tone: 'bad', label: `未签名 ${unsigned}` })
  if (hotpath) flags.push({ k: 'h', tone: 'warn', label: `可疑路径 ${hotpath}` })
  if (module.value === 'process' && admins) flags.push({ k: 'a', tone: 'info', label: `高权限 ${admins}` })
  const sampleRows = []
  for (const row of items.slice(0, 6)) {
    if (hotRows.some((h) => h.row === row)) continue
    sampleRows.push({
      row,
      title: row.name || row.task_name || row.display_name || row.process_name || '条目',
      sub: String(row.path || row.command || row.command_line || row.remote || row.user || row.pid || '').slice(0, 64),
    })
    if (sampleRows.length >= 5) break
  }
  const fields = items[0] ? Object.keys(items[0]).length : 0
  return {
    total,
    fields,
    unsigned: module.value === 'process' || module.value === 'file' || module.value === 'service' ? unsigned : null,
    hotpath: ['process', 'file', 'startup', 'task', 'service'].includes(module.value) ? hotpath : null,
    admins: module.value === 'process' ? admins : null,
    flags,
    hotRows,
    sampleRows,
  }
})
function openHostThreats(a) {
  if (!a) return
  goPage('events')
  eventAgentId.value = a.agent_id
}
function openSelectedHostThreats() {
  const aid = selected.value?.agent_id || ''
  goMenu('events')
  eventAgentId.value = aid
}




function rowRelatedAlerts(row) {
  if (!row || !selected.value) return []
  const needles = [row.name, row.task_name, row.path, row.command, row.command_line, row.execute]
    .filter(Boolean)
    .map((x) => String(x).toLowerCase())
  if (!needles.length) return []
  return allEvents.value.filter((e) => {
    if (e.agent_id !== selected.value.agent_id) return false
    const blob = `${e.title || ''} ${e.detail || ''}`.toLowerCase()
    return needles.some((n) => n.length >= 4 && blob.includes(n.slice(0, 80)))
  }).slice(0, 5)
}

function openHuntModule(m, q = '') {
  module.value = m
  snapQ.value = q || ''
  if (agents.value[0]) openHost(agents.value[0], 'hosts')
  else goPage('hosts')
}

async function removeEvent(e) {
  if (!e?.id) return
  if (!window.confirm(`删除事件「${e.title}」？`)) return
  try {
    await deleteEvent(e.id)
    if (activeEvent.value?.id === e.id) closeThreat()
    okMsg.value = '事件已删除'
    setTimeout(() => { okMsg.value = '' }, 2000)
    await loadEvents()
  } catch (err) {
    error.value = err?.message || String(err)
  }
}

function judgeOf(e) {
  if (/规则命中/.test(e.title || '')) return '规则命中'
  if (/Defender|排除项/.test(e.title || '')) return '防御削弱'
  if (/^注册表|^持久化/.test(e.title || '')) return '注册表变更'
  if (/乱码|编码/.test(e.title || '')) return '数据质量'
  if (/失败|为空/.test(e.title || '')) return '采集异常'
  return '待研判'
}


function setSection(id) {
  section.value = id
  selected.value = null
  if (id !== 'detect') {
    activeEvent.value = null
  }
  // 概览为单页直达：不在该分区浮出二级菜单，避免挡住看板数据
  menuHover.value = id !== 'overview'
  const pick = defaultPageForSection(id)
  if (pick) goMenu(pick)
  // 去掉左侧栏按钮焦点描边，避免点完像整栏变色
  try { document.activeElement?.blur?.() } catch { /* ignore */ }
}

function goMenu(id) {
  selected.value = null
  clearListFocus()
  stopAiHostsPoll()
  // AI 一级模块已下线：旧链接/缓存落到 ai-analyze 时回总览
  if (id === 'ai-analyze' || id === 'ai') {
    section.value = 'overview'
    page.value = 'overview'
    softRefresh({ overview: true })
    return
  }
  // 跨分区跳转时同步左侧栏
  if (id === 'overview') {
    section.value = 'overview'
    page.value = 'overview'
    softRefresh({ overview: true })
    return
  }
  if (id === 'whitelist') {
    section.value = 'rules'
    page.value = 'rules'
    rulesSection.value = 'whitelist'
    loadWhitelistOnly()
    return
  }
  if (id === 'malware') {
    section.value = 'detect'
    page.value = 'malware'
    eventListReturnPage.value = 'malware'
    focusKey.value = ''
    behaviorCat.value = ''
    eventSevFilter.value = ''
    eventAgentId.value = ''
    activeEvent.value = null
    clearListFocus()
    evtPage.value = 1
    loadEvents(true, true)
    return
  }
  if (['events', 'behaviors', 'attck', 'investigate', 'timeline', 'hunt', 'dns', 'lineage-risk', 'network-awareness', 'abnormal-files', 'approvals'].includes(id)) section.value = 'detect'
  if (id === 'ioc') section.value = 'intel'
  if (['rules', 'seq'].includes(id)) section.value = 'rules'
  if (['hosts', 'groups'].includes(id)) section.value = 'asset'
  if (id === 'baseline') { goMenu('hosts'); return }
  if (id === 'assets') { section.value = 'asset'; id = 'hosts' }
  if (['deploy', 'upgrade', 'audit'].includes(id)) section.value = 'deploy'
  if (['settings', 'policy', 'notify', 'storage', 'accounts', 'archive'].includes(id)) section.value = 'config'
  if (id === 'accounts') loadEdrUsers()

  if (id === 'events' || id === 'behaviors') {
    activeEvent.value = null
    page.value = id
    if (id === 'events') {
      eventListReturnPage.value = 'events'
      resetEventFilters()
      loadGroups().catch(() => {})
    } else {
      focusKey.value = ''
      eventSevFilter.value = ''
      eventAgentId.value = ''
    }
    loadEvents(true, true)
    return
  }
  page.value = id
  if (id === 'rules') {
    loadRules()
    loadMemoryYara()
    loadAgentSyncManifest()
    loadWhitelistOnly()
    if (rulesSection.value === 'logrules') loadLogRules(false)
  }
  if (id === 'settings') { loadSettings(); loadRules() }
  if (id === 'timeline') loadTimeline()
  if (id === 'investigate') {
    // 3 分钟内有结果则复用，避免每次点进都全量重拉
    const fresh = invItems.value.length && Date.now() - lastInvestigateAt < 180000
    if (!fresh) runInvestigate()
  }
  if (id === 'policy') loadPolicyPage()
  if (id === 'hunt') { huntDone.value = false }
  if (id === 'dns') {
    loadGroups().catch(() => {})
    loadDns()
  }
  if (id === 'ioc') loadIoc()
  if (id === 'attck') loadAttckBoard()
  if (id === 'upgrade') loadUpgradePage()
  if (id === 'notify') loadNotify()
  if (id === 'storage') loadStorage()
  if (id === 'seq') loadSeqRules()
  if (id === 'groups') loadGroups()
  if (id === 'audit') loadAudit()
  if (id === 'deploy') { loadDeployPage() }
  if (id === 'assets' || id === 'hosts') refresh()
}

async function loadRules() {
  try {
    const r = await agentRuleStats()
    if (r?.ok) {
      ruleStats.value = r
      agentRules.value = r.items || []
    }
  } catch (e) {
    error.value = e?.message || String(e)
  }
}

async function bulkRulesEnabled(on) {
  const { snapshotIds, evmIds } = ruleBulkTargets(filteredAgentRules.value)
  if (!snapshotIds.length && !evmIds.length) return
  rulesBulkBusy.value = true
  try {
    if (snapshotIds.length) {
      await bulkAgentRulesEnabled({ enabled: !!on, all_filtered: true, rule_ids: snapshotIds })
    }
    if (evmIds.length) {
      await bulkElasticEvmEnabled({ enabled: !!on, rule_ids: evmIds })
      await loadAgentSyncManifest()
    }
  } catch (e) {
    error.value = e?.message || String(e)
  } finally {
    await loadRules()
    rulesBulkBusy.value = false
  }
}

async function bulkElasticRules(on) {
  rulesBulkBusy.value = true
  try {
    await bulkAgentRulesEnabled({ enabled: !!on, all_elastic: true })
    await loadRules()
  } catch (e) {
    error.value = e?.message || String(e)
  } finally {
    rulesBulkBusy.value = false
  }
}

async function bulkElasticEvm(on) {
  rulesBulkBusy.value = true
  try {
    await bulkElasticEvmEnabled({ enabled: !!on, all: true })
    await loadAgentSyncManifest()
    await loadRules()
  } catch (e) {
    error.value = e?.message || String(e)
  } finally {
    rulesBulkBusy.value = false
  }
}


function openRulesMemorySection() {
  rulesSection.value = 'memory'
  if (!memoryYaraPack.value && !memoryYaraBusy.value) loadMemoryYara()
}

function openRulesLogSection() {
  rulesSection.value = 'logrules'
  if (!logRulesBusy.value && !logRulesPack.value?.ok) loadLogRules(false)
}

function openRulesWhitelistSection() {
  rulesSection.value = 'whitelist'
  loadWhitelistOnly()
}

async function loadLogRules(forceReload = false) {
  logRulesBusy.value = true
  logRulesErr.value = ''
  try {
    logRulesPack.value = await getLogRulesPack(!!forceReload)
    if (!logRulesPack.value?.ok) {
      logRulesErr.value = logRulesPack.value?.error || '日志规则包不可用'
    }
  } catch (e) {
    logRulesErr.value = e?.message || String(e)
    logRulesPack.value = null
  } finally {
    logRulesBusy.value = false
  }
}

async function setLogRulesGroup(key, on) {
  if (!isAdmin.value) return
  logRulesControlsBusy.value = true
  logRulesErr.value = ''
  try {
    const groups = { ...(logRulesPack.value?.controls?.groups || {}), [key]: !!on }
    const out = await saveLogRulesControls({ groups })
    if (out?.pack?.ok) logRulesPack.value = out.pack
    else await loadLogRules(true)
  } catch (e) {
    logRulesErr.value = e?.message || String(e)
  } finally {
    logRulesControlsBusy.value = false
  }
}

async function loadWhitelistOnly() {
  try {
    const w = await listWhitelist()
    whitelist.value = w?.items || []
  } catch (e) {
    error.value = e?.message || String(e)
  }
}

/** @param {{ silent?: boolean }} opts — silent 时不占用「刷新同步摘要」按钮，避免 SSE/轮询导致按钮一直闪 */
async function loadAgentSyncManifest(opts = {}) {
  const silent = !!opts.silent
  if (!silent) agentSyncBusy.value = true
  try {
    agentSyncManifest.value = await getAgentSyncManifest()
  } catch {
    if (!silent) agentSyncManifest.value = null
  } finally {
    if (!silent) agentSyncBusy.value = false
  }
}

function shouldRefreshAgentSyncManifest(kind) {
  return kind === 'sync' || kind === 'rules' || kind === 'policy' || kind === 'whitelist' || kind === 'ioc'
    || kind === 'memory_yara' || kind === 'integrations'
}

async function loadAgentIntegrations() {
  agentIntegrationsErr.value = ''
  try {
    agentIntegrations.value = await getAgentIntegrations()
  } catch (e) {
    agentIntegrationsErr.value = e?.message || String(e)
    agentIntegrations.value = null
  }
}

async function toggleAgentIntegrationsPanel() {
  agentIntegrationsOpen.value = !agentIntegrationsOpen.value
  if (agentIntegrationsOpen.value && !agentIntegrations.value?.ok) {
    await loadAgentIntegrations()
  }
}

async function setAgentIntegration(key, on) {
  if (!isAdmin.value || !agentIntegrations.value?.ok) return
  agentIntegrationsBusy.value = true
  agentIntegrationsErr.value = ''
  const defaults = { ...(agentIntegrations.value.defaults || {}), [key]: !!on }
  try {
    const out = await saveAgentIntegrations({ defaults })
    if (out?.ok) {
      agentIntegrations.value = out
    } else {
      await loadAgentIntegrations()
    }
    await loadAgentSyncManifest({ silent: true })
  } catch (e) {
    agentIntegrationsErr.value = e?.message || String(e)
  } finally {
    agentIntegrationsBusy.value = false
  }
}

async function setServerDetection(key, on) {
  if (!isAdmin.value || !agentIntegrations.value?.ok) return
  agentIntegrationsBusy.value = true
  agentIntegrationsErr.value = ''
  const server = { ...(agentIntegrations.value.server || {}), [key]: !!on }
  try {
    const out = await saveAgentIntegrations({ server })
    if (out?.ok) {
      agentIntegrations.value = out
    } else {
      await loadAgentIntegrations()
    }
    await loadAgentSyncManifest({ silent: true })
  } catch (e) {
    agentIntegrationsErr.value = e?.message || String(e)
  } finally {
    agentIntegrationsBusy.value = false
  }
}

async function manualBumpAgentSync() {
  if (!isAdmin.value) return
  agentSyncBumpBusy.value = true
  try {
    const out = await bumpAgentSync('manual')
    if (out?.manifest) agentSyncManifest.value = out.manifest
    else await loadAgentSyncManifest({ silent: true })
  } catch (e) {
    agentIntegrationsErr.value = e?.message || String(e)
  } finally {
    agentSyncBumpBusy.value = false
  }
}

async function loadMemoryYara() {
  memoryYaraBusy.value = true
  memoryYaraErr.value = ''
  try {
    memoryYaraPack.value = await getMemoryYaraRules()
    if (!memoryYaraPack.value?.ok) {
      memoryYaraErr.value = memoryYaraPack.value?.error || '规则包不可用'
    }
  } catch (e) {
    memoryYaraErr.value = e?.message || String(e)
    memoryYaraPack.value = null
  } finally {
    memoryYaraBusy.value = false
  }
}

async function applyMemoryYaraControlsPatch(patch) {
  if (!isAdmin.value) return
  memoryYaraControlsBusy.value = true
  memoryYaraErr.value = ''
  try {
    const out = await saveMemoryYaraControls(patch)
    if (out?.pack?.ok) {
      memoryYaraPack.value = out.pack
    } else {
      await loadMemoryYara()
    }
    loadAgentSyncManifest(true)
  } catch (e) {
    memoryYaraErr.value = e?.message || String(e)
  } finally {
    memoryYaraControlsBusy.value = false
  }
}

function setMemoryYaraGroup(key, on) {
  const groups = { ...(memoryYaraPack.value?.controls?.groups || {}), [key]: !!on }
  applyMemoryYaraControlsPatch({ groups })
}

function toggleMemoryYaraStringRule(r, on) {
  const cur = memoryYaraPack.value?.controls?.disabled_string_rule_ids || []
  let ids = [...cur]
  const id = String(r?.id || '')
  if (!id) return
  if (on) {
    ids = ids.filter((x) => x !== id)
  } else if (!ids.includes(id)) {
    ids.push(id)
  }
  applyMemoryYaraControlsPatch({ disabled_string_rule_ids: ids })
}

function setAllMemoryYaraStringRules(on) {
  if (!isAdmin.value) return
  if (on) {
    applyMemoryYaraControlsPatch({ disabled_string_rule_ids: [] })
    return
  }
  const ids = (memoryYaraPack.value?.items || [])
    .map((r) => String(r?.id || '').trim())
    .filter(Boolean)
  applyMemoryYaraControlsPatch({ disabled_string_rule_ids: ids })
}

function startCreateRule() {
  ruleCreating.value = true
  editingRule.value = null
  ruleFormError.value = ''
  ruleForm.value = emptyRuleForm()
}

function startCreateAbfileRule() {
  rulesSection.value = 'abfile'
  ruleCreating.value = true
  editingRule.value = null
  ruleFormError.value = ''
  ruleForm.value = {
    ...emptyRuleForm(),
    modules: ['file'],
    fieldsText: 'path,name',
    patternsText: '*',
    fileExts: ['exe', 'dll', 'ps1', 'bat', 'cmd', 'vbs', 'js'],
    fileExtsText: 'exe,dll,ps1,bat,cmd,vbs,js',
    severity: 'high',
    note: '异常文件规则',
  }
}

function startCreateAbprocRule() {
  rulesSection.value = 'abproc'
  ruleCreating.value = true
  editingRule.value = null
  ruleFormError.value = ''
  ruleForm.value = {
    ...emptyRuleForm(),
    modules: ['process'],
    fieldsText: 'name,path,command_line,parent_name,child_names',
    patternsText: '',
    severity: 'high',
    note: '异常进程规则',
  }
}

function startCreateAbnetRule() {
  rulesSection.value = 'abnet'
  ruleCreating.value = true
  editingRule.value = null
  ruleFormError.value = ''
  ruleForm.value = {
    ...emptyRuleForm(),
    modules: ['network'],
    fieldsText: 'remote_ip,host,dest_key,url,process_name,process_path,remote_port',
    patternsText: '',
    severity: 'high',
    note: '异常外联规则',
  }
}

async function startEditRule(r) {
  if (isAbfileRule(r)) rulesSection.value = 'abfile'
  else if (isAbprocRule(r)) rulesSection.value = 'abproc'
  else if (isAbnetRule(r)) rulesSection.value = 'abnet'
  ruleCreating.value = false
  editingRule.value = r
  ruleFormError.value = ''
  elasticOfficialDetail.value = null
  const exts = [...(r.file_exts || [])]
  const isSensor = !!(r.builtin || r.source === 'sensor')
  let patterns = (r.patterns || []).filter((p) => p && p !== '*')
  if (isSensor && !patterns.length && r.summary_contains) {
    patterns = [r.summary_contains]
  }
  ruleForm.value = {
    title: r.title || '',
    severity: r.severity || 'medium',
    modules: [...(r.modules || ['process'])],
    fieldsText: (r.fields || []).join(','),
    patternsText: patterns.join('\n'),
    excludePatternsText: (r.exclude_patterns || []).join('\n'),
    fileExts: exts,
    fileExtsText: exts.join(','),
    signedFilter: r.signed_filter || '',
    pathPrefixesText: (r.path_prefixes || []).join(','),
    processNameContains: r.process_name_contains || '',
    parentNameContains: r.parent_name_contains || '',
    childNameContains: r.child_name_contains || '',
    userContains: r.user_contains || '',
    remotePortsText: (r.remote_ports || []).join(','),
    elevatedOnly: !!r.elevated_only,
    requireUnsignedModule: !!r.require_unsigned_module,
    onlyNew: !!r.only_new,
    onlyOverseas: !!r.only_overseas,
    onlyInternal: !!r.only_internal,
    internalScan: !!r.internal_scan,
    minInternalHosts: Number(r.min_internal_hosts) > 0 ? Number(r.min_internal_hosts) : 8,
    match: r.match || 'substring',
    enabled: r.enabled !== false,
    note: r.note || '',
    etype: r.etype || '',
  }
  if (isElasticRule(r)) {
    elasticOfficialBusy.value = true
    try {
      elasticOfficialDetail.value = await getElasticDetectionRuleDetail(r.id)
    } catch (e) {
      elasticOfficialDetail.value = { ok: false, error: e?.message || String(e) }
    } finally {
      elasticOfficialBusy.value = false
    }
  }
}

function cancelRuleForm() {
  ruleCreating.value = false
  editingRule.value = null
  ruleFormError.value = ''
  ruleForm.value = emptyRuleForm()
}

function applyRuleTemplate(t) {
  ruleForm.value = {
    ...emptyRuleForm(),
    title: t.title,
    severity: t.severity,
    modules: [...t.modules],
    fieldsText: t.fieldsText,
    patternsText: t.patternsText,
    fileExts: [...(t.fileExts || [])],
    fileExtsText: (t.fileExts || []).join(','),
    signedFilter: t.signedFilter || '',
    pathPrefixesText: (t.pathPrefixes || []).join(','),
    match: t.match || 'substring',
    note: t.note || '',
    enabled: true,
  }
}

function toggleRuleModule(m) {
  const arr = ruleForm.value.modules
  const i = arr.indexOf(m)
  if (i >= 0) {
    if (arr.length <= 1) return
    arr.splice(i, 1)
  } else {
    arr.push(m)
  }
}

function toggleFileExt(ext) {
  const arr = ruleForm.value.fileExts
  const i = arr.indexOf(ext)
  if (i >= 0) arr.splice(i, 1)
  else arr.push(ext)
  ruleForm.value.fileExtsText = arr.join(',')
}

function syncFileExtsFromText() {
  const arr = String(ruleForm.value.fileExtsText || '')
    .split(/[,;\s]+/)
    .map((x) => x.trim().replace(/^\./, '').toLowerCase())
    .filter(Boolean)
  ruleForm.value.fileExts = [...new Set(arr)]
  ruleForm.value.fileExtsText = ruleForm.value.fileExts.join(',')
}

function toggleField(f) {
  const parts = String(ruleForm.value.fieldsText || '')
    .split(/[,;\s]+/)
    .map((x) => x.trim())
    .filter(Boolean)
  const i = parts.indexOf(f)
  if (i >= 0) parts.splice(i, 1)
  else parts.push(f)
  ruleForm.value.fieldsText = parts.join(',')
}

function buildRulePayload() {
  syncFileExtsFromText()
  const f = ruleForm.value
  const abfile = rulesSection.value === 'abfile' || isAbfileRule(editingRule.value)
  const abproc = rulesSection.value === 'abproc' || isAbprocRule(editingRule.value)
  const abnet = rulesSection.value === 'abnet' || isAbnetRule(editingRule.value)
  const payload = {
    title: f.title.trim(),
    severity: f.severity,
    modules: abfile ? ['file'] : abproc ? ['process'] : abnet ? ['network'] : f.modules,
    fields: abfile
      ? (f.fieldsText || 'path,name')
      : abproc
        ? (f.fieldsText || 'name,path,command_line,parent_name,child_names')
        : abnet
          ? (f.fieldsText || 'remote_ip,host,dest_key,url,process_name,process_path,remote_port')
          : f.fieldsText,
    patterns: f.patternsText,
    exclude_patterns: f.excludePatternsText || '',
    file_exts: f.fileExts,
    signed_filter: f.signedFilter || '',
    path_prefixes: f.pathPrefixesText,
    match: f.match,
    enabled: f.enabled,
    note: f.note,
  }
  if (abfile) {
    payload.abfile = true
    payload.category = 'abfile'
  } else if (abproc) {
    payload.abproc = true
    payload.category = 'abproc'
    payload.process_name_contains = f.processNameContains || ''
    payload.parent_name_contains = f.parentNameContains || ''
    payload.child_name_contains = f.childNameContains || ''
    payload.user_contains = f.userContains || ''
    payload.elevated_only = !!f.elevatedOnly
    payload.require_unsigned_module = !!f.requireUnsignedModule
  } else if (abnet) {
    payload.abnet = true
    payload.category = 'abnet'
    payload.process_name_contains = f.processNameContains || ''
    payload.parent_name_contains = f.parentNameContains || ''
    payload.remote_ports = f.remotePortsText || ''
    payload.only_new = !!f.onlyNew
    payload.only_overseas = !!f.onlyOverseas
    payload.only_internal = !!f.onlyInternal
    payload.internal_scan = !!f.internalScan
    payload.min_internal_hosts = Number(f.minInternalHosts) > 0 ? Number(f.minInternalHosts) : 8
  }
  return payload
}

async function saveRuleForm() {
  ruleSaving.value = true
  ruleFormError.value = ''
  try {
    if (isEditingSensor.value && editingRule.value?.id) {
      const f = ruleForm.value
      syncFileExtsFromText()
      const patterns = String(f.patternsText || '')
        .split(/\n/)
        .map((x) => x.trim())
        .filter(Boolean)
      if (!f.title?.trim()) throw new Error('请填写标题')
      if (!patterns.length) throw new Error('请至少填写一条摘要关键字')
      await updateAgentRule(editingRule.value.id, {
        title: f.title.trim(),
        severity: f.severity,
        note: f.note,
        enabled: f.enabled,
        etype: String(f.etype || '').trim(),
        patterns,
        match: f.match || 'substring',
        summary_contains: patterns[0],
        fields: f.fieldsText,
        file_exts: f.fileExts,
        signed_filter: f.signedFilter || '',
        path_prefixes: f.pathPrefixesText,
      })
      okMsg.value = '内置传感器已更新'
      setTimeout(() => { okMsg.value = '' }, 2000)
      const id = editingRule.value.id
      await loadRules()
      const again = agentRules.value.find((x) => x.id === id)
      if (again) startEditRule(again)
      return
    }
    const payload = buildRulePayload()
    if (ruleCreating.value) {
      await createAgentRule(payload)
      okMsg.value = '规则已创建'
    } else if (editingRule.value?.id) {
      await updateAgentRule(editingRule.value.id, payload)
      okMsg.value = '规则已更新'
    }
    setTimeout(() => { okMsg.value = '' }, 2000)
    cancelRuleForm()
    await loadRules()
  } catch (e) {
    ruleFormError.value = e?.message || String(e)
  } finally {
    ruleSaving.value = false
  }
}

async function resetSensorRule() {
  if (!editingRule.value?.id) return
  if (!window.confirm('恢复该内置传感器为出厂默认配置？')) return
  ruleSaving.value = true
  ruleFormError.value = ''
  try {
    await updateAgentRule(editingRule.value.id, { reset_default: true })
    okMsg.value = '已恢复默认'
    setTimeout(() => { okMsg.value = '' }, 2000)
    const id = editingRule.value.id
    await loadRules()
    const again = agentRules.value.find((x) => x.id === id)
    if (again) startEditRule(again)
  } catch (e) {
    ruleFormError.value = e?.message || String(e)
  } finally {
    ruleSaving.value = false
  }
}

async function toggleRule(r, enabled) {
  try {
    const evmOnly = r?.rule_channel === 'evm' || /\.(evm|fim)$/i.test(String(r?.id || ''))
    if (evmOnly) {
      await bulkElasticEvmEnabled({ enabled: !!enabled, rule_ids: [r.id] })
    } else {
      await patchAgentRule(r.id, { enabled })
    }
    await loadRules()
  } catch (e) {
    error.value = e?.message || String(e)
  }
}

async function removeRule(r) {
  if (r?.builtin || r?.source === 'sensor') {
    error.value = '内置传感器规则不能删除，请关闭启用开关'
    return
  }
  if (!window.confirm(`删除规则「${r.title}」？`)) return
  try {
    await deleteAgentRule(r.id)
    if (editingRule.value?.id === r.id) cancelRuleForm()
    await loadRules()
  } catch (e) {
    error.value = e?.message || String(e)
  }
}

function goEventsWith({ focus = '', agent = '', scope = '' } = {}) {
  goPage('events')
  eventAgentId.value = agent
  const fromCard = scope === 'endpoint' || scope === 'external' || focus === 'process' || focus === 'network'
  if (fromCard && (scope || focus === 'process' || focus === 'network')) {
    eventListScope.value = scope === 'external' || focus === 'network' ? 'external' : 'endpoint'
    focusKey.value = ''
    eventTypeFilter.value = ''
    eventFiltersOn.value = { name: '', ioc: '', group: '', type: '', sev: '' }
    return
  }
  eventListScope.value = ''
  focusKey.value = focus
  eventTypeFilter.value = focus
  eventAgentId.value = agent
  eventFiltersOn.value = { ...eventFiltersOn.value, type: focus || '' }
}
function goPage(id) {
  if (id === 'events') {
    section.value = 'detect'
    page.value = 'events'
    resetEventFilters()
    loadGroups().catch(() => {})
    loadEvents(true, true)
  } else if (id === 'hosts') {
    section.value = 'asset'
    page.value = 'hosts'
  } else {
    page.value = id
  }
}

function eventIntelText(e) {
  const root = parseEventEvidence(e)
  const flat = evidenceFlatOf(root)
  return [
    e?.title, e?.module, e?.hostname,
    flat.ioc_value, flat.ioc_type, flat.domain, flat.query,
    flat.remote, flat.remote_ip, flat.malware, flat.intel_source, flat.matched_from,
    root.ioc_value, root.domain, root.query, root.remote, root.remote_ip, root.malware,
  ].filter(Boolean).join(' ').toLowerCase()
}
function eventSearchText(e) {
  return [
    eventIntelText(e),
    eventCmdSummary(e),
    eventFileHint(e),
  ].join(' ').toLowerCase()
}
function applyEventFilters() {
  eventTypeFilter.value = eventTypeFilter.value || ''
  if (eventTypeFilter.value) eventListScope.value = ''
  focusKey.value = eventTypeFilter.value
  eventFiltersOn.value = {
    name: eventQName.value.trim().toLowerCase(),
    ioc: eventIocQ.value.trim().toLowerCase(),
    group: eventGroupId.value || '',
    type: eventTypeFilter.value || '',
    sev: eventSevFilter.value || '',
  }
}
function resetEventFilters() {
  eventQName.value = ''
  eventIocQ.value = ''
  eventGroupId.value = ''
  eventTypeFilter.value = ''
  eventSevFilter.value = ''
  eventAgentId.value = ''
  focusKey.value = ''
  eventListScope.value = ''
  malwareStatFocus.value = ''
  eventFiltersOn.value = { name: '', ioc: '', group: '', type: '', sev: '' }
}
function clearEventFilters() {
  resetEventFilters()
}
function toggleFocusCat(key) {
  const next = focusKey.value === key ? '' : key
  focusKey.value = next
  eventTypeFilter.value = next
  eventFiltersOn.value = { ...eventFiltersOn.value, type: next }
}
/** 点击告警日志数 → 日志调查，带上主机与 IP/域名关键词 */
function openEventLogHits(e) {
  if (!e) return
  const root = parseEventEvidence(e)
  const flat = evidenceFlatOf(root)
  let q = String(
    flat.ioc_value || flat.domain || flat.query || flat.remote_ip || flat.remote || '',
  ).trim()
  if (!q) {
    const art = eventTitleArtifact(e.title)
    q = art || String(e.title || '').replace(/^情报\s*IOC\s*命中:\s*/i, '').slice(0, 96)
  }
  invQ.value = q
  invRange.value = '7d'
  invFilters.value = {
    nature: '', etype: '', hostname: e.hostname || '',
    path: '', hash_q: '', entity: '', tactic: '', os: '',
    source: '', event_id: '', topic: '',
  }
  invNatureTab.value = ''
  lastInvestigateAt = 0
  goMenu('investigate')
  runInvestigate()
}

let overviewReloadTimer = null
function scheduleOverviewReload() {
  if (page.value !== 'overview') return
  if (overviewReloadTimer) return
  overviewReloadTimer = setTimeout(async () => {
    overviewReloadTimer = null
    try {
      await loadOverview()
    } catch { /* ignore */ }
  }, 400)
}

let lastSoftEventsAt = 0
async function softRefresh({ snap = false, rules = false, overview = false, events = false } = {}) {
  try {
    const list = await listAgents(45)
    agents.value = list?.items || []
    if (selected.value) {
      const still = agents.value.find((a) => a.agent_id === selected.value.agent_id)
      selected.value = still || null
      if (still && (snap || page.value === 'hosts' || page.value === 'assets')) {
        await loadSnap(module.value, { silent: true, keepRow: true })
      }
    }
    const onEventPages = page.value === 'events' || page.value === 'malware' || page.value === 'behaviors'
    const stale = Date.now() - lastSoftEventsAt > 90000
    if (events || overview || page.value === 'overview' || !allEvents.value.length || (onEventPages && stale)) {
      await loadEvents(false)
      lastSoftEventsAt = Date.now()
    }
    if (overview || page.value === 'overview') scheduleOverviewReload()
    if (rules) {
      try {
        const rs = await agentRuleStats()
        if (rs?.ok) {
          ruleStats.value = rs
          if (Array.isArray(rs.items)) agentRules.value = rs.items
        }
      } catch { /* ignore */ }
    }
    lastSyncAt.value = Date.now()
    liveOk.value = true
  } catch {
    liveOk.value = false
  }
}

async function refresh() {
  loading.value = true
  error.value = ''
  // 威胁事件与终端列表并行，避免「先等 agents 再拉告警」造成空白
  const eventsP = loadEvents(false)
  try {
    const [list, proto, rs] = await Promise.all([
      listAgents(45),
      agentProtocol().catch(() => ({})),
      agentRuleStats().catch(() => null),
    ])
    agents.value = list?.items || []
    if (proto?.modules?.length) modules.value = proto.modules
    if (rs?.ok) {
      ruleStats.value = rs
      if (Array.isArray(rs.items)) agentRules.value = rs.items
    }
    if (selected.value) {
      const still = agents.value.find((a) => a.agent_id === selected.value.agent_id)
      selected.value = still || null
      if (still) {
        await loadSnap(module.value, { silent: false, keepRow: true })
      }
    }
    await Promise.all([eventsP, loadOverview(), loadGroups().catch(() => {})])
    if (!timelineItems.value.length) {
      listTimeline({ limit: 80 }).then((tl) => {
        timelineItems.value = tl?.items || []
      }).catch(() => {})
    }
    lastSyncAt.value = Date.now()
    liveOk.value = true
  } catch (e) {
    error.value = e?.message || String(e)
    liveOk.value = false
    await eventsP.catch(() => {})
  } finally {
    loading.value = false
  }
}

function toggleEventSort(key) {
  if (eventSort.value.key === key) {
    eventSort.value = { key, dir: eventSort.value.dir === 'asc' ? 'desc' : 'asc' }
  } else {
    eventSort.value = { key, dir: key === 'severity' ? 'desc' : 'desc' }
  }
}
function sortMark(key) {
  if (eventSort.value.key !== key) return '↕'
  return eventSort.value.dir === 'asc' ? '↑' : '↓'
}
function eventLogCount(e) {
  const n = Number(e?.hit_count)
  if (Number.isFinite(n) && n > 0) return Math.floor(n)
  // 兼容旧数据：同主机同标题仍打开的条数
  const title = e?.title || ''
  const aid = e?.agent_id || ''
  return allEvents.value.filter((x) => x.agent_id === aid && x.title === title).length || 1
}
function toggleEventSelect(id) {
  const set = new Set(selectedEventIds.value)
  if (set.has(id)) set.delete(id)
  else set.add(id)
  selectedEventIds.value = [...set]
}
function toggleSelectAllEvents(ev) {
  if (ev?.target?.checked) {
    const pageIds = new Set(pagedEvents.value.map((e) => e.id))
    selectedEventIds.value = [...new Set([...selectedEventIds.value, ...pageIds])]
  } else {
    const pageIds = new Set(pagedEvents.value.map((e) => e.id))
    selectedEventIds.value = selectedEventIds.value.filter((id) => !pageIds.has(id))
  }
}
async function removeSelectedEvents() {
  const ids = [...selectedEventIds.value]
  if (!ids.length) return
  if (!window.confirm(`删除选中的 ${ids.length} 条事件？`)) return
  for (const id of ids) {
    try { await deleteEvent(id) } catch { /* continue */ }
  }
  selectedEventIds.value = []
  await loadEvents(false)
}
async function removeAllEvents() {
  const filtered = eventFiltersActive.value
  const n = filtered ? filteredEvents.value.length : allEvents.value.length
  const scope = filtered ? '当前筛选结果中的' : '全部'
  if (!window.confirm(`删除${scope} ${n} 条威胁事件？此操作不可恢复。\n已删除的告警不会再从时间线补回；之后的新检出仍会正常告警。`)) return
  try {
    let r
    const on = eventFiltersOn.value || {}
    if (on.name || on.ioc || on.group || on.type || focusKey.value) {
      let deleted = 0
      for (const e of [...filteredEvents.value]) {
        try { await deleteEvent(e.id); deleted += 1 } catch { /* continue */ }
      }
      r = { deleted }
    } else {
      r = await deleteEventsBulk({ agentId: eventAgentId.value, severity: on.sev || eventSevFilter.value })
    }
    selectedEventIds.value = []
    if (activeEvent.value) activeEvent.value = null
    okMsg.value = `已删除 ${r?.deleted ?? 0} 条威胁事件`
    setTimeout(() => { okMsg.value = '' }, 2500)
    await loadEvents(false)
  } catch (e) {
    error.value = e?.message || String(e)
  }
}
async function jumpToPid(pid) {
  const n = Number(pid)
  if (!n) return
  await loadSnap('process', { silent: false, keepRow: false })
  const row = (snap.value?.items || []).find((r) => Number(r.pid) === n)
  if (row) snapRow.value = row
}

const respPendingCount = computed(() =>
  respCommands.value.filter((c) => c.status === 'pending' || c.status === 'sent').length,
)

function actionLabel(a) {
  return ({
    kill_process: '结束进程',
    quarantine_file: '隔离文件',
    isolate_network: '网络隔离',
    unisolate_network: '解除隔离',
    refresh_modules: '刷新模块',
    upgrade: '升级',
    scan_memory: '内存扫描',
    restore_file: '回滚隔离',
    rollback_upgrade: '回滚升级',
    uninstall_agent: '远程卸载',
    collect_diagnostics: '诊断包',
    pull_file: '采集样本',
    reg_read: '读注册表',
    fs_list: '列目录',
    fs_volumes: '枚举盘符',
    fs_stat: '文件信息',
    fs_read: '读文件',
    run_cmd: '执行命令',
    live_query: 'Live Query',
    cancel_upgrade: '取消升级',
    shell_open: 'Shell 开启',
    shell_write: 'Shell 输入',
    shell_poll: 'Shell 输出',
    shell_close: 'Shell 关闭',
  })[a] || a
}

function parseJsonSafe(raw) {
  if (!raw) return {}
  try { return typeof raw === 'string' ? JSON.parse(raw) : raw } catch { return {} }
}

function fmtBytes(n) {
  const v = Number(n)
  if (!Number.isFinite(v) || v < 0) return '—'
  if (v < 1024) return `${Math.round(v)} B`
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`
  return `${(v / (1024 * 1024)).toFixed(1)} MB`
}

async function downloadPulledSample(c) {
  try {
    await downloadAgentSample(c.agent_id, c.id)
    okMsg.value = '样本已开始下载'
    setTimeout(() => { okMsg.value = '' }, 2000)
  } catch (e) {
    error.value = e?.message || String(e)
  }
}

async function restoreQuarantined(c) {
  const res = parseJsonSafe(c.result_json)
  const original = res.original || parseJsonSafe(c.params_json).path
  if (!res.dest && !original) {
    error.value = '该指令结果中没有隔离位置，无法回滚'
    return
  }
  if (!window.confirm(`确认把隔离文件恢复到原位置？\n${original || ''}`)) return
  try {
    await createAgentCommand(c.agent_id, 'restore_file', { dest: res.dest || '', original: original || '' })
    okMsg.value = '回滚指令已下发'
    await loadRespCommands()
    startRespPoll()
  } catch (e) {
    error.value = e?.message || String(e)
  }
}
function cmdStatusLabel(s) {
  return ({ pending: '等待下发', sent: '已送达执行中', done: '成功', failed: '失败' })[s] || s
}
function shortJson(raw) {
  if (!raw) return '—'
  try {
    const o = typeof raw === 'string' ? JSON.parse(raw) : raw
    const t = JSON.stringify(o)
    return t.length > 80 ? `${t.slice(0, 80)}…` : t
  } catch {
    return String(raw).slice(0, 80)
  }
}

function friendlyCmdResult(action, raw) {
  const o = parseJsonSafe(raw)
  if (action === 'kill_process') {
    if (o.killed || o.ok) return `已终止进程 PID ${o.pid ?? '—'}`
    if (o.output) return String(o.output).slice(0, 120)
  }
  if (action === 'quarantine_file') {
    if (o.dest || o.original) return `已隔离至 ${o.dest || o.original}`
  }
  if (action === 'pull_file') {
    const nested = (o.result && typeof o.result === 'object') ? o.result : {}
    const size = o.size ?? nested.size
    const maxB = o.max_bytes ?? nested.max_bytes
    if (o.stored || nested.stored) {
      return `样本已入库 ${o.filename || nested.filename || ''}（${fmtBytes(size)}），点右侧「下载样本」`
    }
    if (o.refused || nested.refused || o.error || nested.error) {
      const err = String(o.error || nested.error || '')
      if (/过大|max_bytes/i.test(err) || maxB) {
        return `文件过大（${fmtBytes(size)} > ${fmtBytes(maxB)}），请升级 Agent 至 0.13.9+（上限 64MB）或在终端本地取证`
      }
      return err || '样本采集被拒绝'
    }
  }
  if (action === 'isolate_network') return o.ok === false ? '网络隔离失败' : '终端已网络隔离'
  if (action === 'unisolate_network') return o.ok === false ? '解除隔离失败' : '已解除网络隔离'
  if (action === 'scan_memory') {
    return `扫描 ${o.scanned ?? 0} 个进程，发现 ${o.finding_count ?? 0} 处可疑`
  }
  if (action === 'live_query') {
    const n = o.row_count ?? (Array.isArray(o.rows) ? o.rows.length : 0)
    return `${o.table || '表'} · ${n} 行`
  }
  if (action === 'restore_file') return o.restored ? `已回滚：${o.restored}` : '隔离回滚完成'
  if (action === 'rollback_upgrade') return '升级回滚已执行'
  if (action === 'upgrade') return o.version ? `升级至 ${o.version}` : '升级指令已执行'
  if (o.output) return String(o.output).slice(0, 120)
  if (o.msg) return String(o.msg).slice(0, 120)
  if (o.error) return String(o.error).slice(0, 120)
  return '详见「处置结果」页签'
}

function goAuditPage() {
  section.value = 'deploy'
  page.value = 'audit'
  loadAudit()
}

async function doResponse(action) {
  const e = activeEvent.value
  if (!e?.agent_id) return
  if (!canRespond.value) {
    error.value = '只读账号不能下发处置'
    return
  }
  const ev = eventEvidence.value.evidence || {}
  const params = {}
  if (action === 'kill_process') {
    const pid = Number(ev.pid)
    if (!pid) {
      error.value = '证据中无 PID，无法结束进程'
      return
    }
    if (!window.confirm(`确认结束主机进程 PID ${pid}？`)) return
    params.pid = pid
    // 身份保护：终端会校验 PID 仍对应取证时的同一进程，避免 PID 复用误杀
    const guid = String(ev.process_guid || '').trim()
    if (guid) params.process_guid = guid
  } else if (action === 'pull_file') {
    const path = ev.path || evidencePath.value
    if (!path) {
      error.value = '证据中无文件路径，无法采集样本'
      return
    }
    if (!window.confirm(`确认从终端提取该文件到平台？\n${path}\n\n上限 64MB；完成后右上角「样本箱」可下载，离开本页也会通知。不修改原文件。`)) return
    params.path = path
    const sha = String(ev.sha256 || '').trim()
    if (/^[0-9a-fA-F]{64}$/.test(sha)) params.sha256 = sha.toLowerCase()
  } else if (action === 'quarantine_file') {
    const path = ev.path || evidencePath.value
    if (!path) {
      error.value = '证据中无文件路径'
      return
    }
    if (!window.confirm(`确认隔离文件？\n${path}`)) return
    params.path = path
    // 内容/实体保护：文件已被替换时终端拒绝隔离
    const sha = String(ev.sha256 || '').trim()
    if (/^[0-9a-fA-F]{64}$/.test(sha)) params.sha256 = sha.toLowerCase()
    const fid = String(ev.file_id || '').trim()
    if (fid) params.file_id = fid
  } else if (action === 'isolate_network') {
    if (!window.confirm('确认网络隔离该终端？（将阻断大部分出站，保留 DNS/管理端）')) return
  } else if (action === 'unisolate_network') {
    if (!window.confirm('确认解除网络隔离？')) return
  } else if (action === 'scan_memory') {
    const pid = Number(ev.pid)
    if (pid) params.pid = pid
    else params.max_processes = 40
    if (!window.confirm(pid ? `扫描进程 PID ${pid} 的内存？` : '未找到 PID，将扫描该主机前 40 个进程内存，继续？')) return
  }
  respBusy.value = true
  try {
    const r = await createAgentCommand(e.agent_id, action, params)
    if (action === 'pull_file' && r?.id) {
      trackSample({
        agentId: e.agent_id,
        commandId: r.id,
        eventId: e.id,
        path: params.path || '',
        hostname: e.hostname || e.agent_hostname || '',
      })
      ensureSampleWatch()
    }
    threatTab.value = 'response'
    resetRespToastKey()
    showRespToast('wait', `${actionLabel(action)} · 已下发`, `指令 ${r?.id || ''} 等待终端执行…`, { sticky: true })
    await loadRespCommands()
    startRespPoll()
  } catch (err) {
    error.value = err?.message || String(err)
  } finally {
    respBusy.value = false
  }
}

function openTimelineFor(agentId) {
  section.value = 'detect'
  page.value = 'timeline'
  tlAgentId.value = agentId || ''
  loadTimeline()
}

/** 概览：外联 IP → 时间线；DNS → DNS 狩猎页 */
function openOverviewNetworkView(mode) {
  if (mode === 'dns') {
    goMenu('dns')
    return
  }
  section.value = 'detect'
  page.value = 'timeline'
  tlAgentId.value = ''
  tlTypeFilter.value = 'net'
  tlQ.value = '外联'
  loadTimeline()
}

function jumpThreatTimelineWindow() {
  const ev = activeEvent.value
  if (!ev?.agent_id) return
  tlAgentId.value = ev.agent_id
  const flat = evidenceFlat.value || {}
  tlQ.value = flat.pid != null && flat.pid !== '' ? String(flat.pid) : (flat.process_name || flat.name || '')
  section.value = 'detect'
  page.value = 'timeline'
  loadTimeline()
}

function huntFromEmptyCmd() {
  const ev = activeEvent.value
  const flat = evidenceFlat.value || {}
  const q = flat.pid != null && flat.pid !== '' ? String(flat.pid) : (flat.process_name || flat.name || ev?.title || '')
  openHuntModule('process', q)
}

const timelineRequestGate = latestRequest()
async function loadTimeline() {
  const current = timelineRequestGate.begin()
  const filters = { agentId: tlAgentId.value, q: tlQ.value, kind: tlTypeFilter.value }
  const stillCurrent = () => current() && filters.agentId === tlAgentId.value && filters.q === tlQ.value && filters.kind === tlTypeFilter.value
  try {
    const r = await listTimeline({ ...filters, limit: 300 })
    if (!stillCurrent()) return
    timelineItems.value = r?.items || []
    timelineKinds.value = r?.kinds || {}
    timelineTotal.value = r?.total ?? timelineItems.value.length
    tlOpenId.value = null
  } catch (e) {
    if (!stillCurrent()) return
    error.value = e?.message || String(e)
  }
}

function natureLabel(n) {
  return ({ threat: '威胁', risk: '风险', minor: '细微', surface: '攻击面' })[n] || n || '—'
}
function histMax() {
  let m = 1
  for (const b of invHist.value || []) m = Math.max(m, Number(b.total) || 0)
  return m
}
function histSegH(b, key) {
  const v = Number(b?.[key]) || 0
  const pct = Math.round((v / histMax()) * 100)
  return pct > 0 ? `${Math.max(pct, 3)}%` : '0'
}
function histTick(ts) {
  const s = String(ts || '')
  return s.length >= 16 ? s.slice(11, 16) : s.slice(5, 16)
}
function loadInvLocal() {
  try {
    invSaved.value = JSON.parse(localStorage.getItem('edr_inv_saved') || '[]') || []
    invHistory.value = JSON.parse(localStorage.getItem('edr_inv_hist') || '[]') || []
  } catch {
    invSaved.value = []
    invHistory.value = []
  }
}
function persistInvLocal() {
  localStorage.setItem('edr_inv_saved', JSON.stringify(invSaved.value.slice(0, 30)))
  localStorage.setItem('edr_inv_hist', JSON.stringify(invHistory.value.slice(0, 40)))
}
function saveInvQuery() {
  const name = window.prompt('保存名称', invQ.value || '未命名查询')
  if (!name) return
  invSaved.value.unshift({
    name,
    q: invQ.value,
    range: invRange.value,
    ...invFilters.value,
    natureTab: invNatureTab.value,
    hideProcNoise: invHideProcNoise.value,
  })
  persistInvLocal()
  invShowSaved.value = true
  flashOk('查询已保存')
}
function applyInvSaved(s) {
  if (!s) return
  invQ.value = s.q || ''
  invRange.value = s.range || 'today'
  invFilters.value = {
    nature: s.nature || '',
    etype: s.etype || '',
    hostname: s.hostname || '',
    path: s.path || '',
    hash_q: s.hash_q || '',
    entity: s.entity || '',
    tactic: s.tactic || '',
    os: s.os || '',
    source: s.source || '',
    event_id: s.event_id || '',
    topic: s.topic || '',
  }
  invNatureTab.value = s.natureTab || s.nature || ''
  if (s.hideProcNoise !== undefined) invHideProcNoise.value = !!s.hideProcNoise
  invShowSaved.value = false
  invShowHist.value = false
  runInvestigate()
}
function setInvNature(n) {
  invNatureTab.value = n || ''
  invFilters.value = { ...invFilters.value, nature: n || '' }
  runInvestigate()
}
function setInvTopic(id) {
  const cur = invFilters.value.topic
  const next = cur === id ? '' : id
  invFilters.value = {
    ...invFilters.value,
    topic: next,
    etype: '',
    // 关注里点「文件创建」与「更多筛选 → Sysmon」对齐，但不过度收窄 EventID
    source: next === 'file_create' ? '' : (next ? invFilters.value.source : ''),
    event_id: next === 'file_create' ? '' : (next ? invFilters.value.event_id : ''),
  }
  runInvestigate()
}
/** Sysmon + 文件创建合并：按文件主题拉宽匹配，避免 source∧E11 过严导致空列表 */
function toggleInvSysmonFile() {
  const on = invSysmonFileOn.value
  if (on) {
    invFilters.value = {
      ...invFilters.value,
      topic: '',
      etype: '',
      source: '',
      event_id: '',
    }
  } else {
    invFilters.value = {
      ...invFilters.value,
      topic: 'file_create',
      etype: '',
      source: '',
      event_id: '',
      nature: '',
    }
    invNatureTab.value = ''
    // 近 1 小时往往几乎没有落地事件，自动放宽到今天便于看到数据
    if (invRange.value === '1h') invRange.value = 'today'
  }
  runInvestigate()
}
function invRowIsSysmon(it) {
  if (!it) return false
  const d = it.detail || {}
  const src = String(d.source || it.source || '').toLowerCase()
  if (src.includes('sysmon')) return true
  const et = String(it.etype || '')
  return /sysmon|file_create|file_stream|file_delete|pipe_created|process_tampering/i.test(et + ' ' + (it.summary || ''))
}
function invTopicLabel(tp) {
  return ({ file_create: '文件创建', startup: '启动', task: '计划任务', service: '服务' })[tp] || tp
}
function resetInvestigate() {
  invQ.value = ''
  invFilters.value = { nature: '', etype: '', hostname: '', path: '', hash_q: '', entity: '', tactic: '', os: '', source: '', event_id: '', topic: '' }
  invNatureTab.value = ''
  invRange.value = 'today'
  invMoreFilters.value = false
  invHideProcNoise.value = false
  closeInvDetail()
  runInvestigate()
}
let invReqSeq = 0
let lastInvestigateAt = 0
async function runInvestigate() {
  const seq = ++invReqSeq
  invBusy.value = true
  try {
    const nature = invNatureTab.value || invFilters.value.nature || ''
    const fileFocus = invFilters.value.topic === 'file_create'
    const r = await investigateLogs({
      q: invQ.value.trim(),
      range: invRange.value,
      nature,
      etype: invFilters.value.etype,
      hostname: invFilters.value.hostname,
      path: invFilters.value.path,
      hash_q: invFilters.value.hash_q,
      source: invFilters.value.source,
      event_id: invFilters.value.event_id,
      topic: invFilters.value.topic,
      hide_proc_noise: 0,
      limit: fileFocus ? 400 : 300,
    })
    if (seq !== invReqSeq) return
    let items = r?.items || []
    const ent = String(invFilters.value.entity || '').trim().toLowerCase()
    if (ent) {
      items = items.filter((it) => `${it.name || ''} ${it.path || ''} ${it.command_line || ''}`.toLowerCase().includes(ent))
    }
    if (invFilters.value.tactic) {
      items = items.filter((it) => guessAttck(it.summary || it.title, it.module).tactic === invFilters.value.tactic)
    }
    if (invFilters.value.os) {
      items = items.filter((it) => agentOsOf(it.agent_id) === invFilters.value.os)
    }
    invItems.value = items
    invPage.value = 1
    invCounts.value = r?.counts || { all: 0, threat: 0, risk: 0, minor: 0, surface: 0 }
    invHist.value = r?.histogram || []
    invFacets.value = r?.facets || { etype: [], hostname: [] }
    lastInvestigateAt = Date.now()
    const stamp = fmtTime(new Date().toISOString())
    invHistory.value.unshift({
      at: stamp,
      q: invQ.value,
      range: invRange.value,
      ...invFilters.value,
      natureTab: invNatureTab.value,
      hideProcNoise: invHideProcNoise.value,
    })
    invHistory.value = invHistory.value.slice(0, 40)
    persistInvLocal()
  } catch (e) {
    if (seq === invReqSeq) error.value = e?.message || String(e)
  } finally {
    if (seq === invReqSeq) invBusy.value = false
  }
}
async function openInvDetail(id) {
  if (!id) return
  invDetailId.value = id
  invDetailTab.value = 'info'
  try {
    const r = await investigateLogDetail(id)
    invDetail.value = r
  } catch (e) {
    error.value = e?.message || String(e)
    invDetail.value = null
  }
}
function closeInvDetail() {
  invDetail.value = null
  invDetailId.value = null
  entityView.value = null
}

// ---- 策略版本 / 生效情况 ----
const POLICY_STATUS_LABELS = {
  applied: '已生效', probation: '试用中', rejected: '已拒绝', rolled_back: '已回滚', none: '未下发',
}
const policyHistory = ref([])
const policyRollout = ref(null)
async function loadPolicyMeta() {
  try {
    const [h, r] = await Promise.all([getPolicyHistory('global'), getPolicyRollout('global')])
    policyHistory.value = h?.items || []
    policyRollout.value = r || null
  } catch { /* 旧服务端无此接口 */ }
}
async function doPolicyRollback(rev) {
  if (!window.confirm(`以 rev ${rev} 的内容发布新版本？终端会在下次心跳原子生效。`)) return
  try {
    const r = await rollbackPolicy(rev, 'global')
    okMsg.value = `已回滚：发布为 rev ${r?.rev}`
    setTimeout(() => { okMsg.value = '' }, 2500)
    await loadPolicyPage()
  } catch (e) { error.value = e?.message || String(e) }
}

// ---- DNS 狩猎 ----
const dnsItems = ref([])
const dnsQ = ref('')
const dnsDomainQ = ref('')
const dnsIpQ = ref('')
const dnsProcQ = ref('')
const dnsAgent = ref('')
const dnsGroupId = ref('')
const dnsNx = ref(false)
const dnsDgaOnly = ref(false)
const dnsIntelOnly = ref(false)
const dnsBusy = ref(false)
const dnsPage = ref(1)
const dnsPageSize = ref(20)
const dnsSort = ref({ key: 'hits', dir: 'desc' })
const dnsFiltersOn = ref({
  domain: '', ip: '', proc: '', group: '', nx: false, dga: false, intel: false, agent: '',
})

const dnsIocMeta = ref({ lib: 'ioc_data', path: '', ok: null, matched: 0, hint: '' })

const dnsHasFilter = computed(() => {
  const on = dnsFiltersOn.value || {}
  return Boolean(on.domain || on.ip || on.proc || on.group || on.nx || on.dga || on.intel || on.agent)
})

const filteredDnsItems = computed(() => {
  const on = dnsFiltersOn.value || {}
  let list = [...(dnsItems.value || [])]
  if (on.group) {
    const g = (groupItems.value || []).find((x) => String(x.id) === String(on.group))
    const ids = new Set((g?.agent_ids || []).map(String))
    list = ids.size ? list.filter((d) => ids.has(String(d.agent_id))) : []
  }
  if (on.domain) {
    const q = on.domain
    list = list.filter((d) => String(d.domain || '').toLowerCase().includes(q))
  }
  if (on.ip) {
    const q = on.ip
    list = list.filter((d) => (d.answers || []).some((a) => String(a).toLowerCase().includes(q)))
  }
  if (on.proc) {
    const q = on.proc
    list = list.filter((d) => (d.processes || []).some((p) => String(p).toLowerCase().includes(q)))
  }
  if (on.nx) list = list.filter((d) => Number(d.nx_hits || 0) > 0)
  if (on.dga) list = list.filter((d) => Number(d.max_dga || 0) >= 0.7)
  if (on.intel) list = list.filter((d) => d.ioc_hit)
  const { key, dir } = dnsSort.value
  list.sort((a, b) => {
    let av = a[key]
    let bv = b[key]
    if (key === 'hits' || key === 'nx_hits' || key === 'max_dga') {
      av = Number(av) || 0
      bv = Number(bv) || 0
    } else if (key === 'ioc_hit') {
      av = a.ioc_hit ? 1 : 0
      bv = b.ioc_hit ? 1 : 0
    } else {
      av = av == null ? '' : String(av)
      bv = bv == null ? '' : String(bv)
    }
    if (av === bv) return String(a.domain || '').localeCompare(String(b.domain || ''))
    const cmp = av > bv ? 1 : -1
    return dir === 'asc' ? cmp : -cmp
  })
  return list
})

const dnsStats = computed(() => {
  const list = filteredDnsItems.value
  return {
    total: list.length,
    hits: list.reduce((s, d) => s + (Number(d.hits) || 0), 0),
    nx: list.filter((d) => Number(d.nx_hits) > 0).length,
    intel: list.filter((d) => d.ioc_hit).length,
  }
})

function dnsHitChip(h) {
  if (!h) return '情报'
  const fam = String(h.family || '').trim() || String(h.malware || '').split(/[,;]/)[0].trim()
  if (fam && !/^https?:/i.test(fam) && fam.toLowerCase() !== 'unknown') {
    return fam.length > 18 ? `${fam.slice(0, 18)}…` : fam
  }
  if (h.label) {
    const lab = String(h.label)
    return lab.length > 22 ? `${lab.slice(0, 22)}…` : lab
  }
  const m = String(h.matched || '').trim()
  if (m) return m.length > 18 ? `${m.slice(0, 10)}…${m.slice(-6)}` : m
  return '情报'
}
function dnsHitTags(d) {
  const out = []
  const seen = new Set()
  for (const h of d?.ioc_hits || []) {
    for (const t of (h.tags || [])) {
      const s = String(t || '').trim()
      if (!s || seen.has(s.toLowerCase())) continue
      if (/^https?:/i.test(s)) continue
      seen.add(s.toLowerCase())
      out.push(s.length > 16 ? `${s.slice(0, 16)}…` : s)
    }
    if (h.source && !['ioc_db', 'ioc', 'sqlite', 'mysql', 'es'].includes(String(h.source).toLowerCase())) {
      const src = String(h.source)
      const short = src.length > 20 ? `${src.slice(0, 20)}…` : src
      if (!seen.has(short.toLowerCase())) {
        seen.add(short.toLowerCase())
        out.push(short)
      }
    }
  }
  return out
}
function dnsIocLabel(d) {
  return dnsHitChip((d?.ioc_hits || [])[0])
}
function dnsIocTitle(d) {
  const rows = d?.ioc_hits || []
  if (!rows.length) return '命中 ioc_data.db（精确）'
  return rows.map((h) => {
    const via = h.via_label || h.via || ''
    const fam = h.family || h.malware || ''
    const src = h.source ? ` @${h.source}` : ''
    const ans = h.answer_ip ? ` ←${h.answer_ip}` : ''
    return `[${via}] ${h.type || 'ioc'}=${h.matched || ''}${fam ? ` · ${fam}` : ''}${ans}${src}`
  }).join('\n')
}

const dnsPageCount = computed(() => Math.max(1, Math.ceil((filteredDnsItems.value || []).length / dnsPageSize.value)))
const pagedDnsItems = computed(() => {
  const start = (dnsPage.value - 1) * dnsPageSize.value
  return filteredDnsItems.value.slice(start, start + dnsPageSize.value)
})
watch([filteredDnsItems, dnsPageSize], () => {
  if (dnsPage.value > dnsPageCount.value) dnsPage.value = dnsPageCount.value
})
watch([() => dnsSort.value.key, () => dnsSort.value.dir, () => dnsFiltersOn.value], () => {
  dnsPage.value = 1
})

function toggleDnsSort(key) {
  if (dnsSort.value.key === key) {
    dnsSort.value = { key, dir: dnsSort.value.dir === 'asc' ? 'desc' : 'asc' }
  } else {
    dnsSort.value = { key, dir: key === 'domain' ? 'asc' : 'desc' }
  }
}
function dnsSortMark(key) {
  if (dnsSort.value.key !== key) return '↕'
  return dnsSort.value.dir === 'asc' ? '↑' : '↓'
}
function applyDnsFilters() {
  const prev = dnsFiltersOn.value || {}
  const next = {
    domain: dnsDomainQ.value.trim().toLowerCase(),
    ip: dnsIpQ.value.trim().toLowerCase(),
    proc: dnsProcQ.value.trim().toLowerCase(),
    group: dnsGroupId.value || '',
    nx: !!dnsNx.value,
    dga: !!dnsDgaOnly.value,
    intel: !!dnsIntelOnly.value,
    agent: dnsAgent.value || '',
  }
  // 分组 / DGA / 情报 仅前端滤；终端与关键词变化才回源
  const needReload = !dnsItems.value.length
    || prev.agent !== next.agent
    || prev.nx !== next.nx
    || prev.domain !== next.domain
    || prev.ip !== next.ip
    || prev.proc !== next.proc
  dnsFiltersOn.value = next
  if (needReload) loadDns()
  else dnsPage.value = 1
}
function resetDnsFilters() {
  dnsDomainQ.value = ''
  dnsIpQ.value = ''
  dnsProcQ.value = ''
  dnsQ.value = ''
  dnsAgent.value = ''
  dnsGroupId.value = ''
  dnsNx.value = false
  dnsDgaOnly.value = false
  dnsIntelOnly.value = false
  dnsFiltersOn.value = {
    domain: '', ip: '', proc: '', group: '', nx: false, dga: false, intel: false, agent: '',
  }
  loadDns()
}
async function loadDns() {
  dnsBusy.value = true
  try {
    if (!agents.value.length) {
      try {
        const list = await listAgents(45)
        agents.value = list?.items || []
      } catch { /* ignore */ }
    }
    // 服务端用组合关键词预筛，细项在客户端再滤
    const q = [
      dnsFiltersOn.value.domain || dnsDomainQ.value.trim(),
      dnsFiltersOn.value.ip || dnsIpQ.value.trim(),
      dnsFiltersOn.value.proc || dnsProcQ.value.trim(),
      dnsQ.value.trim(),
    ].filter(Boolean)[0] || ''
    const agentId = dnsFiltersOn.value.agent || dnsAgent.value
    const nxOnly = !!(dnsFiltersOn.value.nx || dnsNx.value)
    const r = await huntDns({ q, agentId, nxOnly, limit: 800, matchIoc: true })
    dnsItems.value = r?.items || []
    dnsIocMeta.value = r?.ioc || { lib: 'ioc_data', path: '', ok: null, matched: 0, hint: '' }
    dnsPage.value = 1
  } catch (e) {
    error.value = e?.message || String(e)
  } finally {
    dnsBusy.value = false
  }
}
/** 点次数 → 日志调查 */
function openDnsLogHits(d) {
  if (!d) return
  invQ.value = String(d.domain || (d.answers || [])[0] || '').trim()
  invRange.value = '7d'
  invFilters.value = {
    nature: '', etype: '', hostname: d.hostname || '',
    path: '', hash_q: '', entity: '', tactic: '', os: '',
    source: '', event_id: '', topic: '',
  }
  invNatureTab.value = ''
  lastInvestigateAt = 0
  goMenu('investigate')
  runInvestigate()
}
/** 点行 / 域名 → 威胁事件按情报 IP/域名筛选 */
function openDnsThreat(d) {
  if (!d) return
  const ioc = String(d.domain || (d.answers || [])[0] || '').trim()
  section.value = 'detect'
  page.value = 'events'
  eventListReturnPage.value = 'events'
  resetEventFilters()
  eventIocQ.value = ioc
  eventTypeFilter.value = ''
  applyEventFilters()
  loadEvents(false)
}

// ---- 进程实体（boot_id + pid + 创建时间；退出后保留墓碑） ----
const entityView = ref(null)
const entityBusy = ref(false)
const entityErr = ref('')
const invEntityId = computed(() => {
  const it = invDetail.value?.item || {}
  const raw = invDetail.value?.raw
  const d = (raw && typeof raw === 'object' && (raw.detail || raw)) || parseJsonSafe(it.detail_json)
  return String(d?.entity_id || it.entity_id || '')
})
async function loadEntity(entityId) {
  const aid = invDetail.value?.item?.agent_id
  if (!aid || !entityId) return
  entityBusy.value = true
  entityErr.value = ''
  try {
    entityView.value = await getProcessEntity(aid, entityId)
  } catch (e) {
    entityView.value = null
    entityErr.value = e?.message || String(e)
  } finally {
    entityBusy.value = false
  }
}
function openEntityTab() {
  invDetailTab.value = 'entity'
  loadEntity(invEntityId.value)
}
function entityFieldsOf(e) {
  if (!e) return []
  const rows = [
    ['实体 ID', e.entity_id], ['PID / 父 PID', `${e.pid ?? '—'} / ${e.ppid ?? '—'}`], ['路径', e.path],
    ['命令行', e.command_line], ['用户', e.user], ['完整性', e.integrity], ['创建时间', e.create_time],
    ['退出时间', e.exit_time], ['退出码', e.exit_code], ['开机标识', e.boot_id], ['来源', e.source],
  ]
  return rows.filter(([, v]) => v !== '' && v != null).map(([k, v]) => ({ k, v }))
}
function jumpInvTimeline() {
  const it = invDetail.value?.item || {}
  const aid = it.agent_id
  if (!aid) {
    error.value = '该日志缺少终端 ID，无法打开时间线'
    return
  }
  closeInvDetail()
  openTimelineFor(aid)
}
function jumpInvHost() {
  const it = invDetail.value?.item || {}
  const aid = it.agent_id
  if (!aid) {
    error.value = '该日志缺少终端 ID，无法打开主机'
    return
  }
  let a = agents.value.find((x) => x.agent_id === aid)
  if (!a && it.hostname) {
    a = agents.value.find((x) => String(x.hostname || '').toLowerCase() === String(it.hostname).toLowerCase())
  }
  if (!a) {
    a = {
      agent_id: aid,
      hostname: it.hostname || aid,
      ip: '',
      online: false,
      last_seen: '',
      version: '',
    }
  }
  closeInvDetail()
  openHost(a, 'hosts')
}

function etypeKind(etype) {
  const e = String(etype || '').toLowerCase()
  if (e.includes('remote_thread') || e.includes('protect_block') || e.includes('driver')) return 'alert'
  if (e.includes('image_load')) return 'module'
  if (e.includes('scriptblock') || e.startsWith('win_ps')) return 'script'
  if (e.includes('file') || e.startsWith('fim_')) return 'file'
  if (e.includes('exit')) return 'exit'
  if (e.includes('dns') || e.includes('network')) return 'net'
  if (['persist', 'registry', 'service', 'task', 'account', 'logon', 'group', 'audit', 'priv'].some((k) => e.includes(k))) return 'persist'
  if (e.includes('process') || e.includes('live') || e.includes('thread') || e.includes('access')) return 'proc'
  return 'other'
}
function etypeLabel(etype) {
  const map = {
    linux_journal: 'Linux 系统日志',
    process_create: '进程创建',
    process_create_live: '进程创建(WMI)',
    process_create_etw: '进程创建(ETW)',
    process_create_kernel: '进程创建(内核)',
    process_exit: '进程退出',
    process_exit_kernel: '进程退出(内核)',
    process_exit_etw: '进程退出(ETW)',
    dns_summary: 'DNS 汇总',
    dns_nx_burst: 'DNS 解析失败爆发',
    registry_set: '注册表安全项变更',
    registry_delete: '注册表安全项删除',
    fim_add: 'FIM 新增',
    fim_modify: 'FIM 修改',
    fim_delete: 'FIM 删除',
    fim_rename: 'FIM 重命名',
    fim_overflow: 'FIM 变更过多',
    process_access: '进程打开',
    remote_thread: '远程线程',
    file_create: '文件创建',
    file_write: '文件更新',
    file_write_etw: '文件落地(ETW)',
    network: '网络连接',
    network_connect: '网络外联',
    network_connect_etw: '网络外联(ETW)',
    dns_query: 'DNS 查询',
    registry_write: '注册表写入',
    persist_add: '持久化新增',
    persist_modify: '持久化修改',
    persist_delete: '持久化删除',
    win_logon: '登录成功',
    win_logon_fail: '登录失败',
    win_explicit_logon: '显式凭据',
    win_account_create: '账号创建',
    win_account_enable: '账号启用',
    win_password_reset: '密码重置',
    win_group_add: '加入用户组',
    win_service_install: '服务安装',
    win_task_create: '计划任务创建',
    win_task_update: '计划任务更新',
    win_audit_clear: '清空安全日志',
    image_load_etw: 'DLL 加载(ETW)',
    image_load_kernel: 'DLL 加载(内核)',
    driver_load_kernel: '驱动加载(内核)',
    remote_thread_kernel: '远程线程注入',
    protect_block_kernel: '自保护拦截',
    sensor_status: '传感器状态',
    etw_status: 'ETW 状态',
    winevent_status: '事件通道状态',
  }
  return map[etype] || etype || '事件'
}
const DETAIL_LABELS = {
  name: '名称', path: '路径', pid: 'PID', ppid: '父PID', parent_name: '父进程',
  parent_path: '父路径', command_line: '命令行', user: '用户', signed: '签名', signer: '签名者',
  sha256: 'SHA256', size: '大小', size_kb: '大小KB', ext: '扩展名',
  modified: '修改时间', created: '创建时间', directory: '目录', location: '扫描根目录',
  process_name: '关联进程', source: '采集来源', remote: '远端', local: '本地', proto: '协议',
  daddr: '目标 IP', dport: '目标端口', saddr: '源 IP', sport: '源端口',
  image: '映像', target_pid: '目标 PID', company: '公司名', file_version: '文件版本',
  module: '模块', module_name: '模块名', host_process: '宿主进程', process_path: '进程路径',
  entity_id: '进程实体', parent_entity_id: '父进程实体', boot_id: '开机标识', exit_code: '退出码',
  duration_sec: '存活秒数', query: '查询域名', qtype_name: '记录类型', status_name: '解析结果',
  answers: '应答 IP', cnames: 'CNAME', dga_score: 'DGA 评分', domain: '域名',
  reg_key: '注册表键', value_name: '值名', value: '值', old_value: '旧值', value_type: '值类型',
  category: '类别', label: '监控点', old_sha256: '旧 SHA256', old_path: '原路径', offline: '离线期间',
  root: '监控根目录', mtime: '修改时间',
}
function techChip(id, label) {
  const tid = String(id || '').trim()
  if (!tid) return ''
  const lab = String(label || '').trim()
  if (!lab || lab === tid) return tid
  return `${tid} · ${lab}`
}
function tlPid(t) {
  const d = parseTlDetail(t)
  const v = d?.pid ?? d?.target_pid
  return v == null || v === '' ? '' : String(v)
}
function openTimelineHostPid(t) {
  const a = agents.value.find((x) => x.agent_id === t.agent_id)
  const pid = tlPid(t)
  if (a) {
    module.value = 'process'
    openHost(a, 'hosts')
    if (pid) {
      snapQ.value = pid
      setTimeout(() => {
        const hit = (snap.value?.items || []).find((r) => String(r.pid) === pid)
        if (hit) snapRow.value = hit
      }, 600)
    }
  } else goMenu('hosts')
}
function detailEntries(t) {
  const d = parseTlDetail(t)
  if (!d) return []
  const prefer = [
    'name', 'module', 'module_name', 'pid', 'ppid', 'parent_name', 'parent_path',
    'path', 'image', 'command_line', 'user', 'host_process', 'process_name',
    'signed', 'signer', 'sha256', 'company', 'file_version', 'ext', 'size', 'size_kb',
    'modified', 'created', 'directory', 'location',
    'remote', 'local', 'proto', 'daddr', 'dport', 'source',
  ]
  const keys = [
    ...prefer.filter((k) => d[k] != null && d[k] !== ''),
    ...Object.keys(d).filter((k) => !prefer.includes(k) && d[k] != null && d[k] !== '' && typeof d[k] !== 'object'),
  ]
  return keys.map((k) => ({
    k: DETAIL_LABELS[k] || colLabel(k) || k,
    key: k,
    v: String(d[k]),
    mono: ['path', 'parent_path', 'command_line', 'sha256', 'signer', 'remote', 'local', 'directory'].includes(k),
    wide: ['command_line', 'path', 'parent_path', 'sha256', 'signer'].includes(k),
  }))
}
function parseTlDetail(t) {
  let d = t?.detail
  if (typeof d === 'string') {
    try { d = JSON.parse(d) } catch { return null }
  }
  if (!d || typeof d !== 'object' || Array.isArray(d)) return null
  return d
}
function detailGroupsTl(t) {
  const rows = detailEntries(t)
  if (!rows.length) return []
  const groups = [
    { title: '进程', keys: ['name', 'pid', 'ppid', 'process_guid', 'parent_guid', 'parent_name', 'user', 'target_pid', 'process_name', 'host_process', 'create_time', 'elevated', 'integrity'] },
    { title: '模块 / 路径', keys: ['module', 'module_name', 'path', 'parent_path', 'command_line', 'image', 'directory', 'location', 'script_block', 'payload', 'process_path'] },
    { title: '签名 / 哈希', keys: ['signed', 'signer', 'sha256', 'company', 'file_version', 'ext', 'size', 'size_kb', 'created', 'modified'] },
    { title: '网络', keys: ['remote', 'local', 'proto', 'daddr', 'dport', 'saddr', 'sport'] },
    { title: '其他', keys: [] },
  ]
  const used = new Set()
  const out = []
  for (const g of groups.slice(0, 4)) {
    const items = rows.filter((r) => g.keys.includes(r.key))
    items.forEach((r) => used.add(r.key))
    if (items.length) out.push({ title: g.title, items })
  }
  const rest = rows.filter((r) => !used.has(r.key))
  const meta = [
    { k: '事件类型', key: '_etype', v: etypeLabel(t.etype), mono: false, wide: false },
    { k: '级别', key: '_sev', v: sevLabel(t.severity), mono: false, wide: false },
    { k: '主机', key: '_host', v: t.hostname || short(t.agent_id), mono: false, wide: false },
    { k: '时间', key: '_ts', v: fmtTime(t.ts || t.created_at), mono: false, wide: false },
  ]
  if (rest.length) out.push({ title: '其他字段', items: rest })
  out.unshift({ title: '事件信息', items: meta })
  return out
}
function detailPreview(t) {
  const rows = detailEntries(t)
  const want = ['名称', '模块', 'PID', '进程名', '用户', '父进程', '路径', '命令行', '签名', '签名者', '公司', 'SHA256', '远端', '扩展名', '目录', '大小KB', '创建时间', '修改时间']
  return rows.filter((r) => want.includes(r.k)).slice(0, 8).map((r) => ({
    k: r.k,
    v: r.v.length > 56 ? `${r.v.slice(0, 56)}…` : r.v,
  }))
}
function storyDetailPreview(n) {
  return detailPreview({ detail: n?.detail }).slice(0, 3)
}
function openTimelineHost(t) {
  const a = agents.value.find((x) => x.agent_id === t.agent_id)
  if (a) openHost(a, 'hosts')
  else goMenu('hosts')
}
function openTimelineThreats(t) {
  section.value = 'detect'
  page.value = 'events'
  focusKey.value = ''
  eventSevFilter.value = ''
  eventAgentId.value = t.agent_id || ''
  loadEvents(true, true)
}
const filteredTimeline = computed(() => {
  let list = timelineItems.value || []
  if (tlTypeFilter.value) {
    list = list.filter((t) => etypeKind(t.etype) === tlTypeFilter.value)
  }
  return list
})
const tlPage = ref(1)
const tlPageSize = ref(20)
const tlPageCount = computed(() => Math.max(1, Math.ceil(filteredTimeline.value.length / tlPageSize.value)))
const pagedTimeline = computed(() => {
  const start = (tlPage.value - 1) * tlPageSize.value
  return filteredTimeline.value.slice(start, start + tlPageSize.value)
})
watch(() => tlTypeFilter.value, () => {
  tlPage.value = 1
  if (page.value === 'timeline') loadTimeline()
})
watch(filteredTimeline, () => {
  if (tlPage.value > tlPageCount.value) tlPage.value = tlPageCount.value
})

const invPage = ref(1)
const invPageSize = ref(20)
const invPageCount = computed(() => Math.max(1, Math.ceil((invItems.value || []).length / invPageSize.value)))
const pagedInvItems = computed(() => {
  const start = (invPage.value - 1) * invPageSize.value
  return (invItems.value || []).slice(start, start + invPageSize.value)
})
watch(invItems, () => {
  if (invPage.value > invPageCount.value) invPage.value = invPageCount.value
})

const tlTypeOptions = computed(() => {
  const c = timelineKinds.value || {}
  return [
    { key: 'proc', label: '进程创建', count: c.proc || 0 },
    { key: 'exit', label: '进程退出', count: c.exit || 0 },
    { key: 'file', label: '文件创建/落地', count: c.file || 0 },
    { key: 'net', label: '网络 / DNS', count: c.net || 0 },
    { key: 'module', label: '模块加载', count: c.module || 0 },
    { key: 'script', label: '脚本', count: c.script || 0 },
    { key: 'persist', label: '注册表 / 持久化', count: c.persist || 0 },
    { key: 'alert', label: '告警类', count: c.alert || 0 },
  ]
})

/* ---- Timeline process-tree view (derived only, no data mutation) ---- */
const tlView = ref('timeline') // 'timeline' | 'tree'
function tlNodeInfo(t) {
  const d = parseTlDetail(t) || {}
  const pid = d.pid ?? d.target_pid ?? ''
  const ppid = d.ppid ?? ''
  const name = d.name || d.process_name || d.image || d.parent_name || ''
  const cmd = d.command_line || d.cmdline || ''
  return { pid: pid == null ? '' : String(pid), ppid: ppid == null ? '' : String(ppid), name, cmd }
}
const tlProcessTree = computed(() => {
  // Aggregate the already-loaded timeline into per-process nodes, then link
  // parent/child by pid↔ppid. Purely presentational; timelineItems is untouched.
  const byPid = new Map()
  const loose = []
  for (const t of (filteredTimeline.value || [])) {
    const info = tlNodeInfo(t)
    const key = info.pid || `ev-${t.id}`
    let node = byPid.get(key)
    if (!node) {
      node = {
        key, pid: info.pid, ppid: info.ppid,
        name: info.name || (info.pid ? `进程 ${info.pid}` : (t.summary || '事件')),
        cmd: info.cmd, events: [], severities: new Set(), kinds: new Set(),
      }
      byPid.set(key, node)
    }
    node.events.push(t)
    if (t.severity) node.severities.add(etypeKind(t.etype) === 'alert' || t.severity !== 'info' ? t.severity : 'info')
    if (t.etype) node.kinds.add(etypeKind(t.etype))
  }
  const nodes = [...byPid.values()]
  // Attach children via ppid when the parent pid exists in the set.
  for (const n of nodes) {
    n.children = []
    n.parent = null
  }
  for (const n of nodes) {
    if (n.ppid && n.ppid !== n.pid && byPid.has(n.ppid)) {
      n.parent = byPid.get(n.ppid)
      n.parent.children.push(n)
    }
  }
  const roots = nodes.filter((n) => !n.parent)
  for (const n of nodes) {
    n.topSeverity = ['critical', 'high', 'medium', 'low', 'info'].find((s) => n.severities.has(s)) || 'info'
    n.eventCount = n.events.length
  }
  roots.sort((a, b) => (b.events[0]?.ts || '') > (a.events[0]?.ts || '') ? 1 : -1)
  // Flatten depth-first so arbitrarily deep parent chains render with one v-for.
  const flat = []
  const walk = (n, depth) => {
    flat.push({ node: n, depth })
    for (const c of [...n.children].sort((a, b) => (b.events[0]?.ts || '') > (a.events[0]?.ts || '') ? 1 : -1)) walk(c, depth + 1)
  }
  for (const r of roots) walk(r, 0)
  return { roots, flat, total: nodes.length }
})
const tlTreeOpen = ref(new Set())
function tlToggleTreeNode(key) {
  const s = new Set(tlTreeOpen.value)
  s.has(key) ? s.delete(key) : s.add(key)
  tlTreeOpen.value = s
}
function tlFocusTreeEvents(node) {
  // Jump back to the timeline tab and filter to this process id.
  tlView.value = 'timeline'
  tlQ.value = node.pid || node.name
  loadTimeline()
}

async function loadPolicyPage() {
  try {
    const p = await getAgentPolicy('global')
    if (p?.policy) {
      policyForm.value = {
        heartbeat_sec: p.policy.heartbeat_sec ?? 5,
        response_enabled: p.policy.response_enabled !== false,
        timeline_process: p.policy.timeline_process !== false,
        timeline_file: p.policy.timeline_file !== false,
        timeline_network: p.policy.timeline_network !== false,
        self_protect: !!p.policy.self_protect,
        fim_enabled: p.policy.fim_enabled !== false,
        fim_paths_text: (p.policy.fim_paths || []).join('\n'),
        log_tail_paths_text: (p.policy.log_tail_paths || []).join('\n'),
        winevent_channel_mode: p.policy.winevent_channel_mode || 'all',
        winevent_channels_text: (p.policy.winevent_channels || []).join('\n'),
        timeline_retain_days: p.policy.timeline_retain_days ?? 14,
        events_retain_days: p.policy.events_retain_days ?? 90,
        mysql_dual_write: p.policy.mysql_dual_write !== false,
        intervals_sec: {
          process: p.policy.intervals_sec?.process ?? 5,
          network: p.policy.intervals_sec?.network ?? 5,
          file: p.policy.intervals_sec?.file ?? 12,
        },
      }
      policyRev.value = p.rev || 0
    }
    await loadWhitelistOnly()
    loadPolicyMeta()
  } catch (e) {
    error.value = e?.message || String(e)
  }
}

async function loadIocLibPreview(reset = false) {
  if (reset) iocLibPreviewOffset.value = 0
  // 硬限制：只读库前 100 条窗口
  iocLibPreviewOffset.value = Math.max(0, Math.min(iocLibPreviewOffset.value, 60))
  iocLibPreviewBusy.value = true
  try {
    const r = await iocLibPreview({
      limit: 40,
      offset: iocLibPreviewOffset.value,
      ioc_type: iocLibPreviewType.value,
    })
    iocLibPreviewRows.value = r?.items || []
    iocLibPreviewTotal.value = Number(r?.total_for_filter || 0)
    iocLibPreviewDbTotal.value = Number(r?.total_in_db || r?.total_for_filter || 0)
  } catch (e) {
    iocLibPreviewRows.value = []
    error.value = e?.message || String(e)
  } finally {
    iocLibPreviewBusy.value = false
  }
}

function fillIocFormatFromLib() {
  const rows = (iocLibPreviewRows.value || []).slice(0, 8)
  if (!rows.length) return
  iocText.value = rows.map((r) => {
    const parts = [r.type || 'file_hash', r.value || '']
    if (r.source) parts.push(String(r.source).replace(/,/g, ' '))
    if (r.malware) parts.push(String(r.malware).replace(/,/g, ' '))
    return parts.join(',')
  }).join('\n')
}

async function loadIoc() {
  try {
    const [r, st] = await Promise.all([listIoc(), iocLibStatus().catch(() => null)])
    iocItems.value = r?.items || []
    if (st?.ok) {
      iocLib.value = st.lib || {}
      iocLibLocal.value = st.local_enabled || 0
    }
    await loadIocLibPreview(true)
  } catch (e) { error.value = e?.message || String(e) }
}

async function doIocLookup() {
  const q = iocLookupQ.value.trim()
  if (!q) return
  iocLookupBusy.value = true
  try {
    const r = await lookupIocLib(q, iocLookupType.value)
    iocLookupHits.value = r?.hits || []
    if (!iocLookupHits.value.length) okMsg.value = '情报库未命中'
    else okMsg.value = `命中 ${iocLookupHits.value.length} 条`
    setTimeout(() => { okMsg.value = '' }, 2000)
  } catch (e) {
    error.value = e?.message || String(e)
  } finally {
    iocLookupBusy.value = false
  }
}

function renderAiMarkdown(src) {
  const raw = String(src || '')
  if (!raw.trim()) return '<p class="muted">暂无正文</p>'
  const esc = raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
  const lines = esc.split(/\r?\n/)
  const html = []
  let inUl = false
  const closeUl = () => { if (inUl) { html.push('</ul>'); inUl = false } }
  for (const line of lines) {
    const h = /^(#{1,3})\s+(.+)$/.exec(line)
    if (h) {
      closeUl()
      const lv = h[1].length
      html.push(`<h${lv}>${h[2]}</h${lv}>`)
      continue
    }
    if (/^\s*[-*]\s+/.test(line)) {
      if (!inUl) { html.push('<ul>'); inUl = true }
      html.push(`<li>${line.replace(/^\s*[-*]\s+/, '')}</li>`)
      continue
    }
    closeUl()
    if (!line.trim()) {
      html.push('')
      continue
    }
    const inline = line
      .replace(/`([^`]+)`/g, '<code>$1</code>')
      .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    html.push(`<p>${inline}</p>`)
  }
  closeUl()
  return html.join('\n').replace(
    /(<li>)(.*?)(<\/li>)/g,
    (_, a, b, c) => a + b.replace(/`([^`]+)`/g, '<code>$1</code>').replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>') + c,
  )
}

function seedAiHostsFromCache() {
  /** 进入页面立刻显示已有终端，避免空白等待 */
  if ((aiHosts.value || []).length) return
  const src = (agents.value || []).length ? agents.value : []
  if (!src.length) return
  aiHosts.value = src.map((a) => ({
    agent_id: a.agent_id,
    hostname: a.hostname || '',
    ip: a.ip || a.last_ip || '',
    last_ip: a.last_ip || '',
    online: !!a.online,
    status: a.status || '',
    os: a.os || a.platform || '',
    platform: a.platform || '',
    version: a.version || '',
    last_seen: a.last_seen || '',
    group: a.group || '',
    threat_count: 0,
    open_threat_count: 0,
  }))
}

async function refreshAiHostsOnly() {
  if (aiHostsInflight) return aiHostsInflight
  aiHostsLoading.value = true
  aiHostsInflight = (async () => {
    try {
      const hosts = await aiListHosts(120)
      if (hosts?.items) aiHosts.value = hosts.items
      return hosts
    } finally {
      aiHostsLoading.value = false
      aiHostsInflight = null
    }
  })()
  return aiHostsInflight
}

function stopAiHostsPoll() {
  if (aiHostsTimer) {
    clearInterval(aiHostsTimer)
    aiHostsTimer = null
  }
}

function startAiHostsPoll() {
  stopAiHostsPoll()
  aiHostsTimer = setInterval(() => {
    if (page.value !== 'ai-analyze') {
      stopAiHostsPoll()
      return
    }
    if (aiBusy.value || aiRefining.value) return
    refreshAiHostsOnly().catch(() => {})
  }, 15000)
}

async function loadAiAnalyzePage(opts = {}) {
  const force = opts?.force === true
  // 1) 先用缓存终端立刻铺列表，不再整页 aiBusy 卡住
  seedAiHostsFromCache()
  startAiHostsPoll()

  // 若全局 agents 也空，先快速拉一次 listAgents
  if (!(aiHosts.value || []).length && !(agents.value || []).length) {
    try {
      const list = await listAgents(120)
      agents.value = list?.items || list || []
      seedAiHostsFromCache()
    } catch (_) { /* ignore */ }
  }

  // 2) 主机列表优先刷新（带威胁数）
  const hostsTask = refreshAiHostsOnly().catch((e) => {
    if (!(aiHosts.value || []).length) error.value = e?.message || String(e)
  })

  // 3) 状态 / Skill 后台加载，不挡终端点击
  const sideTask = (async () => {
    try {
      const needSkills = force || !(aiSkills.value || []).length
      const [st, skills] = await Promise.all([
        aiStatus().catch(() => ({})),
        needSkills ? aiListSkills({ limit: 240, edrOnly: true }).catch(() => null) : Promise.resolve(null),
      ])
      if (st) {
        aiStatusInfo.value = {
          ...(aiStatusInfo.value || {}),
          ...st,
        }
      }
      if (skills?.items) {
        aiSkills.value = skills.items
        aiSkillsMeta.value = {
          total_indexed: skills.total_indexed || 0,
          edr_relevant: skills.edr_relevant || 0,
          returned: skills.returned || skills.items.length,
        }
      }
    } catch (e) {
      // 侧栏失败不阻断主机列表
      if (!(aiHosts.value || []).length) error.value = e?.message || String(e)
    }
  })()

  await Promise.all([hostsTask, sideTask])
}

function applyAiModelPreset(mode) {
  const m = mode === 'online' ? 'online' : 'local'
  aiModelForm.value.provider_mode = m
  if (m === 'local') {
    if (!aiModelForm.value.base_url || /openai\.com|deepseek\.com|moonshot|dashscope/i.test(aiModelForm.value.base_url)) {
      aiModelForm.value.base_url = 'http://127.0.0.1:8085/v1'
    }
    if (!aiModelForm.value.model || /gpt-|deepseek-chat|moonshot|qwen-plus/i.test(aiModelForm.value.model)) {
      aiModelForm.value.model = 'local-model'
    }
    if (!aiModelForm.value.name || /DeepSeek|OpenAI|Moonshot|通义|生产/.test(aiModelForm.value.name)) {
      aiModelForm.value.name = '本地模型'
    }
  }
}

function applyAiOnlineVendor(p) {
  if (!p) return
  aiModelForm.value.provider_mode = 'online'
  aiModelForm.value.base_url = p.base_url || ''
  aiModelForm.value.model = p.model || ''
  if (!aiModelForm.value.name || aiModelForm.value.is_new) {
    aiModelForm.value.name = p.label || p.model || '在线模型'
  }
}

function fillAiModelFormFromProfile(p, st = null) {
  if (!p || typeof p !== 'object') {
    if (st) fillAiModelFormFromStatus(st)
    return
  }
  const mode = p.provider_mode === 'local' || p.provider_mode === 'online'
    ? p.provider_mode
    : (/192\.168\.|10\.|172\.|127\.0\.0\.1|localhost/i.test(String(p.base_url || '')) ? 'local' : 'online')
  aiModelForm.value = {
    id: p.id || '',
    name: p.name || p.model || '',
    provider_mode: mode,
    base_url: p.base_url || '',
    model: p.model || '',
    api_key: '',
    timeout: Number(p.timeout) || 120,
    has_key: !!(p.has_api_key || p.configured || p.api_key_masked),
    api_key_masked: p.api_key_masked || '',
    active: !!p.active,
    is_new: false,
  }
  aiModelTestMsg.value = ''
  aiModelTestOk.value = null
}

function fillAiModelFormFromStatus(st) {
  if (!st || typeof st !== 'object') return
  const profiles = Array.isArray(st.profiles) ? st.profiles : []
  aiProfiles.value = profiles
  const active = profiles.find((x) => x.active) || profiles[0]
  if (active) {
    fillAiModelFormFromProfile(active, st)
    return
  }
  const mode = st.provider_mode === 'local' || st.provider_mode === 'online'
    ? st.provider_mode
    : (/192\.168\.|10\.|172\.|127\.0\.0\.1|localhost/i.test(String(st.base_url || '')) ? 'local' : 'online')
  aiModelForm.value = {
    id: st.active_id || '',
    name: st.name || st.model || '',
    provider_mode: mode,
    base_url: st.base_url || '',
    model: st.model || '',
    api_key: '',
    timeout: Number(st.timeout) || 120,
    has_key: !!(st.has_api_key || st.configured || st.api_key_masked),
    api_key_masked: st.api_key_masked || '',
    active: true,
    is_new: false,
  }
}

function selectAiProfile(p) {
  fillAiModelFormFromProfile(p)
}

function startNewAiProfile() {
  const mode = aiModelForm.value.provider_mode === 'online' ? 'online' : 'local'
  aiModelForm.value = {
    id: '',
    name: mode === 'local' ? '本地模型' : '在线模型',
    provider_mode: mode,
    base_url: mode === 'local' ? 'http://127.0.0.1:8085/v1' : 'https://api.deepseek.com/v1',
    model: mode === 'local' ? 'local-model' : 'deepseek-chat',
    api_key: '',
    timeout: 120,
    has_key: false,
    api_key_masked: '',
    active: false,
    is_new: true,
  }
  aiModelTestMsg.value = ''
  aiModelTestOk.value = null
}

async function loadAiModelConfig() {
  try {
    const st = await aiStatus()
    if (st) {
      aiStatusInfo.value = { ...(aiStatusInfo.value || {}), ...st }
      fillAiModelFormFromStatus(st)
    }
  } catch (e) {
    error.value = e?.message || String(e)
  }
}

function applyPlatformAiStatus(plat, fallback = {}) {
  const merged = { ...(aiStatusInfo.value || {}), ...(plat || {}), source: 'platform' }
  if (!merged.base_url) merged.base_url = fallback.base_url
  if (!merged.model) merged.model = fallback.model
  aiStatusInfo.value = merged
  fillAiModelFormFromStatus(merged)
}

async function saveAiModelConfig() {
  if (!isAdmin.value) return
  aiModelSaving.value = true
  error.value = ''
  aiModelTestMsg.value = ''
  try {
    const f = aiModelForm.value
    const payload = {
      as_new: !!f.is_new || !f.id,
      activate: true,
      name: String(f.name || f.model || '').trim(),
      provider_mode: f.provider_mode === 'online' ? 'online' : 'local',
      base_url: String(f.base_url || '').trim(),
      model: String(f.model || '').trim(),
      timeout: Number(f.timeout) || 120,
    }
    if (f.id && !f.is_new) payload.id = f.id
    const key = String(f.api_key || '').trim()
    if (key) payload.api_key = key
    const r = await aiSaveConfig(payload)
    applyPlatformAiStatus(r?.platform, payload)
    flashOk(f.is_new ? '已新增并启用模型' : '模型配置已保存')
  } catch (e) {
    error.value = e?.message || String(e)
  } finally {
    aiModelSaving.value = false
  }
}

async function activateAiModelProfile(id) {
  if (!isAdmin.value || !id) return
  aiModelSaving.value = true
  error.value = ''
  try {
    const r = await aiActivateProfile(id)
    applyPlatformAiStatus(r?.platform)
    flashOk('已切换为当前使用模型')
  } catch (e) {
    error.value = e?.message || String(e)
  } finally {
    aiModelSaving.value = false
  }
}

async function deleteAiModelProfile(id) {
  if (!isAdmin.value || !id) return
  if (!window.confirm('删除这套模型配置？')) return
  aiModelSaving.value = true
  error.value = ''
  try {
    const r = await aiDeleteProfile(id)
    applyPlatformAiStatus(r?.platform)
    flashOk('已删除')
  } catch (e) {
    error.value = e?.message || String(e)
  } finally {
    aiModelSaving.value = false
  }
}

async function testAiModelConfig() {
  if (!isAdmin.value) return
  aiModelTesting.value = true
  aiModelTestMsg.value = ''
  aiModelTestOk.value = null
  error.value = ''
  try {
    const f = aiModelForm.value
    const payload = {
      id: f.id || '',
      profile_id: (!f.is_new && f.id) ? f.id : '',
      base_url: String(f.base_url || '').trim(),
      model: String(f.model || '').trim(),
      timeout: Math.min(Number(f.timeout) || 30, 60),
    }
    const key = String(f.api_key || '').trim()
    if (key) payload.api_key = key
    const r = await aiTestConfig(payload)
    aiModelTestOk.value = true
    aiModelTestMsg.value = `连通正常 · ${r.latency_ms || '?'}ms · 回复「${(r.reply || '').slice(0, 40)}」`
    flashOk('模型测试通过')
  } catch (e) {
    aiModelTestOk.value = false
    aiModelTestMsg.value = e?.message || String(e)
    error.value = e?.message || String(e)
  } finally {
    aiModelTesting.value = false
  }
}

async function runAiAnalyze(host) {
  if (!host?.agent_id || aiBusy.value || aiRefining.value) return
  const aid = host.agent_id
  aiSelectedId.value = aid
  aiResult.value = null
  aiErrorText.value = ''
  aiRefining.value = false
  aiThinkIdx.value = 0
  aiEntityIdx.value = 0
  aiThreatIdx.value = 0
  aiLogIdx.value = -1
  aiLogCat.value = ''
  aiLogRuleHit.value = null
  aiChainNodeId.value = ''
  aiTab.value = 'overview'
  aiBusy.value = true
  try {
    // 1) Agent Team 启发式（通常 <1s）
    const quick = await aiAnalyzeHost(aid, { useLlm: false })
    if (aiSelectedId.value !== aid) return
    aiResult.value = quick
    aiThinkIdx.value = 0
    aiEntityIdx.value = 0
    aiThreatIdx.value = 0
    aiLogIdx.value = -1
    aiLogCat.value = ''
    aiLogRuleHit.value = null
    const nodes = quick?.result?.attack_graph?.nodes || []
    aiChainNodeId.value = (nodes.find((n) => n.type === 'stage') || nodes[0] || {}).id || ''
    // 优先看攻击链路；否则研判事件 / 日志
    const chainN = quick?.result?.attack_graph?.stage_count || 0
    const thrN = (quick?.result?.threat_events || []).length
    const logsN = (quick?.result?.forensics_logs || quick?.result?.security_logs || []).length
    if (chainN) aiTab.value = 'chain'
    else if (thrN) aiTab.value = 'threats'
    else if (logsN) aiTab.value = 'logs'
    else aiTab.value = 'overview'
    aiBusy.value = false
    // 2) 报告 Agent + 本地大模型精炼
    aiRefining.value = true
    try {
      const full = await aiAnalyzeHost(aid, { useLlm: true })
      if (aiSelectedId.value !== aid) return
      if (full?.ok) {
        aiResult.value = full
        if (full.error) aiErrorText.value = ''
      } else if (full?.error) {
        error.value = `模型精炼失败：${full.error}`
      }
    } catch (e) {
      if (aiSelectedId.value === aid) {
        error.value = `模型精炼失败：${e?.message || e}`
      }
    } finally {
      if (aiSelectedId.value === aid) aiRefining.value = false
    }
  } catch (e) {
    const msg = e?.message || String(e)
    aiErrorText.value = msg
    error.value = msg
    aiBusy.value = false
    aiRefining.value = false
  }
}

async function runAiDisposition(d) {
  const aid = aiSelectedId.value
  if (!aid || !d?.action || d.action === 'review') return
  const params = { ...(d.params || {}) }
  if (d.action === 'kill_process') {
    const pid = Number(params.pid)
    if (!pid) {
      error.value = '处置建议缺少 PID，无法结束进程'
      return
    }
    if (!window.confirm(`【人工审核】确认结束进程？\n${d.target || pid}\n原因：${d.reason || ''}`)) return
    params.pid = pid
  } else if (d.action === 'quarantine_file') {
    const path = params.path || d.target
    if (!path) {
      error.value = '处置建议缺少文件路径'
      return
    }
    if (!window.confirm(`【人工审核】确认隔离文件？\n${path}\n原因：${d.reason || ''}`)) return
    params.path = path
  } else if (d.action === 'isolate_network') {
    if (!window.confirm(`【人工审核】确认网络隔离该终端？\n${d.target || aid}\n将阻断大部分出站，保留 DNS/管理端。`)) return
  } else {
    error.value = `暂不支持自动下发：${d.action}`
    return
  }
  aiDispBusy.value = true
  try {
    await createAgentCommand(aid, d.action, params)
    okMsg.value = `已下发：${d.label || d.action}（待 Agent 执行）`
  } catch (e) {
    error.value = e?.message || String(e)
  } finally {
    aiDispBusy.value = false
  }
}

async function loadAttckBoard() {
  try {
    if (!agents.value.length) await refresh()
    const r = await attckBoard({ agentId: attckAgent.value, days: attckDays.value })
    attckCols.value = r?.columns || []
    attckTop.value = r?.top_techniques || []
    attckHeat.value = r?.heat || []
    attckHosts.value = r?.top_hosts || []
    attckTotal.value = r?.event_total || 0
    attckCovered.value = r?.tactics_covered || 0
    attckItems.value = r?.items || []
    attckHigh.value = r?.high_total || 0
    attckOpen.value = r?.open_total || 0
    attckUnmapped.value = r?.unmapped_total || 0
    const { tactic, tech } = attckSel.value
    if ((tactic && !attckHeat.value.some((h) => h.tactic === tactic && h.count))
      || (tech && !attckTop.value.some((t) => t.id === tech))) {
      clearAttckSel()
    }
  } catch (e) { error.value = e?.message || String(e) }
}

function attckStepStyle(t) {
  if (!t.count) return {}
  const max = Math.max(1, ...attckHeat.value.map((h) => h.count || 0))
  const r = Math.min(1, t.count / max)
  return {
    '--ak-bg': `rgba(225, 29, 46, ${(0.05 + 0.17 * r).toFixed(3)})`,
    '--ak-bar': `rgba(225, 29, 46, ${(0.35 + 0.65 * r).toFixed(3)})`,
  }
}

function selectAttckTactic(tactic) {
  attckSel.value = attckSel.value.tactic === tactic && !attckSel.value.tech
    ? { tactic: '', tech: '' }
    : { tactic, tech: '' }
}

function selectAttckTech(t) {
  const cur = attckSel.value
  attckSel.value = cur.tech === t.id ? { tactic: cur.tactic, tech: '' } : { tactic: cur.tactic, tech: t.id }
}

function clearAttckSel() {
  attckSel.value = { tactic: '', tech: '' }
}

function attckRankPct(count) {
  const max = Math.max(1, ...(attckTechList.value || []).map((t) => Number(t.count) || 0))
  return Math.max(6, Math.round((100 * (Number(count) || 0)) / max))
}

function attckHostPct(count) {
  const max = Math.max(1, ...(attckHosts.value || []).map((h) => Number(h.count) || 0))
  return Math.max(8, Math.round((100 * (Number(count) || 0)) / max))
}

function focusAttckTopHost() {
  const h = attckHosts.value?.[0]
  if (h) filterAttckByHost(h)
}

async function filterAttckByHost(h) {
  if (!h) return
  const host = h.host || h.hostname || ''
  const aid = h.agent_id || ''
  if (aid) {
    attckAgent.value = aid
  } else if (host) {
    const hit = agents.value.find((a) => (a.hostname || '') === host)
    if (hit) attckAgent.value = hit.agent_id
  }
  await loadAttckBoard()
}

async function loadNotify() {
  try {
    const r = await getNotifyConfig()
    notifyForm.value = { ...notifyForm.value, ...(r?.config || {}) }
  } catch (e) { error.value = e?.message || String(e) }
}

async function saveNotify() {
  saving.value = true
  try {
    await setNotifyConfig({ ...notifyForm.value })
    okMsg.value = '通知配置已保存'
  } catch (e) {
    error.value = e?.message || String(e)
  } finally {
    saving.value = false
  }
}

async function doTestNotify() {
  notifyTestResult.value = null
  try {
    await setNotifyConfig({ ...notifyForm.value })
    notifyTestResult.value = await testNotify()
  } catch (e) { error.value = e?.message || String(e) }
}

async function loadStorage() {
  try {
    storeInfo.value = await storeStats()
  } catch (e) { error.value = e?.message || String(e) }
}

async function doPurge() {
  const rc = storeInfo.value?.retention || {}
  if (!window.confirm(`按保留期清理：时间线超过 ${rc.timeline_days} 天、已关闭事件超过 ${rc.events_days} 天的记录将被删除，继续？`)) return
  try {
    const r = await storePurge()
    okMsg.value = `已清理 时间线 ${r.timeline_deleted || 0} 条，事件 ${r.events_deleted || 0} 条`
    await loadStorage()
  } catch (e) { error.value = e?.message || String(e) }
}

async function doStoreSearch() {
  if (!storeQ.value.trim()) return
  try {
    const r = await storeSearch(storeQ.value.trim())
    storeHits.value = r?.items || []
  } catch (e) { error.value = e?.message || String(e) }
}

async function doRollbackUpgrade() {
  if (!upAgentIds.value.length) return
  if (!window.confirm(`对 ${upAgentIds.value.length} 台终端回滚到升级前版本？`)) return
  upPushBusy.value = true
  try {
    const rs = await Promise.all(upAgentIds.value.map((id) => createAgentCommand(id, 'rollback_upgrade', {}).catch(() => null)))
    okMsg.value = `已下发回滚指令 ${rs.filter(Boolean).length}/${rs.length}`
  } finally {
    upPushBusy.value = false
  }
}

async function loadAttackStory() {
  const ev = activeEvent.value
  if (!ev) return
  const epoch = threatOpenEpoch
  const current = () => epoch === threatOpenEpoch && page.value === 'threat-view' && activeEvent.value?.id === ev.id
  try {
    const r = await attackStory({ agentId: ev.agent_id, eventId: ev.id, limit: 60 })
    if (!current()) return
    storyNodes.value = r?.nodes || []
    storyTech.value = r?.techniques || []
  } catch (e) { if (current()) error.value = e?.message || String(e) }
}

function threatTreeHasKids(id) {
  const nodes = threatTree.value?.nodes || []
  return nodes.some((n) => n.parent_id === id)
}

function toggleThreatTreeNode(id) {
  const cur = tvTreeExpanded.value[id]
  tvTreeExpanded.value = { ...tvTreeExpanded.value, [id]: cur === false }
}

const threatGraphVisibleNodes = computed(() => {
  const nodes = threatTree.value?.nodes || []
  const hitId = threatTree.value?.hit_id
  if (!nodes.length) return []
  if (!hitId) return nodes
  const byId = Object.fromEntries(nodes.map((n) => [n.id, n]))
  const keep = new Set()
  for (const node of graphParentChain(byId, hitId)) keep.add(node.id)
  const stack = [hitId]
  const exp = tvTreeExpanded.value || {}
  while (stack.length) {
    const id = stack.pop()
    if (exp[id] === false) continue
    for (const n of nodes) {
      if (n.parent_id === id && !keep.has(n.id)) {
        keep.add(n.id)
        stack.push(n.id)
      }
    }
  }
  return nodes.filter((n) => keep.has(n.id))
})

const threatGraphLayers = computed(() => {
  const nodes = threatGraphVisibleNodes.value
  if (!nodes.length) return []
  const byId = Object.fromEntries(nodes.map((n) => [n.id, n]))
  const rootId = threatTree.value?.root_id
  let root = (rootId && byId[rootId]) || nodes.find((n) => !n.parent_id || !byId[n.parent_id]) || nodes[0]
  const depthMemo = new Map()
  function depthOf(n) {
    if (!n?.id) return 0
    if (depthMemo.has(n.id)) return depthMemo.get(n.id)
    const d = Math.max(0, graphParentChain(byId, n.id).length - 1)
    depthMemo.set(n.id, d)
    return d
  }
  void root
  const maxD = Math.max(...nodes.map((n) => depthOf(n)))
  const layers = []
  for (let d = 0; d <= maxD; d += 1) {
    const col = nodes
      .filter((n) => depthOf(n) === d)
      .sort((a, b) => String(a.name || '').localeCompare(String(b.name || '')))
    if (col.length) layers.push(col)
  }
  const rowMemo = new Map()
  layers[0]?.forEach((n, i) => rowMemo.set(n.id, i))
  for (let d = 1; d < layers.length; d += 1) {
    layers[d] = [...layers[d]].sort((a, b) => {
      const ra = rowMemo.get(a.parent_id)
      const rb = rowMemo.get(b.parent_id)
      if (ra !== undefined && rb !== undefined && ra !== rb) return ra - rb
      if (ra !== undefined && rb === undefined) return -1
      if (rb !== undefined && ra === undefined) return 1
      return String(a.name || '').localeCompare(String(b.name || ''))
    })
    layers[d].forEach((n, i) => rowMemo.set(n.id, i))
  }
  return layers
})

const threatGraphLayout = computed(() => {
  const layers = threatGraphLayers.value
  const COL_W = 268
  const NODE_W = 228
  // 名称 + PID + 两行命令行 +「威胁命中」标签，原先 86px 会裁掉路径/命令行
  const NODE_H = tvReadable.value ? 128 : 108
  const GAP = 22
  const PAD = 20
  if (!layers.length) {
    return { layers: [], paths: [], width: 0, height: 0, positions: {}, colW: COL_W }
  }
  const positions = {}
  layers.forEach((col, ci) => {
    col.forEach((n, ri) => {
      const top = PAD + ri * (NODE_H + GAP)
      const globalLeft = ci * COL_W + PAD
      const cx = globalLeft + NODE_W / 2
      const cy = top + NODE_H / 2
      positions[n.id] = {
        x: cx,
        y: cy,
        col: ci,
        style: {
          top: `${top}px`,
          left: `${PAD}px`,
          width: `${NODE_W}px`,
          minHeight: `${NODE_H}px`,
          height: `${NODE_H}px`,
        },
      }
    })
  })
  const paths = []
  const byId = Object.fromEntries(
    layers.flat().map((n) => [n.id, n]),
  )
  for (const child of layers.flat()) {
    const parent = child.parent_id ? byId[child.parent_id] : null
    if (!parent) continue
    const pa = positions[parent.id]
    const pb = positions[child.id]
    if (!pa || !pb) continue
    const x1 = pa.col * COL_W + PAD + NODE_W
    const y1 = pa.y
    const x2 = pb.col * COL_W + PAD
    const y2 = pb.y
    const midX = x1 + Math.max(28, (x2 - x1) * 0.5)
    const repaired = !!(child.link_repaired || parent.synthetic || parent.missing)
    const hot = !!(child.is_hit || parent.is_hit)
    paths.push({
      d: `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`,
      repaired,
      hot,
    })
  }
  const maxRows = Math.max(...layers.map((c) => c.length), 1)
  const height = PAD * 2 + maxRows * (NODE_H + GAP) - GAP
  return {
    layers,
    paths,
    width: Math.max(PAD * 2 + layers.length * COL_W, 320),
    height,
    positions,
    colW: COL_W,
  }
})

function threatNodeStyle(id) {
  return threatGraphLayout.value.positions[id]?.style || {}
}

const threatDropChainSteps = computed(() => threatTree.value?.drop_chain?.steps || [])
const threatDropChainEdges = computed(() => threatTree.value?.drop_chain?.edges || [])

function threatDropEdgeLabel(index) {
  if (index <= 0) return ''
  const e = threatDropChainEdges.value.find((x) => x.to === index)
  return e?.label || '关联'
}

function threatDropKindLabel(s) {
  if (s?.kind === 'file') return '释放文件'
  if (s?.role === 'parent') return '父进程'
  if (s?.role === 'hit') return '威胁进程'
  if (s?.role === 'child') return '子进程'
  return '进程'
}

function onThreatGraphNode(n) {
  if (n?.is_hit) threatPanelNode.value = 'hit'
}

async function loadThreatProcessTree() {
  const ev = activeEvent.value
  if (!ev?.agent_id) return
  const epoch = threatOpenEpoch
  const current = () => epoch === threatOpenEpoch && page.value === 'threat-view' && activeEvent.value?.id === ev.id
  threatTreeBusy.value = true
  try {
    const r = await threatProcessTree({ agentId: ev.agent_id, eventId: ev.id, maxNodes: 72 })
    if (!current()) return
    threatTree.value = r
    const nodes = r?.nodes || []
    const hitNode = nodes.find((n) => n.is_hit) || nodes.find((n) => n.id === r?.hit_id)
    if (hitNode) {
      mergeThreatEvidenceEnrich({
        name: hitNode.name,
        process_name: hitNode.name,
        path: hitNode.path,
        image: hitNode.path,
        command_line: hitNode.command_line,
        pid: hitNode.pid,
        ppid: hitNode.ppid,
      })
      const par = nodes.find((n) => n.id === hitNode.parent_id)
      if (par?.name && !par.synthetic) mergeThreatEvidenceEnrich({ parent_name: par.name })
    }
    const byId = Object.fromEntries(nodes.map((n) => [n.id, n]))
    const exp = {}
    for (const n of nodes) exp[n.id] = true
    for (const node of graphParentChain(byId, r?.hit_id)) exp[node.id] = true
    tvTreeExpanded.value = exp
    tvZoom.value = 1
  } catch {
    if (current()) threatTree.value = null
  } finally {
    if (current()) threatTreeBusy.value = false
  }
}

async function openEventById(id) {
  if (!id) return
  try {
    const r = await getEvent(id)
    if (r?.item) openEvent(r.item)
  } catch (e) { error.value = e?.message || String(e) }
}

async function loadUpgradePage() {
  try {
    if (!agents.value.length) await refresh()
    const [r, cmds, fd] = await Promise.all([
      listUpgradePackages(),
      listAllAgentCommands('', 120).catch(() => ({ items: [] })),
      getFleetDrift(45).catch(() => ({ items: [] })),
    ])
    upPackages.value = r?.items || []
    upCommands.value = cmds?.items || []
    const map = {}
    for (const it of fd?.items || []) {
      if (it?.agent_id) map[it.agent_id] = it
    }
    fleetDriftByAgent.value = map
    await loadDiagHistory()
  } catch (e) { error.value = e?.message || String(e) }
}

function onUpFile(ev) {
  const f = ev?.target?.files?.[0]
  upFile.value = f || null
  if (f && !upVer.value) {
    const m = String(f.name).match(/(\d+\.\d+\.\d+)/)
    if (m) upVer.value = m[1]
  }
}

async function doUploadUpgrade() {
  if (!upFile.value) return
  upBusy.value = true
  upError.value = ''
  upOk.value = ''
  try {
    const r = await uploadUpgradePackage(upFile.value, upVer.value, upNote.value)
    upOk.value = `已上传 ${r.version} · ${String(r.sha256 || '').slice(0, 16)}…`
    upFile.value = null
    await loadUpgradePage()
    if (r.id) upPkgId.value = r.id
  } catch (e) {
    upError.value = e?.message || String(e)
  } finally {
    upBusy.value = false
  }
}

async function doPushUpgrade() {
  if (!upPkgId.value || !upAgentIds.value.length) return
  if (!window.confirm(`向 ${upAgentIds.value.length} 台终端推送升级？`)) return
  upPushBusy.value = true
  try {
    const r = await pushUpgradePackage(upPkgId.value, upAgentIds.value)
    const ok = (r.results || []).filter((x) => x.ok).length
    okMsg.value = `已下发升级指令 ${ok}/${(r.results || []).length}（版本 ${r.version}）`
  } catch (e) {
    error.value = e?.message || String(e)
  } finally {
    upPushBusy.value = false
  }
}

async function doDelUpgrade(id) {
  if (!window.confirm('删除该升级包？')) return
  try {
    await deleteUpgradePackage(id)
    if (upPkgId.value === id) upPkgId.value = ''
    await loadUpgradePage()
  } catch (e) { error.value = e?.message || String(e) }
}



async function doAddIoc() {
  if (!isAdmin.value) {
    error.value = '需要管理员才能添加 IOC'
    return
  }
  const value = String(iocForm.value.value || '').trim()
  if (!value) return
  iocAddBusy.value = true
  try {
    const r = await addIoc(
      iocForm.value.type || 'auto',
      value,
      iocForm.value.severity || 'high',
      '',
      iocForm.value.name || '',
    )
    okMsg.value = `已添加 ${iocTypeLabel(r?.ioc_type || iocResolvedType.value)}：${r?.value || value}`
    iocForm.value = { value: '', type: 'auto', name: '', severity: iocForm.value.severity || 'high' }
    iocDetectedType.value = ''
    await loadIoc()
  } catch (e) {
    error.value = e?.message || String(e)
  } finally {
    iocAddBusy.value = false
  }
}

async function doImportIoc() {
  if (!isAdmin.value) {
    error.value = '需要管理员才能导入 IOC'
    return
  }
  if (!iocText.value.trim()) return
  try {
    const r = await importIoc(iocText.value, iocType.value || 'auto')
    const skipped = r?.skipped ? `，跳过 ${r.skipped}` : ''
    const types = (r?.types || []).length ? `（${r.types.map(iocTypeLabel).join('、')}）` : ''
    okMsg.value = `已导入 ${r?.imported || 0} 条${types}${skipped}`
    iocText.value = ''
    await loadIoc()
  } catch (e) { error.value = e?.message || String(e) }
}

async function delIoc(id) {
  if (!isAdmin.value) {
    error.value = '需要管理员才能删除 IOC'
    return
  }
  if (!window.confirm('删除 IOC？')) return
  try { await deleteIoc(id); await loadIoc() } catch (e) { error.value = e?.message || String(e) }
}

async function loadSeqRules() {
  try {
    const r = await listSeqRules()
    seqRules.value = r?.items || []
  } catch (e) { error.value = e?.message || String(e) }
}

function seqStepsPreview(r) {
  const steps = r.steps || []
  if (!steps.length) return '—'
  return steps.map((s, i) => {
    const bit = s.etype_contains || s.summary_contains || (s.name_regex ? 'regex' : '?')
    return `${i + 1}.${bit}`
  }).join(' → ')
}

function startCreateSeq() {
  seqCreating.value = true
  editingSeq.value = null
  seqFormError.value = ''
  seqForm.value = emptySeqForm()
}

function startEditSeq(r) {
  seqCreating.value = false
  editingSeq.value = r
  seqFormError.value = ''
  const steps = (r.steps || []).map((s) => ({
    etype_contains: s.etype_contains || '',
    summary_contains: s.summary_contains || '',
    name_regex: s.name_regex || '',
  }))
  while (steps.length < 2) {
    steps.push({ etype_contains: 'process', summary_contains: '', name_regex: '' })
  }
  seqForm.value = {
    title: r.title || '',
    severity: r.severity || 'high',
    window_sec: r.window_sec || 120,
    enabled: !!r.enabled,
    note: r.note || '',
    steps,
  }
}

function cancelSeqForm() {
  seqCreating.value = false
  editingSeq.value = null
  seqFormError.value = ''
  seqForm.value = emptySeqForm()
}

function applySeqTemplate(t) {
  seqForm.value = {
    title: t.title,
    severity: t.severity,
    window_sec: t.window_sec,
    enabled: true,
    note: t.note || '',
    steps: t.steps.map((s) => ({ ...s })),
  }
}

function addSeqStep() {
  if (seqForm.value.steps.length >= 6) return
  seqForm.value.steps.push({ etype_contains: 'process', summary_contains: '', name_regex: '' })
}

function removeSeqStep(idx) {
  if (seqForm.value.steps.length <= 2) return
  seqForm.value.steps.splice(idx, 1)
}

async function saveSeqForm() {
  seqSaving.value = true
  seqFormError.value = ''
  try {
    const f = seqForm.value
    const payload = {
      id: seqCreating.value ? undefined : editingSeq.value?.id,
      title: String(f.title || '').trim(),
      severity: f.severity,
      window_sec: f.window_sec,
      enabled: f.enabled,
      note: f.note,
      steps: f.steps,
    }
    if (!payload.title) throw new Error('请填写标题')
    await upsertSeqRule(payload)
    okMsg.value = seqCreating.value ? '序列已创建' : '序列已更新'
    setTimeout(() => { okMsg.value = '' }, 2000)
    cancelSeqForm()
    await loadSeqRules()
  } catch (e) {
    seqFormError.value = e?.message || String(e)
  } finally {
    seqSaving.value = false
  }
}

async function toggleSeq(r, on) {
  try {
    await upsertSeqRule({ ...r, enabled: on, steps: r.steps || [] })
    await loadSeqRules()
  } catch (e) { error.value = e?.message || String(e) }
}

async function removeSeq(r) {
  if (!window.confirm(`删除序列「${r.title}」？`)) return
  try {
    await deleteSeqRule(r.id)
    if (editingSeq.value?.id === r.id) cancelSeqForm()
    await loadSeqRules()
    okMsg.value = '已删除'
    setTimeout(() => { okMsg.value = '' }, 2000)
  } catch (e) { error.value = e?.message || String(e) }
}

async function loadGroups() {
  try {
    const r = await listAgentGroups()
    groupItems.value = r?.items || []
  } catch (e) { error.value = e?.message || String(e) }
}

async function saveGroup() {
  if (!groupName.value.trim()) return
  const ids = groupIds.value.split(/[,，\s]+/).map((x) => x.trim()).filter(Boolean)
  try {
    await upsertAgentGroup({ name: groupName.value.trim(), agent_ids: ids })
    groupName.value = ''
    groupIds.value = ''
    await loadGroups()
    okMsg.value = '分组已保存'
  } catch (e) { error.value = e?.message || String(e) }
}

async function loadAudit() {
  try {
    const r = await listAgentAudit(200)
    auditItems.value = r?.items || []
  } catch (e) { error.value = e?.message || String(e) }
}

async function loadTags() {
  try {
    const r = await getAgentTags()
    tagMap.value = r?.items || {}
  } catch { /* ignore */ }
}

async function saveHostTags(a) {
  const tags = hostTagEdit.value.split(/[,，\s]+/).map((x) => x.trim()).filter(Boolean)
  try {
    await setAgentTags(a.agent_id, tags)
    await loadTags()
    okMsg.value = '标签已保存'
  } catch (e) { error.value = e?.message || String(e) }
}

async function savePolicy() {
  saving.value = true
  try {
    const {
      fim_paths_text: fimText,
      log_tail_paths_text: logTailText,
      winevent_channels_text: wevtText,
      ...rest
    } = policyForm.value
    const fimPaths = String(fimText || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean).slice(0, 50)
    const logTailPaths = String(logTailText || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean).slice(0, 20)
    const wineventChannels = String(wevtText || '').split(/\r?\n/).map((s) => s.trim().toLowerCase()).filter(Boolean).slice(0, 30)
    const r = await setAgentPolicy({
      ...rest,
      fim_paths: fimPaths,
      log_tail_paths: logTailPaths,
      winevent_channels: wineventChannels,
      remote_ops_enabled: false,
      remote_ops: {
        enabled: false,
        read_only: true,
        run_cmd_enabled: false,
        shell_enabled: false,
        shell_max_minutes: 15,
      },
    }, 'global')
    policyRev.value = r?.rev || policyRev.value
    okMsg.value = '策略已保存，终端下次心跳生效'
    setTimeout(() => { okMsg.value = '' }, 2500)
  } catch (e) {
    error.value = e?.message || String(e)
  } finally {
    saving.value = false
  }
}

async function addWl() {
  if (!wlValue.value.trim()) return
  try {
    await addWhitelist(wlKind.value, wlValue.value.trim(), wlNote.value.trim(), { rule: wlRule.value.trim() })
    wlValue.value = ''
    wlNote.value = ''
    wlRule.value = ''
    await loadWhitelistOnly()
    okMsg.value = '加白已保存，sync 后终端生效'
    setTimeout(() => { okMsg.value = '' }, 2500)
  } catch (e) {
    error.value = e?.message || String(e)
  }
}

async function delWl(id) {
  if (!window.confirm('删除该加白条目？删除后同类告警会重新产生。')) return
  try {
    await deleteWhitelist(id)
    await loadWhitelistOnly()
  } catch (e) {
    error.value = e?.message || String(e)
  }
}

async function toggleWl(w) {
  try {
    await setWhitelistEnabled(w.id, !w.enabled)
    await loadWhitelistOnly()
  } catch (e) {
    error.value = e?.message || String(e)
  }
}

function agentLabel(aid) {
  const a = agents.value.find((x) => x.agent_id === aid)
  return a?.hostname || short(aid)
}

async function openAllow(e) {
  if (!e?.id) return
  allowDlg.value = {
    eventId: e.id, title: e.title || '', agentId: e.agent_id || '', hostname: e.hostname || '',
    items: [], picks: [], kind: 'title', value: '', rulePrefix: '', limitRule: true,
    scope: 'host', note: '', applyExisting: true, loading: true, busy: false, err: '',
  }
  try {
    const r = await eventAllowCandidates(e.id)
    const d = allowDlg.value
    if (!d || d.eventId !== e.id) return
    d.items = r?.items || []
    d.rulePrefix = r?.rule_prefix && r.rule_prefix !== d.title ? r.rule_prefix : ''
    if (r?.hostname) d.hostname = r.hostname
    d.loading = false
    if (d.items.length) {
      const dp = Array.isArray(r?.default_picks) && r.default_picks.length ? r.default_picks : [0]
      d.picks = dp.filter((i) => i >= 0 && i < d.items.length)
      if (!d.picks.length) d.picks = [0]
      syncAllowValueFromPicks()
    }
  } catch (err) {
    if (allowDlg.value) {
      allowDlg.value.loading = false
      allowDlg.value.err = err?.message || String(err)
    }
  }
}

function syncAllowValueFromPicks() {
  const d = allowDlg.value
  if (!d?.items?.length || !d.picks?.length) return
  if (d.picks.length === 1) {
    const c = d.items[d.picks[0]]
    if (c) {
      d.kind = c.kind
      d.value = c.value
    }
  }
}

function toggleAllowPick(i) {
  const d = allowDlg.value
  if (!d) return
  const set = new Set(d.picks || [])
  if (set.has(i)) set.delete(i)
  else set.add(i)
  d.picks = [...set].sort((a, b) => a - b)
  syncAllowValueFromPicks()
}

function allowPickAll() {
  const d = allowDlg.value
  if (!d?.items?.length) return
  d.picks = d.items.map((_, idx) => idx)
}

function allowPickClear() {
  const d = allowDlg.value
  if (!d) return
  d.picks = []
}

async function submitAllow() {
  const d = allowDlg.value
  if (!d || !allowSubmitReady.value) return
  const picks = d.picks?.length ? [...d.picks] : []
  if (!picks.length) {
    d.err = '请至少勾选一条加白维度'
    return
  }
  d.busy = true
  d.err = ''
  let ignored = 0
  try {
    for (const i of picks) {
      const c = d.items[i]
      if (!c) continue
      const value = picks.length === 1 ? d.value.trim() : String(c.value || '').trim()
      if (!value) continue
      const r = await addWhitelist(c.kind, value, d.note.trim(), {
        agent_id: d.scope === 'host' ? d.agentId : '',
        rule: c.kind !== 'title' && d.limitRule ? d.rulePrefix : '',
        source_event_id: d.eventId,
        apply_existing: d.applyExisting,
      })
      ignored += Number(r?.ignored || 0)
    }
    allowDlg.value = null
    okMsg.value = ignored
      ? `已加白 ${picks.length} 条规则，${ignored} 条已有告警标为无需处置`
      : (picks.length > 1 ? `已加白 ${picks.length} 条规则` : '已加白，后续同类告警不再产生')
    setTimeout(() => { okMsg.value = '' }, 4000)
    await loadWhitelistOnly()
    await loadEvents(false)
    if (activeEvent.value?.id === d.eventId && ignored) {
      activeEvent.value = { ...activeEvent.value, status: 'ignored' }
    }
  } catch (err) {
    d.err = err?.message || String(err)
  } finally {
    if (allowDlg.value) allowDlg.value.busy = false
  }
}

let eventsSyncInflight = null
let lastEventsSyncAt = 0
const EVENTS_CACHE_KEY = 'edr_events_cache_v1'

function applyEventsList(items) {
  if (!Array.isArray(items)) return
  allEvents.value = items
  events.value = allEvents.value
  openEventCount.value = allEvents.value.length
  try {
    sessionStorage.setItem(EVENTS_CACHE_KEY, JSON.stringify({
      at: Date.now(),
      items: items.slice(0, 300),
    }))
  } catch { /* quota */ }
}

function hydrateEventsCache() {
  try {
    const raw = JSON.parse(sessionStorage.getItem(EVENTS_CACHE_KEY) || 'null')
    if (!Array.isArray(raw?.items) || !raw.items.length) return false
    // 缓存超过 30 分钟仍可先显示，随后 API 覆盖
    applyEventsList(raw.items)
    return true
  } catch {
    return false
  }
}

const eventsRequestGate = latestRequest()
async function loadEvents(showErr = true, syncFromTimeline = false) {
  const current = eventsRequestGate.begin()
  try {
    // 始终先拉轻量列表（sync=0）；绝不因晋升卡住首屏
    const quick = await listEvents({ status: '', limit: 500, sync: false })
    if (!current()) return
    eventServerTotal.value = Number.isInteger(quick?.total) ? quick.total : null
    if (Array.isArray(quick?.items)) applyEventsList(quick.items)

    const wantSync = syncFromTimeline || !allEvents.value.length
    const due = Date.now() - lastEventsSyncAt > 60000
    if (wantSync && due && !eventsSyncInflight) {
      eventsSyncInflight = listEvents({ status: '', limit: 500, sync: true })
        .then((synced) => {
          lastEventsSyncAt = Date.now()
          if (current() && Array.isArray(synced?.items)) {
            eventServerTotal.value = Number.isInteger(synced?.total) ? synced.total : null
            applyEventsList(synced.items)
          }
          return synced
        })
        .catch((e) => {
          if (current() && showErr && !allEvents.value.length) error.value = e?.message || String(e)
        })
        .finally(() => { eventsSyncInflight = null })
    }
    if ((wantSync || syncFromTimeline) && !timelineItems.value.length && !tlAgentId.value && !tlQ.value && !tlTypeFilter.value) {
      await loadTimeline()
    }
  } catch (e) {
    if (current() && showErr && !allEvents.value.length) error.value = e?.message || String(e)
  }
}

let threatOpenEpoch = 0
async function openEvent(e) {
  if (!e?.id) return
  const epoch = ++threatOpenEpoch
  section.value = 'detect'
  threatTab.value = 'graph'
  threatPanelNode.value = 'hit'
  dismissRespToast()
  resetRespToastKey()
  storyNodes.value = []
  storyTech.value = []
  relatedPayload.value = null
  threatEvidenceEnrich.value = {}
  threatProcessSnap.value = []
  threatTree.value = null
  threatTreeBusy.value = false
  if (page.value === 'malware') eventListReturnPage.value = 'malware'
  else if (page.value === 'events') eventListReturnPage.value = 'events'
  activeEvent.value = e
  listFocusId.value = e.id
  listFocusEvent.value = e
  page.value = 'threat-view'
  const current = () => epoch === threatOpenEpoch && page.value === 'threat-view' && activeEvent.value?.id === e.id
  try {
    const r = await getEvent(e.id)
    if (!current()) return
    activeEvent.value = r?.item || e
    if (detailLooksThinForEnrich(activeEvent.value)) {
      try {
        const er = await enrichEventDetail(e.id)
        if (!current()) return
        if (er?.item) activeEvent.value = er.item
      } catch { /* 单条 enrich 失败仍用 getEvent 结果 */ }
    }
  } catch {
    if (!current()) return
  }
  if (!current()) return
  listFocusEvent.value = activeEvent.value
  // 预载同主机时间线，便于威胁图补全父进程名
  const aid = activeEvent.value?.agent_id
  if (aid) {
    tlAgentId.value = aid
    listTimeline({ agentId: aid, limit: 200 }).then((r) => {
      if (current()) timelineItems.value = r?.items || []
    }).catch(() => {})
    getSnapshot(aid, 'process').then((r) => {
      if (!current()) return
      const items = r?.item?.items || r?.items || r?.snap?.items || []
      threatProcessSnap.value = items
      const flat = evidenceFlatOf(parseEventEvidence(activeEvent.value))
      const pid = flat.pid != null && flat.pid !== '' ? String(flat.pid) : ''
      const ppid = flat.ppid != null && flat.ppid !== '' ? String(flat.ppid) : ''
      const hit = pid ? items.find((row) => String(row.pid) === pid) : null
      const par = ppid ? items.find((row) => String(row.pid) === ppid) : null
      mergeThreatEvidenceEnrich({
        ...(hit ? pickProcessSnapFields(hit) : {}),
        ...(par?.name ? { parent_name: par.name } : {}),
      })
      enrichThreatFromProcessDb(aid, flat)
    }).catch(() => {
      if (!current()) return
      const flat = evidenceFlatOf(parseEventEvidence(activeEvent.value))
      enrichThreatFromProcessDb(aid, flat)
    })
  }
  loadRespCommands()
  loadAttackStory()
  loadThreatProcessTree()
  getRelatedEvents(e.id, 20).then((r) => {
    if (current()) relatedPayload.value = r
  }).catch(() => { if (current()) relatedPayload.value = null })
}

function closeThreat() {
  threatOpenEpoch++
  activeEvent.value = null
  page.value = eventListReturnPage.value === 'malware' ? 'malware' : 'events'
  loadEvents()
}

function jumpToHost() {
  const id = activeEvent.value?.agent_id
  const a = agents.value.find((x) => x.agent_id === id)
  if (a) openHost(a)
}

function jumpToEvidence() {
  const id = activeEvent.value?.agent_id
  const mod = activeEvent.value?.module
  const a = agents.value.find((x) => x.agent_id === id)
  if (!a) return
  if (mod && LABELS[mod]) module.value = mod
  openHost(a, 'hosts')
}

function rowKey(row) {
  if (!row) return ''
  return [row.pid, row.name, row.task_name, row.path, row.local, row.command].filter(Boolean).join('|')
}

async function loadSnap(m, { silent = false, keepRow = false, syncGroup = true } = {}) {
  const switched = module.value !== m
  module.value = m
  if (syncGroup && hostTabGroup.value !== 'remote') syncHostTabGroup(m)
  if (switched) {
    snap.value = null
    snapPage.value = 1
    snapRow.value = null
    snapQ.value = ''
  }
  if (!selected.value?.agent_id) return
  const agentID = selected.value.agent_id
  const revision = ++snapLoadRevision
  const current = () => revision === snapLoadRevision && selected.value?.agent_id === agentID && module.value === m
  if (!silent) snapLoading.value = true
  snapError.value = ''
  const prevKey = keepRow || !switched ? rowKey(snapRow.value) : ''
  try {
    const r = await getSnapshot(agentID, m)
    if (!current()) return
    snap.value = r?.item || r || null
    const items = snap.value?.items || []
    if (m === 'sysinfo') {
      snapRow.value = null
    } else if (items.length) {
      const found = prevKey ? items.find((x) => rowKey(x) === prevKey) : null
      snapRow.value = found || items[0]
    } else {
      snapRow.value = null
    }
  } catch (e) {
    if (!current()) return
    snap.value = null
    if (!silent) snapError.value = e?.message || '无快照'
  } finally {
    if (current()) snapLoading.value = false
  }
}

function openHost(a, dest = 'hosts') {
  if (selected.value?.agent_id !== a.agent_id) {
    snapLoadRevision++
    snap.value = null
    snapRow.value = null
    snapPage.value = 1
    snapQ.value = ''
  }
  selected.value = a
  section.value = 'asset'
  page.value = 'hosts'
  hostHdrMore.value = false
  hostHealthOpen.value = false // 默认收起，把版面留给进程/资产表
  if (!module.value) module.value = 'process'
  loadSnap(module.value)
}

function backFromHost() {
  snapLoadRevision++
  snapLoading.value = false
  hostHdrMore.value = false
  hostHealthOpen.value = false
  selected.value = null
  snap.value = null
  snapRow.value = null
  hostRiskItems.value = []
  page.value = 'hosts'
}

function purgeClientAgentResidue(agentId) {
  const aid = String(agentId || '')
  if (!aid) return
  allEvents.value = (allEvents.value || []).filter((e) => e.agent_id !== aid)
  events.value = allEvents.value
  openEventCount.value = allEvents.value.length
  timelineItems.value = (timelineItems.value || []).filter((t) => t.agent_id !== aid)
  if (listFocusEvent.value?.agent_id === aid) {
    listFocusId.value = null
    listFocusEvent.value = null
  }
  if (activeEvent.value?.agent_id === aid) {
    activeEvent.value = null
    if (page.value === 'threat-view') page.value = 'events'
  }
  try { sessionStorage.removeItem(EVENTS_CACHE_KEY) } catch { /* ignore */ }
}

async function removeHost(a) {
  if (!a?.agent_id) return
  const tip = a.online
    ? `仅删除平台记录「${a.hostname || a.agent_id}」（快照/威胁/时间线）？\nAgent 若仍在跑会重新注册。若要卸掉客户端请先点「远程卸载」。`
    : `删除主机「${a.hostname || a.agent_id}」及其快照、威胁、时间线？`
  if (!window.confirm(tip)) return
  const aid = a.agent_id
  try {
    await deleteAgent(aid)
    if (selected.value?.agent_id === aid) selected.value = null
    // 先清前端残留，避免概览在 API 刷新完成前仍展示已删终端告警
    purgeClientAgentResidue(aid)
    okMsg.value = '平台记录已删除（含威胁与时间线）'
    setTimeout(() => { okMsg.value = '' }, 2500)
    await refresh()
    await Promise.all([
      loadEvents(false, false),
      loadTimeline(),
      loadOverview(),
    ])
  } catch (e) {
    error.value = e?.message || String(e)
  }
}

async function uninstallHost(a) {
  if (!a?.agent_id) return
  if (!a.online) {
    error.value = '终端离线，无法远程卸载'
    return
  }
  const tip = `向「${a.hostname || a.agent_id}」下发远程卸载？\n将：停止并删除 ForensicAgent 服务、删除 keepalive 计划任务、清理安装目录与状态目录（需 Agent ≥0.13.10）。\n平台侧记录需另点「删除记录」。`
  if (!window.confirm(tip)) return
  try {
    await createAgentCommand(a.agent_id, 'uninstall_agent', { remove_files: true })
    okMsg.value = '完整卸载已下发（服务+任务+目录），等待终端执行'
    setTimeout(() => { okMsg.value = '' }, 3000)
  } catch (e) {
    error.value = e?.message || String(e)
  }
}

async function doDownload() {
  const blocked = windowsDownloadBlocked.value
  if (blocked) {
    dlError.value = blocked
    return
  }
  if (!release.value?.integrity_verified || !['latest', 'stale'].includes(release.value?.status)) {
    dlError.value = '发布状态不可下载，请切换架构或点「刷新地址」后重试。'
    return
  }
  const allowStale = release.value.status === 'stale'
  if (allowStale && !window.confirm('该安装包不包含当前全部源码修复，确认下载旧构建？')) return
  await runPackageDownload((arch, progress) => downloadInstallPackage(arch, progress, { allowStale }), releaseArch.value, `Windows ${releaseArch.value}`)
}

async function doDownloadLinux(arch) {
  if (!isAdmin.value) return
  const labels = { amd64: 'x64', arm64: 'ARM64', loong64: 'LoongArch64', riscv64: 'RISC-V64' }
  if (!labels[arch]) return
  await runPackageDownload(downloadLinuxInstallPackage, arch, `Linux ${labels[arch]}`)
}

async function runPackageDownload(download, arch, label) {
  if (dlBusy.value) return
  dlBusy.value = true
  dlProgress.value = `正在准备 ${label} 安装包…`
  dlError.value = ''
  try {
    await download(arch, ({ phase, received, total }) => {
      if (phase !== 'download') return
      if (total > 0) {
        const pct = Math.min(100, Math.round((received / total) * 100))
        const mb = (received / 1048576).toFixed(1)
        const tmb = (total / 1048576).toFixed(1)
        dlProgress.value = `${label} 下载中 ${pct}%（${mb}/${tmb} MB）`
      } else {
        dlProgress.value = `${label} 下载中 ${(received / 1048576).toFixed(1)} MB…`
      }
    })
    okMsg.value = `${label} 安装包已开始下载`
    setTimeout(() => { okMsg.value = '' }, 2000)
  } catch (e) {
    dlError.value = e?.message || String(e)
  } finally {
    dlBusy.value = false
    dlProgress.value = ''
  }
}

async function loadSettings() {
  try {
    const j = await edrGetSettings()
    agentServerUrl.value = j.agent_server_url || ''
  } catch { /* ignore */ }
  try {
    await loadAiModelConfig()
  } catch { /* ignore */ }
  try {
    if (!agentRules.value.length) await loadRules()
  } catch { /* ignore */ }
}

async function saveSettings() {
  saving.value = true
  error.value = ''
  try {
    const j = await edrSaveSettings({ agent_server_url: agentServerUrl.value })
    agentServerUrl.value = j.agent_server_url || ''
    flashOk('已保存')
  } catch (e) {
    error.value = e?.message || String(e)
  } finally {
    saving.value = false
  }
}

async function rotateKey() {
  if (!window.confirm('轮换后旧安装包将失效，确定？')) return
  try {
    await rotateEnrollKey()
    flashOk('接入密钥已轮换')
  } catch (e) {
    error.value = e?.message || String(e)
  }
}

function flashOk(msg) {
  okMsg.value = msg
  setTimeout(() => { okMsg.value = '' }, 2200)
}

// ---------- 账号 ----------

const edrUsers = ref([])
const roleLabels = ref({ ...ROLE_LABELS })
const dlg = ref('')
const dlgForm = ref({})
const dlgBusy = ref(false)
const dlgError = ref('')
const dlgTitle = computed(() => ({
  pw: '修改我的密码', create: '新建账号', reset: '重置密码',
}[dlg.value] || ''))


async function loadEdrUsers() {
  if (!isAdmin.value) return
  try {
    const r = await edrListUsers()
    edrUsers.value = r.items || []
    if (r.roles) roleLabels.value = r.roles
  } catch (e) {
    error.value = e?.message || String(e)
  }
}

function openDlg(kind, form = {}) {
  userMenuOpen.value = false
  dlg.value = kind
  dlgForm.value = form
  dlgError.value = ''
}

function openPwDialog() { openDlg('pw', { current: '', password: '', password2: '' }) }
function openUserForm() { openDlg('create', { username: '', display_name: '', role: 'analyst', password: '' }) }
function openResetPw(u) { openDlg('reset', { target: u, password: '' }) }

async function submitDlg() {
  const f = dlgForm.value
  dlgError.value = ''
  if (dlg.value === 'pw' && f.password !== f.password2) {
    dlgError.value = '两次输入的新密码不一致'
    return
  }
  dlgBusy.value = true
  try {
    if (dlg.value === 'pw') {
      const r = await edrChangePassword(f.current, f.password)
      if (r?.user) emit('user-updated', r.user)
      flashOk('密码已修改')
    } else if (dlg.value === 'create') {
      await edrCreateUser({ ...f, must_change: true })
      flashOk(`账号 ${f.username} 已创建`)
      await loadEdrUsers()
    } else if (dlg.value === 'reset') {
      await edrResetPassword(f.target.id, f.password)
      flashOk(`已重置 ${f.target.username} 的密码`)
      await loadEdrUsers()
    }
    dlg.value = ''
  } catch (e) {
    dlgError.value = e?.message || String(e)
  } finally {
    dlgBusy.value = false
  }
}

async function changeUserRole(u, role) {
  if (role === u.role) return
  try {
    await edrUpdateUser(u.id, { role })
    flashOk('角色已更新，对方需重新登录')
  } catch (e) {
    error.value = e?.message || String(e)
  }
  await loadEdrUsers()
}

async function toggleUserEnabled(u) {
  if (u.enabled && !window.confirm(`禁用账号「${u.username}」？对方会被立即下线。`)) return
  try {
    await edrUpdateUser(u.id, { enabled: !u.enabled })
    flashOk(u.enabled ? '已禁用' : '已启用')
  } catch (e) {
    error.value = e?.message || String(e)
  }
  await loadEdrUsers()
}

async function removeUser(u) {
  if (!window.confirm(`删除账号「${u.username}」？此操作不可恢复。`)) return
  try {
    await edrDeleteUser(u.id)
    flashOk('已删除')
  } catch (e) {
    error.value = e?.message || String(e)
  }
  await loadEdrUsers()
}

function closeUserMenu() { userMenuOpen.value = false }

let snapTimer = null

watch([section, page, eventListReturnPage, rulesSection, () => activeEvent.value?.id], saveNavState)

watch([page, rulesSection], ([p, rs]) => {
  if (p === 'rules' && rs === 'logrules' && !logRulesBusy.value && !logRulesPack.value?.ok) {
    loadLogRules(false)
  }
})

onMounted(async () => {
  restoreNavState()
  hydrateEventsCache() // 刷新瞬间先用缓存顶住威胁列表，避免空白
  await refresh()
  if (page.value === 'rules' && rulesSection.value === 'logrules') {
    loadLogRules(false)
  }
  if (pendingThreatRestoreId.value) {
    const tid = pendingThreatRestoreId.value
    pendingThreatRestoreId.value = null
    section.value = 'detect'
    try { await openEventById(tid) } catch { /* ignore */ }
  }
  loadTags()
  loadInvLocal()
  // SSE 推送静默合并；断线兜底软刷新（勿与重晋升叠堵）
  stopStream = subscribeAgentStream((msg) => {
    liveOk.value = true
    const kind = msg?.kind || ''
    const rulesKind = kind === 'policy' || kind === 'rules' || kind === 'whitelist' || kind === 'ioc' || kind === 'command'
    const fleetKind = kind === 'register' || kind === 'agent' || kind === 'heartbeat' || kind === 'agent_deleted'
    if (kind === 'agent_deleted' && msg?.agent_id) {
      purgeClientAgentResidue(msg.agent_id)
    }
    if (page.value === 'rules' && shouldRefreshAgentSyncManifest(kind)) {
      loadAgentSyncManifest({ silent: true })
    }
    softRefresh({
      snap: kind === 'snapshot' || kind === 'event' || kind === 'timeline',
      rules: rulesKind,
      overview: fleetKind || page.value === 'overview',
      // 删除终端后必须立刻刷告警列表，否则概览会残留
      events: kind === 'event' || kind === 'agent_deleted',
    })
    if (kind === 'agent_deleted') {
      loadTimeline().catch(() => {})
      loadOverview().catch(() => {})
    }
  })
  const softRefreshTick = () => {
    softRefresh({
      snap: !!(selected.value && (page.value === 'hosts' || page.value === 'assets')),
      rules: false,
      overview: page.value === 'overview',
      events: false,
    })
  }
  timer = setInterval(softRefreshTick, 8000)
  liveTickTimer = setInterval(() => {
    nowTick.value = Date.now()
  }, 1000)
  document.addEventListener('click', closeUserMenu)
  document.addEventListener('keydown', onGlobalSearchHotkey)
})
onUnmounted(() => {
  document.removeEventListener('click', closeUserMenu)
  document.removeEventListener('keydown', onGlobalSearchHotkey)
  if (timer) clearInterval(timer)
  if (overviewReloadTimer) clearTimeout(overviewReloadTimer)
  if (snapTimer) clearInterval(snapTimer)
  if (liveTickTimer) clearInterval(liveTickTimer)
  stopRespPoll()
  try { stopStream?.() } catch { /* ignore */ }
})
</script>

<style scoped>
.app {
  display: grid;
  grid-template-columns: 76px minmax(0, 1fr);
  width: 100%;
  max-width: none;
  height: 100%;
  min-height: 100vh;
  position: relative;
  margin: 0;
}

.field.sm { width: auto; min-width: 96px; padding: 5px 8px; margin-top: 0; font-size: 13px; }
.pill.warn { background: #fff4e5; color: #b54708; margin-left: 6px; }

.dlg-mask {
  position: fixed; inset: 0; z-index: 2000; background: rgba(15, 23, 36, .45);
  display: grid; place-items: center; padding: 20px;
}
.dlg {
  width: 100%; max-width: 420px; background: #fff; border-radius: 14px; padding: 24px 24px 20px;
  box-shadow: 0 20px 60px rgba(15, 23, 36, .25);
}
.dlg h3 { margin: 0 0 16px; font-size: 17px; }
.dlg label { display: block; margin-bottom: 12px; font-weight: 600; font-size: 13px; }
.dlg-err {
  margin: 4px 0 0; padding: 8px 10px; border-radius: 8px; font-size: 13px;
  background: #fff1f2; color: #be123c;
}
.dlg-ops { display: flex; justify-content: flex-end; gap: 8px; margin-top: 18px; }
.dlg.allow-dlg { max-width: 600px; max-height: calc(100vh - 40px); overflow: auto; }
.allow-src {
  margin: -6px 0 14px; padding: 8px 10px; border-radius: 8px; background: #f4f6fa;
  font-size: 12.5px; color: #475569; word-break: break-all;
}
.allow-sec { font-weight: 600; font-size: 13px; margin-bottom: 6px; }
.allow-sec-row { display: flex; align-items: center; gap: 8px; margin-bottom: 4px; flex-wrap: wrap; }
.allow-sec-row .allow-sec { margin: 0; flex: 1; }
.ed-prev-hint { margin: 0 0 8px; color: #64748b; }
.ed-beh-row.current { border-left: 3px solid var(--primary, #2563eb); padding-left: 8px; }
.ed-beh-row.clickable { cursor: pointer; }
.ed-beh-row.clickable:hover { background: #f0f6ff; }
.ed-cur-tag { font-style: normal; font-size: 11px; color: #2563eb; margin-left: 6px; font-weight: 600; }
.ed-cur-tag.bb { color: #b54708; background: #fffaeb; padding: 0 6px; border-radius: 999px; }
.ed-bb-extra { margin-top: 4px; }
.ed-bb-extra code {
  display: block; font-size: 11.5px; color: #334155; background: #f8fafc;
  border: 1px solid #e8eef6; border-radius: 6px; padding: 6px 8px;
  white-space: pre-wrap; word-break: break-all; max-height: 72px; overflow: auto;
}
.tvs-bb-block .ed-beh { max-height: 360px; overflow: auto; }
.ed-file-src { display: block; font-size: 11px; color: #64748b; margin-top: 2px; font-style: normal; }
.allow-opts { display: flex; flex-direction: column; gap: 6px; margin-bottom: 14px; max-height: 240px; overflow: auto; }
.dlg label.allow-opt {
  display: grid; grid-template-columns: 20px 92px minmax(0, 1fr); align-items: center; gap: 8px;
  margin: 0; padding: 7px 10px; border: 1px solid #e3e8ef; border-radius: 8px; cursor: pointer;
  font-weight: 400;
}
.dlg label.allow-opt input[type='checkbox'] {
  width: 16px; height: 16px; margin: 0; accent-color: var(--primary, #2563eb);
}
.dlg label.allow-opt.on { border-color: var(--primary, #2563eb); background: #f0f6ff; }
.allow-k { font-size: 12px; color: #64748b; }
.allow-opt code { font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.allow-tip { font-style: normal; font-weight: 400; color: #94a3b8; font-size: 12px; margin-left: 6px; }
.dlg label.chk { display: flex; align-items: flex-start; gap: 6px; font-weight: 400; }
.dlg label.chk input { margin-top: 3px; }
.warn-hint { color: #b45309; }
.wl-val { max-width: 280px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
tr.wl-off td { opacity: .5; }


.workspace {
  min-width: 0; height: 100vh;
  overflow: hidden; /* 禁止整页右侧下拉，各 page 内部自己滚 */
  display: flex; flex-direction: column;
  background: var(--bg); transition: padding-left .16s ease;
  position: relative;
  /* 顶栏已固定到 body，给页面留出高度 */
  padding-top: 56px;
  box-sizing: border-box;
  grid-column: 2;
  grid-row: 1;
}
.workspace.menu-pinned { padding-left: 212px; }
.page {
  /* 与顶栏左右对齐，模块统一贴边 */
  padding: 6px 6px 6px; box-sizing: border-box;
  width: 100%;
  max-width: none;
  margin: 0;
  flex: 1; min-height: 0;
  display: flex; flex-direction: column;
  overflow: hidden; /* 结构化页面：只让表格/列表区滚动 */
}
/* 无专用布局的表单/列表页：允许页内滚动（仍只有一条滚动条） */
.page:not(.overview):not(.events-page):not(.behaviors-page):not(.timeline-page):not(.rules-page):not(.settings-page):not(.inv-page):not(.host-detail):not(.threat-detail):not(.attck-page):not(.hosts-page):not(.seq-page):not(.dns-page):not(.ai-page) {
  overflow: auto;
}
/* 概览：铺满工作区，同行卡片等高 */
.page.overview {
  overflow: auto;
  padding: 6px 6px 16px;
  gap: 10px;
  flex: 1 1 auto;
  min-height: 0;
  height: auto;
  display: flex;
  flex-direction: column;
  width: 100%;
}
.desc { margin: 5px 0 0; color: var(--muted); font-size: 13px; }
.hd-right { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
.sync-pill {
  display: inline-flex; align-items: center; gap: 6px;
  border: 1px solid var(--line); background: #fff; border-radius: 999px;
  padding: 6px 12px; font-size: 12px; color: var(--muted); font-weight: 600;
}
.sync-pill.on { border-color: #a7f3d0; background: #ecfdf5; color: #047857; }
.sync-dot {
  width: 7px; height: 7px; border-radius: 50%; background: #c5ccd8;
}
.sync-pill.on .sync-dot {
  background: var(--online);
  box-shadow: 0 0 0 3px rgba(18,183,106,.2);
  animation: pulse 1.4s ease infinite;
}
@keyframes pulse {
  0%, 100% { box-shadow: 0 0 0 0 rgba(18,183,106,.35); }
  50% { box-shadow: 0 0 0 5px rgba(18,183,106,0); }
}

.btn {
  border: 1px solid var(--line); background: #fff; border-radius: 8px;
  padding: 7px 13px; font-size: 13px; font-weight: 550; color: var(--ink-2);
}
.btn:hover { border-color: #cfd7e6; }
.btn.primary { background: var(--accent); border-color: var(--accent); color: #fff; }
.btn.primary.lg { padding: 11px 16px; font-size: 14px; margin-top: 12px; }
.btn.danger { color: var(--danger); border-color: #f3c1c5; background: #fff7f8; }
.btn.danger-outline { color: #c2410c; border-color: #fdba74; background: #fff7ed; }
.btn-text { border: 0; background: none; color: var(--accent); font-weight: 600; font-size: 13px; }

.comp-health .hchip.off { opacity: .55; }
.capture-hint-line { margin: 6px 0 0; }

.ov-kpis {
  display: grid; grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 12px; margin-bottom: 14px;
}
.ov-kpis-4 { grid-template-columns: repeat(4, minmax(0, 1fr)); }
.ov-quick { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px; }
.overview { display: flex; flex-direction: column; gap: 10px; min-height: 0; flex: 1 1 auto; height: auto; width: 100%; }
.ov-start { margin-top: 14px; flex: 0 0 auto; }
.ov-steps { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; padding: 14px 16px 16px; }
.ov-step {
  display: grid; grid-template-columns: 30px 1fr; grid-template-rows: auto auto; column-gap: 10px; row-gap: 4px;
  text-align: left; border: 1px dashed #c9d4ea; background: #f8faff; border-radius: 10px; padding: 12px; cursor: pointer;
}
.ov-step:hover { border-color: var(--accent); background: var(--accent-soft); }
.ov-step i {
  grid-row: span 2; width: 30px; height: 30px; border-radius: 50%; background: var(--accent); color: #fff;
  display: grid; place-items: center; font-style: normal; font-weight: 700;
}
.ov-step b { font-size: 13px; }
.ov-step small { color: var(--muted); font-size: 12px; line-height: 1.5; }
.ov-grid3 {
  display: grid; grid-template-columns: repeat(3, minmax(0, 1fr));
  grid-auto-rows: auto;
  gap: 14px; margin-top: 14px; margin-bottom: 0;
  align-items: start; flex: 0 0 auto; min-height: 0;
}
.ov-grid3 > .panel { min-width: 0; min-height: 0; display: flex; flex-direction: column; height: auto; }
.ov-span2 { grid-column: span 2; }
.ov-tactics { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 8px; padding: 14px 16px 16px; }
.ov-tactic {
  border: 1px solid var(--line); border-radius: 8px; padding: 10px; background: #fafbfd;
  display: flex; justify-content: space-between; align-items: center; gap: 6px;
}
.ov-tactic b { font-size: 12px; font-weight: 600; color: var(--muted); }
.ov-tactic em { font-style: normal; font-weight: 700; color: #98a2b3; }
.ov-tactic.on { border-color: #f5c2c2; background: #fff5f5; }
.ov-tactic.on b { color: var(--ink, #1d2939); }
.ov-tactic.on em { color: #b42318; }
.kpi {
  background: #fff; border: 1px solid rgba(15, 23, 42, .06); border-radius: 12px;
  padding: 16px 18px 14px; box-shadow: 0 6px 18px rgba(15, 23, 42, .04);
  transition: box-shadow .15s, transform .15s, border-color .15s;
}
.kpi.compact { padding: 14px 16px 12px; }
.kpi.compact strong { font-size: 28px; }
.kpi.compact strong small {
  font-size: 15px; font-weight: 600; color: #98a2b3; margin-left: 2px; letter-spacing: 0;
}
.kpi.compact span { margin-bottom: 6px; }
.kpi.compact em { display: none; }
.kpi span { display: block; color: #98a2b3; font-size: 13px; font-weight: 500; margin-bottom: 10px; }
.kpi strong { display: block; font-size: 38px; font-weight: 720; letter-spacing: -.04em; line-height: 1.05; color: var(--ink); }
.kpi em { display: block; margin-top: 10px; font-style: normal; color: #98a2b3; font-size: 12px; }
.kpi.click { cursor: pointer; }
.kpi.click:hover {
  border-color: rgba(37, 99, 235, .22);
  box-shadow: 0 12px 28px rgba(15, 23, 42, .07);
  transform: translateY(-1px);
}
.c-online { color: #12b76a; }
.c-offline { color: #667085; }
.c-danger { color: #f04438; }
.c-ink { color: #101828; }
.btn.ghost-btn {
  background: #fff; color: var(--ink-2); border-color: var(--line);
  box-shadow: none;
}

.ov-grid {
  display: grid; grid-template-columns: 1.25fr .85fr; gap: 16px;
  min-height: 0;
  align-items: start;
}
.ov-threat-table { overflow: auto; flex: 1; padding: 10px 12px 14px; display: flex; flex-direction: column; gap: 8px; }
.ov-threat-row {
  width: 100%; display: flex; align-items: center; gap: 12px; text-align: left;
  border: 1px solid transparent; background: #fafbfc;
  padding: 12px 14px; border-radius: 10px;
}
.ov-threat-row.cardish:hover { background: #f4f7fb; border-color: #e4eaf3; }
.ot-main { flex: 1; min-width: 0; }
.ot-main b { display: block; font-size: 13px; font-weight: 650; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.ot-main small { color: var(--muted); font-size: 11px; }
.ot-go { flex-shrink: 0; color: var(--accent); font-size: 12px; font-weight: 650; }

.settings-page {
  overflow: auto;
  padding-bottom: 12px;
}
.settings-page > .page-hd { flex-shrink: 0; }
.settings-stack {
  flex: 1; min-height: 0; display: flex; flex-direction: column; gap: 12px;
}
.settings-addr { flex-shrink: 0; }
.settings-addr-row {
  display: flex; gap: 12px; align-items: flex-end; flex-wrap: wrap;
}
.settings-addr-row .grow { flex: 1; min-width: 240px; }
.settings-addr-acts { display: flex; gap: 8px; padding-bottom: 2px; }
.settings-ai-panel { flex-shrink: 0; }
.settings-ai-hd {
  display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; margin-bottom: 12px;
}
.settings-ai-profiles {
  display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px;
}
.settings-ai-profile {
  display: flex; flex-direction: column; align-items: flex-start; gap: 2px;
  min-width: 140px; max-width: 220px; padding: 8px 10px; text-align: left;
  border: 1px solid #d0d5dd; border-radius: 10px; background: #fff; cursor: pointer;
}
.settings-ai-profile b { font-size: 13px; color: #0f172a; }
.settings-ai-profile small { font-size: 11px; color: #64748b; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.settings-ai-profile .pill.sm { font-size: 10px; padding: 1px 6px; margin-top: 2px; }
.settings-ai-profile.on, .settings-ai-profile.active {
  border-color: #1aa6c8; background: #e8f7fb;
}
.settings-ai-profile.add {
  justify-content: center; align-items: center; color: #0b6e84; font-weight: 650; border-style: dashed;
}
.settings-ai-modes { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; }
.settings-ai-modes .chip-btn.ghost {
  border-style: dashed; color: #64748b; background: #f8fafc;
}
.settings-ai-modes .chip-btn.ghost:disabled { opacity: 0.45; cursor: not-allowed; }
.settings-ai-grid {
  display: grid; grid-template-columns: 1.4fr 1fr; gap: 10px 12px;
}
.settings-ai-grid label { display: flex; flex-direction: column; gap: 4px; }
.settings-ai-grid label.span-2 { grid-column: 1 / -1; }
.settings-ai-grid label span { font-size: 12px; color: var(--muted); font-weight: 600; }
.settings-ai-acts {
  display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-top: 12px;
}
.settings-ai-acts .muted.ok { color: #027a48; }
.settings-ai-acts .muted.err { color: #b42318; }
.btn.danger-ghost {
  background: transparent; border-color: #fecdca; color: #b42318;
}
@media (max-width: 900px) {
  .settings-ai-grid { grid-template-columns: 1fr; }
  .settings-ai-grid label.span-2 { grid-column: auto; }
}
.settings-rules-panel {
  flex: 1; min-height: 0; display: flex; flex-direction: column;
}
.settings-rules-panel > .panel-hd { flex-shrink: 0; }
.settings-rules-empty { padding: 48px 16px; text-align: center; }
.settings-rules-panel .settings-rules-table {
  flex: 1; min-height: 0; max-height: none; height: auto;
  border: 0; border-radius: 0; border-top: 1px solid var(--line);
}
.btn.ghost { background: transparent; border-color: transparent; color: var(--accent); box-shadow: none; }
.host-cards.padded { padding: 10px 12px 14px; display: flex; flex-direction: column; gap: 8px; }
.host-card.rich {
  flex-direction: column; align-items: stretch; gap: 6px; padding: 12px 14px;
  border-bottom: 1px solid var(--line); border-radius: 0;
}
.host-card.rich.tile {
  border: 1px solid #eef1f6; border-radius: 12px; border-bottom-color: #eef1f6;
  background: #fafbfc; box-shadow: none;
}
.host-card.rich.tile:hover { background: #f4f7fb; border-color: #dde5f0; }
.host-card.rich:last-of-type { border-bottom: 0; }
.host-card.rich.tile:last-of-type { border-bottom: 1px solid #eef1f6; }
.hc-top { display: flex; align-items: center; gap: 8px; }
.hc-top b { flex: 1; font-size: 13px; text-align: left; }
.hc-meta {
  display: flex; flex-wrap: wrap; gap: 8px 12px; font-size: 11px; color: var(--muted); padding-left: 16px;
}
.hc-act { padding-left: 16px; font-size: 12px; color: var(--accent); font-weight: 600; text-align: left; }
.alert-n.badge {
  min-width: 18px; height: 18px; padding: 0 5px; border-radius: 999px;
  display: inline-grid; place-items: center; font-size: 11px; font-style: normal;
}
/* 勿让全局 .chk { display:flex } 作用到 th/td，否则复选框列被撑开成空白 */
.evt-table th.chk, .evt-table td.chk {
  width: 36px; max-width: 40px; min-width: 36px;
  text-align: center; padding-left: 8px; padding-right: 8px;
  display: table-cell !important; margin: 0 !important; vertical-align: middle;
}
.evt-table { table-layout: auto; width: 100%; }
.evt-table th.chk input, .evt-table td.chk input { margin: 0; vertical-align: middle; }
.evt-table th.sortable { cursor: pointer; user-select: none; }
.evt-table th.sortable:hover { color: var(--ink); }
.sort-ico { font-style: normal; color: #98a2b3; font-size: 11px; margin-left: 2px; }
.tag.judge { background: #eef2ff; color: #3730a3; border-radius: 999px; padding: 2px 10px; }
.tag.soft { background: #f1f5f9; color: #475569; border-radius: 999px; padding: 1px 8px; font-size: 11px; }
.dns-ioc-cell { max-width: 280px; }
.dns-ioc-tags { display: flex; flex-wrap: wrap; gap: 4px; align-items: center; }
.dns-ioc-tag { display: inline-flex; align-items: center; gap: 4px; max-width: 100%; font-size: 12px; line-height: 1.3; }
.dns-ioc-tag .via {
  font-style: normal; font-size: 10px; font-weight: 600; opacity: 0.75;
  background: rgba(55, 48, 163, 0.12); border-radius: 4px; padding: 0 4px;
}
.dns-ioc-fam { display: flex; flex-wrap: wrap; gap: 3px; margin-top: 4px; }
.log-n {
  display: inline-flex; min-width: 26px; justify-content: center; align-items: center;
  padding: 2px 9px; border-radius: 999px; background: #f2f4f7; color: #475467;
  font-weight: 700; font-size: 12px; font-variant-numeric: tabular-nums;
  border: 1px solid transparent; cursor: pointer; font-family: inherit;
}
.log-n:hover { filter: brightness(0.96); outline: 2px solid rgba(37, 99, 235, 0.25); }
.log-n.hot {
  background: #fff7ed; color: #c2410c; border-color: #fdba74;
}
.log-n.multi {
  background: #fef2f2; color: #b91c1c; border-color: #fca5a5;
  box-shadow: 0 0 0 2px rgba(248, 113, 113, 0.15);
}
.sev-filter { min-width: 110px; }
.evt-filter-bar {
  display: flex; flex-wrap: wrap; gap: 10px 12px; align-items: flex-end;
  margin: 0 0 12px; padding: 12px 14px;
}
.evt-fl {
  display: flex; flex-direction: column; gap: 4px; min-width: 140px;
}
.evt-fl.grow { flex: 1 1 200px; min-width: 200px; }
.evt-fl > span {
  font-size: 12px; color: var(--muted); font-weight: 600;
}
.evt-fl .field { min-width: 140px; }
.evt-fl-acts {
  display: flex; gap: 8px; align-items: center; padding-bottom: 1px;
}
.evt-scope-note {
  flex: 1 0 100%;
  margin: 2px 0 0;
  font-size: 12.5px;
  line-height: 1.5;
  color: #475467;
}
.evt-fl.chk-inline { min-width: 220px; }
.dns-checks { display: flex; flex-wrap: wrap; gap: 8px 12px; align-items: center; min-height: 34px; }
.dns-summary {
  display: flex; flex-wrap: wrap; gap: 16px 24px; align-items: center;
  margin: 0 0 12px; flex-shrink: 0;
}
.dns-summary .mal-stat { min-width: 88px; }
.dns-summary .hint { margin: 0; flex: 1 1 200px; }
.dns-summary .hint .off { color: var(--danger); font-weight: 600; }
.dns-summary .hint code { font-size: 11px; }
/* DNS：表头/筛选固定，表格区滚动，底部分页始终可见 */
.dns-page { overflow: hidden; }
.dns-page > .page-hd { flex-shrink: 0; margin-bottom: 10px; }
.dns-page > .evt-filter-bar { flex-shrink: 0; margin-bottom: 10px; }
.dns-page > .dns-summary { flex-shrink: 0; }
.dns-table-panel {
  flex: 1 1 auto; min-height: 0;
  display: flex; flex-direction: column;
  overflow: hidden; margin: 0;
}
.dns-table-scroll {
  flex: 1 1 auto; min-height: 0; overflow: auto;
}
.dns-pager {
  flex-shrink: 0;
  margin-top: 10px;
  padding-top: 8px;
  border-top: 1px solid var(--line);
  background: #fff;
}
.hunt-bar { display: flex; gap: 8px; align-items: center; margin-bottom: 12px; flex-wrap: wrap; }
.hunt-bar .grow, .search.grow { flex: 1; min-width: 180px; }
.hunt-quick { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
.chip {
  border: 1px solid var(--line); background: #fff; border-radius: 999px;
  padding: 5px 12px; font-size: 12px; color: var(--ink-2); cursor: pointer;
}
.chip:hover { border-color: #b7c9f0; color: var(--accent); }
.timeline-page {
  overflow: hidden;
  gap: 0;
}
.tl-filters { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 10px; flex-shrink: 0; }
.tl-hint { flex-shrink: 0; margin: 0 0 12px; font-size: 12px; color: var(--muted); }
.tl-fchip {
  border: 1px solid #e4eaf3; background: #fff; border-radius: 999px;
  padding: 6px 12px; font-size: 12px; color: var(--ink-2); cursor: pointer;
  display: inline-flex; align-items: center; gap: 6px;
}
.tl-fchip em {
  font-style: normal; font-size: 11px; font-weight: 700; color: #98a2b3;
  background: #f2f4f7; border-radius: 999px; padding: 0 6px; min-width: 18px; text-align: center;
}
.tl-fchip.on { border-color: #93c5fd; background: #eff6ff; color: #1d4ed8; }
.tl-fchip.on em { background: #dbeafe; color: #1d4ed8; }
.tl-fchip[data-k="file"].on { border-color: #f9a8d4; background: #fdf2f8; color: #9d174d; }
.tl-fchip[data-k="proc"].on { border-color: #86efac; background: #f0fdf4; color: #166534; }
.tl-fchip[data-k="exit"].on { border-color: #cbd5e1; background: #f8fafc; color: #475569; }
.tl-board {
  flex: 1; min-height: 0; overflow: hidden;
  display: flex; flex-direction: column;
  background: linear-gradient(180deg, #f8fafc 0%, #f1f5f9 100%);
  border: 1px solid #e8eef6; border-radius: 14px;
}
.tl-rail { flex: 1; min-height: 0; overflow: auto; padding: 16px 18px 8px; }
.tl-pager {
  margin: 0; border-radius: 0 0 13px 13px; border-left: 0; border-right: 0; border-bottom: 0;
  background: rgba(255, 255, 255, .92); backdrop-filter: blur(6px);
}
.tl-card {
  display: grid; grid-template-columns: 28px minmax(0, 1fr); gap: 0 12px;
  margin-bottom: 2px;
}
.tl-axis { display: flex; flex-direction: column; align-items: center; padding-top: 14px; }
.tl-dot {
  width: 12px; height: 12px; border-radius: 50%; flex-shrink: 0;
  background: #94a3b8; box-shadow: 0 0 0 3px #e2e8f0; z-index: 1;
}
.tl-card[data-k="proc"] .tl-dot { background: #22c55e; box-shadow: 0 0 0 3px #dcfce7; }
.tl-card[data-k="file"] .tl-dot { background: #ec4899; box-shadow: 0 0 0 3px #fce7f3; }
.tl-card[data-k="exit"] .tl-dot { background: #64748b; box-shadow: 0 0 0 3px #e2e8f0; }
.tl-card[data-k="net"] .tl-dot { background: #3b82f6; box-shadow: 0 0 0 3px #dbeafe; }
.tl-card[data-s="high"] .tl-dot,
.tl-card[data-s="critical"] .tl-dot { background: #f04438; box-shadow: 0 0 0 3px #fee4e2; }
.tl-line {
  flex: 1; width: 2px; min-height: 18px; margin-top: 4px;
  background: #e2e8f0; border-radius: 1px;
}
.tl-card:last-child .tl-line { display: none; }
.tl-main {
  background: #fff; border: 1px solid #e8eef6; border-radius: 12px;
  padding: 12px 14px 12px; margin-bottom: 10px; cursor: pointer;
  box-shadow: 0 1px 2px rgba(15, 23, 42, .03);
  transition: border-color .15s, box-shadow .15s;
}
.tl-main:hover { border-color: #c7d7f0; box-shadow: 0 6px 16px rgba(15, 23, 42, .05); }
.tl-card.open .tl-main { border-color: #93c5fd; box-shadow: 0 8px 20px rgba(37, 99, 235, .08); }
.tl-card-hd {
  display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 6px;
}
.tl-card-hd time {
  font-size: 12px; font-weight: 600; color: #667085;
  font-variant-numeric: tabular-nums; min-width: 132px;
}
.tl-etype {
  font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 6px;
  background: #f1f5f9; color: #475569;
}
.tl-etype[data-k="proc"] { background: #dcfce7; color: #166534; }
.tl-etype[data-k="file"] { background: #fce7f3; color: #9d174d; }
.tl-etype[data-k="exit"] { background: #e2e8f0; color: #334155; }
.tl-etype[data-k="net"] { background: #dbeafe; color: #1d4ed8; }
.tl-etype[data-k="alert"] { background: #fee2e2; color: #b91c1c; }
.tl-host { font-size: 11px; color: #98a2b3; margin-right: auto; }
.tl-expand {
  border: 0; background: transparent; color: var(--accent); font-size: 12px;
  font-weight: 650; cursor: pointer; padding: 2px 4px;
}
.tl-title {
  margin: 0; font-size: 14px; font-weight: 650; color: var(--ink);
  line-height: 1.35; word-break: break-word;
}
.tl-preview {
  display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px;
}
.tl-chip {
  display: inline-flex; align-items: baseline; gap: 4px; max-width: 100%;
  padding: 3px 8px; border-radius: 6px; background: #f8fafc; border: 1px solid #eef2f7;
  font-size: 11px; color: var(--ink-2); overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.tl-chip em { font-style: normal; color: #98a2b3; font-weight: 600; }
.tl-fields {
  display: flex; flex-direction: column; gap: 12px;
  margin-top: 12px; padding-top: 12px; border-top: 1px dashed #e8eef6;
}
.tl-g h5 {
  margin: 0 0 8px; font-size: 12px; font-weight: 700; color: #667085; letter-spacing: .02em;
  display: flex; align-items: center; gap: 8px;
}
.tl-g h5 em {
  font-style: normal; font-size: 11px; font-weight: 600; color: #98a2b3;
  background: #f1f5f9; padding: 1px 7px; border-radius: 999px;
}
.tl-g-grid {
  display: grid; grid-template-columns: repeat(auto-fill, minmax(180px, 1fr)); gap: 8px;
}
.tl-raw {
  margin-top: 4px; border: 1px solid #e8eef6; border-radius: 8px; background: #fafbfd;
}
.tl-raw summary {
  cursor: pointer; padding: 8px 12px; font-size: 12px; font-weight: 650; color: var(--muted);
  list-style: none;
}
.tl-raw summary::-webkit-details-marker { display: none; }
.tl-raw[open] summary { border-bottom: 1px solid #e8eef6; color: var(--ink-2); }
.tl-raw pre {
  margin: 0; padding: 10px 12px; max-height: 220px; overflow: auto;
  font-family: ui-monospace, Consolas, monospace; font-size: 11px; line-height: 1.45;
  white-space: pre-wrap; word-break: break-all; color: var(--ink-2);
}
.tl-field {
  background: #f5f8fc; border: 1px solid #e8eef6; border-radius: 8px; padding: 8px 10px; min-width: 0;
}
.tl-field.wide { grid-column: 1 / -1; }
.tl-field label {
  display: block; font-size: 11px; color: #98a2b3; font-weight: 600; margin-bottom: 3px;
}
.tl-fv {
  display: flex; align-items: flex-start; gap: 8px; justify-content: space-between;
}
.tl-fv > span {
  flex: 1; min-width: 0; font-size: 12px; color: var(--ink); word-break: break-all; line-height: 1.45;
}
.tl-fv > span.mono { font-family: ui-monospace, Consolas, monospace; font-size: 11.5px; }
.tl-empty { margin: 0; font-size: 12px; color: var(--muted); }
.tl-acts { display: flex; flex-wrap: wrap; gap: 8px; padding-top: 4px; }
/* 仅用于表单/筛选里的 checkbox 行，排除表格单元格 */
label.chk, .dlg .chk, .up-hosts .chk, .evt-fl.chk-inline {
  display: flex !important; align-items: center; gap: 8px; margin: 8px 0; font-weight: 500;
}
.mono { font-family: ui-monospace, Consolas, monospace; font-size: 12px; }
.panel {
  background: #fff; border: 1px solid var(--line); border-radius: 12px;
  box-shadow: var(--shadow); overflow: hidden;
}
.panel.fill { display: flex; flex-direction: column; min-height: 0; }
.panel.pad { padding: 18px 20px; }
.panel.grow { display: flex; flex-direction: column; min-height: 0; }
.panel-hd {
  display: flex; justify-content: space-between; align-items: center; gap: 12px;
  padding: 12px 16px; border-bottom: 1px solid var(--line);
}
.panel-hd.bare { border: 0; padding: 0 0 12px; }
.panel-hd h3 { margin: 0; font-size: 14px; font-weight: 650; }
.meta { color: var(--muted); font-size: 12px; }

.threat-list { list-style: none; margin: 0; padding: 0; overflow: auto; flex: 1; }
.threat-list li {
  display: flex; align-items: center; gap: 10px;
  padding: 12px 16px; border-bottom: 1px solid var(--line); cursor: pointer;
}
.threat-list li:hover { background: #f7f9fc; }
.tl-body { flex: 1; min-width: 0; }
.tl-body b { display: block; font-size: 13px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.tl-body small { color: var(--muted); font-size: 11px; }
.chev { color: var(--muted); font-size: 18px; }

.host-cards { padding: 8px; overflow: auto; flex: 1; }
.host-card {
  width: 100%; display: flex; align-items: center; gap: 10px; text-align: left;
  border: 0; background: transparent; border-radius: 8px; padding: 10px 12px;
}
.host-card:hover { background: #f7f9fc; }
.host-card b { display: block; font-size: 13px; }
.host-card small { color: var(--muted); font-size: 11px; }
.host-card > div { flex: 1; min-width: 0; }

.search {
  border: 1px solid var(--line); border-radius: 8px; padding: 7px 12px;
  min-width: 200px; background: #fff;
}
.field { width: 100%; border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; margin-top: 6px; }
.hint { color: var(--muted); font-size: 12px; margin: 8px 0 0; }
.hint.warn { color: var(--warn); }
.settings label { display: block; font-weight: 600; font-size: 13px; }
.settings .row { display: flex; gap: 8px; margin-top: 14px; }
.rule-stats { margin-top: 20px; padding-top: 16px; border-top: 1px solid var(--line); }
.rule-stats h4 { margin: 0 0 6px; font-size: 13px; }
.rule-stats p { margin: 0 0 8px; color: var(--muted); font-size: 12px; }
.rule-stats ul { margin: 0; padding-left: 1.2em; color: var(--ink-2); font-size: 12px; line-height: 1.7; }

.table-scroll { overflow: auto; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td {
  padding: 11px 14px; text-align: left; border-bottom: 1px solid var(--line);
  white-space: nowrap; max-width: 280px; overflow: hidden; text-overflow: ellipsis; vertical-align: middle;
}
th { background: #fafbfd; color: var(--muted); font-weight: 600; font-size: 12px; position: sticky; top: 0; z-index: 0; }
.strong { font-weight: 650; }
.row-click { cursor: pointer; }
.row-click:hover { background: #f7f9fc; }
.pill {
  display: inline-flex; align-items: center; border-radius: 999px;
  padding: 2px 9px; font-size: 11px; background: #eef1f6; color: var(--muted); font-weight: 600;
}
.pill.on { background: #e8f8ef; color: var(--online); }
.tag {
  display: inline-block; padding: 2px 8px; border-radius: 4px;
  background: #f2f4f8; color: var(--ink-2); font-size: 12px;
}
.link { border: 0; background: none; color: var(--accent); font-weight: 600; padding: 0 8px 0 0; }
.link.danger { color: var(--danger); }
.link.muted { color: var(--muted); }
.ops { white-space: nowrap; }
.empty { padding: 40px 20px; text-align: center; color: var(--muted); }
.empty.sm { padding: 28px 16px; }
.empty.err, .err-text { color: var(--danger); }

.dot { width: 8px; height: 8px; border-radius: 50%; background: #c5ccd8; flex-shrink: 0; }
.dot.on { background: var(--online); }

.events-page {
  max-width: none;
  overflow: hidden;
}
.events-page > .page-hd { flex-shrink: 0; margin-bottom: 8px; }
.events-page > .evt-filter-bar { margin-left: 0; margin-right: 0; }
.events-page .event-layout,
.events-page .event-layout.single {
  flex: 1; min-height: 0; display: flex; flex-direction: column; overflow: hidden;
}
.events-page .event-main { flex: 1; min-height: 0; display: flex; flex-direction: column; overflow: hidden; gap: 8px; }
.events-page .split {
  flex: 1; min-height: 0; overflow: hidden;
  display: grid; grid-template-columns: 200px minmax(0, 1fr);
  align-items: stretch;
}
.events-page .split.has-detail {
  grid-template-columns: minmax(260px, 1fr) minmax(400px, 46%);
}
.events-page .split > * { min-height: 0; max-height: 100%; overflow: hidden; }
.event-layout { display: grid; grid-template-columns: 120px 1fr; gap: 12px; }
.status-rail {
  background: #fff; border: 1px solid var(--line); border-radius: 12px;
  padding: 6px; height: fit-content; box-shadow: var(--shadow);
}
.status-rail button {
  width: 100%; display: flex; justify-content: space-between; align-items: center;
  border: 0; background: transparent; border-radius: 8px; padding: 10px; color: var(--ink-2); font-size: 13px;
}
.status-rail button.on { background: var(--accent-soft); color: var(--accent); font-weight: 650; }
.event-main { min-width: 0; display: flex; flex-direction: column; gap: 12px; }
.focus-block {
  background: #fff; border: 1px solid var(--line); border-radius: 12px;
  padding: 12px 14px 14px; box-shadow: var(--shadow);
}
.events-page .focus-block {
  flex-shrink: 0;
  padding: 8px 10px 10px;
}
.malware-summary {
  display: grid;
  grid-template-columns: repeat(3, minmax(148px, 200px)) minmax(220px, 1fr);
  gap: 10px;
  align-items: stretch;
  flex-shrink: 0;
  background: transparent;
  border: 0;
  box-shadow: none;
  padding: 0;
}
.mal-stat {
  appearance: none;
  text-align: left;
  font: inherit;
  cursor: pointer;
  background: #fff;
  border: 1px solid var(--line);
  border-radius: 12px;
  border-top: 3px solid #e2562c;
  padding: 12px 14px 14px;
  box-shadow: var(--shadow);
  min-width: 0;
  transition: border-color .12s, box-shadow .12s, transform .12s;
}
.mal-stat:hover {
  transform: translateY(-1px);
  border-color: #f0b6a0;
  box-shadow: 0 8px 18px rgba(226, 86, 44, .12);
}
.mal-stat.on {
  border-color: #e2562c;
  background: #fff7f3;
  box-shadow: 0 0 0 1px rgba(226, 86, 44, .18), var(--shadow);
}
.mal-stat.hot { border-top-color: #b42318; }
.mal-stat.hot.on {
  border-color: #b42318;
  background: #fff5f5;
}
.mal-stat span {
  display: block;
  font-size: 12px;
  color: #667085;
  font-weight: 650;
  line-height: 1.3;
  margin-bottom: 6px;
}
.mal-stat b {
  display: block;
  font-size: 28px;
  font-weight: 750;
  letter-spacing: -.04em;
  color: #101828;
  line-height: 1;
}
.mal-stat.hot b { color: #b42318; }
.mal-note {
  margin: 0;
  align-self: center;
  padding: 4px 8px 4px 4px;
  font-size: 12.5px;
  line-height: 1.55;
  color: #667085;
}
@media (max-width: 1100px) {
  .malware-summary { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .mal-note { grid-column: 1 / -1; padding: 0 2px; }
}
.focus-title { font-size: 13px; font-weight: 650; margin-bottom: 10px; }
.events-page .focus-title { margin-bottom: 6px; font-size: 12px; }
.focus-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(168px, 1fr)); gap: 8px; }
.events-page .focus-grid {
  grid-template-columns: repeat(8, minmax(0, 1fr));
  gap: 6px;
}
.focus-card {
  display: flex; gap: 8px; align-items: center; text-align: left;
  border: 1px solid var(--line); background: #fafbfd; border-radius: 10px; padding: 10px;
}
.events-page .focus-card { padding: 6px 8px; gap: 6px; min-width: 0; }
.events-page .focus-card b { font-size: 11px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.events-page .focus-card em { font-size: 10px; }
.events-page .focus-ico { width: 24px; height: 24px; font-size: 11px; }
.focus-card:hover, .focus-card.on { border-color: #b7c9f0; background: var(--accent-soft); }
.focus-ico {
  width: 30px; height: 30px; border-radius: 8px; color: #fff;
  display: grid; place-items: center; font-size: 12px; font-weight: 700; flex-shrink: 0;
}
.focus-card b { display: block; font-size: 12px; }
.focus-card em { display: block; font-style: normal; color: var(--muted); font-size: 11px; margin-top: 2px; }
.split { display: grid; grid-template-columns: 200px 1fr; gap: 12px; min-height: 400px; }
.events-page .split { gap: 8px; }
.term-pane { background: #fff; border: 1px solid var(--line); border-radius: 12px; overflow: auto; box-shadow: var(--shadow); }
.events-page .term-pane { min-height: 0; overflow: auto; }
.term-hd { padding: 12px; font-size: 13px; }
.term-all, .term-row {
  width: calc(100% - 16px); margin: 0 8px 4px; text-align: left;
  border: 0; background: transparent; border-radius: 8px; padding: 9px;
  display: flex; gap: 8px; align-items: center; color: var(--ink-2); font-size: 13px;
}
.term-all.on, .term-row.on { background: var(--accent-soft); color: var(--accent); font-weight: 650; }
.table-pane { min-width: 0; display: flex; flex-direction: column; }
.sev { font-weight: 700; font-size: 12px; }
.sev[data-s=high], .sev[data-s=critical] { color: var(--danger); }
.sev[data-s=medium] { color: var(--warn); }
.sev[data-s=low], .sev[data-s=info] { color: #2b6de5; }

/* 告警详情 */
.alert-strip {
  display: flex; flex-wrap: wrap; gap: 14px 18px; align-items: center;
  background: #fff; border: 1px solid var(--line); border-radius: 10px;
  padding: 10px 16px; margin-bottom: 12px; font-size: 12px; color: var(--ink-2);
  box-shadow: var(--shadow);
}
.alert-strip b { color: var(--muted); font-weight: 500; margin-right: 4px; }
.sev-box {
  padding: 2px 8px; border-radius: 4px; font-weight: 700; font-size: 12px;
  background: #eff6ff; color: #1d4ed8;
}
.sev-box[data-s=high], .sev-box[data-s=critical] { background: #fef2f2; color: var(--danger); }
.sev-box[data-s=medium] { background: #fffbeb; color: #b45309; }

.detail-toolbar {
  display: flex; justify-content: space-between; align-items: center;
  gap: 12px; margin-bottom: 12px; flex-wrap: wrap;
}
.tabs-line { display: flex; gap: 4px; border-bottom: 1px solid var(--line); }
.tab-line {
  border: 0; background: none; padding: 8px 14px; color: var(--muted);
  font-size: 13px; font-weight: 550; border-bottom: 2px solid transparent; margin-bottom: -1px;
}
.tab-line.on { color: var(--accent); border-bottom-color: var(--accent); }
.toolbar-actions { display: flex; gap: 8px; flex-wrap: wrap; }

.alert-card {
  display: grid; grid-template-columns: 1fr auto; gap: 20px;
  background: #fff; border: 1px solid var(--line); border-radius: 12px;
  padding: 18px 20px; margin-bottom: 14px; box-shadow: var(--shadow);
}
.alert-card h2 { margin: 8px 0 6px; font-size: 18px; font-weight: 700; }
.alert-desc { margin: 0; color: var(--ink-2); font-size: 13px; line-height: 1.6; max-width: 860px; }
.cause { margin-top: 12px; }
.cause label { display: block; font-size: 12px; color: var(--muted); margin-bottom: 4px; }
.cause code {
  display: block; padding: 8px 10px; background: #f7f9fc; border-radius: 6px;
  font-size: 12px; word-break: break-all; color: var(--ink);
}
.meta-row { display: flex; flex-wrap: wrap; gap: 14px; margin-top: 12px; font-size: 12px; color: var(--muted); }
.alert-card-side { display: flex; flex-direction: column; gap: 8px; justify-content: center; }

.evidence-grid {
  display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
  gap: 10px; margin-bottom: 16px;
}
.ev-item {
  background: #f7f9fc; border-radius: 8px; padding: 10px 12px;
}
.ev-item label { display: block; font-size: 11px; color: var(--muted); margin-bottom: 4px; }
.ev-item div { font-size: 13px; word-break: break-all; font-weight: 500; }
.raw-detail {
  background: #f7f9fc; padding: 12px; border-radius: 8px;
  font-size: 12px; white-space: pre-wrap; overflow: auto; max-height: 200px;
}

.proc-chain {
  display: flex; align-items: center; gap: 12px; flex-wrap: wrap;
  padding: 16px; background: #fafbfd; border-radius: 10px; border: 1px dashed var(--line);
}
.node {
  display: flex; gap: 10px; align-items: center;
  background: #fff; border: 1px solid var(--line); border-radius: 10px; padding: 10px 14px; min-width: 160px;
}
.node.hot { border-color: #fca5a5; background: #fff7f7; }
.node-ico {
  width: 36px; height: 36px; border-radius: 8px; background: #eef2ff; color: #3730a3;
  display: grid; place-items: center; font-size: 11px; font-weight: 700; flex-shrink: 0;
}
.node b { display: block; font-size: 13px; }
.node small {
  display: block; color: var(--muted); font-size: 11px; max-width: 260px;
  white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
}
.arrow { display: flex; flex-direction: column; align-items: center; gap: 4px; color: var(--danger); font-size: 11px; }
.arrow i { width: 64px; height: 2px; background: currentColor; position: relative; }
.arrow i::after {
  content: ''; position: absolute; right: -1px; top: -4px;
  border: 5px solid transparent; border-left-color: currentColor;
}

.snap-grid {
  display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 12px;
}
.snap-card {
  text-align: left; border: 1px solid var(--line); background: #fff;
  border-radius: 12px; padding: 16px; box-shadow: var(--shadow);
}
.snap-card:hover { border-color: #b7c9f0; }
.snap-top { display: flex; align-items: center; gap: 8px; margin-bottom: 8px; }
.snap-top b { flex: 1; font-size: 14px; }
.snap-card p { margin: 0; color: var(--muted); font-size: 12px; }
.snap-act { margin-top: 10px !important; color: var(--accent) !important; font-weight: 600; }

.host-alerts {
  background: #fff7f7; border: 1px solid #fecaca; border-radius: 10px;
  padding: 8px; margin-bottom: 12px;
}
.ha-hd { font-size: 12px; font-weight: 650; color: #991b1b; padding: 4px 8px 8px; }
.ha-row {
  width: 100%; display: flex; align-items: center; gap: 10px; text-align: left;
  border: 0; background: #fff; border-radius: 8px; padding: 8px 10px; margin-bottom: 4px;
}
.ha-row .strong { flex: 1; font-size: 13px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ha-row small { flex-shrink: 0; color: var(--muted); font-size: 11px; }
.host-risk {
  background: #fff; border: 1px solid var(--line); border-radius: 10px;
  padding: 10px 12px; box-shadow: var(--shadow); flex-shrink: 0;
}
.hr-hd {
  display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 8px;
}
.hr-hd b { font-size: 13px; font-weight: 700; }
.hr-hd small { margin-left: 8px; color: var(--muted); font-size: 12px; }
.hr-acts { display: flex; gap: 10px; flex-wrap: wrap; }
.hr-empty { padding: 10px 4px; color: var(--muted); font-size: 12px; line-height: 1.5; }
.hr-list { display: flex; flex-direction: column; gap: 4px; max-height: 220px; overflow: auto; }
.hr-row {
  width: 100%; display: grid; grid-template-columns: auto auto minmax(0, 1fr) auto;
  align-items: center; gap: 8px; text-align: left;
  border: 1px solid #eef2f7; background: #fafbfd; border-radius: 8px; padding: 7px 10px;
}
.hr-row:hover { border-color: #c9d4e3; background: #fff; }
.hr-row b { font-size: 12.5px; font-weight: 650; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.hr-row small { color: var(--muted); font-size: 11px; white-space: nowrap; }
.hr-kind {
  display: inline-flex; padding: 2px 7px; border-radius: 6px; font-size: 11px; font-weight: 700;
  background: #eef2ff; color: #3730a3; white-space: nowrap;
}
.hr-kind[data-k="threat"] { background: #fee2e2; color: #b91c1c; }

.host-back { margin-top: 4px; flex-shrink: 0; }
.host-more { position: relative; }
.host-more-menu {
  position: absolute;
  right: 0;
  top: calc(100% + 6px);
  z-index: 40;
  min-width: 220px;
  padding: 8px;
  border: 1px solid var(--line);
  border-radius: 10px;
  background: #fff;
  box-shadow: var(--shadow);
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.host-more-tags {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 6px 8px 10px;
  border-bottom: 1px solid var(--line);
  margin-bottom: 4px;
  font-size: 11px;
  color: var(--muted);
}
.host-more-tags .field { width: 100%; box-sizing: border-box; }
.host-more-item {
  border: 0;
  background: transparent;
  text-align: left;
  padding: 8px 10px;
  border-radius: 8px;
  font-size: 13px;
  cursor: pointer;
  color: var(--ink);
}
.host-more-item:hover { background: #f4f7fb; }
.host-more-item.danger { color: var(--danger); }
.host-more-item:disabled { opacity: 0.45; cursor: not-allowed; }
.host-remote-wrap {
  flex: 1 1 auto; min-height: 0; overflow: auto;
  padding: 18px 20px 24px; box-shadow: var(--shadow);
  background: linear-gradient(180deg, #f8fafc 0%, #fff 120px);
}
.host-remote-hero {
  display: flex; justify-content: space-between; align-items: flex-start; gap: 20px;
  margin-bottom: 18px; padding: 16px 18px; border-radius: 14px;
  border: 1px solid var(--line); background: #fff;
}
.host-remote-hero h2 { margin: 0 0 8px; font-size: 18px; font-weight: 750; letter-spacing: -0.02em; }
.host-remote-hero .hint { margin: 0; max-width: 680px; line-height: 1.55; font-size: 13px; }
.host-remote-steps {
  display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px;
}
.host-remote-steps span {
  font-size: 11px; font-weight: 650; padding: 4px 10px; border-radius: 999px;
  background: #f1f5f9; color: #475569;
}
.host-remote-hero-aside { display: flex; flex-direction: column; align-items: flex-end; gap: 8px; flex-shrink: 0; }
.sync-pill.lg { padding: 8px 14px; font-size: 13px; }
.hr-busy-pill {
  font-size: 11px; font-weight: 650; color: #b45309; background: #fffbeb; border: 1px solid #fde68a;
  padding: 4px 10px; border-radius: 999px;
}
.host-remote-banner {
  display: flex; justify-content: space-between; align-items: flex-start; gap: 16px;
  margin-bottom: 16px; padding-bottom: 14px; border-bottom: 1px dashed var(--line-2);
}
.host-remote-banner b { display: block; font-size: 15px; margin-bottom: 6px; }
.host-remote-banner .hint { margin: 0; max-width: 720px; line-height: 1.5; }
.host-remote-grid {
  display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px;
}
.host-remote-card {
  background: #fff; border: 1px solid var(--line); border-radius: 12px;
  padding: 14px 16px; min-width: 0;
}
.host-remote-card.wide { grid-column: 1 / -1; }
.host-remote-card h4 { margin: 0 0 10px; font-size: 13px; font-weight: 700; }
.hr-lq-table-wrap { max-height: 420px; overflow: auto; border: 1px solid var(--line); border-radius: 10px; margin-top: 10px; }
.hr-lq-table { font-size: 11px; }
.hr-lq-table td { max-width: 220px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.host-sensors-panel { display: none; }
.btn.sm.ghost {
  background: transparent;
  border-color: transparent;
  color: var(--muted);
  padding-left: 6px;
  padding-right: 6px;
}
.btn.sm.ghost:hover { color: var(--ink); background: #f4f7fb; }
.host-remote-links, .host-remote-btns { display: flex; flex-wrap: wrap; gap: 8px; }
.hr-field { display: flex; flex-direction: column; gap: 4px; margin-bottom: 10px; }
.hr-field span { font-size: 11px; color: var(--muted); font-weight: 650; }
.hr-field .field { width: 100%; box-sizing: border-box; }
.host-remote-cmd-hd { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 10px; }
.host-remote-cmd-hd h4 { margin: 0; }
.host-remote-cmd-table { width: 100%; font-size: 12px; }
.host-remote-cmd-table th, .host-remote-cmd-table td { padding: 8px 10px; text-align: left; vertical-align: top; }
.btn.block { display: block; width: 100%; margin-bottom: 10px; }
.host-remote-subnav {
  display: grid; grid-template-columns: repeat(auto-fill, minmax(140px, 1fr)); gap: 10px; margin-bottom: 18px;
}
.hr-tab {
  display: flex; flex-direction: column; align-items: flex-start; gap: 2px;
  text-align: left; padding: 10px 12px; border-radius: 12px; border: 1px solid var(--line);
  background: #fff; cursor: pointer; transition: border-color 0.15s, box-shadow 0.15s;
}
.hr-tab:hover { border-color: #cbd5e1; background: #f8fafc; }
.hr-tab.on {
  border-color: #c81626; background: #fff5f5; box-shadow: 0 0 0 1px rgba(200, 22, 38, 0.12);
}
.hr-tab-label { font-size: 13px; font-weight: 700; color: var(--ink); }
.hr-tab-hint { font-size: 10px; color: var(--muted); line-height: 1.3; }
.host-remote-panel { margin-bottom: 16px; }
.hr-shell-panel { max-width: none; }
.hr-shell-layout {
  display: grid; grid-template-columns: minmax(0, 1fr) 200px; gap: 14px; align-items: start;
}
.hr-shell-aside {
  background: #fff; border: 1px solid var(--line); border-radius: 12px; padding: 12px 14px;
}
.hr-shell-aside h4 { margin: 0 0 6px; font-size: 13px; }
.hr-shell-quick { margin-bottom: 6px; text-align: left; font-family: ui-monospace, Consolas, monospace; font-size: 11px; }
.hr-fs-explorer {
  display: grid; grid-template-columns: 240px minmax(0, 1fr); gap: 12px; min-height: 320px;
}
.hr-fs-tree, .hr-fs-main {
  border: 1px solid var(--line); border-radius: 12px; background: #fff; min-height: 280px;
}
.hr-fs-tree { overflow: auto; max-height: 520px; padding-bottom: 8px; }
.hr-fs-tree-hd, .hr-fs-crumb {
  margin: 0; padding: 10px 12px; font-size: 12px; font-weight: 700; color: var(--ink-2);
  border-bottom: 1px solid var(--line); position: sticky; top: 0; background: #fff;
}
.hr-fs-crumb { font-weight: 550; }
.hr-fs-tree-ul { list-style: none; margin: 6px 0 0; padding: 0; }
.hr-fs-node {
  width: 100%; display: flex; align-items: center; gap: 6px; text-align: left;
  border: 0; background: transparent; padding: 5px 8px; cursor: pointer; font-size: 12px;
}
.hr-fs-node:hover { background: #f4f7fb; }
.hr-fs-node.on { background: #fff5f5; color: #9f1239; }
.hr-fs-caret { width: 12px; font-size: 9px; color: var(--muted); flex-shrink: 0; }
.hr-fs-node-name { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.hr-fs-node em { font-style: normal; font-size: 10px; color: var(--muted); flex-shrink: 0; }
.hr-fs-main { padding: 0 0 10px; overflow: auto; max-height: 520px; }
.hr-fs-drives {
  display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 12px;
}
.hr-fs-drives-label { font-size: 11px; font-weight: 700; color: var(--muted); margin-right: 4px; }
.hr-fs-drive {
  display: flex; flex-direction: column; align-items: flex-start; gap: 2px;
  min-width: 56px; padding: 8px 12px; border-radius: 10px; border: 1px solid var(--line);
  background: #fff; cursor: pointer; font-size: 12px;
}
.hr-fs-drive.on { border-color: #c81626; background: #fff5f5; }
.hr-fs-drive strong { font-size: 15px; }
.hr-fs-drive em { font-style: normal; font-size: 10px; color: var(--muted); }
.hr-fs-row { cursor: pointer; }
.hr-fs-icon { margin-right: 6px; opacity: 0.85; }
.hr-fs-preview-ph { align-self: center; }
.hr-reg-shortcuts { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }
.hr-reg-chip {
  border: 1px solid var(--line); background: #f8fafc; border-radius: 999px;
  padding: 4px 12px; font-size: 11px; font-weight: 650; cursor: pointer;
}
.hr-reg-chip:hover { background: #eef2f7; }
.hr-reg-crumb { margin: 0 0 12px; font-size: 12px; color: var(--ink-2); word-break: break-all; }
.hr-reg-body { display: flex; flex-direction: column; gap: 16px; }
.hr-reg-section h4 { margin: 0 0 8px; font-size: 13px; }
.hr-reg-subkey-list { display: flex; flex-wrap: wrap; gap: 6px; }
.hr-reg-subkey {
  border: 1px dashed #cbd5e1; background: #fff; border-radius: 8px; padding: 6px 10px;
  font-size: 12px; font-family: ui-monospace, Consolas, monospace; cursor: pointer;
}
.hr-reg-subkey:hover { border-color: #c81626; background: #fff5f5; }
.hr-reg-dl { display: grid; gap: 8px; margin: 0; font-size: 12px; }
.hr-reg-dl dt { font-weight: 650; color: var(--muted); font-size: 11px; }
.hr-reg-data { word-break: break-all; max-width: 100%; }
.hr-reg-val-table .hr-reg-data { max-width: 480px; }
.hr-shell-card {
  border: 1px solid #1e293b; border-radius: 14px; overflow: hidden;
  box-shadow: 0 12px 40px rgba(15, 23, 42, 0.12);
}
.hr-shell-hd {
  display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px;
  padding: 10px 14px; background: #1e293b; color: #e2e8f0; font-size: 12px;
}
.hr-shell-status { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.hr-shell-led {
  width: 8px; height: 8px; border-radius: 50%; background: #64748b; flex-shrink: 0;
}
.hr-shell-led.live { background: #22c55e; box-shadow: 0 0 8px #22c55e; }
.hr-shell-led.connecting { background: #fbbf24; animation: hr-pulse 1s infinite; }
.hr-shell-led.error { background: #ef4444; }
.hr-shell-led.idle { background: #64748b; }
@keyframes hr-pulse { 50% { opacity: 0.45; } }
.hr-shell-sid { font-size: 10px; opacity: 0.75; padding: 2px 6px; background: rgba(0,0,0,0.25); border-radius: 4px; }
.hr-shell-actions { display: flex; gap: 8px; }
.hr-shell-body {
  min-height: 280px; max-height: 420px; overflow: auto; padding: 14px 16px;
  background: #0b1120; font-family: ui-monospace, Consolas, monospace; font-size: 12px; line-height: 1.5;
}
.hr-shell-empty { color: #94a3b8; text-align: center; padding: 48px 16px; }
.hr-shell-empty p { margin: 0 0 8px; }
.hr-shell-line { white-space: pre-wrap; word-break: break-word; margin-bottom: 4px; }
.hr-shell-line.sys { color: #94a3b8; font-style: italic; }
.hr-shell-line.in { color: #fde68a; }
.hr-shell-line.in::before { content: '> '; color: #64748b; }
.hr-shell-line.out { color: #86efac; }
.hr-shell-line.err { color: #fca5a5; }
.hr-shell-inputbar {
  display: flex; align-items: center; gap: 8px; padding: 10px 12px;
  background: #1e293b; border-top: 1px solid #334155;
}
.hr-shell-prompt { color: #86efac; font-family: ui-monospace, Consolas, monospace; font-weight: 700; }
.hr-shell-input { background: #0f172a !important; color: #e2e8f0 !important; border-color: #334155 !important; }
.hr-shell-foot { margin-top: 10px; }
.hr-shell-banner {
  margin: 0; padding: 8px 14px; font-size: 12px; border-bottom: 1px solid #334155;
}
.hr-shell-banner.ok { background: #14532d; color: #bbf7d0; }
.hr-shell-banner.err { background: #7f1d1d; color: #fecaca; }
.hr-shell-banner.warn { background: #78350f; color: #fde68a; }
.hr-shell-banner.info { background: #1e3a5f; color: #bae6fd; }
.host-remote-toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 10px; }
.host-remote-toolbar .grow { flex: 1; min-width: 200px; }
.host-remote-split { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; min-height: 120px; }
.host-remote-pre {
  margin: 0; padding: 12px; background: #0f172a; color: #e2e8f0; border-radius: 10px;
  font-size: 12px; line-height: 1.45; max-height: 360px; overflow: auto; white-space: pre-wrap; word-break: break-all;
}
.host-remote-cmd-in { width: 100%; box-sizing: border-box; margin-bottom: 8px; }
.host-remote-cmd-log { margin-top: 12px; font-size: 12px; }
.host-remote-log-line { padding: 4px 0; border-bottom: 1px dashed var(--line-2); }
.host-remote-log-line em { color: var(--muted); font-style: normal; margin-right: 8px; }
@media (max-width: 960px) {
  .host-remote-grid { grid-template-columns: 1fr; }
  .host-remote-split { grid-template-columns: 1fr; }
  .hr-fs-explorer { grid-template-columns: 1fr; }
  .hr-shell-layout { grid-template-columns: 1fr; }
}
.settings-rules-table {
  overflow: auto;
}
.settings-rules-table table { width: 100%; }
.settings-rules-table thead th {
  position: sticky; top: 0; background: #fafbfd; z-index: 1;
}
.settings-extra { display: none; }
.ov-empty { padding: 28px 16px; text-align: center; }
.ov-empty .hint { margin: 6px 0 12px; }
.ss-list { padding: 0 12px 10px; display: flex; flex-direction: column; gap: 6px; }
.ss-list h4 { margin: 4px 0 6px; font-size: 12px; color: var(--muted); }
.ss-row {
  display: grid; grid-template-columns: auto 1fr; gap: 2px 10px; text-align: left;
  border: 1px solid var(--line); background: #fff; border-radius: 8px; padding: 8px 10px;
}
.ss-row b { font-size: 13px; grid-column: 2; }
.ss-row small { grid-column: 2; color: var(--muted); font-size: 11px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ss-row .sev { grid-row: 1 / span 2; align-self: center; }
.ss-acts { display: flex; gap: 8px; padding: 10px 14px 14px; border-top: 1px solid var(--line); margin-top: auto; }
.sd-dl.compact-gap { padding-top: 0; }
.hunt-grid {
  display: grid; grid-template-columns: repeat(auto-fill, minmax(180px, 1fr)); gap: 12px;
}
.hunt-card {
  text-align: left; border: 1px solid var(--line); background: #fff; border-radius: 12px;
  padding: 18px 16px; box-shadow: var(--shadow);
}
.hunt-card b { display: block; font-size: 15px; margin-bottom: 6px; }
.hunt-card span { color: var(--accent); font-size: 12px; font-weight: 600; }
.events-page .table-pane {
  min-height: 0; height: 100%;
  display: flex; flex-direction: column; min-width: 0;
  overflow: hidden;
}
.events-page .table-pane .panel-hd { flex-shrink: 0; }
.events-page .table-pane .table-scroll { flex: 1 1 auto; min-height: 0; overflow: auto; }
.events-page .table-pane .list-pager {
  flex: 0 0 auto; flex-shrink: 0;
  position: relative; z-index: 3;
  border-top: 1px solid #dbe3f0;
  box-shadow: 0 -4px 12px rgba(15, 23, 42, .04);
}
.events-page .row-click.on td,
.behaviors-page .row-click.on td,
.attck-page .row-click.on td { background: #eef4ff; }
.btn.sm.primary { background: var(--accent); border-color: var(--accent); color: #fff; }

.ed-side {
  display: flex; flex-direction: column; min-width: 0; min-height: 0; overflow: hidden;
  border: 1px solid var(--line); border-radius: 12px; background: #f5f7fa; box-shadow: var(--shadow);
}
.ed-top {
  flex-shrink: 0; background: #fff; border-bottom: 1px solid #e8eef6; padding: 12px 14px 14px;
}
.ed-top-l {
  display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 12px;
}
.ed-top-l > b { font-size: 13px; font-weight: 700; color: var(--ink); }
.ed-nav { display: flex; align-items: center; gap: 10px; }
.ed-nav .btn-text:disabled { opacity: .35; cursor: not-allowed; }
.ed-x {
  width: 28px; height: 28px; border: 0; border-radius: 8px; background: #f1f5f9;
  font-size: 18px; line-height: 1; color: #667085; cursor: pointer;
}
.ed-x:hover { background: #e2e8f0; }
.ed-hero { display: flex; align-items: flex-start; gap: 12px; }
.ed-shield {
  width: 40px; height: 40px; border-radius: 50%; flex-shrink: 0;
  background: linear-gradient(145deg, #ef4444, #b91c1c); color: #fff;
  display: grid; place-items: center; font-weight: 800; font-size: 18px;
  box-shadow: 0 6px 14px rgba(185, 28, 28, .28);
}
.ed-hero-main { flex: 1; min-width: 0; display: flex; flex-direction: column; align-items: flex-start; gap: 8px; }
.ed-hero-main h2 {
  margin: 0; font-size: 15px; font-weight: 700; line-height: 1.4;
  word-break: break-word; max-width: 100%;
}
.ed-hero-meta { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; font-size: 12px; }
.ed-st[data-s="open"] { color: #c2410c; font-weight: 650; }
.ed-st[data-s="closed"] { color: #059669; font-weight: 650; }
.ed-st[data-s="ignored"] { color: #64748b; font-weight: 650; }
.ed-open { flex-shrink: 0; white-space: nowrap; }
.ed-scroll {
  flex: 1 1 auto; min-height: 0; overflow-x: hidden; overflow-y: auto;
  padding: 10px 12px 24px;
  display: flex; flex-direction: column; gap: 10px;
  -webkit-overflow-scrolling: touch;
}
.ed-card {
  background: #fff; border: 1px solid #e6ebf2; border-radius: 10px; overflow: hidden;
  flex-shrink: 0;
}
.ed-card-hd {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  padding: 10px 12px; cursor: pointer; user-select: none;
}
.ed-card-hd b {
  font-size: 13px; font-weight: 700; color: var(--ink);
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0;
}
.ed-card-hd i {
  font-style: normal; width: 22px; height: 22px; border-radius: 6px; border: 1px solid #e2e8f0;
  display: grid; place-items: center; font-size: 14px; color: #64748b; background: #f8fafc; flex-shrink: 0;
}
.ed-card-bd { padding: 0 12px 12px; }
.ed-dl { margin: 0; display: flex; flex-direction: column; gap: 0; }
.ed-dl > div {
  display: grid; grid-template-columns: 88px minmax(0, 1fr); gap: 6px 10px;
  padding: 6px 0; border-bottom: 1px solid #f1f5f9; font-size: 12.5px;
  align-items: start;
}
.ed-dl > div:last-child { border-bottom: 0; }
.ed-dl dt { color: #98a2b3; margin: 0; font-weight: 600; line-height: 1.45; }
.ed-dl dd {
  margin: 0; color: var(--ink); word-break: break-word; overflow-wrap: anywhere;
  line-height: 1.45; min-width: 0;
}
.ed-root { font-weight: 650; }
.ed-more {
  margin-top: 6px; border: 0; background: none; color: var(--accent);
  font-size: 12px; font-weight: 600; cursor: pointer; padding: 0;
}
.ed-host-grid {
  display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-bottom: 8px;
}
.ed-host-cell {
  background: #f7f9fc; border: 1px solid #e8eef6; border-radius: 8px; padding: 10px 12px;
  min-width: 0;
}
.ed-k { display: block; font-size: 11px; color: #98a2b3; font-weight: 650; margin-bottom: 6px; }
.ed-host-name {
  display: flex; align-items: center; gap: 8px; flex-wrap: wrap;
}
.ed-host-name b {
  font-size: 13px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 100%;
}
.ed-host-name em { font-style: normal; font-size: 11px; font-weight: 650; }
.ed-host-name em.on { color: #059669; }
.ed-host-name em.off { color: #94a3b8; }
.ed-host-sub {
  display: flex; flex-wrap: wrap; gap: 6px 10px; margin-top: 8px;
  font-size: 11px; color: #667085; font-variant-numeric: tabular-nums;
}
.ed-user b { display: block; font-size: 13px; color: #0f172a; word-break: break-all; }
.ed-user small { display: block; margin-top: 4px; font-size: 11px; color: #667085; word-break: break-all; }
.ed-kv {
  display: grid; grid-template-columns: 1fr 1fr; gap: 6px 10px;
}
.ed-kv > div {
  min-width: 0; background: #f8fafc; border: 1px solid #eef2f7; border-radius: 8px;
  padding: 8px 10px;
}
.ed-kv > div.span2 { grid-column: 1 / -1; }
.ed-kv span {
  display: block; font-size: 11px; color: #98a2b3; font-weight: 650; margin-bottom: 4px;
}
.ed-kv b {
  display: block; font-size: 12.5px; font-weight: 650; color: var(--ink);
  word-break: break-word; overflow-wrap: anywhere; line-height: 1.4;
}
.ed-attck-sum { margin: 0 0 10px; font-size: 13px; color: var(--ink-2); line-height: 1.5; }
.ed-attck-sum b { color: #b91c1c; }
.ed-attck-sum code {
  font-size: 12px; font-weight: 700; color: #b91c1c; background: #fff1f2; padding: 1px 6px; border-radius: 5px;
}
.ed-attck-grid {
  display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 6px;
}
.ed-attck-cell {
  border: 1px solid #e8eef6; background: #fafbfd; border-radius: 8px; padding: 8px;
  display: flex; flex-direction: column; gap: 2px; min-width: 0;
}
.ed-attck-cell em { font-style: normal; font-size: 10px; color: #98a2b3; font-weight: 700; }
.ed-attck-cell b {
  font-size: 12px; font-weight: 650; color: #667085;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.ed-attck-cell span { font-size: 11px; color: #c0c8d4; }
.ed-attck-cell.hit {
  border-color: rgba(225,29,46,.35); background: #fff5f5;
}
.ed-attck-cell.hit b { color: #7a2a30; }
.ed-attck-cell.hit span { color: #b91c1c; font-weight: 700; }
.ed-dl-extra { margin-top: 8px; border-top: 1px dashed #e2e8f0; padding-top: 4px; }
.ed-tabs {
  display: flex; gap: 2px; border-bottom: 1px solid #e8eef6; margin-bottom: 10px;
}
.ed-tabs button {
  border: 0; background: none; padding: 8px 12px; font-size: 13px; font-weight: 650;
  color: #667085; border-bottom: 2px solid transparent; margin-bottom: -1px; cursor: pointer;
}
.ed-tabs button.on { color: #b91c1c; border-bottom-color: #e11d2e; }
.ed-beh {
  display: flex; flex-direction: column; gap: 6px;
  max-height: 200px; overflow: auto; min-height: 0;
}
.ed-beh-row {
  display: grid; grid-template-columns: auto minmax(0, 1fr); gap: 8px; align-items: start;
  padding: 8px 10px; background: #f8fafc; border-radius: 8px;
}
.ed-beh-main { min-width: 0; }
.ed-beh-main b {
  display: block; font-size: 12.5px; font-weight: 650;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.ed-beh-main small {
  display: block; font-size: 11px; color: var(--muted); margin-top: 2px;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.ed-beh-main em {
  display: block; font-style: normal; font-size: 11px; color: #98a2b3; margin-top: 4px;
}
.ed-file-ico {
  width: 22px; height: 22px; border-radius: 6px; background: #fee2e2; color: #b91c1c;
  display: grid; place-items: center; font-size: 11px; font-weight: 700;
}
.ed-acts { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }

.behaviors-page { overflow: hidden; display: flex; flex-direction: column; min-height: 0; gap: 10px; }
.bh-top {
  display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-shrink: 0;
  background: #fff; border: 1px solid rgba(15,23,42,.06); border-radius: 12px; padding: 12px 16px;
}
.bh-top h1 { margin: 0; font-size: 20px; font-weight: 700; }
.bh-top-r { display: flex; align-items: center; gap: 10px; }
.bh-filters {
  display: flex; flex-wrap: wrap; gap: 8px; align-items: center; flex-shrink: 0; padding: 10px 12px;
}
.bh-filters .grow { flex: 1 1 180px; min-width: 140px; }
.bh-stats {
  display: grid; grid-template-columns: minmax(220px, .85fr) minmax(0, 1.4fr) minmax(240px, 1fr);
  gap: 10px; flex-shrink: 0;
}
.bh-stats > .panel { min-height: 0; display: flex; flex-direction: column; overflow: hidden; }
.bh-stats > .panel.bh-stage { overflow: visible; }
.bh-sev-body { padding: 8px 14px 14px; display: flex; flex-direction: column; gap: 14px; }
.bh-sev-row { display: flex; gap: 10px; align-items: flex-start; }
.bh-ico {
  width: 32px; height: 32px; border-radius: 50%; display: grid; place-items: center;
  font-size: 12px; font-weight: 700; color: #fff; flex-shrink: 0;
}
.bh-ico.threat { background: #e11d2e; }
.bh-ico.risk { background: #f79009; }
.bh-sev-main { flex: 1; min-width: 0; }
.bh-sev-main b { display: block; font-size: 13px; margin-bottom: 6px; }
.bh-sev-main em { font-style: normal; color: #b91c1c; margin-left: 6px; }
.bh-sev-main small { color: var(--muted); font-size: 11px; }
.bh-bar {
  height: 8px; border-radius: 4px; background: #eef1f6; overflow: hidden; margin-bottom: 4px;
}
.bh-bar > i, .bh-bar i { display: block; height: 100%; border-radius: 4px; background: #98a2b3; }
.bh-bar > i.threat, .bh-bar i.threat { background: #e11d2e; }
.bh-bar > i.risk, .bh-bar i.risk { background: #f79009; }
.bh-wave {
  position: relative; height: 148px; margin: 4px 18px 8px; overflow: visible;
}
.bh-wave-svg {
  position: absolute; inset: 0; width: 100%; height: 100%; overflow: visible;
}
.bh-wave-path { filter: drop-shadow(0 2px 4px rgba(225, 29, 46, .12)); }
.bh-wave-node {
  position: absolute; z-index: 2; width: 36px; height: 36px; border-radius: 50%;
  transform: translate(-50%, -50%); border: 3px solid #fff;
  background: linear-gradient(145deg, #cbd5e1, #94a3b8); color: #fff;
  display: grid; place-items: center;
  cursor: pointer; box-shadow: 0 4px 12px rgba(185, 28, 28, .22);
  padding: 0;
}
.bh-wave-node .bh-ico-svg {
  width: 16px; height: 16px; display: block; pointer-events: none;
}
.bh-wave-node.dim {
  background: linear-gradient(145deg, #dbe3ee, #94a3b8) !important;
  box-shadow: 0 2px 6px rgba(100, 116, 139, .2);
  opacity: .85;
}
.bh-wave-node.hit:not(.dim) {
  box-shadow: 0 4px 12px rgba(185, 28, 28, .28);
}
.bh-wave-node.on {
  outline: 3px solid rgba(225, 29, 46, .35); outline-offset: 2px;
}
.bh-wave-legend {
  display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 6px 12px;
  padding: 4px 14px 14px;
}
.bh-leg {
  display: flex; align-items: center; gap: 6px; min-width: 0;
  border: 0; background: transparent; padding: 4px 2px; cursor: pointer; text-align: left;
  border-radius: 6px;
}
.bh-leg:hover { background: #f8fafc; }
.bh-leg.on { background: #fff1f2; }
.bh-leg i {
  width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0;
}
.bh-leg span {
  flex: 1; min-width: 0; font-size: 12px; color: #475569; font-weight: 550;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.bh-leg b {
  font-size: 13px; font-weight: 700; color: #98a2b3; font-variant-numeric: tabular-nums;
}
.bh-leg.hit b { color: #b91c1c; }
.bh-leg.hit span { color: #7a2a30; }
.bh-top-list { padding: 4px 12px 12px; overflow: auto; flex: 1; min-height: 0; }
.bh-top-row {
  display: grid; grid-template-columns: 22px 1fr auto; gap: 8px; align-items: center;
  width: 100%; border: 0; background: transparent; padding: 7px 4px; border-radius: 8px;
  text-align: left; cursor: pointer;
}
.bh-top-row:hover { background: #f8fafc; }
.bh-top-row > em {
  font-style: normal; width: 20px; height: 20px; border-radius: 6px; background: #f2f4f7;
  display: grid; place-items: center; font-size: 11px; font-weight: 700; color: #667085;
}
.bh-top-row:nth-child(-n+3) > em { background: #fff1f0; color: #c2410c; }
.bh-top-main { min-width: 0; }
.bh-top-main b {
  display: block; font-size: 12px; font-weight: 650; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.bh-top-main .bh-bar { margin: 4px 0 0; }
.bh-top-row strong { font-size: 13px; font-weight: 700; }
.bh-bottom {
  flex: 1; min-height: 0; display: grid; grid-template-columns: 220px minmax(0, 1fr); gap: 10px;
}
.bh-hosts, .bh-list { min-height: 0; display: flex; flex-direction: column; overflow: hidden; }
.bh-host-scroll { flex: 1; min-height: 0; overflow: auto; padding-bottom: 8px; }
.bh-list .table-scroll { flex: 1; min-height: 0; overflow: auto; }
.bh-list .list-pager { flex-shrink: 0; }
.evt-expand-row > td { padding: 0 !important; background: #f7f9fc; }
.evt-inline {
  padding: 12px 14px; background: linear-gradient(180deg, #f4f7fb 0%, #fafbfd 100%);
  border-top: 1px solid #e2e8f0;
}
.evt-inline .ep-hd { display: flex; justify-content: space-between; gap: 10px; margin-bottom: 10px; flex-wrap: wrap; }
.evt-inline .ep-title { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.evt-inline .ep-title b { font-size: 13px; }
.evt-inline .ep-acts { display: flex; gap: 6px; flex-wrap: wrap; }
.evt-inline .ep-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
.evt-inline .ep-col h4 { margin: 0 0 8px; font-size: 12px; color: var(--muted); }
@media (max-width: 1200px) {
  .bh-stats { grid-template-columns: 1fr; max-height: none; }
  .bh-bottom { grid-template-columns: 1fr; }
  .ed-host-grid { grid-template-columns: 1fr; }
}
@media (max-width: 1100px) {
  .events-page .split.has-detail { grid-template-columns: 1fr; }
  .ed-side { max-height: min(56vh, 520px); }
}
.snap-detail {
  display: flex; flex-direction: column; min-height: 0; height: 100%; overflow: hidden;
}
.sd-hd {
  display: flex; justify-content: space-between; align-items: flex-start; gap: 10px;
  padding: 14px 16px; border-bottom: 1px solid var(--line);
}
.sd-hd b { display: block; font-size: 14px; word-break: break-word; }
.sd-hd small { color: var(--muted); font-size: 11px; }
.icon-x {
  width: 28px; height: 28px; border: 0; background: #f3f5f9; border-radius: 8px;
  font-size: 18px; color: var(--muted); line-height: 1; flex-shrink: 0;
}
.sd-dl {
  margin: 0; padding: 12px 16px; overflow: auto; flex: 1;
  display: flex; flex-direction: column; gap: 10px;
}
.sd-dl > div {
  display: grid; grid-template-columns: 100px 1fr; gap: 10px;
  padding-bottom: 8px; border-bottom: 1px solid var(--line-2); font-size: 12px;
}
.sd-dl dt { color: var(--muted); margin: 0; }
.sd-dl dd { margin: 0; word-break: break-all; font-weight: 500; color: var(--ink); white-space: pre-wrap; }
.sd-actions { padding: 10px 12px 14px; border-top: 1px solid var(--line); }
.sd-actions h4 { margin: 0 0 8px; font-size: 12px; }


.deploy-grid { display: grid; grid-template-columns: 1.1fr .9fr; gap: 14px; }
.deploy-feedback { margin: 0 0 12px; padding: 10px 14px; border-radius: 8px; background: var(--panel-2, #e9f5f8); color: var(--ink-2); }
.linux-download-grid { margin: 14px 0; display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 180px), 1fr)); gap: 10px; }
.linux-download-grid .btn { min-height: 44px; white-space: normal; }
.linux-package ol { overflow-wrap: anywhere; }
.rel-box { margin-top: 12px; padding: 10px 12px; border: 1px solid var(--line, #e3e6ea); border-radius: 8px; background: var(--bg-2, #f7f8fa); }
.rel-box.rel-stale, .rel-box.rel-unverified, .rel-box.rel-mismatch, .rel-box.rel-missing { border-color: #e0a030; }
.rel-hd { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.rel-line { margin-top: 6px; font-size: 12px; color: var(--ink-2); }
.rel-warn { margin-top: 6px; font-size: 12px; color: #b26a00; }
.health-chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px; }
.hchip { font-size: 12px; padding: 1px 8px; border-radius: 10px; background: #eef2f7; color: #4a5568; }
.hchip.warn { background: #fff3e0; color: #b26a00; }
.ent-link { cursor: pointer; color: #2563eb; }
.ent-link:hover { text-decoration: underline; }
.ent-ev { display: flex; gap: 8px; align-items: baseline; font-size: 12px; padding: 3px 0; border-bottom: 1px dashed #eef0f3; }
.ent-ev > span:last-child { flex: 1; min-width: 0; word-break: break-all; }
tr.row-warn td { background: #fff8ec; }
.rel-act { margin-top: 10px; display: flex; align-items: center; gap: 10px; }
.deploy-grid ol { margin: 8px 0 0; padding-left: 1.2em; color: var(--ink-2); line-height: 1.8; }
.deploy-grid p { color: var(--muted); margin: 8px 0 0; }

.btn.sm { padding: 5px 10px; font-size: 12px; }
.btn.sm.outline.danger {
  color: var(--danger);
  border-color: #e8b4b8;
  background: #fff;
}
.rules-toolbar {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  justify-content: flex-start;
  gap: 10px;
  padding: 0 14px 12px;
  width: 100%;
  box-sizing: border-box;
  text-align: left;
}
.rules-filter-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: flex-start;
  gap: 10px;
  width: 100%;
  margin: 0;
}
.rules-toolbar-label {
  flex: 0 0 auto;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.04em;
  color: #64748b;
  text-transform: uppercase;
}
.rules-filter-chips {
  flex: 0 1 auto;
  display: flex;
  flex-wrap: wrap;
  justify-content: flex-start;
  align-items: center;
  margin: 0;
  padding: 0;
  gap: 6px;
}
.rules-filter-chips .chip-btn small {
  margin-left: 4px;
  font-weight: 700;
  opacity: 0.75;
}
.rules-bulk-fold {
  width: 100%;
  align-self: stretch;
  margin: 0;
  text-align: left;
}
.rules-bulk-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: stretch;
  justify-content: flex-start;
  width: 100%;
  margin: 0;
}
.rules-bulk-card {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px 12px;
  padding: 8px 12px;
  border: 1px solid #e2e8f0;
  border-radius: 10px;
  background: #f8fafc;
  min-height: 42px;
}
.rules-bulk-card.elastic {
  background: #f8fbff;
  border-color: #dbeafe;
}
.rules-bulk-card-hd {
  font-size: 12px;
  font-weight: 700;
  color: #334155;
  white-space: nowrap;
}
.rules-bulk-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px 14px;
}
.rules-bulk-pair {
  display: inline-flex;
  align-items: center;
  gap: 0;
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  overflow: hidden;
  background: #fff;
}
.rules-bulk-pair em {
  font-style: normal;
  font-size: 11px;
  font-weight: 650;
  color: #64748b;
  padding: 0 8px;
  border-right: 1px solid #eef2f7;
  white-space: nowrap;
}
.rbb {
  border: 0;
  background: transparent;
  padding: 5px 11px;
  font-size: 12px;
  font-weight: 650;
  cursor: pointer;
  color: #334155;
  line-height: 1.2;
}
.rbb + .rbb { border-left: 1px solid #eef2f7; }
.rbb.on:hover:not(:disabled) { background: #ecfdf5; color: #047857; }
.rbb.off { color: #b42318; }
.rbb.off:hover:not(:disabled) { background: #fef2f2; }
.rbb:disabled { opacity: 0.45; cursor: not-allowed; }
.rules-bulk-hint { margin: 0; }
.chip {
  display: inline-flex; align-items: center; border: 1px solid var(--line);
  background: #fff; border-radius: 999px; padding: 5px 12px; color: var(--muted); font-size: 12px;
}
.mono { font-variant-numeric: tabular-nums; font-family: ui-monospace, Consolas, monospace; font-size: 12px; }
.muted { color: var(--muted); }
.tools { display: flex; gap: 8px; }

.op-group { display: inline-flex; gap: 6px; align-items: center; }
.op-ico {
  width: 30px; height: 30px; border-radius: 8px; border: 1px solid var(--line);
  background: #fff; color: var(--ink-2); display: inline-grid; place-items: center;
  font-size: 12px; font-weight: 650; transition: .15s;
}
.op-ico:hover { border-color: #c5d0e0; background: #f7f9fc; color: var(--ink); }
.op-ico.primary {
  border-color: #fecaca; background: #fff5f5; color: #dc2626;
}
.op-ico.primary:hover { background: #fee2e2; border-color: #fca5a5; }
.events-page .table-pane {
  border: 1px solid var(--line); border-radius: 12px;
  box-shadow: var(--shadow);
}
.events-page .term-pane {
  border-radius: 12px;
}
.events-page .focus-block {
  background: linear-gradient(180deg, #fff 0%, #fafbfd 100%);
}
.events-page .row-click:hover td { background: #f5f8ff; }
.events-page .tag {
  background: #eef2ff; color: #3730a3; border-radius: 6px; font-weight: 600;
}
.event-layout.single { display: block; }
.events-page .event-layout.single { display: flex; flex-direction: column; }
.event-layout.single .event-main { display: flex; flex-direction: column; gap: 12px; min-height: 0; }

.td-dl { margin: 0; display: flex; flex-direction: column; gap: 8px; }
.td-dl > div { display: grid; grid-template-columns: 88px 1fr; gap: 8px; font-size: 12px; }
.td-dl dt { color: var(--muted); margin: 0; }
.td-dl dd { margin: 0; word-break: break-all; color: var(--ink); font-weight: 500; }
.td-dl.compact > div { grid-template-columns: 72px 1fr; }
.intel { background: #f8fafc; border-radius: 8px; padding: 10px 12px; }
.intel-tip { margin: 0 0 8px; font-size: 12px; color: #1d4ed8; }
.virus-tag {
  display: inline-block; margin-bottom: 10px; padding: 4px 8px; border-radius: 4px;
  border: 1px solid #fecaca; background: #fff; color: #b91c1c; font-size: 12px; font-weight: 600;
  max-width: 100%; word-break: break-word;
}

/* 导航兜底页：未知 / 失效 page 不再白屏 */
.nav-fallback { display: flex; align-items: center; justify-content: center; min-height: 60vh; }
.nav-fallback-card { max-width: 460px; width: 100%; text-align: center; padding: 32px 28px; }
.nav-fallback-ico {
  display: inline-grid; place-items: center; width: 48px; height: 48px; margin-bottom: 12px;
  border-radius: 14px; background: #fef2f2; color: #dc2626; font-size: 24px;
}
.nav-fallback-card h2 { margin: 0 0 10px; font-size: 18px; }
.nav-fallback-card p { margin: 0 0 18px; }
.nav-fallback-ops { display: flex; gap: 10px; justify-content: center; flex-wrap: wrap; }

/* 威胁详情页 */
/* 详情页铺满一屏：头部按内容高度，下方左右两栏吃满剩余高度且等高，右侧面板栏内滚动 */
.threat-detail {
  max-width: none; padding-top: 16px;
  overflow: hidden;
}
.tv-crumb {
  display: flex; align-items: center; gap: 8px; margin-bottom: 12px;
  font-size: 13px; color: var(--muted);
}
.tv-crumb em { font-style: normal; color: var(--ink-2); }
.tv-head {
  display: flex; flex-direction: column; gap: 14px; align-items: stretch;
  background: #fff; border: 1px solid var(--line); border-radius: 12px;
  border-left: 4px solid #ef4444;
  padding: 16px 18px; margin-bottom: 12px; box-shadow: var(--shadow);
}
.tv-head-main { display: flex; gap: 12px; min-width: 0; align-items: flex-start; }
.tv-head-main > div { min-width: 0; flex: 1; }
.tv-warn {
  width: 40px; height: 40px; border-radius: 10px; flex-shrink: 0;
  background: #fef2f2; color: #dc2626; display: grid; place-items: center; font-size: 20px;
}
.tv-head h1 {
  margin: 0; font-size: 18px; font-weight: 700; line-height: 1.35;
  word-break: break-word;
}
.tv-meta {
  display: flex; flex-wrap: wrap; gap: 10px 14px; margin-top: 8px;
  font-size: 12px; color: var(--muted);
}
.tv-head-actions {
  display: flex; gap: 8px; flex-wrap: wrap; align-items: center;
  padding-top: 12px; border-top: 1px dashed var(--line);
}
.tv-act-group { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
.tv-act-label { font-size: 11px; font-weight: 700; color: var(--muted); letter-spacing: .05em; margin-right: 2px; }
/* 头部动作收敛：主按钮 + 原生 details 下拉，避免 10 个按钮同权重平铺 */
.tv-act-hint { margin-left: auto; font-size: 11px; color: var(--muted); }
.tv-resp-bar {
  display: flex; flex-direction: column; gap: 10px;
  margin-bottom: 14px; padding: 12px 14px;
  border: 1px solid var(--line); border-radius: 10px; background: var(--bg-elevated);
}
.tv-resp-group { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.tv-resp-lab {
  font-size: 11px; font-weight: 700; letter-spacing: .04em; color: var(--muted); min-width: 2.5em;
}
.policy-stack { display: flex; flex-direction: column; gap: 12px; }
.policy-fold-body { margin-top: 12px; display: flex; flex-direction: column; gap: 10px; }
.policy-grid-2 {
  display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px 16px;
}
.policy-span-2 { grid-column: 1 / -1; }
@media (max-width: 800px) {
  .policy-grid-2 { grid-template-columns: minmax(0, 1fr); }
}
.cmd-st {
  display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 650;
  background: #f2f4f7; color: #667085;
}
.cmd-st[data-s="pending"], .cmd-st[data-s="sent"] { background: #fffaeb; color: #b54708; }
.cmd-st[data-s="done"] { background: #ecfdf3; color: #027a48; }
.cmd-st[data-s="failed"] { background: #fef3f2; color: #b42318; }
.tab-n {
  display: inline-grid; place-items: center; min-width: 16px; height: 16px; margin-left: 4px;
  padding: 0 4px; border-radius: 999px; background: #f79009; color: #fff;
  font-size: 10px; font-style: normal; font-weight: 700;
}
.tv-tabs {
  display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
  margin-bottom: 12px; border-bottom: 1px solid var(--line);
}
.tv-tab-list { display: flex; gap: 4px; align-items: center; }
.tv-tab {
  border: 0; background: none; padding: 10px 16px; color: var(--muted);
  font-size: 13px; font-weight: 600; border-bottom: 2px solid transparent; margin-bottom: -1px;
}
.tv-tab.on { color: var(--accent); border-bottom-color: var(--accent); }
.tv-body {
  display: grid; grid-template-columns: minmax(0, 1fr) minmax(440px, 32vw); grid-template-rows: minmax(0, 1fr);
  gap: 12px; align-items: stretch;
  flex: 1 1 auto; min-height: 0;
  overflow: hidden;
}
.tv-body > .tv-canvas { min-height: 0; }
.tv-canvas {
  background: #fff; border: 1px solid var(--line); border-radius: 12px;
  min-height: 0; position: relative; overflow: auto;
  display: flex; flex-direction: column; align-items: stretch; justify-content: flex-start;
  padding: 18px 20px 24px; box-shadow: var(--shadow);
}
/* 威胁图画布：点阵背景 + 内容居中 */
.tv-canvas.graph {
  background-color: #eef2f8;
  background-image:
    radial-gradient(ellipse 80% 50% at 50% 0%, rgba(99,102,241,.08), transparent 55%),
    radial-gradient(#c5cedd 1px, transparent 1px);
  background-size: 100% 100%, 22px 22px;
  align-items: stretch; justify-content: flex-start; padding: 0;
  container-type: inline-size;
}
.tv-graph-banner {
  display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
  padding: 14px 18px; background: rgba(255,255,255,.92); border-bottom: 1px solid var(--line-2);
  backdrop-filter: blur(6px);
}
.tv-graph-banner-l { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.tv-graph-banner-t { font-size: 14px; font-weight: 700; }
.sev.lg { font-size: 12px; padding: 4px 12px; }
.tv-flow-stage {
  flex: 1; display: flex; flex-direction: column; align-items: center; justify-content: flex-start;
  padding: 24px 24px 28px; min-height: 280px;
}
.tv-canvas.plain { background: #fafbfd; }
.tv-canvas-tools {
  position: static; display: flex; gap: 8px; flex-wrap: wrap;
}
.chip.soft.atk { background: #eef2ff; color: #3730a3; border: 1px solid #c7d2fe; }
.chip.soft { background: rgba(255,255,255,.9); }
/* 威胁图：纵向阶段链 主机 → 父进程 → 威胁（自上而下，信息沿纵向铺开） */
.tv-flow {
  display: flex; flex-direction: column; align-items: center; justify-content: flex-start;
  width: 100%; max-width: 560px; margin: 0 auto;
}
.tvf-node {
  flex: 0 0 auto; width: 100%; max-width: none; min-width: 0; min-height: 0;
  background: #fff; border: 1px solid #d7dee9; border-radius: 14px;
  padding: 14px 18px; text-align: left; position: relative;
  box-shadow: 0 6px 18px rgba(15,23,42,.07);
  display: flex; flex-direction: row; align-items: flex-start; gap: 14px;
  border-top: 0; border-left: 3px solid #6366f1; transition: transform .15s, box-shadow .15s;
}
.tvf-node:hover { transform: translateY(-2px); box-shadow: 0 10px 26px rgba(16,24,40,.12); }
.tvf-node.proc { border-left-color: #0ea5e9; }
.tvf-node.miss { border-left-color: #f79009; background: #fffbeb; }
.tvf-node.mod { border-left-color: #94a3b8; border-style: dashed; border-left-style: solid; }
.tvf-node.hit {
  border-color: #fca5a5; border-left-color: #ef4444; cursor: pointer;
  background: linear-gradient(180deg, #fff5f5, #fff 60%);
  box-shadow: 0 8px 26px rgba(225,29,46,.18);
}
.tvf-node.hit.on { outline: 2px solid #ef4444; outline-offset: 2px; }
/* 阶段序号 + 内容块 + 时间/证据角标 */
.tvf-stage-no {
  flex: 0 0 28px; width: 28px; height: 28px; border-radius: 50%;
  display: grid; place-items: center; margin-top: 2px;
  background: #eef2ff; color: #3730a3; font-size: 12px; font-weight: 800;
}
.tvf-node.proc .tvf-stage-no { background: #e0f2fe; color: #0369a1; }
.tvf-node.miss .tvf-stage-no { background: #ffedd5; color: #c2410c; }
.tvf-node.mod .tvf-stage-no { background: #f1f5f9; color: #475569; }
.tvf-node.hit .tvf-stage-no { background: #fee2e2; color: #b91c1c; }
.tvf-node-main { flex: 1 1 auto; min-width: 0; display: flex; flex-direction: column; align-items: flex-start; gap: 5px; }
.tvf-node-top { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.tvf-when { font-size: 11px; color: var(--muted); }
.tvf-kind {
  font-size: 11px; font-weight: 700; padding: 2px 10px; border-radius: 999px;
  background: #eef2ff; color: #3730a3;
}
.tvf-node.proc .tvf-kind { background: #e0f2fe; color: #0369a1; }
.tvf-node.miss .tvf-kind { background: #ffedd5; color: #c2410c; }
.tvf-node.mod .tvf-kind { background: #f1f5f9; color: #475569; }
.tvf-node.hit .tvf-kind { background: #fee2e2; color: #b91c1c; }
.tvf-node b {
  display: -webkit-box; -webkit-box-orient: vertical; -webkit-line-clamp: 2; line-clamp: 2;
  max-width: 100%; font-size: 15px; font-weight: 700; line-height: 1.3;
  overflow: hidden; overflow-wrap: anywhere;
}
.tvf-node small {
  display: -webkit-box; -webkit-box-orient: vertical; -webkit-line-clamp: 3; line-clamp: 3;
  max-width: 100%; max-height: 4.2em; color: #334155; font-size: 11.5px; line-height: 1.4;
  overflow: hidden; overflow-wrap: anywhere; word-break: break-all;
}
.tvf-node.hit small { color: #9f1239; }
.tvf-meta { display: flex; flex-wrap: wrap; justify-content: center; gap: 6px; margin-top: 4px; }
.tvf-meta span {
  font-size: 11px; padding: 2px 8px; border-radius: 6px; background: #f1f5f9; color: #334155;
  display: inline-flex; gap: 4px; align-items: center;
}
.tvf-meta span i { font-style: normal; color: var(--muted); }
.tvf-meta span.ok { background: #ecfdf3; color: #027a48; }
.tvf-meta span.warn { background: #fffaeb; color: #b54708; }
.tvf-edge {
  flex: 0 0 40px; width: 2px; height: auto; position: relative; margin: 2px 0; align-self: center;
  background: linear-gradient(180deg, #cbd5e1, #94a3b8); border-radius: 2px;
}
.tvf-edge::after {
  content: ''; position: absolute; left: -5px; bottom: -1px;
  border-left: 6px solid transparent; border-right: 6px solid transparent;
  border-top: 9px solid #b6c2d4;
}
.tvf-edge em {
  position: absolute; left: 14px; top: 50%; transform: translateY(-50%);
  font-style: normal; font-size: 11px; font-weight: 600; color: #475569; white-space: nowrap;
  background: transparent; padding: 0 2px;
}
.tvf-edge.hot { background: #f87171; }
.tvf-edge.hot::after { border-top-color: #f87171; }
.tvf-edge.hot em { color: #b91c1c; }
.tv-graph-foot {
  flex-shrink: 0; width: 100%; box-sizing: border-box;
  padding: 14px 18px 12px; border-top: 1px solid var(--line-2);
  background: rgba(255,255,255,.96);
}
.tvf-rule {
  display: grid; grid-template-columns: repeat(12, minmax(0, 1fr)); gap: 0;
  width: 100%; max-width: none; margin: 0;
  background: #fff; border: 1px solid var(--line); border-radius: 12px;
  box-shadow: 0 4px 16px rgba(15,23,42,.06); overflow: hidden;
}
.tvf-rule-item {
  padding: 14px 16px; min-width: 0; border-right: 1px solid var(--line-2);
  border-bottom: 1px solid var(--line-2); border-top: 3px solid #e2e8f0;
}
.tvf-rule-item.span2 { grid-column: span 2; }
.tvf-rule-item.span3 { grid-column: span 3; }
.tvf-rule-item.span4 { grid-column: span 4; }
.tvf-rule-item.wide { grid-column: 1 / -1; border-top-color: #6366f1; border-right: 0; }
.tvf-rule-item:nth-child(4) { border-top-color: #f59e0b; }
.tvf-rule-item:nth-child(4n) { border-right: 0; }
.tvf-rule-item:nth-last-child(-n+3) { border-bottom: 0; }
.tvf-rule label { display: block; font-size: 10px; font-weight: 700; letter-spacing: .04em; color: var(--muted); margin-bottom: 6px; text-transform: uppercase; }
.tvf-rule b { display: block; font-size: 13px; font-weight: 650; word-break: break-word; line-height: 1.4; }
.tvf-rule b.mono { font-family: ui-monospace, Consolas, monospace; font-size: 11px; }
.tvf-rule b.judge { color: #b45309; }
.tv-graph-foot .tv-canvas-hint { margin: 10px 0 0; padding: 0; color: var(--muted); font-size: 12px; text-align: center; }

/* 画布较窄时（笔记本 / 侧栏展开）：阶段链铺满宽度、规则卡片改两列 */
@container (max-width: 680px) {
  .tv-flow { max-width: 100%; }
  .tv-graph-foot { padding: 12px; }
  .tvf-rule { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .tvf-rule-item.span2, .tvf-rule-item.span3, .tvf-rule-item.span4 { grid-column: span 1; }
  .tvf-rule-item:nth-child(2n) { border-right: 0; }
  .tvf-rule-item.wide { grid-column: 1 / -1; border-right: 0; }
}

/* 证据详情：分组卡片 */
.ev-hero {
  display: flex; justify-content: space-between; gap: 16px; align-items: flex-start;
  margin-bottom: 18px; padding: 14px 16px; border-radius: 12px;
  background: linear-gradient(135deg, #fff7f7, #fff); border: 1px solid #fee2e2;
}
.ev-hero b { display: block; margin: 6px 0 4px; font-size: 16px; line-height: 1.35; }
.ev-hero p { margin: 0; color: var(--muted); font-size: 12.5px; line-height: 1.5; max-width: 720px; }
.ev-hero-tags { display: flex; flex-wrap: wrap; gap: 6px; justify-content: flex-end; }
.ev-groups { display: flex; flex-direction: column; gap: 22px; }
.ev-group h4 {
  display: flex; align-items: center; gap: 8px; margin: 0 0 10px;
  font-size: 13px; font-weight: 700; color: var(--ink);
}
.ev-group h4 i { width: 4px; height: 14px; border-radius: 2px; background: #94a3b8; }
.ev-group h4 i[data-t="proc"] { background: #0ea5e9; }
.ev-group h4 i[data-t="cmd"] { background: #6366f1; }
.ev-group h4 i[data-t="sig"] { background: #10b981; }
.ev-group h4 i[data-t="net"] { background: #f59e0b; }
.ev-group h4 i[data-t="other"] { background: #94a3b8; }
.ev-group h4 em {
  font-style: normal; font-size: 11px; font-weight: 600; color: var(--muted);
  background: #eef1f6; padding: 1px 8px; border-radius: 999px;
}
.ev-raw { margin-top: 18px; border: 1px solid #e8eef6; border-radius: 10px; background: #f8fafc; }
.ev-raw summary {
  cursor: pointer; padding: 10px 14px; font-size: 12px; font-weight: 700; color: #475569;
}
.ev-raw .raw-detail { margin: 0; border-radius: 0 0 10px 10px; max-height: 360px; }
.ev-cards { display: grid; grid-template-columns: repeat(auto-fill, minmax(170px, 1fr)); gap: 10px; }
.ev-card {
  position: relative; background: #fff; border: 1px solid var(--line); border-radius: 10px;
  padding: 10px 12px 11px; min-width: 0;
  transition: border-color .15s, box-shadow .15s;
}
.ev-card:hover { border-color: #c7d2fe; box-shadow: 0 4px 12px rgba(99,102,241,.1); }
.ev-card.wide { grid-column: 1 / -1; padding-right: 58px; }
.ev-card label { display: block; font-size: 11px; color: var(--muted); margin-bottom: 5px; font-weight: 600; }
.ev-val { font-size: 13px; font-weight: 600; color: var(--ink); line-height: 1.5; word-break: break-all; }
.ev-card.mono .ev-val { font-family: ui-monospace, Consolas, monospace; font-size: 12px; font-weight: 500; }
.ev-card.wide .ev-val {
  background: #f7f9fc; border-radius: 6px; padding: 7px 10px; max-height: 96px; overflow: auto;
}
.ev-copy {
  position: absolute; top: 8px; right: 10px; border: 1px solid var(--line); background: #fff;
  color: var(--ink-2); font-size: 11px; padding: 2px 8px; border-radius: 6px; cursor: pointer;
}
.ev-copy:hover { color: var(--accent); border-color: var(--accent); }
.ev-badge {
  display: inline-block; padding: 1px 10px; border-radius: 999px; font-size: 12px; font-weight: 700;
  background: #f2f4f7; color: #667085;
}
.ev-badge[data-t="ok"] { background: #ecfdf3; color: #027a48; }
.ev-badge[data-t="warn"] { background: #fffaeb; color: #b54708; }
.ev-badge[data-t="bad"] { background: #fef3f2; color: #b42318; }

.tv-side {
  background: #fff; border: 1px solid var(--line); border-radius: 12px;
  box-shadow: var(--shadow); overflow: auto; min-height: 0;
}
.tvs-hd {
  display: flex; gap: 10px; align-items: center; padding: 14px 16px;
  border-bottom: 1px solid var(--line); position: sticky; top: 0; background: #fff; z-index: 1;
}
.tvs-file {
  width: 36px; height: 36px; border-radius: 10px; background: #fef2f2; color: #dc2626;
  display: grid; place-items: center; font-weight: 800;
}
.tvs-hd b { display: block; font-size: 13px; word-break: break-word; }
.tvs-hd small { color: var(--muted); font-size: 11px; }
.tvs-sec { padding: 12px 16px 14px; border-bottom: 1px solid var(--line-2); }
.tvs-sec h4 { margin: 0 0 10px; font-size: 13px; font-weight: 700; }
.tvs-cmd-block { background: #0f172a; color: #e2e8f0; }
.tvs-cmd-block h4 { color: #94a3b8; }
.tvs-cmd-pre {
  margin: 0; padding: 10px 12px; border-radius: 8px; background: #020617;
  font-size: 11px; line-height: 1.45; white-space: pre-wrap; word-break: break-all;
  max-height: 220px; overflow: auto;
}
.tv-proc-cmd {
  display: -webkit-box; margin-top: 6px; margin-right: 4px; padding-right: 52px;
  font-size: 10.5px; line-height: 1.4; color: #1e293b;
  word-break: break-all; overflow: hidden;
  -webkit-box-orient: vertical; -webkit-line-clamp: 3; line-clamp: 3;
  max-height: 4.2em;
}
.tv-proc-node.hit .tv-proc-cmd { color: #9f1239; }
.evidence-grid.big { padding: 16px; width: 100%; box-sizing: border-box; }
.raw-detail {
  background: #fff; padding: 16px; border-radius: 8px; width: min(720px, 100%);
  font-size: 12px; white-space: pre-wrap; overflow: auto; max-height: 420px;
}

.agent-sync-wrap { margin-bottom: 8px; flex-shrink: 0; }
.agent-sync-bar {
  display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px;
  padding: 8px 12px;
  background: #f8fafc; border: 1px solid var(--line-2); border-radius: 8px;
  font-size: 11px;
}
.agent-sync-wrap .agent-int-panel {
  margin-top: 6px; border-radius: 8px; border: 1px solid var(--line-2);
  max-height: min(72vh, 920px); overflow: auto;
}
.agent-int-intro {
  padding-bottom: 10px; margin-bottom: 10px; border-bottom: 1px solid var(--line-2);
  font-size: 12px; line-height: 1.55;
}
.agent-int-intro .pill.cloud { background: #e0f2fe; color: #0369a1; }
.agent-int-intro code { font-size: 11px; }
.agent-sync-parts {
  margin-bottom: 12px; font-size: 11px;
}
.agent-sync-parts summary {
  cursor: pointer; color: var(--text-2); font-weight: 600; padding: 4px 0;
}
.agent-sync-parts-grid {
  display: grid; grid-template-columns: repeat(auto-fill, minmax(140px, 1fr)); gap: 6px;
  margin-top: 8px;
}
.agent-sync-part-cell {
  display: flex; flex-direction: column; gap: 2px; padding: 6px 8px;
  background: #f8fafc; border-radius: 6px; border: 1px solid var(--line-2);
}
.agent-sync-part-cell .part-name { font-weight: 600; font-size: 11px; }
.agent-sync-part-cell code { font-size: 10px; word-break: break-all; }
.agent-int-section { margin-bottom: 16px; }
.agent-int-section-cloud {
  padding-top: 12px; border-top: 1px dashed var(--line-2);
}
.agent-int-hd {
  margin: 0 0 4px; font-size: 13px; font-weight: 700; color: var(--text);
}
.agent-int-grp-hint { margin: 0 0 8px; }
.agent-int-cards {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
  gap: 10px;
}
.agent-int-cards.compact { grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); }
.agent-int-card {
  display: flex; align-items: flex-start; gap: 12px;
  padding: 10px 12px; border-radius: 10px;
  border: 1px solid var(--line-2); background: #fff;
  transition: border-color .15s, opacity .15s;
}
.agent-int-card.off {
  opacity: 0.62; background: #f8fafc;
}
.agent-int-card-text {
  flex: 1; min-width: 0;
  display: flex; flex-direction: column; gap: 4px;
}
.agent-int-card-title {
  font-size: 12px; font-weight: 600; line-height: 1.45; color: var(--text);
}
.agent-int-card-key {
  font-size: 10px; color: var(--text-3); align-self: flex-start;
  padding: 1px 6px; background: #f1f5f9; border-radius: 4px;
}
.agent-int-switch {
  position: relative; flex-shrink: 0; width: 40px; height: 22px; cursor: pointer;
}
.agent-int-switch input {
  opacity: 0; width: 0; height: 0; position: absolute;
}
.agent-int-switch-ui {
  position: absolute; inset: 0; border-radius: 11px;
  background: #cbd5e1; transition: background .2s;
}
.agent-int-switch-ui::after {
  content: ''; position: absolute; width: 18px; height: 18px; left: 2px; top: 2px;
  border-radius: 50%; background: #fff; transition: transform .2s;
  box-shadow: 0 1px 2px rgba(0,0,0,.12);
}
.agent-int-switch input:checked + .agent-int-switch-ui { background: #2563eb; }
.agent-int-switch input:checked + .agent-int-switch-ui::after { transform: translateX(18px); }
.agent-int-switch input:disabled + .agent-int-switch-ui { opacity: 0.45; cursor: not-allowed; }
.agent-deploy-ref {
  margin-top: 8px; padding-top: 12px; border-top: 1px solid var(--line-2);
  font-size: 12px;
}
.agent-deploy-ref summary {
  cursor: pointer; font-weight: 700; color: var(--text-2); padding: 4px 0;
}
.agent-deploy-body { padding: 8px 0 4px; }
.agent-deploy-cols {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
  gap: 16px 20px; margin-bottom: 10px;
}
.agent-deploy-cols h5 { margin: 0 0 6px; font-size: 12px; }
.agent-deploy-cols ul {
  margin: 0; padding-left: 1.1em; line-height: 1.5; color: var(--text-2);
}
.agent-deploy-cols li { margin-bottom: 6px; }
.agent-deploy-cols code { font-size: 10px; }
.agent-sync-rev b { font-size: 12px; }

.rules-subnav {
  display: flex; flex-wrap: wrap; gap: 8px; flex-shrink: 0;
  padding: 4px; margin-bottom: 4px;
  background: #f1f5f9; border-radius: 10px; border: 1px solid var(--line-2);
}
.rules-tab {
  display: inline-flex; align-items: center; gap: 8px;
  padding: 8px 14px; border: 0; border-radius: 8px;
  background: transparent; color: var(--text-2); font-size: 13px; font-weight: 600;
  cursor: pointer; transition: background .15s, color .15s, box-shadow .15s;
}
.rules-tab:hover { background: rgba(255,255,255,.65); color: var(--text); }
.rules-tab.on {
  background: #fff; color: var(--text);
  box-shadow: 0 1px 3px rgba(15,23,42,.08);
}
.rules-tab-meta {
  font-size: 11px; font-weight: 500; color: var(--muted);
  padding: 2px 7px; border-radius: 999px; background: rgba(148,163,184,.18);
}
.rules-tab.on .rules-tab-meta { color: #475569; background: #f1f5f9; }

.mem-yara-layout {
  flex: 1; min-height: 0; display: flex; flex-direction: column; gap: 10px; overflow: hidden;
}
.mem-yara-top {
  flex-shrink: 0; display: grid; gap: 10px;
  grid-template-columns: minmax(0, 1.1fr) minmax(280px, 0.9fr);
  align-items: stretch;
}
@media (max-width: 1100px) { .mem-yara-top { grid-template-columns: 1fr; } }
.mem-yara-stats {
  display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 8px;
}
@media (max-width: 900px) { .mem-yara-stats { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
.mem-yara-stat {
  border: 1px solid #e8eef6; border-radius: 10px; background: #fff; padding: 10px 12px;
  text-align: left;
}
.mem-yara-stat.click { cursor: pointer; }
.mem-yara-stat.click:hover, .mem-yara-stat.click.on { border-color: #93c5fd; background: #f8fbff; }
.mem-yara-stat.accent { border-color: #bfdbfe; }
.mem-yara-stat label { display: block; font-size: 11px; color: var(--muted); margin-bottom: 4px; }
.mem-yara-stat b { font-size: 15px; font-weight: 700; word-break: break-all; }
.mem-yara-toggles {
  display: grid; grid-template-columns: 1fr 1fr; gap: 6px;
  border: 1px solid #e8eef6; border-radius: 10px; background: #fff; padding: 8px;
}
.mem-yara-tog {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  padding: 6px 8px; border-radius: 8px; background: #f8fafc; font-size: 11.5px; font-weight: 600;
}
.mem-yara-tog.off { opacity: .7; }
.mem-yara-tog span {
  min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.mem-yara-switch { flex-shrink: 0; }
.mem-yara-switch i { box-shadow: inset 0 0 0 1px rgba(15, 23, 42, 0.12); }
.mem-yara-subnav {
  display: flex; gap: 4px; padding: 3px; flex-shrink: 0;
  background: #f1f5f9; border: 1px solid #e2e8f0; border-radius: 10px; width: fit-content; max-width: 100%;
}
.mem-yara-subnav button {
  border: 0; background: transparent; color: #475569; font-size: 12.5px; font-weight: 650;
  padding: 7px 12px; border-radius: 8px; cursor: pointer; display: inline-flex; align-items: center; gap: 6px;
}
.mem-yara-subnav button.on { background: #fff; color: #1d4ed8; box-shadow: 0 1px 2px rgba(15,23,42,.08); }
.mem-yara-subnav em {
  font-style: normal; font-size: 10px; background: #e2e8f0; color: #334155;
  padding: 1px 6px; border-radius: 999px;
}
.mem-yara-subnav button.on em { background: #dbeafe; color: #1d4ed8; }
.mem-yara-body {
  flex: 1; min-height: 0; display: flex; flex-direction: column; overflow: hidden;
  border: 1px solid #e8eef6; border-radius: 12px; background: #fff;
}
.mem-yara-body.dim { opacity: .78; }
.mem-yara-body.meta { overflow: auto; padding: 14px; }
.mem-yara-toolbar {
  flex-shrink: 0; display: flex; justify-content: space-between; gap: 12px; align-items: flex-start;
  padding: 12px 14px; border-bottom: 1px solid #eef2f7;
}
.mem-yara-toolbar h3 { margin: 0 0 4px; font-size: 14px; }
.mem-yara-toolbar p { margin: 0; font-size: 12px; color: var(--muted); line-height: 1.45; max-width: 48rem; }
.mem-yara-toolbar-actions { display: flex; gap: 8px; flex-shrink: 0; }
.mem-yara-banner {
  margin: 0; padding: 8px 14px; font-size: 12px; color: #92400e; background: #fffbeb; border-bottom: 1px solid #fde68a;
}
.mem-yara-scroll { flex: 1; min-height: 0; overflow: auto; }
.mem-yara-table { width: 100%; border-collapse: collapse; font-size: 12.5px; table-layout: fixed; }
.mem-yara-table th {
  position: sticky; top: 0; z-index: 1; background: #f8fafc; text-align: left;
  padding: 9px 12px; border-bottom: 1px solid #e8eef6; color: var(--muted); font-weight: 650;
}
.mem-yara-table td {
  padding: 10px 12px; border-bottom: 1px solid #f1f5f9; vertical-align: top; word-break: break-word;
}
.mem-yara-table tr.row-off td { opacity: 0.55; }
.mem-yara-table tbody tr:hover td { background: #f8fbff; }
.mem-yara-table .mem-yara-str {
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.mem-yara-meta-grid {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px;
}
.mem-yara-meta-grid section {
  border: 1px solid #eef2f7; border-radius: 10px; padding: 12px 14px; background: #fbfdff;
}
.mem-yara-meta-grid h4 {
  margin: 0 0 10px; font-size: 13px; display: flex; align-items: center; gap: 8px;
}
.mem-yara-meta-grid dl { margin: 0; display: grid; gap: 8px; }
.mem-yara-meta-grid dl > div { display: grid; grid-template-columns: 64px minmax(0, 1fr); gap: 8px; font-size: 12.5px; }
.mem-yara-meta-grid dl .full { grid-template-columns: 64px minmax(0, 1fr); }
.mem-yara-meta-grid dt { margin: 0; color: var(--muted); }
.mem-yara-meta-grid dd { margin: 0; word-break: break-word; }
.pill.sm { font-size: 10px; padding: 2px 8px; }

/* 规则管理 */
.rules-layout {
  display: grid; grid-template-columns: 1.2fr .9fr; gap: 14px;
  flex: 1; min-height: 0; overflow: hidden;
}
.rules-page {
  overflow: hidden;
  display: flex; flex-direction: column;
  min-height: 0;
}
.rules-page > .page-hd { flex-shrink: 0; }
.rules-layout > .panel { min-height: 0; }
.rules-layout > .panel.fill .table-scroll { flex: 1; min-height: 0; overflow: auto; }
.rule-editor {
  min-height: 0; overflow: auto; padding: 0 !important;
  display: flex; flex-direction: column;
}
.rule-editor > h3 {
  position: sticky; top: 0; z-index: 3; margin: 0; padding: 16px 20px 12px;
  font-size: 15px; background: #fff; border-bottom: 1px solid var(--line);
}
.rule-editor > .hint,
.rule-editor > template,
.rule-editor > label,
.rule-editor > div,
.rule-editor > p { margin-left: 20px; margin-right: 20px; }
.rule-editor > .hint { margin-top: 12px; }
.rule-editor > .row {
  position: sticky; bottom: 0; z-index: 2;
  margin-bottom: 0; padding: 12px 0 16px;
  background: linear-gradient(180deg, rgba(255,255,255,.82), #fff 28%);
  border-top: 1px solid var(--line);
}
.rules-layout > .panel.fill > .chip-row { flex-shrink: 0; }
.rules-layout.wl-layout { grid-template-columns: minmax(0, 1.25fr) minmax(280px, .75fr); }
.wl-side { overflow: auto; align-self: stretch; }
.wl-help { margin: 0; padding-left: 18px; font-size: 13px; line-height: 1.55; color: var(--ink-2); }
.wl-help li { margin-bottom: 8px; }
.wl-kind-dl { margin: 0; display: flex; flex-direction: column; gap: 8px; }
.wl-kind-dl dt { font-size: 11px; font-weight: 700; color: var(--muted); }
.wl-kind-dl dd { margin: 2px 0 0; font-size: 12px; line-height: 1.45; color: var(--ink-2); }
.rules-layout tbody tr.active td { background: #eef7ff; }
.sensor-source {
  display: flex; align-items: center; gap: 8px; min-height: 34px;
  padding: 6px 10px; border: 1px solid #dbe7f3; border-radius: 8px;
  background: #f7fbff;
}
.sensor-source small { color: var(--muted); font-weight: 500; }
.form-lab { display: block; margin-bottom: 12px; font-size: 12px; font-weight: 600; color: var(--ink-2); }
.form-lab > span { display: block; margin-bottom: 5px; }
.form-row2 { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
.field.area { resize: vertical; min-height: 100px; font-family: ui-monospace, Consolas, monospace; font-size: 12px; }
.mod-checks { display: flex; flex-wrap: wrap; gap: 8px 12px; margin-top: 4px; }
.mod-pills, .chip-row { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 4px; }
.chip-row.sm .chip-btn { font-size: 11.5px; padding: 4px 8px; }
.mod-pill, .chip-btn {
  border: 1px solid #d0d5dd; background: #fff; color: #475569;
  border-radius: 8px; padding: 5px 10px; font-size: 12px; font-weight: 600; cursor: pointer;
}
.mod-pill.on, .chip-btn.on {
  border-color: #1aa6c8; background: #e8f7fb; color: #0b6e84;
}
.seq-explain { margin-bottom: 14px; background: linear-gradient(135deg, #f0f9fc, #fff); border-color: #cfeaf2; }
.seq-explain b { display: block; margin-bottom: 6px; font-size: 13px; color: #0b6e84; }
.seq-explain p { margin: 0; font-size: 13px; color: #475569; line-height: 1.55; }
.seq-step {
  border: 1px solid #e8eef6; border-radius: 10px; padding: 10px 12px; margin-top: 8px; background: #fafbfd;
}
.seq-step header {
  display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;
}
.seq-step header b { font-size: 12px; color: #334155; }
label.chk, .na-toolbar .chk, .af-toolbar .chk {
  display: inline-flex; align-items: center; gap: 6px; font-weight: 500; font-size: 13px; color: var(--ink-2);
}
.switch {
  position: relative; display: inline-block; width: 36px; height: 20px;
}
.switch input { opacity: 0; width: 0; height: 0; }
.switch i {
  position: absolute; inset: 0; background: #d0d5dd; border-radius: 999px; transition: .15s; cursor: pointer;
}
.switch i::after {
  content: ''; position: absolute; width: 16px; height: 16px; left: 2px; top: 2px;
  background: #fff; border-radius: 50%; transition: .15s;
}
.switch input:checked + i { background: var(--online); }
.switch input:checked + i::after { transform: translateX(16px); }

/* 终端列表美化 */
.host-panel { padding: 0; }
.alert-n {
  display: inline-flex; min-width: 18px; justify-content: center;
  padding: 1px 6px; border-radius: 999px; background: #fef2f2; color: #e11d2e;
  font-style: normal; font-size: 12px; font-weight: 700;
}

.chip.attck {
  background: #eef2ff; color: #3730a3; border: 1px solid #c7d2fe; font-size: 11px;
}
.story-pane { gap: 0; }
.ai-pane { gap: 12px; overflow: auto; }
.threat-ai-kpis {
  display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px;
}
.threat-ai-kpis > div {
  background: var(--bg-elevated); border: 1px solid var(--line); border-radius: 10px; padding: 10px 12px;
}
.threat-ai-kpis span { display: block; font-size: 11px; color: var(--muted); margin-bottom: 4px; }
.threat-ai-kpis b { font-size: 14px; }
.threat-ai-kpis em { font-style: normal; color: var(--muted); font-size: 12px; margin-left: 4px; }
.threat-ai-summary, .threat-ai-pipe, .threat-ai-think {
  border: 1px solid var(--line); border-radius: 10px; padding: 12px 14px; background: #fff;
}
.threat-ai-summary label, .threat-ai-pipe label, .threat-ai-think label {
  display: block; font-size: 12px; font-weight: 650; color: var(--muted); margin-bottom: 8px;
}
.threat-ai-summary pre {
  margin: 0; white-space: pre-wrap; word-break: break-word; font-family: inherit; font-size: 13px; line-height: 1.55;
}
.threat-ai-pipe ol, .threat-ai-think ul { margin: 0; padding-left: 18px; display: grid; gap: 8px; }
.threat-ai-pipe li, .threat-ai-think li { font-size: 12.5px; line-height: 1.45; }
.threat-ai-pipe b, .threat-ai-think b { display: block; margin-bottom: 2px; }
@media (max-width: 900px) {
  .threat-ai-kpis { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
.story-techs { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
.stech {
  display: inline-flex; align-items: center; max-width: min(100%, 420px);
  padding: 4px 10px; border-radius: 999px; background: #eef2ff; color: #3730a3;
  border: 1px solid #c7d2fe; font-size: 12px; line-height: 1.35; font-weight: 600;
  white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
  font-variant-numeric: tabular-nums;
}
.stech.compact { padding: 2px 8px; font-size: 11px; max-width: min(100%, 280px); }
.story-chain { display: flex; flex-direction: column; gap: 0; flex: 1; min-height: 0; overflow: auto; padding-right: 4px; }
.story-node { display: grid; grid-template-columns: 20px minmax(0, 1fr); gap: 10px; }
.sn-axis { display: flex; flex-direction: column; align-items: center; }
.sn-axis .dot {
  width: 10px; height: 10px; border-radius: 50%; background: #64748b; margin-top: 8px; flex: 0 0 auto;
}
.story-node[data-k="threat"] .sn-axis .dot { background: #e11d2e; box-shadow: 0 0 0 3px #fee2e2; }
.sn-axis .line { width: 2px; flex: 1; background: #e2e8f0; margin: 4px 0; }
.sn-body {
  min-width: 0; padding: 8px 12px 14px; margin-bottom: 4px;
  background: #fff; border: 1px solid #e8eef6; border-radius: 10px;
}
.story-node[data-k="threat"] .sn-body { border-color: #fecaca; background: #fffbfb; }
.sn-top {
  display: flex; flex-wrap: wrap; align-items: center; gap: 6px 8px; margin-bottom: 6px;
}
.sn-top time {
  margin-left: auto; color: var(--muted); font-size: 12px; font-variant-numeric: tabular-nums;
}
.sn-kind {
  display: inline-flex; padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 700;
  background: #f1f5f9; color: #475569;
}
.sn-kind[data-k="threat"] { background: #fee2e2; color: #b91c1c; }
.sn-title {
  margin: 0; font-size: 13px; font-weight: 650; line-height: 1.4; word-break: break-word;
}
.sn-meta {
  display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px;
}
.sn-meta > span {
  display: inline-flex; gap: 4px; max-width: 100%; padding: 2px 8px; border-radius: 6px;
  background: #f8fafc; border: 1px solid #eef2f7; font-size: 11px; color: var(--ink-2);
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.sn-meta em { font-style: normal; color: #98a2b3; font-weight: 600; }
.attck-page { overflow: hidden; gap: 10px; display: flex; flex-direction: column; }
.attck-page > .page-hd { margin-bottom: 0; flex-shrink: 0; }
.attck-page .attck-recent {
  flex: 1 1 auto; min-height: 180px; display: flex; flex-direction: column; overflow: hidden;
}
.attck-page .attck-recent .table-scroll { flex: 1; min-height: 0; overflow: auto; }


.ak-title { max-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ak-techcell { display: inline-flex; align-items: center; gap: 6px; font-size: 12.5px; color: #475467; white-space: nowrap; }
.ak-techcell code {
  font-size: 11.5px; font-weight: 600; color: #b4141f; background: #fff1f2; padding: 1px 5px; border-radius: 5px;
}
.ak-st { font-size: 12px; padding: 2px 8px; border-radius: 99px; background: #fff1f2; color: #b4141f; white-space: nowrap; }
.ak-st[data-s='closed'] { background: #ecfdf3; color: #067647; }
.ak-st[data-s='ignored'] { background: #f2f4f7; color: #667085; }
.notify-results { margin-top: 10px; }
.ioc-add-form {
  display: grid;
  grid-template-columns: minmax(0, 1.6fr) minmax(140px, 0.7fr) minmax(140px, 0.9fr) minmax(100px, 0.5fr) auto;
  gap: 10px 12px;
  align-items: end;
  margin-bottom: 12px;
}
.ioc-field { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.ioc-field.grow { grid-column: 1 / 2; }
.ioc-field span { font-size: 12px; color: var(--muted); font-weight: 600; }
.ioc-field span em { font-style: normal; font-weight: 500; color: #98a2b3; margin-left: 6px; }
.ioc-add-acts { display: flex; align-items: end; padding-bottom: 1px; }
.ioc-preview {
  grid-column: 1 / -1; margin: 0; padding: 8px 12px; border-radius: 8px;
  background: #f0f7ff; border: 1px solid #d6e6f8; font-size: 12.5px; color: #344054;
}
.ioc-preview code { margin: 0 4px; }
.ioc-batch { margin: 8px 0 4px; border: 1px solid var(--line); border-radius: 10px; padding: 8px 12px; background: #fafbfc; }
.ioc-batch summary { cursor: pointer; font-weight: 650; font-size: 13px; color: #344054; }
.ioc-batch .hunt-bar { margin: 10px 0 8px; }
@media (max-width: 1100px) {
  .ioc-add-form { grid-template-columns: 1fr 1fr; }
  .ioc-field.grow, .ioc-preview, .ioc-add-acts { grid-column: 1 / -1; }
}
.ioc-lib { margin-bottom: 12px; }
.ioc-lib-row { display: flex; justify-content: space-between; gap: 16px; align-items: flex-start; flex-wrap: wrap; }
.ioc-lib-stat { display: flex; gap: 16px; align-items: center; font-size: 13px; }
.ioc-lib-stat .on { color: var(--online); font-weight: 600; }
.ioc-lib-stat .off { color: var(--danger); font-weight: 600; }
.ioc-type-chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 12px; }
.ioc-type-chip {
  border: 1px solid var(--line); background: var(--bg-elevated); color: var(--ink-2);
  border-radius: 999px; padding: 4px 10px; font-size: 12px; font-weight: 650; cursor: pointer;
}
.ioc-type-chip em { font-style: normal; color: var(--muted); margin-left: 4px; }
.ioc-type-chip.on { background: var(--accent-soft); color: var(--accent-2); border-color: #f0b6a0; }
.intel-page { gap: 10px; }
.intel-page .ioc-lib { margin-bottom: 0; }
.intel-split {
  display: grid; grid-template-columns: minmax(0, 1.2fr) minmax(0, .8fr); gap: 10px; margin-bottom: 0;
  flex: 0 0 auto;
}
.ioc-local-panel > .ioc-add-form,
.ioc-local-panel > .ioc-batch,
.ioc-local-panel > .hint,
.ioc-local-panel > h3 { flex-shrink: 0; }
.ioc-local-panel > .fill-rest-body {
  margin-top: 12px;
  border-top: 1px solid var(--line);
  padding-top: 12px;
}
.ioc-empty {
  min-height: 120px;
  display: grid;
  place-items: center;
  margin: 0;
}
@media (max-width: 960px) {
  .intel-split { grid-template-columns: minmax(0, 1fr); }
}
.up-hosts {
  max-height: 240px; overflow: auto; display: flex; flex-direction: column; gap: 6px;
  border: 1px solid var(--line); border-radius: 8px; padding: 10px; margin-top: 10px;
}
.up-hosts .chk { justify-content: flex-start; }

.inv-page { overflow: hidden; gap: 10px; }
.hosts-page { overflow: hidden; gap: 0; }
.hosts-page > .page-hd,
.hosts-page > .host-summary { flex-shrink: 0; }
.hosts-page .host-panel {
  flex: 1; min-height: 0; display: flex; flex-direction: column; overflow: hidden;
}
.seq-page { overflow: hidden; }
.seq-page > .page-hd { flex-shrink: 0; }
.seq-page .seq-explain { flex-shrink: 0; }
.seq-page .rules-layout { flex: 1; min-height: 0; }
.timeline-page > .page-hd { flex-shrink: 0; }
.inv-top {
  display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; flex-shrink: 0;
  background: #fff; border: 1px solid rgba(15, 23, 42, .06); border-radius: 14px;
  padding: 12px 16px; margin-bottom: 12px; box-shadow: 0 8px 24px rgba(15, 23, 42, .045);
}
.inv-tabs { display: flex; gap: 4px; }
.inv-tab {
  background: #fff; border: 1px solid var(--line); border-radius: 8px;
  padding: 8px 14px; font-weight: 650; color: var(--ink-2);
}
.inv-tab.on { color: #fff; background: #1aa6c8; border-color: #1aa6c8; }
.inv-top-acts { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
.inv-saved { margin-top: -4px; flex-shrink: 0; }
.inv-saved h4 { margin: 0 0 8px; font-size: 13px; }
.inv-saved-row {
  width: 100%; display: flex; justify-content: space-between; gap: 12px; text-align: left;
  border: 0; background: #f8fafc; border-radius: 8px; padding: 8px 10px; margin-bottom: 4px;
}
.inv-saved-row:hover { background: var(--accent-soft); }
.inv-filters { padding: 12px 14px; flex-shrink: 0; }
.inv-range-lab { font-size: 12px; color: var(--muted); }
.inv-tab.brand {
  color: var(--ink); font-weight: 700; background: transparent; border-color: transparent;
}
.inv-fg {
  display: grid; grid-template-columns: repeat(3, minmax(140px, 1fr)); gap: 8px 10px; margin-bottom: 10px;
}
.inv-fg-2 { grid-template-columns: repeat(3, minmax(140px, 1fr)); }
.inv-chart-empty { padding: 28px 0; text-align: center; }
.inv-fg label {
  display: flex; flex-direction: column; gap: 4px; font-size: 11px; color: var(--muted); font-weight: 650;
}
.inv-fg select, .inv-fg .field {
  border: 1px solid var(--line); border-radius: 6px; padding: 6px 8px; background: #fff; color: var(--ink); font-size: 12.5px;
}
.inv-fg label.inv-check em {
  display: inline-flex; align-items: center; gap: 6px; font-style: normal; font-size: 12.5px;
  color: var(--ink); font-weight: 550; padding: 6px 0; height: 100%;
}
.inv-search-row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
.inv-search-row .btn.on { border-color: var(--accent); color: var(--accent); background: #fff7f5; }
.inv-search-row label.inv-hide-noise {
  display: inline-flex; align-items: center; margin: 0; padding: 0 4px;
  white-space: nowrap; cursor: pointer; user-select: none;
}
.inv-search-row label.inv-hide-noise em {
  font-style: normal; font-size: 12px; font-weight: 600; color: var(--ink-2);
}
.inv-search-row label.inv-hide-noise input { margin-right: 6px; }
.inv-more-panel { margin-top: 10px; padding-top: 10px; border-top: 1px dashed var(--line-2); }
.inv-more-quick {
  grid-column: 1 / -1;
  display: flex; align-items: center; gap: 8px; flex-wrap: wrap;
  padding-top: 4px;
}
.inv-more-quick-lab { font-size: 12px; color: var(--ink-3); font-weight: 600; }
.inv-more-quick .chip.on { border-color: var(--accent); color: var(--accent); background: #fff7f5; }
.bh-expand {
  display: grid; grid-template-columns: minmax(260px, 320px) minmax(0, 1fr);
  gap: 12px; align-items: start;
}
.bh-expand-card {
  background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 12px 14px;
  min-width: 0;
}
.bh-expand-main { min-height: 0; }
.bh-expand-hd {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  margin: 0 0 10px; font-size: 12px; font-weight: 700; color: #475569;
}
.bh-expand-kv { margin-top: 4px; }
.bh-field-grid {
  display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px;
}
.bh-field {
  min-width: 0; padding: 8px 10px; border-radius: 8px; background: #f8fafc; border: 1px solid #eef2f7;
}
.bh-field.wide { grid-column: 1 / -1; }
.bh-field.root b { color: #b45309; }
.bh-field span {
  display: block; font-size: 11px; color: #98a2b3; font-weight: 650; margin-bottom: 4px;
}
.bh-field b {
  display: block; font-size: 12.5px; font-weight: 650; line-height: 1.45;
  word-break: break-word; overflow-wrap: anywhere;
}
@media (max-width: 1100px) {
  .bh-expand { grid-template-columns: 1fr; }
  .bh-field-grid { grid-template-columns: 1fr; }
}
/* 树选项并入 tab 行右侧：去掉独立横条的背景 / 边框 / 大内边距 */
.tv-tree-bar {
  display: flex; flex-wrap: wrap; gap: 12px; align-items: center;
  padding: 0 0 6px; background: transparent; border: 0;
}
.tv-tree-opt { font-size: 12px; color: var(--muted); display: inline-flex; align-items: center; gap: 6px; }
.tv-drop-chain {
  margin: 0 18px 12px; padding: 14px 16px 16px;
  background: linear-gradient(180deg, #f8fafc, #fff 40%);
  border: 1px solid #dbeafe; border-radius: 14px;
  box-shadow: 0 6px 20px rgba(15,23,42,.06);
}
.tv-drop-head { display: flex; flex-wrap: wrap; gap: 10px; align-items: baseline; margin-bottom: 12px; }
.tv-drop-title { font-size: 13px; font-weight: 700; }
.tv-drop-row { display: flex; align-items: center; flex-wrap: wrap; gap: 6px; }
.tv-drop-node {
  flex: 0 1 auto; min-width: 118px; max-width: 210px;
  padding: 10px 12px; border-radius: 10px; background: #f8fafc;
  border: 1px solid #e2e8f0; text-align: center;
}
.tv-drop-node.file { border-top: 3px solid #8b5cf6; background: #faf5ff; }
.tv-drop-node.proc.parent { border-top: 3px solid #0ea5e9; }
.tv-drop-node.proc.child { border-top: 3px solid #22c55e; }
.tv-drop-node.proc.hit {
  border-color: #f87171; border-top-color: #ef4444;
  background: linear-gradient(180deg, #fff5f5, #fff 70%); cursor: pointer;
}
.tv-drop-kind {
  display: inline-block; font-size: 10px; font-weight: 700; padding: 1px 8px; border-radius: 999px;
  background: #e2e8f0; color: #475569; margin-bottom: 4px;
}
.tv-drop-node.file .tv-drop-kind { background: #ede9fe; color: #5b21b6; }
.tv-drop-node.hit .tv-drop-kind { background: #fee2e2; color: #b91c1c; }
.tv-drop-node b {
  display: block; font-size: 13px; font-weight: 700; line-height: 1.25;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.tv-drop-node small { display: block; margin-top: 4px; font-size: 11px; color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.tv-drop-edge {
  flex: 0 0 72px; position: relative; height: 3px; align-self: center;
}
.tv-drop-edge .line {
  display: block; width: 100%; height: 3px; border-radius: 2px;
  background: linear-gradient(90deg, #94a3b8, #64748b);
}
.tv-drop-edge::after {
  content: ''; position: absolute; right: -1px; top: -5px;
  border-left: 9px solid #64748b; border-top: 6px solid transparent; border-bottom: 6px solid transparent;
}
.tv-drop-edge em {
  position: absolute; left: 50%; top: -13px; transform: translateX(-50%);
  font-style: normal; font-size: 10px; font-weight: 700; color: #334155; white-space: nowrap;
  background: #f1f5f9; padding: 2px 8px; border-radius: 999px; border: 1px solid #e2e8f0;
}
.tv-graph-wrap {
  position: relative; flex: 1; min-height: 360px; display: flex; overflow: hidden;
  background: linear-gradient(180deg, #f1f5f9 0%, #f8fafc 48%, #fff 100%);
}
.tv-graph-stage {
  flex: 1; min-width: 0; overflow: auto; padding: 18px 20px 20px;
  transform-origin: top left; display: flex; flex-direction: column; align-items: stretch;
}
.tv-graph-stage .tv-graph-scroll {
  margin-left: auto; margin-right: auto;
}
.tv-graph-host {
  display: inline-flex; align-items: center; gap: 12px; margin-bottom: 16px;
  padding: 12px 16px; border-radius: 14px;
  background: linear-gradient(135deg, #fff7ed, #fff);
  border: 1px solid #fdba74; box-shadow: 0 4px 16px rgba(249,115,22,.12);
}
.tv-graph-host b { display: block; font-size: 14px; }
.tv-graph-host small { color: var(--muted); font-size: 12px; }
.tv-graph-scroll {
  position: relative; min-width: 100%;
  border-radius: 16px; border: 1px solid #e2e8f0;
  background-color: #fff;
  background-image: radial-gradient(circle, #cbd5e1 1px, transparent 1px);
  background-size: 22px 22px;
  box-shadow: inset 0 0 0 1px rgba(255,255,255,.8);
}
.tv-graph-svg { position: absolute; inset: 0; pointer-events: none; z-index: 0; overflow: visible; }
.tv-graph-edge { filter: drop-shadow(0 1px 1px rgba(15,23,42,.08)); }
.tv-graph-edge.hot { stroke-width: 3; }
.tv-graph-cols {
  position: relative; z-index: 1; display: flex; flex-direction: row; align-items: flex-start;
  min-height: 100%; padding: 4px 0;
}
.tv-graph-col { position: relative; flex-shrink: 0; min-height: 80px; }
.tv-proc-node {
  position: absolute; z-index: 2; box-sizing: border-box;
  padding: 12px 14px 28px 40px; border-radius: 14px; background: #fff;
  border: 1px solid #cbd5e1; border-left: 4px solid #38bdf8;
  box-shadow: 0 8px 22px rgba(15,23,42,.1);
  cursor: default; transition: box-shadow .15s, transform .15s, border-color .15s;
  overflow: hidden;
}
.tv-proc-node.readable { padding-left: 38px; }
.tv-proc-node:hover { transform: translateY(-1px); box-shadow: 0 8px 22px rgba(15,23,42,.12); }
.tv-proc-node.hit {
  border-color: #fca5a5; border-left-color: #ef4444;
  background: linear-gradient(180deg, #fff5f5, #fff 65%);
  box-shadow: 0 10px 28px rgba(239,68,68,.18); cursor: pointer;
}
.tv-proc-node.hit.on { outline: 2px solid #ef4444; outline-offset: 2px; }
.tv-proc-node.missing {
  border-style: dashed; background: #fffbeb; border-color: #fdba74; border-left-color: #f97316;
}
.tv-proc-node.missing b { color: #9a3412; }
.tv-proc-node b {
  display: block; font-size: 13px; font-weight: 700; line-height: 1.3;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.tv-proc-node small { display: block; margin-top: 2px; font-size: 11px; color: var(--muted); }
.tv-proc-ico {
  position: absolute; left: 10px; top: 12px; width: 22px; height: 22px; border-radius: 6px;
  background: #eff6ff; color: #2563eb; font-size: 12px; display: flex; align-items: center; justify-content: center;
}
.tv-proc-ico.host { position: static; width: 28px; height: 28px; font-size: 14px; }
.tv-proc-fold {
  position: absolute; right: 8px; top: 8px; width: 20px; height: 20px; border-radius: 6px;
  border: 1px solid var(--line); background: #fff; font-size: 13px; line-height: 1; cursor: pointer;
}
.tv-hit-tag {
  position: absolute; right: 8px; bottom: 8px; font-style: normal; font-size: 10px;
  padding: 2px 7px; border-radius: 999px; background: #fee2e2; color: #b91c1c; font-weight: 700;
  z-index: 1; pointer-events: none;
}
.tv-graph-tools {
  position: absolute; right: 12px; top: 50%; transform: translateY(-50%);
  display: flex; flex-direction: column; gap: 6px; z-index: 5;
}
.tv-graph-tools button {
  width: 34px; height: 34px; border-radius: 8px; border: 1px solid var(--line);
  background: #fff; box-shadow: 0 4px 12px rgba(15,23,42,.08); cursor: pointer; font-size: 16px;
}
.inv-chart { padding: 10px 14px 6px; flex-shrink: 0; }
.inv-chart-hd {
  display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;
  font-size: 12px; font-weight: 650;
}
.inv-legend { display: flex; gap: 12px; align-items: center; font-size: 12px; color: var(--muted); font-weight: 500; }
.inv-legend i {
  display: inline-block; width: 10px; height: 10px; border-radius: 2px; margin-right: 4px; vertical-align: middle;
}
.inv-legend i[data-n="threat"] { background: #e11d2e; }
.inv-legend i[data-n="risk"] { background: #f79009; }
.inv-legend i[data-n="minor"] { background: #1aa6c8; }
.inv-bars {
  display: flex; align-items: flex-end; gap: 2px; height: 72px; overflow-x: auto; padding-bottom: 2px;
}
.inv-bar-col { flex: 1 0 14px; min-width: 10px; height: 100%; display: flex; flex-direction: column; align-items: center; }
.inv-bar-stack {
  flex: 1; width: 100%; max-width: 18px; display: flex; flex-direction: column-reverse;
  justify-content: flex-start; border-radius: 2px 2px 0 0; overflow: hidden; background: #eef2f7;
}
.inv-bar-stack .seg { width: 100%; display: block; min-height: 0; }
.inv-bar-stack .seg.threat { background: #e11d2e; }
.inv-bar-stack .seg.risk { background: #f79009; }
.inv-bar-stack .seg.minor { background: #1aa6c8; }
.inv-bar-col em { font-style: normal; font-size: 9px; color: #98a2b3; margin-top: 2px; white-space: nowrap; }
.inv-body { display: flex; flex-direction: column; min-height: 0; flex: 1; overflow: hidden; }
.inv-cats {
  display: flex; gap: 0; border-bottom: 1px solid var(--line); padding: 0 8px; flex-shrink: 0;
}
.inv-cats button {
  border: 0; background: none; padding: 12px 14px; font-size: 13px; font-weight: 600; color: var(--muted);
  border-bottom: 2px solid transparent; margin-bottom: -1px;
}
.inv-cats button.on { color: #e11d2e; border-bottom-color: #e11d2e; }
.inv-bars { height: 120px; }
.inv-cats em { font-style: normal; margin-left: 4px; color: #98a2b3; font-variant-numeric: tabular-nums; }
.inv-topics {
  display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin: 0 0 10px; padding: 0 8px;
}
.inv-topics-lab { font-size: 12px; color: #98a2b3; font-weight: 650; }
.inv-etype-td { display: flex; flex-wrap: wrap; gap: 4px; align-items: center; }
.inv-etype { font-size: 12.5px; }
.src-chip {
  font-style: normal; font-size: 10.5px; font-weight: 700; padding: 1px 6px; border-radius: 999px;
  background: #eef2f7; color: #475467;
}
.src-chip.sysmon { background: #e0f2fe; color: #0369a1; }
.src-chip.topic { background: #fce7f3; color: #9d174d; }
.src-eid {
  font-style: normal; font-size: 10.5px; font-weight: 700; color: #667085;
  font-variant-numeric: tabular-nums;
}
.inv-layout { display: grid; grid-template-columns: 1fr; min-height: 0; flex: 1; overflow: hidden; }
.inv-layout.open { grid-template-columns: minmax(0, 1.35fr) minmax(360px, .85fr); }
.inv-list {
  display: flex; flex-direction: column; min-height: 0; min-width: 0;
  overflow: hidden; background: #fff;
}
.inv-list-scroll { flex: 1; min-height: 0; overflow: auto; }
.inv-list .list-pager { flex-shrink: 0; }
.inv-busy-hint { margin: 0 0 8px; padding: 0 4px; }
.inv-list-scroll.dim { opacity: 0.55; pointer-events: none; }
.inv-list .empty, .inv-list .ov-empty { margin: auto; padding: 48px 24px; text-align: center; }
.inv-list table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
.inv-list th {
  text-align: left; padding: 9px 12px; background: #f5f8fc; border-bottom: 1px solid var(--line);
  color: var(--muted); font-weight: 650; position: sticky; top: 0; z-index: 1;
}
.inv-list td { padding: 8px 12px; border-bottom: 1px solid #eef2f7; vertical-align: middle; }
.inv-list tr:hover td { background: #f8fafc; }
.inv-list tr.active td { background: #e8f6fb; }
.nat {
  display: inline-flex; padding: 1px 7px; border-radius: 6px; font-size: 11px; font-weight: 700;
  background: #f1f5f9; color: #475569;
}
.nat[data-n="threat"] { background: #fee2e2; color: #b91c1c; }
.nat[data-n="risk"] { background: #fff7ed; color: #c2410c; }
.nat[data-n="surface"] { background: #f3e8ff; color: #7e22ce; }
.nat[data-n="minor"] { background: #e0f2fe; color: #0369a1; }
.inv-detail {
  border-left: 1px solid var(--line); background: #fff;
  display: flex; flex-direction: column; min-height: 0; overflow: hidden;
}
.inv-dh {
  display: flex; justify-content: space-between; gap: 10px; padding: 14px 16px 12px;
  border-bottom: 1px solid var(--line); flex-shrink: 0; background: linear-gradient(180deg, #f8fafc, #fff);
}
.inv-dh b { display: block; font-size: 14px; line-height: 1.4; font-weight: 700; }
.inv-dh small { color: var(--muted); font-size: 12px; }
.inv-dtabs {
  display: flex; gap: 2px; padding: 0 12px; border-bottom: 1px solid var(--line); flex-shrink: 0; background: #fff;
}
.inv-dtabs button {
  border: 0; background: none; padding: 11px 14px; font-size: 13px; font-weight: 600; color: var(--muted);
  border-bottom: 2px solid transparent; margin-bottom: -1px;
}
.inv-dtabs button.on { color: #c56a00; border-bottom-color: #e67e22; }
.inv-dbody { padding: 14px 16px 18px; overflow: auto; flex: 1; min-height: 0; background: #f7f9fc; }
.inv-g {
  margin-bottom: 12px; background: #fff; border: 1px solid #e8eef6; border-radius: 10px;
  padding: 12px 14px; box-shadow: 0 1px 2px rgba(15,30,55,.03);
}
.inv-g h5 {
  margin: 0 0 10px; font-size: 12px; color: #475569; font-weight: 700;
  letter-spacing: .02em; padding-bottom: 8px; border-bottom: 1px dashed #e8eef6;
}
.inv-kv { display: flex; flex-direction: column; gap: 0; }
.inv-kv-row {
  display: grid; grid-template-columns: 100px minmax(0, 1fr); gap: 10px; align-items: start;
  padding: 8px 0; border-bottom: 1px solid #f1f5f9;
}
.inv-kv-row:last-child { border-bottom: 0; padding-bottom: 0; }
.inv-kv-row.wide { grid-template-columns: 1fr; gap: 4px; }
.inv-kv-row > span { color: #98a2b3; font-size: 12px; font-weight: 600; padding-top: 1px; }
.inv-kv-row > strong {
  font-size: 13px; font-weight: 550; color: var(--ink); word-break: break-all;
  display: flex; gap: 8px; align-items: flex-start; line-height: 1.45;
}
.inv-dacts { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 4px; }
.attck-recent { margin-top: 0; }
.attck-recent .panel-hd { align-items: flex-end; }
.attck-recent table { width: 100%; border-collapse: collapse; font-size: 13px; }
.attck-recent th {
  text-align: left; padding: 10px 12px; background: #fafbfd; border-bottom: 1px solid var(--line);
  color: var(--muted); font-weight: 650; font-size: 12px;
}
.attck-recent td { padding: 10px 12px; border-bottom: 1px solid #eef2f7; vertical-align: middle; }
.attck-recent tr:hover td { background: #f8fafc; }
.inv-chain { display: flex; flex-direction: column; gap: 0; }
.inv-cnode {
  display: grid; grid-template-columns: 16px 1fr; gap: 10px; padding: 10px 8px;
  border-left: 2px solid #e2e8f0; margin-left: 6px; position: relative;
}
.inv-cnode .dot {
  width: 10px; height: 10px; border-radius: 50%; background: #94a3b8; margin-top: 4px;
  box-shadow: 0 0 0 3px #f1f5f9;
}
.inv-cnode.on { background: #fff7ed; border-radius: 8px; border-left-color: #e67e22; }
.inv-cnode.on .dot { background: #e67e22; box-shadow: 0 0 0 3px #ffedd5; }
.inv-cnode.miss { opacity: .7; }
.inv-cnode b { display: block; font-size: 13px; }
.inv-cnode span { font-size: 12px; color: var(--muted); }
.inv-cnode small { display: block; font-size: 11px; color: #667085; margin-top: 2px; word-break: break-all; }
.inv-raw {
  margin: 0 0 10px; padding: 12px; background: #0f1724; color: #e2e8f0; border-radius: 8px;
  font-size: 11.5px; line-height: 1.45; overflow: auto; max-height: 480px; white-space: pre-wrap; word-break: break-all;
}


@media (max-width: 1100px) {
  .app { grid-template-columns: 76px 1fr; }
  .workspace.menu-pinned { padding-left: 200px; }
  .ov-kpis, .ov-kpis-4, .focus-grid, .host-summary, .attck-bottom { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .settings-page { overflow: auto; }
  .settings-rules-panel { min-height: 320px; }
  .ov-grid, .event-layout, .deploy-grid, .tv-body, .inv-layout.open, .inv-fg { grid-template-columns: 1fr; }
  .tv-side, .snap-detail { position: static; max-height: none; }
  .tv-body { grid-template-rows: auto; flex: none; min-height: 0; }
  .tv-body > .tv-canvas { min-height: 480px; }
  .tvf-rule { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .tvf-rule-item.span2, .tvf-rule-item.span3, .tvf-rule-item.span4 { grid-column: span 1; }
  .tvf-rule > div:nth-child(2) { border-right: 0; }
}
@media (min-width: 861px) and (max-width: 1100px) {
  .rules-layout { grid-template-columns: minmax(0, 1.15fr) minmax(360px, .85fr); }
}
@media (max-width: 860px) {
  .rules-page { overflow: auto; }
  .mem-yara-layout { overflow: visible; }
  .rules-layout { grid-template-columns: 1fr; overflow: visible; }
  .rules-layout > .panel.fill { max-height: 58vh; min-height: 360px; }
  .rule-editor { max-height: none; overflow: visible; }
  .split { grid-template-columns: 1fr; }
  .term-pane { max-height: 220px; }
}
.ai-page {
  display: flex; flex-direction: column; min-height: 0; gap: 10px;
  overflow: hidden; /* 吃满视口，空白交给下方列表撑开 */
}
.ai-page > .page-hd { flex-shrink: 0; margin-bottom: 0; }
.ai-status-bar {
  display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px 16px;
  align-items: center; font-size: 12px; flex-shrink: 0;
}
.ai-status-main { display: flex; flex-wrap: wrap; gap: 8px 12px; align-items: center; }
.ai-status-skills { font-size: 11px; }
.ai-layout {
  flex: 1 1 auto; min-height: 0;
  display: grid; grid-template-columns: minmax(280px, 360px) minmax(0, 1fr); gap: 12px;
}
.ai-host-pane, .ai-result-pane {
  min-height: 0; display: flex; flex-direction: column; overflow: hidden;
}
.ai-host-pane .panel-hd, .ai-result-pane .panel-hd {
  display: flex; justify-content: space-between; align-items: center; gap: 8px;
  padding: 12px 14px; border-bottom: 1px solid var(--line); flex-shrink: 0;
}
.ai-host-pane .panel-hd.tight { padding-top: 8px; padding-bottom: 6px; }
.ai-host-pane h3 em { font-style: normal; color: var(--muted); margin-left: 4px; }
.ai-only-online { font-size: 12px; color: var(--muted); display: flex; align-items: center; gap: 4px; }
.ai-host-list { flex: 1; min-height: 0; overflow: auto; padding: 8px; }
.ai-host-row {
  width: 100%; display: flex; align-items: center; gap: 10px; text-align: left;
  border: 1px solid transparent; background: #fff; border-radius: 10px; padding: 10px 12px;
  cursor: pointer; margin-bottom: 6px;
}
.ai-host-row:hover { background: #f8fafc; border-color: var(--line-2); }
.ai-host-row.on { background: #eff6ff; border-color: #93c5fd; }
.ai-host-row.offline { opacity: .72; }
.ai-host-dot {
  width: 8px; height: 8px; border-radius: 50%; background: #cbd5e1; flex-shrink: 0;
}
.ai-host-dot.on { background: #16a34a; box-shadow: 0 0 0 3px rgba(22,163,74,.15); }
.ai-host-meta { flex: 1; min-width: 0; }
.ai-host-meta b { display: block; font-size: 13px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ai-host-meta small { color: var(--muted); font-size: 11px; }
.ai-host-badges em { font-style: normal; }
.ai-skill-box { border-top: 1px solid var(--line); padding: 0 8px 10px; flex-shrink: 0; max-height: 260px; overflow: auto; }
.ai-skill-matched { display: flex; flex-direction: column; gap: 6px; padding: 4px 6px 8px; }
.ai-skill-hit { display: grid; gap: 2px; }
.ai-skill-hit small { font-size: 10.5px; color: var(--muted); line-height: 1.35; padding-left: 2px; }
.ai-skill-matched .chip.on {
  background: #dbeafe; color: #1d4ed8; border-color: #93c5fd; font-weight: 650;
  justify-self: start;
}
.ai-skill-matched .chip em {
  font-style: normal; margin-left: 4px; font-size: 10px; opacity: .75;
}
.ai-skill-chips { display: flex; flex-wrap: wrap; gap: 6px; padding: 0 6px 6px; }
.ai-skill-chips .chip.dim { opacity: .35; }
.ai-skill-chips .chip.pri { border-color: #93c5fd; background: #eff6ff; }
.ai-result-body {
  flex: 1; min-height: 0; overflow: hidden;
  padding: 12px 14px 12px;
  display: flex; flex-direction: column; gap: 10px;
}
.ai-tabs {
  display: flex; flex-wrap: wrap; gap: 4px; margin: 0; padding: 3px;
  background: #f1f5f9; border-radius: 10px; border: 1px solid #e2e8f0;
  flex-shrink: 0;
}
.ai-tabs button {
  border: 0; background: transparent; color: #475569; font-size: 12.5px; font-weight: 600;
  padding: 7px 12px; border-radius: 8px; cursor: pointer; display: inline-flex; align-items: center; gap: 5px;
}
.ai-tabs button:hover { background: #fff; color: #0f172a; }
.ai-tabs button.on { background: #fff; color: #1d4ed8; box-shadow: 0 1px 2px rgba(15,23,42,.08); }
.ai-tabs button em {
  font-style: normal; font-size: 10px; background: #fee2e2; color: #b91c1c;
  padding: 1px 5px; border-radius: 999px; font-weight: 700;
}
.ai-tab-pane {
  flex: 1 1 auto; min-height: 0;
  display: flex; flex-direction: column;
  overflow: hidden;
}
.ai-tab-pane.ai-overview { overflow: auto; }
.ai-hero {
  display: grid; grid-template-columns: minmax(220px, 0.9fr) minmax(0, 1.4fr); gap: 12px;
  margin: 0; align-items: stretch; flex-shrink: 0;
}
.ai-hero-verdict {
  border: 1px solid #e8eef6; border-radius: 12px; padding: 12px 14px; background:
    linear-gradient(135deg, #f8fafc 0%, #eef6ff 100%);
  display: flex; flex-direction: column; gap: 8px; justify-content: center;
}
.ai-hero-meta { display: grid; gap: 2px; }
.ai-hero-meta b { font-size: 16px; }
.ai-hero-meta .sev-严重, .ai-hero-meta .sev-高 { color: #b91c1c; }
.ai-hero-meta .sev-中 { color: #b45309; }
.ai-hero-meta .sev-低 { color: #047857; }
.ai-hero-stats {
  display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 8px;
}
.ai-hero-stat {
  border: 1px solid #e8eef6; border-radius: 10px; background: #fff; padding: 10px 12px;
  text-align: left; cursor: pointer;
}
.ai-hero-stat:hover { border-color: #93c5fd; background: #f8fbff; }
.ai-hero-stat label { display: block; font-size: 11px; color: var(--muted); margin-bottom: 4px; }
.ai-hero-stat b { font-size: 15px; color: var(--ink); }
.ai-team-strip {
  display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 6px; margin-bottom: 12px;
}
.ai-team-pill {
  display: flex; align-items: center; gap: 8px; border: 1px solid #e8eef6; border-radius: 10px;
  background: #fff; padding: 8px 10px; min-width: 0;
}
.ai-team-pill i {
  width: 7px; height: 7px; border-radius: 50%; background: #16a34a; flex-shrink: 0;
  box-shadow: 0 0 0 3px rgba(22,163,74,.12);
}
.ai-team-pill span { flex: 1; min-width: 0; display: grid; }
.ai-team-pill b { font-size: 11.5px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.ai-team-pill small { font-size: 10.5px; color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.ai-team-pill em { font-style: normal; font-size: 10.5px; color: #027a48; flex-shrink: 0; }
.ai-board {
  display: grid; grid-template-columns: minmax(0, 1.35fr) minmax(280px, 0.85fr); gap: 12px; align-items: start;
}
.ai-board-main, .ai-board-side { display: grid; gap: 12px; }
.ai-panel {
  border: 1px solid #e8eef6; border-radius: 12px; background: #fff; padding: 10px 12px; min-width: 0;
}
.ai-panel-hd {
  display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 8px;
}
.ai-panel-hd h4 { margin: 0; font-size: 12.5px; font-weight: 700; color: #334155; }
.ai-panel-empty { margin: 8px 0; color: var(--muted); font-size: 12.5px; }
.ai-threat-preview { display: grid; gap: 6px; }
.ai-threat-row {
  display: grid; grid-template-columns: auto minmax(0, 1fr) auto; gap: 10px; align-items: start;
  width: 100%; text-align: left; border: 1px solid #eef2f7; border-radius: 10px;
  background: #fbfdff; padding: 8px 10px; cursor: pointer;
}
.ai-threat-row:hover { border-color: #93c5fd; background: #f0f7ff; }
.ai-threat-row-body { min-width: 0; display: grid; gap: 2px; }
.ai-threat-row-body b { font-size: 12.5px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ai-threat-row-body small {
  font-size: 11.5px; color: var(--muted); line-height: 1.4;
  display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden;
}
.ai-rail { list-style: none; margin: 0; padding: 0; display: grid; gap: 0; }
.ai-rail li {
  display: grid; grid-template-columns: 16px minmax(0, 1fr); gap: 10px;
  padding: 8px 0; border-bottom: 1px dashed #eef2f7;
}
.ai-rail li:last-child { border-bottom: 0; }
.ai-rail-dot {
  width: 9px; height: 9px; border-radius: 50%; margin-top: 5px; background: #94a3b8;
  box-shadow: 0 0 0 3px #e2e8f0; justify-self: center;
}
.ai-rail-dot[data-k="threat"] { background: #dc2626; box-shadow: 0 0 0 3px #fecaca; }
.ai-rail-dot[data-k="log"] { background: #2563eb; box-shadow: 0 0 0 3px #bfdbfe; }
.ai-rail-top { display: flex; align-items: center; gap: 8px; margin-bottom: 2px; }
.ai-rail time { font-size: 11px; color: var(--muted); font-variant-numeric: tabular-nums; }
.ai-rail b { display: block; font-size: 12.5px; line-height: 1.35; }
.ai-rail small { display: block; margin-top: 2px; font-size: 11.5px; color: var(--muted); line-height: 1.4; }
.ai-steps { list-style: none; margin: 0; padding: 0; display: grid; gap: 8px; }
.ai-steps li { display: grid; grid-template-columns: 22px minmax(0, 1fr); gap: 8px; align-items: start; }
.ai-step-no {
  width: 22px; height: 22px; border-radius: 50%; background: #e8f1ff; color: #1d4ed8;
  font-size: 11px; font-weight: 700; display: grid; place-items: center;
}
.ai-steps b { display: block; font-size: 12.5px; }
.ai-steps span, .ai-steps small, .ai-steps em {
  display: block; font-size: 11.5px; color: var(--muted); margin-top: 2px; line-height: 1.4;
}
.ai-steps em { font-style: normal; color: #64748b; }
.ai-meta-compact { margin: 0; display: grid; gap: 6px; }
.ai-meta-compact > div { display: grid; grid-template-columns: 64px minmax(0, 1fr); gap: 6px; font-size: 12px; }
.ai-meta-compact .full { grid-template-columns: 64px minmax(0, 1fr); }
.ai-meta-compact dt { margin: 0; color: var(--muted); }
.ai-meta-compact dd { margin: 0; line-height: 1.4; word-break: break-word; }
.ai-quick-row { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; }
.ai-quick-row button {
  border: 1px solid #e8eef6; border-radius: 8px; background: #f8fafc; padding: 8px 10px;
  font-size: 12px; cursor: pointer; text-align: left;
}
.ai-quick-row button:hover { background: #eef6ff; border-color: #93c5fd; }
.ai-log-cats, .ai-threats-head + .hint, .ai-tab-pane > .hint { flex-shrink: 0; }
.ai-log-grid {
  flex: 1 1 auto; min-height: 0;
  display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 12px; margin-top: 8px;
  align-items: stretch;
}
.ai-log-grid > div {
  border: 1px solid #e8eef6; border-radius: 10px; padding: 10px; background: #fff;
  min-height: 0; height: 100%; overflow: auto; display: flex; flex-direction: column;
}
.ai-log-grid label {
  display: block; font-size: 12px; font-weight: 650; color: var(--muted); margin-bottom: 8px; flex-shrink: 0;
}
.ai-log-grid .ai-mini-tbl { flex: 1; }
.ai-threats-head {
  display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between;
  gap: 6px 12px; margin-bottom: 8px; flex-shrink: 0;
}
.ai-threats-head label { font-size: 12px; font-weight: 650; color: var(--muted); }
.ai-threats-layout {
  flex: 1 1 auto; min-height: 0;
  display: grid; grid-template-columns: minmax(0, 1.35fr) minmax(260px, 0.9fr); gap: 12px;
  align-items: stretch;
}
.ai-threats-list {
  border: 1px solid #e8eef6; border-radius: 10px; background: #fff;
  overflow: auto; min-height: 0; height: 100%; max-height: none;
}
.ai-threat-title { display: block; font-size: 12.5px; font-weight: 650; }
.ai-threats-list td small { display: block; margin-top: 2px; font-size: 11px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 320px; }
.ai-threat-card {
  border: 1px solid #e8eef6; border-radius: 10px; padding: 12px 14px; background: #fff;
  min-height: 0; height: 100%; overflow: auto; position: static;
}
.ai-threat-card h4 { margin: 0 0 4px; font-size: 14px; line-height: 1.35; }
.ai-threat-actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; }
.pill[data-role="关键证据"] { background: #fee2e2; color: #b91c1c; }
.pill[data-role="佐证"] { background: #fffaeb; color: #b54708; }
.pill[data-role="上下文"] { background: #f1f5f9; color: #475569; }
.pill[data-ai="支撑真实攻击"] { background: #fee2e2; color: #b91c1c; }
.pill[data-ai="可疑需复核"] { background: #fffaeb; color: #b54708; }
.pill[data-ai="疑似误报/合规噪音"] { background: #eef2ff; color: #3730a3; }
.pill[data-ai="信息不足"] { background: #f1f5f9; color: #475569; }
.ai-threat-card-top {
  display: flex; align-items: center; gap: 10px; margin-bottom: 8px; flex-wrap: wrap;
}
.ai-threat-card-top b { font-size: 13px; color: #1d4ed8; }
.ai-scope-banner {
  display: flex; flex-wrap: wrap; align-items: baseline; gap: 6px 10px;
  margin: 0; padding: 8px 10px; border-radius: 10px; flex-shrink: 0;
  background: #f8fbff; border: 1px solid #dbeafe; font-size: 12px;
}
.ai-scope-banner b { color: #1e3a8a; }
.ai-scope-banner em { font-style: normal; }
.ai-think-banner {
  display: flex; flex-wrap: wrap; align-items: baseline; gap: 8px 12px;
  margin-bottom: 8px; padding: 8px 10px; border-radius: 10px;
  background: #f8fbff; border: 1px solid #dbeafe; flex-shrink: 0;
}
.ai-think-banner b { font-size: 12.5px; color: #1e3a8a; }
.ai-think { flex: 1; min-height: 0; display: flex; flex-direction: column; margin: 0; }
.ai-chain-pane, .ai-logs-pane { overflow: hidden; }
.ai-chain-board {
  flex: 1; min-height: 0; display: flex; flex-direction: column; gap: 12px; overflow: hidden;
}
.ai-chain-flow {
  display: flex; flex-wrap: wrap; align-items: stretch; gap: 8px; flex-shrink: 0;
  padding: 12px; border: 1px solid #e8eef6; border-radius: 12px; background: #fff;
}
.ai-chain-node {
  min-width: 120px; max-width: 180px; flex: 1 1 120px;
  border: 1px solid #e2e8f0; border-radius: 12px; padding: 10px 12px;
  background: #f8fafc; cursor: pointer; display: grid; gap: 2px;
}
.ai-chain-node.host { background: linear-gradient(135deg, #eff6ff, #fff); border-color: #93c5fd; }
.ai-chain-node.stage { background: #fff; }
.ai-chain-node.on { border-color: #2563eb; box-shadow: 0 0 0 2px rgba(37,99,235,.15); }
.ai-chain-node:hover { border-color: #93c5fd; }
.ai-chain-badge {
  width: fit-content; font-size: 10px; font-weight: 700; color: #1d4ed8;
  background: #dbeafe; border-radius: 999px; padding: 1px 7px; margin-bottom: 2px;
}
.ai-chain-node b { font-size: 13px; }
.ai-chain-node small, .ai-chain-node em { font-size: 11px; color: var(--muted); font-style: normal; }
.ai-chain-arrow {
  align-self: center; color: #94a3b8; font-weight: 700; font-size: 16px; flex: 0 0 auto;
}
.ai-chain-detail {
  flex: 1; min-height: 0; overflow: auto; border: 1px solid #e8eef6; border-radius: 12px;
  background: #fff; padding: 12px 14px;
}
.ai-chain-detail header { display: flex; align-items: baseline; gap: 10px; margin-bottom: 10px; }
.ai-chain-detail h4 { margin: 0; font-size: 15px; }
.ai-chain-items { display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 8px; }
.ai-chain-item {
  border: 1px solid #eef2f7; border-radius: 10px; padding: 10px; background: #fbfdff;
}
.ai-chain-item[data-k="threat"] { border-color: #fecaca; background: #fff7f7; }
.ai-chain-item[data-k="log"] { border-color: #bfdbfe; background: #f8fbff; }
.ai-chain-item-top { display: flex; justify-content: space-between; gap: 8px; margin-bottom: 4px; }
.ai-chain-item-top time { font-size: 11px; color: var(--muted); }
.ai-chain-item b { display: block; font-size: 12.5px; margin-bottom: 4px; }
.ai-chain-item p { margin: 0; font-size: 12px; color: #475569; line-height: 1.45; }
.ai-log-cats { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; margin: 0 0 8px; flex-shrink: 0; }
.ai-log-cats .chip { cursor: pointer; border: 1px solid #e2e8f0; }
.ai-log-cats .chip.on { background: #dbeafe; color: #1d4ed8; border-color: #93c5fd; font-weight: 650; }
.ai-log-cats .chip.sm { font-size: 11px; padding: 2px 8px; }
.ai-log-board {
  flex: 1; min-height: 0;
  display: grid; grid-template-columns: minmax(0, 1.35fr) minmax(280px, 0.9fr); gap: 12px;
}
.ai-log-board.has-detail {
  grid-template-columns: minmax(0, 1fr) minmax(320px, 1.05fr);
}
.ai-log-main, .ai-log-side, .ai-log-detail {
  min-height: 0; border: 1px solid #e8eef6; border-radius: 12px; background: #fff;
  display: flex; flex-direction: column; overflow: hidden; padding: 10px 12px;
}
.ai-log-table-wrap { flex: 1; min-height: 0; overflow: auto; }
.ai-log-detail { background: #f8fafc; border-color: #c7d2fe; }
.ai-log-detail-body { flex: 1; min-height: 0; overflow: auto; }
.ai-log-detail-title { margin: 0 0 4px; font-size: 14px; font-weight: 700; color: #1e293b; line-height: 1.4; }
.ai-log-kv { margin: 10px 0 0; display: grid; gap: 6px; }
.ai-log-kv > div { display: grid; grid-template-columns: 72px 1fr; gap: 8px; font-size: 12.5px; }
.ai-log-kv dt { margin: 0; color: #64748b; font-weight: 600; }
.ai-log-kv dd { margin: 0; color: #0f172a; word-break: break-word; }
.ai-log-detail-acts { display: flex; flex-wrap: wrap; gap: 8px; margin: 12px 0; }
.ai-log-raw { margin-top: 8px; font-size: 12px; color: #475569; }
.ai-log-raw pre {
  margin: 6px 0 0; max-height: 220px; overflow: auto;
  background: #0f172a; color: #e2e8f0; border-radius: 8px; padding: 10px; font-size: 11.5px;
}
.ai-mini-tbl tr.row-click { cursor: pointer; }
.ai-mini-tbl tr.row-click:hover { background: #f1f5f9; }
.ai-mini-tbl tr.on { background: #eef2ff; }
.logrules-layout {
  flex: 1; min-height: 0; overflow: hidden; padding: 4px 2px 8px;
  display: flex; flex-direction: column;
}
.logrules-body {
  flex: 1; min-height: 0; display: flex; flex-direction: column; gap: 12px;
}
.logrules-head { flex-shrink: 0; }
.logrules-meta { margin-top: 12px; }
.logrules-meta h4 { margin: 0 0 6px; font-size: 13px; color: #334155; }
.logrules-chips { display: flex; flex-wrap: wrap; gap: 6px; }
.logrules-sample {
  flex: 1; min-height: 180px; display: flex; flex-direction: column;
  border: 1px solid #e8eef6; border-radius: 12px; background: #fff; padding: 10px 12px;
  overflow: hidden;
}
.logrules-sample > .ai-panel-hd { flex-shrink: 0; }
.logrules-table-wrap {
  flex: 1; min-height: 0; overflow: auto; margin-top: 6px;
  border: 1px solid #eef2f7; border-radius: 8px;
}
.logrules-table-wrap .ai-mini-tbl { margin: 0; }
.logrules-table-wrap thead th {
  position: sticky; top: 0; z-index: 1; background: #f8fafc;
}
.ai-think-step.llm { background: #f5f3ff; }
.ai-think-step.llm.on { background: #ede9fe; box-shadow: inset 3px 0 0 #7c3aed; }
.ai-evidence-list { margin: 0; padding-left: 16px; }
.ai-evidence-list li {
  font-size: 12px; line-height: 1.45; margin-bottom: 4px;
  padding: 4px 8px; background: #f8fafc; border-radius: 6px; list-style: disc;
}
.ai-mini-tbl .sev-critical, .ai-mini-tbl .sev-高, .ai-mini-tbl .sev-严重 { background: #fee2e2; color: #b91c1c; }
.ai-mini-tbl .sev-high { background: #fee2e2; color: #b91c1c; }
.ai-mini-tbl .sev-medium, .ai-mini-tbl .sev-中 { background: #fffaeb; color: #b54708; }
.ai-mini-tbl .sev-low, .ai-mini-tbl .sev-低 { background: #ecfdf3; color: #027a48; }
.ai-verdict {
  display: inline-flex; align-items: center; padding: 4px 10px; border-radius: 8px;
  font-weight: 700; font-size: 13px; background: #f1f5f9; color: #334155; width: fit-content;
}
.ai-verdict[data-v="真实攻击"] { background: #fee2e2; color: #b91c1c; }
.ai-verdict[data-v="疑似误报"] { background: #fffaeb; color: #b54708; }
.ai-verdict[data-v="信息不足"] { background: #eef2ff; color: #3730a3; }
.ai-disp { margin: 0 0 14px; }
.ai-disp label {
  display: block; font-size: 12px; font-weight: 650; color: var(--muted); margin-bottom: 8px;
}
.ai-section-hd {
  display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between;
  gap: 8px 12px; margin-bottom: 8px; flex-shrink: 0;
}
.ai-section-hd label { font-size: 12.5px; font-weight: 700; color: #334155; margin-right: 8px; }
.ai-report-actions { display: flex; gap: 10px; align-items: center; }
.ai-entity-pane, .ai-report-pane { overflow: hidden; }
.ai-entity-board, .ai-report-board {
  flex: 1 1 auto; min-height: 0;
  display: grid; gap: 12px; align-items: stretch;
}
.ai-entity-board {
  grid-template-columns: minmax(0, 1.15fr) minmax(280px, 1fr);
}
.ai-report-board {
  grid-template-columns: minmax(0, 1.4fr) minmax(260px, 0.85fr);
}
.ai-entity-list {
  border: 1px solid #e8eef6; border-radius: 12px; background: #fff;
  overflow: auto; min-height: 0; padding: 6px;
  display: flex; flex-direction: column; gap: 4px;
}
.ai-entity-row {
  display: grid; grid-template-columns: 64px minmax(0, 1fr) auto; gap: 10px; align-items: start;
  width: 100%; text-align: left; border: 1px solid transparent; border-radius: 10px;
  background: transparent; padding: 9px 10px; cursor: pointer;
}
.ai-entity-row:hover { background: #f8fbff; border-color: #e2e8f0; }
.ai-entity-row.on { background: #eef6ff; border-color: #93c5fd; }
.ai-entity-row[data-risk="malicious"] .ai-entity-type { background: #fee2e2; color: #b91c1c; }
.ai-entity-row[data-risk="suspicious"] .ai-entity-type { background: #fffaeb; color: #b54708; }
.ai-entity-type {
  font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: .02em;
  background: #f1f5f9; color: #475569; border-radius: 7px; padding: 4px 6px; text-align: center;
}
.ai-entity-main { min-width: 0; display: grid; gap: 2px; }
.ai-entity-main b {
  font-size: 12.5px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
.ai-entity-main small {
  font-size: 11.5px; color: var(--muted); line-height: 1.4;
  display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden;
}
.ai-entity-detail {
  border: 1px solid #e8eef6; border-radius: 12px; background: #fff;
  padding: 12px 14px; min-height: 0; overflow: auto;
}
.ai-entity-detail-top {
  display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 8px;
}
.ai-entity-detail-top em { font-style: normal; font-size: 12px; color: var(--muted); }
.ai-entity-detail > h4 {
  margin: 0 0 12px; font-size: 14px; line-height: 1.4; word-break: break-all;
}
.ai-entity-grid {
  display: grid; grid-template-columns: 1fr 1fr; gap: 10px;
}
.ai-entity-box {
  border: 1px solid #eef2f7; border-radius: 10px; padding: 10px 12px; background: #fbfdff;
}
.ai-entity-box.accent { background: #fff7ed; border-color: #fed7aa; }
.ai-entity-box.advice { background: #f0fdf4; border-color: #bbf7d0; }
.ai-entity-box label {
  display: block; font-size: 11px; font-weight: 700; color: #64748b; margin-bottom: 6px;
}
.ai-entity-box p, .ai-entity-box ol { margin: 0; font-size: 12.5px; line-height: 1.55; }
.ai-entity-box ol { padding-left: 16px; display: grid; gap: 4px; }
.ai-entity-box dl { margin: 0; display: grid; gap: 6px; }
.ai-entity-box dl > div { display: grid; grid-template-columns: 52px minmax(0, 1fr); gap: 6px; font-size: 12px; }
.ai-entity-box dl .full { grid-column: 1 / -1; grid-template-columns: 52px minmax(0, 1fr); }
.ai-entity-box dt { margin: 0; color: var(--muted); }
.ai-entity-box dd { margin: 0; word-break: break-word; }
.ai-ioc-strip { margin-top: 12px; }
.ai-ioc-strip label {
  display: block; font-size: 11px; font-weight: 700; color: #64748b; margin-bottom: 6px;
}
.ai-ioc-chips { display: flex; flex-wrap: wrap; gap: 6px; }
.ai-ioc-chips .chip { max-width: 100%; overflow: hidden; text-overflow: ellipsis; }
.ai-ioc-list { margin: 0; padding-left: 0; list-style: none; display: grid; gap: 6px; }
.ai-ioc-list li { font-size: 12px; word-break: break-all; }
.ai-ioc-list code { font-size: 11.5px; background: #f1f5f9; padding: 1px 5px; border-radius: 4px; }
.ai-panel-empty.fill {
  flex: 1; display: grid; place-items: center; border: 1px dashed #e2e8f0;
  border-radius: 12px; background: #f8fafc; color: var(--muted); font-size: 13px;
}
.ai-report-doc {
  min-height: 0; height: 100%; overflow: auto;
  border: 1px solid #e8eef6; border-radius: 12px; padding: 16px 18px;
  background:
    linear-gradient(#fff, #fff) padding-box,
    linear-gradient(180deg, #eff6ff, #fff) border-box;
}
.ai-report-side {
  min-height: 0; overflow: auto; display: flex; flex-direction: column; gap: 10px;
}
.ai-report-card {
  border: 1px solid #e8eef6; border-radius: 12px; padding: 12px 14px; background: #fff;
}
.ai-report-card label {
  display: block; font-size: 11px; font-weight: 700; color: #64748b; margin-bottom: 6px;
}
.ai-report-card b { display: block; font-size: 16px; margin-bottom: 2px; }
.ai-report-card small { color: var(--muted); font-size: 12px; }
.ai-report-card p, .ai-report-card ul { margin: 0; font-size: 12.5px; line-height: 1.5; }
.ai-report-card ul { padding-left: 16px; display: grid; gap: 4px; }
.ai-report-card.verdict[data-v="真实攻击"] { background: #fef2f2; border-color: #fecaca; }
.ai-report-card.verdict[data-v="真实攻击"] b { color: #b91c1c; }
.ai-report-card.verdict[data-v="疑似误报"] { background: #fffbeb; border-color: #fde68a; }
.ai-report-card.verdict[data-v="疑似误报"] b { color: #b54708; }
.ai-report-card.verdict[data-v="信息不足"] { background: #eef2ff; border-color: #c7d2fe; }
.ai-report-card.verdict[data-v="信息不足"] b { color: #3730a3; }
.ai-mini-tbl { width: 100%; border-collapse: collapse; font-size: 12px; }
.ai-mini-tbl th, .ai-mini-tbl td {
  text-align: left; padding: 6px 8px; border-bottom: 1px solid #eef2f7; vertical-align: top;
}
.ai-mini-tbl th { color: var(--muted); font-weight: 650; background: #f8fafc; }
.ai-mini-tbl td.mono { max-width: 280px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ai-mini-tbl .pill[data-risk="malicious"] { background: #fee2e2; color: #b91c1c; }
.ai-mini-tbl .pill[data-risk="suspicious"] { background: #fffaeb; color: #b54708; }
.ai-disp-list { display: grid; gap: 8px; }
.ai-disp-row {
  display: flex; align-items: center; justify-content: space-between; gap: 12px;
  border: 1px solid #e8eef6; border-radius: 10px; padding: 10px 12px; background: #fff;
}
.ai-disp-row b { display: block; font-size: 13px; }
.ai-disp-row .mono { font-size: 12px; color: #334155; }
.ai-disp-row small { display: block; color: var(--muted); margin-top: 2px; }
.ai-deliv { display: block; color: #64748b; }
.ai-think, .ai-meta, .ai-timeline, .ai-hard { margin: 0 0 14px; }
.ai-think label, .ai-meta label, .ai-timeline label, .ai-hard label {
  display: block; font-size: 12px; font-weight: 650; color: var(--muted); margin-bottom: 8px;
}
.ai-think-layout {
  flex: 1; min-height: 0;
  display: grid; grid-template-columns: minmax(180px, 0.9fr) minmax(0, 1.4fr); gap: 0;
  border: 1px solid #e8eef6; border-radius: 12px; overflow: hidden; background: #fff;
}
.ai-think-steps {
  display: flex; flex-direction: column; gap: 0; border-right: 1px solid #e8eef6; background: #f8fafc;
  max-height: none; height: 100%; overflow: auto; min-height: 0;
}
.ai-think-step {
  text-align: left; border: 0; border-bottom: 1px solid #eef2f7; background: transparent;
  padding: 10px 12px; cursor: pointer;
}
.ai-think-step:hover { background: #eef6ff; }
.ai-think-step.on { background: #e8f1ff; box-shadow: inset 3px 0 0 #2563eb; }
.ai-think-step b { display: block; font-size: 12.5px; color: var(--ink); }
.ai-think-step small { color: var(--muted); font-size: 11px; }
.ai-think-detail { padding: 12px 14px; min-height: 0; height: 100%; overflow: auto; }
.ai-think-detail h4 { margin: 0 0 4px; font-size: 14px; }
.ai-think-block { margin-top: 10px; }
.ai-think-block label {
  display: block; font-size: 11px; font-weight: 700; color: #64748b; margin-bottom: 4px; text-transform: none;
}
.ai-think-block p, .ai-think-block ul { margin: 0; font-size: 12.5px; line-height: 1.55; }
.ai-think-block ul { padding-left: 16px; }
.ai-meta-dl {
  display: grid; grid-template-columns: 1fr 1fr; gap: 8px 12px; margin: 0;
  border: 1px solid #e8eef6; border-radius: 10px; padding: 10px 12px; background: #fff;
}
.ai-meta-dl > div { display: grid; grid-template-columns: 72px 1fr; gap: 6px; align-items: start; }
.ai-meta-dl .span2 { grid-column: 1 / -1; }
.ai-meta-dl dt { margin: 0; color: var(--muted); font-size: 12px; }
.ai-meta-dl dd { margin: 0; font-size: 12.5px; }
.ai-mini-tbl tr { cursor: pointer; }
.ai-mini-tbl tr.on td { background: #eef6ff; }
.ai-hard ul { margin: 0; padding-left: 18px; display: grid; gap: 6px; }
.ai-hard li { font-size: 12.5px; }
.ai-hard li b { margin-right: 6px; }
.ai-used-skills { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; margin-bottom: 12px; }
.ai-used-skills label { font-size: 12px; color: var(--muted); margin-right: 4px; }
.ai-tab-pane:has(.ai-disp) { overflow: auto; }
.ai-md {
  font-size: 13.5px; line-height: 1.7; color: #0f172a;
}
.ai-md h1, .ai-md h2, .ai-md h3 {
  margin: 16px 0 10px; font-size: 15px; font-weight: 700; color: #0f172a;
  padding-bottom: 6px; border-bottom: 1px solid #eef2f7;
}
.ai-md h1 { font-size: 18px; border-bottom-color: #dbeafe; }
.ai-md h2:first-child, .ai-md h1:first-child { margin-top: 0; }
.ai-md p { margin: 0 0 10px; }
.ai-md ul { margin: 0 0 12px; padding-left: 18px; display: grid; gap: 4px; }
.ai-md li { line-height: 1.55; }
.ai-md code {
  font-size: 12px; background: #f1f5f9; padding: 1px 6px; border-radius: 4px;
  border: 1px solid #e2e8f0; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
.ai-md strong, .ai-md b { color: #0f172a; }
.ai-extra { margin-top: 12px; font-size: 12px; }
.ai-extra ul { margin: 8px 0 0; padding-left: 18px; }
.ai-busy, .ai-empty {
  flex: 1; min-height: 0; display: grid; place-content: center; gap: 10px;
  text-align: center; padding: 40px 20px; color: var(--muted);
}
.ai-spinner {
  width: 28px; height: 28px; margin: 0 auto; border-radius: 50%;
  border: 3px solid #e2e8f0; border-top-color: #2563eb; animation: ai-spin .8s linear infinite;
}
@keyframes ai-spin { to { transform: rotate(360deg); } }
.pill.ok { background: #ecfdf3; color: #027a48; }
.pill.warn { background: #fffaeb; color: #b54708; }
.pill.danger { background: #fee2e2; color: #b91c1c; }
@media (max-width: 1200px) {
  .ai-team-strip { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .ai-hero { grid-template-columns: 1fr; }
  .ai-hero-stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .ai-board { grid-template-columns: 1fr; }
}
@media (max-width: 1100px) {
  .ai-layout { grid-template-columns: 1fr; }
  .ai-think-layout { grid-template-columns: 1fr; }
  .ai-think-steps { border-right: 0; border-bottom: 1px solid #e8eef6; max-height: 180px; }
  .ai-meta-dl { grid-template-columns: 1fr; }
  .ai-log-grid, .ai-log-board, .ai-threats-layout, .ai-entity-board, .ai-report-board { grid-template-columns: 1fr; }
  .ai-threat-card { position: static; }
  .ai-entity-grid { grid-template-columns: 1fr; }
}

/* ============================================================
   Tech-console visual layer — presentation only.
   Palette: graphite sidebars + vermilion accent, warm-sand and
   slate data cards, blue data bars (per reference screens).
   Appended last so it wins at equal specificity. No display/flex/
   height/overflow rules are touched; layout and behavior unchanged.
   ============================================================ */

/* Brand + primary rail: graphite with vermilion neon */

/* Workspace: faint blueprint grid, purely decorative */
.workspace {
  background-color: var(--bg);
  background-image:
    linear-gradient(rgba(90, 90, 100, .03) 1px, transparent 1px),
    linear-gradient(90deg, rgba(90, 90, 100, .03) 1px, transparent 1px);
  background-size: 26px 26px;
}

/* Section headers */
.overview > .page-hd .live-hint {
  background: #f1f5f9; color: #334155; border: 1px solid #cbd5e1;
}
.overview > .page-hd .live-hint.on {
  background: #dcfce7; color: #064e3b; border-color: #86efac;
}
.overview > .page-hd .ghost-btn {
  background: #fff; color: var(--ink-2); border-color: var(--line);
}
.overview > .page-hd .ghost-btn:hover { background: #f9fafb; }

/* Panels */
.panel { border-color: #e4e7ec; box-shadow: 0 4px 20px rgba(28, 30, 36, .06); }
.panel-hd { background: linear-gradient(180deg, #fcfcfd, #ffffff); border-bottom-color: #eceef2; }
.panel-hd h3 { color: #2b3038; }

/* Buttons + form controls */
.btn { border-radius: 8px; transition: background .16s, border-color .16s, color .16s, box-shadow .16s; }
.btn:hover { border-color: #f0b6a0; color: #c8451e; background: #fef7f4; }
.btn.primary {
  background: linear-gradient(135deg, #f2683a, #cf471e);
  border-color: #cf471e;
  color: #fff;
  box-shadow: 0 4px 12px rgba(226, 86, 44, .3), inset 0 1px 0 rgba(255, 255, 255, .2);
}
.btn.primary:hover:not(:disabled) { background: linear-gradient(135deg, #e2562c, #b93d18); }
.field, .search, select { border-color: #d7dbe2; border-radius: 8px; background: #fff; }
.field:focus, .search:focus, select:focus {
  border-color: #e2562c; box-shadow: 0 0 0 3px rgba(226, 86, 44, .14); outline: none;
}

/* Tables */
th {
  background: linear-gradient(180deg, #f5f6f8, #eef0f3);
  color: #575f6c;
  border-bottom-color: #dfe2e8;
  letter-spacing: .02em;
}
td { border-bottom-color: #eceef2; }
tbody tr:nth-child(even) td { background: #fafbfc; }
.row-click:hover td, tbody tr:hover td { background: #fdf0ea; }

/* Overview fleet strip + warm-sand / slate data cards */

/* Blue data bars (ref. threat bar / trend columns) */

/* Toasts + dialogs */
.dlg { box-shadow: 0 24px 70px rgba(12, 14, 20, .34); }
.dlg h3 { color: #20242b; }
.dlg-mask { background: rgba(14, 16, 22, .55); backdrop-filter: blur(3px); }

/* ============================================================
   Layout & interaction refinement layer — visual only.
   Fold controls use native <details>; no JS state, no business
   logic touched. No display/flex/height/overflow changes.
   ============================================================ */

/* ---- Fold / disclosure arrows (native details) ---- */
.rules-bulk-fold, .ui-fold { border: 1px solid #e4e7ec; border-radius: 12px; background: #fbfcfd; }
.rules-bulk-fold { border: 0; padding: 0; background: transparent; width: 100%; align-self: stretch; text-align: left; }
.rules-fold-sum, .ui-fold-sum {
  list-style: none; cursor: pointer; user-select: none;
  display: flex; align-items: center; justify-content: flex-start; gap: 8px;
  width: 100%; box-sizing: border-box; text-align: left;
  font-size: 12.5px; font-weight: 700; color: #475467;
  padding: 8px 12px; border-radius: 9px; transition: background .15s, color .15s;
}
.rules-fold-sum::-webkit-details-marker, .ui-fold-sum::-webkit-details-marker { display: none; }
.rules-fold-sum:hover, .ui-fold-sum:hover { background: #f2f4f7; color: #20242b; }
.rules-fold-sum .fold-caret, .ui-fold-sum .fold-caret {
  width: 14px; height: 14px; flex: 0 0 14px;
  background: currentColor;
  -webkit-mask: url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='2.4' stroke-linecap='round' stroke-linejoin='round'><path d='M9 18l6-6-6-6'/></svg>") no-repeat center/contain;
  mask: url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='2.4' stroke-linecap='round' stroke-linejoin='round'><path d='M9 18l6-6-6-6'/></svg>") no-repeat center/contain;
  transition: transform .18s ease; opacity: .7;
}
details[open] > .rules-fold-sum .fold-caret, details[open] > .ui-fold-sum .fold-caret { transform: rotate(90deg); }
.rules-fold-note, .ui-fold-note {
  font-style: normal; margin-left: auto; font-size: 10.5px; font-weight: 600;
  color: #98a2b3; background: #f2f4f7; padding: 2px 9px; border-radius: 999px;
}
.rules-bulk-fold[open] > .rules-fold-sum { margin-bottom: 10px; }
.ui-fold > .ui-fold-sum { margin: -2px -2px 10px; font-size: 14px; color: #20242b; padding-bottom: 10px; }
.deploy-fold > .ui-fold-sum { color: #344054; }
.wl-kind-fold { margin-top: 14px; }
.wl-kind-fold > .rules-fold-sum { padding: 8px 0; }
.wl-kind-fold[open] > .rules-fold-sum { margin-bottom: 8px; }

/* ---- Empty states: subtle icon + guided copy ---- */
.empty, .empty.sm {
  color: #98a2b3; font-size: 12.5px; line-height: 1.7;
  padding-top: 4px;
}
.rule-editor > .hint:first-of-type {
  position: relative; padding: 16px 16px 16px 52px; margin: 16px 20px 0 !important;
  background: linear-gradient(120deg, #fff8f5, #fffdfc);
  border: 1px dashed #f0c4b4; border-radius: 12px; color: #87564a;
}
.rule-editor > .hint:first-of-type::before {
  content: ''; position: absolute; left: 16px; top: 50%; transform: translateY(-50%);
  width: 24px; height: 24px; background: #e2562c; opacity: .85;
  -webkit-mask: url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'><path d='M12 20h9'/><path d='M16.5 3.5a2.1 2.1 0 013 3L7 19l-4 1 1-4z'/></svg>") no-repeat center/contain;
  mask: url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'><path d='M12 20h9'/><path d='M16.5 3.5a2.1 2.1 0 013 3L7 19l-4 1 1-4z'/></svg>") no-repeat center/contain;
}

/* ---- Tables: denser rows ---- */
th { padding: 10px 12px; font-size: 12px; white-space: nowrap; }
td { padding: 9px 12px; font-size: 12.5px; }

/* ---- Buttons: visual hierarchy (primary solid / secondary outline) ---- */
.btn { font-weight: 600; letter-spacing: .01em; }
.btn:not(.primary):not(.danger-outline):not(.danger-ghost):not(.ghost) {
  background: #fff; border-color: #d0d5dd; color: #344054;
}
.btn:not(.primary):not(.danger-outline):not(.danger-ghost):not(.ghost):hover {
  border-color: #e2562c; color: #c2410c; background: #fff8f5;
}
.btn.sm { font-size: 12px; }

/* ---- Overview quick-category cards: auto-fit wrap ---- */
.quick-cats, .ev-quick-row, [class*='quick-cat'] { row-gap: 8px; }

/* ---- Long page headers: comfortable description width ---- */

/* ---- Rule subnav tabs: cleaner pill style ---- */
.rules-subnav { gap: 6px; }
.rules-tab { font-weight: 650; }

/* ---- Danger actions: clear but not loud ---- */
.btn.danger-outline, .btn.danger-ghost {
  color: #c4321a; border-color: #f0b6a6;
}
.btn.danger-outline:hover, .btn.danger-ghost:hover {
  background: #fff3ef; border-color: #e2562c; color: #a82a15;
}

/* ---- Generic empty states: a soft dashed frame ---- */
.table-scroll > .empty, .panel > .empty {
  margin: 18px; padding: 26px 16px; border-radius: 12px;
  border: 1px dashed #e4e7ec; background: #fcfcfd;
}

/* ---- Semantic severity palette ----
   Five distinguishable levels, independent of the brick-red brand.
   Applies to .sev badges, threat bars and timeline dots. ---- */
.sev {
  display: inline-flex; align-items: center; gap: 5px;
  padding: 2px 9px; border-radius: 6px; font-size: 11.5px; font-weight: 700;
  line-height: 1.6; white-space: nowrap;
}
.sev::before {
  content: ''; width: 6px; height: 6px; border-radius: 50%; background: currentColor;
}
.sev[data-s=critical] { color: var(--sev-critical); background: var(--sev-critical-bg); }
.sev[data-s=high]     { color: var(--sev-high);     background: var(--sev-high-bg); }
.sev[data-s=medium]   { color: var(--sev-medium);   background: var(--sev-medium-bg); }
.sev[data-s=low]      { color: var(--sev-low);      background: var(--sev-low-bg); }
.sev[data-s=info]     { color: var(--sev-info);     background: var(--sev-info-bg); }

/* Threat bars: align the four levels to the same palette */

/* Timeline dots: one dot color per level */
.tl-card[data-s="critical"] .tl-dot { background: var(--sev-critical); box-shadow: 0 0 0 3px var(--sev-critical-bg); }
.tl-card[data-s="high"] .tl-dot     { background: var(--sev-high);     box-shadow: 0 0 0 3px var(--sev-high-bg); }
.tl-card[data-s="medium"] .tl-dot   { background: var(--sev-medium);   box-shadow: 0 0 0 3px var(--sev-medium-bg); }
.tl-card[data-s="low"] .tl-dot      { background: var(--sev-low);      box-shadow: 0 0 0 3px var(--sev-low-bg); }

/* ---- Timeline view switch + process tree ---- */
.tl-view-switch {
  display: flex; align-items: center; gap: 6px; margin: 0 0 12px;
  padding: 4px; background: #eef0f3; border-radius: 10px; width: fit-content;
}
.tlv {
  border: 0; background: transparent; padding: 6px 16px; border-radius: 7px;
  font-size: 12.5px; font-weight: 650; color: #667085; transition: background .15s, color .15s, box-shadow .15s;
}
.tlv:hover { color: #20242b; }
.tlv.on { background: #fff; color: #c2410c; box-shadow: 0 1px 4px rgba(20,22,28,.1); }
.tlv em { font-style: normal; margin-left: 6px; font-size: 10.5px; color: #98a2b3; background: #f2f4f7; border-radius: 999px; padding: 1px 7px; }
.tlv.on em { color: #c2410c; background: #fff1ea; }
.tlv-legend { display: inline-flex; align-items: center; gap: 6px; margin-left: 12px; font-size: 11px; color: #98a2b3; }
.tlv-legend i { width: 7px; height: 7px; border-radius: 50%; display: inline-block; }
.tlv-legend i[data-k=proc] { background: #12b76a; }
.tlv-legend i[data-k=net] { background: #2e90fa; }
.tlv-legend i[data-k=file] { background: #7a5af8; }
.tlv-legend i[data-k=persist] { background: #f79009; }
.tlv-legend i[data-k=alert] { background: #e2562c; }

.tl-tree-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; margin-bottom: 14px; }
.tl-tree-head h3 { margin: 0 0 2px; font-size: 15px; }
.tl-tree { display: flex; flex-direction: column; gap: 10px; }
.tl-tree-node { border: 1px solid #e4e7ec; border-radius: 10px; background: #fff; overflow: hidden; margin-left: 0; }
.tl-tree-node.child { border-style: dashed; background: #fcfcfd; }
.tpn-row { display: flex; align-items: center; gap: 9px; padding: 10px 14px; cursor: pointer; transition: background .14s; }
.tpn-row:hover { background: #f9fafb; }
.tpn-caret { display: inline-block; width: 12px; color: #98a2b3; font-size: 15px; line-height: 1; transition: transform .16s; }
.tpn-caret.open { transform: rotate(90deg); color: #c2410c; }
.tpn-branch { color: #c8ccd3; font-family: monospace; }
.tpn-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--sev-info); flex: 0 0 8px; }
.tl-tree-node[data-s=critical] > .tpn-row .tpn-dot { background: var(--sev-critical); }
.tl-tree-node[data-s=high] > .tpn-row .tpn-dot { background: var(--sev-high); }
.tl-tree-node[data-s=medium] > .tpn-row .tpn-dot { background: var(--sev-medium); }
.tl-tree-node[data-s=low] > .tpn-row .tpn-dot { background: var(--sev-low); }
.tpn-name { font-size: 13px; color: #20242b; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 460px; }
.tpn-pid { font-size: 11px; color: #98a2b3; }
.tpn-count { margin-left: auto; font-style: normal; font-size: 11px; color: #667085; font-weight: 600; }
.tpn-events { padding: 4px 14px 12px 46px; border-top: 1px solid #f2f4f7; background: #fcfcfd; }
.tpn-ev { display: flex; align-items: center; gap: 10px; padding: 5px 0; font-size: 12px; color: #48505d; border-bottom: 1px dashed #eef0f3; }
.tpn-ev time { color: #98a2b3; font-variant-numeric: tabular-nums; flex: 0 0 auto; }
.tpn-ev-kind { flex: 0 0 auto; font-size: 10.5px; padding: 1px 7px; border-radius: 5px; background: #f2f4f7; color: #667085; }
.tpn-ev[data-k=proc] .tpn-ev-kind { background: #ecfdf3; color: #067647; }
.tpn-ev[data-k=net] .tpn-ev-kind { background: #eff6ff; color: #175cd3; }
.tpn-ev[data-k=file] .tpn-ev-kind { background: #f4f3ff; color: #5925dc; }
.tpn-ev[data-k=persist] .tpn-ev-kind { background: #fffaeb; color: #b54708; }
.tpn-ev[data-k=alert] .tpn-ev-kind { background: #fff4ee; color: #c2410c; }
.tpn-events .btn { margin-top: 8px; }

/* ---- Deployment: 4-step onboarding diagnostic strip ---- */
.diag-table { min-width: 660px; }
.diag-host-cell b { display: block; color: #20242b; font-size: 12.5px; }
.diag-host-meta { display: block; color: #98a2b3; font-size: 10.5px; margin-top: 2px; }
.diag-activity { color: #667085; font-size: 11.5px; line-height: 1.7; font-variant-numeric: tabular-nums; }
.diag-activity span { display: block; white-space: nowrap; }
.diag-steps { display: inline-flex; align-items: center; flex-wrap: nowrap; }
.diag-step {
  display: inline-flex; align-items: center; gap: 5px; white-space: nowrap;
  font-size: 11px; font-weight: 600; color: #98a2b3; padding-right: 12px; position: relative;
}
.diag-step:not(:last-child)::after {
  content: ''; width: 9px; height: 1px; background: #d0d5dd;
  position: absolute; right: 1px; top: 50%;
}
.diag-step i {
  display: inline-flex; align-items: center; justify-content: center;
  width: 15px; height: 15px; border-radius: 50%; font-style: normal;
  font-size: 9px; font-weight: 700; line-height: 1;
  background: #f2f4f7; color: #98a2b3; border: 1px solid #e4e7ec;
}
.diag-step.done { color: #067647; }
.diag-step.done i { background: #d1fadf; color: #067647; border-color: #a6f4c5; }
.diag-step.warn { color: #b54708; }
.diag-step.warn i { background: #fef0c7; color: #b54708; border-color: #fec84b; box-shadow: 0 0 0 3px rgba(254, 200, 75, .16); }
.diag-step.todo i { background: #f9fafb; color: #b0b7c3; }
</style>
