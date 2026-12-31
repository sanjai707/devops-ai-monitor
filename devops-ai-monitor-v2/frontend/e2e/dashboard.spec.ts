import { expect, test } from '@playwright/test'

test('dashboard incident actions and approved evidence follow-up use the browser API flow', async ({ page }) => {
  const calls: Array<{ method: string; path: string; body?: unknown }> = []
  const requestedPaths: string[] = []
  let incident: Record<string, unknown> = {
    id: 1,
    fingerprint: 'browser-test',
    container_id: 'container-full-id',
    container_name: 'browser-fixture',
    type: 'container_stopped',
    severity: 'warning',
    title: 'Browser test container stopped',
    status: 'open',
    evidence: { exit_code: 137, oom_killed: false },
    created_at: '2026-11-26T10:00:00Z',
    updated_at: '2026-11-26T10:00:00Z',
    acknowledged_at: null,
    resolved_at: null,
  }
  let followups: Array<Record<string, unknown>> = []
  const investigation = {
    id: 10,
    incident_id: 1,
    status: 'completed',
    summary: 'Exit code observed; source remains unknown.',
    root_cause: 'Insufficient evidence to determine the root cause.',
    confidence: 'low',
    structured_json: {
      summary: 'Exit code observed; source remains unknown.',
      root_cause: 'Insufficient evidence to determine the root cause.',
      confidence: 'low',
      confirmed_facts: [],
      hypotheses: ['Exit code 137 is consistent with SIGKILL.'],
      evidence: ['Container inspection observed exit code 137 [INS-001].'],
      missing_information: ['No retained Docker daemon events were available.'],
      recommended_checks: ['Review Docker events around termination.'],
      suggested_remediation: [],
      requires_human_approval: true,
      what_happened: 'The container stopped.',
      what_changed: 'A stopped state was observed.',
      confidence_explanation: 'Evidence is incomplete.',
      findings: [{
        claim: 'The container was inspected after exit.',
        classification: 'confirmed_fact',
        supporting_evidence_ids: ['INS-001'],
        contradictory_evidence_ids: [],
      }],
      contradictory_evidence: [],
      read_only_checks: [{
        description: 'Review Docker lifecycle events.',
        followup_action_id: 'docker.container-events',
        reason: 'Events may add context around termination.',
        evidence_ids: ['INS-001'],
        expected_impact: 'May add timestamped lifecycle context.',
        risk_level: 'low',
        required_approval: false,
        verification_steps: ['Compare event timestamps with incident time.'],
        rollback_considerations: 'Not applicable; read-only.',
      }],
      corrective_actions: [],
      evidence_inventory: [{
        id: 'INS-001',
        source_type: 'inspection',
        container_id: 'container-full-id',
        event_timestamp: '2026-11-26T10:00:00Z',
        collection_timestamp: '2026-11-26T10:00:01Z',
        payload: { status: 'exited', exit_code: 137, oom_killed: false },
        status: 'collected',
        reliability: 'docker_inspect_snapshot',
        limitations: [],
      }],
      evidence_coverage: {
        schema_version: 'evidence-coverage-v1',
        overall_state: 'partial',
        applicable_sources: 5,
        collected_sources: 2,
        partial_sources: 1,
        stale_sources: 1,
        unavailable_sources: 1,
        not_applicable_sources: 2,
        coverage_ratio: 0.4,
        window: { start: '2026-11-26T09:50:00Z', end: '2026-11-26T10:05:00Z' },
        evaluated_at: '2026-11-26T10:01:00Z',
        note: 'Evidence coverage measures data availability and freshness, not causal confidence.',
        sources: [
          { source_type: 'incident', state: 'collected', collected_count: 1, expected_count: 1, latest_event_timestamp: '2026-11-26T10:00:00Z', latest_collection_timestamp: '2026-11-26T10:00:01Z', age_seconds: 60, freshness_status: 'fresh', truncated: false, reason: null },
          { source_type: 'inspection', state: 'collected', collected_count: 1, expected_count: 1, latest_event_timestamp: '2026-11-26T10:00:00Z', latest_collection_timestamp: '2026-11-26T10:00:01Z', age_seconds: 60, freshness_status: 'fresh', truncated: false, reason: null },
          { source_type: 'metric', state: 'partial', collected_count: 3, expected_count: 6, latest_event_timestamp: '2026-11-26T09:59:50Z', latest_collection_timestamp: '2026-11-26T10:00:01Z', age_seconds: 70, freshness_status: 'fresh', truncated: false, reason: 'Collected 3 of 6 expected metric samples.' },
          { source_type: 'docker_event', state: 'unavailable', collected_count: 0, expected_count: null, latest_event_timestamp: null, latest_collection_timestamp: '2026-11-26T10:00:01Z', age_seconds: null, freshness_status: 'unavailable', truncated: false, reason: 'No matching events in retained history.' },
          { source_type: 'log', state: 'stale', collected_count: 4, expected_count: null, latest_event_timestamp: '2026-11-26T09:45:00Z', latest_collection_timestamp: '2026-11-26T10:00:01Z', age_seconds: 960, freshness_status: 'stale', truncated: true, reason: 'Log tail limit may have truncated output.' },
          { source_type: 'operator_action', state: 'not_applicable', collected_count: 0, expected_count: null, latest_event_timestamp: null, latest_collection_timestamp: null, age_seconds: null, freshness_status: 'not_applicable', truncated: false, reason: 'No matching records supplied.' },
          { source_type: 'knowledge', state: 'not_applicable', collected_count: 0, expected_count: null, latest_event_timestamp: null, latest_collection_timestamp: null, age_seconds: null, freshness_status: 'not_applicable', truncated: false, reason: 'No matching records supplied.' },
        ],
      },
      telemetry: {
        schema_version: 'investigation-v1',
        prompt_version: 'evidence-grounded-v2',
        model_name: 'qwen2.5:3b',
        attempt: 1,
        retry_count: 0,
        outcome: 'completed',
        error_category: null,
        queue_wait_ms: 240,
        evidence_collection_ms: 180,
        inference_duration_ms: 14200,
        total_duration_ms: 14620,
        prompt_tokens: 1240,
        eval_tokens: 215,
        total_tokens: 1455,
        recorded_at: '2026-11-26T10:01:00Z',
      },
      context_compaction: {
        schema_version: 'context-compaction-v1',
        deterministic: true,
        token_estimator: 'char-div-4',
        total_token_budget: 4000,
        estimated_tokens_before: 2480,
        estimated_tokens_after: 1120,
        chars_before: 9920,
        chars_after: 4480,
        tokens_saved: 1360,
        reduction_percent: 54.8,
        budget_exceeded_by_required: false,
        never_dropped_tiers: ['incident', 'inspection', 'typed_facts', 'gap_markers', 'coverage_summary'],
        deduplicated_counts: { log: 12, docker_event: 3 },
        metric_buckets_created: 4,
        metric_samples_summarized: 24,
        retained_evidence_ids: ['INC-001', 'INS-001'],
        omitted_count: 3,
        omitted_evidence: [
          { source_type: 'log', count: 3, evidence_ids: ['LOG-020', 'LOG-021', 'LOG-022'], reason: 'source_cap_exceeded' },
        ],
      },
      evidence_facts: [
        { evidence_id: 'INS-001', source_type: 'inspection', field: 'exit_code', value: 137 },
      ],
      timeline: [],
    },
    model_name: 'qwen2.5:3b',
    investigated_at: '2026-11-26T10:01:00Z',
    error_details: null,
    attempts: 1,
    created_at: '2026-11-26T10:00:00Z',
    updated_at: '2026-11-26T10:01:00Z',
  }
  let currentInvestigation: Record<string, unknown> = investigation

  await page.route('**/api/**', async (route) => {
    const request = route.request()
    const url = new URL(request.url())
    const path = url.pathname.replace(/^\/api/, '')
    const method = request.method()
    requestedPaths.push(path)
    let body: unknown
    try {
      body = request.postDataJSON()
    } catch {
      body = undefined
    }
    calls.push({ method, path, body })

    const json = async (data: unknown, status = 200) =>
      route.fulfill({
        status,
        contentType: 'application/json',
        body: JSON.stringify(data),
      })

    if (path === '/health') {
      return json({
        api: 'ok',
        docker: { connected: true, error: null },
        ollama: { connected: true, url: 'http://ollama', model: 'qwen2.5:3b' },
      })
    }
    if (path === '/containers/fleet-snapshot') {
      return json({ containers: [], diagnostics: {}, metrics: {}, errors: {} })
    }
    if (path === '/containers' || path.startsWith('/containers?')) return json([])
    if (path === '/monitor/status') {
      return json({ running: true, poll_interval_seconds: 10, poll_count: 5, last_poll_at: null, last_error: null, containers_observed: 0 })
    }
    if (path === '/incidents' && method === 'GET') return json([incident])
    if (path === '/incidents/1/acknowledge' && method === 'POST') {
      incident = { ...incident, status: 'acknowledged', acknowledged_at: '2026-11-26T10:02:00Z' }
      return json(incident)
    }
    if (path === '/incidents/1/investigation') return json(currentInvestigation)
    if (path === '/incidents/1/investigation-followups' && method === 'GET') return json(followups)
    if (path === '/incidents/1/investigation-followups' && method === 'POST') {
      const approval = body as { source_investigation_id: number; followup_action_id: string }
      followups = [{
        id: 20,
        incident_id: 1,
        source_investigation_id: approval.source_investigation_id,
        reassessment_investigation_id: 11,
        container_id: 'container-full-id',
        action_id: approval.followup_action_id,
        status: 'collected',
        approved_by: 'dashboard operator',
        approved_at: '2026-11-26T10:03:00Z',
        collected_at: '2026-11-26T10:03:01Z',
        time_window: { start: '2026-11-26T09:50:00Z', end: '2026-11-26T10:05:00Z' },
        request: { description: 'Review Docker lifecycle events.', evidence_ids: ['INS-001'] },
        result: { item_count: 1 },
        limitations: [],
        error_details: null,
      }]
      currentInvestigation = {
        id: 11,
        incident_id: 1,
        status: 'pending',
        summary: null,
        root_cause: null,
        confidence: null,
        structured_json: null,
        model_name: 'qwen2.5:3b',
        investigated_at: null,
        error_details: null,
        attempts: 0,
        created_at: '2026-11-26T10:03:01Z',
        updated_at: '2026-11-26T10:03:01Z',
      }
      return json({
        approved: true,
        followup: followups[0],
        reassessment_queued: true,
        reassessment: currentInvestigation,
      })
    }
    if (path === '/investigations') return json([currentInvestigation])
    if (path === '/investigations/status') {
      return json({ running: true, queue_depth: 0, investigations: { pending: 0, processing: 0, completed: 1, failed: 0 }, model: 'qwen2.5:3b' })
    }
    if (path === '/knowledge' || path.startsWith('/knowledge?')) return json([])
    if (path.includes('/metric-history')) return json({ container_id: 'none', window: { start: '', end: '', minutes: 60 }, samples: [], summary: { sample_count: 0 } })
    if (path.endsWith('/metrics')) return json({ id: 'none', name: 'none', cpu_percent: 0, memory_usage_bytes: 0, memory_limit_bytes: 0, memory_percent: 0, network_rx_bytes: 0, network_tx_bytes: 0, network_interfaces: [] })
    if (path.endsWith('/diagnostics')) return json({})
    return json({ detail: 'Unmocked browser-test endpoint' }, 404)
  })

  const pageErrors: string[] = []
  page.on('pageerror', (error) => pageErrors.push(error.message))
  await page.goto('/')
  await expect(page.getByRole('heading', { name: 'Incident center', exact: true }).first()).toBeVisible()

  await expect(page.getByLabel('Investigation run telemetry')).toBeVisible()
  await expect(page.getByText('1,240 in · 215 out')).toBeVisible()
  await expect(page.getByText('evidence-grounded-v2 · investigation-v1')).toBeVisible()
  await expect(page.getByLabel('Evidence coverage')).toBeVisible()
  await expect(page.getByText('Availability & freshness only — not causal confidence')).toBeVisible()
  await expect(page.getByText('2/5 collected · 1 partial · 1 stale · 1 unavailable')).toBeVisible()
  await expect(page.getByLabel('Context compaction summary')).toBeVisible()
  await expect(page.getByText(/2,480 → 1,120 est\. tok/)).toBeVisible()
  await expect(page.getByText(/3 omitted \(Logs: 3\)/)).toBeVisible()
  await expect(page.locator('.evidence-fact-ref').first()).toContainText('INS-001 · inspection')

  await page.getByRole('button', { name: 'Ack' }).click()
  const incidentRow = page.getByRole('row').filter({ hasText: 'Browser test container stopped' })
  await expect(incidentRow.getByText('Acknowledged', { exact: true })).toBeVisible()
  expect(calls.some((call) => call.method === 'POST' && call.path === '/incidents/1/acknowledge')).toBeTruthy()

  await page.getByRole('button', { name: 'Approve collection & reassess' }).click()
  await expect(page.getByRole('heading', { name: 'Approved evidence follow-ups' })).toBeVisible()
  await expect(page.getByText('Review Docker lifecycle events.')).toBeVisible()
  await expect(page.getByText('Reassessment investigation #11')).toBeVisible()
  await expect(page.getByText(/Investigation is pending/)).toBeVisible()
  const approval = calls.find((call) => call.method === 'POST' && call.path === '/incidents/1/investigation-followups')
  expect(approval?.body).toMatchObject({
    source_investigation_id: 10,
    followup_action_id: 'docker.container-events',
    approved_by: 'dashboard operator',
  })
  expect(pageErrors).toEqual([])
})

test('deep-linked views, container/incident filters & sort, metric time ranges, and slow-model UX', async ({ page }) => {
  const metricRangeCalls: number[] = []
  const requestedPaths: string[] = []
  let investigatePostCount = 0
  const pendingSince = new Date(Date.now() - 42_000).toISOString()

  const containers = [
    { id: 'aaa111111111', name: 'zeta-worker', image: 'worker:1', status: 'running' },
    { id: 'bbb222222222', name: 'alpha-api', image: 'api:2', status: 'running' },
    { id: 'ccc333333333', name: 'old-job', image: 'job:1', status: 'exited' },
  ]
  const metricsById: Record<string, Record<string, unknown>> = {
    aaa111111111: { id: 'aaa111111111', name: 'zeta-worker', cpu_percent: 82.4, memory_usage_bytes: 500, memory_limit_bytes: 1000, memory_percent: 50, network_rx_bytes: 100, network_tx_bytes: 50, network_interfaces: ['eth0'] },
    bbb222222222: { id: 'bbb222222222', name: 'alpha-api', cpu_percent: 12.1, memory_usage_bytes: 200, memory_limit_bytes: 1000, memory_percent: 20, network_rx_bytes: 80, network_tx_bytes: 40, network_interfaces: ['eth0'] },
  }
  const diagnosticsById: Record<string, Record<string, unknown>> = {
    aaa111111111: { id: 'aaa111111111', name: 'zeta-worker', image: 'worker:1', status: 'running', running: true, paused: false, restarting: false, health_status: 'unhealthy', health_failing_streak: 2, exit_code: 0, oom_killed: false, restart_count: 5, restart_policy: 'always', started_at: null, finished_at: null, error: null },
    bbb222222222: { id: 'bbb222222222', name: 'alpha-api', image: 'api:2', status: 'running', running: true, paused: false, restarting: false, health_status: 'healthy', health_failing_streak: 0, exit_code: 0, oom_killed: false, restart_count: 0, restart_policy: 'always', started_at: null, finished_at: null, error: null },
    ccc333333333: { id: 'ccc333333333', name: 'old-job', image: 'job:1', status: 'exited', running: false, paused: false, restarting: false, health_status: null, health_failing_streak: 0, exit_code: 0, oom_killed: false, restart_count: 1, restart_policy: 'no', started_at: null, finished_at: null, error: null },
  }
  const incidents = [
    {
      id: 1,
      fingerprint: 'inc-1',
      container_id: 'aaa111111111',
      container_name: 'zeta-worker',
      type: 'high_cpu',
      severity: 'critical',
      title: 'CPU saturation spike',
      status: 'open',
      evidence: {},
      created_at: pendingSince,
      updated_at: pendingSince,
      acknowledged_at: null,
      resolved_at: null,
    },
    {
      id: 2,
      fingerprint: 'inc-2',
      container_id: 'bbb222222222',
      container_name: 'alpha-api',
      type: 'restart_notice',
      severity: 'info',
      title: 'Info notice event',
      status: 'open',
      evidence: {},
      created_at: pendingSince,
      updated_at: pendingSince,
      acknowledged_at: null,
      resolved_at: null,
    },
  ]
  const slowInvestigation = {
    id: 99,
    incident_id: 1,
    status: 'processing',
    summary: null,
    root_cause: null,
    confidence: null,
    structured_json: null,
    model_name: 'qwen2.5:3b',
    investigated_at: null,
    error_details: null,
    attempts: 1,
    created_at: pendingSince,
    updated_at: pendingSince,
  }

  await page.route('**/api/**', async (route) => {
    const request = route.request()
    const url = new URL(request.url())
    const path = url.pathname.replace(/^\/api/, '')
    const method = request.method()
    requestedPaths.push(path)
    const json = (data: unknown, status = 200) =>
      route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(data) })

    if (path === '/health') {
      return json({ api: 'ok', docker: { connected: true }, ollama: { connected: true, model: 'qwen2.5:3b' } })
    }
    if (path === '/containers/fleet-snapshot') {
      return json({ containers, diagnostics: diagnosticsById, metrics: metricsById, errors: {} })
    }
    if (path === '/containers') return json(containers)
    if (path === '/monitor/status') {
      return json({ running: true, poll_interval_seconds: 10, poll_count: 1, last_poll_at: null, last_error: null, containers_observed: 3 })
    }
    if (path.endsWith('/diagnostics')) {
      const id = path.split('/')[2]
      return json(diagnosticsById[id] || {})
    }
    if (path.endsWith('/metrics')) {
      const id = path.split('/')[2]
      return json(metricsById[id] || { detail: 'No metrics' }, metricsById[id] ? 200 : 404)
    }
    if (path.includes('/metric-history')) {
      const minutes = Number(url.searchParams.get('minutes') || '60')
      metricRangeCalls.push(minutes)
      const id = path.split('/')[2]
      return json({
        container_id: id,
        window: { start: pendingSince, end: new Date().toISOString(), minutes },
        samples: [],
        summary: {
          sample_count: 0,
          first_sample_at: null,
          last_sample_at: null,
          avg_cpu_percent: null,
          max_cpu_percent: null,
          avg_memory_percent: null,
          max_memory_percent: null,
          max_restart_count: null,
          counter_resets: 0,
        },
        rollup: {
          schema_version: 'metric-rollup-v1',
          sample_count: 12,
          poll_interval_seconds: 10,
          gap_threshold_seconds: 30,
          first_sample_at: pendingSince,
          last_sample_at: pendingSince,
          metrics: {
            cpu_percent: { min: 10, max: 94, avg: 38.5, p95: 94, last: 82.4, sample_count: 12 },
            memory_percent: { min: 40, max: 62, avg: 50.2, p95: 62, last: 50, sample_count: 12 },
            network_rx_rate_bytes_per_sec: null,
            network_tx_rate_bytes_per_sec: null,
          },
          gaps: [],
          gap_count: 1,
          counter_resets: 0,
          interpolation: 'none',
        },
        baseline_shadow: {
          schema_version: 'baseline-shadow-v1',
          method: 'rolling_median_mad',
          mode: 'shadow_only',
          affects_alerting: false,
          status: 'evaluated',
          sample_count: 12,
          min_samples_required: 7,
          fields: {},
          any_would_flag: true,
        },
      })
    }
    if (path === '/incidents') return json(incidents)
    if (path === '/incidents/1/investigation') return json(slowInvestigation)
    if (path === '/incidents/1/investigation-followups') return json([])
    if (path === '/incidents/1/investigate' && method === 'POST') {
      investigatePostCount += 1
      return json({ queued: true, investigation: slowInvestigation })
    }
    if (path === '/investigations') return json([slowInvestigation])
    if (path === '/investigations/status') {
      return json({ running: true, processing_investigation_id: 99, processing_incident_id: 1, last_error: null, last_completed_at: null, queue_depth: 2, investigations: { processing: 1 }, model: 'qwen2.5:3b' })
    }
    if (path === '/knowledge') return json([])
    return json({ detail: 'Not found' }, 404)
  })

  const pageErrors: string[] = []
  page.on('pageerror', (error) => pageErrors.push(error.message))

  // Deep-link directly into Containers view with 24h range
  await page.goto('/#/containers?range=1440&csort=cpu_desc')
  await expect(page.getByRole('heading', { level: 1, name: 'Container fleet' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Show last 24 hours' })).toHaveAttribute('aria-pressed', 'true')
  await expect.poll(() => metricRangeCalls.includes(1440)).toBeTruthy()
  await expect(page.getByText(/No persisted metric samples were recorded/i)).toBeVisible()
  await expect(page.getByLabel('Metric rollup summary')).toBeVisible()
  await expect(page.getByText('38.5% / 94.0% / 94.0%')).toBeVisible()
  await expect(page.getByText('deviation noted')).toBeVisible()
  // Verify batched fleet-snapshot polling replaced per-container fan-out requests.
  expect(requestedPaths.includes('/containers/fleet-snapshot')).toBeTruthy()
  expect(requestedPaths.some((p) => /^\/containers\/[^/]+\/(metrics|diagnostics)$/.test(p))).toBeFalsy()

  // Sort check: cpu_desc places zeta-worker (82.4%) before alpha-api (12.1%)
  const containerRows = page.locator('tbody tr')
  await expect(containerRows.first()).toContainText('zeta-worker')

  // Status filter (unhealthy) + search + clear
  await page.getByLabel('Filter containers by status').selectOption('unhealthy')
  await expect(containerRows).toHaveCount(1)
  await expect(containerRows.first()).toContainText('zeta-worker')
  await page.getByLabel('Search containers').fill('nonexistent')
  await expect(page.getByText('No containers match your filters.')).toBeVisible()
  await page.getByRole('button', { name: 'Clear filters' }).click()
  await expect(containerRows).toHaveCount(3)

  // Switch metric time range to 7d (10080 minutes) and verify URL + honest empty state
  await page.getByRole('button', { name: 'Show last 7 days' }).click()
  await expect.poll(() => metricRangeCalls.includes(10080)).toBeTruthy()
  expect(page.url()).toContain('range=10080')
  await expect(page.getByText(/during the last 7 days/i)).toBeVisible()

  // Navigate to Incidents view, filter by info severity and search
  await page.getByRole('link', { name: /Incidents/i }).click()
  await expect(page.getByRole('heading', { level: 1, name: 'Incident center' })).toBeVisible()
  expect(page.url()).toContain('#/incidents')
  await page.getByLabel('Filter incidents by severity').selectOption('info')
  await expect(page.getByText('Info notice event')).toBeVisible()
  await expect(page.getByText('CPU saturation spike')).toHaveCount(0)
  await page.getByLabel('Search incidents').fill('notice')
  await expect(page.getByText('Info notice event')).toBeVisible()
  await page.getByRole('button', { name: 'Reset' }).click()

  // Navigate to Investigations view and verify slow-model UX + disabled duplicate submit
  await page.goto('/#/investigations?incident=1')
  await expect(page.getByRole('heading', { level: 1, name: 'AI investigations' })).toBeVisible()
  const analyzingButton = page.getByRole('button', { name: 'Analyzing…' })
  await expect(analyzingButton).toBeDisabled()
  await expect(page.getByText(/Investigation is processing/i)).toBeVisible()
  await expect(page.getByText(/Queue depth: 2/i)).toBeVisible()
  await expect(page.getByLabel(/Elapsed time/i)).toBeVisible()
  expect(investigatePostCount).toBe(0)

  // Verify browser history back/forward works cleanly
  await page.getByRole('link', { name: /Overview/i }).click()
  await expect(page.getByRole('heading', { level: 1, name: 'Operations overview' })).toBeVisible()
  await page.goBack()
  await expect(page.getByRole('heading', { level: 1, name: 'AI investigations' })).toBeVisible()

  // Theme toggle: light -> persist across reload -> dark -> system
  await page.getByRole('button', { name: 'Light theme' }).click()
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light')
  await expect(page.getByRole('button', { name: 'Light theme' })).toHaveAttribute('aria-pressed', 'true')
  await page.reload()
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light')
  expect(await page.evaluate(() => localStorage.getItem('opsmonitor-theme'))).toBe('light')

  await page.getByRole('button', { name: 'Dark theme' }).click()
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
  expect(await page.evaluate(() => localStorage.getItem('opsmonitor-theme'))).toBe('dark')

  await page.getByRole('button', { name: 'System theme' }).click()
  await expect(page.getByRole('button', { name: 'System theme' })).toHaveAttribute('aria-pressed', 'true')
  expect(await page.evaluate(() => localStorage.getItem('opsmonitor-theme'))).toBe('system')

  expect(pageErrors).toEqual([])
})
