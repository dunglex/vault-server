import http from 'k6/http';
import { check } from 'k6';
import { Trend } from 'k6/metrics';
import { vaultToken, vaultURL } from './config.js';

const rate = Number(__ENV.RATE || 50);
const duration = __ENV.DURATION || '24h';
const preAllocatedVUs = Number(__ENV.PREALLOCATED_VUS || 20);
const maxVUs = Number(__ENV.MAX_VUS || 100);
const payloadBytes = Number(__ENV.PAYLOAD_BYTES || 256);
const writePathPrefix = __ENV.WRITE_PATH_PREFIX || 'k6-write-soak';
const maxResponseTime = Number(__ENV.MAX_RESPONSE_TIME_MS || 1000);
const secretWriteDuration = new Trend('secret_write_duration', true);

if (!Number.isFinite(rate) || rate <= 0) {
  throw new Error('RATE must be greater than zero');
}
if (!Number.isInteger(preAllocatedVUs) || preAllocatedVUs < 1) {
  throw new Error('PREALLOCATED_VUS must be a positive integer');
}
if (!Number.isInteger(maxVUs) || maxVUs < preAllocatedVUs) {
  throw new Error('MAX_VUS must be an integer greater than or equal to PREALLOCATED_VUS');
}
if (!Number.isInteger(payloadBytes) || payloadBytes < 1 || payloadBytes > 65536) {
  throw new Error('PAYLOAD_BYTES must be an integer from 1 to 65536');
}
if (!Number.isFinite(maxResponseTime) || maxResponseTime <= 0) {
  throw new Error('MAX_RESPONSE_TIME_MS must be greater than zero');
}
if (!writePathPrefix.split('/').every((segment) => (
  segment.length > 0 &&
  segment.length <= 127 &&
  /^[A-Za-z0-9-]+$/.test(segment)
))) {
  throw new Error('WRITE_PATH_PREFIX must contain slash-separated letters, digits, or hyphens');
}

const payload = 'x'.repeat(payloadBytes);

export const options = {
  discardResponseBodies: true,
  scenarios: {
    kv_write_soak: {
      executor: 'constant-arrival-rate',
      exec: 'writeSecret',
      rate,
      timeUnit: '1s',
      duration,
      preAllocatedVUs,
      maxVUs,
    },
  },
  thresholds: {
    checks: ['rate>0.99'],
    dropped_iterations: ['count==0'],
    'http_req_failed{operation:write_secret}': ['rate<0.01'],
    http_req_duration: [`p(95)<${maxResponseTime}`],
  },
  summaryTrendStats: ['avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'max', 'count'],
};

export function setup() {
  const response = http.get(`${vaultURL}/v1/kv/metadata`, {
    headers: { 'X-Vault-Token': vaultToken },
    responseCallback: http.expectedStatuses(200),
    tags: { operation: 'preflight' },
  });
  if (response.status !== 200) {
    throw new Error(`API preflight failed with HTTP ${response.status}`);
  }

  const runID = `${Date.now().toString(36)}-${Math.floor(Math.random() * 1e9).toString(36)}`;
  const runPrefix = `${writePathPrefix}/${runID}`;
  console.log(`Persistent KV write soak started; secrets will remain under ${runPrefix}`);
  return { runPrefix };
}

export function writeSecret(data) {
  const bucket = Math.floor(__ITER / 1000);
  const secretPath = `${data.runPrefix}/vu-${__VU}/bucket-${bucket}/secret-${__ITER}`;
  const response = http.put(
    `${vaultURL}/v1/kv/data/${secretPath}`,
    JSON.stringify({
      data: {
        run_id: data.runPrefix.split('/').pop(),
        vu: __VU,
        iteration: __ITER,
        payload,
      },
    }),
    {
      headers: {
        'X-Vault-Token': vaultToken,
        'Content-Type': 'application/json',
      },
      responseCallback: http.expectedStatuses(200),
      tags: { operation: 'write_secret' },
    },
  );

  secretWriteDuration.add(response.timings.duration);
  check(response, {
    'KV secret write responds with HTTP 200': (result) => result.status === 200,
  });
}
