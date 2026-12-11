import http from 'k6/http';
import { check } from 'k6';
import { vaultToken, vaultURL } from './config.js';

const rate = Number(__ENV.RATE || 50);
const duration = __ENV.DURATION || '24h';
const preAllocatedVUs = Number(__ENV.PREALLOCATED_VUS || 20);
const maxVUs = Number(__ENV.MAX_VUS || 100);
const maxDiscoveredPaths = Number(__ENV.MAX_DISCOVERED_PATHS || 100);
const maxResponseTime = Number(__ENV.MAX_RESPONSE_TIME_MS || 1000);

if (!Number.isFinite(rate) || rate <= 0) {
  throw new Error('RATE must be greater than zero');
}
if (!Number.isInteger(preAllocatedVUs) || preAllocatedVUs < 1) {
  throw new Error('PREALLOCATED_VUS must be a positive integer');
}
if (!Number.isInteger(maxVUs) || maxVUs < preAllocatedVUs) {
  throw new Error('MAX_VUS must be an integer greater than or equal to PREALLOCATED_VUS');
}
if (!Number.isInteger(maxDiscoveredPaths) || maxDiscoveredPaths < 1) {
  throw new Error('MAX_DISCOVERED_PATHS must be a positive integer');
}
if (!Number.isFinite(maxResponseTime) || maxResponseTime <= 0) {
  throw new Error('MAX_RESPONSE_TIME_MS must be greater than zero');
}

const headers = {
  'X-Vault-Token': vaultToken,
  'Accept-Encoding': 'gzip',
};

export const options = {
  discardResponseBodies: true,
  scenarios: {
    kv_soak: {
      executor: 'constant-arrival-rate',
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
    http_req_failed: ['rate<0.01'],
    http_req_duration: [`p(95)<${maxResponseTime}`],
  },
  summaryTrendStats: ['avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'max', 'count'],
};

function configuredPaths() {
  const configured = (__ENV.SOAK_SECRET_PATHS || '')
    .split(',')
    .map((path) => path.trim().replace(/^\/+|\/+$/g, ''))
    .filter(Boolean);

  for (const path of configured) {
    if (!path.split('/').every((segment) => (
      segment.length > 0 &&
      segment.length <= 127 &&
      /^[A-Za-z0-9-]+$/.test(segment)
    ))) {
      throw new Error('SOAK_SECRET_PATHS contains an invalid secret path');
    }
  }
  return [...new Set(configured)];
}

function listMetadata(prefix) {
  const response = http.request(
    'LIST',
    `${vaultURL}/v1/kv/metadata${prefix ? `/${prefix}` : ''}`,
    null,
    {
      headers,
      responseType: 'text',
      responseCallback: http.expectedStatuses(200),
      tags: { operation: 'discover_paths' },
    },
  );
  if (response.status !== 200) {
    throw new Error(`Failed to discover secrets at ${prefix || '<root>'}: HTTP ${response.status}`);
  }

  const body = response.json();
  const keys = body && body.data && body.data.keys;
  if (!Array.isArray(keys)) {
    throw new Error(`Metadata listing at ${prefix || '<root>'} did not contain data.keys`);
  }
  return keys;
}

function discoverPaths() {
  const paths = [];
  const directories = [''];
  const visited = new Set();

  while (directories.length > 0 && paths.length < maxDiscoveredPaths) {
    const directory = directories.shift();
    if (visited.has(directory)) {
      continue;
    }
    visited.add(directory);

    for (const key of listMetadata(directory)) {
      const path = `${directory}${key}`;
      if (key.endsWith('/')) {
        directories.push(path.replace(/\/+$/, ''));
      } else {
        const response = http.get(`${vaultURL}/v1/kv/data/${path}`, {
          headers,
          responseCallback: http.expectedStatuses(200),
          tags: { operation: 'validate_discovered_path' },
        });
        if (response.status === 200) {
          paths.push(path);
          if (paths.length === maxDiscoveredPaths) {
            break;
          }
        } else if (response.status !== 404) {
          throw new Error(`Failed to validate secret ${path}: HTTP ${response.status}`);
        }
      }
    }
  }

  return paths;
}

export function setup() {
  const paths = configuredPaths();
  const discoveredPaths = paths.length > 0 ? paths : discoverPaths();
  if (discoveredPaths.length === 0) {
    throw new Error('No secrets found; seed secrets or set SOAK_SECRET_PATHS before starting');
  }
  console.log(`KV soak test loaded ${discoveredPaths.length} secret paths without writing data`);
  return { paths: discoveredPaths };
}

export default function (data) {
  const index = (__VU * 17 + __ITER) % data.paths.length;
  const path = data.paths[index];
  const selection = (__VU * 31 + __ITER) % 10;
  let response;
  let expectedStatus = 200;

  if (selection < 7) {
    response = http.get(`${vaultURL}/v1/kv/data/${path}`, {
      headers,
      responseCallback: http.expectedStatuses(expectedStatus),
      tags: { operation: 'read_data' },
    });
  } else if (selection < 9) {
    response = http.get(`${vaultURL}/v1/kv/metadata/${path}`, {
      headers,
      responseCallback: http.expectedStatuses(expectedStatus),
      tags: { operation: 'read_metadata' },
    });
  } else {
    const parent = path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '';
    response = http.request(
      'LIST',
      `${vaultURL}/v1/kv/metadata${parent ? `/${parent}` : ''}`,
      null,
      {
        headers,
        responseCallback: http.expectedStatuses(expectedStatus),
        tags: { operation: 'list_metadata' },
      },
    );
  }

  check(response, {
    'KV soak request returns HTTP 200': (result) => result.status === expectedStatus,
  });
}
