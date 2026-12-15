const JSURL = require('jsurl');

export interface AwsUrl {
  end: string;
  start: string;
  timeType?: 'ABSOLUTE' | 'RELATIVE';
  tz?: 'local' | 'UTC';
  unit?: string;
  editorString: string;
  isLiveTail: boolean;
  source: string[];
}

const defaultURL = 'console.aws.amazon.com';
const usGovURL = 'console.amazonaws-us-gov.com';
const chinaURL = 'console.amazonaws.cn';

// The region is prepended to the console hostname, so anything other than a single DNS label
// (e.g. containing '/', '#', '?', '@', ':' or '.') could replace the host entirely.
const AWS_REGION_PATTERN = /^[a-z0-9]+(?:-[a-z0-9]+)*$/i;

export function isValidAwsRegion(region: string | undefined): region is string {
  return typeof region === 'string' && region.length <= 63 && AWS_REGION_PATTERN.test(region);
}

// Invalid regions fall back to the region-less console host, which opens the user's default region.
export function getLogsEndpoint(region: string): string {
  if (!isValidAwsRegion(region)) {
    return defaultURL;
  }
  let url = defaultURL;
  if (region.startsWith('us-gov-')) {
    url = usGovURL;
  }
  if (region.startsWith('cn-')) {
    url = chinaURL;
  }
  return `${region}.${url}`;
}

function regionQuery(region: string): string {
  return isValidAwsRegion(region) ? `?region=${encodeURIComponent(region)}` : '';
}

export function encodeUrl(obj: AwsUrl, region: string): string {
  return `https://${getLogsEndpoint(region)}/cloudwatch/home${regionQuery(
    region
  )}#logs-insights:queryDetail=${JSURL.stringify(obj)}`;
}

export function getServiceQuotasUrl(region: string): string {
  const host = isValidAwsRegion(region) ? `${region}.${defaultURL}` : defaultURL;
  return `https://${host}/servicequotas/home${regionQuery(region)}#!/services/monitoring/quotas/L-5E141212`;
}
