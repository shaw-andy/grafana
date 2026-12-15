import { type AwsUrl, encodeUrl, getLogsEndpoint, getServiceQuotasUrl, isValidAwsRegion } from './aws_url';

const AWS_CONSOLE_HOST =
  /^[a-z0-9-]+\.(?:console\.aws\.amazon\.com|console\.amazonaws-us-gov\.com|console\.amazonaws\.cn)$/;

const urlProps: AwsUrl = {
  end: '2016-12-31T16:00:00.000Z',
  start: '2016-12-31T15:00:00.000Z',
  timeType: 'ABSOLUTE',
  tz: 'UTC',
  editorString: 'fields @message',
  isLiveTail: false,
  source: ['group-A'],
};

const HOST_OVERRIDING_REGIONS = [
  'attacker.example/',
  'attacker.example#',
  'attacker.example?',
  'attacker.example\\',
  '@attacker.example/',
  'attacker.example:443/',
  'cn-attacker.example/',
  'us-gov-attacker.example#',
  'us-east-1.attacker.example/',
  'attacker.example',
  'attacker.example%2F',
  'attacker.example\uFF0F',
  'attacker\u3002example/',
  'us-east-1\n',
  ' us-east-1',
  'us-east-1/',
  '',
];

describe('getEndpoint', () => {
  it('should return the default url for normal regions', () => {
    const result = getLogsEndpoint('us-east-1');
    expect(result).toBe('us-east-1.console.aws.amazon.com');
  });

  it('should return the us-gov url for us-gov regions', () => {
    const result = getLogsEndpoint('us-gov-east-1');
    expect(result).toBe('us-gov-east-1.console.amazonaws-us-gov.com');
  });

  it('should return the china url for cn regions', () => {
    const result = getLogsEndpoint('cn-northwest-1');
    expect(result).toBe('cn-northwest-1.console.amazonaws.cn');
  });

  it.each(HOST_OVERRIDING_REGIONS)('should return the region-less default url for %j', (region) => {
    expect(getLogsEndpoint(region)).toBe('console.aws.amazon.com');
  });
});

describe('isValidAwsRegion', () => {
  it.each(['us-east-1', 'us-gov-west-1', 'cn-northwest-1', 'ap-southeast-3', 'us-isob-east-1'])(
    'accepts %j',
    (region) => {
      expect(isValidAwsRegion(region)).toBe(true);
    }
  );

  it.each(HOST_OVERRIDING_REGIONS)('rejects %j', (region) => {
    expect(isValidAwsRegion(region)).toBe(false);
  });
});

describe('encodeUrl', () => {
  it.each(['us-east-1', 'us-gov-west-1', 'cn-northwest-1'])('builds an AWS console url for %j', (region) => {
    const url = new URL(encodeUrl(urlProps, region));
    expect(url.hostname).toMatch(AWS_CONSOLE_HOST);
    expect(url.hostname.startsWith(`${region}.`)).toBe(true);
    expect(url.searchParams.get('region')).toBe(region);
  });

  it.each(HOST_OVERRIDING_REGIONS)('falls back to the region-less AWS console for %j', (region) => {
    const url = new URL(encodeUrl(urlProps, region));
    expect(url.hostname).toBe('console.aws.amazon.com');
    expect(url.pathname).toBe('/cloudwatch/home');
    expect(url.search).toBe('');
  });
});

describe('getServiceQuotasUrl', () => {
  it('builds a regional AWS console url for a valid region', () => {
    const url = new URL(getServiceQuotasUrl('us-east-1'));
    expect(url.hostname).toBe('us-east-1.console.aws.amazon.com');
    expect(url.searchParams.get('region')).toBe('us-east-1');
  });

  it.each(HOST_OVERRIDING_REGIONS)('falls back to the region-less AWS console for %j', (region) => {
    const url = new URL(getServiceQuotasUrl(region));
    expect(url.hostname).toBe('console.aws.amazon.com');
    expect(url.search).toBe('');
  });
});
