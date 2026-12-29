import {
  assertValidAnswers,
  deriveReducerPath,
  parseGroupName,
  parseVersion,
  validateEndpoints,
  validateGroup,
  validateGroupName,
  validateReducerPath,
  validateVersion,
} from './prompts';

describe('validateGroup', () => {
  it('accepts a well-formed group', () => {
    expect(validateGroup('dashboard.grafana.app')).toBe(true);
  });

  it('rejects a group without the grafana.app suffix', () => {
    expect(validateGroup('dashboard')).toEqual(expect.stringContaining('name.grafana.app'));
  });

  it('rejects an empty string', () => {
    expect(validateGroup('')).toEqual(expect.stringContaining('name.grafana.app'));
  });

  it('rejects a group containing shell or quote characters', () => {
    expect(validateGroup('x"; touch marker; echo ".grafana.app')).toEqual(expect.stringContaining('name.grafana.app'));
  });
});

describe('validateGroupName', () => {
  it.each(['dashboard', 'notifications.alerting', 'grafana-testdata-datasource.datasource'])('accepts %s', (name) => {
    expect(validateGroupName(name)).toBe(true);
  });

  it.each([
    '',
    'Dashboard',
    'dashboard"; touch marker; echo "',
    '$(touch marker)',
    "dash'board",
    'dash/board',
    '.dash',
  ])('rejects %s', (name) => {
    expect(validateGroupName(name)).toEqual(expect.stringContaining('Group name may only contain'));
  });
});

describe('validateVersion', () => {
  it.each(['v1', 'v2', 'v0alpha1', 'v1beta2'])('accepts %s', (v) => {
    expect(validateVersion(v)).toBe(true);
  });

  it.each(['1', 'alpha1', '', 'V1', 'v', 'v1.0'])('rejects %s', (v) => {
    expect(validateVersion(v)).toEqual(expect.stringContaining('Version should be'));
  });
});

describe('validateReducerPath', () => {
  it.each(['dashboardAPI', 'dashboardAPIv0alpha1'])('accepts %s', (reducerPath) => {
    expect(validateReducerPath(reducerPath)).toBe(true);
  });

  it.each(['dashboard', 'dashboard-API', "x'; alert(1); const yAPI"])('rejects %s', (reducerPath) => {
    expect(validateReducerPath(reducerPath)).toEqual(expect.stringContaining('Reducer path should be'));
  });
});

describe('validateEndpoints', () => {
  it.each(['', 'getFoo', 'getFoo, listBar', `"getFoo", 'getBar'`])('accepts %s', (endpoints) => {
    expect(validateEndpoints(endpoints)).toBe(true);
  });

  it('rejects endpoints that would break out of the generated string literal', () => {
    expect(validateEndpoints(`getFoo'), require('child_process`)).toEqual(
      expect.stringContaining('Endpoints should be')
    );
  });
});

describe('parseGroupName', () => {
  it('derives the group name from a snapshot filename', () => {
    expect(parseGroupName('notifications.alerting.grafana.app-v0alpha1.json')).toBe('notifications.alerting');
  });

  it('drops characters a group name cannot contain', () => {
    expect(parseGroupName('injected"; touch marker; echo ".grafana.app-v1.json')).toBe('injectedtouchmarkerecho');
  });
});

describe('parseVersion', () => {
  it('derives the version from a snapshot filename', () => {
    expect(parseVersion('dashboard.grafana.app-v2beta1.json')).toBe('v2beta1');
  });

  it('returns an empty default for a malformed version', () => {
    expect(parseVersion('dashboard.grafana.app-v1;id.json')).toBe('');
  });
});

describe('deriveReducerPath', () => {
  it('camel-cases dots and hyphens into a valid identifier', () => {
    expect(deriveReducerPath('grafana-testdata-datasource.datasource', 'v0alpha1')).toBe(
      'grafanaTestdataDatasourceDatasourceAPIv0alpha1'
    );
  });
});

describe('assertValidAnswers', () => {
  const answers = {
    groupName: 'dashboard',
    group: 'dashboard.grafana.app',
    version: 'v1',
    reducerPath: 'dashboardAPIv1',
    endpoints: '',
  };

  it('accepts valid answers', () => {
    expect(() => assertValidAnswers(answers)).not.toThrow();
  });

  it('rejects an invalid group name', () => {
    expect(() => assertValidAnswers({ ...answers, groupName: 'dashboard"; touch marker; echo "' })).toThrow(
      'Group name may only contain'
    );
  });
});
