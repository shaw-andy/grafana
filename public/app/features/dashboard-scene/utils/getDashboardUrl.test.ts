import { getDashboardUrl } from './getDashboardUrl';

describe('dashboard utils', () => {
  it('Can getUrl', () => {
    const url = getDashboardUrl({ uid: 'dash-1', currentQueryParams: '?orgId=1&filter=A' });

    expect(url).toBe('/d/dash-1?orgId=1&filter=A');
  });

  it('Can getUrl with subpath', () => {
    const url = getDashboardUrl({
      uid: 'dash-1',
      subPath: '/panel-edit/2',
      currentQueryParams: '?orgId=1&filter=A',
    });

    expect(url).toBe('/d/dash-1/panel-edit/2?orgId=1&filter=A');
  });

  it('Can getUrl for a snapshot', () => {
    const url = getDashboardUrl({
      uid: 'dash-1',
      isSnapshot: true,
      currentQueryParams: '?orgId=1&filter=A',
    });

    expect(url).toBe('/dashboard/snapshot/dash-1?orgId=1&filter=A');
  });

  it('Can getUrl with slug', () => {
    const url = getDashboardUrl({
      uid: 'dash-1',
      slug: 'dash-1-slug',
      subPath: '/panel-edit/2',
      currentQueryParams: '?orgId=1&filter=A',
    });

    expect(url).toBe('/d/dash-1/dash-1-slug/panel-edit/2?orgId=1&filter=A');
  });

  it('Can getURL without shareView param', async () => {
    const url = getDashboardUrl({
      uid: 'dash-1',
      currentQueryParams: '?orgId=1&filter=A&shareView=link',
    });

    expect(url).toBe('/d/dash-1?orgId=1&filter=A');
  });

  it('does not copy a URL login credential from the current page into a shared dashboard URL', () => {
    const url = getDashboardUrl({
      uid: 'dash-1',
      slug: 'dash-1-slug',
      currentQueryParams: '?orgId=1&filter=A&auth_token=placeholder-auth-token&from=now-6h',
      updateQuery: { viewPanel: '2' },
    });

    const params = new URL('http://localhost' + url).searchParams;
    expect(params.getAll('auth_token')).toEqual([]);
    expect(url).not.toContain('placeholder-auth-token');
    expect(url).toContain('/d/dash-1/dash-1-slug');
    expect(params.get('orgId')).toBe('1');
    expect(params.get('filter')).toBe('A');
    expect(params.get('viewPanel')).toBe('2');
  });

  it('Can getUrl with params removed and added', () => {
    const url = getDashboardUrl({
      uid: 'dash-1',
      currentQueryParams: '?orgId=1&filter=A',
      updateQuery: { filter: null, new: 'A' },
    });

    expect(url).toBe('/d/dash-1?orgId=1&new=A');
  });

  it('Empty uid should be treated as a new dashboard', () => {
    const url = getDashboardUrl({
      uid: '',
      currentQueryParams: '?orgId=1&filter=A',
    });

    expect(url).toBe('/dashboard/new?orgId=1&filter=A');
  });
});
