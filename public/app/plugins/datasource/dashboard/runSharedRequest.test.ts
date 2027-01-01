import { firstValueFrom, of } from 'rxjs';

import { type DataSourceApi, DataTopic, LoadingState, type PanelData } from '@grafana/data';
import { getDashboardSrv, setDashboardSrv } from 'app/features/dashboard/services/DashboardSrv';

import { isSharedDashboardQuery, runSharedRequest } from './runSharedRequest';

/* eslint-disable @typescript-eslint/no-explicit-any */

describe('SharedQueryRunner', () => {
  let panelData: PanelData = {} as any;
  const origDashbaordSrv = getDashboardSrv();

  beforeEach(() => {
    setDashboardSrv({
      getCurrent: () => ({
        getPanelById: () => ({
          getQueryRunner: () => ({
            getData: () => of(panelData),
          }),
        }),
      }),
    } as any);
  });

  afterEach(() => {
    setDashboardSrv(origDashbaordSrv);
  });

  it('should identify shared queries', () => {
    expect(isSharedDashboardQuery('-- Dashboard --')).toBe(true);

    expect(isSharedDashboardQuery('')).toBe(false);
    expect(isSharedDashboardQuery(undefined as unknown as null)).toBe(false);
    expect(isSharedDashboardQuery(null)).toBe(false);

    const ds = {
      meta: {
        name: '-- Dashboard --',
      },
    } as DataSourceApi;
    expect(isSharedDashboardQuery(ds)).toBe(true);

    ds.meta!.name = 'something else';
    expect(isSharedDashboardQuery(ds)).toBe(false);
  });

  it('can filter annotation data', (done) => {
    // Get the data
    panelData = {
      state: LoadingState.Done,
      series: [{ refId: 'A', fields: [], length: 0 }],
      annotations: [{ refId: 'X', fields: [], length: 0 }],
      timeRange: panelData.timeRange,
    };

    runSharedRequest({ queries: [{ panelId: 1 }] } as any, {
      refId: 'Q',
    }).subscribe((v) => {
      expect(v).toBe(panelData);
      done();
    });
  });

  it('can move annotations to the series topic', (done) => {
    // Get the data
    panelData = {
      state: LoadingState.Done,
      series: [{ refId: 'A', fields: [], length: 0 }],
      annotations: [{ refId: 'X', fields: [], length: 0 }],
      timeRange: panelData.timeRange,
    };

    runSharedRequest({ queries: [{ panelId: 1 }] } as any, {
      refId: 'Q',
      topic: DataTopic.Annotations,
    }).subscribe((v) => {
      try {
        expect(v).toMatchInlineSnapshot(`
          {
            "annotations": undefined,
            "series": [
              {
                "fields": [],
                "length": 0,
                "refId": "X",
              },
            ],
            "state": "Done",
            "timeRange": undefined,
          }
        `);
        done();
      } catch (err) {
        done(err);
      }
    });
  });

  describe('circular panel references', () => {
    const run = jest.fn();

    function setDashboardPanels(panels: Array<{ id: number; sourcePanelId: number }>) {
      setDashboardSrv({
        getCurrent: () => ({
          getPanelById: (id: number) => {
            const panel = panels.find((p) => p.id === id);
            return (
              panel && {
                id: panel.id,
                datasource: { uid: '-- Dashboard --' },
                targets: [{ refId: 'A', panelId: panel.sourcePanelId }],
                getQueryRunner: () => ({ getData: () => of(panelData), run }),
              }
            );
          },
        }),
      } as any);
    }

    function firstResult(panelId: number, sourcePanelId: number): Promise<PanelData> {
      return firstValueFrom(
        runSharedRequest({ panelId, queries: [{ panelId: sourcePanelId }] } as any, { refId: 'Q' })
      );
    }

    beforeEach(() => {
      run.mockClear();
      panelData = { state: LoadingState.Done, series: [], timeRange: panelData.timeRange };
    });

    it('returns an error when a panel sources itself', async () => {
      setDashboardPanels([{ id: 1, sourcePanelId: 1 }]);
      const result = await firstResult(1, 1);
      expect(result.error?.message).toBe('Circular panel reference');
      expect(run).not.toHaveBeenCalled();
    });

    it('returns an error when panels source each other', async () => {
      setDashboardPanels([
        { id: 1, sourcePanelId: 2 },
        { id: 2, sourcePanelId: 3 },
        { id: 3, sourcePanelId: 1 },
      ]);
      const result = await firstResult(1, 2);
      expect(result.error?.message).toBe('Circular panel reference');
      expect(run).not.toHaveBeenCalled();
    });

    it('forwards source data when the chain does not loop', async () => {
      setDashboardPanels([{ id: 2, sourcePanelId: 3 }]);
      const result = await firstResult(1, 2);
      expect(result).toBe(panelData);
    });
  });
});
