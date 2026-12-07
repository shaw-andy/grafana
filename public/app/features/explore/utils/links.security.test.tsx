import { render, screen, cleanup } from '@testing-library/react';

import {
  DataFrameType,
  type DataFrame,
  type DataLink,
  type Field,
  FieldType,
  type GrafanaConfig,
  locationUtil,
  type TimeRange,
  toDataFrame,
  dateTime,
} from '@grafana/data';
import { setTemplateSrv } from '@grafana/runtime';
import { DataLinkButton } from '@grafana/ui';

import { initTemplateSrv } from '../../../../test/helpers/initTemplateSrv';
import { updateConfig } from '../../../core/config';
import { type ContextSrv, setContextSrv } from '../../../core/services/context_srv';
import { LinkSrv, setLinkSrv } from '../../panel/panellinks/link_srv';

import { exploreDataLinkPostProcessorFactory, getFieldLinksForExplore, type ExploreFieldLinkModel } from './links';

/**
 * Spec for Explore external data links. These tests fail while field and label
 * values are inserted without the URI-encode format the link helper requests, and
 * while a same-origin result can still navigate to a session action.
 */
describe('Explore external data link interpolation', () => {
  beforeEach(() => {
    setTemplateSrv(initTemplateSrv('key', []));
    setLinkSrv(new LinkSrv());
    setContextSrv({
      hasAccessToExplore: () => true,
    } as ContextSrv);
    updateConfig({ disableSanitizeHtml: false });
    setAppSubUrl('');
  });

  afterEach(() => {
    cleanup();
    setAppSubUrl('');
  });

  describe('field values placed in a same-origin path', () => {
    it('keeps a normal path segment and does not follow a parent-directory value to logout', () => {
      const safe = requireLink(linkFromField('/app/${__value.raw}', 'checkout'));
      expect(resolvedPath(safe.href)).toBe('/app/checkout');
      expect(anchorHref(safe)).toBe(safe.href);

      const attack = linkFromField('/app/${__value.raw}', '../logout');
      const rebuilt = linkFromPostProcessor('/app/${__value.raw}', '../logout');
      if (attack) {
        expect(anchorHref(attack)).toBe(attack.href);
        expect(attack.target).toBe('_blank');
        expect(attack.onClick).toBeUndefined();
      }
      expect([sessionActionPath(attack?.href), sessionActionPath(rebuilt?.href)]).toEqual([null, null]);
    });

    it('does not follow a parent-directory value to the organization switch page', () => {
      const safe = requireLink(linkFromField('/app/${__value.raw}', 'checkout'));
      expect(resolvedPath(safe.href)).toBe('/app/checkout');

      const attack = linkFromField('/app/${__value.raw}', '../profile/switch-org/2');
      const rebuilt = linkFromPostProcessor('/app/${__value.raw}', '../profile/switch-org/2');
      expect([sessionActionPath(attack?.href), sessionActionPath(rebuilt?.href)]).toEqual([null, null]);
    });

    it('does not follow percent-encoded dot segments to logout', () => {
      const attack = linkFromField('/app/${__value.raw}', '%2e%2e/%2e%2e/logout');
      const rebuilt = linkFromPostProcessor('/app/${__value.raw}', '%2e%2e/%2e%2e/logout');
      expect([sessionActionPath(attack?.href), sessionActionPath(rebuilt?.href)]).toEqual([null, null]);
    });

    it('does not follow backslash parent-directory segments to logout', () => {
      const attack = linkFromField('/app/${__value.raw}', '..\\..\\logout');
      const rebuilt = linkFromPostProcessor('/app/${__value.raw}', '..\\..\\logout');
      expect([sessionActionPath(attack?.href), sessionActionPath(rebuilt?.href)]).toEqual([null, null]);
    });

    it('does not follow a value read through the data field proxy to logout', () => {
      const safe = requireLink(linkFromField('/app/${__data.fields.traceAttr}', 'checkout'));
      expect(resolvedPath(safe.href)).toBe('/app/checkout');

      const attack = linkFromField('/app/${__data.fields.traceAttr}', '../logout');
      expect(sessionActionPath(attack?.href)).toBeNull();
    });

    it('does not follow a field-name placeholder to the organization switch page', () => {
      const safe = requireLink(linkFromField('/app/${traceAttr}', 'checkout'));
      expect(resolvedPath(safe.href)).toBe('/app/checkout');

      const attack = linkFromField('/app/${traceAttr}', '../profile/switch-org/2');
      expect(sessionActionPath(attack?.href)).toBeNull();
    });

    it('still opens a same-origin dashboard path when the value is a single segment', () => {
      const link = requireLink(linkFromField('/d/${__value.raw}', 'abc123'));
      expect(link.target).toBe('_blank');
      expect(link.onClick).toBeUndefined();
      expect(resolvedPath(link.href)).toBe('/d/abc123');
      expect(anchorHref(link)).toBe(link.href);
    });

    it('applies URI encoding to characters the link helper asks to encode', () => {
      const value = 'a b"\\';
      const link = requireLink(linkFromField('https://example.com/item/${__value.raw}', value));
      const rebuilt = linkFromPostProcessor('https://example.com/item/${__value.raw}', value);
      expect(link.href).toBe('https://example.com/item/a%20b%22%5C');
      expect(rebuilt?.href).toBe('https://example.com/item/a%20b%22%5C');
    });

    it('accounts for the configured app sub url when rejecting logout', () => {
      setAppSubUrl('/grafana');

      const safe = requireLink(linkFromField('/d/${__value.raw}', 'abc123'));
      expect(resolvedPath(safe.href)).toBe('/grafana/d/abc123');

      const attack = linkFromField('/app/${__value.raw}', '../logout');
      const rebuilt = linkFromPostProcessor('/app/${__value.raw}', '../logout');
      expect(sessionActionPath(attack?.href, '/grafana')).toBeNull();
      expect(sessionActionPath(rebuilt?.href, '/grafana')).toBeNull();
    });
  });

  describe('log labels placed in a same-origin path', () => {
    it('keeps a normal label and does not follow a parent-directory label to logout', () => {
      const safe = requireLink(linkFromLabel('/app/${service}', 'checkout'));
      expect(resolvedPath(safe.href)).toBe('/app/checkout');

      const attack = linkFromLabel('/app/${service}', '../logout');
      const rebuilt = postProcessorFromLabel('/app/${service}', '../logout');
      if (attack) {
        expect(anchorHref(attack)).toBe(attack.href);
        expect(attack.target).toBe('_blank');
        expect(attack.onClick).toBeUndefined();
      }
      expect([sessionActionPath(attack?.href), sessionActionPath(rebuilt?.href)]).toEqual([null, null]);
    });

    it('does not follow a parent-directory label to the organization switch page', () => {
      const attack = linkFromLabel('/app/${service}', '../profile/switch-org/2');
      const rebuilt = postProcessorFromLabel('/app/${service}', '../profile/switch-org/2');
      expect([sessionActionPath(attack?.href), sessionActionPath(rebuilt?.href)]).toEqual([null, null]);
    });

    it('does not follow percent-encoded dot segments in a label to logout', () => {
      const attack = linkFromLabel('/app/${service}', '%2e%2e/%2e%2e/logout');
      expect(sessionActionPath(attack?.href)).toBeNull();
    });

    it('applies URI encoding to a label value', () => {
      const link = requireLink(linkFromLabel('https://example.com/item/${service}', 'a b"\\'));
      expect(link.href).toBe('https://example.com/item/a%20b%22%5C');
    });
  });
});

function setAppSubUrl(appSubUrl: string) {
  locationUtil.initialize({
    config: { appSubUrl } as GrafanaConfig,
    getTimeRangeForUrl: () => ({ from: 'now-1h', to: 'now' }),
    getVariablesUrlParams: () => ({}),
  });
}

function externalLink(url: string): DataLink {
  return { title: 'details', url };
}

function linkFromField(url: string, fieldValue: string): ExploreFieldLinkModel | undefined {
  const { field, dataFrame } = buildFrame(fieldValue, 'checkout', externalLink(url));
  return getFieldLinksForExplore({ field, rowIndex: 0, range: timeRange(), dataFrame })[0];
}

function linkFromPostProcessor(url: string, fieldValue: string): ExploreFieldLinkModel | undefined {
  const link = externalLink(url);
  const { field, dataFrame } = buildFrame(fieldValue, 'checkout', link);
  return runPostProcessor(dataFrame, field, link);
}

function linkFromLabel(url: string, labelValue: string): ExploreFieldLinkModel | undefined {
  const { field, dataFrame } = buildFrame('span', labelValue, externalLink(url));
  const links = getFieldLinksForExplore({ field, rowIndex: 0, range: timeRange(), dataFrame });
  return links[0];
}

function postProcessorFromLabel(url: string, labelValue: string): ExploreFieldLinkModel | undefined {
  const link = externalLink(url);
  const { field, dataFrame } = buildFrame('span', labelValue, link);
  return runPostProcessor(dataFrame, field, link);
}

function runPostProcessor(dataFrame: DataFrame, field: Field, link: DataLink): ExploreFieldLinkModel | undefined {
  const processor = exploreDataLinkPostProcessorFactory(jest.fn(), timeRange());
  return processor({
    frame: dataFrame,
    field,
    dataLinkScopedVars: {},
    replaceVariables: (value) => value,
    config: { valueRowIndex: 0 },
    link,
    linkModel: { href: 'https://example.com/already-safe', title: 'safe', origin: field },
  });
}

function buildFrame(fieldValue: string, labelValue: string, link: DataLink): { field: Field; dataFrame: DataFrame } {
  const dataFrame = toDataFrame({
    refId: 'A',
    name: 'logs',
    fields: [
      { name: 'timestamp', type: FieldType.time, values: [1_700_000_000_000] },
      { name: 'body', type: FieldType.string, values: ['line'] },
      { name: 'labels', type: FieldType.other, values: [{ service: labelValue }] },
      {
        name: 'traceAttr',
        type: FieldType.string,
        values: [fieldValue],
        config: { links: [link] },
      },
    ],
  });
  dataFrame.meta = { type: DataFrameType.LogLines };
  const field = dataFrame.fields.find((item) => item.name === 'traceAttr');
  if (!field) {
    throw new Error('traceAttr field missing from frame');
  }
  return { field, dataFrame };
}

function timeRange(): TimeRange {
  return {
    from: dateTime('2020-10-14T00:00:00'),
    to: dateTime('2020-10-14T01:00:00'),
    raw: { from: 'now-1h', to: 'now' },
  };
}

function requireLink(model: ExploreFieldLinkModel | undefined): ExploreFieldLinkModel {
  if (!model) {
    throw new Error('expected Explore to build the data link');
  }
  return model;
}

function resolvedPath(href: string, base: string = window.location.origin): string {
  return new URL(href, base).pathname;
}

function sessionActionPath(href: string | undefined, appSubUrl = ''): string | null {
  if (!href) {
    return null;
  }
  const url = new URL(href, window.location.origin);
  if (url.origin !== window.location.origin) {
    return null;
  }
  const base = appSubUrl.replace(/\/$/, '');
  const path = url.pathname;
  if (path === `${base}/logout`) {
    return path;
  }
  if (new RegExp(`^${base}/profile/switch-org/\\d+/?$`).test(path)) {
    return path;
  }
  return null;
}

function anchorHref(model: ExploreFieldLinkModel): string | null {
  cleanup();
  render(<DataLinkButton link={model} />);
  return screen.getByRole('link').getAttribute('href');
}
