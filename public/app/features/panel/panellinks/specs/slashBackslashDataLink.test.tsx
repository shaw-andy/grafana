import { render, screen } from '@testing-library/react';
import { initTemplateSrv } from 'test/helpers/initTemplateSrv';

import {
  createDataFrame,
  FieldType,
  type GrafanaConfig,
  getLinksSupplier,
  locationUtil,
  type InterpolateFunction,
} from '@grafana/data';
import { setTemplateSrv } from '@grafana/runtime';
import { ConstantVariable, SceneVariableSet, VizPanel } from '@grafana/scenes';
import { type DashboardLink } from '@grafana/schema';
import { DataLinkButton, PanelChrome } from '@grafana/ui';
import { updateConfig } from 'app/core/config';
import { interceptLinkClicks } from 'app/core/navigation/patch/interceptLinkClicks';
import { DashboardLinkButton } from 'app/features/dashboard/components/SubMenu/DashboardLinksDashboard';
import { VizPanelLinks, VizPanelLinksMenu } from 'app/features/dashboard-scene/scene/PanelLinks';
import { getPanelLinks } from 'app/features/dashboard-scene/scene/PanelMenuBehavior';

import { getLinkSrv, setLinkSrv, LinkSrv } from '../link_srv';

const ATTACKER_HOST = 'phish.example';
const BLANK_PAGE = 'about:blank';

function slashBackslash(rest = ''): string {
  return `/${'\\'}${ATTACKER_HOST}${rest}`;
}

function fieldWithLink(url: string, targetBlank = true) {
  return createDataFrame({
    fields: [
      {
        name: 'value',
        type: FieldType.number,
        values: [1],
        config: {
          links: [{ title: 'Open', url, targetBlank }],
        },
      },
    ],
  });
}

function panelWithVariable(name: string, value: string) {
  return new VizPanel({
    pluginId: 'stat',
    title: 'Panel',
    $variables: new SceneVariableSet({
      variables: [new ConstantVariable({ name, value })],
    }),
  });
}

describe('slash-backslash data links', () => {
  beforeEach(() => {
    locationUtil.initialize({
      config: { appSubUrl: '', disableSanitizeHtml: false } as GrafanaConfig,
      getVariablesUrlParams: () => ({}),
      getTimeRangeForUrl: () => ({ from: 'now-1h', to: 'now' }),
    });
    updateConfig({ disableSanitizeHtml: false });
    setLinkSrv(new LinkSrv());
  });

  describe('field data links', () => {
    it('renders a new-tab field link as a blank page when the saved url is slash-backslash', () => {
      const panel = panelWithVariable('safe', 'ok');
      const frame = fieldWithLink(`${slashBackslash()}?x=\${safe}`);
      const links = getLinksSupplier(frame, frame.fields[0], {}, panel.interpolate)({});

      expect(links).toHaveLength(1);
      expect(links[0].href).toBe(BLANK_PAGE);
      expect(links[0].target).toBe('_blank');
    });

    it('puts that blank page on the tooltip anchor and leaves the new-tab click to the browser', () => {
      const panel = panelWithVariable('safe', 'ok');
      const frame = fieldWithLink(slashBackslash('/landing'));
      const links = getLinksSupplier(frame, frame.fields[0], {}, panel.interpolate)({});

      render(<DataLinkButton link={links[0]} />);

      const anchor = screen.getByRole('link', { name: 'Open' });
      expect(anchor).toHaveAttribute('target', '_blank');

      document.addEventListener('click', interceptLinkClicks);
      const event = new MouseEvent('click', { bubbles: true, cancelable: true });
      anchor.dispatchEvent(event);
      document.removeEventListener('click', interceptLinkClicks);

      // A new-tab target skips the in-app click interceptor, so the href itself has to be safe.
      expect(event.defaultPrevented).toBe(false);
      expect(anchor).toHaveAttribute('href', BLANK_PAGE);
    });

    it('blanks a slash-backslash url that only appears after newline removal', () => {
      const panel = panelWithVariable('safe', 'ok');
      const frame = fieldWithLink(`/\n\\${ATTACKER_HOST}`);
      const links = getLinksSupplier(frame, frame.fields[0], {}, panel.interpolate)({});

      expect(links[0].href).toBe(BLANK_PAGE);
    });

    it('blanks a slash-backslash url that only appears after the sanitizer strips a tab', () => {
      const panel = panelWithVariable('safe', 'ok');
      const frame = fieldWithLink(`/\t\\${ATTACKER_HOST}`);
      const links = getLinksSupplier(frame, frame.fields[0], {}, panel.interpolate)({});

      expect(links[0].href).toBe(BLANK_PAGE);
    });

    it('blanks a slash-backslash url with a leading space the sanitizer trims', () => {
      const panel = panelWithVariable('safe', 'ok');
      const frame = fieldWithLink(` ${slashBackslash()}`);
      const links = getLinksSupplier(frame, frame.fields[0], {}, panel.interpolate)({});

      expect(links[0].href).toBe(BLANK_PAGE);
    });

    it('percent-encodes a backslash that comes from a variable value', () => {
      const panel = panelWithVariable('host', `\\${ATTACKER_HOST}`);
      const frame = fieldWithLink('/${host}');
      const links = getLinksSupplier(frame, frame.fields[0], {}, panel.interpolate)({});

      expect(links[0].href).toBe(`/%5C${ATTACKER_HOST}`);
    });

    it('still blanks a literal slash-backslash url when html sanitization is disabled', () => {
      locationUtil.initialize({
        config: { appSubUrl: '', disableSanitizeHtml: true } as GrafanaConfig,
        getVariablesUrlParams: () => ({}),
        getTimeRangeForUrl: () => ({ from: 'now-1h', to: 'now' }),
      });
      const panel = panelWithVariable('safe', 'ok');
      const frame = fieldWithLink(slashBackslash());
      const links = getLinksSupplier(frame, frame.fields[0], {}, panel.interpolate)({});

      expect(links[0].href).toBe(BLANK_PAGE);
    });

    it('keeps an ordinary internal data link', () => {
      const panel = panelWithVariable('safe', 'ok');
      const frame = fieldWithLink('/d/abc', false);
      const links = getLinksSupplier(frame, frame.fields[0], {}, panel.interpolate)({});

      expect(links[0].href).toBe('/d/abc');
      expect(links[0].target).toBeUndefined();
    });
  });

  describe('panel header links', () => {
    function panelWithHeaderLink(url: string) {
      const panel = panelWithVariable('host', `\\${ATTACKER_HOST}`);
      panel.setState({
        titleItems: [
          new VizPanelLinks({
            rawLinks: [{ title: 'Open', url, targetBlank: true }],
            menu: new VizPanelLinksMenu({}),
          }),
        ],
      });
      return panel;
    }

    it('blanks a literal slash-backslash header link opened in a new tab', () => {
      const links = getPanelLinks(panelWithHeaderLink(slashBackslash()));

      expect(links[0].href).toBe(BLANK_PAGE);
      expect(links[0].target).toBe('_blank');

      render(
        <PanelChrome.TitleItem href={links[0].href} target={links[0].target} title={links[0].title}>
          Open
        </PanelChrome.TitleItem>
      );

      expect(screen.getByRole('link')).toHaveAttribute('href', BLANK_PAGE);
      expect(screen.getByRole('link')).toHaveAttribute('target', '_blank');
    });

    it('blanks a header link whose variable value supplies the backslash after formatting is dropped', () => {
      const links = getPanelLinks(panelWithHeaderLink('/${host}'));

      expect(links[0].href).toBe(BLANK_PAGE);
    });
  });

  describe('dashboard links', () => {
    beforeEach(() => {
      const templateSrv = initTemplateSrv('slash-backslash', [
        {
          type: 'constant',
          name: 'host',
          current: { value: `\\${ATTACKER_HOST}`, text: `\\${ATTACKER_HOST}` },
        },
      ]);
      setTemplateSrv(templateSrv);
    });

    it('blanks a literal slash-backslash dashboard link', () => {
      const link: DashboardLink = {
        title: 'Open',
        url: slashBackslash('/landing'),
        type: 'link',
        icon: '',
        tooltip: '',
        tags: [],
        asDropdown: false,
        targetBlank: true,
        includeVars: false,
        keepTime: false,
      };

      const href = getLinkSrv().getLinkUrl(link);
      expect(href).toBe(BLANK_PAGE);

      render(
        <DashboardLinkButton href={href} target="_blank">
          Open
        </DashboardLinkButton>
      );

      expect(screen.getByRole('link', { name: 'Open' })).toHaveAttribute('href', BLANK_PAGE);
    });

    it('blanks a dashboard link when the variable value is the backslash host', () => {
      const link: DashboardLink = {
        title: 'Open',
        url: '/${host}',
        type: 'link',
        icon: '',
        tooltip: '',
        tags: [],
        asDropdown: false,
        targetBlank: true,
        includeVars: false,
        keepTime: false,
      };

      expect(getLinkSrv().getLinkUrl(link)).toBe(BLANK_PAGE);
    });
  });

  describe('legacy template interpolation', () => {
    it('blanks a field link interpolated by TemplateSrv', () => {
      const templateSrv = initTemplateSrv('slash-backslash-legacy', [
        { type: 'constant', name: 'safe', current: { value: 'ok', text: 'ok' } },
      ]);
      const replace: InterpolateFunction = (value, scopedVars, format) =>
        templateSrv.replace(value, scopedVars, format);

      const frame = fieldWithLink(`${slashBackslash()}?x=\${safe}`);
      const links = getLinksSupplier(frame, frame.fields[0], {}, replace)({});

      expect(links[0].href).toBe(BLANK_PAGE);
    });
  });
});
