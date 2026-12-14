import { css } from '@emotion/css';
import classNames from 'clsx';
import { useMemo } from 'react';

import { type GrafanaTheme2 } from '@grafana/data';
import { type VizPanel, sceneGraph } from '@grafana/scenes';
import { useStyles2 } from '@grafana/ui';

import { SoloPanelContextProvider } from '../solo/SoloPanelContext';

import { type DashboardScene } from './DashboardScene';

export interface Props {
  dashboard: DashboardScene;
  panelSearch?: string;
  panelsPerRow?: number;
}

const panelsPerRowCSSVar = '--panels-per-row';

export function PanelSearchLayout({ dashboard, panelSearch = '', panelsPerRow }: Props) {
  const { body } = dashboard.state;
  const styles = useStyles2(getStyles);
  const soloPanelContext = useMemo(() => new SoloPanelContextValueWithSearchStringFilter(panelSearch), [panelSearch]);

  return (
    <div
      className={classNames(styles.grid, { [styles.perRow]: panelsPerRow !== undefined })}
      style={{ [panelsPerRowCSSVar]: panelsPerRow } as Record<string, number>}
    >
      <SoloPanelContextProvider value={soloPanelContext} singleMatch={false} dashboard={dashboard}>
        <body.Component model={body} />
      </SoloPanelContextProvider>
    </div>
  );
}

function getStyles(theme: GrafanaTheme2) {
  return {
    grid: css({
      display: 'grid',
      gridTemplateColumns: 'repeat(auto-fit, minmax(400px, 1fr))',
      gap: theme.spacing(1),
      gridAutoRows: '320px',
    }),
    perRow: css({
      gridTemplateColumns: `repeat(var(${panelsPerRowCSSVar}, 3), 1fr)`,
    }),
    noHits: css({
      display: 'grid',
      placeItems: 'center',
    }),
  };
}

export class SoloPanelContextValueWithSearchStringFilter {
  public matchFound = false;

  public constructor(private searchQuery: string) {}

  public matches(panel: VizPanel): boolean {
    const interpolatedSearchString = sceneGraph.interpolate(panel, this.searchQuery);
    const interpolatedTitle = panel.interpolate(panel.state.title, undefined, 'text');

    const search = interpolatedSearchString.toLowerCase();
    const title = interpolatedTitle.toLowerCase();

    const pattern = parsePanelSearchPattern(search);
    const match = (pattern !== undefined && matchesPanelSearchPattern(pattern, title)) || title.includes(search);

    if (match) {
      this.matchFound = true;
    }

    return match;
  }
}

interface PanelSearchAlternative {
  anchorStart: boolean;
  anchorEnd: boolean;
  /** Literal pieces separated by `.*` wildcards */
  segments: string[];
}

/**
 * The search string comes from a dashboard variable that any dashboard editor can set, so it must never be
 * compiled with the backtracking RegExp engine. Only a small regex subset is supported: top-level `|`, `^` at
 * the start and `$` at the end of an alternative, `.*`, and `\` escapes of punctuation. Every supported pattern
 * is matched with forward-only string scans. Returns undefined for anything else, which callers treat as a
 * plain substring search.
 */
function parsePanelSearchPattern(search: string): PanelSearchAlternative[] | undefined {
  const alternatives: PanelSearchAlternative[] = [];
  let current: PanelSearchAlternative = { anchorStart: false, anchorEnd: false, segments: [''] };

  for (let i = 0; i < search.length; i++) {
    const ch = search[i];
    const atAlternativeStart = current.segments.length === 1 && current.segments[0] === '' && !current.anchorStart;

    if (current.anchorEnd && ch !== '|') {
      return undefined;
    }

    if (ch === '\\') {
      const next = search[i + 1];
      if (next === undefined || /[a-z0-9]/i.test(next)) {
        return undefined;
      }
      current.segments[current.segments.length - 1] += next;
      i++;
    } else if (ch === '|') {
      alternatives.push(current);
      current = { anchorStart: false, anchorEnd: false, segments: [''] };
    } else if (ch === '^') {
      if (!atAlternativeStart) {
        return undefined;
      }
      current.anchorStart = true;
    } else if (ch === '$') {
      const next = search[i + 1];
      if (next !== undefined && next !== '|') {
        return undefined;
      }
      current.anchorEnd = true;
    } else if (ch === '.' && search[i + 1] === '*') {
      current.segments.push('');
      i++;
    } else if ('.*+?()[]{}'.includes(ch)) {
      return undefined;
    } else {
      current.segments[current.segments.length - 1] += ch;
    }
  }

  alternatives.push(current);
  return alternatives;
}

function matchesPanelSearchPattern(alternatives: PanelSearchAlternative[], title: string): boolean {
  return alternatives.some((alternative) => matchesPanelSearchAlternative(alternative, title));
}

function matchesPanelSearchAlternative({ anchorStart, anchorEnd, segments }: PanelSearchAlternative, title: string) {
  if (segments.length === 1) {
    const [literal] = segments;
    if (anchorStart && anchorEnd) {
      return title === literal;
    }
    if (anchorStart) {
      return title.startsWith(literal);
    }
    if (anchorEnd) {
      return title.endsWith(literal);
    }
    return title.includes(literal);
  }

  const first = segments[0];
  const last = segments[segments.length - 1];
  let position: number;

  if (anchorStart) {
    if (!title.startsWith(first)) {
      return false;
    }
    position = first.length;
  } else {
    const index = title.indexOf(first);
    if (index === -1) {
      return false;
    }
    position = index + first.length;
  }

  // Taking the leftmost occurrence of each middle literal is always optimal for `.*`-separated literals.
  for (let i = 1; i < segments.length - 1; i++) {
    const index = title.indexOf(segments[i], position);
    if (index === -1) {
      return false;
    }
    position = index + segments[i].length;
  }

  if (anchorEnd) {
    return title.length - last.length >= position && title.endsWith(last);
  }
  return title.indexOf(last, position) !== -1;
}
