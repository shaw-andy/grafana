import { useMemo, type CSSProperties } from 'react';

import {
  type PanelData,
  type DataFrame,
  type GrafanaTheme2,
  FieldColorModeId,
  getFrameDisplayName,
  fieldColorModeRegistry,
} from '@grafana/data';
import { t } from '@grafana/i18n';
import { SceneDataNode, type VizConfig, type VizPanel } from '@grafana/scenes';
import { VizPanel as VizPanelReact } from '@grafana/scenes-react';
import { useTheme2, Spinner, Text, type ElementSelectionContextState, ElementSelectionContext } from '@grafana/ui';

import { bySeriesMode, getLabelFromMode } from './ViewPanelSidePane';

export function FanoutPanel({
  panel,
  panelDataIn,
  fanoutMode,
}: {
  panel: VizPanel;
  panelDataIn: PanelData;
  fanoutMode: string;
}) {
  const theme = useTheme2();
  const viz: VizConfig = {
    pluginId: panel.state.pluginId,
    pluginVersion: panel.state.pluginVersion ?? '0.0.0',
    options: {
      ...panel.state.options,
    },
    fieldConfig: panel.state.fieldConfig,
  };

  const selectionContext: ElementSelectionContextState = useMemo(() => {
    return {
      enabled: false,
      selected: [],
      onSelect: () => {},
      onClear: () => {},
    };
  }, []);

  if (!panelDataIn) {
    return <Spinner />;
  }

  const { groups, omitted } = groupDataByMode(panel, panelDataIn, fanoutMode, theme);

  const style: CSSProperties = {
    display: 'grid',
    flexGrow: 1,
    gridTemplateColumns: `repeat(auto-fit, minmax(100%, 1fr))`,
    gridAutoRows: `minmax(250px, auto)`,
    columnGap: theme.spacing(1),
    rowGap: theme.spacing(1),
    height: '100%',
  };

  return (
    <ElementSelectionContext.Provider value={selectionContext}>
      {omitted > 0 && (
        <Text variant="bodySmall" color="secondary" italic>
          {t(
            'dashboard.view-panel.fanout-truncated',
            'Showing the first {{shown}} groups. {{omitted}} more are not displayed.',
            { shown: groups.length, omitted }
          )}
        </Text>
      )}
      <div style={style}>
        {groups.map((group, index) => {
          const dataNode = new SceneDataNode({
            data: {
              ...panelDataIn,
              series: group.frames,
            },
          });
          return <VizPanelReact key={index} title={group.name} viz={viz} dataProvider={dataNode} />;
        })}
      </div>
    </ElementSelectionContext.Provider>
  );
}

/**
 * Every group mounts a full visualization, so the split has to be bounded no matter how many
 * series the query returns.
 */
export const MAX_FANOUT_GROUPS = 8;

interface SplitGroup {
  name: string;
  frames: DataFrame[];
}

interface SplitResult {
  groups: SplitGroup[];
  omitted: number;
}

function groupDataByMode(panel: VizPanel, data: PanelData, mode: string, theme: GrafanaTheme2): SplitResult {
  const fieldConfig = panel.state.fieldConfig.defaults;

  if (mode === bySeriesMode) {
    const kept = data.series.slice(0, MAX_FANOUT_GROUPS);
    const groups = kept.map((frame, index) => {
      const valueField = frame.fields.find((f) => f.type === 'number');
      if (valueField) {
        const mode =
          fieldColorModeRegistry.getIfExists(valueField.config.color?.mode) ??
          fieldColorModeRegistry.getIfExists(fieldConfig.color?.mode) ??
          fieldColorModeRegistry.get(FieldColorModeId.PaletteClassic);

        if (!mode.isByValue) {
          valueField.state = { ...valueField.state, seriesIndex: index };
          valueField.config = {
            ...valueField.config,
            color: {
              mode: FieldColorModeId.Fixed,
              fixedColor: mode.getCalculator(valueField, theme)(0, 0),
            },
          };
        }
      }

      return {
        name: getFrameDisplayName(frame, 0),
        frames: [frame],
      };
    });

    return { groups, omitted: data.series.length - kept.length };
  }

  const label = getLabelFromMode(mode);
  return groupDataFramesByLabel(data, label);
}

export function groupDataFramesByLabel(data: PanelData, label: string, maxGroups = MAX_FANOUT_GROUPS): SplitResult {
  const groups: Record<string, DataFrame[]> = {};
  const omittedKeys = new Set<string>();
  let groupCount = 0;

  for (const frame of data.series) {
    const labelsField = frame.fields.find((f) => f.labels);
    const labels = labelsField?.labels ?? {};

    let groupKey = Object.entries(labels)
      .filter(([key]) => key === label)
      .map(([key, value]) => `${key}=${value}`)
      .join(',');

    if (!groupKey) {
      groupKey = '__missing_label__';
    }

    if (!Object.hasOwn(groups, groupKey)) {
      if (groupCount >= maxGroups) {
        omittedKeys.add(groupKey);
        continue;
      }
      groups[groupKey] = [];
      groupCount++;
    }
    groups[groupKey].push(frame);
  }

  return {
    groups: Object.entries(groups).map(([name, frames]) => ({
      name,
      frames,
    })),
    omitted: omittedKeys.size,
  };
}
