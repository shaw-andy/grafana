import { type TimeRange, type DataFrame, type DataQueryResponse, FieldType, LoadingState } from '@grafana/data';
import { type TimeRegionConfig, TimeRegionLimitError, calculateTimesWithin } from 'app/core/utils/timeRegions';

export function doTimeRegionQuery(name: string, config: TimeRegionConfig, range: TimeRange): DataFrame | undefined {
  const { mode, duration, cronExpr, from, fromDayOfWeek } = config;

  const isValidSimple = mode == null && (fromDayOfWeek != null || from != null);
  const isValidAdvanced = mode === 'cron' && cronExpr != null && duration != null;

  if (isValidSimple || isValidAdvanced) {
    const ranges = calculateTimesWithin(config, range);

    if (ranges.length > 0) {
      const frame: DataFrame = {
        fields: [
          { name: 'time', type: FieldType.time, values: ranges.map((r) => r.from), config: {} },
          { name: 'timeEnd', type: FieldType.time, values: ranges.map((r) => r.to), config: {} },
          { name: 'text', type: FieldType.string, values: Array(ranges.length).fill(name), config: {} },
        ],
        length: ranges.length,
      };

      return frame;
    }
  }

  return undefined;
}

export function getTimeRegionQueryResponse(
  name: string,
  config: TimeRegionConfig,
  range: TimeRange
): DataQueryResponse {
  try {
    const frame = doTimeRegionQuery(name, config, range);
    return { data: frame ? [frame] : [], state: LoadingState.Done };
  } catch (e) {
    if (e instanceof TimeRegionLimitError) {
      return { data: [], state: LoadingState.Error, error: { message: e.message } };
    }
    throw e;
  }
}
