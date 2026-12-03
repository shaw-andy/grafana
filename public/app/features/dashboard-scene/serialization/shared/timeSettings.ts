import { dateMath, rangeUtil } from '@grafana/data';
import {
  type SceneRefreshPicker,
  type SceneTimePicker,
  SceneTimeRange,
  type SceneTimeRangeLike,
} from '@grafana/scenes';
import { defaultTimeSettingsSpec, type TimeSettingsSpec } from '@grafana/schema/apis/dashboard.grafana.app/v2';

/**
 * Shared scene ⇄ save-model pieces for `timeSettings`, composed by both the dashboard transforms
 * and sibling resources that render through the scene runtime with their own root.
 */

/**
 * SceneTimeRange evaluates a fallback for an unparseable time but keeps the original string in its
 * state, which is then re-parsed on every refresh and written back on save.
 */
export function getValidTime(time: string | undefined, fallback: string): string {
  if (!time || (dateMath.isMathString(time) && !dateMath.isValid(time))) {
    return fallback;
  }
  return time;
}

/**
 * The scene prefixes the delay with `now-` and parses it on every refresh, so only the single span
 * the settings field accepts is kept.
 */
export function getValidNowDelay(nowDelay: string | undefined): string | undefined {
  return !nowDelay || rangeUtil.isValidTimeSpan(nowDelay) ? nowDelay : undefined;
}

/** spec → scene. Extracted verbatim from transformSaveModelSchemaV2ToScene. */
export function buildSceneTimeRange(timeSettings: TimeSettingsSpec): SceneTimeRange {
  return new SceneTimeRange({
    // Use defaults when time is empty to match DashboardModel behavior
    from: getValidTime(timeSettings.from, defaultTimeSettingsSpec().from),
    to: getValidTime(timeSettings.to, defaultTimeSettingsSpec().to),
    fiscalYearStartMonth: timeSettings.fiscalYearStartMonth,
    timeZone: timeSettings.timezone,
    weekStart: timeSettings.weekStart,
    UNSAFE_nowDelay: getValidNowDelay(timeSettings.nowDelay),
  });
}

/**
 * `fiscalYearStartMonth` is required on the strict spec but a scene may legitimately not carry it
 * (e.g. a new dashboard); serializing must keep it absent rather than defaulting it, or save-model
 * diffs would report changes the user never made. Callers that need the strict spec (the notebook,
 * whose loaded spec always carries it) finalize the field themselves.
 */
export type SerializedTimeSettings = Omit<TimeSettingsSpec, 'fiscalYearStartMonth'> & {
  fiscalYearStartMonth?: number;
};

interface TimeControlsLike {
  timePicker?: SceneTimePicker;
  refreshPicker?: SceneRefreshPicker;
  hideTimeControls?: boolean;
}

/** scene → spec. Extracted verbatim from transformSceneToSaveModelSchemaV2. */
export function buildTimeSettingsSpec(
  timeRange: SceneTimeRangeLike,
  controls: TimeControlsLike
): SerializedTimeSettings {
  const timeSettingsDefaults = defaultTimeSettingsSpec();
  const timeRangeState = timeRange.state;
  const { timePicker, refreshPicker, hideTimeControls } = controls;

  return {
    timezone: timeRangeState.timeZone || timeSettingsDefaults.timezone,
    from: timeRangeState.from,
    to: timeRangeState.to,
    autoRefresh: refreshPicker?.state.refresh || timeSettingsDefaults.autoRefresh,
    autoRefreshIntervals: refreshPicker?.state.intervals || timeSettingsDefaults.autoRefreshIntervals,
    hideTimepicker: hideTimeControls || timeSettingsDefaults.hideTimepicker,
    weekStart: timeRangeState.weekStart,
    fiscalYearStartMonth: timeRangeState.fiscalYearStartMonth,
    nowDelay: timeRangeState.UNSAFE_nowDelay,
    quickRanges: timePicker?.state.quickRanges,
  };
}
