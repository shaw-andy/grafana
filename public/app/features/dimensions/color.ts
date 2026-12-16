import {
  type DataFrame,
  type Field,
  getDisplayProcessor,
  getFieldColorModeForField,
  type GrafanaTheme2,
  getFieldConfigWithMinMax,
} from '@grafana/data';
import { type ColorDimensionConfig } from '@grafana/schema';

import { type DimensionSupplier } from './types';
import { findField, getLastNotNullFieldValue } from './utils';

const HEX_COLOR = /^#(?:[0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})$/i;
// No nested parentheses are allowed, so the arguments cannot contain url() or any other CSS function.
const FUNCTIONAL_COLOR = /^(?:rgba?|hsla?)\(\s*[0-9a-z\s.,%/+-]*\)$/i;
const NAMED_COLOR = /^[a-z]+$/i;

/**
 * Colors from this supplier are written into SVG stroke/fill and CSS. Any other
 * value (for example url(...)) can make the browser fetch a resource with the
 * viewer's cookies, so only plain color syntaxes are allowed through.
 */
export function isSafeColor(color: unknown): color is string {
  if (typeof color !== 'string') {
    return false;
  }
  const value = color.trim();
  return HEX_COLOR.test(value) || FUNCTIONAL_COLOR.test(value) || NAMED_COLOR.test(value);
}

function safeColor(color: unknown, theme: GrafanaTheme2): string {
  return isSafeColor(color) ? color.trim() : theme.visualization.getColorByName('grey');
}

//---------------------------------------------------------
// Color dimension
//---------------------------------------------------------

export function getColorDimension(
  frame: DataFrame | undefined,
  config: ColorDimensionConfig,
  theme: GrafanaTheme2
): DimensionSupplier<string> {
  return getColorDimensionForField(findField(frame, config.field), config, theme);
}

function getColorDimensionForField(
  field: Field | undefined,
  config: ColorDimensionConfig,
  theme: GrafanaTheme2
): DimensionSupplier<string> {
  if (!field) {
    const v = safeColor(theme.visualization.getColorByName(config.fixed ?? 'grey'), theme);
    return {
      isAssumed: Boolean(config.field?.length) || !config.fixed,
      fixed: v,
      value: () => v,
      get: (i) => v,
    };
  }

  // Use the expensive color calculation by value
  const mode = getFieldColorModeForField(field);
  if (mode.isByValue || field.config.mappings?.length) {
    // Force this to use local min/max for range
    const config = getFieldConfigWithMinMax(field, true);
    if (config !== field.config) {
      field = { ...field, config };
      field.state = undefined;
    }

    const disp = getDisplayProcessor({ field, theme });
    const getColor = (value: unknown): string => {
      return safeColor(disp(value).color ?? '#ccc', theme);
    };

    return {
      field,
      get: (index: number): string => getColor(field!.values[index]),
      value: () => getColor(getLastNotNullFieldValue(field!)),
    };
  }

  // Typically series or fixed color (does not depend on value)
  const fixed = safeColor(mode.getCalculator(field, theme)(0, 0), theme);
  return {
    fixed,
    value: () => fixed,
    get: (i) => fixed,
    field,
  };
}
