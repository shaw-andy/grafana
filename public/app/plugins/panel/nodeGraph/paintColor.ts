const hexColor = /^#(?:[0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})$/i;
const functionalColor = /^(?:rgba?|hsla?)\([\d\s.,%+-]*\)$/i;
const namedColor = /^[a-z]+(?:-[a-z]+)*$/i;

/**
 * Colors in the node graph come from query data and panel config and end up in SVG stroke/fill attributes and CSS
 * backgrounds. Those accept paint servers like url(...), which make the browser request an arbitrary same-origin
 * address with the viewer's cookies, so only plain color values are let through.
 */
export function toSafePaintColor(color: unknown, fallback: string): string {
  if (typeof color !== 'string') {
    return fallback;
  }
  const value = color.trim();
  if (hexColor.test(value) || functionalColor.test(value) || namedColor.test(value)) {
    return value;
  }
  return fallback;
}
