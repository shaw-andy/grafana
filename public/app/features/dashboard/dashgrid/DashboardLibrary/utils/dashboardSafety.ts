/**
 * Panel types that are known to allow JavaScript code execution.
 * Community dashboards that use them are refused due to security concerns.
 */
export const UNSAFE_PANEL_TYPE_SLUGS = [
  'aceiot-svg-panel',
  'ae3e-plotly-panel',
  'gapit-htmlgraphics-panel',
  'marcusolsson-dynamictext-panel',
  'volkovlabs-echarts-panel',
  'volkovlabs-form-panel',
];

export function isUnsafePanelType(slug: string): boolean {
  return UNSAFE_PANEL_TYPE_SLUGS.includes(slug);
}

type JsonObject = Record<string, unknown>;

function isObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null;
}

/**
 * Check if a panel contains JavaScript code using heuristic pattern matching.
 *
 * IMPORTANT: This is a heuristic-based detection, not a perfect mechanism.
 *
 * Patterns checked:
 * - HTML/Script tags: Direct XSS attack vectors
 * - Event handlers: Common JS injection points (onclick, onload, etc.)
 * - Function declarations: Actual executable code patterns
 * - eval/Function constructor: Dynamic code execution
 * - setTimeout/setInterval: Deferred code execution
 *
 * What we DON'T check:
 * - Panel title and description are excluded (already sanitized by Grafana's rendering layer)
 * - Nested row panels, which are checked on their own
 */
export function canPanelContainJS(panel: JsonObject): boolean {
  const { title, description, panels, ...panelWithoutSanitizedFields } = panel;

  let panelJson: string;
  try {
    panelJson = JSON.stringify(panelWithoutSanitizedFields);
  } catch (e) {
    console.warn('Failed to stringify panel', e);
    return true;
  }

  // Patterns that indicate actual JavaScript code in values
  const valuePatterns = [
    /<script\b/i, // HTML script tags
    /\bon\w+\s*=\s*/i, // HTML event handlers: onclick=, onload=, etc.
    /\bjavascript\s*:/i,
    /\bfunction\s*\(/, // Anonymous function declarations: function(
    /\bfunction\s+[\w$]+\s*\(/, // Named function declarations: function name(
    /=>\s*\{[^}]*\breturn\b/, // Arrow function with return statement: () => { return ... }
    /\beval\s*\(/i, // eval() calls
    /\bnew\s+Function\s*\(/i, // new Function() constructor
    /\bsetTimeout\s*\(/i, // setTimeout calls
    /\bsetInterval\s*\(/i, // setInterval calls
  ];

  // Patterns for suspicious JSON keys that might indicate JS hooks
  const keyPatterns = [
    /"on[a-zA-Z]+"\s*:/, // Event handlers as keys (both camelCase and lowercase): "onClick": or "onclick":
    /"beforeRender"\s*:/i, // beforeRender hook as JSON key
    /"afterRender"\s*:/i, // afterRender hook as JSON key
    /"javascript"\s*:/i, // "javascript" as a key
    /"customCode"\s*:/i, // Common pattern for custom code injection
    /"script"\s*:/i, // "script" as a JSON key
    /"handler"\s*:/i, // "handler" as a JSON key - common for event handlers
  ];

  const hasSuspiciousValue = valuePatterns.some((pattern) => {
    if (pattern.test(panelJson)) {
      console.warn('Panel contains JavaScript code in value');
      return true;
    }
    return false;
  });

  const hasSuspiciousKey = keyPatterns.some((pattern) => {
    if (pattern.test(panelJson)) {
      console.warn('Panel contains JavaScript code in key');
      return true;
    }
    return false;
  });

  return hasSuspiciousValue || hasSuspiciousKey;
}

// Panels can sit at the top level, inside rows (`panels[].panels`) and, for dashboards that
// have not been migrated yet, inside legacy `rows[].panels`.
function collectPanels(dashboard: JsonObject): JsonObject[] {
  const result: JsonObject[] = [];
  const visit = (panels: unknown) => {
    if (!Array.isArray(panels)) {
      return;
    }
    for (const panel of panels) {
      if (isObject(panel)) {
        result.push(panel);
        visit(panel.panels);
      }
    }
  };

  visit(dashboard.panels);
  if (Array.isArray(dashboard.rows)) {
    for (const row of dashboard.rows) {
      if (isObject(row)) {
        visit(row.panels);
      }
    }
  }
  return result;
}

// Panel plugin ids can be referenced from places other than a v1 panel `type`
// (for example a v2 element's viz config), so any string equal to an unsafe slug is refused.
function referencesUnsafePanelType(value: unknown, depth = 0): boolean {
  if (depth > 100) {
    return true;
  }
  if (typeof value === 'string') {
    return isUnsafePanelType(value.trim());
  }
  if (Array.isArray(value)) {
    return value.some((item) => referencesUnsafePanelType(item, depth + 1));
  }
  if (isObject(value)) {
    return Object.values(value).some((item) => referencesUnsafePanelType(item, depth + 1));
  }
  return false;
}

/**
 * Returns a reason when a dashboard from Grafana.com must not be opened: it references a panel
 * type that can run JavaScript, or one of its panels looks like it embeds JavaScript code.
 * Run this on the exact JSON that will be rendered.
 */
export function getUnsafeDashboardReason(dashboard: unknown): string | undefined {
  if (!isObject(dashboard)) {
    return 'is not a valid dashboard';
  }

  if (referencesUnsafePanelType(dashboard)) {
    return 'uses a panel type that can embed JavaScript';
  }

  if (collectPanels(dashboard).some((panel) => canPanelContainJS(panel))) {
    return 'might contain JavaScript code';
  }

  return undefined;
}

export function assertDashboardIsSafe(dashboard: unknown, label: string): void {
  const reason = getUnsafeDashboardReason(dashboard);
  if (reason) {
    throw new Error(`Community dashboard ${label} ${reason}`);
  }
}
