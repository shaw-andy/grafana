import LayerGroup from 'ol/layer/Group';
import { apply } from 'ol-mapbox-style';

import { type MapLayerRegistryItem } from '@grafana/data';
import { config } from '@grafana/runtime';

// MapLibre Style Specification constants
const LAYER_TYPE_BACKGROUND = 'background';
const PAINT_BACKGROUND_OPACITY = 'background-opacity';

export interface MaplibreConfig {
  url: string;
  accessToken?: string;
}

const sampleURL = 'https://tiles.stadiamaps.com/styles/alidade_smooth.json';

const defaultMaplibreConfig: MaplibreConfig = {
  url: sampleURL,
};

/**
 * Saved panel options are only ever partial, so fill in the gaps once here and let everything
 * downstream work with a complete config.
 */
function resolveMaplibreConfig(saved: Partial<MaplibreConfig> = {}): MaplibreConfig {
  const { url, accessToken } = saved;
  return { url: url || defaultMaplibreConfig.url, accessToken };
}

function grafanaOrigins(): Set<string> {
  const origins = new Set([window.location.origin]);
  try {
    origins.add(new URL(config.appUrl).origin);
  } catch {}
  return origins;
}

/**
 * The style URL and everything the style references are chosen by whoever saved the panel, so a
 * request to Grafana itself (e.g. /logout) would run with the viewer's session. Only resources on
 * other http(s) origins are loaded.
 */
function isExternalHttpUrl(url: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(url, window.location.href);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return false;
  }
  return !grafanaOrigins().has(parsed.origin);
}

function isMapboxStyleUrl(url: string): boolean {
  return /^mapbox:\/\//i.test(url.trim());
}

const transformRequest = (url: string, resourceType: string): Request | string | Promise<Response> => {
  if (!isExternalHttpUrl(url)) {
    // A plain Response is ignored for sprite images, which then load the original URL; a Promise is honored everywhere.
    return Promise.resolve(new Response(null, { status: 403, statusText: 'Blocked' }));
  }
  if (resourceType === 'Tiles') {
    // Raster tiles are loaded through <img> when given a string; keep that so tile servers without CORS work.
    return url;
  }
  return new Request(url, { credentials: 'omit' });
};

const maplibreLayer: MapLayerRegistryItem<Partial<MaplibreConfig>> = {
  id: 'maplibre',
  name: 'MapLibre layer',
  description: 'Add layer using MapLibre style.json URL',
  isBaseMap: true,
  // Attribution comes from the style, so the tile provider terms are unknown here
  requiresAttribution: true,

  create: async (_map, options) => ({
    init: () => {
      const cfg = resolveMaplibreConfig(options.config);
      const styleUrl = cfg.url;
      const layerOpacity = options.opacity ?? 1;
      const noRepeat = options.noRepeat ?? false;
      const layer = new LayerGroup({
        opacity: layerOpacity,
      });

      const applyNoRepeat = () => {
        if (noRepeat) {
          // Set wrapX: false on the first layer source to prevent world repetition
          const firstLayer = layer.getLayers().item(0);
          if (firstLayer && 'getSource' in firstLayer && typeof firstLayer.getSource === 'function') {
            const source = firstLayer.getSource();
            if (source && 'setWrapX' in source && typeof source.setWrapX === 'function') {
              source.setWrapX(false);
            }
          }
        }
      };

      // Handle async operations in the background
      const loadStyle = async () => {
        if (isMapboxStyleUrl(styleUrl)) {
          await tryFallbackApply();
          return;
        }
        if (!isExternalHttpUrl(styleUrl)) {
          console.warn(`MapLibre style URL must be an absolute http(s) URL on another host: ${styleUrl}`);
          return;
        }
        try {
          const res = await fetch(styleUrl, { credentials: 'omit' });
          if (!res.ok) {
            console.warn(`Failed to load MapLibre style from ${styleUrl}: ${res.status} ${res.statusText}`);
            // Try fallback approach
            await tryFallbackApply();
            return;
          }

          const style = await res.json();

          // Adjust background opacity - let LayerGroup opacity handle everything else
          if (Array.isArray(style?.layers)) {
            for (const l of style.layers) {
              if (l && l.type === LAYER_TYPE_BACKGROUND) {
                l.paint = l.paint || {};
                l.paint[PAINT_BACKGROUND_OPACITY] = layerOpacity;
              }
            }
          }

          await apply(layer, style, { styleUrl, accessToken: cfg.accessToken, transformRequest });
          applyNoRepeat();
        } catch (error) {
          console.warn('Failed to parse or apply MapLibre style JSON:', error);
          // Try fallback approach
          await tryFallbackApply();
        }
      };

      const tryFallbackApply = async () => {
        try {
          await apply(layer, styleUrl, { accessToken: cfg.accessToken, transformRequest });
          applyNoRepeat();
        } catch (fallbackError) {
          console.warn('Failed to load MapLibre style from both JSON and direct URL approaches:', fallbackError);
        }
      };

      // Start loading the style asynchronously
      loadStyle();

      return layer;
    },
    registerOptionsUI: (builder) => {
      builder
        .addTextInput({
          path: 'config.url',
          name: 'URL template',
          description: 'URL to the styles.json file.',
          settings: {
            placeholder: defaultMaplibreConfig.url,
          },
        })
        .addTextInput({
          path: 'config.accessToken',
          name: 'Public access token',
          description: 'Public access token for mapbox:// urls',
          settings: {
            placeholder: '',
          },
        });
    },
  }),
};

export const maplibreLayers = [maplibreLayer];
